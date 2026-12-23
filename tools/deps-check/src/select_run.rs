//! `deps-check select`: reads the repository, the change and the workflow,
//! and writes which CI jobs run ([`crate::select`] decides).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crate::graph::ProjectKind;
use crate::layering::{self, ANY_KIND};
use crate::metadata::Metadata;
use crate::repo;
use crate::run::{Job, run_jobs, value};
use crate::select::{Repo, Selection, Unit, parse_parts, script_packages, select};

const WORKFLOW: &str = ".github/workflows/ci.yml";
/// The script that builds and starts the demo cell of the browser tests.
const DEMO: &str = "tools/demo/run.sh";

const USAGE: &str = "\
Usage: deps-check select [--root <dir>] [--offline] [--full] [--out <file>]
                         (--base <rev> | --files <file> | --all <why>)

  --base <rev>   select what the change since the merge base with <rev> reaches
  --files <file> select what the files listed in <file> reach, one path per line
  --all <why>    select everything, for the reason <why>
  --full         the full tier, which takes --all only
  --out <file>   append the job outputs to <file> (GITHUB_OUTPUT)

The report goes to the terminal, in Markdown.
";

/// What the run covers.
#[derive(Debug, PartialEq, Eq)]
enum Scope {
    Since(String),
    Files(PathBuf),
    Everything(String),
}

#[derive(Debug)]
struct Options {
    root: PathBuf,
    offline: bool,
    full: bool,
    out: Option<PathBuf>,
    scope: Scope,
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut root = PathBuf::from(".");
    let (mut offline, mut full, mut out) = (false, false, None);
    let mut scope = None;
    while let Some(a) = args.next() {
        let new = match a.to_str() {
            Some("--root") => {
                root = value(&mut args, "--root")?.into();
                continue;
            }
            Some("--out") => {
                out = Some(value(&mut args, "--out")?.into());
                continue;
            }
            Some("--offline") => {
                offline = true;
                continue;
            }
            Some("--full") => {
                full = true;
                continue;
            }
            Some("--base") => Scope::Since(value(&mut args, "--base")?),
            Some("--files") => Scope::Files(value(&mut args, "--files")?.into()),
            Some("--all") => Scope::Everything(value(&mut args, "--all")?),
            _ => return Err(format!("unknown argument {}", a.to_string_lossy())),
        };
        if scope.replace(new).is_some() {
            return Err("--base, --files and --all are one choice".to_owned());
        }
    }
    let scope = scope.ok_or("--base, --files or --all is needed")?;
    // A milestone closes on a full run, so it never leaves anything out.
    if full && !matches!(scope, Scope::Everything(_)) {
        return Err("--full takes --all only".to_owned());
    }
    Ok(Options {
        root,
        offline,
        full,
        out,
        scope,
    })
}

/// The output of `git` in `root`, as text.
fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let shown = args.join(" ");
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git {shown}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {shown} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| format!("git {shown}: a path is not UTF-8"))
}

/// The paths of a `-z` listing.
fn paths(listing: &str) -> BTreeSet<String> {
    listing
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The files that differ between the merge base with `base` and `HEAD`. A
/// rename counts as both of its paths.
fn changed(root: &Path, base: &str) -> Result<BTreeSet<String>, String> {
    let from = git(root, &["merge-base", base, "HEAD"])?;
    let listing = git(
        root,
        &[
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            from.trim(),
            "HEAD",
        ],
    )?;
    Ok(paths(&listing))
}

/// The package at `index` of `meta`: its name, its directory below `root`
/// and the path packages that its tests build.
fn unit(root: &Path, meta: &Metadata, index: usize) -> Result<(String, Unit), String> {
    let package = meta.packages.get(index).ok_or("an unknown package")?;
    let dir = Path::new(&package.manifest_path)
        .parent()
        .and_then(|d| d.strip_prefix(root).ok())
        .and_then(Path::to_str)
        .ok_or_else(|| format!("{} lies outside the repository", package.name))?;
    let builds = layering::reach(meta, index, &ANY_KIND)
        .keys()
        .filter_map(|&i| meta.packages.get(i))
        .filter(|p| p.is_path())
        .map(|p| p.name.clone())
        .collect();
    Ok((
        package.name.clone(),
        Unit {
            dir: dir.to_owned(),
            builds,
        },
    ))
}

/// Reads what the selection needs to know about the repository at `root`.
pub(crate) fn read_repo(root: &Path, offline: bool) -> Result<Repo, String> {
    let read = |rel: &str| {
        fs::read_to_string(root.join(rel)).map_err(|e| format!("cannot read {rel}: {e}"))
    };
    let walk = repo::walk(root, &repo::target_dir_inside(root));
    let (mut projects, _) = repo::projects(&walk);
    // A working copy may hold untracked copies of the repository.
    let manifests = paths(&git(root, &["ls-files", "-z", "--", "*Cargo.toml"])?);
    projects.retain(|p| {
        let manifest = p.rel.join("Cargo.toml");
        manifest.to_str().is_some_and(|m| manifests.contains(m))
    });
    let dirs: Vec<PathBuf> = projects.iter().map(|p| root.join(&p.rel)).collect();
    // Every feature and every target: the widest graph.
    let jobs: Vec<Job> = (0..projects.len())
        .map(|project| Job {
            project,
            platform: None,
            all_features: true,
        })
        .collect();
    let mut out = Repo {
        parts: parse_parts(&read(WORKFLOW)?)?,
        demo: script_packages(&read(DEMO)?),
        ..Repo::default()
    };
    for (project, meta) in projects.iter().zip(run_jobs(&jobs, &dirs, offline)) {
        let meta = meta.map_err(|e| format!("{}: {e}", project.label))?;
        for &member in &meta.members {
            let (name, unit) = unit(root, &meta, member)?;
            if project.kind == ProjectKind::Fuzz {
                // The name that tools/fuzz-all.sh gives the project.
                let name = project
                    .rel
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| format!("{} has no crate directory", project.label))?;
                if out.fuzz.insert(name.to_owned(), unit).is_some() {
                    return Err(format!("two fuzz projects are named {name}"));
                }
            } else if let Some(other) = out.packages.insert(name, unit) {
                return Err(format!("two packages have the name of {}", other.dir));
            }
        }
    }
    out.tracked = paths(&git(root, &["ls-files", "-z"])?);
    // A file may be gone from the working tree and not yet from the index.
    out.tracked.retain(|p| root.join(p).exists());
    for path in &out.tracked {
        if path.ends_with(".rs") {
            out.sources.insert(path.clone(), read(path)?);
        } else if path.starts_with("e2e/") && path.ends_with(".ts") {
            out.specs.insert(path.clone(), read(path)?);
        }
    }
    check(&out)?;
    Ok(out)
}

/// Refuses a repository whose workflow or scripts name a package that the
/// workspace does not have: a wrong name would select nothing.
fn check(repo: &Repo) -> Result<(), String> {
    use crate::select::Packages;

    let known = |names: &BTreeSet<String>, place: &str| match names
        .iter()
        .find(|n| !repo.packages.contains_key(*n))
    {
        Some(n) => Err(format!("{place} names {n}, which is no workspace package")),
        None => Ok(()),
    };
    for part in &repo.parts {
        let (Packages::Named(names) | Packages::AllExcept(names)) = &part.packages;
        known(names, &format!("the part {}", part.name))?;
    }
    if repo.demo.is_empty() {
        return Err(format!("{DEMO} builds no package"));
    }
    known(&repo.demo, DEMO)?;
    for (name, unit) in repo.packages.iter().chain(&repo.fuzz) {
        known(&unit.builds, name)?;
    }
    Ok(())
}

fn run_with(opts: &Options) -> Result<(), String> {
    let root = fs::canonicalize(&opts.root)
        .map_err(|e| format!("cannot resolve {}: {e}", opts.root.display()))?;
    let repo = read_repo(&root, opts.offline)?;
    let selection = match &opts.scope {
        Scope::Everything(why) => {
            println!("Everything in the tier runs: {why}.\n");
            Selection::everything(&repo, why)
        }
        Scope::Files(list) => {
            let text = fs::read_to_string(list)
                .map_err(|e| format!("cannot read {}: {e}", list.display()))?;
            let changed = text.lines().map(str::to_owned).collect();
            select(&repo, &changed)
        }
        Scope::Since(base) => {
            let changed = changed(&root, base)?;
            println!(
                "{} changed files since the merge base with `{base}`.\n",
                changed.len()
            );
            select(&repo, &changed)
        }
    };
    print!("{}", selection.summary(opts.full));
    if let Some(out) = &opts.out {
        use std::io::Write as _;

        let tier = if opts.full { "full" } else { "light" };
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(out)
            .and_then(|mut f| write!(f, "tier={tier}\n{}", selection.outputs()))
            .map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    }
    Ok(())
}

/// Runs `deps-check select` with the arguments after `select`.
pub(crate) fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("deps-check select: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run_with(&opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("deps-check select: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Result<Options, String> {
        parse_args(words.iter().map(OsString::from))
    }

    #[test]
    fn the_scope_is_one_choice_and_full_takes_everything() {
        let o = args(&["--base", "HEAD^1", "--out", "x"]).unwrap();
        assert_eq!(o.scope, Scope::Since("HEAD^1".to_owned()));
        assert!(args(&["--full", "--all", "why"]).unwrap().full);
        for bad in [
            &[][..],
            &["--full"],
            &["--full", "--base", "x"],
            &["--full", "--files", "x"],
            &["--base", "x", "--all", "y"],
            &["--base"],
            &["--what"],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn listings_split_at_nul() {
        assert_eq!(paths("a b\0c\0").len(), 2);
        assert!(paths("").is_empty());
    }

    /// The selection on this repository (ADR-003, test selection).
    #[test]
    fn the_repository_selects_what_its_tests_build_and_read() {
        let root = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .expect("the repository root");
        let repo = read_repo(&root, false).expect("the repository");
        let parts = |changed: &str| -> Vec<String> {
            let s = select(&repo, &BTreeSet::from([changed.to_owned()]));
            s.parts
                .into_iter()
                .filter_map(|(p, why)| why.map(|_| p))
                .collect()
        };
        let all: Vec<String> = Selection::everything(&repo, "x")
            .parts
            .into_keys()
            .collect();
        assert!(all.len() > 4, "{all:?}");
        assert_eq!(parts("Cargo.lock"), all);
        assert_eq!(parts("crates/fstp-domain/src/lib.rs"), all);
        assert_eq!(parts(WORKFLOW), all);
        assert_eq!(parts("SPEC/10-open-questions.md"), ["workspace"]);
        let select_one = |changed: &str| select(&repo, &BTreeSet::from([changed.to_owned()]));
        assert!(
            select_one("SPEC/10-open-questions.md")
                .fuzz_projects()
                .is_empty()
        );
        // e2e/site/screens.spec.ts compares the pages with the prototypes.
        assert!(
            select_one("design/prototypes/seal-ceremony.html")
                .e2e
                .is_some()
        );
        // The reference model parses the parameter table, which its tests
        // build.
        assert!(parts("SPEC/02-domain/policy-parameters.md").contains(&"domain-money".to_owned()));
        // The step before the devstack tests builds programs that cargo
        // does not know as dependencies of the tests.
        let ci = fs::read_to_string(root.join(WORKFLOW)).expect("the workflow");
        let built = script_packages(&ci);
        assert!(built.contains("fstp-admin"), "{built:?}");
        for package in built {
            let lib = format!("crates/{package}/src/lib.rs");
            assert!(parts(&lib).contains(&"devstack".to_owned()), "{lib}");
        }
    }
}

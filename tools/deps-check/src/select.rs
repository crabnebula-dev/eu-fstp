//! Which CI test parts a change can affect (ADR-003, "Test selection on
//! pull requests"). `deps-check select` runs it.
//!
//! Nothing here is a hand-kept list of packages. Each answer comes from:
//!
//! - the resolved graph of `cargo metadata`, for the workspace and for each
//!   fuzz project: a package's tests build its normal, build and dev
//!   dependencies, and the normal and build dependencies of those;
//! - the sources: a test may read a file that cargo knows nothing about. A
//!   string literal in a package's Rust source that names a changed file,
//!   or a directory above it, makes the package a reader of that file;
//! - the workflow: the `TEST_PACKAGES` of each test job.
//!
//! The selection errs towards running. A changed file that no rule covers
//! selects everything, and so do `Cargo.lock`, the toolchain, the workflow
//! and this tool, since no rule covers them.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::layering_m3::{LexKind, Lexeme, lex};
use crate::web_scan::{TsKind, lex_ts};

/// The directories that cargo never builds from. A change there reaches a
/// Rust test only through a source that names it.
const READ_AREAS: [&str; 11] = [
    ".claude",
    ".claude-plugin",
    "SPEC",
    "corpus",
    "design",
    "docs",
    "e2e",
    "integrations",
    "legal",
    "third_party",
    "web",
];

/// The packages that decide or judge every part, so a change to one
/// selects everything: this tool and the gate over the test output.
const JUDGES: [&str; 2] = ["deps-check", "test-gate"];

/// The browser tests.
const SPECS: &str = "e2e";

/// The compiled pages. A test that reads them depends on their sources.
const BUILT_PAGES: &str = "web/dist";
/// The sources of [`BUILT_PAGES`].
const PAGES: &str = "web";

/// The directories of a package that no other package compiles.
const OWN_TESTS: [&str; 4] = ["tests", "benches", "examples", "fuzz"];

/// The names that show that a source handles paths or files.
const FILE_WORDS: [&str; 6] = [
    "Path",
    "PathBuf",
    "File",
    "fs",
    "include_str",
    "include_bytes",
];

/// The most fuzz projects one shard holds. Four shards of 18 hold the 72
/// projects of 2026-12-17.
const SHARD_PROJECTS: usize = 18;
/// The most fuzz shards.
const MAX_SHARDS: usize = 4;

/// One test job of the workflow: a job whose `env` sets `PART`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Part {
    /// The value of `PART`.
    pub(crate) name: String,
    /// The packages whose tests it runs.
    pub(crate) packages: Packages,
    /// The `--test` patterns. Empty when it runs every test binary.
    pub(crate) binaries: BTreeSet<String>,
    /// Whether it runs on the full tier only.
    pub(crate) full_only: bool,
}

/// The packages of a part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Packages {
    /// `-p` names.
    Named(BTreeSet<String>),
    /// `--workspace` without the `--exclude` names.
    AllExcept(BTreeSet<String>),
}

/// The `if:` of a job that runs on the full tier only.
pub(crate) const FULL_ONLY: &str = "needs.deps-check.outputs.tier == 'full'";

/// The `if:` of a job that runs when the selection names `part`.
pub(crate) fn part_condition(part: &str) -> String {
    format!("contains(fromJSON(needs.deps-check.outputs.parts), '{part}')")
}

fn indent(line: &str) -> usize {
    line.len()
        .saturating_sub(line.trim_start_matches(' ').len())
}

/// The test parts of the workflow `text`. A job that sets `PART` must set
/// `TEST_PACKAGES` and carry one of the two conditions, so a part cannot
/// drop out of the selection unseen.
pub(crate) fn parse_parts(text: &str) -> Result<Vec<Part>, String> {
    let mut parts: Vec<Part> = Vec::new();
    let mut job = Job::default();
    let mut in_jobs = false;
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let body = line.trim();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let depth = indent(line);
        if depth == 0 {
            in_jobs = body == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        if depth == 2 {
            parts.extend(std::mem::take(&mut job).part()?);
            continue;
        }
        let Some((key, value)) = body.split_once(':') else {
            continue;
        };
        if depth == 4 {
            job.in_env = key == "env" && value.trim().is_empty();
        }
        let mut value = value.trim().to_owned();
        if value == ">-" {
            let mut folded = Vec::new();
            while let Some(next) = lines.next_if(|n| indent(n) > depth && !n.trim().is_empty()) {
                folded.push(next.trim());
            }
            value = folded.join(" ");
        }
        match (depth, key) {
            (4, "if") => job.condition = Some(value),
            (6, "PART") if job.in_env => job.name = Some(value),
            (6, "TEST_PACKAGES") if job.in_env => job.packages = Some(value),
            _ => {}
        }
    }
    parts.extend(job.part()?);
    let names: BTreeSet<&str> = parts.iter().map(|p| p.name.as_str()).collect();
    if names.len() != parts.len() {
        return Err("two test jobs have the same PART".to_owned());
    }
    if parts.is_empty() {
        return Err("no job sets PART".to_owned());
    }
    Ok(parts)
}

/// The keys of one workflow job that the selection reads.
#[derive(Default)]
struct Job {
    in_env: bool,
    name: Option<String>,
    packages: Option<String>,
    condition: Option<String>,
}

impl Job {
    fn part(self) -> Result<Option<Part>, String> {
        let Some(name) = self.name else {
            return Ok(None);
        };
        let packages = self
            .packages
            .ok_or_else(|| format!("part {name} has no TEST_PACKAGES"))?;
        let full_only = match self.condition {
            Some(c) if c == FULL_ONLY => true,
            Some(c) if c == part_condition(&name) => false,
            other => {
                return Err(format!(
                    "part {name}: the condition {other:?} is not one the selection sets"
                ));
            }
        };
        Ok(Some(Part {
            binaries: test_patterns(&packages),
            packages: parse_packages(&name, &packages)?,
            name,
            full_only,
        }))
    }
}

/// The packages that the cargo words of `TEST_PACKAGES` select.
fn parse_packages(part: &str, words: &str) -> Result<Packages, String> {
    let mut named = BTreeSet::new();
    let mut excluded = BTreeSet::new();
    let mut workspace = false;
    let mut it = words.split_whitespace();
    while let Some(w) = it.next() {
        let set = match w {
            "--workspace" => {
                workspace = true;
                continue;
            }
            "-p" => &mut named,
            "--exclude" => &mut excluded,
            _ => continue,
        };
        let value = it
            .next()
            .ok_or_else(|| format!("part {part}: {w} without a value"))?;
        set.insert(value.to_owned());
    }
    match (workspace, named.is_empty(), excluded.is_empty()) {
        (true, true, _) => Ok(Packages::AllExcept(excluded)),
        (false, false, true) => Ok(Packages::Named(named)),
        _ => Err(format!(
            "part {part}: TEST_PACKAGES is neither --workspace nor a list of -p packages"
        )),
    }
}

/// The `--test` patterns of the cargo words of `TEST_PACKAGES`.
fn test_patterns(words: &str) -> BTreeSet<String> {
    let words: Vec<&str> = words.split_whitespace().collect();
    words
        .windows(2)
        .filter_map(|w| match w {
            ["--test", pattern] => Some((*pattern).to_owned()),
            _ => None,
        })
        .collect()
}

/// Whether the cargo target pattern `pattern` matches `name`. A `*` stands
/// for any run of characters.
fn matches(pattern: &str, name: &str) -> bool {
    let Some((head, tail)) = pattern.split_once('*') else {
        return pattern == name;
    };
    let Some(rest) = name.strip_prefix(head) else {
        return false;
    };
    rest.char_indices()
        .map(|(i, _)| i)
        .chain([rest.len()])
        .any(|i| rest.get(i..).is_some_and(|r| matches(tail, r)))
}

impl Part {
    fn has_package(&self, name: &str) -> bool {
        match &self.packages {
            Packages::Named(named) => named.contains(name),
            Packages::AllExcept(excluded) => !excluded.contains(name),
        }
    }

    /// Whether it runs the test binary of `source`, a file below the
    /// package directory `dir`. Every binary may include a file that is
    /// not a binary of its own.
    fn runs(&self, source: &str, dir: &str) -> bool {
        let binary = source
            .strip_prefix(dir)
            .and_then(|r| r.strip_prefix("/tests/"))
            .and_then(|r| r.strip_suffix(".rs"))
            .filter(|r| !r.contains('/'));
        match binary {
            Some(b) if !self.binaries.is_empty() => self.binaries.iter().any(|p| matches(p, b)),
            _ => true,
        }
    }
}

/// The packages that a shell script builds with `-p`.
pub(crate) fn script_packages(script: &str) -> BTreeSet<String> {
    script
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains("cargo build"))
        .flat_map(|l| {
            let words: Vec<&str> = l.split(|c: char| c.is_whitespace() || c == ')').collect();
            words
                .windows(2)
                .filter_map(|w| match w {
                    ["-p", name] => Some((*name).to_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// A package of the workspace, or a fuzz project.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Unit {
    /// Its directory, relative to the repository root.
    pub(crate) dir: String,
    /// The workspace packages that its tests or fuzz targets build.
    pub(crate) builds: BTreeSet<String>,
}

/// What the selection knows about the repository.
#[derive(Debug, Default)]
pub(crate) struct Repo {
    /// Each workspace package, by name.
    pub(crate) packages: BTreeMap<String, Unit>,
    /// Each fuzz project, by the directory name of its crate, as
    /// `tools/fuzz-all.sh` names it.
    pub(crate) fuzz: BTreeMap<String, Unit>,
    /// Every tracked `.rs` file, with its text.
    pub(crate) sources: BTreeMap<String, String>,
    /// Every tracked TypeScript file of the browser tests, with its text.
    pub(crate) specs: BTreeMap<String, String>,
    /// Every tracked path.
    pub(crate) tracked: BTreeSet<String>,
    /// The test parts of the workflow.
    pub(crate) parts: Vec<Part>,
    /// The packages of the demo cell, which the browser tests run against.
    pub(crate) demo: BTreeSet<String>,
}

/// Why something runs, or that nothing reaches it.
pub(crate) type Reason = Option<String>;

/// What runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Selection {
    /// Each part that the light tier can run.
    pub(crate) parts: BTreeMap<String, Reason>,
    /// The parts that only the full tier runs.
    pub(crate) full_only: Vec<String>,
    /// The browser tests against the demo cell.
    pub(crate) e2e: Reason,
    /// Each fuzz project.
    pub(crate) fuzz: BTreeMap<String, Reason>,
}

impl Selection {
    /// Everything, for `why`.
    pub(crate) fn everything(repo: &Repo, why: &str) -> Selection {
        let why = || Some(why.to_owned());
        Selection {
            parts: light_parts(repo).map(|p| (p.name.clone(), why())).collect(),
            full_only: full_only(repo),
            e2e: why(),
            fuzz: repo.fuzz.keys().map(|f| (f.clone(), why())).collect(),
        }
    }

    /// The fuzz projects that run.
    pub(crate) fn fuzz_projects(&self) -> Vec<&str> {
        self.fuzz
            .iter()
            .filter(|(_, why)| why.is_some())
            .map(|(f, _)| f.as_str())
            .collect()
    }

    /// The `--shard` values of the fuzz smoke, none when nothing is fuzzed.
    pub(crate) fn fuzz_shards(&self) -> Vec<String> {
        let n = self
            .fuzz_projects()
            .len()
            .div_ceil(SHARD_PROJECTS)
            .min(MAX_SHARDS);
        (0..n).map(|i| format!("{i}/{n}")).collect()
    }

    /// The job outputs, one `key=value` per line.
    pub(crate) fn outputs(&self) -> String {
        let json = |items: Vec<String>| {
            let quoted: Vec<String> = items.iter().map(|i| format!("\"{i}\"")).collect();
            format!("[{}]", quoted.join(","))
        };
        let parts = self
            .parts
            .iter()
            .filter(|(_, why)| why.is_some())
            .map(|(p, _)| p.clone())
            .collect();
        let projects = self.fuzz_projects();
        let all = projects.len() == self.fuzz.len();
        format!(
            "parts={}\ne2e={}\nfuzz_shards={}\nfuzz_projects={}\nfuzz_label={} of {} projects\n",
            json(parts),
            self.e2e.is_some(),
            json(self.fuzz_shards()),
            if all {
                "all".to_owned()
            } else {
                projects.join(" ")
            },
            projects.len(),
            self.fuzz.len(),
        )
    }

    /// The report for the job summary, in Markdown: what runs, what does
    /// not, and why.
    pub(crate) fn summary(&self, tier_is_full: bool) -> String {
        let mut out = String::from("| Job | Runs | Why |\n| --- | --- | --- |\n");
        let mut row = |job: &str, runs: bool, why: &str| {
            let runs = if runs { "yes" } else { "**skipped**" };
            out.push_str(&format!("| {job} | {runs} | {why} |\n"));
        };
        let unreached = "no changed file reaches what it tests";
        for (part, why) in &self.parts {
            row(
                &format!("tests ({part})"),
                why.is_some(),
                why.as_deref().unwrap_or(unreached),
            );
        }
        for part in &self.full_only {
            let why = if tier_is_full {
                "full tier"
            } else {
                "runs on the full tier only"
            };
            row(&format!("tests ({part})"), tier_is_full, why);
        }
        row(
            "e2e (Playwright, demo)",
            self.e2e.is_some(),
            self.e2e.as_deref().unwrap_or(unreached),
        );
        let (run, left): (Vec<_>, Vec<_>) = self.fuzz.iter().partition(|(_, why)| why.is_some());
        let why = run
            .first()
            .and_then(|(_, why)| why.as_deref())
            .unwrap_or(unreached);
        row(
            &format!("fuzz smoke, {} of {} projects", run.len(), self.fuzz.len()),
            !run.is_empty(),
            why,
        );
        if !left.is_empty() {
            let names: Vec<&str> = left.iter().map(|(f, _)| f.as_str()).collect();
            out.push_str(&format!(
                "\nFuzz projects **not run** ({}): {}\n",
                names.len(),
                names.join(", ")
            ));
        }
        out
    }
}

fn light_parts(repo: &Repo) -> impl Iterator<Item = &Part> {
    repo.parts.iter().filter(|p| !p.full_only)
}

fn full_only(repo: &Repo) -> Vec<String> {
    repo.parts
        .iter()
        .filter(|p| p.full_only)
        .map(|p| p.name.clone())
        .collect()
}

/// Whether `path` is `dir` or lies below it.
fn within(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// The package whose directory holds `path`.
fn owner<'a>(repo: &'a Repo, path: &str) -> Option<(&'a str, &'a Unit)> {
    repo.packages
        .iter()
        .filter(|(_, u)| within(path, &u.dir))
        .max_by_key(|(_, u)| u.dir.len())
        .map(|(name, unit)| (name.as_str(), unit))
}

/// Why a package is judged anew.
#[derive(Debug, Default)]
struct Reach<'a> {
    /// Why its library may differ: that reaches its tests, and the tests
    /// and fuzz targets of every package that builds it.
    library: BTreeMap<&'a str, String>,
    /// Why only its own tests may differ, by the file that brings it.
    tests: BTreeMap<&'a str, Vec<(&'a str, String)>>,
}

impl Reach<'_> {
    /// Why the library of `name`, or one that it builds, may differ.
    fn built(&self, name: &str, unit: &Unit) -> Reason {
        self.library.get(name).cloned().or_else(|| {
            unit.builds.iter().find_map(|d| {
                let why = self.library.get(d.as_str())?;
                Some(format!("{name} builds {d}: {why}"))
            })
        })
    }

    /// Why `part` may judge the tests of `name` otherwise than before.
    fn part(&self, part: &Part, name: &str, unit: &Unit) -> Reason {
        self.built(name, unit).or_else(|| {
            let (_, why) = self
                .tests
                .get(name)?
                .iter()
                .find(|(source, _)| part.runs(source, &unit.dir))?;
            Some(why.clone())
        })
    }
}

/// What the `changed` files reach, or the reason to run everything.
fn reach<'a>(repo: &'a Repo, changed: &'a BTreeSet<String>) -> Result<Reach<'a>, String> {
    let mut out = Reach::default();
    for path in changed {
        let why = || format!("`{path}` changed");
        match owner(repo, path) {
            Some((name, _)) if JUDGES.contains(&name) => {
                return Err(format!("`{path}` decides what CI runs"));
            }
            Some((name, unit)) if own_test(path, &unit.dir) => {
                out.tests.entry(name).or_default().push((path, why()));
            }
            Some((name, _)) => {
                out.library.entry(name).or_insert_with(why);
            }
            None if READ_AREAS.iter().any(|a| within(path, a))
                || (path.ends_with(".md") && !path.contains('/')) => {}
            None => return Err(format!("no rule covers `{path}`")),
        }
    }
    for (name, unit) in &repo.packages {
        for source in sources(repo, &unit.dir) {
            let own = own_test(source, &unit.dir);
            let tests = if own { Code::All } else { Code::TestModules };
            if !own && let Some(why) = read_by(repo, changed, unit, source, Code::Shipped) {
                out.library.entry(name).or_insert(why);
            }
            if let Some(why) = read_by(repo, changed, unit, source, tests) {
                out.tests.entry(name).or_default().push((source, why));
            }
        }
    }
    Ok(out)
}

/// The selection for the `changed` files.
pub(crate) fn select(repo: &Repo, changed: &BTreeSet<String>) -> Selection {
    if changed.is_empty() {
        return Selection::everything(repo, "the change names no file");
    }
    let reach = match reach(repo, changed) {
        Ok(r) => r,
        Err(why) => return Selection::everything(repo, &why),
    };
    let parts = light_parts(repo)
        .map(|part| {
            let why = repo
                .packages
                .iter()
                .filter(|(name, _)| part.has_package(name))
                .find_map(|(name, unit)| reach.part(part, name, unit));
            (part.name.clone(), why)
        })
        .collect();
    let e2e = changed
        .iter()
        .find(|c| within(c, PAGES) || within(c, SPECS))
        .map(|c| format!("`{c}` changed"))
        .or_else(|| {
            repo.specs.iter().find_map(|(spec, text)| {
                let reads = spec_reads(text, spec, &repo.tracked);
                let c = changed
                    .iter()
                    .find(|c| reads.iter().any(|r| within(c, r)))?;
                Some(format!("`{spec}` reads `{c}`"))
            })
        })
        // The cell runs as a binary, so the tests of its packages do not
        // count.
        .or_else(|| {
            repo.demo
                .iter()
                .find_map(|name| reach.built(name, repo.packages.get(name)?))
        });
    let fuzz = repo
        .fuzz
        .iter()
        .map(|(project, unit)| {
            let why = changed
                .iter()
                .find(|c| within(c, &unit.dir))
                .map(|c| format!("`{c}` changed"))
                // Its crate counts even when the targets do not build it.
                .or_else(|| {
                    let (name, _) = owner(repo, &unit.dir)?;
                    reach.library.get(name).cloned()
                })
                .or_else(|| reach.built(project, unit))
                .or_else(|| {
                    sources(repo, &unit.dir)
                        .find_map(|s| read_by(repo, changed, unit, s, Code::All))
                });
            (project.clone(), why)
        })
        .collect();
    Selection {
        parts,
        full_only: full_only(repo),
        e2e,
        fuzz,
    }
}

/// The tracked Rust sources below `dir`.
fn sources<'a>(repo: &'a Repo, dir: &'a str) -> impl Iterator<Item = &'a str> {
    repo.sources
        .keys()
        .map(String::as_str)
        .filter(move |s| within(s, dir))
}

/// Whether `path`, below the package directory `dir`, belongs to the
/// package's own tests: no other package builds it.
fn own_test(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .and_then(|r| r.trim_start_matches('/').split('/').next())
        .is_some_and(|top| OWN_TESTS.contains(&top))
}

/// Why the code of `source`, in the package or fuzz project `unit`, reads a
/// changed file. A `.rs` file that it names is followed, since `#[path]`
/// and `include!` compile it into the same crate.
fn read_by(
    repo: &Repo,
    changed: &BTreeSet<String>,
    unit: &Unit,
    source: &str,
    code: Code,
) -> Option<String> {
    let mut seen = BTreeSet::from([source.to_owned()]);
    let mut todo = vec![source.to_owned()];
    while let Some(file) = todo.pop() {
        let Some(text) = repo.sources.get(&file) else {
            continue;
        };
        // A test compiles every line of a file that it includes.
        let code = match code {
            Code::TestModules if file != source => Code::All,
            Code::Shipped | Code::TestModules | Code::All => code,
        };
        for read in reads(text, &file, &unit.dir, code) {
            // The other files of the package count without being read.
            let hit = changed
                .iter()
                .find(|c| within(c, &read) && (!within(c, &unit.dir) || own_test(c, &unit.dir)));
            if let Some(c) = hit {
                return Some(format!("`{file}` reads `{c}`"));
            }
            if repo.sources.contains_key(&read) && seen.insert(read.clone()) {
                todo.push(read);
            }
        }
    }
    None
}

/// Which code of a source counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    /// What a package that builds this one compiles too.
    Shipped,
    /// The modules under `#[cfg(test)]`.
    TestModules,
    /// All of it: a test file, a fuzz target, or a file that one includes.
    All,
}

/// Every path in the repository that a string literal of `text` may name.
/// The source is at `source` in the package at `dir`. A literal counts
/// from the directory of its file, from the package, from the directory
/// that holds the packages, and from the repository root, because the code
/// around it decides which one it means.
///
/// Two kinds of literal are often no path, so they need evidence in the
/// same file. A bare `..` is also what a traversal check looks for, and it
/// counts only where the file takes its own package directory. A word
/// without a `/` counts in the tests of a package, and in shipped code only
/// where the file handles paths or files. Elsewhere it declares a name and
/// reads nothing.
pub(crate) fn reads(text: &str, source: &str, dir: &str, code: Code) -> BTreeSet<String> {
    let parent = |p: &str| p.rsplit_once('/').map_or("", |(d, _)| d).to_owned();
    let bases = [parent(source), dir.to_owned(), parent(dir), String::new()];
    let lexemes = lex(text).lexemes;
    let own_dir = lexemes
        .windows(3)
        .any(|w| matches!(w, [a, b, c] if (a.s == "!" || a.s.starts_with("var")) && b.s == "(" && c.s == "CARGO_MANIFEST_DIR"));
    let files = own_dir
        || code != Code::Shipped
        || lexemes
            .iter()
            .any(|l| l.kind == LexKind::Ident && FILE_WORDS.contains(&l.s));
    let mut out = BTreeSet::new();
    for path in literals(&lexemes, code) {
        for (word, bare) in path_words(&path) {
            let up_only = word.split('/').all(|s| matches!(s, "" | "." | ".."));
            if (up_only && !own_dir) || (bare && !files) {
                continue;
            }
            for base in &bases {
                match resolve(base, word) {
                    Some(p) if p.is_empty() => {}
                    Some(p) if within(&p, BUILT_PAGES) => {
                        out.insert(PAGES.to_owned());
                    }
                    Some(p) => {
                        out.insert(p);
                    }
                    None => {}
                }
            }
        }
    }
    out
}

/// The string literals of `code`. Literals that `.join("a").join("b")`
/// chains are one path.
fn literals(lexemes: &[Lexeme<'_>], code: Code) -> Vec<String> {
    let tests = test_modules(lexemes);
    let plain = |s: &str| !s.is_empty() && !s.contains(['{', '*', ' ', '\\']);
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(l) = lexemes.get(i) {
        let at = i;
        i = i.saturating_add(1);
        if l.kind != LexKind::Str {
            continue;
        }
        let mut path = l.s.to_owned();
        while plain(&path)
            && let Some([a, b, c, d, next]) = lexemes.get(i..i.saturating_add(5))
            && [a.s, b.s, c.s, d.s] == [")", ".", "join", "("]
            && next.kind == LexKind::Str
            && plain(next.s)
        {
            path = format!("{path}/{}", next.s);
            i = i.saturating_add(5);
        }
        let in_test = tests.iter().any(|t| t.contains(&at));
        let counts = match code {
            Code::Shipped => !in_test,
            Code::TestModules => in_test,
            Code::All => true,
        };
        if counts {
            out.push(path);
        }
    }
    out
}

/// The lexemes of each `#[cfg(test)] mod name { ... }`.
fn test_modules(lexemes: &[Lexeme<'_>]) -> Vec<Range<usize>> {
    const HEAD: [&str; 8] = ["#", "[", "cfg", "(", "test", ")", "]", "mod"];
    let mut out: Vec<Range<usize>> = Vec::new();
    for (start, window) in lexemes.windows(10).enumerate() {
        let (head, tail) = window.split_at(HEAD.len());
        if !head.iter().map(|l| l.s).eq(HEAD) || tail.get(1).is_none_or(|l| l.s != "{") {
            continue;
        }
        let mut depth = 0usize;
        let mut end = lexemes.len();
        for (i, l) in lexemes.iter().enumerate().skip(start) {
            match (l.kind, l.s) {
                (LexKind::Punct, "{") => depth = depth.saturating_add(1),
                (LexKind::Punct, "}") if depth <= 1 => {
                    end = i;
                    break;
                }
                (LexKind::Punct, "}") => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        out.push(start..end);
    }
    out
}

/// Every tracked path that a string literal of the TypeScript file `source`
/// names. `join(ROOT, 'a', 'b', name)` names `a/b`: literals next to each
/// other are joined for as long as the path exists. A literal counts from
/// the directory of its file, from `e2e/` and from the repository root.
pub(crate) fn spec_reads(text: &str, source: &str, tracked: &BTreeSet<String>) -> BTreeSet<String> {
    let parent = source.rsplit_once('/').map_or("", |(d, _)| d);
    let known = |word: &str| -> Option<String> {
        [parent, SPECS, ""].iter().find_map(|base| {
            let path = resolve(base, word).filter(|p| !p.is_empty())?;
            exists(tracked, &path).then_some(path)
        })
    };
    let toks = lex_ts(text).toks;
    let mut out = BTreeSet::new();
    let mut i = 0usize;
    while let Some(t) = toks.get(i) {
        i = i.saturating_add(1);
        if t.kind != TsKind::Str {
            continue;
        }
        // Each word of a text, such as one chunk of a template.
        out.extend(path_words(t.s).filter_map(|(w, _)| known(w)));
        let mut path = t.s.to_owned();
        while let Some([comma, next]) = toks.get(i..i.saturating_add(2))
            && comma.s == ","
            && next.kind == TsKind::Str
            && let Some(longer) = known(&format!("{path}/{}", next.s))
        {
            // The longer path replaces its own directory.
            if let Some(shorter) = known(&path) {
                out.remove(&shorter);
            }
            out.insert(longer);
            path = format!("{path}/{}", next.s);
            i = i.saturating_add(2);
        }
    }
    out.retain(|p| !p.split('/').all(|s| s == SPECS));
    out
}

/// Whether `path` is a tracked file or a directory that holds one.
fn exists(tracked: &BTreeSet<String>, path: &str) -> bool {
    let below = format!("{path}/");
    tracked.contains(path)
        || tracked
            .range(below.clone()..)
            .next()
            .is_some_and(|p| p.starts_with(&below))
}

/// The words of a string literal that may be paths. A literal that is one
/// word counts whole, as in `join("crates")`. A word of a longer text
/// counts when it holds a `/`. Each comes with whether it holds none.
fn path_words(literal: &str) -> impl Iterator<Item = (&str, bool)> {
    let path_char = |c: char| c.is_ascii_alphanumeric() || "._-/{}*".contains(c);
    let whole = literal.chars().all(path_char);
    literal
        .split(move |c: char| !path_char(c))
        .filter(move |w| whole || w.contains('/'))
        .filter_map(|w| Some((fixed_prefix(w)?, !w.contains('/'))))
}

/// The part of a path before its first `{placeholder}` or `*`, cut back to
/// a whole directory. A placeholder at the start stands for a base.
fn fixed_prefix(word: &str) -> Option<&str> {
    let word = match word.strip_prefix('{') {
        Some(rest) => rest.split_once('}')?.1,
        None => word,
    };
    let fixed = match word.find(['{', '}', '*']) {
        Some(i) => word.get(..i)?.rsplit_once('/')?.0,
        None => word,
    };
    let fixed = fixed.trim_start_matches('/').trim_end_matches('/');
    (!fixed.is_empty()).then_some(fixed)
}

/// `path` from `base`, without `.` and `..`. None when it leaves the
/// repository.
fn resolve(base: &str, path: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for seg in base.split('/').chain(path.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            s => out.push(s),
        }
    }
    Some(out.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKFLOW: &str = "\
on:
  push:
env:
  PART: not-a-job
jobs:
  lint:
    env:
      TEST_PACKAGES: -p ignored
  test-app:
    if: contains(fromJSON(needs.deps-check.outputs.parts), 'app')
    env:
      # A comment: with a colon.
      PART: app
      TEST_PACKAGES: >-
        -p app-tests --lib
        --test a_*
        ; -p app-tests --doc
    steps: &s
      - name: x
        env:
          PART: nested
  test-slow:
    if: needs.deps-check.outputs.tier == 'full'
    env:
      PART: slow
      TEST_PACKAGES: -p app-tests --test slow
  test-rest:
    if: contains(fromJSON(needs.deps-check.outputs.parts), 'rest')
    env:
      PART: rest
      TEST_PACKAGES: --workspace --exclude app-tests
";

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    /// `base` <- `app` <- `app-tests`, and `lone` beside them.
    fn repo(sources: &[(&str, &str)]) -> Repo {
        let unit = |dir: &str, builds: &[&str]| Unit {
            dir: dir.to_owned(),
            builds: set(builds),
        };
        let packages = [
            ("app", unit("crates/app", &["base"])),
            ("app-tests", unit("crates/app-tests", &["app", "base"])),
            ("base", unit("crates/base", &[])),
            ("deps-check", unit("tools/deps-check", &[])),
            ("lone", unit("crates/lone", &[])),
        ];
        let fuzz = [
            ("app", unit("crates/app/fuzz", &["app", "base"])),
            ("lone", unit("crates/lone/fuzz", &["lone"])),
        ];
        let own = |(k, v): (&str, Unit)| (k.to_owned(), v);
        Repo {
            packages: packages.into_iter().map(own).collect(),
            fuzz: fuzz.into_iter().map(own).collect(),
            sources: sources
                .iter()
                .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
                .collect(),
            parts: parse_parts(WORKFLOW).unwrap(),
            demo: set(&["app"]),
            ..Repo::default()
        }
    }

    /// What runs for a change: the parts, `e2e`, and `fuzz:<project>`.
    fn runs(repo: &Repo, changed: &[&str]) -> Vec<String> {
        let s = select(repo, &set(changed));
        let mut out: Vec<String> = s
            .parts
            .iter()
            .filter(|(_, why)| why.is_some())
            .map(|(p, _)| p.clone())
            .collect();
        out.extend(s.e2e.is_some().then(|| "e2e".to_owned()));
        out.extend(s.fuzz_projects().iter().map(|f| format!("fuzz:{f}")));
        out
    }

    const ALL: [&str; 5] = ["app", "rest", "e2e", "fuzz:app", "fuzz:lone"];

    #[test]
    fn parts_come_from_the_jobs_that_set_part() {
        let parts = parse_parts(WORKFLOW).unwrap();
        let names: Vec<(&str, bool)> = parts
            .iter()
            .map(|p| (p.name.as_str(), p.full_only))
            .collect();
        assert_eq!(names, [("app", false), ("slow", true), ("rest", false)]);
        assert_eq!(parts[0].packages, Packages::Named(set(&["app-tests"])));
        assert_eq!(parts[0].binaries, set(&["a_*"]));
        assert_eq!(parts[2].packages, Packages::AllExcept(set(&["app-tests"])));
    }

    #[test]
    fn a_part_that_the_selection_cannot_place_is_refused() {
        for (from, to, want) in [
            (
                "outputs.parts), 'app')",
                "outputs.parts), 'ap')",
                "condition",
            ),
            (
                "    if: needs.deps-check.outputs.tier == 'full'\n",
                "",
                "condition",
            ),
            ("PART: rest", "PART: app", "condition"),
            (
                "      TEST_PACKAGES: -p app-tests --test slow\n",
                "",
                "TEST_PACKAGES",
            ),
            ("--workspace --exclude app-tests", "--lib", "neither"),
            (
                "--workspace --exclude app-tests",
                "--exclude app-tests",
                "neither",
            ),
            (
                "--workspace --exclude app-tests",
                "--workspace -p x",
                "neither",
            ),
            ("-p app-tests --test slow", "-p", "without a value"),
        ] {
            assert!(WORKFLOW.contains(from), "{from}");
            let e = parse_parts(&WORKFLOW.replacen(from, to, 1)).unwrap_err();
            assert!(e.contains(want), "{from}: {e}");
        }
        assert!(parse_parts("").is_err());
        assert!(parse_parts("jobs:\n  a:\n    env:\n").is_err());
    }

    #[test]
    fn a_library_reaches_every_package_that_builds_it() {
        let r = repo(&[]);
        assert_eq!(
            runs(&r, &["crates/base/src/lib.rs"]),
            ["app", "rest", "e2e", "fuzz:app"]
        );
        assert_eq!(runs(&r, &["crates/lone/Cargo.toml"]), ["rest", "fuzz:lone"]);
        assert_eq!(runs(&r, &["crates/app-tests/src/lib.rs"]), ["app"]);
    }

    #[test]
    fn a_test_file_reaches_the_parts_that_run_it_only() {
        let r = repo(&[]);
        assert_eq!(runs(&r, &["crates/app-tests/tests/a_one.rs"]), ["app"]);
        assert!(runs(&r, &["crates/app-tests/tests/slow.rs"]).is_empty());
        // Any binary may include a file that is no binary.
        assert_eq!(runs(&r, &["crates/app-tests/tests/common/mod.rs"]), ["app"]);
        assert_eq!(runs(&r, &["crates/base/tests/x.rs"]), ["rest"]);
        assert_eq!(
            runs(&r, &["crates/lone/fuzz/fuzz_targets/x.rs"]),
            ["rest", "fuzz:lone"]
        );
    }

    #[test]
    fn what_no_rule_covers_selects_everything() {
        let r = repo(&[]);
        for path in [
            "Cargo.lock",
            "Cargo.toml",
            "rust-toolchain.toml",
            "clippy.toml",
            ".github/workflows/ci.yml",
            ".gitattributes",
            "ci/known-red.txt",
            "deps/allowlist.txt",
            "tools/fuzz-all.sh",
            "tools/demo/run.sh",
            "tools/deps-check/src/select.rs",
            "tools/deps-check/tests/x.rs",
            "crates/new/src/lib.rs",
            "specs/README.md",
        ] {
            assert_eq!(runs(&r, &["docs/a.md", path]), ALL, "{path}");
        }
        assert_eq!(runs(&r, &[]), ALL, "an empty change is a failed diff");
    }

    #[test]
    fn prose_and_pages_reach_the_sources_that_name_them() {
        let none: [&str; 0] = [];
        let bare = repo(&[]);
        assert_eq!(runs(&bare, &["SPEC/a/b.md", "README.md"]), none);
        assert_eq!(runs(&bare, &["web/src/x.ts"]), ["e2e"]);
        let r = repo(&[
            ("crates/lone/tests/s.rs", r#"f(&["..", "SPEC", name])"#),
            (
                "crates/base/src/lib.rs",
                r#"const T: &str = include_str!("../../../legal/a.md");"#,
            ),
        ]);
        assert_eq!(runs(&r, &["SPEC/a/b.md"]), ["rest"]);
        assert_eq!(
            runs(&r, &["legal/a.md"]),
            ["app", "rest", "e2e", "fuzz:app"],
            "a read of the library reaches its dependents"
        );
        assert_eq!(runs(&r, &["legal/b.md"]), none);
    }

    #[test]
    fn a_read_in_a_test_module_stays_in_its_package() {
        let src = r##"
            pub fn f() {}
            #[cfg(test)]
            mod tests { fn t() { read("../../SPEC/a.md"); } }
            pub const L: &str = include_str!("../../../legal/a.md");
        "##;
        let r = repo(&[("crates/base/src/lib.rs", src)]);
        assert_eq!(runs(&r, &["SPEC/a.md"]), ["rest"]);
        assert_eq!(
            runs(&r, &["legal/a.md"]),
            ["app", "rest", "e2e", "fuzz:app"]
        );
    }

    #[test]
    fn an_included_source_of_another_package_is_followed() {
        let r = repo(&[
            (
                "crates/app-tests/tests/a_one.rs",
                r#"#[path = "../../lone/tests/common/mod.rs"] mod common;"#,
            ),
            (
                "crates/lone/tests/common/mod.rs",
                r#"fn f() { read("../../corpus/v1") }"#,
            ),
        ]);
        assert_eq!(
            runs(&r, &["crates/lone/tests/common/mod.rs"]),
            ["app", "rest"]
        );
        assert_eq!(runs(&r, &["corpus/v1/x.json"]), ["app", "rest"]);
    }

    fn read_in(text: &str, code: Code) -> Vec<String> {
        reads(text, "crates/app/src/a/b.rs", "crates/app", code)
            .into_iter()
            .collect()
    }

    #[test]
    fn a_fuzz_target_that_reads_a_file_runs_for_it() {
        let target = (
            "crates/lone/fuzz/fuzz_targets/x.rs",
            r#"f("../../../../corpus/v1")"#,
        );
        assert_eq!(
            runs(&repo(&[target]), &["corpus/v1/x.json"]),
            ["rest", "fuzz:lone"]
        );
    }

    /// The browser specs read files that cargo knows nothing about.
    #[test]
    fn a_file_that_a_browser_spec_reads_selects_the_browser_tests() {
        let mut r = repo(&[]);
        r.specs.insert(
            "e2e/site/screens.spec.ts".to_owned(),
            "// see docs/a.md\nread(join(REPO, 'design', 'prototypes', `${name}.html`));\n\
             read(join(WEB, '..', '..', 'crates', 'lone', 'src', 'lib.rs'));"
                .to_owned(),
        );
        r.tracked = set(&[
            "design/prototypes/a.html",
            "design/tokens.css",
            "crates/lone/src/lib.rs",
            "crates/lone/src/b.rs",
        ]);
        assert_eq!(runs(&r, &["design/prototypes/a.html"]), ["e2e"]);
        assert!(runs(&r, &["design/tokens.css"]).is_empty());
        assert!(
            runs(&r, &["docs/a.md"]).is_empty(),
            "a comment reads nothing"
        );
        assert!(runs(&r, &["crates/lone/src/lib.rs"]).contains(&"e2e".to_owned()));
        assert!(!runs(&r, &["crates/lone/src/b.rs"]).contains(&"e2e".to_owned()));
    }

    /// A list of directory names reads nothing by itself.
    #[test]
    fn a_directory_declaration_is_no_read() {
        let list = r#"const A: [&str; 2] = ["SPEC", "docs"]; s.contains("CARGO_MANIFEST_DIR")"#;
        assert!(read_in(list, Code::Shipped).is_empty());
        let read = r#"const A: [&str; 3] = [env!("CARGO_MANIFEST_DIR"), "../..", "SPEC"];"#;
        assert!(read_in(read, Code::Shipped).contains(&"SPEC".to_owned()));
    }

    #[test]
    fn literals_resolve_from_each_base() {
        let from = |t: &str| read_in(t, Code::Shipped);
        assert!(from(r#"f("a/../../../../../web/dist/x.js")"#).contains(&"web".to_owned()));
        assert!(
            from(r#"concat!(env!("CARGO_MANIFEST_DIR"), "/../../SPEC/x.md")"#)
                .contains(&"SPEC/x.md".to_owned())
        );
        assert!(from(r#"format!("{root}/docs/{name}.md")"#).contains(&"docs".to_owned()));
        assert!(from(r#"f("crates/*/tests/x")"#).contains(&"crates".to_owned()));
        assert!(from("// see \"docs/a.md\"").is_empty());
        assert!(from(r#"f("see docs/a.md, please")"#).contains(&"docs/a.md".to_owned()));
        // Joined names are one path, and an unknown name ends it.
        let joined = from(r#"Path::new(r).join("crates").join("lone")"#);
        assert!(
            joined.contains(&"crates/lone".to_owned()) && !joined.contains(&"crates".to_owned())
        );
        assert!(from(r#"Path::new(r).join("crates").join(n)"#).contains(&"crates".to_owned()));
    }

    #[test]
    fn words_that_may_be_no_path_need_evidence() {
        let crates = "crates".to_owned();
        assert!(read_in(r#"s == "web""#, Code::Shipped).is_empty());
        assert!(read_in(r#"Path::new(r).join("web")"#, Code::Shipped).contains(&"web".to_owned()));
        assert!(!read_in(r#"s.contains("..")"#, Code::Shipped).contains(&crates));
        let up = r#"Path::new(env!("CARGO_MANIFEST_DIR")).join("..")"#;
        assert!(read_in(up, Code::Shipped).contains(&crates));
        // Test code needs none for a bare word.
        let own = reads(
            r#"f("web")"#,
            "crates/app/tests/t.rs",
            "crates/app",
            Code::All,
        );
        assert!(own.contains("web"));
    }

    #[test]
    fn patterns_match_as_cargo_does() {
        assert!(matches("i86_*", "i86_x") && matches("a*b*c", "a_b_c") && matches("*", ""));
        assert!(!matches("i86_*", "i8") && !matches("ab*ba", "aba") && !matches("a", "ab"));
    }

    #[test]
    fn script_packages_are_the_p_words_of_cargo_build() {
        let got = script_packages(
            "# cargo build -p no\n(cd x && cargo build --locked -p a --bin b -p c)\ncargo test -p d\n",
        );
        assert_eq!(got, set(&["a", "c"]));
        assert!(script_packages("").is_empty());
    }

    /// TH-26: everything means every project, in shards `0/N` to `N-1/N`.
    #[test]
    fn th_26_everything_leaves_nothing_out() {
        let mut r = repo(&[]);
        for i in 0..70 {
            r.fuzz.insert(format!("p{i}"), Unit::default());
        }
        let out = Selection::everything(&r, "why").outputs();
        assert_eq!(
            out,
            "parts=[\"app\",\"rest\"]\ne2e=true\nfuzz_shards=[\"0/4\",\"1/4\",\"2/4\",\"3/4\"]\n\
             fuzz_projects=all\nfuzz_label=72 of 72 projects\n"
        );
    }

    #[test]
    fn outputs_name_the_selected_projects_only() {
        let r = repo(&[]);
        let some = select(&r, &set(&["crates/lone/src/lib.rs"])).outputs();
        assert!(some.contains("parts=[\"rest\"]\ne2e=false\nfuzz_shards=[\"0/1\"]\n"));
        assert!(some.contains("fuzz_projects=lone\nfuzz_label=1 of 2 projects\n"));
        let none = select(&r, &set(&["docs/a.md"])).outputs();
        assert!(none.contains("parts=[]\ne2e=false\nfuzz_shards=[]\nfuzz_projects=\n"));
    }

    /// A part that does not run is reported as skipped, with the reason.
    #[test]
    fn the_report_says_what_was_skipped_and_why() {
        let r = repo(&[]);
        let s = select(&r, &set(&["crates/lone/src/lib.rs"]));
        let light = s.summary(false);
        for row in [
            "| tests (app) | **skipped** | no changed file reaches what it tests |",
            "| tests (rest) | yes | `crates/lone/src/lib.rs` changed |",
            "| tests (slow) | **skipped** | runs on the full tier only |",
            "Fuzz projects **not run** (1): app",
        ] {
            assert!(light.contains(row), "{row}\n{light}");
        }
        let full = Selection::everything(&r, "the full tier").summary(true);
        assert!(
            !full.contains("skipped") && !full.contains("not run"),
            "{full}"
        );
    }
}

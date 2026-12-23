# ADR-003: Build and test tools

Status: Accepted by Daniel on 2026-10-09. Versions and resolved trees are recorded at first use.

## Context

Daniel allowlisted three build and test tools. None of them ships in runtime artifacts.

## Decision

| Tool | Use | Scope |
| --- | --- | --- |
| TypeScript compiler (tsc) | Type-checking and compiling the in-house frontend | Build time only |
| libFuzzer, driven through cargo-fuzz | Coverage-guided fuzzing of every in-house parser | Test time only |
| Playwright | End-to-end tests per role | Test time only |

## Rules

- Build and test tools never appear in runtime artifacts. The release SBOM distinguishes build-time and runtime components.
- Browser binaries used for end-to-end tests are pinned and fetched through a controlled CI step.
- Each tool records its approved version and resolved dependency tree in this ADR.

## Record

| Tool | Approved version | Pinned by | Recorded |
| --- | --- | --- | --- |
| cargo-fuzz | 0.13.2, crate SHA-256 `5acfd01930e49823e58c30dd8012d3338a620377d7c7d4cc140ca4b2169400e2` | `cargo install cargo-fuzz --version 0.13.2 --locked` in CI, which builds it from its published lockfile | 2026-10-24 |
| libfuzzer-sys | 0.4.13, crate SHA-256 `a9fd2f41a1cba099f79a0b6b6c35656cf7c03351a7bae8ff0f28f25270f929d2`. Resolved features: `default`, `link_libfuzzer` | `libfuzzer-sys = "=0.4.13"` in each fuzz project manifest (`crates/*/fuzz/Cargo.toml`, `tools/*/fuzz/Cargo.toml`), plus that project's committed `Cargo.lock` | 2026-10-24 |
| Nightly toolchain for fuzzing | `nightly-2026-10-24`, rustc 1.101.0-nightly (48f4b0553 2026-10-23) | `FUZZ_TOOLCHAIN` in `tools/fuzz-all.sh`, which CI installs through rustup | 2026-10-24 |
| TypeScript compiler (tsc) | `typescript` 6.0.3, integrity `sha512-y2TvuxSZPDyQakkFRPZHKFm+KKVqIisdg9/CZwm9ftvKXLP8NRWj38/ODjNbr43SsoXqNuAisEf1GdCxqWcdBw==`. No dependencies | `web/package.json` and `e2e/package.json` at the exact version, their lockfiles and `deps/npm-allowlist.txt` | 2026-10-29 |
| Playwright | `@playwright/test` 1.64.1, with `playwright` 1.64.1 and `playwright-core` 1.64.1. No package has an install script | `e2e/package.json` at the exact version, `e2e/package-lock.json` and `deps/npm-allowlist.txt` | 2026-10-29 |

libFuzzer resolved tree. The test and build rows were recorded 2026-10-24 for x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu. They are the same in every fuzz project and on both platforms. The platform row, added 2026-10-25, covers every other target.

| Role | Crates |
| --- | --- |
| Test, linked into fuzz binaries only | `libfuzzer-sys 0.4.13`, `arbitrary 1.5.0` |
| Build script of libfuzzer-sys, test time only | `cc 1.10.0`, `find-msvc-tools 0.1.15`, `jobserver 0.1.35`, `libc 0.2.191`, `shlex 2.0.1` |
| Platform, never built for x86_64 or aarch64 Linux | `getrandom 0.4.3`, `cfg-if 1.0.5`, `r-efi 6.0.0`, through jobserver on Windows (see the ADR-001 platform note) |

Record notes:

- Fuzz projects live at `crates/<crate>/fuzz/` and `tools/<tool>/fuzz/`. Each is its own workspace, with a `[workspace]` table and a committed lockfile, so libFuzzer never enters a runtime build graph. `tools/deps-check/fuzz` fuzzes deps-check's own parsers.
- `tools/fuzz-all.sh` proves before each fuzz build that the project's lockfile is current (`cargo metadata --locked`), and after the runs that the lockfile is unchanged. cargo-fuzz itself has no `--locked` option.
- `deps/allowlist.txt` lists libfuzzer-sys and arbitrary with role `test`. `tools/deps-check` fails CI if either one becomes reachable from a build or runtime path.
- Daniel accepted the platform-row crates `getrandom 0.4.3`, `cfg-if 1.0.5` and `r-efi 6.0.0` on 2026-10-25 (M1 decision D5).
- cargo-fuzz's own dependencies come from its published lockfile and run only on the CI runner. They never appear in a repository lockfile, so deps-check does not see them. The tree below is recorded instead.

cargo-fuzz 0.13.2 resolved tree, recorded 2026-10-25 from the `Cargo.lock` published in the crate. It holds 101 packages, including cargo-fuzz itself. `cargo tree --locked -e normal,build` gives the same split for x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu.

| Part | Crates |
| --- | --- |
| Built by `cargo install` on Linux, 55 crates | `anstream 1.0.0`, `anstyle 1.0.14`, `anstyle-parse 1.0.0`, `anstyle-query 1.1.5`, `anyhow 1.0.102`, `bitflags 2.11.1`, `camino 1.2.2`, `cargo-platform 0.3.3`, `cargo_metadata 0.23.1`, `cfg-if 1.0.4`, `clap 4.6.1`, `clap_builder 4.6.0`, `clap_derive 4.6.1`, `clap_lex 1.1.0`, `colorchoice 1.0.5`, `crossbeam-deque 0.8.6`, `crossbeam-epoch 0.9.18`, `crossbeam-utils 0.8.21`, `current_platform 0.2.0`, `either 1.16.0`, `fastrand 2.4.1`, `getrandom 0.4.2`, `heck 0.5.0`, `is_terminal_polyfill 1.70.2`, `itoa 1.0.18`, `libc 0.2.186`, `linux-raw-sys 0.12.1`, `memchr 2.8.0`, `num_cpus 1.17.0`, `once_cell 1.21.4`, `proc-macro2 1.0.106`, `quote 1.0.45`, `rayon 1.12.0`, `rayon-core 1.13.0`, `rustc_version 0.4.1`, `rustix 1.1.4`, `semver 1.0.28`, `serde 1.0.228`, `serde_core 1.0.228`, `serde_derive 1.0.228`, `serde_json 1.0.150`, `serde_spanned 1.1.1`, `strsim 0.11.1`, `syn 2.0.117`, `tempfile 3.27.0`, `thiserror 2.0.18`, `thiserror-impl 2.0.18`, `toml 1.1.2+spec-1.1.0`, `toml_datetime 1.1.1+spec-1.1.0`, `toml_parser 1.1.2+spec-1.1.0`, `toml_writer 1.1.1+spec-1.1.0`, `unicode-ident 1.0.24`, `utf8parse 0.2.2`, `winnow 1.0.3`, `zmij 1.0.21` |
| In the lockfile only, 45 crates: dev-dependencies of cargo-fuzz, and crates for other targets or for features it does not enable | `aho-corasick 1.1.4`, `anstyle-wincon 3.0.11`, `assert_cmd 2.2.2`, `autocfg 1.5.1`, `bstr 1.12.1`, `difflib 0.4.0`, `equivalent 1.0.2`, `errno 0.3.14`, `float-cmp 0.10.0`, `foldhash 0.1.5`, `hashbrown 0.15.5`, `hashbrown 0.17.1`, `hermit-abi 0.5.2`, `id-arena 2.3.0`, `indexmap 2.14.0`, `leb128fmt 0.1.0`, `log 0.4.29`, `normalize-line-endings 0.3.0`, `num-traits 0.2.19`, `once_cell_polyfill 1.70.2`, `predicates 3.1.4`, `predicates-core 1.0.10`, `predicates-tree 1.0.13`, `prettyplease 0.2.37`, `r-efi 6.0.0`, `regex 1.12.3`, `regex-automata 0.4.14`, `regex-syntax 0.8.10`, `termtree 0.5.1`, `unicode-xid 0.2.6`, `wait-timeout 0.2.1`, `wasip2 1.0.3+wasi-0.2.9`, `wasip3 0.4.0+wasi-0.3.0-rc-2026-01-06`, `wasm-encoder 0.244.0`, `wasm-metadata 0.244.0`, `wasmparser 0.244.0`, `windows-link 0.2.1`, `windows-sys 0.61.2`, `wit-bindgen 0.51.0`, `wit-bindgen 0.57.1`, `wit-bindgen-core 0.51.0`, `wit-bindgen-rust 0.51.0`, `wit-bindgen-rust-macro 0.51.0`, `wit-component 0.244.0`, `wit-parser 0.244.0` |

Fuzzing nightly updates, decided by Daniel on 2026-10-25 (M1 decision D7):

- `FUZZ_TOOLCHAIN` in `tools/fuzz-all.sh` moves to a newer nightly once a month, or earlier when a fuzz build breaks.
- Each move adds a line to the table below. The nightly row in the record table above always names the current pin.

| Date | Nightly | rustc | Reason |
| --- | --- | --- | --- |
| 2026-10-24 | `nightly-2026-10-24` | 1.101.0-nightly (48f4b0553 2026-10-23) | First pin, M1 |

## Amendment of 2026-10-28: Node.js and npm as build and test hosts (Q39 A)

Status: Accepted 2026-10-28 (Daniel Thompson-Yvetot).

### Context

tsc and Playwright run on Node.js, and Playwright installs through npm. The Decision above allowlists tsc, libFuzzer and Playwright only. A record line alone does not cover a new tool (M3 design, `docs/handoff/m3-design.md`, section 2.5). Daniel answered Q39 with A on 2026-10-28 (design section 21.0). That answer also settles M4 Q7. W3c does not start before Daniel accepts this section (design section 18). He accepted it on 2026-10-28.

### Decision

| Tool | Use | Scope |
| --- | --- | --- |
| Node.js | Host process for tsc and Playwright | Build and test time only. Never ships |
| npm, the version bundled with the pinned Node.js | Installs tsc and Playwright from committed lockfiles | Build and test time only. Never ships |

### Rules

- No release artifact, image or self-hosted package contains Node.js, npm, `node_modules`, tsc or Playwright. The frontend that ships is the JavaScript tsc emits from in-house TypeScript, plus in-house assets. The release SBOM lists Node.js and npm as build-time components.
- Node.js never runs on a cell, vault, control-plane, witness or edge host.
- One exact Node.js version is pinned, written as a full `major.minor.patch` version. Ranges, `latest` and LTS aliases are refused.
- CI obtains Node.js as a release archive checked against a SHA-256 recorded here for each CI platform. A CI step fails when `node --version` or `npm --version` differs from the record.
- npm projects exist only in `web/` and `e2e/`. Each has a committed `package.json` and `package-lock.json`.
- The direct npm packages are the TypeScript compiler (`typescript`) and Playwright's test runner (`@playwright/test`). No framework and no other direct package is added without an amendment here. Their transitive packages are part of this allowlist and recorded below.
- Installs use `npm ci --ignore-scripts` only. `npm install`, `npm update` and `npx` fetching an unlisted package are refused in CI.
- With `--ignore-scripts`, no package lifecycle script runs. That also keeps native add-on builds, and the Python that node-gyp needs, out of the build.
- Playwright browsers are fetched by the controlled CI step that the Rules above require, never during `npm ci`. Their versions and SHA-256 digests are recorded at first use.
- `cargo test` never needs Node.js. Playwright runs in its own CI job, `e2e (Playwright)` (design section 14.8).
  - Exception, decided by Daniel on 2026-11-15: the CI part `devstack` compiles the auth pages with tsc before it runs `cargo test -p fstp-celltest --test slice_devstack`, since `fstp-devstack` serves the compiled pages. Run locally, that one test needs Node.js too. Every other `cargo test` still runs without Node.js.

### Lockfile gate

`tools/deps-check` gains an npm lockfile check (`src/npm.rs`, design section 2.2). It reads `web/package-lock.json` and `e2e/package-lock.json`.

- It accepts only the lockfile format version that the pinned npm writes. Record at first use. Unknown structure fails, as in the `Cargo.lock` reader.
- Every package has an exact version, a `resolved` URL on the public npm registry and an `integrity` value. Git, file, link and other tarball sources fail.
- Every package name, version and integrity value must match an allowlist entry tied to ADR-003. The file name and format are set when the gate lands. Any lockfile change fails until the allowlist and this record match.
- A package marked as having an install script fails unless its allowlist entry accepts it with a note. Its script still never runs.
- `package.json` must list only the direct packages named above.
- The gate's parser has the fuzz target `npm_lock_decode` in `tools/deps-check/fuzz` (design section 15).

### Record

| Tool | Approved version | Pinned by | Recorded |
| --- | --- | --- | --- |
| Node.js | 24.11.1. Archive SHA-256 from nodejs.org `SHASUMS256.txt`: `node-v24.11.1-linux-x64.tar.xz` `60e3b0a8500819514aca603487c254298cd776de0698d3cd08f11dba5b8289a8`, `node-v24.11.1-linux-arm64.tar.xz` `6b0863fb9f627bf4a6c5948dce1de4398174a2e05dbe717503d828e211ca01f0`, `node-v24.11.1-darwin-arm64.tar.xz` `064b017da9efd6b5d2bd0fadd56d3b8a50fcb369af3ccf91102c7a07a6cf4deb` (development hosts) | The CI step that fetches the archive and checks its SHA-256 (lane W4) | 2026-10-29 |
| npm | 11.6.2, bundled with Node.js 24.11.1. Lockfile format version 3 | The pinned Node.js archive | 2026-10-29 |
| `web/` npm tree | `typescript` 6.0.3 only | `web/package-lock.json` and the npm allowlist | 2026-10-29 |
| `e2e/` npm tree | `@playwright/test` 1.64.1, `playwright` 1.64.1, `playwright-core` 1.64.1, `typescript` 6.0.3 | `e2e/package-lock.json` and the npm allowlist | 2026-10-29 |
| Playwright browsers | Chrome Headless Shell 156.0.8078.4, the `chromium-headless-shell` revision 1248 of Playwright 1.64.1, for Linux x64 only: `https://cdn.playwright.dev/builds/cft/156.0.8078.4/linux64/chrome-headless-shell-linux64.zip`, SHA-256 `c3e50596aef52c58f8fda3c6b3411c33d34c88b177b3ed1c2243359fd3b8ba20`. No other browser is fetched in CI | The step "Fetch the pinned Chrome Headless Shell" of the `e2e-demo` job in `.github/workflows/ci.yml`, which checks the SHA-256 and unpacks the archive where Playwright looks for it (M3 exit audit section 7, item 26) | 2026-11-13 |
| SBOM generator | In-house, `deps-check sbom` (`tools/deps-check/src/sbom.rs`). CycloneDX 1.6 JSON through `fstp-json`, no third-party tool. Node.js and npm are listed as build-time components. `TODO(legal)`: whether the CRA implementing acts name a format (M9 design D5) | The `sbom` job in `.github/workflows/ci.yml`, which passes the Node.js and npm pins above | 2026-11-06 |

The tsc and Playwright rows in the record table above are filled at first use as before.

## CI tiers (Daniel, 2026-11-16)

### Context

The CI test job runs the workspace in parallel parts. With the authorisation matrices, every teeth test and every property at its full case count, one run took about three hours until 2026-11-19. The matrix parts now build optimised and fail fast (5073fa66), and full run 44513445737 took 51 minutes. Its direct matrix shards took at most 25 minutes each, the HTTP matrix shards 14, the MCP matrix shards 11 and the m-activate part 50. Most of the time is in a few heavy classes of test. A push or pull request needs a faster answer.

### Decision

The test job and the fuzz smoke run in one of two tiers. Every other CI job is the same in both.

- **Light**, on every push and pull request, and on a manual run without `full`. The `matrix-*` parts and the `m-activate` part stop at their first step. Every other part skips the teeth tests and the matrix layout self-checks, and caps every property at 32 cases. The fuzz smoke runs every fuzz target for 15 s.
- **Full**, on a manual run with the `full` input ticked (Actions, workflow "ci", "Run workflow"). Every part runs every test, and every property runs at its own case count. The fuzz smoke runs every fuzz target for 60 s. It takes about an hour (51 minutes in run 44513445737). Each matrix part has a timeout of about twice its measured time: 50 minutes for a direct shard, 30 for an HTTP shard and 25 for an MCP shard. The m-activate part keeps 120.

A milestone closes, and a release ships, only on a green full run. A green light run never closes a milestone or ships a release.

### Rules

- The light tier leaves out only the declared heavy classes. Two are whole parts: the authorisation matrices (the `matrix-*` parts) and the exhaustive M-ACTIVATE model checks of I-66 and I-67 (the `m-activate` part). Two are libtest skips in `LIGHT_SKIP`:
  - `_teeth_`, the teeth tests. A teeth test is a test whose function name holds `_teeth_`. Each plants a known bug and proves a check catches it.
  - `matrix::tests::q34_`, the three matrix layout self-checks of the fstp-api-testkit library: `q34_covering_matrix_keeps_every_op_principal_state_and_session`, `q34_direct_matrix_runs_the_full_policy_product` and `q34_full_product_groups_partition_the_cells`. They ran 240 s to 421 s each. The module path keeps `q34_http_matrix_runs_the_covering_array` out of the class.
- I-66 and I-67 are proved on every full run. The M-ACTIVATE checks ran 11 to 29 minutes a binary on CI (runs 43873124657 and 43853477946), so the light tier leaves them out (Daniel, 2026-11-16).
- The light skips go to libtest and to `test-gate` alike, as the job variable `LIGHT_SKIP`. So `test-gate` never calls a skipped teeth test missing or stale.
- The case cap is the variable `FSTP_PROP_MAX_CASES` of `fstp-prop`, set from the job variable `LIGHT_PROP_MAX_CASES`. It lowers a larger count and never raises a smaller one. `FSTP_PROP_CASES` would raise small counts too, so the light tier does not use it.
- A case count that a stated claim fixes is a floor that no variable lowers, so the light tier keeps it. The floors on 2026-11-16 are the two cross-implementation round trips of ADR-004 test vector plan item 4 (1 000 key pairs per run, through `fstp_prop::Config::min_cases`). The I-90 claim run keeps 1000 inputs each way through its own floor in `i90_claim_mldsa_differential.rs`.
- The full tier adds no skip and no cap to any part. An unknown tier fails the step.
- The fuzz smoke runs every fuzz target on both tiers (TH-26). The tiers differ only in the time per target: `FUZZ_FULL_SECONDS` (60) and `FUZZ_LIGHT_SECONDS` (15). The light tier may shorten the time and never drops a target. Four shards (`tools/fuzz-all.sh --shard I/4`) split the fuzz projects by index, and together they hold every project once.
- The other exhaustive model checks (tests named `*_m_*`) run on both tiers at the same size. Each must finish under its tripwire, so they have no smaller light setting.
- `teeth_m3_registry` checks both tiers. `ci_light_tier_skips_only_the_declared_heavy_classes` checks that the light skips hold only `LIGHT_HEAVY_CLASSES`, and that the light tier stops exactly the `matrix-*` parts and `m-activate`. `ci_full_tier_adds_no_skip_and_no_case_cap` checks that the full tier adds nothing. `ci_fuzz_smoke_runs_every_target_on_both_tiers` checks the fuzz times, that no `--crate` narrows the run, and that the shards hold every fuzz project exactly once. A new heavy class needs an amendment here and an entry in `LIGHT_HEAVY_CLASSES`.

### Runs before the tiers

CI run 43853477946 on `9acb87d1` ran before the tiers existed. It ran every part at full size, with every teeth test, every default case count and all three matrices. Only the MCP matrix failed, and it is an M4 criterion. So that run counts as a full run for the M3, M5, M6 and M9 closures recorded on 2026-11-16.

## Amendment of 2026-12-17: test selection on pull requests

Status: **Proposed**. Daniel has not agreed to it. It changes two rules of "CI tiers" above: a pull request may leave out test parts and fuzz targets, and a push to `batch/**` runs the full tier.

### Context

Every pull request runs the whole light tier, whatever it changes. Light run 50120572760 (2026-12-17) took 202 machine minutes. Its api-testkit part took 39 minutes and alone set the waiting time. The parts of the full tier showed a green check on that run, although they had stopped at their first step.

### Decision

- **Pull request.** The light tier runs the parts and fuzz projects that the change can reach. `deps-check select` decides.
- **Push to `batch/**`.** The full tier runs, with nothing left out. This is the run on the merged result before it reaches `main`.
- **Push to `main`, and a manual run without `full`.** The light tier runs whole, as before.
- **Manual run with `full`.** The full tier runs whole, as before. A milestone still closes, and a release still ships, only on a green full run.

The jobs fmt-clippy, deps-check, sbom and web run every time.

### Rules of the selection

- The unit is a whole test part, or a whole fuzz project. A selected part runs exactly the tests that it ran before.
- The change is the difference between the merge base with the base branch and the merge commit that GitHub builds for the pull request.
- A changed library selects its own tests and those of every package that builds it. The graph is the resolved graph of `cargo metadata`, with development and build dependencies. No list of packages is kept by hand.
- A changed file under the `tests/` of a package selects only the parts that run that package's tests. If the file is a test binary, only the part that runs the binary counts.
- A test may read a file that cargo does not know, such as a SPEC table. A string literal in a Rust source that names the file, or a directory above it, makes the package a reader of it. `#[path]` and `include!` are followed. A bare directory name in shipped code that handles no files declares a name and reads nothing.
- A file that no rule covers selects everything. This holds for `Cargo.lock`, the root `Cargo.toml`, the toolchain, the workflow, `ci/`, `deps/` and the scripts in `tools/`. A change to `deps-check` or `test-gate` also selects everything.
- If git or cargo cannot answer, or the workflow cannot be read, the deps-check job fails and no other job runs.
- The browser tests run when `web/`, `e2e/` or a package that the demo cell builds changes. They also run for each file that a browser spec names, such as the prototypes in `design/`. One spec reads the sources of several crates by a variable name, so every change in `crates/` runs them.
- Each part is a job of its own. GitHub shows a job that does not run as skipped, never as a green check. The summary of the run lists each job with the reason that it ran or did not.

### What a pull request no longer proves

| Not proved on the pull request | Proved instead |
| --- | --- |
| The tests of a part that the change does not reach | Push to `main` (light), push to `batch/**` (full) |
| The fuzz targets of a project that the change does not reach (TH-26) | Push to `main` (15 s each), push to `batch/**` (60 s each) |
| A test that reads a file through a path that no string literal names | The same |

The last row is the known gap. A path that a test takes from the environment, or builds from characters, is invisible to the selection. No such test was found on 2026-12-17.

As before, a light run does not prove the authorisation matrices, I-66 and I-67, the teeth tests, the matrix layout self-checks, or any property beyond 32 cases.

### The batch run

1. Create `batch/<name>` from `main` and merge the approved pull requests into it.
2. Push it. CI runs the full tier on the merged result.
3. When it is green, bring that same tree to `main`.

A full run costs about 635 machine minutes (estimate) and takes about an hour. Nothing enforces these steps. The ruleset of `main` requires no status check, so a pull request can still merge without a batch.

### Parts

The long parts are split by the measured time of each test binary, so no part sets the waiting time alone. Times are estimates from run 50120572760.

| Part | Before | After |
| --- | --- | --- |
| api-testkit | 39 min | api-canary 17, api-mcp 16, api-testkit 11 |
| domain-testkit | 27 min | domain-money 18, domain-testkit 12 |
| celltest | 23 min | celltest 18 |
| celltest-recovery | 6 min | celltest-recovery 10 |

The longest part falls from 39 to about 18 minutes. Each split builds its package once more, which adds about 7 machine minutes to a run.

### Estimates for five pull requests

The selection ran on the changed files of each pull request, against `main` at `ac2276f8`. The minutes are estimates: the measured seconds of run 50120572760, moved to the new parts, with the fuzz time shared equally among the projects. The run before this change is 202 minutes.

| Pull request | Test parts | Browser tests | Fuzz projects | Machine minutes |
| --- | --- | --- | --- | --- |
| #113 | 1 of 12: workspace | no | 0 of 72 | 19 |
| #114 | 12 of 12 | yes | 17 of 72 | 174 |
| #117 | 12 of 12 | yes | 32 of 72 | 183 |
| #120 | 12 of 12 | yes | 32 of 72 | 183 |
| #121 | 12 of 12 | yes | 32 of 72 | 183 |

Pull requests #117, #120 and #121 change `fstp-domain`, which nearly every package builds. For a change to such a core package, the waiting time falls from 39 to about 18 minutes. The machine time falls by only about 10 percent. #114 changes wording profiles that the testkits compile.

### Checks

- `teeth_m3_registry` proves that each test runs in exactly one part, now for the two testkits too. It also checks the condition of each part, and that its shards are complete.
- The tests of `deps-check` prove the rules above on a small model and on this repository. The fuzz target `ci_selection` covers the two new readers.
- `test-gate` judges only the parts that ran. A skipped job never calls it, so no test that was left out is reported as passed.
- A part may run several `cargo test` commands. `test-gate` judges each by its own output and exit status. A failed command passes only with exit status 101 and known-red failures that explain it, so a command that starts no test fails the part.
- `ci_each_sharded_part_selects_only_its_matrix_test` checks that no other test repeats in every shard.

### Open questions for Daniel

1. Does he accept that a pull request may leave out fuzz targets (TH-26) and test parts?
2. Should something enforce the full run before `main`? A GitHub merge queue could run it on the `merge_group` event. That needs a required check in the ruleset.
3. Should CI cache build output? Building takes an estimated 45 to 55 of the roughly 208 machine minutes of a whole light run. A cache would feed artifacts from one run into the next, which the supply chain rules (TH-15, H-10) do not allow today. This amendment adds no cache.

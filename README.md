<h1 align="center"><img src="docs/assets/first-run.svg" alt="skiptrace · Would this change run CI? The package filter misses the font read and two probes for missing files." width="900"></h1>

The package job reads `assets/menu.font`, but its CI filter watches only `src/**`. Skiptrace compares files a job actually opened with the changes that would trigger it.

[Download v0.3.0](https://github.com/thulite-ai/skiptrace/releases/tag/v0.3.0) · [crates.io](https://crates.io/crates/skiptrace) · Linux x86-64 and arm64

**New in 0.3.0** · [A file that is read under another name counts](CHANGELOG.md)

## First run

Run this in the [v0.3.0 source tree](https://github.com/thulite-ai/skiptrace/tree/v0.3.0) with Rust installed.

```sh
cargo run --release --locked --offline -- audit \
  --repo examples/quick-demo --manifest examples/quick-demo/manifest.txt \
  --observations examples/quick-demo/observations.jsonl \
  --rules examples/quick-demo/filters.yml \
  --explain --suggest --ghosts --html quick-audit.html
```

**Expected exit 1.** Open `quick-audit.html`. Adding the font covers the observed read. Two missing files remain uncovered if someone creates them later. This replay uses saved observations and needs no `strace`.

A clean audit covers the observed inputs for one revision and feature set. **Observations never authorize skipping a job.**

## Capture a Linux build

![skiptrace run catching missed Cargo.toml, Cargo.lock, and assets/banner.txt reads plus ENOENT ghost probes](docs/assets/terminal-skiptrace.png)

Run a real build command once under `skiptrace run` with `--explain --suggest --ghosts --html`. On the checked-in `examples/rust-paths/` crate, the `check` job watches only `src/**`, so the filter misses changes to `Cargo.toml`, `Cargo.lock`, and `assets/banner.txt` (embedded via `include_str!`) and exposes uncovered `ENOENT` probes like `.cargo/config.toml` and `build.rs`:

![skiptrace offline HTML path-filter audit report](docs/assets/skiptrace-audit.png)

<details>
<summary>Capture command and sample output</summary>

```console
$ skiptrace run --repo examples/rust-paths \
    --manifest examples/rust-paths/manifest.txt \
    --job check --rules examples/rust-paths/filters.yml \
    --explain --suggest --ghosts --html audit.html \
    -- cargo check --offline --locked --target-dir /tmp/rust-paths-target
MISS: job check opened Cargo.lock, but changing Cargo.lock does not select check (revision b100a47364b58542603bece05fa1a51ebc4130b5, features [])
  reason: no rule matched for job check
MISS: job check opened Cargo.toml, but changing Cargo.toml does not select check (revision b100a47364b58542603bece05fa1a51ebc4130b5, features [])
  reason: no rule matched for job check
MISS: job check opened assets/banner.txt, but changing assets/banner.txt does not select check (revision b100a47364b58542603bece05fa1a51ebc4130b5, features [])
  reason: no rule matched for job check
GHOST MISS: job check probed .cargo/config (ENOENT); creating this directory/path would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed benches (ENOENT); creating this directory/path would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed build.rs (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed examples (ENOENT); creating this directory/path would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed rust-toolchain (ENOENT); creating this directory/path would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed rust-toolchain.toml (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
suggested rules:
  check:
    - 'Cargo.lock'
    - 'Cargo.toml'
    - 'assets/banner.txt'
Before: 3 misses -> After: 0 misses (ghosts still uncovered: 7)
Additional tracked paths selected: 3 (0 collateral)
optional ghost rules (if you also want to cover ENOENT probes):
  check:
    - '.cargo/**'
    - 'benches'
    - 'build.rs'
    - 'examples'
    - 'rust-toolchain'
    - 'rust-toolchain.toml'
checked 5 paths, covered 2, misses 3, unknown traces 0, absent 0, incomplete 0, ghost checked 10, ghost misses 7
$ echo $?
1
```

</details>

**Prebuilt binaries** for Linux (x86-64, arm64) ship with each tagged release.
Run `cargo binstall skiptrace`, or download the archive and `SHA256SUMS` from the
release page and check it with `sha256sum -c SHA256SUMS --ignore-missing`.

## Portable quick demos (no `strace` required)

Run these examples from the repository root with `skiptrace` on your PATH. The audit reads a saved trace.

- **`examples/quick-demo/`**: minimal pre-captured JSONL observation audit:

```console
$ skiptrace audit \
    --repo examples/quick-demo \
    --manifest examples/quick-demo/manifest.txt \
    --observations examples/quick-demo/observations.jsonl \
    --rules examples/quick-demo/filters.yml \
    --explain --suggest --ghosts --html quick-audit.html
MISS: job package opened assets/menu.font, but changing assets/menu.font does not select package (revision demo-rev, features ["print"])
  reason: no rule matched for job package
GHOST MISS: job package probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job package
  reason: no rule matched for job package
GHOST MISS: job package probed build.rs (ENOENT); creating this file would NOT trigger job package
  reason: no rule matched for job package
suggested rules:
  package:
    - 'assets/menu.font'
Before: 1 misses -> After: 0 misses (ghosts still uncovered: 2)
Additional tracked paths selected: 1 (0 collateral)
optional ghost rules (if you also want to cover ENOENT probes):
  package:
    - '.cargo/**'
    - 'build.rs'
checked 2 paths, covered 1, misses 1, unknown traces 0, absent 0, incomplete 0, ghost checked 2, ghost misses 2
```

- **`examples/rust-paths/`**: self-contained zero-dependency multi-job Rust crate (`check`, `test`, `docs`, `bench`) with `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `src/util.rs`, `assets/`, `docs/`, `filters.yml`, and `.github/workflows/ci.yml` for both `skiptrace blind-spots --html` and live Linux `skiptrace run --html -- cargo check`.

## One-command Linux capture (`skiptrace run`)

`skiptrace run` launches `strace` with the optimal `-f -y -s 4096 -e trace=...` filter, reads its trace through a pipe (no temporary file, so a full disk cannot drop trace lines), captures `strace` version metadata, imports observations automatically, writes the raw trace only when `--keep-trace FILE` is passed, and either emits canonical JSONL (`--out FILE` or stdout) or audits immediately when `--rules`, `--github-workflow`, `--dorny-filters`, or `--selector-cmd` is supplied. Filters and options are checked before the command starts:

```sh
# Capture and audit a multithreaded build/test suite in one command
skiptrace run --repo . --job test \
  --github-workflow .github/workflows/ci.yml \
  --strict --min-paths 5 --explain --suggest --ghosts \
  --html audit.html --evidence skiptrace-evidence.json --sarif skiptrace.sarif \
  -- cargo test --locked --offline

# Capture canonical JSONL only (e.g. transfer to another runner for audit)
skiptrace run --repo . --job build --out build.jsonl -- cargo build --locked
```

- **Clean terminal output:** by default `skiptrace run` suppresses the traced command's stdout (draining in constant memory while keeping only a 4 KiB tail printed to stderr if the command exits nonzero) and inherits stderr, so the audit report owns the terminal cleanly instead of getting buried under `cargo metadata` JSON. Pass `--show-cmd-output` to stream command stdout (to stderr when `skiptrace` writes a report/JSONL to stdout, or to stdout when only `--out FILE` is written). Subtle ANSI colors are used only on a TTY and disabled when `NO_COLOR` is set.
- **Jobserver pipes & `/dev/fd/` descriptors:** non-filesystem descriptors opened via `/dev/fd/N`, `/proc/self/fd/N`, or `/proc/<pid>/fd/N` whose `strace -y` kernel annotation is `pipe:[...]`, `socket:[...]`, `anon_inode:...`, `/dev/null`, or `/dev/pts/...` (such as `rustc`'s jobserver pipes during `cargo check`) are ignored cleanly as non-repo I/O rather than poisoning the trace. Magic links that resolve to filesystem paths or lack `-y` annotations still fail closed with both the raw path and resolved annotation in the diagnostic.
- **Resilient partial observation:** even if one syscall in a capture fails closed (exiting `2`), `skiptrace` continues importing all remaining unambiguous repository reads from that process and its children instead of dropping them, and automatically suppresses `--suggest` so partial traces never print `After: 0 misses`.
- **Renamed and linked files:** a tracked file counts as read when the command reads it under a name it gave the file itself: a moved file or directory, a hard link, or a temporary symlink. The report names the file as the checkout does. A tracked file that is moved away for good and then read leaves the trace incomplete. A hard link from before the run counts too, as long as the link is still there after the run. If the command reads such a link and then removes or renames it, the read is not seen. Nor is a `stat` through a symlink from before the run that the command then removes.
- **Standard input:** in `skiptrace run ... -- wc -l < data.csv` your shell opens `data.csv` before the trace starts. A tracked file handed over like this counts as read. No call in the trace names it, so `--keep-trace` adds a `newfstatat` line for it behind the first line. A trace you captured yourself has no such line: pass the file by name there.
- **Scripts:** Linux opens the program that a `#!` line names without a call that the trace shows. `skiptrace` reads the line after the run and counts a tracked interpreter as read. It does not follow a program loader that an ELF file names, or a `binfmt_misc` handler.
- **Node.js, CMake and io_uring:** `run` answers the command's `io_uring_setup` with `ENOSYS`, as a kernel without io_uring does. Programs built on libuv then use ordinary calls, which the trace shows.
- **Invisible file access fails closed:** a successful `open_by_handle_at` or `pidfd_getfd`, a file descriptor received over a Unix socket (`SCM_RIGHTS`), or a successful `io_uring_setup`, `io_uring_enter` or `io_uring_register` in a trace you captured yourself, lets a process read files that no pathname in the trace names. Any of these sets `trace_complete` to `false` and exits `2`.
- **Trace path:** `strace -o` runs a path that starts with `!` or `|` as a shell command. `--keep-trace` with such a path is refused before anything starts, and relative paths resolve against your working directory.
- **Multithreaded builds:** When `strace -y` annotates descriptors (`AT_FDCWD</path/to/repo>`, `3</path/to/dir>`), `skiptrace` trusts the kernel-resolved annotation directly so concurrent threads (`cargo test`, `git grep`, `rg`) do not fail on shared `CLONE_FS`/`CLONE_FILES` ordering. Unannotated relative lookups whose shared `cwd` or descriptor table had an overlapping mutation still fail closed with exit `2`.
- **Harmless nonzero child exits:** `skiptrace` tracks the root PID (first PID in the trace). Descendant commands that exit nonzero (such as `grep -q pattern file || true` or `which foo`) or helper children killed by signals do not invalidate the trace. A nonzero root exit still fails the capture with exit `2` unless `--allow-nonzero-root` is explicitly passed.

## Ghost inputs (`--ghosts` and `--fail-on-ghosts`)

Build tools probe optional repository files that do not yet exist (`.cargo/config.toml`, `rust-toolchain`, `build.rs`, `.env`, `Makefile`). If those paths are absent from a job's path filter, a PR creating them can alter the build without triggering CI.

- Pass `--ghosts` to `run`, `observe`, or `audit` to record failed read/metadata `ENOENT` lookups inside the repository root (excluding `.git/` internals, write-only/`O_CREAT` opens, and `.gitignore`d build artifacts in git checkouts) in a separate `ghost_paths` observation class.
- Redundant parent-directory prefix chains (such as `.cargo` alongside `.cargo/config.toml`) are collapsed automatically, and directory/extensionless probes report `creating this directory/path` while file probes report `creating this file`.
- Uncovered ghost probes print `GHOST MISS:` and stay strictly separate from tracked-file misses (`MISS:`) so existing exit codes remain unchanged.
- Pass `--fail-on-ghosts` (implies `--ghosts`) to exit `1` when any probed ghost path is uncovered by the job's filter.

## Explain, verified suggestions, and filter PR diffs

- **`--explain`** prints structured match provenance for every miss: the winning negation rule line (`excluded by negation rule '!...' at line N`), `no rule matched`, or `no filter block defined`.
- **`--suggest`** computes the smallest faithful literal inclusion rule for each miss under built-in `--rules`, `--github-workflow`, or `--dorny-filters`, **replays** the patched rules against both all observations (`Before: N misses -> After: 0 misses`) and the entire tracked manifest (`Additional tracked paths selected: K (0 collateral)`). When combined with `--ghosts`, it explicitly prints `(ghosts still uncovered: M)` and offers a separate `optional ghost rules` tier (e.g. `.cargo/**`, `build.rs`). On incomplete traces (exit `2`), suggestions are suppressed so partial observations never claim `After: 0 misses`.
- **`--base-rules OLD --rules NEW`** compares an existing filter against a proposed change and classifies every checked path into `newly missed`, `previously missed`, and `newly covered`.

```sh
skiptrace audit --repo . --observations runs.jsonl \
  --base-rules filters.base.yml --rules filters.pr.yml \
  --explain --suggest
```

## Preview a proposed filter offline

In the 0.3.0 source tree, run the **First run** example above and open `quick-audit.html`. Choose **Add reads**, **Add probes** or **Both additions** when the corresponding suggestions are available. To compare your own proposed filter, pass `--base-rules current.yml --rules proposal.yml` on the same saved observations.

The script-free report counts distinct job/path pairs and replays the built-in matcher. Repeated observations can make the original totals larger. Missing-file probes affect the projection only under `--fail-on-ghosts`. Incomplete observations and policy gaps suppress the preview. No rule file changes. The command exits with the actual audit result.

## Selectors and glob dialects

### Rules file (`--rules`) and `--glob-dialect <default|github>`

Rules files use a job ID at column 0 and two spaces before each `- ` pattern. The last matching rule wins; a leading `!` excludes a path.

| Feature | `--glob-dialect default` | `--glob-dialect github` |
| --- | --- | --- |
| `*` | Zero or more non-`/` characters | Zero or more non-`/` characters |
| `**` | Standalone path segment only (`a/**/b`, `docs/**` matches `docs` too) | Anywhere, including `/` (`**.js`, `docs/**.md`, `**/*.rs`, `a/**/b`; `docs/**` requires `docs/`) |
| `?` | Any single character except `/` (`menu.f?nt` -> `menu.font`) | Zero or one of preceding character/class per GitHub `paths:` rules (`colou?r` -> `color`, `colour`) |
| `+` | Literal `+` | One or more of preceding character/class (`v[0-9]+`) |
| `[abc]`, `[0-9]`, `[a-z]`, `[A-Z]` | Rejected (exit 2) | Supported; malformed/unclosed `[`, `[]`, `[z-a]`, `[!a]`, `[^a]` fail closed (exit 2) |
| `\` escapes | Rejected (exit 2) | Escapes `\*`, `\?`, `\+`, `\[`, `\]`, `\\`, `\!` (unknown escapes fail closed) |

### Strict GitHub workflow extractor (`--github-workflow`)

Point `skiptrace` directly at a `.github/workflows/*.yml` file to extract static `on.push` / `on.pull_request` `paths` and `paths-ignore` filters (defaulting to `--glob-dialect github`) for every job under `jobs:`. Workflows with `on.push` / `on.pull_request` and no `paths:` / `paths-ignore:` filter report **100% coverage** (`**`) cleanly.

```sh
skiptrace audit --repo . --observations runs.jsonl \
  --github-workflow .github/workflows/ci.yml \
  --explain --suggest --html audit.html
```

The extractor is intentionally narrow and **fails closed with exit `2`** rather than guessing on:

- Dynamic `${{ ... }}` expressions inside `on:` triggers
- Job-level `if:` conditions or reusable workflows (`jobs.<id>.uses:`)
- Dynamic path-filter actions (`tj-actions/changed-files`, etc.; for `dorny/paths-filter` use `--dorny-filters`)
- Mismatched `push` vs `pull_request` filters (pass `--workflow-event push|pull_request` to select one)
- Any line inside a `paths:` or `paths-ignore:` list that is not a comment or an aligned, single-line `- ` item. YAML folds `- src/**` followed by an indented `docs/**` into the one pattern `src/** docs/**`, which covers neither directory
- YAML anchors, aliases, tags, merge keys (`<<:`), or multi-document streams

Only the triggers and the outline of each job are read. A mistake elsewhere in the file, for which GitHub would reject the whole workflow, is not always noticed.

For dynamic or custom selectors, pass an executable via `--selector-cmd`.

### `dorny/paths-filter` (`--dorny-filters`)

Point `--dorny-filters` at a filters file, or at a workflow whose steps use `dorny/paths-filter` with an inline `filters: |` block. Each filter group acts as a job ID:

```sh
skiptrace run --repo . --job backend --dorny-filters .github/filters.yml -- cargo test
skiptrace extract-rules --dorny-filters .github/workflows/ci.yml --out filters.rules.yml
```

`extract-rules` prints the equivalent `--rules` file (it also accepts `--github-workflow`).

Negation follows the action, not `paths:` filters. By default the action selects a path when **any** pattern of the group matches, so `!docs/**` selects everything outside `docs`, and listing it after `src/**` excludes nothing. With `predicate-quantifier: every` all patterns must match and `!` excludes. The setting is read from an inline step; for a filters file pass `--dorny-quantifier every`.

Supported patterns are literal names, `*`, `?`, whole-segment `**`, a leading `!`, and unnested `{a,b}` alternatives. Exit `2` covers everything else: anchors, aliases and merge keys, multi-line items, change-type keys (`added|modified:`), character classes and extended globs, a step or job with `if:`, a trigger `paths:` filter in the same workflow, and groups that ordered rules cannot express (several `!` patterns under `some`, or several positive patterns under `every`).

### External selector (`--selector-cmd`)

Pass an executable with `--selector-cmd`. It runs once per distinct candidate path with `argv[1]` set to the literal repository-relative path, working directory at the repo root, and `SKIPTRACE_REVISION` and `SKIPTRACE_FEATURE_SET` (JSON array) in its environment. Print one selected job ID per line; empty stdout selects no jobs. Nonzero exit, invalid UTF-8, or invalid job IDs exit `2`.

## Repo-wide blind spots (`blind-spots`) and HTML reports (`--html`)

Match every tracked file against every job filter, without running anything:

```console
$ skiptrace blind-spots --repo examples/rust-paths \
    --manifest examples/rust-paths/manifest.txt \
    --rules examples/rust-paths/filters.yml \
    --html blind-spots.html
blind spots: 8 of 13 tracked files are selected by 0 CI jobs (38.46% covered)

JOB    FILES   SHARE
bench      0   0.00%  COVERS NOTHING
check      2  15.38%
docs       2  15.38%
test       3  23.07%

DIRECTORY          BLIND  TRACKED
.                      5        5  ZERO COVERAGE
assets                 2        2  ZERO COVERAGE
.github/workflows      1        1  ZERO COVERAGE

BLIND SPOTS
  .github/workflows/ci.yml
  Cargo.lock
  Cargo.toml
  assets/banner.txt
  assets/defaults.cfg
  filters.yml
  .gitignore
  README.md
```

- **Risk ranking:** build-critical blind spots (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `build.rs`, `.github/workflows/*`, `.cargo/*`) rank above code/assets and docs/license files (`LICENSE-*`, `.gitignore`, `README.md`).
- **`--html FILE` on `audit`, `run`, and `blind-spots`:** writes a single-file, script-free dark HTML report styled in the Thulite Vein aesthetic (`#000000` OLED ground, static SVG starfield, obsidian glass tables, zero scripts, zero external requests, strict CSP, every path HTML-escaped). Under `audit` and `run`, it renders a tracked-file × job matrix with highlighted coral-red **`READ BUT NOT SELECTED` (MISS)** and amber **`GHOST`** rows alongside witnessed provenance and verified suggestions.
- `--format json` (or `--json`) prints the complete matrix: per-job counts, per-directory counts by job, and every file that no job selects.
- `--evidence FILE` writes `thulite-evidence-v1` with outcome `info` (binding `--html` by SHA-256 when written).
- `--fail-on-blind-spots` turns the report into a gate: exit `1` (`fail`) when any tracked file is selected by no job, else `0` (`pass`).
- `--blind-spots` on `audit` or `run` adds the same matrix to that report without changing its verdict.

## Strict CI profile and per-job evidence floor

- `--strict` exits `2` when zero paths were checked, a required job is absent, or a `--min-paths` floor is not met.
- `--require-job JOB` (or `JOB=feat,feat` for an exact order-free feature set) names a job that must appear in the observations.
- `--min-paths N` sets the minimum number of unique tracked paths that each `--require-job` (or the overall audit when no `--require-job` is given) must check. This prevents a required job from satisfying `--strict` while opening zero tracked files.

```sh
skiptrace audit --repo . --observations runs.jsonl \
  --rules filters.yml --strict \
  --require-job package --require-job docs=print \
  --min-paths 3 --json
```

## Machine-readable evidence and SARIF

- **`--evidence FILE`** writes one `thulite-evidence-v1` object with exactly these keys: `schema`, `tool` (`"skiptrace"`), `tool_version`, `command`, `outcome` (`"pass"`, `"fail"`, `"unknown"` or `"info"`), `complete`, `exit_code`, `subjects` (role, name and SHA-256 of each input and HTML report), `claims`, `non_claims` and `details`. The same inputs give the same bytes. `complete` is `false` for exit `2`, for an absent required job, for a missed evidence floor, and for an audit that checked no path. When `skiptrace` stops on an error it still writes an `unknown` receipt, so an older passing file cannot stand in. The envelope is unsigned.
- **`--sarif FILE`** writes SARIF 2.1.0 (`SKIPTRACE001` for selector misses, `SKIPTRACE002` for ghost misses, `SKIPTRACE003` for evidence gaps/errors) with `invocations[0].executionSuccessful: false` whenever the audit exits `2`.

### GitHub Actions (`action.yml`)

Use the repository's composite action to run `skiptrace` in CI. It automatically downloads the `SHA256SUMS`-verified prebuilt release tarball for the action ref (falling back to an offline build from `$GITHUB_ACTION_PATH`), ensures `strace` is installed on Ubuntu runners, emits `::error` annotations on misses, and writes HTML, `thulite-evidence-v1`, and SARIF artifacts. With a tag such as `v0.3.0`, a `skiptrace` on `PATH` is used only when it has that version. With a branch or a commit, one on `PATH` is used as it is. `skiptrace-bin` names one that is always used:

```yaml
- name: Audit CI path filters
  uses: thulite-ai/skiptrace@v0.3.0
  with:
    repo: .
    job: check
    github-workflow: .github/workflows/ci.yml
    command: cargo test --locked --offline
    strict: 'true'
    min-paths: '5'
    ghosts: 'true'
    explain: 'true'
    suggest: 'true'
    html: skiptrace-audit.html
    evidence: skiptrace-evidence.json
    sarif: skiptrace.sarif
```

## Inputs and manual `observe` workflow

**Checkout.** Use the same filesystem layout, tracked tree, and symlink targets as the capture. `--repo` defaults to `git ls-files --cached -z`; pass `--manifest FILE` for exported trees or subdirectories without a git root.

**Canonical JSONL.** One JSON object per run (`revision`, `job_id`, `feature_set`, `observed_paths`, optional `ghost_paths`, `trace_complete`):

```json
{"revision":"a1b2c3","job_id":"package","feature_set":["print"],"observed_paths":["assets/menu.font"],"ghost_paths":[".cargo/config.toml"],"trace_complete":true}
```

**Manual `observe` -> `audit`.** You can still capture with `strace` manually, with the filter that `run` uses (a shorter filter can hide file access that the importer would refuse):

```sh
strace -f -y -s 4096 -e 'trace=?open,openat,?openat2,?stat,?stat64,?lstat,?lstat64,newfstatat,?fstatat64,?statx,?access,faccessat,?faccessat2,?readlink,readlinkat,statfs,execve,?execveat,clone,?clone3,?fork,?vfork,chdir,fchdir,close,?close_range,dup,?dup2,dup3,fcntl,?fcntl64,getcwd,wait4,waitid,exit,exit_group,chroot,pivot_root,setns,unshare,mount,?move_mount,umount2,?rename,?renameat,?renameat2,?link,linkat,?symlink,symlinkat,?unlink,unlinkat,?io_uring_setup,?io_uring_enter,?io_uring_register,?open_by_handle_at,?pidfd_getfd,recvmsg,?recvmmsg,?recvmmsg_time64' -e 'inject=?io_uring_setup:error=ENOSYS' -o job.trace -- cargo test
```

Import it via `skiptrace observe --repo . --trace FILE --job ID --revision REV [--ghosts] [--allow-nonzero-root] [--out JSONL]`.

## Exit status

- **0**: all checked tracked inputs were covered (and all ghost probes covered when `--fail-on-ghosts` is active); for `observe` / capture-only `run`, import succeeded.
- **1**: at least one checked tracked input was missed by its selector (or an uncovered ghost probe with `--fail-on-ghosts`, or a blind spot with `--fail-on-blind-spots`).
- **2**: invalid usage, parse/extraction error, incomplete trace (including file access that `strace` cannot name), selector error, or strict evidence gap (`--strict`, `--require-job`, `--min-paths`). Exit `2` always takes precedence over a miss; counterexamples from checked inputs remain in the report.

## Rust library

The library exposes `Repository`, `trace::import`, `trace::import_with_options`, `trace::ImportOptions`, `observations`, `observation_lines`, `Rules`, `GlobDialect`, `MatchReason`, `External`, `Selector`, `extract_github_workflow`, `WorkflowEvent`, `extract_dorny_filters`, `PredicateQuantifier`, `blind_spots`, `BlindSpots`, `BlindSpots::text_styled`, `audit`, `audit_with_options`, `AuditOptions`, `Suggestion`, `RefusedSuggestion`, `JobSpec`, `Policy`, `Report::apply_policy`, `Report::suppress_suggestion_if_incomplete`, `Report::text_styled`, `Report::to_html`, `evidence::to_thulite_evidence_v1`, `evidence::blind_spots_evidence`, `evidence::Subject`, and `evidence::to_sarif`. Both the library and CLI use `#![forbid(unsafe_code)]` and zero external crates. Copyright 2026 Thulite Technologies. Licensed under MIT or Apache-2.0.

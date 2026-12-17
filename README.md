# skiptrace

Find CI path filters that miss files a job actually reads—and missing files (`ENOENT`) a job probes that an attacker or PR could create without triggering CI.

Run a job once under `skiptrace run` with `--explain --suggest --ghosts`. Here `filters.yml` watches only `src/**`, so `cargo metadata --no-deps` misses `Cargo.toml` and `rust-toolchain.toml` and exposes uncovered `ENOENT` probes like `.cargo/config.toml` and `build.rs`:

```console
$ printf 'check:\n  - "src/**"\n' > filters.yml
$ skiptrace run --repo . --job check --revision head --rules filters.yml \
    --explain --suggest --ghosts -- cargo metadata --format-version 1 --no-deps
job check opened Cargo.toml, but changing Cargo.toml does not select check (revision head, features [])
  reason: no rule matched for job check
job check opened rust-toolchain.toml, but changing rust-toolchain.toml does not select check (revision head, features [])
  reason: no rule matched for job check
GHOST MISS: job check probed .cargo (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed .cargo/config (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed benches (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed build.rs (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed examples/quick-demo/main.rs (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
GHOST MISS: job check probed rust-toolchain (ENOENT); creating this file would NOT trigger job check
  reason: no rule matched for job check
suggested rules:
  check:
    - 'Cargo.toml'
    - 'rust-toolchain.toml'
Before: 2 misses -> After: 0 misses
Additional tracked paths selected: 2 (0 collateral)
checked 4 paths, covered 2, misses 2, unknown traces 0, absent 0, incomplete 0, ghost checked 8, ghost misses 7
$ echo $?
1
```

A counterexample identifies a filter to investigate. A clean audit only describes the inputs witnessed at that revision with that feature set. **Observations never authorize skipping a job.**

**Prebuilt binaries** for Linux (x86-64, arm64) ship with each tagged release.
Run `cargo binstall skiptrace`, or download the archive and `SHA256SUMS` from the
release page and check it with `sha256sum -c SHA256SUMS --ignore-missing`.

## Portable quick demo (no `strace` required)

Build with `cargo build --locked --offline` and audit the checked-in fixture under `examples/quick-demo/` on any platform:

```console
$ skiptrace audit \
    --repo examples/quick-demo \
    --manifest examples/quick-demo/manifest.txt \
    --observations examples/quick-demo/observations.jsonl \
    --rules examples/quick-demo/filters.yml \
    --explain --suggest --ghosts
job package opened assets/menu.font, but changing assets/menu.font does not select package (revision demo-rev, features ["print"])
  reason: no rule matched for job package
GHOST MISS: job package probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job package
  reason: no rule matched for job package
GHOST MISS: job package probed build.rs (ENOENT); creating this file would NOT trigger job package
  reason: no rule matched for job package
suggested rules:
  package:
    - 'assets/menu.font'
Before: 1 misses -> After: 0 misses
Additional tracked paths selected: 1 (0 collateral)
checked 2 paths, covered 1, misses 1, unknown traces 0, absent 0, incomplete 0, ghost checked 2, ghost misses 2
```

## One-command Linux capture (`skiptrace run`)

`skiptrace run` launches `strace` with the optimal `-f -y -s 4096 -e trace=...` filter into a private `0600` temp file, captures `strace` version metadata, imports observations automatically, cleans up the raw trace on exit (unless `--keep-trace FILE` is passed), and either emits canonical JSONL (`--out FILE` or stdout) or audits immediately when `--rules`, `--github-workflow`, `--dorny-filters`, or `--selector-cmd` is supplied. Filters and options are checked before the command starts:

```sh
# Capture and audit a multithreaded test suite in one command
skiptrace run --repo . --job test \
  --github-workflow .github/workflows/ci.yml \
  --strict --min-paths 5 --explain --suggest --ghosts \
  --evidence skiptrace-evidence.json --sarif skiptrace.sarif \
  -- cargo test --locked --offline

# Capture canonical JSONL only (e.g. transfer to another runner for audit)
skiptrace run --repo . --job build --out build.jsonl -- cargo build --locked
```

- **Output:** the command inherits stdin and stderr, and its output is streamed, never held in memory. When `skiptrace` prints a report or JSONL on its own stdout, the command's stdout goes to stderr, so `--json` output stays parseable. A capture that only writes `--out FILE` leaves the command's stdout on stdout.
- **Invisible file access fails closed:** a successful `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `open_by_handle_at` or `pidfd_getfd`, or a file descriptor received over a Unix socket (`SCM_RIGHTS`), lets a process read files that no pathname in the trace names. Any of these sets `trace_complete` to `false` and exits `2`.
- **Trace path:** `strace -o` runs a path that starts with `!` or `|` as a shell command. `--keep-trace` and a temporary directory with such a path are refused before anything starts, and relative paths resolve against your working directory.
- **Multithreaded builds:** When `strace -y` annotates descriptors (`AT_FDCWD</path/to/repo>`, `3</path/to/dir>`), `skiptrace` trusts the kernel-resolved annotation directly so concurrent threads (`cargo test`, `git grep`, `rg`) do not fail on shared `CLONE_FS`/`CLONE_FILES` ordering. Unannotated relative lookups whose shared `cwd` or descriptor table had an overlapping mutation still fail closed with exit `2`.
- **Harmless nonzero child exits:** `skiptrace` tracks the root PID (first PID in the trace). Descendant commands that exit nonzero (such as `grep -q pattern file || true` or `which foo`) or helper children killed by signals (such as orphan cleanup under `subreap`) do not invalidate the trace. A nonzero root exit still fails the capture with exit `2` unless `--allow-nonzero-root` is explicitly passed.

## Ghost inputs (`--ghosts` and `--fail-on-ghosts`)

Build tools probe optional repository files that do not yet exist (`.cargo/config.toml`, `rust-toolchain`, `build.rs`, `.env`, `Makefile`). If those paths are absent from a job's path filter, a PR creating them can alter the build without triggering CI.

- Pass `--ghosts` to `run`, `observe`, or `audit` to record failed read/metadata `ENOENT` lookups inside the repository root (excluding `.git/` internals and write-only/`O_CREAT` opens) in a separate `ghost_paths` observation class.
- Uncovered ghost probes print `GHOST MISS: job <job> probed <path> (ENOENT); creating this file would NOT trigger job <job>` and stay strictly separate from tracked-file misses so existing exit codes remain unchanged.
- Pass `--fail-on-ghosts` (implies `--ghosts`) to exit `1` when any probed ghost path is uncovered by the job's filter.

## Explain, verified suggestions, and filter PR diffs

- **`--explain`** prints structured match provenance for every miss: the winning negation rule line (`excluded by negation rule '!...' at line N`), `no rule matched`, or `no filter block defined`.
- **`--suggest`** computes the smallest faithful literal inclusion rule for each miss under built-in `--rules` or `--github-workflow`, **replays** the patched rules against both all observations (`Before: N misses -> After: 0 misses`) and the entire tracked manifest (`Additional tracked paths selected: K (0 collateral)`). If any path cannot be faithfully represented in the active dialect (for example, a filename containing `?` in `default` dialect), `--suggest` refuses fail-closed instead of guessing.
- **`--base-rules OLD --rules NEW`** compares an existing filter against a proposed change and classifies every checked path into `newly missed`, `previously missed`, and `newly covered`.

```sh
skiptrace audit --repo . --observations runs.jsonl \
  --base-rules filters.base.yml --rules filters.pr.yml \
  --explain --suggest
```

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

Point `skiptrace` directly at a `.github/workflows/*.yml` file to extract static `on.push.paths`, `on.pull_request.paths`, and `paths-ignore` filters (defaulting to `--glob-dialect github`) for every job under `jobs:`:

```sh
skiptrace audit --repo . --observations runs.jsonl \
  --github-workflow .github/workflows/ci.yml \
  --explain --suggest
```

The extractor is intentionally narrow and **fails closed with exit `2`** rather than guessing on:

- Dynamic `${{ ... }}` expressions inside `on:` triggers
- Job-level `if:` conditions or reusable workflows (`jobs.<id>.uses:`)
- Dynamic path-filter actions (`tj-actions/changed-files`, etc.; for `dorny/paths-filter` use `--dorny-filters`)
- Mismatched `push` vs `pull_request` filters (pass `--workflow-event push|pull_request` to select one)
- Any line inside a `paths:` or `paths-ignore:` list that is not a comment or an aligned, single-line `- ` item. YAML folds `- src/**` followed by an indented `docs/**` into the one pattern `src/** docs/**`, which covers neither directory
- YAML anchors, aliases, tags, merge keys (`<<:`), or multi-document streams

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

## Repo-wide blind spots (`blind-spots`)

Match every tracked file against every job filter, without running anything:

```console
$ skiptrace blind-spots --repo examples/quick-demo \
    --manifest examples/quick-demo/manifest.txt \
    --rules examples/quick-demo/filters.yml
blind spots: 1 of 2 tracked files are selected by 0 CI jobs (50.00% covered)

JOB      FILES   SHARE
package      1  50.00%

DIRECTORY  BLIND  TRACKED
assets         1        1  ZERO COVERAGE

BLIND SPOTS
  assets/menu.font
```

- `--format json` (or `--json`) prints the complete matrix: per-job counts, per-directory counts by job, and every file that no job selects.
- `--html FILE` writes one dark, self-contained page with no scripts and no external requests. Paths are HTML-escaped.
- `--evidence FILE` writes `thulite-evidence-v1` with outcome `info`.
- `--fail-on-blind-spots` turns the report into a gate: exit `1` (`fail`) when any tracked file is selected by no job, else `0` (`pass`).
- `--blind-spots` on `audit` or `run` adds the same matrix to that report without changing its verdict.

The matrix knows only the filters it is given. A job that runs without a path filter covers every file but does not appear.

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

- **`--evidence FILE`** writes one `thulite-evidence-v1` object with exactly these keys: `schema`, `tool` (`"skiptrace"`), `tool_version`, `command`, `outcome` (`"pass"`, `"fail"`, `"unknown"` or `"info"`), `complete`, `exit_code`, `subjects` (role, name and SHA-256 of each input), `claims`, `non_claims` and `details`. The same inputs give the same bytes. `complete` is `false` for exit `2`, for an absent required job, for a missed evidence floor, and for an audit that checked no path. When `skiptrace` stops on an error it still writes an `unknown` receipt, so an older passing file cannot stand in. The envelope is unsigned.
- **`--sarif FILE`** writes SARIF 2.1.0 (`SKIPTRACE001` for selector misses, `SKIPTRACE002` for ghost misses, `SKIPTRACE003` for evidence gaps/errors) with `invocations[0].executionSuccessful: false` whenever the audit exits `2`.

### GitHub Actions (`action.yml`)

Use the repository's composite action to run `skiptrace` in CI and emit `thulite-evidence-v1` and SARIF artifacts:

```yaml
- name: Audit CI path filters
  uses: ./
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
    evidence: skiptrace-evidence.json
    sarif: skiptrace.sarif
```

## Inputs and manual `observe` workflow

**Checkout.** Use the same filesystem layout, tracked tree, and symlink targets as the capture. `--repo` defaults to `git ls-files --cached -z`; pass `--manifest FILE` for exported trees without `.git`.

**Canonical JSONL.** One JSON object per run (`revision`, `job_id`, `feature_set`, `observed_paths`, optional `ghost_paths`, `trace_complete`):

```json
{"revision":"a1b2c3","job_id":"package","feature_set":["print"],"observed_paths":["assets/menu.font"],"ghost_paths":[".cargo/config.toml"],"trace_complete":true}
```

**Manual `observe` -> `audit`.** You can still capture with `strace` manually, with the filter that `run` uses (a shorter filter can hide file access that the importer would refuse):

```sh
strace -f -y -s 4096 -e 'trace=?open,openat,?openat2,?stat,?stat64,?lstat,?lstat64,newfstatat,?fstatat64,?statx,?access,faccessat,?faccessat2,?readlink,readlinkat,statfs,execve,?execveat,clone,?clone3,?fork,?vfork,chdir,fchdir,close,?close_range,dup,?dup2,dup3,fcntl,?fcntl64,getcwd,wait4,waitid,exit,exit_group,chroot,pivot_root,setns,unshare,mount,?move_mount,umount2,?io_uring_setup,?io_uring_enter,?io_uring_register,?open_by_handle_at,?pidfd_getfd,recvmsg,?recvmmsg,?recvmmsg_time64' -o job.trace -- cargo test
```

Import it via `skiptrace observe --repo . --trace FILE --job ID --revision REV [--ghosts] [--allow-nonzero-root] [--out JSONL]`.

## Exit status

- **0** — all checked tracked inputs were covered (and all ghost probes covered when `--fail-on-ghosts` is active); for `observe` / capture-only `run`, import succeeded.
- **1** — at least one checked tracked input was missed by its selector (or an uncovered ghost probe with `--fail-on-ghosts`, or a blind spot with `--fail-on-blind-spots`).
- **2** — invalid usage, parse/extraction error, incomplete trace (including file access that `strace` cannot name), selector error, or strict evidence gap (`--strict`, `--require-job`, `--min-paths`). Exit `2` always takes precedence over a miss; counterexamples from checked inputs remain in the report.

## Rust library

The library exposes `Repository`, `trace::import`, `trace::import_with_options`, `trace::ImportOptions`, `observations`, `observation_lines`, `Rules`, `GlobDialect`, `MatchReason`, `External`, `Selector`, `extract_github_workflow`, `WorkflowEvent`, `extract_dorny_filters`, `PredicateQuantifier`, `blind_spots`, `BlindSpots`, `audit`, `audit_with_options`, `AuditOptions`, `JobSpec`, `Policy`, `Report::apply_policy`, `evidence::to_thulite_evidence_v1`, `evidence::blind_spots_evidence`, `evidence::Subject`, and `evidence::to_sarif`. Both the library and CLI use `#![forbid(unsafe_code)]` and zero external crates. Copyright 2026 Thulite Technologies. Licensed under MIT or Apache-2.0.

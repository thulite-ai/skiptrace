# skiptrace

Find a CI job that opened a file its path filter would not select. The
filter below matches only `src/**`, and the job opened `assets/menu.font`,
so the audit exits 1.

```console
$ skiptrace audit --repo . --observations package.jsonl --rules filters.yml
job package opened assets/menu.font, but changing assets/menu.font does not select package (revision fixture, features [])
checked 1 paths, covered 0, misses 1, unknown traces 0, absent 0, incomplete 0
$ echo $?
1
$ printf '  - "assets/**/*.font"\n' >> filters.yml
$ skiptrace audit --repo . --observations package.jsonl --rules filters.yml
checked 1 paths, covered 1, misses 0, unknown traces 0, absent 0, incomplete 0
$ echo $?
0
```

`package.jsonl` is one observation: revision `fixture`, job `package`, path
`assets/menu.font`, imported from an strace of `cat assets/menu.font`.
`filters.yml` started as a `package` job whose only pattern is `src/**`.
The second command adds `assets/**/*.font`. The capture steps are under
Try it below. Each audit asks the selector about one changed file at a time.

A counterexample identifies a filter to investigate. A clean audit only describes
the inputs observed at that revision with that feature set. **Observations never
authorize skipping a job.**

## Try it

Build with `cargo build --locked --offline`. Put the resulting `skiptrace`
binary on your PATH. This example needs Linux, Git and strace. Run it in an
empty directory.

```sh
git init -q
mkdir assets
echo menu > assets/menu.font
git add assets/menu.font
printf 'package:\n  - "src/**"\n' > filters.yml

strace -f -y -s 4096 -e trace=%file,%process,close,close_range,dup,dup2,dup3,fcntl,fchdir,unshare,setns \
    -o package.trace cat assets/menu.font >/dev/null
skiptrace observe --repo . --revision fixture --job package \
    --trace package.trace > package.jsonl
skiptrace audit --repo . --observations package.jsonl --rules filters.yml
# Exit 1. Add the missing input family and rerun.
printf '  - "assets/**/*.font"\n' >> filters.yml
skiptrace audit --repo . --observations package.jsonl --rules filters.yml
# checked 1 paths, covered 1, misses 0, unknown traces 0, absent 0, incomplete 0
```

Use a commit ID as `--revision` for a real capture. Repeat `--feature NAME`
for each enabled feature. To inspect a raw trace in one command, pass
`--trace`, `--job` and `--revision` to `audit` in place of `--observations`.
Pass `--json` to `audit` for counts, counterexamples with their job, revision,
features and path, absent observations, incomplete traces and inspection
errors. A counterexample is a selector miss. It is not the same thing as a
job that was never observed, or a capture marked incomplete.

## Inputs

**Checkout.** Use the same filesystem layout, tracked tree and symlink targets
as the captured run. Supply the checkout root with `--repo`; the default
manifest is `git ls-files --cached -z`. For an exported tree, pass
`--manifest FILE` with one literal UTF-8 repository-relative file name per
line. Use the Git mode for tracked names containing newlines. Build outputs,
temporary files and paths outside the tracked set drop out of the comparison.
A tracked build artifact is still a candidate input.

**Canonical JSONL.** One object per run. All five fields are required. Combine
runs for the same checkout in one file. Audit different revisions against
their respective checkout, manifest and selector.

```json
{"revision":"a1b2c3","job_id":"package","feature_set":["print"],"observed_paths":["assets/menu.font"],"trace_complete":true}
```

Canonical paths are repository-relative manifest names. A producer following a
tracked symlink records the link and its tracked target. A lookup of the link
itself can record the link alone. The importer resolves other path spellings
against the checkout. Repeated paths count once per observation. Set
`trace_complete` to false when capture or path resolution was incomplete.

**Linux trace.** Capture from initial exec through the exit of every PID in a
single `-f -o` file. A single-process trace with no PID prefixes also works.
Start tracing from the repository root or supply the initial `--cwd`. Include
process creation, cwd and descriptor changes as in the example. Without
descriptor annotations, omitting close or dup calls can leave stale fd numbers.

With `-y`, the importer checks annotated working directories against the
modeled cwd, even for absolute lookups. A successful `getcwd` also checks it.
Keep raw captures at their original checkout path. To use an equivalent
checkout elsewhere, run `observe` at the capture location first and transfer
the repository-relative JSONL.

Fork, vfork and clone children inherit the parent's cwd and descriptors.
Symbolic CLONE_FS and CLONE_FILES flags share the corresponding tables,
including threads created with clone3. The importer joins unfinished/resumed
calls. In a capture with shared tables, a split call other than wait, exit or
a clone sharing both tables can make the ordering ambiguous and the trace
unknown.

Successful opens for reading, execs and path metadata lookups can identify
tracked inputs. Write-only opens and failed lookups supply no read witness.
Directory listings do not count as file inputs. Enumerating a directory alone
does not record its entries.

The raw importer requires UTF-8 paths, stable files and a common filesystem
namespace. A missing exit, unbound PID, abbreviated input name, unresolved
directory descriptor, ambiguous shared state, nonzero process exit or unsupported
successful syscall makes the trace unknown. A file-only trace can be usable
for a single process; a descendant without its spawn record is unknown.
For a job that creates and deletes untracked scratch files, a narrower syscall
set avoids importing write-side operations. For example, use this value with
`strace -f -y -s 4096 -e "trace=$calls" -o job.trace` followed by the job command.

```sh
calls=open,openat,openat2,stat,lstat,newfstatat,statx,access,faccessat,faccessat2,readlink,readlinkat
calls=$calls,execve,execveat,clone,clone3,fork,vfork,chdir,fchdir,close,close_range,dup,dup2,dup3,fcntl
calls=$calls,chroot,pivot_root,setns,unshare,mount,move_mount,umount2
```

The raw importer holds the capture in memory. Prefixes removed from a log,
syscalls omitted by the tracer configuration, inherited non-directory file
reads and inputs delivered over IPC can evade observation. The producer owns
capture provenance and must identify known gaps.

## Selectors

**Rules file.** Use a job ID at the start of a line and two spaces before each
list item. This is a small line-oriented subset for path filters. Full workflow
YAML, predicates, brace expansion and character classes require an adapter.

```yaml
package:
  - 'assets/**'
  - '!assets/drafts/**'
  - 'assets/drafts/pinned?.font'
docs:
  - 'docs/**/*.md'
```

Rules match the entire repository-relative path. Within a component, `*`
matches any sequence and `?` matches one character. A whole `**` component
matches zero or more components, so `dir/**` also matches a file or symlink
named `dir`. The last matching rule wins. A leading `!` excludes a path.
Quote a pattern to preserve leading or trailing spaces. A job with no
matching positive rule is unselected.

**Existing selector.** Pass an executable with `--selector-cmd`. It runs once
per distinct candidate in each observation. A relative executable path such
as `./ci/select` resolves from the repository root, which is also the working
directory. The literal path is argv[1], even if it starts with a hyphen.
The process receives `SKIPTRACE_REVISION` and
`SKIPTRACE_FEATURE_SET` (a JSON array). Print one selected job ID per line.
Empty stdout means no jobs selected. IDs use ASCII letters, digits, periods,
hyphens and underscores. Diagnostics belong on stderr. A nonzero exit, invalid
ID or invalid UTF-8 output makes the inspection unknown. Use an executable
wrapper when your selector needs flags or emits structured output.

```sh
skiptrace audit --repo . --observations package.jsonl \
    --selector-cmd ./ci/selected-jobs-for-one-path --json
```

## Exit status

- **0** — all observed tracked inputs checked were covered; for `observe`, capture import succeeded.
- **1** — at least one checked input was a selector miss: the job opened the path and the selector did not choose that job.
- **2** — invalid usage, parse error, incomplete trace, selector inspection error, or a strict evidence gap. This takes precedence over a miss. Audits retain counterexamples from inputs they could check.

Reports name the three outcomes separately. An **absent** observation means the observation set is empty, or `--require-job` named a job or feature set that never appears. An **incomplete** trace has `trace_complete` set to false. A **miss** is a tracked path the selector did not cover. A miss found inside an incomplete trace is still listed; the exit code stays 2.

A raw trace with zero tracked inputs needs a path confirming the checkout,
such as an annotated cwd at its root. Otherwise import exits 2 because the
capture could belong to a different checkout. Even a successful audit with
zero checked paths provides no evidence of filter coverage.

## Strict CI profile

A clean audit is not permission to skip a job. It only describes paths this
capture saw. `--strict` turns a run that checked no paths into exit 2, so a
green result has to rest on at least one checked path. `--require-job JOB`
names a job that must appear. `JOB=feat,feat` requires that feature set
exactly (order does not matter). Without `--strict`, a missing job is still
printed as absent and the exit code is unchanged. With `--strict`, that
absence is an evidence gap and the exit code is 2. Passing the profile does
not authorize skipping a job that was not required, and a required job being
present says nothing about files the capture did not open.

```sh
skiptrace audit --repo . --observations runs.jsonl \
    --selector-cmd ./ci/selected-jobs --strict \
    --require-job package --require-job docs=print --json
```

### GitHub Actions

The selector stays an executable passed to `--selector-cmd`. skiptrace does
not parse workflow YAML. One job can feed it observations you already captured:

```yaml
- name: Audit path filters
  run: |
    skiptrace audit --repo . \
      --observations observations.jsonl \
      --selector-cmd ./ci/selected-jobs \
      --strict \
      --require-job package \
      --require-job docs=print \
      --json
```

The Rust library exposes `Repository`, `trace::import`, `observations`, `Rules`,
`External`, `Selector`, `audit`, `JobSpec`, `Policy` and `Report::apply_policy`.
Both the library and CLI use only the Rust
standard library. Copyright 2026 Thulite Technologies. Licensed under MIT or Apache-2.0.

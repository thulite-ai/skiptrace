# Changelog

## 0.3.0 · 2026-12-22

An output never replaces a file that the traced command gets open. `skiptrace run ... --out data.csv -- wc -l < data.csv` used to write its row over the input. It is refused with exit code 2.

`skiptrace run` reads strace's output through a pipe. With a temporary file, a full disk dropped whole trace lines while strace carried on, and a run could report a complete trace that left reads out.

A report that cannot be written to standard output is an error with exit code 2, and requested receipts say `unknown`. On a full disk the command used to stop with a panic message. A reader that leaves early, such as `head`, does not change the exit code.

An output never replaces an input file. `skiptrace audit ... --rules rules.yml --html rules.yml` used to write its page over the rules. A file that the traced command names, two outputs that name one file, also through a link to a file that is not there yet, and `-` as a file name are errors with exit code 2 too. An output whose name starts with a dash is written `./-name`.

A run that fails puts its `unknown` receipt in a new file or over an earlier report, and leaves any other file alone. A mistyped command line used to overwrite whatever file it named after `--evidence` or `--sarif`. A mistyped subcommand now retires an older report too, which used to stay there and say `pass`.

Errors print the names in them with escapes for control characters, line breaks and characters that hide or reorder text. A path or a field of an observation used to reach the terminal as it was.

A path such as `##[add-mask]a` or `::error::b` is printed with an escape, so that it cannot act as a command in the log of a CI runner.

A tracked file now counts as read when the command reads it under another name: after a rename of the file or of a directory above it, through a hard link, or through a symlink that is gone again, also when its name went to another file. These runs used to report a complete trace without the file. The strace filter gains `rename`, `renameat`, `renameat2`, `link`, `linkat`, `symlink`, `symlinkat`, `unlink` and `unlinkat`. A hard link that was there before the run counts too, as long as it is still there afterwards.

A tracked program that a `#!` line names counts as read when the script runs. Linux opens it without a call that the trace shows.

Filters of `dorny/paths-filter` agree with the action in more cases. `*.*` and `{a.*,b}` do not select a file whose name ends with a period. `{+a,b}`, which the action never matches, is refused, and so is a doubled `+`, `$` or `^` in a pattern without a slash, such as `lib*.c++`, which the action reads as a regular expression.

SARIF names a file as a URI. A space, `#` or `%` in a path used to be written as it was, so a code scanning page could not find the file.

`--ghosts` no longer stops with a panic message when the command looked for a file whose name starts with a letter such as `é`. An optional rule for a directory such as `!a` used to read `'!a/**'`, which leaves the directory out, and is now escaped or refused. A suggestion for a path with invisible characters is refused.

`skiptrace run` works with Node.js and CMake on current kernels. Their event loop opens an io_uring, which made every such trace incomplete. The command now gets `ENOSYS` for `io_uring_setup` and falls back to calls the trace shows.

A tracked file that the command inherits as standard input, as in `skiptrace run ... -- wc -l < data.csv`, counts as read. `--keep-trace` adds a line for it, so that `observe` and `audit` find it in the kept trace.

`--github-workflow` refuses a dynamic path-filter action in a step that begins at the column of `steps:`, or that is written in braces. It used to miss both and report full coverage for the job. The same goes for a name with YAML escapes, such as `"dorny\/paths-filter@v3"`. A `paths` list with nothing but `!` patterns is refused, as GitHub needs one without `!`.

The workflow reader accepts more of what GitHub does: a list of event names under `on:`, `push: {}` and other settings in braces on one line, a list at the column of its own event, as in `schedule:`, a single pattern after `paths:`, and an apostrophe in a step's name. A file may start with a byte order mark.

A `dorny/paths-filter` pattern with both a range and a comma in braces, such as `{1..3,x}`, is refused, since the action reads it in its own way.

The GitHub Action uses a `skiptrace` on `PATH` only when it has the version of the action's tag. An older one used to run in its place and could pass what the tagged version fails.

The GitHub Action downloads the release of its tag also where GitHub does not tell it the tag, which can happen in an action made of steps. It used to build skiptrace from source there, which takes longer.

The HTML reports print paths and commands as typed, without joining characters such as `->`, and their transitions stop when the reader asks for reduced motion. The header and panels are solid, so nothing behind them is blurred.

The claims in an evidence bundle count in plain words, such as `job filters miss 1 observed tracked input`.

## 0.2.1 · 2026-12-19

Preview how a filter would handle recorded reads and missing paths. Projections count distinct job and path pairs. Incomplete evidence suppresses the preview.

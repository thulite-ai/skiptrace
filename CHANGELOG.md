# Changelog

## Unreleased

`skiptrace run` reads strace's output through a pipe. With a temporary file, a full disk dropped whole trace lines while strace carried on, and a run could report a complete trace that left reads out.

A tracked file now counts as read when the command reads it under another name: after a rename of the file or of a directory above it, through a hard link, or through a symlink that is gone again. These runs used to report a complete trace without the file. The strace filter gains `rename`, `renameat`, `renameat2`, `link`, `linkat`, `symlink` and `symlinkat`.

`skiptrace run` works with Node.js and CMake on current kernels. Their event loop opens an io_uring, which made every such trace incomplete. The command now gets `ENOSYS` for `io_uring_setup` and falls back to calls the trace shows.

A tracked file that the command inherits as standard input, as in `skiptrace run ... -- wc -l < data.csv`, counts as read.

The HTML reports print paths and commands as typed, without joining characters such as `->`, and their transitions stop when the reader asks for reduced motion. The header and panels are solid, so nothing behind them is blurred.

The claims in an evidence bundle count in plain words, such as `job filters miss 1 observed tracked input`.

## 0.2.1 · 2026-12-19

Preview how a filter would handle recorded reads and missing paths. Projections count distinct job and path pairs. Incomplete evidence suppresses the preview.

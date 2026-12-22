# Changelog

## Unreleased

`skiptrace run` reads strace's output through a pipe. With a temporary file, a full disk dropped whole trace lines while strace carried on, and a run could report a complete trace that left reads out.

A tracked file now counts as read when the command reads it under another name: after a rename of the file or of a directory above it, through a hard link, or through a symlink that is gone again. These runs used to report a complete trace without the file. The strace filter gains `rename`, `renameat`, `renameat2`, `link`, `linkat`, `symlink` and `symlinkat`.

## 0.2.1 · 2026-12-19

Preview how a filter would handle recorded reads and missing paths. Projections count distinct job and path pairs. Incomplete evidence suppresses the preview.

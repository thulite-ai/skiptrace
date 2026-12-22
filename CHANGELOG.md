# Changelog

## Unreleased

`skiptrace run` reads strace's output through a pipe. With a temporary file, a full disk dropped whole trace lines while strace carried on, and a run could report a complete trace that left reads out.

## 0.2.1 · 2026-12-19

Preview how a filter would handle recorded reads and missing paths. Projections count distinct job and path pairs. Incomplete evidence suppresses the preview.

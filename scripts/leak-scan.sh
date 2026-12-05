#!/bin/sh
# leak-scan.sh: fail if the tracked tree or the commit history holds things a
# public checkout should not: absolute home-directory paths, private keys and
# access tokens, co-author trailers, closed-licence markers, and email
# addresses other than the project's own and documentation examples.
#
#   sh scripts/leak-scan.sh                  scan files and commit messages
#   FILTER_AUDIT_LEAK_EXTRA=FILE sh ...      also scan for the extended
#                                            regexes in FILE, one per line:
#                                            case-insensitive, or
#                                            case-sensitive with the prefix
#                                            "case:". Keep FILE outside the
#                                            repository; it is where a
#                                            private list of internal names
#                                            belongs.
#
# The character classes below (`b[y]`, `[A-Z ]*`) keep each pattern from
# matching this script's own text.
# Exit 0: no hits. Exit 1: hits (each printed as file:line:text, or
# commit:<sha>:line:text for commit messages and author lines).
set -eu

cd "$(dirname "$0")/.."

# Case-insensitive patterns.
CI_PATTERNS='co-authored-b[y]:
proprietar[y]|all rights reserve[d]'

# Case-sensitive patterns: home directories, private keys, access tokens.
CS_PATTERNS='/(home|Users|Volumes)/[A-Za-z]
-----BEGIN [A-Z ]*PRIVATE KEY-----
\bgh[pousr]_[A-Za-z0-9]{36,}
\bgithub_pat_[A-Za-z0-9_]{22,}
\bAKIA[0-9A-Z]{16}\b
\bxox[abprs]-[A-Za-z0-9-]{10,}
\bsk-(ant-|proj-)?[A-Za-z0-9_-]{32,}
\bhf_[A-Za-z0-9]{30,}
\bAIza[0-9A-Za-z_-]{35}'

# Email addresses, except the project's own and documentation examples.
EMAIL='[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b'
EMAIL_OK='@(thulite\.ca|example\.(com|org))'

scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    files=$(git ls-files -co --exclude-standard)
    mkdir "$scratch/commits"
    for sha in $(git rev-list --branches --tags 2>/dev/null || true); do
        git log -1 --format='author %an <%ae>%ncommitter %cn <%ce>%n%B' "$sha" \
            > "$scratch/commits/$sha"
    done
else
    files=$(find . -path ./target -prune -o -path ./.git -prune -o -type f -print | sed 's|^\./||')
fi

hits=0
scan_list() { # $1: list of paths, $2: grep flags, $3: pattern
    out=$(printf '%s\n' "$1" | while IFS= read -r f; do
        [ -n "$f" ] && [ -f "$f" ] && grep -I -n -H $2 -e "$3" -- "$f" || true
    done | sed "s|^$scratch/commits/|commit:|")
    if [ -n "$out" ]; then
        printf '%s\n' "$out"
        hits=$((hits + $(printf '%s\n' "$out" | wc -l)))
    fi
}
scan() { # $1: grep flags, $2: pattern
    scan_list "$files" "$1" "$2"
    if [ -d "$scratch/commits" ]; then
        scan_list "$(find "$scratch/commits" -type f)" "$1" "$2"
    fi
}

old_ifs=$IFS
IFS='
'
for p in $CI_PATTERNS; do scan -iE "$p"; done
for p in $CS_PATTERNS; do scan -E "$p"; done
IFS=$old_ifs

all_files=$files
if [ -d "$scratch/commits" ]; then
    all_files=$(printf '%s\n%s\n' "$files" "$(find "$scratch/commits" -type f)")
fi
emails=$(printf '%s\n' "$all_files" | while IFS= read -r f; do
    [ -n "$f" ] && [ -f "$f" ] && grep -I -n -H -E -o -e "$EMAIL" -- "$f" || true
done | grep -v -E -e "$EMAIL_OK" | sed "s|^$scratch/commits/|commit:|" || true)
if [ -n "$emails" ]; then
    printf '%s\n' "$emails"
    hits=$((hits + $(printf '%s\n' "$emails" | wc -l)))
fi

if [ -n "${FILTER_AUDIT_LEAK_EXTRA:-}" ]; then
    extra=0
    while IFS= read -r p; do
        case "$p" in
            '') ;;
            case:*) scan -E "${p#case:}"; extra=$((extra + 1)) ;;
            *) scan -iE "$p"; extra=$((extra + 1)) ;;
        esac
    done < "$FILTER_AUDIT_LEAK_EXTRA"
    echo "leak-scan: also scanned $extra private pattern(s)"
fi

if [ "$hits" -ne 0 ]; then
    echo "leak-scan: $hits hit(s)" >&2
    exit 1
fi
echo "leak-scan: 0 hits in $(printf '%s\n' "$files" | grep -c .) file(s) and $(git rev-list --branches --tags 2>/dev/null | wc -l) commit(s)"

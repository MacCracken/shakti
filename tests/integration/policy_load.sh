#!/usr/bin/env bash
# Integration test for refused policies: an unknown key or section, in the
# main file or in a fragment, through the real binary.
#
# load_policy accepts only root-owned files, so the files are made inside an
# unprivileged user namespace, where the caller's own uid maps to 0. Three
# tiers, each SKIPped where the host cannot do it:
#   1. no root at all: a world-readable file the host's root owns
#      (/etc/os-release, whose lines are keys shakti does not know). A
#      non-root caller must not be shown a line of it.
#   2. `unshare -Ur` (or real root): -c on good and bad policies + fragments.
#   3. `unshare -Ur --map-auto` + setpriv: the shipped shape, a setuid-root
#      shakti run by another uid on a file only root can read. Made under
#      build/, because /tmp is often mounted nosuid, where the setuid bit does
#      nothing and the test would pass without testing anything.
#
# Exit 0 = passed or skipped; 1 = a real failure.

set -u
BIN="${1:-build/shakti}"
PASS=0
FAIL=0

ok() { PASS=$((PASS + 1)); }
bad() {
    FAIL=$((FAIL + 1))
    echo "FAIL: $1"
    echo "  expected: $2"
    echo "  actual:   $3"
}
is() { if [ "$2" = "$3" ]; then ok; else bad "$1" "$3" "$2"; fi; }
lacks() { case "$2" in *"$3"*) bad "$1" "no '$3'" "$2" ;; *) ok ;; esac; }

GENERIC="shakti: failed to load policy"

# ── Tier 1: a non-root caller sees no reason ──────────────────────────
if [ "$(id -u)" != "0" ] && [ -r /etc/os-release ] \
    && [ "$(stat -L -c %u /etc/os-release)" = "0" ]; then
    echo "Tier 1: non-root caller, root-owned file"
    out=$("$BIN" -c -p /etc/os-release 2>&1)
    is "non-root -c on a refused file exits 1" "$?" "1"
    is "non-root caller gets the generic message only" "$out" "$GENERIC"
else
    echo "SKIP: tier 1 (running as root, or no root-owned /etc/os-release)"
fi

# ── Tier 2: root sees which key, which line, which file ───────────────
ROOT=""
if [ "$(id -u)" = "0" ]; then
    ROOT="env"
elif command -v unshare >/dev/null 2>&1 && unshare -Ur true >/dev/null 2>&1; then
    ROOT="unshare -Ur"
fi
DIR="$(mktemp -d /tmp/shakti-policy-XXXXXX)"
SDIR="$(mktemp -d "$PWD/build/policy-load-XXXXXX")"
trap 'rm -rf "$DIR" "$SDIR"' EXIT
chmod 0755 "$DIR"
if [ -n "$ROOT" ]; then
    echo "Tier 2: root caller ($ROOT)"
    mkdir "$DIR/d"
    printf '[[rules]]\nuser = "a"\ncommands = ["/bin/x"]\ndeny_comands = ["/bin/y"]\n' > "$DIR/bad.toml"
    printf '[defaults]\ninclude_dir = "%s"\n' "$DIR/d" > "$DIR/main.toml"
    printf '[[rules]]\nuser = "a"\ncommands = ["/bin/x"]\n' > "$DIR/d/00-good.toml"

    out=$($ROOT "$BIN" -c -p "$DIR/bad.toml" 2>&1)
    is "-c on an unknown key exits 1" "$?" "1"
    is "-c names the file, line and key" "$out" \
        "$GENERIC: $DIR/bad.toml: line 4: unknown key 'deny_comands' in [[rules]]"

    out=$($ROOT "$BIN" -c -p "$DIR/main.toml" 2>&1)
    is "-c with a good fragment exits 0" "$?" "0"
    is "-c with a good fragment has nothing to say" "$out" "No issues found."

    # One bad fragment refuses the policy, the good fragment's rules included.
    printf '[[rule]]\nuser = "a"\n' > "$DIR/d/10-bad.toml"
    out=$($ROOT "$BIN" -c -p "$DIR/main.toml" 2>&1)
    is "-c with a bad fragment exits 1" "$?" "1"
    is "-c names the fragment" "$out" \
        "$GENERIC: $DIR/d/10-bad.toml: line 1: unknown section [[rule]]"
    out=$($ROOT "$BIN" -l -p "$DIR/main.toml" 2>&1)
    is "-l with a bad fragment exits 1" "$?" "1"
    lacks "-l lists nothing from the good fragment" "$out" "/bin/x"
else
    echo "SKIP: tier 2 (no unprivileged user namespaces)"
fi

# ── Tier 3: setuid-root shakti, other caller, root-only file ──────────
as1="unshare -Ur --map-auto setpriv --reuid=1 --regid=1 --clear-groups"
chmod 0755 "$SDIR"
cp "$BIN" "$SDIR/shakti"
chmod 4755 "$SDIR/shakti"
printf '[[rules]]\nuser = "a"\ncommands = ["/bin/x"]\n' > "$SDIR/valid"
printf 'c2VjcmV0LWtleS1tYXRlcmlhbA==\n' > "$SDIR/secret"
chmod 0600 "$SDIR/valid" "$SDIR/secret"
# The setuid bit has taken effect only if uid 1 can have a file checked that
# it cannot open itself. Otherwise the tier would prove nothing, so skip it.
if [ "$(id -u)" != "0" ] && command -v setpriv >/dev/null 2>&1 \
    && $as1 true >/dev/null 2>&1 \
    && ! $as1 cat "$SDIR/valid" >/dev/null 2>&1 \
    && [ "$($as1 "$SDIR/shakti" -c -p "$SDIR/valid" 2>&1)" = "No issues found." ]; then
    echo "Tier 3: setuid-root binary, caller uid 1, file mode 0600"
    out=$($as1 "$SDIR/shakti" -c -p "$SDIR/secret" 2>&1)
    is "a setuid shakti does not show a caller a file they cannot read" "$out" "$GENERIC"
    out=$(unshare -Ur --map-auto "$SDIR/shakti" -c -p "$SDIR/secret" 2>&1)
    is "control: root is shown that same line" "$out" \
        "$GENERIC: $SDIR/secret: line 1: key 'c2VjcmV0LWtleS1tYXRlcmlhbA' is before the first section"
else
    echo "SKIP: tier 3 (no subuid range, no setpriv, or the setuid bit has no effect here)"
fi

echo "policy_load: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then exit 1; fi
exit 0

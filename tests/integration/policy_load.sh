#!/usr/bin/env bash
# Integration test for which policy is loaded, and which is refused, through
# the real binary: -p from a caller who is not root, an unknown key or an
# unreadable value in the main file or a fragment, and who is told why.
#
# load_policy accepts only root-owned files, so the files are made inside an
# unprivileged user namespace, where the caller's own uid maps to 0. Three
# tiers, each SKIPped where the host cannot do it:
#   1. no root at all: every form of -p is refused to a non-root caller.
#   2. `unshare -Ur` (or real root): -c on good and bad policies + fragments.
#   3. a mount namespace with an /etc of its own + setpriv: the shipped
#      shape, a setuid-root shakti run by uid 1 on the installed policy.
#      Made under build/, because /tmp is often mounted nosuid, where the
#      setuid bit does nothing and the test would pass without testing
#      anything.
#
# Exit 0 = passed or skipped; 1 = a real failure.

set -u
BIN="${1:-build/shakti}"
HERE="$PWD"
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

has() { case "$2" in *"$3"*) ok ;; *) bad "$1" "text '$3'" "$2" ;; esac; }

GENERIC="shakti: failed to load policy"
ROOT_ONLY="shakti: -p is for root only"

# The caller is refused, told why, and shown nothing of the file.
refused_p() {
    local desc="$1" out="$2" rc="$3"
    is "$desc: exits 1" "$rc" "1"
    has "$desc: says who -p is for" "$out" "$ROOT_ONLY"
    lacks "$desc: shows nothing of the file" "$out" "NAME"
}

# ── Tier 1: -p is for root ──────────────────────────
if [ "$(id -u)" != "0" ]; then
    echo "Tier 1: -p from a non-root caller"
    out=$("$BIN" -c -p /etc/os-release 2>&1);        refused_p "-c -p FILE" "$out" "$?"
    out=$("$BIN" -p /etc/os-release -c 2>&1);        refused_p "-p FILE -c" "$out" "$?"
    out=$("$BIN" -l --policy /etc/os-release 2>&1);  refused_p "-l --policy FILE" "$out" "$?"
    out=$("$BIN" -p /etc/os-release id 2>&1);        refused_p "-p FILE id" "$out" "$?"
    out=$("$BIN" -p /etc/os-release 2>&1);           refused_p "-p FILE alone" "$out" "$?"
    out=$("$BIN" -k -p /etc/os-release 2>&1);        refused_p "-k -p FILE" "$out" "$?"
    # The default path spelled out is still -p: one rule, no exceptions.
    out=$("$BIN" -c -p /etc/agnos/sudoers.toml 2>&1); refused_p "-c -p DEFAULT" "$out" "$?"
else
    echo "SKIP: tier 1 (running as root)"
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

    printf '[[rules]]\nuser = "a"\ncommands = "/bin/x"\n' > "$DIR/type.toml"
    out=$($ROOT "$BIN" -c -p "$DIR/type.toml" 2>&1)
    is "-c on a list without brackets exits 1" "$?" "1"
    is "-c says what the value should be" "$out" \
        "$GENERIC: $DIR/type.toml: line 3: 'commands' needs a list, as in [\"a\", \"b\"]"

    # 256 KiB is the read buffer. Cut there, this rule has lost its deny list.
    { printf '[[rules]]\nuser = "a"\ncommands = []\n'
      head -c 262144 /dev/zero | tr '\0' '\n'
      printf 'deny_commands = ["/bin/y"]\n'; } > "$DIR/big.toml"
    out=$($ROOT "$BIN" -c -p "$DIR/big.toml" 2>&1)
    is "-c on a file too big to read whole exits 1" "$?" "1"
    is "-c says the file is too big" "$out" "$GENERIC: $DIR/big.toml: file is 256 KiB or larger"

    # A relative include_dir would be looked up from the CALLER's directory.
    printf '[defaults]\ninclude_dir = "d"\n[[rules]]\nuser = "a"\n' > "$DIR/rel.toml"
    out=$(cd "$DIR" && $ROOT "$HERE/$BIN" -c -p "$DIR/rel.toml" 2>&1)
    is "-c on a relative include_dir exits 1" "$?" "1"
    is "-c says include_dir must be absolute" "$out" \
        "$GENERIC: $DIR/rel.toml: line 2: 'include_dir' needs a path that starts with /"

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
    cp "$DIR/big.toml" "$DIR/d/10-bad.toml"
    out=$($ROOT "$BIN" -c -p "$DIR/main.toml" 2>&1)
    is "-c names a fragment that is too big" "$out" "$GENERIC: $DIR/d/10-bad.toml: file is 256 KiB or larger"
else
    echo "SKIP: tier 2 (no unprivileged user namespaces)"
fi

# ── Tier 3: setuid-root shakti and the installed policy ───────────────
ETC="$SDIR/etc"
POLICY="$ETC/agnos/sudoers.toml"
OTHER="$SDIR/other.toml"
mkdir -p "$ETC/agnos"
chmod 0755 "$SDIR" "$ETC" "$ETC/agnos"
cp "$BIN" "$SDIR/shakti"
chmod 4755 "$SDIR/shakti"
printf 'root:x:0:0:root:/root:/bin/sh\nu1:x:1:1::/:/bin/sh\n' > "$ETC/passwd"
printf 'root:x:0:\nu1:x:1:\n' > "$ETC/group"
NS="unshare -Urm --map-auto"
if [ "$(id -u)" = "0" ]; then NS="unshare -m"; fi
# as_root / as_u1 ARGS...: run the setuid shakti with $ETC mounted on /etc.
# u1 PROGRAM ARGS...: any program, as uid 1.
as_root() { $NS sh -c 'mount --bind "$0" /etc && exec "$@"' "$ETC" "$SDIR/shakti" "$@"; }
u1() {
    $NS sh -c 'mount --bind "$0" /etc && exec setpriv --reuid=1 --regid=1 --clear-groups "$@"' \
        "$ETC" "$@"
}
as_u1() { u1 "$SDIR/shakti" "$@"; }
put() { printf "$2" > "$1"; chmod 0600 "$1"; }
HEAD='[defaults]\nrequire_auth = false\naudit_log = false\n[[rules]]\nuser = "*"\nrequire_auth = false\n'

put "$POLICY" "${HEAD}commands = [\"/usr/bin/id -u\"]\n"
put "$OTHER" "${HEAD}commands = [\"/usr/bin/id -u\", \"/usr/bin/whoami\"]\n"

# Whether the setuid bit has an effect here is asked of a setuid copy of
# `id`, not of shakti: a broken shakti would read as a host that cannot, and
# the tier would be skipped.
if command -v setpriv >/dev/null 2>&1 && [ -x /usr/bin/id ] && [ -x /usr/bin/whoami ] \
    && cp /usr/bin/id "$SDIR/id" && chmod 4755 "$SDIR/id" \
    && [ "$(u1 "$SDIR/id" -u 2>/dev/null)" = "0" ]; then
    echo "Tier 3: setuid-root binary, caller uid 1, its own /etc"

    # The policy is mode 0600: uid 1 reads it only through the setuid bit.
    # (-c prints warnings here: the rules need no password.)
    as_u1 -c >/dev/null 2>&1
    is "-c reads the installed policy" "$?" "0"

    # Without -p nothing changes for a non-root caller.
    is "the installed policy still runs a command it allows" "$(as_u1 /usr/bin/id -u 2>/dev/null)" "0"
    has "-l still lists the installed policy" "$(as_u1 -l 2>&1)" "/usr/bin/id"
    out=$(as_u1 /usr/bin/whoami 2>/dev/null)
    is "the installed policy still denies the rest: exits 1" "$?" "1"
    is "the installed policy still denies the rest" "$out" ""

    # With -p: not the named file, and not a quiet fall back to the installed
    # one either, which allows `id`.
    out=$(as_u1 -p "$OTHER" /usr/bin/whoami 2>/dev/null)
    is "-p FILE does not run what FILE allows: exits 1" "$?" "1"
    is "-p FILE does not run what FILE allows" "$out" ""
    out=$(as_u1 -p "$OTHER" /usr/bin/id -u 2>/dev/null)
    is "-p FILE does not fall back to the installed policy: exits 1" "$?" "1"
    is "-p FILE does not fall back to the installed policy" "$out" ""
    has "-p FILE says why" "$(as_u1 -p "$OTHER" /usr/bin/id -u 2>&1)" "$ROOT_ONLY"
    has "-c -p FILE says why" "$(as_u1 -c -p "$OTHER" 2>&1)" "$ROOT_ONLY"
    lacks "-l -p FILE lists nothing" "$(as_u1 -l -p "$OTHER" 2>&1)" "whoami"

    # Root keeps -p.
    is "root: -p FILE runs what FILE allows" "$(as_root -p "$OTHER" /usr/bin/whoami 2>/dev/null)" "root"
    as_root -c -p "$OTHER" >/dev/null 2>&1
    is "root: -c -p FILE" "$?" "0"
    has "root: -l -p FILE" "$(as_root -l -p "$OTHER" 2>&1)" "/usr/bin/whoami"

    # The reason for a refusal quotes the policy, which uid 1 cannot read.
    put "$POLICY" 'c2VjcmV0 = 1\n'
    is "an unreadable policy is not quoted to uid 1" "$(as_u1 -c 2>&1)" "$GENERIC"
    is "control: root is shown that same line" "$(as_root -c 2>&1)" \
        "$GENERIC: /etc/agnos/sudoers.toml: line 1: key 'c2VjcmV0' is before the first section"
else
    echo "SKIP: tier 3 (no subuid range, no setpriv, or the setuid bit has no effect here)"
fi

echo "policy_load: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then exit 1; fi
exit 0

#!/usr/bin/env bash
# Integration test for how shakti learns that a child ended: the password
# helper's verdict and the exit status of a command on a PTY. Whoever starts
# shakti can ignore SIGCHLD, and execve keeps that; the kernel then reaps
# shakti's children itself and their exit status is gone. Also: su as uid 0,
# which asks for no password, and how long a password is remembered.
#
# The caller must be root for -p and the policy must be root's, so all of it
# runs in a user namespace. Two tiers, each SKIPped where the host cannot:
#   1. `unshare -Ur` (or real root).
#   2. `unshare -Urm --map-auto` (or real root + a mount namespace): an /etc
#      and a /var/run of its own. In it the PTY checks need a /dev/ptmx that opens, and the
#      password checks a unix_chkpwd that can check the password there.
#
# What the host can do is found out WITHOUT shakti. Asked through shakti, a
# broken one would read as a host that cannot, and the suite would pass.
#
# Exit 0 = passed or skipped; 1 = a real failure.

set -u
BIN="${1:-build/shakti}"
PASS=0
FAIL=0

is() {
    if [ "$2" = "$3" ]; then PASS=$((PASS + 1)); return; fi
    FAIL=$((FAIL + 1))
    echo "FAIL: $1"
    echo "  expected: $3"
    echo "  actual:   $2"
}

PROBE="build/auth-probe"
if ! cyrius build tests/integration/auth_probe.cyr "$PROBE" >/dev/null 2>&1; then
    echo "FAIL: auth_probe did not compile"
    exit 1
fi

DIR="$(mktemp -d "$PWD/build/auth-XXXXXX")"
trap 'rm -rf "$DIR"' EXIT
CACHE="$DIR/run/agnos/sudo"
mkdir -p "$DIR/log" "$DIR/etc" "$CACHE"
chmod 0755 "$DIR" "$DIR/log" "$DIR/etc" "$DIR/run" "$DIR/run/agnos"
chmod 0700 "$CACHE"
cat > "$DIR/policy.toml" <<EOF
[defaults]
audit_log = false
session_log_dir = "$DIR/log"

[[rules]]
user = "root"
run_as = "root"
commands = ["/bin/sh *"]
require_auth = false
log_session = true

[[rules]]
user = "root"
run_as = "root"
commands = ["/usr/bin/cat *"]
require_auth = false

[[rules]]
user = "root"
run_as = "root"
commands = ["/usr/bin/true"]
EOF
chmod 0644 "$DIR/policy.toml"

NS1=""; NS2=""
if [ "$(id -u)" = "0" ]; then
    NS1="env"
    unshare -m true >/dev/null 2>&1 && NS2="unshare -m"
else
    unshare -Ur true >/dev/null 2>&1 && NS1="unshare -Ur"
    unshare -Urm --map-auto true >/dev/null 2>&1 && NS2="unshare -Urm --map-auto"
fi

if [ -n "$NS1" ]; then
    echo "Tier 1: uid 0 ($NS1)"
    # su never asks uid 0 for a password, so its exit 0 would accept any.
    is "su_authenticate as uid 0 does not answer yes" \
        "$($NS1 "$PROBE" su root surely-not-the-password 2>/dev/null)" "-20"
else
    echo "SKIP: tier 1 (no unprivileged user namespaces)"
fi

# The hash is `openssl passwd -6 -salt shakti hunter2`.
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$DIR/etc/passwd"
printf 'root:x:0:\n' > "$DIR/etc/group"
printf 'root:%s:1::::::\n' '$6$shakti$qlcxKZT2P.dh7NCeP8WBDsNNCgRULGky4qzT8Q0egv3iRhd5F1U07MNaC0mx3os7PfP0Ymik/d8TQYiOV5Xiv.' > "$DIR/etc/shadow"
[ -d /etc/pam.d ] && cp -r /etc/pam.d "$DIR/etc/"
# A su that lets root in without unix_chkpwd, as one without PAM does. The
# stack that a distribution ships may run that helper for its account check.
mkdir -p "$DIR/etc/pam.d"
printf 'auth sufficient pam_rootok.so\naccount required pam_permit.so\nsession required pam_permit.so\n' \
    > "$DIR/etc/pam.d/su"
MOUNTS='mount --bind "$0/etc" /etc && mount --bind "$0/run" /var/run || exit 126'
in_etc() { $NS2 sh -c "$MOUNTS"'; exec "$@"' "$DIR" "$@"; }
status() { in_etc "$@" </dev/null >/dev/null 2>&1; echo $?; }

# The helper that lib/pam.cyr would take: the first of these it can open.
CHKPWD=""
for cand in /usr/sbin/unix_chkpwd /usr/bin/unix_chkpwd; do
    [ -r "$cand" ] && { CHKPWD="$cand"; break; }
done
# The same /etc, and a helper that is there but cannot be run.
without_helper() {
    $NS2 sh -c "$MOUNTS"'
        if [ -n "$1" ]; then mount --bind /dev/null "$1" || exit 126; fi
        shift; exec "$@"' "$DIR" "$CHKPWD" "$@"
}

# shakti gives a command the target's groups, which a user namespace can forbid.
if [ -n "$NS2" ] \
    && [ "$(status sh -c 'read -r groups < /proc/self/setgroups && [ "$groups" = allow ]')" = "0" ]; then
    echo "Tier 2: uid 0 with its own /etc and /var/run ($NS2)"
    P="$DIR/policy.toml"

    if [ "$(status sh -c '[ -c /dev/ptmx ] && : <>/dev/ptmx')" = "0" ]; then
        is "a command on a PTY: success" "$(status "$BIN" -p "$P" /bin/sh -c 'exit 0')" "0"
        is "a command on a PTY: its exit status" "$(status "$BIN" -p "$P" /bin/sh -c 'exit 7')" "7"
        is "a command on a PTY: its signal" "$(status "$BIN" -p "$P" /bin/sh -c 'kill -9 $$')" "137"
        is "the same, SIGCHLD ignored by the caller: exit status" \
            "$(status "$PROBE" ignore-sigchld "$BIN" -p "$P" /bin/sh -c 'exit 7')" "7"
        is "the same, SIGCHLD ignored by the caller: signal" \
            "$(status "$PROBE" ignore-sigchld "$BIN" -p "$P" /bin/sh -c 'kill -9 $$')" "137"
        is "the session log has the status too" \
            "$(cat "$DIR"/log/*.log | grep -c 'session end status=7 ')" "2"
    else
        echo "SKIP: commands on a PTY (/dev/ptmx does not open here)"
    fi

    # SIGCHLD is signal 17: the low bit of the fifth digit from the right.
    ignored=$(in_etc "$PROBE" ignore-sigchld "$BIN" -p "$P" /usr/bin/cat /proc/self/status 2>/dev/null \
        | sed -n 's/^SigIgn:[[:space:]]*[0-9a-f]*\([0-9a-f]\)[0-9a-f]\{4\}$/\1/p')
    case "$ignored" in [02468ace]) ignored="default" ;; esac
    is "the command starts with SIGCHLD at its default" "$ignored" "default"

    # again PASSWORD COMMAND...: the exit status, and "refused" if shakti
    # said that the password was the reason. login: the same, with nothing
    # remembered from before.
    login() { rm -f "$CACHE"/*; again "$@"; }
    again() {
        pw="$1"; shift
        out=$(printf '%s\n' "$pw" | "$@" "$BIN" -p "$P" /usr/bin/true 2>&1 >/dev/null)
        rc=$?
        case "$out" in *"shakti: authentication failure"*) echo "$rc refused" ;; *) echo "$rc" ;; esac
    }
    # The helper itself, asked as lib/pam.cyr asks it: the password and a NUL.
    if [ -n "$CHKPWD" ] && printf 'hunter2\0' | in_etc "$CHKPWD" root nullok >/dev/null 2>&1; then
        is "the right password" "$(login hunter2 in_etc)" "0"
        is "a wrong password" "$(login hunter3 in_etc)" "1 refused"
        is "the right password, SIGCHLD ignored by the caller" \
            "$(login hunter2 in_etc "$PROBE" ignore-sigchld)" "0"
        is "a wrong password, SIGCHLD ignored by the caller" \
            "$(login hunter3 in_etc "$PROBE" ignore-sigchld)" "1 refused"

        is "a password is remembered" "$(login hunter2 in_etc), $(again '' in_etc)" "0, 0"
        is "-k forgets it" "$(: | in_etc "$BIN" -k 2>/dev/null; echo $?), $(again '' in_etc)" "0, 1 refused"
    else
        echo "SKIP: password check (unix_chkpwd cannot check one here)"
    fi

    # Without a working helper the fallback is su, and su lets uid 0 in
    # unasked. The first part shows that it does so here.
    if without_helper /usr/bin/su -c true root </dev/null >/dev/null 2>&1; then
        is "uid 0 and no working unix_chkpwd: a wrong password" \
            "$(login hunter3 without_helper)" "1 refused"
    else
        echo "SKIP: password check without unix_chkpwd (su does not let uid 0 in unasked here)"
    fi
else
    echo "SKIP: tier 2 (no subuid range, or no mount namespace)"
fi

echo "auth: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then exit 1; fi
exit 0

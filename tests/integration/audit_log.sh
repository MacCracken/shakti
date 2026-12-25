#!/usr/bin/env bash
# Integration test for the record of a command: a caller must not be able to
# run one without a line in /var/log/agnos/sudo.log, nor a logged session
# without a transcript. A file size limit does that when SIGXFSZ is ignored or
# blocked: the write fails and nothing says so. All three survive execve,
# setuid included, so the caller chooses them.
#
# Needs a setuid-root shakti run by uid 1 and an /etc and a /var/log of its
# own, so it runs in a mount namespace (`unshare -Urm --map-auto`, or
# `unshare -m` as real root) and is SKIPped where the host cannot do that.
# Made under build/, because /tmp is often mounted nosuid.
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

DIR="$(mktemp -d "$PWD/build/audit-log-XXXXXX")"
trap 'rm -rf "$DIR"' EXIT
LOG="$DIR/log/agnos/sudo.log"
SESS="$DIR/log/agnos/sessions"
mkdir -p "$DIR/etc/agnos" "$SESS"
chmod 0755 "$DIR" "$DIR/etc" "$DIR/etc/agnos" "$DIR/log" "$DIR/log/agnos"
chmod 0700 "$SESS"
printf 'root:x:0:0:root:/root:/bin/sh\nu1:x:1:1::/:/bin/sh\n' > "$DIR/etc/passwd"
printf 'root:x:0:\nu1:x:1:\n' > "$DIR/etc/group"
cat > "$DIR/etc/agnos/sudoers.toml" <<EOF
[defaults]
require_auth = false

[[rules]]
user = "u1"
commands = ["/usr/bin/id -u", "/usr/bin/cat /proc/self/limits"]
require_auth = false

[[rules]]
user = "u1"
commands = ["/bin/sh *"]
require_auth = false
log_session = true

[[rules]]
user = "u1"
commands = ["/usr/bin/id -un"]
require_auth = false
log_session = true
log_input = true
EOF
chmod 0600 "$DIR/etc/agnos/sudoers.toml"
for f in shakti id; do
    if [ "$f" = shakti ]; then cp "$BIN" "$DIR/$f"; else cp /usr/bin/id "$DIR/$f" 2>/dev/null; fi
    chmod 4755 "$DIR/$f" 2>/dev/null
done

NS="unshare -Urm --map-auto"
if [ "$(id -u)" = "0" ]; then NS="unshare -m"; fi
# SETUP is run as uid 0 in the namespace, before the caller starts.
SETUP=":"
in_ns() {
    $NS sh -c 'mount --bind "$1/etc" /etc && mount --bind "$1/log" /var/log && eval "$2" || exit 126
        shift 2; exec "$@"' sh "$DIR" "$SETUP" "$@"
}
U1="$(command -v setpriv) --reuid=1 --regid=1 --clear-groups"
# start LIMITS SIGNAL PROGRAM ARGS...: PROGRAM as uid 1, under the limits that
# the shell commands LIMITS set and with SIGNAL ("ignore-sigxfsz",
# "block-sigxfsz") set by the probe, or "-" for none.
start() {
    limits="$1"; how="$2"; shift 2
    if [ "$how" = "-" ]; then set -- $U1 "$@"; else set -- "$PROBE" "$how" $U1 "$@"; fi
    in_ns sh -c "$limits"'; exec "$@"' sh "$@" </dev/null
}

if ! command -v setpriv >/dev/null 2>&1 || [ ! -x /usr/bin/id ] || [ ! -x /usr/bin/cat ] \
    || [ "$(start : - "$DIR/id" -u 2>/dev/null)" != "0" ]; then
    echo "SKIP: audit log (no subuid range, no setpriv, or the setuid bit has no effect here)"
    exit 0
fi

# run LIMITS SIGNAL COMMAND...: how shakti ended, what the command printed,
# and the number of audit lines and whole transcripts on record.
run() {
    rm -f "$LOG" "$SESS"/*
    limits="$1"; how="$2"; shift 2
    out=$(start "$limits" "$how" "$DIR/shakti" "$@" 2>/dev/null); rc=$?
    out=$(printf '%s' "$out" | tr -d '\r')
    lines=0; [ -f "$LOG" ] && lines=$(grep -c ' u1 : .*COMMAND=' "$LOG")
    echo "exit $rc, printed ${out:-nothing}, $lines line(s), $(cat "$SESS"/*.log 2>/dev/null | grep -c 'session end') transcript(s)"
}

LOGGED="exit 0, printed 0, 1 line(s), 0 transcript(s)"
LOGGED_S="exit 0, printed 0, 1 line(s), 1 transcript(s)"
# 153 is 128 + SIGXFSZ: shakti ended at its own log, before the command.
NOTHING="exit 153, printed nothing, 0 line(s), 0 transcript(s)"
SOFT="ulimit -S -f 0"
HARD="ulimit -f 0"
PTY=0
[ "$(in_ns sh -c '[ -c /dev/ptmx ] && : <>/dev/ptmx && echo yes' 2>/dev/null)" = "yes" ] && PTY=1
[ "$PTY" = 1 ] || echo "SKIP: logged sessions (/dev/ptmx does not open here)"

is "control: no limit" "$(run : - /usr/bin/id -u)" "$LOGGED"
[ "$PTY" = 1 ] && is "control: no limit, a logged session" "$(run : - /bin/sh -c 'id -u')" "$LOGGED_S"

# Anyone may lift a soft limit, so the command runs and is on record.
for how in - ignore-sigxfsz block-sigxfsz; do
    is "soft limit 0, signal: $how" "$(run "$SOFT" $how /usr/bin/id -u)" "$LOGGED"
    [ "$PTY" = 1 ] && is "soft limit 0, signal: $how, a logged session" \
        "$(run "$SOFT" $how /bin/sh -c 'id -u')" "$LOGGED_S"
done

# A hard limit takes CAP_SYS_RESOURCE on the host, which uid 0 of a user
# namespace does not have. Where it cannot be lifted nothing may run.
if in_ns sh -c 'ulimit -f 0; ulimit -f unlimited' >/dev/null 2>&1; then
    echo "a hard limit can be lifted here"
else
    echo "a hard limit cannot be lifted here"
    LOGGED="$NOTHING"; LOGGED_S="$NOTHING"
fi
for how in - ignore-sigxfsz block-sigxfsz; do
    is "hard limit 0, signal: $how" "$(run "$HARD" $how /usr/bin/id -u)" "$LOGGED"
    [ "$PTY" = 1 ] && is "hard limit 0, signal: $how, a logged session" \
        "$(run "$HARD" $how /bin/sh -c 'id -u')" "$LOGGED_S"
done

# The limit is lifted for shakti's own files. The command has the caller's.
fsize() { sed -n 's/^Max file size *\([^ ]*\) *\([^ ]*\) .*/\1 \2/p'; }
for limits in "ulimit -S -f 4096" "ulimit -f 8192; ulimit -S -f 4096"; do
    want=$(start "$limits" - /usr/bin/cat /proc/self/limits 2>/dev/null | fsize)
    case "$want" in ""|unlimited*) want="a limit" ;; esac
    is "the command has the caller's limit: $limits" \
        "$(start "$limits" - "$DIR/shakti" /usr/bin/cat /proc/self/limits 2>/dev/null | fsize)" "$want"
    [ "$PTY" = 1 ] && is "the command on a PTY has the caller's limit: $limits" \
        "$(start "$limits" - "$DIR/shakti" /bin/sh -c 'cat /proc/self/limits' 2>/dev/null | fsize)" "$want"
done

# A disk with one page. A transcript fits, a second file does not.
SETUP='mount -t tmpfs -o size=4k,mode=700 none /var/log/agnos/sessions'
full='cd /var/log/agnos/sessions && echo x > a && : > b && ! echo x > b'
# on_disk COMMAND...: what the command printed, or shakti's own complaint.
on_disk() { start : - "$DIR/shakti" "$@" 2>&1 | tr -d '\r' | grep -v '\[INFO\]'; }
REFUSED="shakti: cannot write the session log; refusing"
if [ "$PTY" = 1 ] && in_ns sh -c "$full" >/dev/null 2>&1; then
    is "control: room for the transcript" "$(on_disk /bin/sh -c 'id -u')" "0"
    is "no room for the keystroke log" "$(on_disk /usr/bin/id -un)" "$REFUSED"
    SETUP="$SETUP"' && { echo x > /var/log/agnos/sessions/full; }'
    is "no room for the transcript" "$(on_disk /bin/sh -c 'id -u')" "$REFUSED"
else
    echo "SKIP: a full disk (no PTY, or a small tmpfs cannot be mounted here)"
fi

echo "audit_log: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then exit 1; fi
exit 0

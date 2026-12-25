#!/usr/bin/env bash
# Integration tests for shakti's CLI surface that do NOT require root.
#
# Covers CLI paths where no policy load is attempted:
#   --version, --help, no args, unknown option.
#
# The paths that need a root-owned policy are in the suites that this one runs
# at its end, in user namespaces: --list, --check and --policy in
# policy_load.sh, the password, --invalidate and the exit status of a command
# in auth.sh, and what a command leaves on record in audit_log.sh. Each prints
# SKIP for what the host does not allow.
#
# Exit codes:
#   0 — all assertions passed
#   1 — at least one assertion failed
#
# Usage: sh tests/integration/cli.sh [path/to/shakti]
#   Default binary path: build/shakti

set -u
BIN="${1:-build/shakti}"

if [ ! -x "$BIN" ]; then
    echo "error: $BIN not executable; build first (cyrius build src/main.cyr build/shakti)" >&2
    exit 2
fi

PASS=0
FAIL=0

assert() {
    local desc="$1"
    local actual="$2"
    local expected="$3"
    if [ "$actual" = "$expected" ]; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: $desc"
        echo "  expected: $expected"
        echo "  actual:   $actual"
    fi
}

assert_contains() {
    local desc="$1"
    local haystack="$2"
    local needle="$3"
    case "$haystack" in
        *"$needle"*)
            PASS=$((PASS + 1))
            ;;
        *)
            FAIL=$((FAIL + 1))
            echo "FAIL: $desc"
            echo "  expected substring: $needle"
            echo "  actual:             $haystack"
            ;;
    esac
}

# ── --version ──────────────────────────
out=$("$BIN" --version 2>&1)
rc=$?
assert "--version exit code" "$rc" "0"
assert_contains "--version stdout mentions cyrius port" "$out" "cyrius port"
# Check the version string matches VERSION file.
expected_ver=$(cat VERSION 2>/dev/null | tr -d '[:space:]')
assert_contains "--version stdout contains VERSION file value" "$out" "$expected_ver"

# Short flag alias
out_v=$("$BIN" -V 2>&1)
assert "-V exit code" "$?" "0"
assert "-V matches --version" "$out_v" "$out"

# ── --help ──────────────────────────
out=$("$BIN" --help 2>&1)
assert "--help exit code" "$?" "0"
assert_contains "--help includes Usage line" "$out" "Usage: shakti"
assert_contains "--help documents --user" "$out" "--user"
assert_contains "--help documents --policy" "$out" "--policy"
assert_contains "--help documents --check" "$out" "--check"

out_h=$("$BIN" -h 2>&1)
assert "-h matches --help" "$out_h" "$out"

# ── no args ──────────────────────────
out=$("$BIN" 2>&1)
rc=$?
assert "no args exits 1" "$rc" "1"
assert_contains "no args prints usage" "$out" "Usage: shakti"

# ── unknown option ──────────────────────────
out=$("$BIN" --nonesuch 2>&1)
rc=$?
assert "unknown option exits 1" "$rc" "1"
assert_contains "unknown option names itself in error" "$out" "--nonesuch"

# ── -- delimits positional args ──────────────────────────
# `shakti -- -foo` should treat "-foo" as the command, not an option.
# Since we're running as non-root, the evaluate path will fail, but the
# parse should not reject -foo as an unknown option.
out=$("$BIN" -- -foo 2>&1)
# Whatever the exit, the error should NOT be "unknown option"
case "$out" in
    *"unknown option"*)
        FAIL=$((FAIL + 1))
        echo "FAIL: -- delimiter didn't suppress option parsing"
        echo "  actual: $out"
        ;;
    *)
        PASS=$((PASS + 1))
        ;;
esac

# ── dist/shakti.cyr consumer probe ──────────────────────────
# Compiles + runs tests/integration/consumer_probe.cyr against
# dist/shakti.cyr to verify the bundle is consumable as a dep.
# If this fails after editing src/*.cyr, regenerate the bundle:
#     cyrius distlib
PROBE_BIN="build/consumer-probe"
if cyrius build tests/integration/consumer_probe.cyr "$PROBE_BIN" >/dev/null 2>&1; then
    probe_out=$("$PROBE_BIN" 2>&1)
    probe_rc=$?
    assert "consumer probe exits 0" "$probe_rc" "0"
    assert "consumer probe prints OK" "$probe_out" "consumer probe OK"
else
    FAIL=$((FAIL + 1))
    echo "FAIL: consumer probe did not compile against dist/shakti.cyr"
    echo "  → regenerate the bundle with: cyrius distlib"
fi

# ── capability drop (ADR-007) ──────────────────────────
# Delegated to caps_drop.sh: verifies the live capability narrowing via
# an unprivileged user namespace (or the full exec path under root), and
# SKIPs cleanly where neither is available. Its own pass/fail summary is
# printed above; here we only fold its exit status into ours.
SCRIPT_DIR=$(dirname "$0")
if sh "$SCRIPT_DIR/caps_drop.sh" "$BIN"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL: caps_drop.sh reported a capability-drop failure"
fi

# ── session logging (ADR-008) ──────────────────────────
# Delegated to session_log.sh: PTY relay + log capture via session_probe
# (unprivileged), SKIPs where /dev/ptmx is unavailable.
if sh "$SCRIPT_DIR/session_log.sh" "$BIN"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL: session_log.sh reported a session-logging failure"
fi

# ── LSM exec-context (ADR-009) ──────────────────────────
# Delegated to lsm_ctx.sh: verifies the fail-closed write behaviour
# against the host's active LSMs (no root needed).
if sh "$SCRIPT_DIR/lsm_ctx.sh"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL: lsm_ctx.sh reported an LSM exec-context failure"
fi

# ── refused policies ──────────────────────────
# Delegated to policy_load.sh: unknown keys and sections through the real
# binary, fragments included, and who is shown the reason.
if sh "$SCRIPT_DIR/policy_load.sh" "$BIN"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL: policy_load.sh reported a policy-loading failure"
fi

# ── how a child ended ──────────────────────────
# Delegated to auth.sh: the password helper's verdict and the exit status of
# a command on a PTY, with SIGCHLD ignored by the caller as well.
if sh "$SCRIPT_DIR/auth.sh" "$BIN"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL: auth.sh reported an authentication failure"
fi

# ── the record of a command ──────────────────────────
# Delegated to audit_log.sh: a caller cannot run a command without an audit
# line, nor a logged session without a transcript.
if sh "$SCRIPT_DIR/audit_log.sh" "$BIN"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL: audit_log.sh reported a command without a record"
fi

echo
echo "Integration: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then exit 1; fi
exit 0

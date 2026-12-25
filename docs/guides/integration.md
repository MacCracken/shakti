# Consumer Integration Guide

Shakti publishes a **single-file bundle**, `dist/shakti.cyr`, for drop-in
consumption.

Three consumers are planned: `argonaut` (init system), `agnoshi` (shell
`sudo` equivalent) and `daimon` (agent privilege operations). None of them
uses the bundle yet. `ark` (package manager) does not need it: it runs the
`shakti` command for its privileged steps.

## The distribution bundle

Pull `dist/shakti.cyr`. One file, one `include`, no module ordering
to track. Update when shakti cuts a new tag.

### `cyrius.cyml`

```toml
[deps.shakti]
git = "https://github.com/MacCracken/shakti.git"
tag = "0.7.5"
modules = ["dist/shakti.cyr"]

[deps]
# What your own code uses. The leaves the bundle needs (`pam`, `grp`,
# `freelist`, `process`, `fdlopen` and others) come with it:
# `cyrius deps` reads them from dist/shakti.deps.
stdlib = ["syscalls", "alloc", "args"]

# NSS NOTE: when `nss_groups` is enabled, shakti loads libc
# (getgrouplist/getgrgid_r) via the trusted fdlopen helper, which must
# be installed root-owned at /usr/lib/cyrius/dlopen-helper (cyrius
# install.sh, run as root). Without it the path fails closed to the
# /etc/group parser.
```

The bundle has the includes it needs, sakshi (for the audit log) among them.
`cyrius deps` reads shakti's own `cyrius.cyml`, vendors the sakshi tag named
there into your `lib/`, and pins its commit in your `cyrius.lock`. Declare
`[deps.sakshi]` yourself only to use another version: yours is taken then, and
`cyrius deps` says so. A copy of the bundle that `cyrius deps` did not bring
has no such pin: it compiles with the toolchain's sakshi, which your lock does
not cover.

### Consumer source

```cyrius
include "lib/shakti.cyr"      # where `cyrius deps` puts it

fn handle_request(user, command_argv) {
    var r = validate_command(command_argv, 4096);
    if (r != SHK_OK) { return r; }

    var policy = load_policy("/etc/agnos/sudoers.toml");
    if (policy == 0) { return SHK_ERR_POLICY; }

    var groups = identity_lookup_groups(user);
    var config = shakti_config_new();
    cfg_set_target_user(config, "root");
    cfg_set_auth_mode(config, AUTH_TIMESTAMP_ONLY);

    var eval = evaluate_with_policy(config, policy, user,
        sys_getuid(), sys_getgid(), groups, command_argv);
    if (eval_authorized(eval) == 0) { return SHK_ERR_DENIED; }
    # ... proceed with privileged op
    return SHK_OK;
}
```

`load_policy` returns 0 for a file it refuses. `parse_policy` always returns
a policy; if shakti cannot read all of it, `policy_parse_error` says where and
why, the policy has no rules, and `check_authorization` denies everything
under it.
`load_policy_reason` gives the same text with the file's path. ⚠ That text
quotes the file, so show it only to someone who may read the file.

A working end-to-end example lives at
`tests/integration/consumer_probe.cyr` — that probe is built and run
as part of shakti's integration test suite, so it's always in sync
with the current bundle.

## If you need only one part

Take the bundle all the same. The files under `src/` include each other by
their paths in this repo, so naming one of them in `[deps.shakti] modules`
does not build. What a program does not call costs nothing with
`CYRIUS_DCE=1`: one that calls only `validate_username` is about 278 KB
without it and 13 KB with it (cyrius 6.7.24, x86_64).

## Public API surface

All public functions return either `SHK_OK` (0), a positive
`SHK_ERR_*` code, or a pointer handle depending on the call. See
`src/lib.cyr` for the full error-code enum and `shk_err_msg()` for
human-readable strings.

| Subsystem | Entry points |
|---|---|
| Validation | `validate_username(s)`, `validate_command(argv, max_len)`, `command_matches(cmd, pattern)`, `resolve_command(cmd, out, out_cap)` |
| Env sanitisation | `is_unsafe_env(name)`, `is_safe_env(name)`, `sanitize_environment(env_keep, caller_user, caller_uid, caller_gid, target_user, target_home, target_shell)` |
| Identity | `identity_lookup_uid`, `identity_lookup_user`, `identity_lookup_groups`, `identity_lookup_gids` |
| Policy | `parse_policy(buf, buflen)`, `policy_parse_error(policy)`, `load_policy(path)`, `load_policy_reason(path, out_reason)`, `check_authorization(policy, caller, groups, target, command)`, `lint_policy(policy)` |
| Timestamp | `check_timestamp(user, ttl_secs)`, `update_timestamp(user)`, `invalidate_timestamp(user)` |
| Audit | `audit_log(action, caller, target, cmd, ok, reason)` |
| Auth | `authenticate(username, password)` — `pam_authenticate` (`unix_chkpwd`, ADR-006), and `su_authenticate` where that helper is missing or cannot be run. See the notes below. |
| High-level | `ShaktiConfig` (`shakti_config_new`, `cfg_set_*`), `evaluate_with_policy`, `evaluate`, `Evaluation` accessors (`eval_authorized`, `eval_require_auth`, `eval_timestamp_valid`, `eval_resolved_command`, `eval_environment`, `eval_error_msg`) |

Notes on `authenticate`:

- 1 is the only yes. 0 is a rejected password, and a negative value means
  that nothing could check it. Treat both as a refusal.
- An empty password is never accepted, not even for an account that has none
  (since 0.7.5).
- Do not ignore SIGCHLD in a process that calls it. The kernel then reaps the
  password helper itself, its answer is lost, and every password is refused.
  The default is fine, and so is a handler that waits only for its own children.
- The `su` fallback answers `0 - SHK_ERR_PAM_UNAVAILABLE` when the caller is
  uid 0, because su asks root for no password (since 0.7.5). It also refuses
  a password over 512 bytes, as `unix_chkpwd` does.

Note on `audit_log`: it returns 0 whether or not the line reached
`/var/log/agnos/sudo.log`. The library leaves limits and signals alone, so a
setuid consumer has to lift the caller's file size limit first, and set
SIGXFSZ back to its default and unblock it. Otherwise whoever starts it can
keep it from logging. The `shakti` command does so (`_undo_caller_settings` in
`src/main.cyr`).

## Default paths

`default_policy_path()` returns `/etc/agnos/sudoers.toml`.
`default_timestamp_dir()` returns `/var/run/agnos/sudo`. Override via
`cfg_set_policy_path` / `cfg_set_timestamp_dir` if your consumer uses
a different domain root. ⚠ Never pass a policy path that an untrusted caller
chose: whoever picks the policy picks the rules.

## Regenerating the bundle

Shakti commits `dist/shakti.cyr`. If you edit anything under `src/`,
regenerate:

```
cyrius distlib
git add dist/shakti.cyr
```

The integration test (`tests/integration/cli.sh`) compiles and runs
`tests/integration/consumer_probe.cyr` against the bundle, so a
stale bundle shows up as a test failure locally.

## Version compatibility

| Shakti | Cyrius toolchain | Notes |
|---|---|---|
| 0.7.5 | 6.7.22 or later | Needs `fl_allocator` (6.7.21) and `sys_clock_gettime` (6.7.22). Built and tested with 6.7.24. |
| 0.2.x | 5.4.11+ | Uses `secret var` (v5.3.5), per-arch `Stat` enum (v5.4.11), hashmap (v5.1.x+) |

Bump the consumer's toolchain before adding shakti as a dep. With an older
one every program gets a warning for an undefined function, and one that can
reach that function does not build:

- `fl_allocator`, missing up to 6.7.20: the environment tables and the group
  lookups.
- `sys_clock_gettime`, missing up to 6.7.21: the timestamp cache and the audit
  log.

`evaluate` and `evaluate_with_policy` reach both.

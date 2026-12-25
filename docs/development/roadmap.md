# Shakti Roadmap

Shipped feature history lives in [CHANGELOG.md](../../CHANGELOG.md) — this
roadmap tracks **open work only**. Current release: **0.7.5** (cyrius pin
6.7.24). The 0.1–0.6 line delivered the full Linux privilege surface: TOML
policy engine, env sanitization, command validation, timestamp caching,
audit logging, real PAM auth (ADR-006), capability-based privilege
(ADR-007), session logging + keystroke capture (ADR-008), and
SELinux/AppArmor exec contexts (ADR-009) — all Linux feature surfaces now
complete.

## Unblocked by cyrius `fdlopen_init_trusted` (6.1.29)

The setuid-`fdlopen` blocker is **resolved**: cyrius shipped
`fdlopen_init_trusted` in 6.1.29 (on shakti's pin since 0.6.3). It
resolves only the root-owned, non-writable, non-symlink
`/usr/lib/cyrius/dlopen-helper`, never the caller's `$HOME`, and fails
closed — exactly the helper-trust model shakti's upstream proposal asked
for (now archived). Both items below are buildable.

- [x] **Real NSS dispatch (LDAP/sssd group resolution).** **Shipped 0.6.4**
      (ADR-010). `getgrouplist(3)` + `getgrgid_r(3)` via the trusted
      `fdlopen` helper, opt-in behind `[defaults] nss_groups` (default
      off), fail-safe fallback to the `/etc/group` parser. Closes the
      group side; the auth side already honoured NSS via `unix_chkpwd`
      (ADR-006). *Follow-on:* passwd-side NSS (`getpwnam_r`) for the
      primary-GID input is still files-based — pull in when a consumer
      needs LDAP-only target users.
- [ ] **Remote policy fetch (fleet management).** HTTPS policy pull. Nothing
      in cyrius blocks it: since 6.0.x the stdlib has its own TLS client, so
      it needs no `fdlopen` and no helper, and the `sandhi` module has the
      HTTP client on top. Not started. ADR before code: who fetches (not a
      setuid process that waits on the network), how the policy is signed,
      and what applies when the server cannot be reached.

## 0.7.0 — Internal security audit (CVE / 0-day research) — SHIPPED

Internal CVE/0-day pass shipped in 0.7.0. Findings:
[`docs/audit/2026-06-16-0.7.0-cve-audit.md`](../audit/2026-06-16-0.7.0-cve-audit.md).

- [x] **TIOCSTI** (CVE-2023-28339/2016-2779) — lateral-uid PTY isolation
      (ADR-011), fixed + tested.
- [x] **F-1 getgrouplist clamp** (CVE-2003-0689 class) — heap-write
      hardening on the new 0.6.4 NSS code, fixed + tested.
- [x] **Baron Samedit / sudoedit / pwnkit** classes — re-audited; N/A or
      mitigated by construction, documented in the findings doc.
- [x] **Re-baselined** the PAM/NSS rows the April survey had deferred as
      "blocked on cyrius" (PAM 0.4.2, NSS 0.6.4 now shipped).
- [x] Threat model refreshed (T11 mitigation, T12, related-docs).

A post-April web sweep ran as part of this milestone (5 net-new 2026 CVEs
assessed in the findings doc; CVE-2026-35535 — sudo's non-fatal
privilege-drop — confirmed N/A by design against shakti's return-checked +
post-verified `_drop_privileges`; 2 kernel CVEs out of scope). No userspace
change was required.

**Carried (standing, non-blocking):**

- [ ] **Next annual CVE re-scan** — re-sweep the sudo/doas/PAM/polkit
      landscape on the yearly cadence (next due ~2027-06).
- [ ] **Timestamp Partials** — cross-session reuse + clock-rollback-vs-TTL
      (threat model S8); documented-partial today, revisit if a consumer
      needs hardening.

## 0.8.x — The agnos backend — waits on kavach's identity surface

> **Operator ruling, 2026-12-10: shakti is an AGNOS target.** Users and agents have separate ids. The ids are
> userland identities, rooted in sigil and enforced by kavach. The agnos kernel gets no uid/gid, `setuid`,
> `capset` or credentialed exec, so those are gaps by design and not work to wait for. This replaces the
> "Linux/aarch64 only; AGNOS N/A by kernel design" re-scope and the agnos issue's 2026-08-31 close note
> (`agnos/docs/development/issues/archived/2026-06-16-shakti-privilege-model-kernel-gap.md`).

**Design: [ADR-012](../adr/012-agnos-backend.md)** (Proposed). Elevation is a kavach grant, taken for one
command under the caller's own user or agent id. A broker that the caller did not start evaluates policy and runs
the command. The person at the machine confirms with a one-time code, not a password. It stands on
[kavach ADR-012](https://github.com/MacCracken/kavach/blob/main/docs/adr/012-user-and-agent-ids.md), whose open
questions the operator has to settle first.

The old per-feature list maps onto it like this:

| Old item | Now |
|---|---|
| Identity and privilege drop | No drop. The caller keeps its id and gains named capabilities. |
| Capability equivalent (ADR-007) | kavach grants, in the new `grant` policy key. |
| Authentication backend | kavach's confirmation prompt. shakti reads no secret. |
| MAC / exec context (ADR-009) | Linux only. The policy keys are refused on agnos. |
| Session logging PTY | Captured mode: the command's output goes to a file. |
| Kernel/ABI seam | The first bite below. |

**Once ADR-012 is accepted** (none of these needs kavach):

- [ ] **The seam.** Split the Linux-only bodies behind `#ifndef CYRIUS_TARGET_AGNOS` (ADR-012 § 8), so that
      `cyrius build --agnos` succeeds. The agnos arm refuses every request. CI builds both targets. Since
      0.7.5 shakti declares no syscall number that overrides agnos's (`timestamp.cyr` did), so the agnos
      build names what it lacks: 9 functions (`sys_setuid`, `sys_execve`, `sys_openat`,
      `sys_clock_gettime` and others), `STAT_UID`, `SYS_POLL`, `EINTR` and `AT_EMPTY_PATH`, and
      calls that take other arguments there.
- [ ] **The agnos policy file.** `/etc/agnos/shakti.toml`, the `agent` and `grant` keys, and a loader that refuses
      the file on a key agnos cannot honour or does not know. Lint (`-c`) and list (`-l`) for it.
- [ ] **The request codec.** argv, working directory and environment, with agnos's limits (16 arguments, 1024
      bytes; 16 variables, 1024 bytes) as refusals. Fuzzed.
- [ ] **The runner.** `spawn_path` with clean descriptors, the wait, the status mapping, console and captured
      output. Tested on the real kernel in QEMU with no identity involved.

**After kavach's identity surface** (in this order):

- [ ] **Signed policy.** The detached sigil signature, checked by the broker, and `--sign-policy`. Needs kavach's
      device key and `identity.manage`.
- [ ] **The broker role.** Request in, policy, `kavach_elevate_begin`, run, `kavach_elevate_end`. Host
      integration test over kavach's Linux arm first, then QEMU.
- [ ] **The client.** `shakti_elevate()` in the bundle, for agnoshi to call on a typed `shakti` line. `/bin/shakti`
      run with no identity channel says why it cannot elevate.
- [ ] **Threat model and audit.** The agnos column in `architecture/threat-model.md`, including what is *not*
      enforced, and a P(-1) pass over the new code.

agnoshi's and daimon's calls to `shakti_elevate()` are 0.9.x, with the other consumers.

## 0.9.x — Consumer integration, v1 closeout, freeze

- [ ] Integrate and test all three consumers: **argonaut** (init system),
      **agnoshi** (shell `sudo` equivalent), **daimon** (agent privilege
      operations).
- [ ] v1.0-criteria review closeout (below).
- [ ] Freeze the consumer API + policy schema; document the stability
      guarantee.

## Policy loading — what 0.7.4 left open

Found while making the loader strict. Each needs root to have set it up, and
each can make a rule allow more than its author meant.

- [ ] **A key given twice in one rule** keeps the last value, so a second
      `deny_commands` replaces the first. Refuse it, as TOML does.
- [ ] **Group-writable files are accepted.** `load_policy` and the fragment
      loader test only the world-writable bit (`mode & 2`). The session-log
      directory already refuses both (`mode & 18`).
- [ ] **A fragment that fails its ownership or mode check is skipped
      silently.** Rules are first-match, so losing one that denies can let a
      later one allow. Refuse the policy, or at least have `-c` say so.
- [ ] **The audit file does not record the outcome.** `_build_file_line` has
      no status, so a denied command reads like one that ran.
- [ ] **A relative `session_log_dir`** is looked up from the caller's working
      directory, as `include_dir` was. The directory must still be owned by
      root and closed to others.
- [ ] **A typed name can miss its rule where `/usr/sbin` is `/usr/bin`.** On
      such a host `shakti id` resolves to `/usr/sbin/id`, which a rule for
      `/usr/bin/id` does not match. It fails closed.

## The record of a command — what 0.7.5 left open

Found while closing the file size limit (threat model, T14).

- [ ] **The caller can end the relay of a logged session.** shakti keeps the
      caller's real uid, so the caller may send it any signal. After
      `kill -9` a command that ignores SIGHUP goes on without a transcript.
      Taking real uid 0 before the fork, as sudo does, closes it. The price:
      the caller's own `timeout` and `kill` no longer reach a command on a PTY.
- [ ] **Any user can hold the lock of the audit log.** The file is mode 0644,
      and `flock` needs no more than read access. While somebody holds it,
      every shakti waits. Mode 0600 closes it.
- [ ] **`audit_log` in `[defaults]` has no effect.** It is read and its type is
      checked, and every command is logged whatever it says.
- [ ] **The installer does not create `/var/log/agnos`.** Without that
      directory there is no audit file, and nothing says so.
- [ ] **A disk that fills up during a session** cuts the transcript short, and
      the command goes on. Only the header is checked.
- [ ] **A command that did not start can be on record as allowed.** The audit
      line on stderr says `STATUS=ALLOWED` before shakti's last steps, and no
      other line follows when one of them fails: a transcript header that does
      not fit, a PTY that cannot be opened (a caller's low `ulimit -n` is
      enough), a file that `execve` refuses. A log that cannot be opened is
      noticed earlier and gives `STATUS=DENIED`. The audit file needs the
      outcome first (*Policy loading*, above): without it a second line there
      reads like a second command.

## Deferred (non-blocking, unscheduled)

Real but low-priority; pull into a milestone when a consumer needs them.

- [ ] **aarch64 as a target.** Since 0.7.5 `cyrius build --aarch64` builds
      shakti, and the unit suites pass under `qemu-aarch64`, but for one test
      that starts a copy of itself, which the emulator cannot. Nothing has run
      on aarch64 hardware, and neither CI nor the release builds it.
- [ ] **Unconditional PTY** (full `sudo use_pty` parity). 0.7.0 (ADR-011)
      put lateral uid moves on a PTY; this would extend it to *every*
      target, including `caller → root`, closing TIOCSTI on the shared-tty
      path without relying on the `legacy_tiocsti` sysctl. Deferred for the
      tty-semantics change + per-invocation relay overhead — land behind
      its own ADR with measured overhead.

## v1.0 Criteria

- [x] Security-critical feature set shipped — PAM auth, capabilities,
      session logging, LSM exec contexts (see CHANGELOG).
- [x] Full test coverage of security-critical paths + fuzz harnesses.
- [x] Documentation complete — architecture, threat model, 12 ADRs, guides.
- [x] Internal security audit complete — CVE/0-day pass shipped in **0.7.0**
      ([findings](../audit/2026-06-16-0.7.0-cve-audit.md)); every surveyed
      finding fixed or documented. Standing annual re-scan carried (above).
      External review is expected to arrive organically via consumer usage
      and downstream testing rather than a commissioned audit, so it is
      **not** a release gate.
- [ ] All three consumers integrated and tested (**0.9.x**).
- [x] NSS **group** resolution unblocked and shipped (**0.6.4**, ADR-010,
      opt-in). Remote policy fetch is not blocked and not yet shipped —
      descoped from the v1.0 gate (pull in when a fleet consumer needs it).

## Adopting cmdit (CLI parsing)

Demand-gated, not a forced sweep. **Nothing blocks it any more.** The three
things cmdit could not do when shakti surveyed 1.2.6 have shipped, and a
probe with shakti's flags against cmdit 1.5.3 confirmed them on 2026-12-24:

- **It stops at the first positional** (1.3.4,
  `cmdit_stop_at_positional`). `ls -la -u bob` parses as a command of four
  words, and shakti's own `--user` stays `root`.
- **It drops no positional** (1.3.1). `echo` with 200 arguments arrives
  whole, and a refused growth fails the parse.
- **It names the unknown token** (1.3.3, `cmdit_err_token`), which the
  `shakti: unknown option: <tok>` message needs.

The hand-rolled parser lives in `src/cli.cyr`. That file is binary-only:
it is outside `src/lib.cyr` and the `[lib]` modules, so `dist/shakti.cyr`
consumers are unaffected. Site map:

- `_parse_cli`, the argc/argv → vec bridge → `cmdit_argv`.
- `_parse_cli_from`, a `streq` chain → `cmdit_new("shakti")`. Pass the
  literal, never `0`, because argv[0] is caller-controlled under setuid.
  The flags map as follows:
  - `-u/--user` (default `"root"`) and `-p/--policy` (default
    `default_policy_path()`) → `cmdit_str`. main.cyr must still learn that
    `-p` was given at all, whatever path it named, because only root may
    use it: read `cmdit_seen`.
  - `-k/--invalidate`, `-l/--list` and `-c/--check` → `cmdit_bool`.
  - `-h`/`-V` already match cmdit's auto letters.
  - `--` is cmdit's terminator.
- The `CliArgs` struct → `cmdit_get_*`, plus a vec built from
  `cmdit_positional*` for `evaluate_with_policy` and `_build_ptr_array`.
- `shk_run` in `src/main.cyr` → on `CMDIT_RESULT_ERR`, call `_print_usage`
  and exit 1 (sudo's convention, not `CMDIT_EXIT_USAGE`). On `CMDIT_HELP`,
  print usage and exit 0. On `CMDIT_VERSION`, keep
  `shakti_version_string()`, because `scripts/version-bump.sh` rewrites it.
- `_print_usage` already writes to fd 2, as `cmdit_help` does. Keep it: the
  generated rows would print `<str>` and repeat `(default: root)`.
- shakti has no env fallback. `cmdit_finalize` calls `getenv` only for a
  `cmdit_env` flag. Registering none keeps the parser env-free on the
  setuid path.

Work:

- [ ] Decide on two command lines that are unknown options today. Each is a
      parser-surface change on a setuid binary, so record it in
      `docs/architecture/threat-model.md`.
      - `--user=bob` and `--policy=/x` would become valid.
      - A lone `-` would become the command.

      (`--invalidate=0` stays an error: since cmdit 1.3.1 a bool refuses a
      value.)
- [ ] `cyrius.cyml`: `"args"` and `"io"` are already in the deps stdlib
      list, and there is no `"flags"`. Add this after `[deps.sakshi]`:

      ```toml
      [deps.cmdit]
      git = "https://github.com/MacCracken/cmdit.git"
      tag = "1.5.3"
      modules = ["dist/cmdit.cyr"]
      ```

      `dist/shakti.deps` does not change. CLAUDE.md's no-unnecessary-deps
      rule applies, since the dep joins the setuid TCB: cite cmdit's audit
      and its 1.2.4 security release.
- [ ] Tests: `tests/tcyr/cli.tcyr` drives `_parse_cli_from` through vec
      builders and reads `CLI_*` offsets. Move every case onto
      `cmdit_parse_argv` with cstr arrays. Watch the return semantics:
      today a failure returns `0`, while cmdit returns `CMDIT_HELP` (2) or
      `CMDIT_VERSION` (3) for `-h`/`-V`, which the struct stored as fields.
      These stay as they are:
      - `tests/tcyr/fuzz.tcyr`, which fuzzes `validate_command`.
      - `fuzz/smoke.fcyr`, a stub.
      - The `tests/integration/*_probe.cyr` helpers, which read their own
        arguments.
- [ ] Bar: `tests/integration/cli.sh` and `cli.tcyr` green, with help, usage
      and unknown-option stderr byte-identical. Add a >128-argument row.

See cmdit's `README.md` (API) and `docs/development/roadmap.md` (v2
backlog, out of scope). kii (`src/cli.cyr`) and anuenue (`src/main.cyr`)
are the worked migrations.

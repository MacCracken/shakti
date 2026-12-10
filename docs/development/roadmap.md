# Shakti Roadmap

Shipped feature history lives in [CHANGELOG.md](../../CHANGELOG.md) — this
roadmap tracks **open work only**. Current release: **0.7.4** (cyrius pin
6.7.18). The 0.1–0.6 line delivered the full Linux privilege surface: TOML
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
- [ ] **Remote policy fetch (fleet management).** HTTPS policy pull via
      `lib/tls.cyr` (itself `fdlopen`-backed). Now unblocked by the same
      trusted-helper path; not yet started. ADR before code.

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
      `cyrius build --agnos` succeeds. The agnos arm refuses every request. Takes in `timestamp.cyr`'s own
      `SYS_LSTAT` / `SYS_READLINK`, which override agnos's numbers. CI builds both targets.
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

## Deferred (non-blocking, unscheduled)

Real but low-priority; pull into a milestone when a consumer needs them.

- [ ] Session-log keystroke (input) capture — output-only today; needs a
      redaction design for typed secrets.
- [ ] Live `SIGWINCH` window-resize propagation during a logged session
      (start-of-session size is copied today).
- [ ] LSM-aware auto-selection for exec contexts — one policy across a
      mixed SELinux/AppArmor fleet.
- [ ] Audit **L-2** — env-read buffer leak on grow (bump-allocator `free()`
      limitation; affects long-running library consumers, not the
      single-shot CLI).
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
- [x] Documentation complete — architecture, threat model, 11 ADRs, guides.
- [x] Internal security audit complete — CVE/0-day pass shipped in **0.7.0**
      ([findings](../audit/2026-06-16-0.7.0-cve-audit.md)); every surveyed
      finding fixed or documented. Standing annual re-scan carried (above).
      External review is expected to arrive organically via consumer usage
      and downstream testing rather than a commissioned audit, so it is
      **not** a release gate.
- [ ] All three consumers integrated and tested (**0.9.x**).
- [x] NSS **group** resolution unblocked and shipped (**0.6.4**, ADR-010,
      opt-in). Remote policy fetch is unblocked by the same trusted-helper
      path but not yet shipped — descoped from the v1.0 gate (pull in when
      a fleet consumer needs it).

## Adopting cmdit (CLI parsing)

Surveyed against cmdit 1.2.6. Its next tag, `1.3.0`, has the same API.
This is demand-gated, not a forced sweep, and it is **blocked**. cmdit
cannot express shakti's sudo-shaped grammar, and one cmdit gap would let
the privileged command line differ from the one typed. Revisit when the
three cmdit additions below ship (each would be append-only).

The hand-rolled parser lives in `src/cli.cyr`. That file is binary-only:
it is outside `src/lib.cyr` and the `[lib]` modules, so `dist/shakti.cyr`
consumers are unaffected. Site map:

- `_parse_cli` (`:110-119`), the argc/argv → vec bridge → `cmdit_argv`.
- `_parse_cli_from` (`:51-105`), a `streq` chain → `cmdit_new("shakti")`.
  Pass the literal, never `0`, because argv[0] is caller-controlled under
  setuid. The flags map as follows:
  - `-u/--user` (default `"root"`, `:61-65`) and `-p/--policy` (default
    `default_policy_path()`, `:66-70`) → `cmdit_str`.
  - `-k/--invalidate`, `-l/--list` and `-c/--check` (`:71-79`) →
    `cmdit_bool`.
  - `-h`/`-V` (`:80-85`) already match cmdit's auto letters.
  - `--` (`:86-88`) is cmdit's terminator.
- The `CliArgs` struct (`:15-42`) → `cmdit_get_*`, plus a vec built from
  `cmdit_positional*` for `evaluate_with_policy` and `_build_ptr_array`.
- `shk_run` (`src/main.cyr:575-584`) → on `CMDIT_RESULT_ERR`, call
  `_print_usage` and exit 1 (sudo's convention, not `CMDIT_EXIT_USAGE`). On
  `CMDIT_HELP`, print usage and exit 0. On `CMDIT_VERSION`, keep
  `shakti_version_string()`, because `scripts/version-bump.sh:47-52`
  rewrites it.
- `_print_usage` (`src/main.cyr:176-187`) already writes to fd 2, as
  `cmdit_help` does. Keep it: the generated rows would print `<str>` and
  repeat `(default: root)`.
- shakti has no env fallback. `cmdit_finalize` calls `getenv` only for a
  `cmdit_env` flag. Registering none keeps the parser env-free on the
  setuid path.

Blockers and work:

- [ ] **Blocker: stop at the first positional.** The command owns every
      token after it (`:96-101`, pinned by `tests/tcyr/cli.tcyr:160`), so
      `shakti ls -la` runs `ls -la`. cmdit parses flags anywhere in argv.
      `-la` would be `CMDIT_ERR_BUNDLED`, and `shakti /bin/cmd -u bob`
      would set shakti's own `--user`. cmdit has the mechanism only per
      verb (`cmdit_verb_trailing_after`, cmdit `src/cmdit.cyr:863`, read by
      the parse loop at `:614`). shakti needs a top-level setter; the
      precedent is stdlib `flags_set_stop_at_positional`.
- [ ] **Blocker: no silent positional cap.** cmdit drops positionals past
      128 (`CMDIT_POS_MAX`, `src/cmdit.cyr:104`, `:589-594`; its audit
      accepts this as SEC-3). Here the positionals *are* the command, and
      `max_command_len` defaults to 4096 bytes (`src/lib.cyr:67`), so
      `shakti echo $(seq 200)` passes validation. Policy evaluation, the
      audit record and `execve` would all see a truncated command line,
      with exit 0. cmdit must grow the array or fail closed.
- [ ] **Blocker: name the unknown token.** shakti prints
      `shakti: unknown option: <tok>` (`:92-94`), and
      `tests/integration/cli.sh:92-95` asserts it. `cmdit_print_error`
      says only `unknown flag`, and cmdit keeps no offending token to
      print. The precedent is stdlib `flags_error_arg`.
- [ ] Decide, once unblocked. These three are unknown options today:
      - `--user=bob` and `--policy=/x` would become valid.
      - `--invalidate=0` would set the flag, because cmdit ignores a
        bool's value (`src/cmdit.cyr:569`).
      - A lone `-` would become the command.

      Each is a parser-surface change on a setuid binary, so record it in
      `docs/architecture/threat-model.md`.
- [ ] `cyrius.cyml`: `"args"` and `"io"` are already in the deps stdlib
      list, and there is no `"flags"`. Add this after `[deps.sakshi]`:

      ```toml
      [deps.cmdit]
      git = "https://github.com/MacCracken/cmdit.git"
      tag = "1.3.0"
      modules = ["dist/cmdit.cyr"]
      ```

      `dist/shakti.deps` does not change. CLAUDE.md's no-unnecessary-deps
      rule applies, since the dep joins the setuid TCB: cite cmdit's audit
      and its 1.2.4 security release.
- [ ] Tests: `tests/tcyr/cli.tcyr` drives `_parse_cli_from` through vec
      builders (`:16-21`) and reads `CLI_*` offsets. Move every case onto
      `cmdit_parse_argv` with cstr arrays. Watch the return semantics:
      today a failure returns `0`, while cmdit returns `CMDIT_HELP` (2) or
      `CMDIT_VERSION` (3) for `-h`/`-V`, which the struct stored as fields.
      These stay as they are:
      - `tests/tcyr/fuzz.tcyr`, which fuzzes `validate_command`.
      - `fuzz/smoke.fcyr`, a stub.
      - The `tests/integration/*_probe.cyr` helpers, which read one raw
        `argv(1)`.
- [ ] Bar: `tests/integration/cli.sh` (CI, `ci.yml:137`) and `cli.tcyr`
      green, with help, usage and unknown-option stderr byte-identical.
      Add a >128-argument row.

See cmdit's `README.md` (API) and `docs/development/roadmap.md` (v2
backlog, out of scope). kii (`src/cli.cyr`) and anuenue (`src/main.cyr`)
are the worked migrations.

### Update — cmdit 1.3.1 (2026-10-14)

cmdit 1.3.1 closes one of the three blockers above and one of the
decisions:

- **No silent positional cap — closed.** The array doubles instead of
  dropping, and a refused growth fails the parse with `CMDIT_ERR_NOMEM`.
  A long command line is now kept whole or refused, never truncated.
- **`--invalidate=0` — closed.** A bool given `=value` is now
  `CMDIT_ERR_UNEXPECTED_VALUE`, not a set flag.

shakti stays blocked on the other two: stop at the first positional, and
naming the unknown token. Both are still open in cmdit's roadmap, and
1.3.1 does not have them. When they ship, pin the tag that does.

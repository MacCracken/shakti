# Changelog

All notable changes to Shakti will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.5] - 2026-12-24

Moves shakti to cyrius 6.7.24 and closes both open issues. The way shakti learns how a child ended had more
faults than the issue named, the `su` fallback could accept a password nobody had checked, and a caller could
keep a command out of the logs.

### Security

- **A caller could run a command without a trace.** With a file size limit of 0 and SIGXFSZ ignored or blocked,
  the line for `/var/log/agnos/sudo.log` was not written, nothing said so, and the command ran. With
  `log_session` the transcript stayed empty too. `execve` keeps all three settings, setuid included, so anyone
  with a rule could do it. shakti now lifts the limit for its own files before anything else, and sets SIGXFSZ
  back to its default and unblocks it. The command runs under the caller's limit, as before. A hard limit
  cannot be lifted without CAP_SYS_RESOURCE, which a container may withhold. There shakti ends with SIGXFSZ
  when the audit line does not fit, before the command starts.
- **As uid 0, where `unix_chkpwd` is missing or cannot be run, any password could be accepted.** The fallback
  then asks `/usr/bin/su`, and su does not ask uid 0 for a password: its exit 0 was read as "correct".
  `su_authenticate` now answers "unavailable" (`0 - SHK_ERR_PAM_UNAVAILABLE`) for uid 0, so shakti run by
  root under a rule with `require_auth`, or a library consumer that runs as root and checks somebody else's
  password, refuses instead. The same fallback is taken when the pipe or the fork for a working `unix_chkpwd`
  fails. Whether su let root in depended on the system. With a `unix_chkpwd` that cannot be run, 0.7.4 accepted
  a wrong password on Ubuntu 24.04 and Debian 12 (Linux-PAM 1.5). On Ubuntu 25.10 and Arch Linux (Linux-PAM
  1.7) su needs that helper itself, for its account check, and refused.
- **`su_authenticate` accepted some names with any password.** A name that starts with `-` is an option to
  su, and `su -c true --help` exits 0. Such a name, and an empty one, is now refused. shakti itself passes
  the caller's name from `/etc/passwd`; a library consumer can pass anything.
- **An empty password is refused by the library too.** The prompt always did. The stdlib runs `unix_chkpwd`
  so that it accepts the empty password for an account that has none, so `authenticate(user, "")` said yes
  for such an account. `authenticate`, `pam_authenticate` and `su_authenticate` now return 0.
- **The table of dangerous environment variables could lose its contents** in a library consumer that calls
  shakti inside an allocator scope (`alloc_push`) and then resets it. After that `PYTHONPATH`, `IFS` and the
  others no longer matched, or the lookup crashed. The tables now live in memory that no scope takes back,
  and a table that cannot be built whole for lack of memory ends the program, as before.
- **The same for group lookups**: after such a reset the caller's groups were read from whatever had been
  written over the text of `/etc/group`. The fault is in the stdlib's `lib/grp.cyr` and is fixed in cyrius
  6.8.1; until then shakti has the file read with an allocator that the scope does not touch.

### Fixed

- **A caller that ignores SIGCHLD no longer breaks shakti.** `execve` keeps that setting, and under it the
  kernel reaps shakti's children itself, so their exit status is lost. shakti now sets SIGCHLD back to its
  default before anything else. Under 0.7.4 with SIGCHLD ignored:
  - a correct password was rejected;
  - a command on a PTY (`log_session`, or a target that is neither the caller nor root) always ended with
    exit 0, in the session log as well. A command that exits 7 and one killed by a signal did, and so did
    one that never started because the privilege drop failed.

  The command that shakti runs now starts with the default as well. This and the file size limit above close
  item 2 of `docs/development/issues/archived/2026-10-06-pam-wait-unobserved-sigchld-ign.md`.
- **A session log that cannot be written refuses the command.** shakti looked only at whether the file could
  be created. On a full disk the command ran and the transcript stayed empty. Now shakti prints
  `shakti: cannot write the session log; refusing` and exits 1 when the header does not fit. The audit line on
  stderr is written before that, so it still says `STATUS=ALLOWED` for a command that did not start. A disk
  that fills up later still cuts the transcript short. Both are on the roadmap.
- **A file size limit no longer ends shakti.** With SIGXFSZ at its default, a limit below the size of the audit
  log killed every call before the command, and one below the size of the transcript killed a logged session
  part of the way. Where a hard limit cannot be lifted this is still so.
- **An exit status that nobody saw is a failure.** For a command on a PTY shakti prints
  `shakti: could not learn how the command ended` and exits 1. In `su_authenticate` it is an error, not a
  verdict.
- **A `su` that is missing or ends early no longer ends shakti.** The password was written to a pipe whose
  reader could be gone, and SIGPIPE killed shakti before it could record the attempt. A password over 512
  bytes is refused before su starts, as it is for `unix_chkpwd`. The check also works when shakti is started
  with stdin or stdout closed.
- **`shk_read_environment` no longer reads `/proc/self/environ`.** It takes the block the kernel put on the
  stack at the start, through the stdlib's `env_block`. So it works where `/proc` is not mounted, and it leaves
  no outgrown buffers behind: reading 40 KB of variables took more than 60 KB of heap and now takes less. This
  closes L-2 of the 2026-04-20 review.
- **`cyrius build --aarch64` builds.** shakti declared the x86_64 numbers of 8 system calls itself. It now
  uses the stdlib's names and wrappers, which have one set per architecture. Under `qemu-aarch64` the unit
  suites pass, but for one test that starts a copy of itself, which the emulator cannot. It has not run on
  aarch64 hardware, and there is no aarch64 release.
- **CI's scan for `system(`, `exec_str(` and `sys_system(` never looked.** grep could not read the patterns, and
  the error was hidden, so the step passed whatever `src/` held. It finds them now, and a pattern that cannot be
  read fails the step. `src/` has none of the three.

### Changed

- **Toolchain `6.7.18` → `6.7.24`, and the sakshi dependency `2.7.0` → `2.7.1`.** `cyrius.lock` is resolved
  anew: 46 stdlib files, sakshi's own file and its commit. The CLI is 339,240 bytes, down from 410,824.
- **`[build] strict = true`**: a public function defined in two files is now a build error. By default the
  last definition wins with a warning.
- **`dist/shakti.cyr` needs cyrius 6.7.22 or later.** It no longer defines the constants that the stdlib has
  (`SYS_LSTAT`, `SYS_READLINK`, `SYS_CLOCK_GETTIME`, `SYS_CAPGET`, `SYS_CAPSET`, `SYS_POLL`, `O_NOFOLLOW`), nor
  its own names for three more: use `STAT_MTIME`, `EINTR` and `SFD_*` instead of `STAT_MTIME_OFF`,
  `EINTR_ERRNO` and `SFD_*_FLAG`.
- **LICENSE is the GPL notice that names version 3 only**, in the wording the other AGNOS repos use. The
  license is the same, GPL-3.0-only.
- **CI and the release download the cyrius installer first and then run it.** Piped into `sh`, a failed
  download was an empty script that succeeded.

### Performance

- The whole of `tests/bcyr/core.bcyr`, harness included, takes 16.8 billion instructions in user mode, down
  from 49.4 (7.2 billion cycles, down from 18.5). All of it is the toolchain's: 0.7.4's sources built with
  6.7.24 take the same 16.8. No times are given for the single benchmarks, because the machine was busy.

### Documentation

- The integration guide's manifest is one that builds, with the current tag and the leaves that
  `dist/shakti.deps` brings. Its "piecemeal" option is gone: naming single `src/` files in a manifest does not
  build, because they include each other by their paths here.
- README and the guide told consumers to declare sakshi themselves. That is not needed: `cyrius deps` reads the
  tag from shakti's own manifest and locks it.
- README, the guide and the overview name the planned consumers (argonaut, agnoshi, daimon) and say that none of
  them uses the bundle yet. README said that four did.
- The threat model has the ignored SIGCHLD (T13) and the file size limit (T14). The dependency watch, the
  roadmap, SECURITY, CONTRIBUTING and the overview are brought up to date.
- The roadmap lists what a caller or a disk can still do to the record of a command.
- The reason given for shakti's own policy parser was out of date: the stdlib's TOML parser does read `[table]`
  sections. shakti keeps its own because the policy format is a small subset on purpose.
- Both files in `docs/development/issues/` are closed and moved to `archived/`.

### Tests

- `tests/integration/auth.sh`, run by `cli.sh`: the real binary started with SIGCHLD ignored, su as uid 0, and a
  real `unix_chkpwd` against a password file of its own in a mount namespace, once with that helper made
  unusable. Also that a password is remembered and that `-k` forgets it. Of its 15 checks the 0.7.4 binary
  fails 6. Each part is skipped where the host cannot do it.
- `tests/integration/audit_log.sh`, run by `cli.sh`: a setuid-root shakti started by uid 1 under soft and hard
  file size limits, with SIGXFSZ at its default, ignored and blocked, and with a full disk for the transcripts.
  Of its 21 checks the 0.7.4 binary fails 12, and 14 where root holds CAP_SYS_RESOURCE.
- **A broken shakti no longer reads as a host that cannot run a test.** `session_log.sh` skipped itself when
  shakti's own code could not open a PTY, and `policy_load.sh` skipped its setuid part when `shakti -c` failed,
  so both passed on such a build. They now ask the host without shakti, as `auth.sh` does, and fail.
  `policy_load.sh` 52 → 53 checks.
- `session_log.sh` run as root failed wherever there is a user `nobody`: the file that this user should read lay in
  a directory that it cannot enter. It, `policy_load.sh`, `auth.sh` and `audit_log.sh` now pass as root on
  Ubuntu 24.04 and 25.10, Debian 12 and Arch Linux as well.
- `auth.tcyr` 5 → 30 assertions, `env.tcyr` 61 → 80, `identity.tcyr` 40 → 46, `policy.tcyr` 255 → 264,
  `session.tcyr` 13 → 18.
  (`env.tcyr` makes one more for each safe variable that is set where it runs.)

### Known issues

- **`cyrius build --agnos` still fails**, as before. shakti no longer replaces agnos's system call numbers with
  Linux's, so the build now names what is missing there. The plan is ADR-012.

## [0.7.4] - 2026-12-10

Security release. Until now any user could choose the policy that shakti runs commands under, and a slip in
the policy file could allow more than it said. Both are closed.

### Breaking

- **`-p` / `--policy` is for root only.** A caller whose real uid is not 0 is refused with exit 1, in every
  mode (`-c`, `-l` and `-k` included) and for every path, the default one included. shakti does not fall back
  to the installed policy. Without `-p` nothing changes for other users. A script that runs
  `shakti -c -p FILE` as an ordinary user has to run it as root.
- **`include_dir` must be an absolute path.** A relative one refuses the policy.
- **A policy shakti cannot fully read is refused.** Through 0.7.3 it loaded, and the part shakti did not
  understand was dropped or read as empty. Such a file now authorizes nothing, for anyone, and the same
  error in one `include_dir` fragment refuses the whole policy. **Before upgrading**, keep a root shell
  open. After installing, run `shakti -c` as root. It names the file, the line and the problem:

  ```
  shakti: failed to load policy: /etc/agnos/sudoers.toml: line 14: unknown key 'deny_comands' in [[rules]]
  shakti: failed to load policy: /etc/agnos/sudoers.toml: line 9: 'commands' needs a list, as in ["a", "b"]
  ```

  What refuses a file:
  - a key that is not known in its section, a key before the first section, or a section other than
    `[defaults]` and `[[rules]]`. Keys are case-sensitive and are written without quotes;
  - a value of the wrong type: a string where a list belongs, a list where a string belongs, anything but
    `true` or `false` for a switch (`yes`, `1` and `"true"` included), anything but digits for a number, or
    a number past 4294967295;
  - a string or a list that is not closed, a list holding anything but quoted strings, or a key with no
    value;
  - a line that is not a section, a comment or `key = value`, or text left over after a value or a section;
  - a relative `include_dir`;
  - a file of 256 KiB or more, which used to be read in part.

  Still accepted: names without quotes (`user = alice`), single quotes, `True` and `False`, a missing comma
  between list entries. Every shipped example loads unchanged.

### Security

- **Any user could choose the policy.** shakti is setuid root and took `-p PATH` from anyone. It checked that
  root owned the file and that it was not world-writable, not that root meant it as a policy. With an old
  backup, a staged copy or an installed example whose rules suited them, a user ran commands as root, without a
  password if the rule said so. 0.7.3 and earlier are affected.
- **A relative `include_dir` let the caller choose the fragments.** It was looked up from the caller's working
  directory. Nothing else lets a caller steer the policy: the default path is a constant, and no environment
  variable is read for it.
- **A slip in the policy no longer widens a rule.** Each of these authorized more than the file said, and
  `shakti -c` reported none of them:
  - `deny_comands = [...]` lost the deny list. `capabilites = [...]` lost the capability list, and a rule
    with none runs its command as full root. A misspelled `[[rule]]` lost the whole rule, and since rules
    are first-match, a later one could then allow what it denied;
  - `commands = "/bin/ls"`, without brackets, read as an empty list, which means every command.
    `capabilities = "CAP_KILL"` meant full root, and `deny_commands = "/bin/sh"` denied nothing;
  - `deny_commands ["/bin/sh"]`, without the `=`, was skipped;
  - a `commands` list that was never closed swallowed the `deny_commands` line after it, and the denied
    command became an allowed one.

  A test now changes every byte outside the quoted strings of a rule to every other value, `#` excepted
  (19,125 policies), and checks that none allows more. Against 0.7.3's parser it fails 10,161 times.
- **A command commented out inside a list is no longer allowed.** The text of a `#` comment between `[` and
  `]` was searched for strings, so `# "/bin/sh",` still granted `/bin/sh`. Comments inside a list are now
  comments. ⚠ Look for commented-out entries in your policy: they have been live.
- **The reason for a refusal is shown to root only.** It quotes the policy, which the caller may not be able to
  read. A caller whose real uid is not 0 still gets only `failed to load policy`.

### Added

- `policy_parse_error(policy)` and `load_policy_reason(path, out_reason)` for library consumers.
  `load_policy` still returns 0 for a refused file. `parse_policy` still always returns a policy; a
  refused one has no rules, `check_authorization` denies everything under it, and `lint_policy` reports
  the reason as an error.
- `tests/integration/policy_load.sh`, run by `cli.sh`. It drives the real binary on root-owned files in a
  user namespace: fragments, `-c`, `-l`, and a setuid copy run by uid 1 with an `/etc` of its own, with and
  without `-p`. Each part is skipped where the host cannot do it.
- [ADR-012](docs/adr/012-agnos-backend.md) (Proposed), the design for an agnos backend, and its steps in the
  roadmap's 0.8.x section. No code yet.

### Performance

- `parse_policy` is about 12% faster (10.3 → 9.1 µs): a list is read once, where it was scanned, copied and
  scanned again. `check_authorization` is 4 to 7% slower (211 → 221 ns for an allowed admin, 793 → 847 ns for
  a denial), with one more test at its start. Each is the best of three `core.bcyr` runs against 0.7.3, on
  one machine.

### Fixed

- **`#` and `]` inside single quotes are text.** Only double quotes were tracked, so `'a # b'` was cut at the
  `#`, and a `]` in a single-quoted entry ended the list.
- **A comment right after a list's `]` is read as a comment.** In `commands = ["/bin/x"]# note = y` the
  parser stepped over the `#` and read `note` as a key.
- **A carriage return at the start of a line is whitespace.** It made the parser take the whole line as
  blank.

### Known issues

None of these is new, and each needs root to have set it up. They are on the roadmap.

- A key given twice in one rule keeps the last value, so a second `deny_commands` line replaces the first and
  what the first denied becomes allowed. Put everything in one list.
- A policy file, fragment or `include_dir` that is group-writable is accepted. Keep them at 0644 and 0755 or
  tighter.
- A fragment that fails its ownership or mode check is skipped, not refused, so a rule in it that denies is
  lost. `shakti -c` does not mention it.
- The line written to `/var/log/agnos/sudo.log` does not say whether the command was allowed. The stderr line
  does.

## [0.7.3] - 2026-12-10

### Changed

- **Toolchain `6.6.2` → `6.7.18`, and the sakshi dependency `2.4.10` → `2.7.0`.** No source
  file needed changing for the move. The only `src/` edit in this release is the version string
  in `src/lib.cyr`. Nothing in `src/`, the tests, the fuzz harness, the bench or the integration
  probes uses a word 6.7.x reserved (`trait`, `const`, `true`, `false`, `do`, `dyn` appear only
  inside strings and comments). The one `!` in the tree is in a comment, so the 6.7.3 change that
  made `!` a real operator changes nothing here. There are no structs, narrow typed pointers,
  `f32` values or duplicate functions for the 6.6.16, 6.6.20, 6.7.6, 6.7.8 or 6.7.10 changes to
  reach. sakshi's public calls that shakti makes (`sakshi_info`, `sakshi_warn`,
  `sakshi_set_level`, `SK_INFO`) are unchanged in 2.7.0. Since 2.7.0, sakshi escapes control
  bytes in a message on its text targets, so one audit event is always one line.
- **`cyrius.lock` regenerated.** It holds the 45-file stdlib closure that a clean `cyrius deps`
  vendors, plus one commit pin, sakshi 2.7.0 (`99ff6aa`), and ends with the `cyrius 6.7.18`
  trailer. The old sakshi 2.4.10 row was dropped: a resolve keeps an old tag's row beside the new
  one, so the lock was deleted and resolved again. `cyrius deps --verify` passes (45 verified),
  and so does `cyrius deps --locked`.
- **`dist/shakti.cyr` and `dist/shakti.deps` regenerated.** The bundle now opens with the
  compile-verified Requires block. The sidecar lists 10 stdlib leaves, down from 22: since cyrius
  6.6.18 it holds only what compiling the bundle proves it needs, so test-only leaves (`assert`,
  `bench`) and leaves the Requires chains already bring no longer reach consumers.
  The verify still names 11 symbols that no stdlib leaf defines on targets shakti does not
  support yet: raw `SYS_*` numbers on aarch64, macOS and Windows, and `SYS_DUP2`, `sys_prctl`,
  `SYS_IOCTL`, `STAT_UID` and `sys_execve` on agnos.

### Security

These fixes arrive through the stdlib's `lib/pam.cyr`. shakti calls its
`pam_unix_authenticate` from `pam_authenticate`, in `src/auth.cyr`.

- **CYRIUS-2026-0029 (cyrius 6.6.20): a wrong password could authenticate when shakti
  inherited `SIGCHLD = SIG_IGN`.** Under that disposition the kernel reaps `unix_chkpwd` on
  its own, so `waitpid` fails. The 6.6.2 code then read an uninitialised stack word as the
  helper's exit status, and a 0 there meant `PAM_AUTH_OK`. Now a verdict that `waitpid` did not
  observe is `PAM_AUTH_FAIL`. This closes item 1 of
  `docs/development/issues/archived/2026-10-06-pam-wait-unobserved-sigchld-ign.md`. Item 2 is still open:
  reset SIGCHLD to SIG_DFL at startup, because under an inherited SIG_IGN every password,
  correct or not, is now rejected.
- **CYRIUS-2026-0050 (cyrius 6.7.18): the password is sent to `unix_chkpwd` with its
  terminating NUL.** Without the NUL the helper read no password at all. Under 6.6.2 a correct
  password therefore never verified through the PAM path, and because shakti passes `nullok`, an
  account with an empty password hash accepted any password. Now a correct password verifies.
  An empty-hash account accepts only the empty password (`nullok` is kept). A password over 512
  bytes is `PAM_AUTH_FAIL` before the helper runs. This changes what a real login does: re-test
  the interactive auth path on a host with `unix_chkpwd`. shakti's own suites do not drive the
  real helper.
- **CYRIUS-2026-0041 (cyrius 6.7.18): a secure exec loads only the trusted dlopen helper.** In
  a setuid process, fdlopen now uses only the root-owned `/usr/lib/cyrius/dlopen-helper`. shakti's
  opt-in NSS group backend already calls `fdlopen_init_trusted` and falls back to `/etc/group` on
  any failure, so nothing changes for it.

### Verified (6.6.2 → 6.7.18)

- Host build OK; `--version` prints the same string.
- All 16 `tests/tcyr` suites pass, run one at a time as CI runs them. The assertion count is
  20,535 before and after, and each suite's count is unchanged: api 44, audit 15, auth 5,
  caps 23, cli 47, env 61, examples_smoke 17, fragments 13, fuzz 20,101, identity 40, lsm 7,
  policy 88, session 13, smoke 2, timestamp 12, validate 47.
- Bare `cyrius test` reports 16 passed, 0 failed, before and after.
- `cyrius fuzz` 1 passed, and `cyrius test fuzz/smoke.fcyr` ok.
- `sh tests/integration/cli.sh build/shakti` 21 passed, 0 failed, before and after. This
  includes the consumer probe against the regenerated bundle, caps_drop 5/5, session_log 6/6
  and lsm_ctx 3/3.
- `cyrius vet` clean, the fmt check clean, and the bench 1 passed.
- The advisory lint went from 23 long-line warnings to 22, all in the tests. The one that
  dropped out is `tests/tcyr/timestamp.tcyr:44`, a comment rule of box-drawing characters that
  is 127 bytes but under 120 characters. The 6.7.18 lint measures characters, not bytes.
- No new compiler warning in any host build or test compile.

### Known — not changed by this release

- **The `--agnos` build is still red.** cyrius 6.7.18 narrows it but does not fix it. There
  were 25 diagnostics and 8 undefined functions, and now there are 24 and 7. The stdlib's
  `lib/pam.cyr` now fails closed off Linux, so its `sys_waitpid` arity error is gone, and the
  agnos stdlib now defines `sys_getgid`. What remains is shakti's Linux privilege model: there is
  no `sys_setuid`, `sys_setgid`, `sys_setgroups`, `sys_setsid`, `sys_dup2`, `sys_execve` or
  `sys_prctl` on agnos. The raw `SYS_IOCTL` and `SYS_DUP2` calls are also undefined there, there
  is no `STAT_UID` in agnos's stat, and agnos's `sys_waitpid` and `sys_unlink` take different
  arguments. Making it build is a design decision, not a migration. The operator ruled on 2026-12-10
  that shakti **is** an agnos target, on a privilege model where users and agents have separate ids;
  the ids are userland identities enforced by kavach, so the agnos kernel gets no uid model and the
  work is an agnos backend in shakti. `docs/development/roadmap.md` § 0.8.x records the ruling and what
  that backend has to work around on agnos today.

## [0.7.2] - 2026-09-11

### Changed

- **Toolchain `6.5.29` → `6.6.2`.** No source change; the value form needed none.
  Build, tests, and any bench/fuzz/distlib target the repo ships re-verified at the new pin.


## [0.7.1] - 2026-08-19

Toolchain and manifest maintenance. Recovers three stdlib dependencies a
cyml parser defect had been silently discarding, moves the toolchain pin to
the installed compiler, and widens the format gate to the file set CI
actually checks.

### Fixed

- **`cyrius.cyml` silently dropped three declared stdlib deps.** The cyml
  manifest parser scans for section headers *before* stripping comments, so a
  bracketed token written inside a comment that sits within a multi-line array
  is read as a new section header — the array terminates on that line and every
  entry below it is discarded with no error and no warning. The `deps` stdlib
  array carried an explanatory comment naming two sections in brackets, which
  truncated it at 19 of its 22 declared entries. The three lost were `mmap`,
  `dynlib`, and `fdlopen` — exactly the trio the comment existed to explain, and
  the chain the opt-in `nss_groups` NSS backend (ADR-010) needs. Symptom: plain
  `cyrius lib sync` vendored 35 files and none of the three, so a fresh clone
  could not resolve the fdlopen path. The comments are now bracket-free prose
  and a bracket-free EDITOR GUARD note sits above the array. Upstream parser bug
  confirmed present in cyrius 6.5.29 and reported separately; background and a
  reproducer matrix in yantra's `006-no-brackets-inside-manifest-arrays.md`.
- **Same defect, latent, above the `modules` key.** The comment between the lib
  section header and `modules` named both the lib and build sections in
  brackets. It parsed correctly only by accident — the last bracketed token in
  it happened to be the right one. Any reordering would have silently re-homed
  `modules` to the build section, which is precisely the auto-prepend failure
  that comment was written to warn against. Reworded to prose.
- **`dist/shakti.cyr` shipped without its `include` directives.** The bundle
  carried the comments explaining each required include but not the includes
  themselves, so consumers got no `sakshi`, `pam`, `mmap`, `dynlib`, or
  `fdlopen`. Regenerating under 6.5.29 emits all five.

### Changed

- **Toolchain pin bumped 6.2.12 → 6.5.29**, matching the installed compiler and
  clearing the drift warning `cyrius distlib` had been emitting (6.5.29 verified
  as a released tag — the CI installer fetches the pin, so an unreleased one
  fails the install step). The newer `cyrfmt` applies a different canonical
  continuation indent, so fourteen files across `src/`, `tests/tcyr/`,
  `tests/bcyr/`, and `tests/integration/` are reformatted — whitespace only, no
  semantic change.
- **sakshi 2.3.0 → 2.4.10.** Its one behaviour change is scoped to
  `sakshi_log_kv` under `SK_OUT_HOOK`; shakti uses only `sakshi_info`,
  `sakshi_warn`, and `sakshi_set_level`, so it is unaffected.
- **Format gate in `CLAUDE.md` widened to match CI.** The documented gate checked
  only `src/*.cyr` and `tests/tcyr/*.tcyr`, but CI checks every `.cyr`/`.tcyr`/
  `.bcyr` outside `lib/` and `dist/` — so drift in `tests/bcyr/core.bcyr` and
  `tests/integration/consumer_probe.cyr` passed locally and failed in CI. The
  gate now mirrors CI's glob list exactly — five directories spanning `.cyr`,
  `.tcyr`, `.bcyr`, and `.fcyr` — with a note to keep the two in sync, and a
  warning that a multi-file `cyrfmt --check` reports only the first drifting
  file and masks the rest.

## [0.7.0] - 2026-06-16

Internal CVE / 0-day security audit (v1.0 criterion). Closes every **Open**
item from the April survey, re-baselines the rows that were blocked on
cyrius until PAM/NSS shipped, adds pwnkit, and includes a live web sweep of
post-April 2026 CVEs. Full findings:
[`docs/audit/2026-06-16-0.7.0-cve-audit.md`](docs/audit/2026-06-16-0.7.0-cve-audit.md).

### Security

- **TIOCSTI tty-injection mitigation for lateral uid moves (ADR-011,
  CVE-2023-28339 / CVE-2016-2779).** A target that is neither the caller
  nor root now runs on a dedicated PTY (reusing the ADR-008 relay, no
  transcript), so a hostile lateral target can no longer `TIOCSTI`-inject
  back into the caller's shell. `caller → root` and same-uid keep the
  direct-exec fast path. The audit trail records `PTY=on/off`. Full
  `use_pty` parity (covering `caller → root`) is on the roadmap.
- **F-1: `getgrouplist` return-count clamp (CVE-2003-0689 class).** Audit
  of the new 0.6.4 NSS code found `_identity_nss_getgrouplist` trusting
  libc's returned count to bound a heap write. The count is now clamped to
  the destination capacity before writing (`_identity_widen_gids`), so a
  contract-violating foreign libc can neither over-read nor over-write.
- **Re-baselined the PAM/NSS rows** the April survey had deferred as
  "blocked on cyrius": pam_unix blank-password (CVE-2020-27780) confirmed
  mitigated (empty passwords are rejected before any auth call);
  pam_pkcs11 (CVE-2025-24531) and pam_namespace (CVE-2025-6020) N/A — those
  modules are never loaded (auth is `unix_chkpwd` only).
- **pwnkit (CVE-2021-4034)** assessed N/A by construction: shakti never
  indexes `argv` beyond `argc`, handles `argc==0` as a usage message, and
  sanitises the environment unconditionally and independently of argv.
- **Post-April web sweep** of 2026 sudo/PAM/polkit/util-linux advisories:
  no net-new userspace change required. Notably **CVE-2026-35535** (sudo's
  non-fatal `setuid`/`setgid`/`setgroups` during privilege drop) is N/A by
  design — shakti return-checks every drop syscall *and* post-verifies
  `getuid`/`getgid`. Two 2026 kernel CVEs ("Copy Fail" CVE-2026-31431,
  CVE-2026-46333) are out of scope (kernel patching; threat-model A6).

### Changed

- New regression tests: getgrouplist clamp (`identity.tcyr`) and the
  `session_needs_pty` PTY decision across every uid relationship
  (`session.tcyr`). `_exec_target_logged` renamed `_exec_target_pty` (it is
  now the general PTY-relay path, logged or not).

## [0.6.4] - 2026-06-16

Real NSS group dispatch — the LDAP/sssd membership gap open since the
0.2.0 Cyrius port (ADR-005) is closed, opt-in and default-off.

### Added

- **Real-NSS group resolution via the trusted fdlopen helper (ADR-010).**
  A new `[defaults]` boolean `nss_groups` (default `false`) selects the
  group-resolution backend. When enabled, `identity_lookup_groups` /
  `identity_lookup_gids` resolve membership and names through libc
  `getgrouplist(3)` / `getgrgid_r(3)`, loaded via cyrius
  `fdlopen_init_trusted` — picking up LDAP / sssd / nscd. Unblocked by the
  cyrius 6.1.29 trusted-helper work that arrived on shakti's pin in 0.6.3.
- **`NSS_BACKEND` audit action.** When `nss_groups` is requested, the
  backend-selection outcome (NSS ready / fell back to files) is
  audit-logged once at startup.

### Changed

- **Cyrius pin 6.2.11 → 6.2.12.** Tracks the toolchain patch released
  during 0.6.4 development. Build, tests, and integration suite unchanged.
- **`[deps] stdlib`**: added `mmap`, `dynlib`, `fdlopen` (for the NSS
  path); the standalone `toml` module stays dropped (6.2.x folded it into
  `bayan`; shakti uses its own mini-TOML parser).

### Security

- The NSS path uses `fdlopen_init_trusted` **exclusively** — it resolves
  only the root-owned, non-writable, non-symlink `/usr/lib/cyrius/dlopen-helper`
  and **never** the caller's `$HOME` helper, closing the setuid
  arbitrary-root-exec vector that kept shakti off `fdlopen` entirely.
- **Default-off**: a default install presents zero new attack surface. The
  root `dlopen` path does not exist for any deployment until an admin sets
  `nss_groups = true`.
- **Fail-safe fallback**: any bootstrap failure (no helper, non-x86_64,
  dlopen/dlsym miss) falls back to the `/etc/group` parser, never to the
  untrusted `$HOME` helper. Files can only return a subset of a user's NSS
  groups, so a fallback can only deny an escalation, never grant one.
- New threat-model entry **T12** records the opt-in root foreign-call path.

## [0.6.3] - 2026-06-15

Toolchain-tracking release: moves shakti onto the cyrius 6.2.x line and
refreshes pinned deps. No source-behaviour or policy/API changes — the
binary and bundle are functionally identical to 0.6.2.

### Changed

- **Cyrius pin 6.0.33 → 6.2.11.** Tracks the current toolchain (the
  pin-drift warning at build time is now silent). Builds, all 16 tests,
  and the 21-case integration suite pass unchanged on 6.2.11.
- **sakshi 2.2.5 → 2.3.0** (`[deps.sakshi]`). shakti's audit path uses
  `sakshi_*` for structured logging; the bump is API-compatible (2.3.0
  adds an atomic ring-buffer output target that shakti does not select).

### Removed

- **Dropped the vestigial `"toml"` stdlib dep.** Cyrius 6.2.x retired the
  standalone `toml` stdlib module, folding its parser into the
  consolidated `bayan` module (json + base64 + csv + toml + u128). shakti
  never used the stdlib parser — `src/policy.cyr` ships its own
  purpose-built mini-TOML loader for the (deliberately restricted) policy
  grammar — so the dependency was simply removed rather than swapped for
  `bayan`. Consumers of `dist/shakti.cyr` should likewise drop `"toml"`
  from their replicated `[deps] stdlib` list (see the integration guide).

## [0.6.2] - 2026-06-02

Linux feature-completion milestone: finishes the session-logging and LSM
surfaces to their intended scope. All opt-in and non-breaking.

### Added

- **Keystroke capture (`log_input`).** A separate opt-in switch (per-rule
  tri-state, or a `[defaults]`) records the user's input to a companion
  `<ts>-<caller>-<pid>.input.log` (mode 0600) alongside the output
  transcript. It rides the same PTY relay, so it only applies when
  `log_session` is also on. **Typed secrets are redacted**: input is never
  written while the child's tty has `ECHO` disabled (password prompts),
  failing safe to not-logging if the echo state can't be read. The audit
  record gains `INPUT_LOG=on|off`.
- **Live `SIGWINCH` window-resize propagation** during a logged session.
  The relay now watches a `signalfd` for `SIGWINCH` (no signal handler /
  x86_64 `SA_RESTORER` trampoline needed) and re-copies the window size to
  the PTY master, so full-screen apps reflow on resize. Previously only the
  start-of-session size was copied.

### Changed

- **LSM exec contexts are now auto-selected by active LSM (completes
  ADR-009).** `lsm_apply_exec` applies only the field whose LSM is active
  on the host (`/sys/kernel/security/lsm`), so one policy can carry both a
  `selinux_context` and an `apparmor_profile` and serve a mixed fleet — the
  inactive LSM's field is skipped rather than failing closed. Confinement
  requested with **no** matching active LSM still fails closed.

## [0.6.1] - 2026-06-02

Audit/hardening sweep over the exec-path features added in 0.5.0–0.6.0
(capabilities, session logging, LSM contexts). Internal review (plus an
adversarial pass over the new privilege-critical code) found and fixed the
items below. No new features; the policy/API surface is unchanged.

### Security

- **Session-log directory check is now TOCTOU- and symlink-hardened.**
  `_open_session_log` previously `stat`'d the dir (following symlinks) then
  `open`'d a path string — a stat-then-open race, and intermediate-symlink
  exposure, while running as root. It now opens the dir as an
  `O_PATH|O_DIRECTORY|O_NOFOLLOW` handle, `fstat`s the *handle*, and creates
  the transcript **relative to that fd** via `openat` (`O_EXCL|O_NOFOLLOW`,
  0600). The path is never re-resolved.
- **The dir trust check now rejects group-writable, not just
  world-writable** (`mode & 0o22`) — a root-owned but group-writable
  `session_log_dir` is no longer accepted.
- **LSM exec-context writes are LSM-aware.** `lsm_set_selinux_exec` /
  `lsm_set_apparmor_exec` now confirm the matching LSM is active
  (`/sys/kernel/security/lsm`) before writing, so AppArmor syntax can
  never be written to SELinux's `/proc/self/attr/exec` node (and a context
  requested on a host without that LSM fails closed cleanly).
- **Capability post-check.** After `capset` + ambient raise,
  `_drop_privileges` reads the effective set back via `capget` and aborts
  unless it exactly equals the requested mask — mirroring the existing
  getuid/getgid post-checks.

### Fixed

- **Session-logging relay could hang if the child died during pre-exec
  setup.** The child opened the PTY slave itself, so a failure before that
  open left the master with no slave opener and the parent's relay blocked
  forever. Switched to the forkpty pattern: the **parent** opens the slave
  pre-fork (child inherits it; parent closes its copy), so the master
  always sees `HUP` when the child exits, for any reason.
- **x86_64 `openat`/`newfstatat` syscall numbers.** The stdlib enum
  carries the aarch64 numbers (56/79); the new dir check needs the x86_64
  values (257/262), now declared locally like shakti's other x86_64-only
  syscalls.
- **Relay could truncate the final output burst.** On the poll wake where
  the master signals both data and `HUP`, the relay now drains the master
  fully (safe — reads return buffered data then EOF without blocking)
  before ending, so a large final write isn't lost from the transcript.
- **Exit-status fidelity.** A session-logged target killed by a signal now
  yields `128 + signum` (shell/sudo convention) instead of a flat `1`.
- **Defensive null-checks** on the `execve` argv/envp allocation and the
  relay pollfd buffer (consistent with the rest of the codebase).
- `dup2`/setup failures in the session-logging child now `exit 127`
  instead of proceeding with mis-wired stdio.

### Changed

- **Cyrius toolchain pin 6.0.32 → 6.0.33.** Aligns with the current
  toolchain; no source changes. `cyrius.lock` regenerated.

## [0.6.0] - 2026-06-02

Mandatory Access Control integration: a rule can launch its command under
a specific SELinux domain or AppArmor profile. Minor bump for new, opt-in,
non-breaking policy fields; existing policies are unaffected.

### Added

- **SELinux / AppArmor exec-context transitions (ADR-009).** A rule may
  carry `selinux_context = "system_u:system_r:httpd_t:s0"` and/or
  `apparmor_profile = "nginx"`. Immediately before `execve` (after the
  privilege drop, on both the direct and session-logged paths), shakti
  stages the context via the kernel's per-process exec attribute:
  `selinux_context` → `/proc/self/attr/exec` (`setexeccon`-equivalent);
  `apparmor_profile` → `exec <profile>` to `/proc/self/attr/apparmor/exec`
  (fallback `/proc/self/attr/exec`, `aa_change_onexec`-equivalent). New
  `src/lsm.cyr`; direct `/proc` writes, no libselinux/libapparmor
  dependency.
- **Audit `LSM=…`** on the `AUDIT_COMMAND` record (`selinux=<ctx>` /
  `apparmor=<profile>` / `none`).
- **`tests/integration/lsm_ctx.sh` + `lsm_probe.cyr`** — verify the
  fail-closed write behaviour against the host's active LSMs.

### Changed

- The policy `Rule` and `Evaluation` gained `selinux_context` /
  `apparmor_profile`; the matched rule's values thread through
  `check_authorization` → `evaluate()` → the exec path, like the
  capability and session-logging fields.

### Security

- **MAC-confined execution, strict fail-closed.** Rules can launch the
  target in its intended SELinux domain / AppArmor profile instead of
  shakti's. If a context is requested but cannot be applied (LSM inactive,
  unparseable, or transition denied), shakti **aborts before `execve`**
  rather than run the command in a more privileged domain. Opt-in and
  non-breaking: absent fields preserve today's behaviour.

## [0.5.1] - 2026-06-02

Session logging: shakti can now record a PTY transcript of a privileged
session, opt-in per rule. The default (non-logged) exec path is unchanged.
Also bumps the cyrius toolchain pin 6.0.31 → 6.0.32 (point release; no
source changes).

### Added

- **Session logging — per-rule PTY I/O recording (ADR-008).** With
  `log_session = true` (a `[defaults]` value rules inherit, or a per-rule
  override), shakti records a transcript of the privileged session. New
  `src/session.cyr` provides PTY allocation (`/dev/ptmx`, `TIOCGPTN`/
  `TIOCSPTLCK`), a raw-termios transform, a `poll(2)` relay loop, and the
  log header/footer writers. Policy gains `log_session` (tri-state
  per-rule: unset = inherit) and `session_log_dir`
  (default `/var/log/agnos/sessions`).
- **Audit `SESSION_LOG=on|off`** on the `AUDIT_COMMAND` record.
- **`tests/integration/session_log.sh` + `session_probe.cyr`** — verify
  the relay + log capture unprivileged (PTY probe) and, under root, the
  full shakti logged-exec path.

### Changed

- **The exec path forks when session logging is enabled.** `_exec_target`
  was refactored: the privilege drop is now a shared `_drop_privileges()`
  helper. The default (non-logged) path is **unchanged** — a direct,
  in-process `execve`, no fork, no PTY. The logged path forks: the child
  drops privilege and execs the target on a PTY slave
  (`setsid`/`TIOCSCTTY`/`dup2`), while shakti stays alive as the relay
  parent, tees output to the transcript, and exits with the child's
  status.
- **Cyrius toolchain pin 6.0.31 → 6.0.32.** Point-release bump aligning
  the pin with the current toolchain (the auto-updated 6.0.32 was drifting
  against the 6.0.31 pin). No source changes; `cyrius.lock` regenerated.

### Security

- **Session transcripts are written fail-closed to a trusted location.**
  `session_log_dir` must be root-owned and not world-writable (the same
  check `load_policy` applies); the per-session file is opened
  `O_EXCL|O_NOFOLLOW`, mode `0600`. If logging is requested but the log
  cannot be created securely, shakti refuses to run rather than execute
  unlogged. The relay parent retains root only to write the root-owned
  transcript and copy the PTY; it never interprets the byte stream.

## [0.5.0] - 2026-06-01

Least-privilege execution: a policy rule can now run an authorized command
with a chosen Linux capability set instead of full root. Minor bump for a
new, opt-in, non-breaking policy field (`capabilities`); existing policies
behave exactly as before.

### Added

- **Capability-based privilege — per-rule `CAP_*` drop (ADR-007).** A
  policy rule may now carry an optional `capabilities` list, e.g.
  `capabilities = ["CAP_NET_BIND_SERVICE"]`. When present, the authorized
  command runs as the target user with **exactly** those Linux
  capabilities instead of the full root set — least-privilege for the
  highest-value path in the tool. New `src/caps.cyr` provides the
  verified `CAP_*` bit table (0–40, `CAP_LAST_CAP = 40`), name↔bit
  mapping, and the `capset(2)`/`prctl(2)` plumbing.
- **Audit records the granted capability set.** The `AUDIT_COMMAND` line
  now carries `CAPS=<comma-separated names>` (or `CAPS=ALL` for the
  full-uid default), so forensics can see what the target ran with.
- **`tests/integration/caps_drop.sh` + `cap_probe.cyr`** — verify the
  live drop by reading `/proc/self/status` Cap* fields. Runs in an
  unprivileged user namespace (real CI coverage of the capset/ambient/
  bounding wrappers) or the full exec path under root; SKIPs otherwise.

### Changed

- **`_exec_target` gained a capability-aware drop sequence.** For a
  non-empty cap set: drop the bounding set of every unwanted cap (while
  `CAP_SETPCAP` is still effective as root) → `PR_SET_KEEPCAPS` →
  `setgroups`/`setgid`/`setuid` → `capset` (permitted=inheritable=
  effective=set) → raise each into the ambient set → `execve`. An empty
  cap set takes the **unchanged** full-uid drop path — no behavioural
  change for existing policies. Every new syscall is return-checked and
  fails closed (abort before `execve`).
- The policy `Rule` struct and `Evaluation` gained a capabilities field;
  the matched rule's set threads through `check_authorization` →
  `evaluate()` → `_exec_target`. An unknown capability name is a hard
  policy error — shakti refuses to exec (fail closed) before prompting
  for a password.

### Security

- **Least-privilege execution.** Rules can now grant a single capability
  (e.g. `CAP_NET_BIND_SERVICE`) instead of full uid-0, shrinking the
  blast radius of an authorized command. Opt-in and non-breaking: a rule
  without `capabilities` drops to the target uid with the full set
  exactly as before. The bounding-set narrowing also blocks the target
  (and anything it execs) from re-acquiring dropped caps via setuid or
  file-capability binaries.

## [0.4.2] - 2026-06-01

Closes the headline cyrius-port regression: real PAM authentication is
restored via Linux-PAM's `unix_chkpwd(8)` helper, demoting the
`/usr/bin/su` shim to a fallback. The consumer authorization/auth API
surface is unchanged; consumers must add `"pam"` to their stdlib list
(see **Changed**).

### Added

- **Real PAM authentication via `unix_chkpwd(8)`.** `src/auth.cyr::
  pam_authenticate` now forks Linux-PAM's setuid-root `unix_chkpwd`
  helper through the stdlib's `lib/pam.cyr::pam_unix_authenticate`
  (added `include "lib/pam.cyr"` in `src/lib.cyr`). This is the
  mechanism `pam_unix.so` itself uses from an unprivileged process; it
  verifies against `/etc/shadow` with a normal glibc lookup on the root
  side. New ADR-006 records the decision (and why we did **not** dlopen
  libpam directly — that path is still blocked on cyrius's NSS /
  helper-trust model).

### Changed

- **`/usr/bin/su` is demoted from primary auth backend to the
  helper-missing degradation path.** When `unix_chkpwd` is present (the
  common case) it is the authoritative backend; su is reached only when
  the helper is absent or hits a transient pipe/fork/exec error
  (`SHK_ERR_PAM_UNAVAILABLE` seam). A *rejected* password is never
  retried through su. Consumer authorization/auth API surface is
  unchanged.
- **`cyrius.cyml`: added `"pam"` to the `[deps].stdlib` list.** The
  distlib bundle now references `pam_unix_authenticate` as an unresolved
  symbol (like `sakshi_*`), so consumers of `dist/shakti.cyr` must carry
  `"pam"` in their own stdlib list. Documented in README § Dependencies;
  the integration consumer-probe enforces it.

### Security

- **Closes the headline cyrius-port regression: real PAM authentication
  is restored.** Since 0.2.0 the cyrius port authenticated through a
  `/usr/bin/su -c true` shim because `pam_authenticate` was a stub. Auth
  now goes through the distro's setuid-root `unix_chkpwd`, which honours
  every configured NSS backend (files, LDAP, SSSD, …) — closing the
  auth-side NSS gap from ADR-005 without touching the still-blocked
  `fdlopen` helper-trust path. Group-side NSS resolution
  (`src/identity.cyr`) remains local-files-only (bite 2b, still blocked).
  All auth paths (PAM success, PAM reject, su degradation) remain audit-
  logged unchanged.

## [0.4.1] - 2026-06-01

Toolchain pin maintenance. No source, API, or behavior change — the
binary, library API, and audit format are byte-for-byte equivalent to
0.4.0 apart from the embedded version string.

### Changed

- **Cyrius toolchain pin 6.0.3 → 6.0.31.** Point-release bump aligning
  the pin with the current toolchain; no breaking language change and no
  source edits required. Eliminates the per-command "pins 6.0.3 but cycc
  is 6.0.31 — toolchain drift" warning. `cyrius.lock` regenerated under
  6.0.31 (the 6.0.x stdlib resolution set shifted — e.g. `toml.cyr`,
  `regex.cyr`, `fs.cyr`, `freelist.cyr` — and is now deterministic
  again); `dist/shakti.cyr` re-emitted (cosmetic: two blank lines
  dropped). CI/release install the pinned version verbatim from the
  `[package].cyrius` line, so the pin is the single source of truth.

## [0.4.0] - 2026-05-27

Toolchain + ecosystem modernization, aligning shakti with its sibling
first-party projects (patra, sigil) now that both are on cyrius 6.0.3.
No change to the consumer authorization/auth API surface; the audit
*record* gains a structured stderr channel (see **Changed**).

### Changed

- **Cyrius toolchain pin 5.7.33 → 6.0.3.** v6.0.0 is the two-binary
  rename ceremony (`cyrc`→`cybs`, `cc5`→`cycc`); no breaking language
  change. Source idioms were already current — no rewrites required.
- **`cyrius.cyml`: moved `modules` from `[build]` to `[lib]`.** The
  compiler treats `[build].modules` as an auto-prepend list, which
  re-included every module that `src/lib.cyr` already pulls — emitting
  ~15 duplicate-fn warnings and inflating the unreachable-fn count.
  `[lib].modules` is read only by `cyrius distlib`. Build is now clean.
- **Audit stderr is now structured + level-filterable via sakshi.** The
  raw `file_write(2, …)` line is replaced by `sakshi_info` (ALLOWED) /
  `sakshi_warn` (DENIED, AUTH_FAILURE), emitting `[ts] [LEVEL] shakti: …`.
  The durable `/var/log/agnos/sudo.log` trail is unchanged (see
  **Security**). `init_tracing()` is no longer a no-op — it sets the
  sakshi level to `SK_INFO`.
- **CI/release: toolchain install now uses the upstream
  `scripts/install.sh`** (sourcing the version from `cyrius.cyml`'s pin)
  instead of a hand-rolled tarball fetch — matching patra/sigil. The
  vestigial tarball-cleanup step was removed from `release.yml`.
- **Stdlib is no longer vendored.** `lib/` was a stale 5.7.x copy tracked
  in git (and shadowed the version-pinned 6.0.3 stdlib). It is now
  gitignored and populated by `cyrius deps`, matching patra/sigil. Run
  `git rm -r --cached lib/` once to drop the tracked copy.
- Renamed the binary's `run()` → `shk_run()` to avoid colliding with the
  stdlib `process.run` (was a "duplicate fn, last definition wins"
  warning).

### Added

- **`sakshi` 2.2.5 dependency** (`[deps.sakshi]`) — structured logging,
  the `tracing` layer the Rust original always intended. Zero-alloc hot
  path, fixed stack buffers, no env reads — safe in the setuid post-fork
  path. Consumers of `dist/shakti.cyr` must declare it themselves (it is
  left unresolved in the bundle, like the stdlib); see README §
  Consumer API → Dependencies.
- **`cyrius.lock`** — now generated (shakti has a real external dep);
  CI's `cyrius deps --verify` enforces it.
- **`scripts/version-bump.sh`** — keeps VERSION, `shakti_version_string()`,
  and the CHANGELOG heading in lockstep (ports patra's pattern).

### Fixed

- **Release: removed `strip build/shakti`.** Cyrius emits minimal ELF
  with no symbol table, so `strip` didn't shrink the binary — but it
  corrupted the section/program headers, making the binary SIGSEGV on
  first run. The release `Verify version surface` step failed with exit
  139. patra/sigil never strip cyrius binaries.

### Security

- **Audit logging is preserved on every path, success and failure.** The
  authoritative record is still the file-locked, untruncated
  `/var/log/agnos/sudo.log` write (`file_append_locked`), unchanged. The
  new sakshi channel is additive; `SK_INFO` is chosen deliberately so
  ALLOWED actions still emit (a higher level would have silently dropped
  successful-command audit lines from stderr). sakshi's 256-byte line
  buffer may truncate a very long command on stderr — the file trail
  remains the complete record.

## [0.3.0] - 2026-04-28

Audit deferrals closeout — final 0.2.x-line polish before the
0.3.x feature line opens. Closes the last open finding from the
2026-04-20 internal audit (L-3) at a level the audit explicitly
deferred but a future external reviewer would expect. Nothing
removed, nothing renamed; consumer API surface unchanged.

### Security

- **L-3 — defensive `if (alloc == 0)` guards in `src/auth.cyr`
  and `src/env.cyr`.** From the 2026-04-20 internal audit's
  deferred-list. Before, an `alloc()` returning 0 (the bump
  allocator's OOM signal) would have been dereferenced by the
  next `memcpy` / `store*`, producing a SIGSEGV. After, every
  alloc site checks for 0 and returns the function's documented
  error contract — `0 - SHK_ERR_IO` for parent-side auth
  failures, `sys_exit(127)` (matching the existing exec-failure
  exit code) for child-side alloc failures inside the post-fork
  `su` invocation, `0` for pointer-returning helpers
  (`_mk_env_pair`, `_mk_env_pair_int`, `_env_key`), an empty
  vec for `shk_read_environment`, and graceful early-break for
  `_shk_read_environ`'s grow loop.

  Eleven guards added across:
  - `src/auth.cyr:su_authenticate` — pipe fd buf, child argv
    array, child empty envp, parent waitpid status buf. The
    waitpid path also calls `sys_waitpid(pid, 0, 0)` on alloc
    failure so the child is reaped rather than zombied.
  - `src/env.cyr` — initial environ buffer, grow-buffer in
    the read loop, length-out cell, per-entry copy, the two
    KEY=VAL pair builders, and the key-extractor.

  Per the audit's framing, OOM in a setuid binary is a
  terminal state and segfault is acceptable abort behaviour.
  The guards make that abort happen via documented error
  paths instead of unsynchronised SIGSEGV — eliminates the
  undefined-behaviour window between alloc and the first
  deref. Defensive hygiene; not exploitable as written.

### Notes

- **Test coverage of OOM paths**: shakti's bump allocator
  doesn't fail in any realistic test environment (it would
  require exhausting the mmap-able address space). The
  guards are reviewed by inspection, not exercised at unit
  level. A future audit could add an alloc-fault-injection
  hook in `lib/alloc.cyr` to make this testable.
- **Downstream propagation**: when `_mk_env_pair` returns 0
  on OOM, the existing `vec_push(out, 0)` in
  `sanitize_environment` will null-terminate `envp` early at
  execve marshalling, dropping subsequent entries (truncated
  but not corrupt env). Acceptable fail-soft per the audit
  framing; flagged for a future propagation pass if a
  consumer surfaces a concern.

### Roadmap

- [x] **L-3** — closed in this release.
- [ ] **L-2** — env-read buffer leak on grow remains deferred.
  Blocked on `free()` in shakti's allocator; would require
  switching to `lib/freelist.cyr` or pre-sizing via `stat(2)`.
  Not security-relevant for single-shot CLI; see roadmap.
- Capability-based privilege (CAP_*) is queued for **0.3.1**
  per the v0.3+ roadmap.

## [0.2.3] - 2026-04-28

Toolchain-modernization release. Bumps the cyrius pin from 5.4.17
to 5.7.33, re-formats the source tree under the new cyrfmt
continuation-indent rules (5.7.22), regenerates `dist/shakti.cyr`
against the bumped toolchain, and brings CI/release workflows up
to the daimon/nous standard. No behaviour changes; one runtime-
visible artefact is the version banner.

### Changed

- **cyrius `5.4.17` → `5.7.33`.** Stdlib API surface used by
  shakti is unchanged across the bump (verified against:
  `syscalls`, `string`, `alloc`, `freelist`, `fmt`, `str`,
  `vec`, `io`, `fs`, `args`, `hashmap`, `toml`, `regex`,
  `tagged`, `process`, `assert`, `bench`, `fnptr`). Picks up
  the v5.6.34 `alloc` grow-undersize SIGSEGV fix passively;
  silences the v5.7.8 `_SC_ARITY` SETSID warning that used to
  appear on every build.
- **`src/`, `tests/tcyr/`, `tests/bcyr/`, `tests/integration/`
  reformatted by cyrfmt 5.7.33.** v5.7.22's brace-tracking
  fix changed continuation-indent rules; rewrote 10 files
  (`src/env.cyr`, `src/main.cyr`, `src/policy.cyr`, `tests/
  tcyr/api.tcyr`, `tests/tcyr/audit.tcyr`, `tests/tcyr/
  fuzz.tcyr`, `tests/tcyr/policy.tcyr`, `tests/tcyr/validate.
  tcyr`, `tests/bcyr/core.bcyr`, `tests/integration/
  consumer_probe.cyr`) so `cyrfmt --check` is now clean across
  the tree.
- **`dist/shakti.cyr` regenerated** under the bumped toolchain
  + reformatted sources. Bundle line count unchanged (2417);
  byte-level diff reflects the cyrfmt rewrite plus the
  version-string bump.
- **`shakti_version_string()` → `"shakti 0.2.3 (cyrius port)"`**
  in `src/lib.cyr`.

### CI / Release

- **`.github/workflows/ci.yml` rewritten** to match the
  daimon/nous standard. Adds: `cyrius vet`, `cyrfmt --check`
  (hard fail on drift now that the tree is clean), `cyrius
  lint` (advisory pending the long-line hygiene pass on test
  fixtures), `cyrius deps --verify` (gated on
  `cyrius.lock` presence), ELF magic check, version-surface
  assertion (`./build/shakti --version` must contain
  `$VERSION`), `cyrius distlib` drift gate, integration script
  + consumer probe, `fuzz/*.fcyr` runs, `bench-history.sh`
  artefact upload, separate `security` job (forbidden-call
  scan + privilege-drop return-check audit), `docs` job
  (required-file inventory + cross-file version consistency).
- **`.github/workflows/release.yml` rewritten** to gate on the
  new ci.yml, verify `tag == VERSION`, build with `strip`,
  re-run tests + integration, hard-fail on `dist/shakti.cyr`
  drift at tag time, archive a versioned source tarball
  (`shakti-X.Y.Z-src.tar.gz`), x86_64 binary
  (`shakti-X.Y.Z-x86_64-linux`), and the consumer bundle
  (`shakti-X.Y.Z.cyr`), publish `cyrius.lock` + `SHA256SUMS`
  alongside, and auto-flag `0.x` tags as prerelease for the
  GitHub Release.

### Security

- **CI security scan tightened.** New `security` job hard-fails
  on: any `system(`, `exec_str(`, `sys_system(` call site (any
  shell-out is a bypass of the validate / authorize / drop
  pipeline); any unchecked `sys_setuid` / `sys_setgid` /
  `sys_setgroups` call site (regression guard for the H-1
  audit fix from 0.2.2). Carried over from the audit cadence
  established in 0.2.2.

### Refactored

- **NSS group resolution — bite 2a (files-only).** Both
  `identity_lookup_groups` and `identity_lookup_gids` in
  `src/identity.cyr` now delegate to `lib/grp.cyr`'s shared
  `/etc/group` reader (`grp_getgrouplist` + `grp_getgrgid`).
  Drops ~80 LOC of bespoke field-walking and a private
  `_identity_member_match` helper. `lib/grp.cyr` is added to
  `cyrius.cyml [deps] stdlib`. **This does not restore
  LDAP/sssd**: `lib/grp.cyr` bypasses NSS entirely (musl-style
  `/etc/group` parser), same as the code it replaces. Real
  NSS dispatch needs the libc-fdlopen path, blocked on a
  setuid-safe helper-trust model — captured as a future
  blocker on the roadmap.
- **Behaviour change — primary group now included in
  `identity_lookup_groups`.** Matches `getgrouplist(3)` /
  sudo semantics: a policy rule that names a user's primary
  group should match the user, even when the `/etc/group`
  member list is empty (the common case for `root` on stock
  Ubuntu/Debian). Previously a rule like `group = "users"`
  would not match a user whose primary group was `users`
  unless they were also in the member list. New test
  `t_lookup_groups_root_includes_primary` locks this in;
  `t_lookup_groups_root_well_formed` updated; new
  `t_lookup_groups_missing_user`. Identity test count
  23 → 30 (+7 portable assertions).

### Audit deferrals (closeout)

- **L-1 — `update_timestamp` no longer conflates open(2)
  errors as `SHK_ERR_SYMLINK`.** From the 2026-04-20 internal
  audit. `O_NOFOLLOW` on a symlinked path returns `-ELOOP`
  (40); other errors (`-EACCES`, `-ENOENT`, `-EMFILE`, …) now
  surface as `SHK_ERR_IO`. Operator-debuggability fix; no
  security delta.
- **L-2 (env-read buffer leak on grow)** remains deferred —
  `lib/alloc.cyr` is a bump allocator with no `free`, so the
  fix would require switching shakti to `lib/freelist.cyr` or
  pre-sizing via `stat(2)`. Not security-relevant for the
  single-shot CLI invocation.
- **L-3 (unchecked `alloc()` returns)** remains deferred —
  spans multiple call sites in `auth.cyr` and `env.cyr`;
  earmarked for a defensive-checks pass.

### Internal

- **NSS / PAM blocker note** updated in
  `~/.claude/projects/.../memory/blocker_dynlib_libc_init.md`.
  cyrius v5.5.27 shipped `lib/pam.cyr::pam_unix_authenticate`
  (forks `unix_chkpwd` setuid helper) and v5.5.34 completed
  `fdlopen_init_full` orchestration. The dynlib libc-init
  block cited in the parked memory is lifted; the migration
  from shakti's PAM stub is now a tractable feature task,
  not a parking lot. Tracked for v0.3.

## [0.2.2] - 2026-04-20

Audit-driven patch release. Pairs an internal adversarial self-
review with an external-CVE-surface survey; ships five hardening
fixes surfaced by the internal pass plus the two audit artefacts.

### Security

- **H-1 — privilege-drop return values now checked.**
  `src/main.cyr:_exec_target` previously ignored return values from
  `sys_setgroups` / `sys_setgid` / `sys_setuid`. A silent failure
  (SELinux/AppArmor denial, seccomp, `NO_NEW_PRIVS`, exotic
  capability state) would have let the process continue to
  `sys_execve` with its pre-drop uid — exactly the outcome the
  drop was meant to prevent. All three calls now abort with exit
  code 1 on negative return, and the post-condition is verified
  via `sys_getuid()` / `sys_getgid()` before exec. Matches the
  "check every drop return" pattern sudo adopted after historical
  setresuid incidents.
- **H-2 — integer-overflow guard on numeric field parsers.**
  `_identity_parse_uint` (`src/identity.cyr`) and `_shk_parse_int`
  (`src/policy.cyr`) now cap valid range at `UINT_MAX`
  (4,294,967,295 = Linux uid/gid ceiling). Inputs past the cap
  return the existing `-1` parse-error sentinel rather than
  wrapping silently. Gated on assumption S1 (root-writable
  `/etc/passwd` / policy files) so not an in-scope exploit path,
  but matches setuid-context parsing hygiene.
- **M-1 — timestamp-directory symlink check.**
  `_shk_ensure_ts_dir` now uses `SYS_LSTAT` (not `SYS_STAT`) and
  rejects `S_IFLNK` explicitly. Symmetric with `check_timestamp`
  which already used LSTAT. Defence in depth: a symlink at
  `/var/run/agnos/sudo` pointing at any other root-owned directory
  no longer silently redirects timestamp writes.
- **M-2 — empty-name `/etc/passwd` / `/etc/group` entries now
  skipped.** `identity_lookup_uid` and `identity_lookup_groups`
  previously allocated zero-length name cstrs for malformed
  entries starting with `:`. Downstream code fail-closed via
  `validate_username`, but emitting empty names was noise. Now
  those entries are skipped cleanly.
- **I-1 — clarifying comment** on empty-envp intent in
  `su_authenticate`. Documents that no-env is the injection-surface
  reduction, not an oversight.

### Added

- **`docs/audit/2026-04-20-internal-review.md`** — internal
  adversarial self-review. Findings H-1, H-2, M-1, M-2, I-1 (shipped
  in 0.2.2) plus L-1 / L-2 / L-3 deferred to v0.3 polish work.
  Severity rubric, method notes, review cadence.
- **`docs/audit/2026-04-20-external-cve-review.md`** — known-CVE
  surface survey. ~30 entries across sudo (6), OpenDoas (2),
  util-linux su/runuser (3), Linux-PAM (5 — all ⏳ gated on cyrius
  5.5.x PAM re-enablement), glibc NSS (3), LD_PRELOAD / env (3),
  TTY (3), timestamp (4), systemd-adjacent (2). Each mapped against
  shakti's implementation with status marker: ✅ Mitigated, ➖ N/A,
  ⏳ Blocked-on-future, ⚠️ Open, 🔍 Review. Zero Open CVE classes
  outside the TIOCSTI family. Handoff artefact for the post-release
  third-party audit.
- **`docs/audit/README.md`** — dated-report convention for the
  `docs/audit/` tree. Table of current entries, expected future
  entries, "don't edit, supersede" rule.
- **`tests/tcyr/identity.tcyr:parse_uint overflow guard`** — 5 new
  assertions covering the overflow-rejected path, the exactly-at-
  `UINT_MAX` boundary, `UINT_MAX + 1` rejection, and normal-value
  parsing as control.
- **`tests/tcyr/policy.tcyr:t_timestamp_ttl_overflow_rejected`**
  — policy parser rejects a ttl of `99999999999999999999`; default
  TTL (300) is preserved rather than silently accepting a wrapped
  value.

### Threat model

- **`docs/architecture/threat-model.md`** — added **T11 (TIOCSTI
  terminal-input injection)** surfaced by the CVE review. Lateral
  uid moves (caller → non-root target) share the caller's tty;
  mitigation today is partial (kernel-level `legacy_tiocsti` sysctl
  advisory); full PTY-allocation fix tracked in v0.3+ roadmap.
  "Related documents" section cross-links the CVE review.
- **`SECURITY.md`** — "Threat Model + CVE review" section now links
  both audit documents; T-count updated to 11.

### Test totals (post-0.2.2)

- **334 unit** assertions (up from 328) across 14 `.tcyr` files.
- **20,101 property-fuzz** assertions (unchanged).
- **18 integration** assertions (unchanged).

## [0.2.1] - 2026-04-20

### Changed

- **Cyrius toolchain pin 5.4.11 → 5.4.17**. Released specifically to
  unblock shakti's mini-TOML multi-line array work — `lib/toml.cyr`
  gained the canonical bracket/quote state-machine algorithm shakti
  ports in this release. Also inherits v5.4.12-1 (toolchain cleanup),
  v5.4.13 (`fncall7`/`fncall8`), v5.4.14 (dep-tag fix), v5.4.15
  (`lib/keccak.cyr`), v5.4.16 (keccak rotl64 inlining) — none
  load-bearing for shakti today.

### Fixed

- **Multi-line arrays in policy files now parse correctly.**
  Previously, any `commands = [` followed by a newline silently
  truncated to an empty array — operators writing reviewable
  one-entry-per-line policies got the fail-closed path (no commands
  matched) instead of the intended policy. Ported cyrius v5.4.17's
  `lib/toml.cyr:elif (vc == 91)` algorithm into `src/policy.cyr:
  parse_policy`: detect `[` as first non-space char after `=`, walk
  forward tracking quote state (quoted `]` inside a string doesn't
  close the outer bracket) and bracket depth (nested `[` bumps
  depth). Closes
  `docs/development/issues/archived/2026-04-19-mini-toml-parser-limits.md`.
- **`_shk_parse_str_array` defensive advance-guard.** Unexpected
  characters inside array bodies (notably `#` — inline array
  comments remain out of scope) used to stall both inner loops with
  `pos` unchanged, infinite-looping the parser. Outer loop now
  records `loop_start` and force-advances 1 byte if the iteration
  didn't progress. Silent-drop of the malformed entry rather than
  hanging.

### Added

- **`tests/tcyr/policy.tcyr:t_multiline_array_parses` +
  `t_multiline_array_empty` + `t_multiline_array_with_deny`** —
  three new positive-assertion tests encoding the fixed behaviour
  (62 cases total in `policy.tcyr`, up from 50). Closes the
  resolution doc's acceptance gate 2.
- **`docs/examples/sudoers.toml` + `fragments/10-deploy.toml` +
  `fragments/20-ops.toml` un-squished** back to multi-line arrays
  for reviewability. Smoke-test at `tests/tcyr/examples_smoke.tcyr`
  still passes all 17 cases against the new shape.
- **`docs/examples/README.md` "Formatting limits" updated**: case 1
  (multi-line arrays) removed; case 2 (inline `#` in array body)
  documented with two workarounds (out-of-array comment, whole-rule
  comment); case 3 (triple-quoted strings) marked out of scope.



### Changed

- **Cyrius toolchain pin 5.2.1 → 5.4.11** (`cyrius.cyml`). Brings in
  three-and-a-half months of upstream work; relevant inheritance for
  shakti (all on the x86_64 Linux static target):
  - v5.2.1 `cyrius deps --lock` / `--verify` — supply-chain hash
    verification (SHA256 lockfile) available for CI.
  - v5.3.3 `mulh64(a, b)` builtin — not used directly by shakti
    today, but upstream sigil adopts it which drops AES-GCM paths
    that shakti may eventually depend on.
  - v5.3.5 `secret var name[N];` — zeroise-on-exit arrays. Adopted
    in `_prompt_and_authenticate` (see Security section below).
  - v5.3.7 → v5.3.14 dynlib machinery (IRELATIVE, IFUNC,
    cpu_features/TLS/stack_end bootstrap, bounds-checked indirect
    calls). Not unblocking NSS/PAM yet, but the infrastructure is
    in place and simple libc calls via `dynlib` work today.
  - v5.3.14 `lib/args.cyr` — empty-string args no longer silently
    dropped; argv/argc correctness fix inherited.
  - v5.4.9 ships sigil 2.8.4 (AES-GCM fix + hardening pass) in the
    toolchain dep graph.
  - v5.4.10 `lib/thread.cyr` post-clone trampoline — not used by
    shakti but inherited.
  - v5.4.11 per-arch `lib/syscalls.cyr` split with arch-dispatched
    `Stat` enum (`STAT_MODE` / `STAT_UID` / `STAT_GID` / `STAT_BUFSZ`).
    Shakti's hand-rolled `STAT_MODE_OFF` / `STAT_UID_OFF` /
    `STAT_BUF_SIZE` constants (x86_64 literals) are replaced with the
    cyrius enum names — the migration path the cyrius changelog
    recommends for downstream consumers. Residual x86_64-specific
    values (`SYS_LSTAT`, `SYS_READLINK`, `SYS_CLOCK_GETTIME`,
    `SYS_CLOSE_RANGE`, `STAT_MTIME_OFF`, `S_IF*`, `O_NOFOLLOW`)
    remain shakti-local with a comment noting aarch64 cross-build
    would need them remapped.
- Test suite: 239 cases across 9 `.tcyr` files + bench harness; all
  pass against the v5.4.9 toolchain with no source changes required.

### Added

- `src/identity.cyr` — local-files identity backend extracted from
  `main.cyr`. Public API: `identity_lookup_uid`,
  `identity_lookup_user`, `identity_lookup_groups`,
  `identity_lookup_gids`. The previous inline parsers in `main.cyr`
  (uid lookup, group lookup, target uid lookup) are removed in
  favour of this module.
- `tests/tcyr/identity.tcyr` — 12 cases covering uid/name lookup,
  missing-user fallthrough, substring-safety on colon-anchored
  matches, primary-gid-first ordering, and primary-vs-supp dedup.
- `docs/adr/005-identity-backend-port-to-cyrius.md` — captures the
  decision to use local-files parsing in `src/identity.cyr` for the
  0.2.x line, along with the cyrius dependency chain that gates
  restoring NSS backend parity. Replaces the stale "blocked on
  cyrius 5.3.1" note in the roadmap.

### Changed (P(-1) review cleanups)

- `policy.cyr:_shk_copy_trim` — removed the vestigial first trim-left
  loop (commented "Restart cleanly (the idiom above is to exit the
  trim-left loop)"). The second loop was the real trim-left; the
  first was broken and dead. No behaviour change; ~11 lines deleted.
- `policy.cyr:check_authorization` — replaced the `else { i = i; }`
  noop with an early `continue` when neither user nor group matches.
  Flow is now linear; same benchmarks (~1-2µs per call).
- `cyrius.cyml` — `version = "${file:VERSION}"` (v5.1.13 expansion)
  so the VERSION file is the single source of truth for the manifest.
- `src/lib.cyr:shakti_version_string()` — centralises the in-source
  version string; `main.cyr:--version` now reads from it rather than
  a hardcoded literal. Still hand-sync with VERSION on bumps.
- `cyrius.cyml [build] output = "build/shakti"` — binary lands under
  `build/` (gitignored) by default rather than the repo root.

### Performance

- **`sanitize_environment` 141µs → 33µs (4.3×)**. Replaced the linear
  vec scan of the 51-entry unsafe list + 9-entry safe list with a
  `lib/hashmap.cyr` lookup. `_shk_unsafe_cache` / `_shk_safe_cache`
  are still lazy singletons; first call still builds the map, every
  call thereafter is O(1). Other hot-path benchmarks unchanged:
  `command_matches/*` ~1µs, `validate_command` ~1µs,
  `check_authorization/*` 1–2µs, `parse_policy` ~14µs.

### Security

- **`_prompt_and_authenticate` adopts `secret var pbuf[1024]`**
  (cyrius v5.3.5). The password buffer is now a stack array with an
  auto-synthesised zeroise prologue wired into every return path —
  including early returns from MAX_AUTH_ATTEMPTS exhaustion, empty
  input, and successful authentication. Replaces the prior
  heap-allocated `alloc(1024)` + hand-rolled `_zeroize_cstr` (which
  only cleared `strlen(buf)` bytes, not the full buffer).
  `_read_password` split into `_read_password_into(buf, cap)` so the
  caller owns the lifetime and can apply `secret`. Between-attempt
  `memset(&pbuf, 0, PW_BUF_CAP)` remains as defense in depth for the
  in-loop window.
- **Fixed null-byte leak in `_print_usage`**. Hand-counted byte
  lengths drifted by +1 on seven usage lines, leaking one null byte
  per option into help output (`od -c` showed `\0` between lines).
  Replaced every `file_write(fd, s, N)` call with a `_write_line(fd,
  s)` helper that measures with `strlen`. Structural fix prevents
  the bug class.
- **`shakti` (no args) now prints usage instead of a policy-load
  error**. The "command required" check moved ahead of the policy
  load so running shakti bare no longer tries to read
  `/etc/agnos/sudoers.toml` and fails with "failed to load policy".

### Added

- `tests/tcyr/fragments.tcyr` — 13 cases covering
  `_shk_load_fragments` defense gates (nonexistent dir, world-
  writable dir, non-directory target), the lexicographic sort helper
  `_shk_sort_str_vec`, and `str_compare_lex`.
- `tests/tcyr/fuzz.tcyr` — property-based fuzz harness porting the
  four `rust-old/fuzz/fuzz_targets/` harnesses (`parse_policy`,
  `validate_command`, `command_matches`, `validate_username`) that
  regressed in the 0.2.0 port. Cyrius has no coverage-guided fuzzer
  infra; this uses a deterministic xorshift64 PRNG with an
  adversarial byte menu (`/ \ " ' [ ] = ; | $ ( ) space # , . - _`)
  and 2500 iterations per target. **20,101 assertions pass** per run
  with no crash or invariant breach. Seeds are printed on failure so
  any regression is deterministically reproducible. Iteration budget
  tunable via `FUZZ_ITERS`.
- `tests/integration/cli.sh` — 16 bash-harness assertions covering
  the non-privileged CLI surface (`--version`, `--help`, `-V`/`-h`
  aliases, no-args, unknown option, `--` delimiter). Policy-loading
  paths (`--list`, `--check`, `--invalidate`, full exec flow) still
  need a root-owned fixture to exercise — tracked for a v0.3 CI
  harness.
- Test count: **252 `.tcyr` unit assertions** (up from 239) +
  **20,101 fuzz assertions** + 18 integration + bench harness.

### Install

- **`scripts/install.sh`** — idempotent system installer. Installs
  `build/shakti` setuid-root to `/usr/bin/shakti` (mode 4755),
  creates `/etc/agnos/` with `sudoers.d/` fragment directory,
  provisions `/var/run/agnos/sudo` (mode 0700), drops the
  `tmpfiles.d` snippet, installs the PAM service config. Flags:
  `--with-example-policy` copies the annotated example in as the
  starting policy; `--no-pam` / `--no-tmpfiles` skip those steps;
  `PREFIX` / `SYSCONFDIR` / `RUNDIR` / `TMPFILESDIR` env
  overrides for non-standard layouts. Refuses to run non-root.
- **`etc/tmpfiles.d/shakti.conf`** — systemd-tmpfiles entry that
  recreates `/var/run/agnos/sudo` (0700 root:root) at every boot,
  since `/var/run` is tmpfs. Avoids first-invocation mkdir races
  between concurrent shakti calls.
- **README** — added Install section. Test-command list updated with
  integration script + cyrius version floor bumped to 5.4.11.

### CLI parser refactor + direct unit coverage

- **`src/cli.cyr`** (new) — CLI parsing extracted from `src/main.cyr`
  so tests can include it without triggering main's top-level
  `syscall(SYS_EXIT, rc)`. Not added to the consumer bundle —
  library consumers build their own entry points on
  `evaluate_with_policy`; shakti's CLI surface is binary-specific.
  `_parse_cli()` is now a thin wrapper over `_parse_cli_from(args_vec)`
  that collects the real argv from `argc()` / `argv()`.
- **`tests/tcyr/cli.tcyr`** — **47 direct unit assertions** across
  defaults, `--version`/`-V`, `--help`/`-h`, `-u`/`--user`,
  `-p`/`--policy` (including missing-arg error paths),
  `-k`/`-l`/`-c` flag shorthands, `--` delimiter handling,
  unknown-option rejection, first-positional-captures-rest
  semantics, and flag-ordering combinations. Previously only
  exercised via subprocess integration tests; now every branch
  in the parser has a targeted assertion.

### Known limitations

- **`docs/development/issues/archived/2026-04-19-mini-toml-parser-limits.md`**
  — filed for language-agent review. Surfaced while writing
  `docs/examples/*` — shakti's local mini-TOML parser in
  `src/policy.cyr` doesn't support multi-line array values or
  inline `#` comments inside array bodies. Workaround today:
  collapse arrays to a single line. Fix is a downstream-only patch
  to `parse_policy` + `_shk_parse_str_array` (cyrius `lib/toml.cyr`
  is explicitly out of scope — shakti's local parser stays local).
  Security impact: none (fail-closed); ergonomic only. Issue file
  includes reproduction, two approach sketches, acceptance
  criteria.

### Policy examples

- **`docs/examples/sudoers.toml`** — fully annotated single-file
  policy covering every rule type: wheel full-access, named
  administrator, NOPASSWD CI deploy user with `deny_commands`
  precedence demo, ops group diagnostics, wildcard-user
  self-service passwd, dedicated build-bot account. Comments walk
  through `[defaults]` options and each pattern form.
- **`docs/examples/fragments/`** — four files demonstrating
  `include_dir` deployment: `main.toml` declares defaults, the
  numbered fragments (`00-base.toml`, `10-deploy.toml`,
  `20-ops.toml`) carry team-scoped rules loaded in lexicographic
  order.
- **`docs/examples/README.md`** — index, deployment steps for both
  single-file and fragment layouts (with correct `install -o root
  -g root -m 0644` invocations), `--check` linter output guide,
  rule-ordering + first-match-wins notes, and a dedicated
  "Formatting limits" section documenting the mini-TOML parser's
  single-line-array constraint.
- **`tests/tcyr/examples_smoke.tcyr`** — **17 assertions** that
  parse each shipped example through `parse_policy`, verify rule
  counts, confirm the deploy rule carries its `deny_commands`
  + NOPASSWD, and assert the annotated example produces zero
  `LINT_ERROR` warnings. Guards against silent schema drift.

### Documentation expansion

- **`docs/architecture/overview.md`** — added "Library boundary and
  distribution" section covering the binary/library split, the
  `cyrius distlib` mechanics, the 9-file bundle-order map with
  cross-module dependencies annotated, the publish flow
  (edit → test → distlib → integration probe → commit), and the
  cyrius-toolchain floor for consumers. Module Structure table now
  has an "In library bundle" column marking `main.cyr` as binary-
  only. Pointer note at the top directing security reviewers to the
  threat-model doc.
- **`docs/architecture/threat-model.md`** — new. Structured for an
  external security reviewer: five in-scope attacker classes
  (A1 local unpriv, A2 compromised authorised, A3 co-located
  process, A4 filesystem, A5 hostile policy author) and three
  out-of-scope (A6 kernel, A7 physical, A8 supply chain); trust
  boundary diagram + table; a ten-entry assumption register
  (S1–S10) documenting what must hold for mitigations to work;
  ten threat entries (T1 shell injection through T10 co-located
  setuid) each with attack description, mitigation, residual risk,
  and test coverage references; non-goals; open gaps table cross-
  referencing the port-regressions list.
- **`SECURITY.md`** — 0.1.x → 0.2.x version row swap; security
  properties list updated to reflect cyrius-era implementation
  (`secret var`, per-TTY timestamp, hashmap-backed env blocklist);
  new "Threat Model" section links the threat-model doc +
  architecture overview.

### Documentation audit

- **`docs/architecture/overview.md`** — purged Rust-era claims:
  threat model row now names `secret var pbuf[1024]` (v5.3.5) instead
  of the `zeroize` crate; group-resolution row honestly states
  `/etc/group` parsing with the NSS path tracked for cyrius 5.5.x;
  auth flow reflects the `su` shim + `SHK_ERR_PAM_UNAVAILABLE`
  fall-through rather than "try PAM first"; consumer-API example
  rewritten in cyrius syntax pointing at `dist/shakti.cyr` and
  `docs/guides/integration.md`.
- **`docs/development/dependency-watch.md`** — fully rewritten for
  the cyrius era. Active surface: cyrius toolchain pin, Linux
  syscall ABI, `/etc/passwd` + `/etc/group` format, `/usr/bin/su`
  semantics, PAM service config file, mini-TOML parser limits. Old
  RUSTSEC-2025-0040 / RUSTSEC-2023-0059 / RUSTSEC-2023-0040
  (`pam` 0.7.0 → `users` 0.8.1) advisories moved to **Resolved** —
  the Rust dependency graph is gone.
- **`docs/adr/001-timestamp-o-nofollow.md`** — added post-port note:
  decision preserved verbatim; implementation no longer goes through
  `nix::fcntl::open`, calls `syscall(SYS_OPEN, …, O_NOFOLLOW, 0600)`
  directly.
- **`docs/adr/002-initgroups-for-target-user.md`** — added post-port
  note: decision preserved; implementation regressed from
  `nix::unistd::initgroups` (NSS-aware) to local-files
  `/etc/group` parsing (`src/identity.cyr:identity_lookup_gids`);
  LDAP/sssd gap revisits at cyrius 5.5.x. Cross-references ADR-005.
- **`CLAUDE.md`** — replaced the cargo-era cleanliness-check
  command list (`cargo fmt`, `cargo clippy`, `cargo audit`,
  `cargo deny`, `cargo doc`) with the cyrius-era equivalents
  (`cyrius test`, `sh tests/integration/cli.sh`, `cyrfmt --check`,
  `cyrlint`, `cyrius build`, `cyrius distlib`). Added an explicit
  note that `dist/shakti.cyr` drift is a commit-blocker.
  Version-sync checklist updated: VERSION → `cyrius.cyml`
  (`${file:VERSION}`) → `shakti_version_string()` in `src/lib.cyr`
  → zugot recipe. Project-type line now "Cyrius binary + library"
  (was "Binary crate").
- **README** — "Consumer API" section references both the bundle
  and piecemeal module pickup; ark listed as fourth consumer
  alongside argonaut / agnoshi / daimon; points readers at
  `docs/guides/integration.md`.

### Library publishing

- **`dist/shakti.cyr`** — 80 KB self-contained bundle generated by
  `cyrius distlib`. Consumers pull it via
  `[deps.shakti] modules = ["dist/shakti.cyr"]` against a pinned tag,
  same pattern sigil / nous / yukti use. Commit the bundle alongside
  source — `cyrius distlib` after any `src/*.cyr` edit.
- **`cyrius.cyml [build] modules`** — declares the 9-module bundle
  order (`src/lib.cyr` first for constants, then validate → env →
  identity → timestamp → audit → auth → policy → api). `src/main.cyr`
  is deliberately excluded (it's the CLI entry; its top-level
  `syscall(SYS_EXIT)` would fire inside the consumer).
- **`tests/integration/consumer_probe.cyr`** — 8-assertion smoke test
  that compiles against `dist/shakti.cyr` with only the declared
  stdlib surface and exercises `validate_username`, `parse_policy`,
  `command_matches`, and `is_unsafe_env`. Wired into
  `tests/integration/cli.sh` so a stale bundle becomes a test
  failure. Regenerate with `cyrius distlib` and re-run.
- **`docs/guides/integration.md`** — consumer-facing guide covering
  both the bundle and piecemeal module patterns, dependency ordering,
  public API surface table, default paths, bundle-regeneration, and
  cyrius version floor.
- **README** — updated "Consumer API" section to point at both
  `dist/shakti.cyr` and individual modules; added ark as the fourth
  consumer alongside argonaut / agnoshi / daimon.

### Security

- **Supplementary groups regression closed**: `_exec_target` no
  longer calls `setgroups(0, NULL)` before dropping privileges.
  It now populates the target user's supplementary group list via
  `identity_lookup_gids` (initgroups(3) parity using `/etc/group`),
  matching the rust-old build with the `pam` feature disabled.
  LDAP/sssd resolution is still a known gap and remains tracked
  for the NSS-via-libc bite.

## [0.2.0] - 2026-04-17

### Changed

- **Language port**: reimplemented in [Cyrius](https://github.com/MacCracken/cyrius)
  (pinned to 5.2.1). The original Rust implementation is preserved in
  `rust-old/` for reference. Binary size dropped from ~1.8 MB (Rust release,
  dynamic libc + PAM) to 410 KB (static, no runtime).
- Project layout adopts patra flatten style: vendored stdlib in `lib/`,
  module-per-file in `src/`, tests in `tests/tcyr/`, benches in `tests/bcyr/`.
- `cyrius.cyml` replaces `Cargo.toml` as the build manifest.
- Error handling: anyhow::Result → integer `SHK_ERR_*` codes with
  `shk_err_msg()` for human-readable messages.
- Structs: serde-derive → manual offset enums + `store64`/`load64`
  accessors (`PolicyOff`, `DefOff`, `RuleOff`, `CfgOff`, `EvalOff`,
  `AuthzOff`, etc.).
- `AuthzResult` + `Evaluation` expose error codes and boolean fields
  rather than Rust enums / `#[non_exhaustive]` wrappers.
- Test suite grew from 130 to 219 cases across 8 `.tcyr` files.

### Added

- Benchmarks (`tests/bcyr/core.bcyr`) for the hot paths: command_matches
  (4 variants), validate_command, parse_policy, check_authorization
  (3 variants), sanitize_environment.
- `scripts/bench-history.sh` rewritten for cyrius bench output format.
- Local mini-TOML parser in `src/policy.cyr` — the stdlib parser only
  recognises `[[array]]` sections, but shakti's schema uses `[defaults]`.
- README expanded with architecture map and consumer-integration guidance.

### Removed

- `Cargo.toml`, `Cargo.lock`, `deny.toml`, `rust-toolchain.toml` (Rust
  tooling; see `rust-old/` if needed).
- `src/*.rs` (moved into `rust-old/` by `cyrius port`).
- Rust-only dependencies: anyhow, serde, toml, tracing, tracing-journald,
  nix, zeroize, pam, criterion.

### Security

- Preserved: O_NOFOLLOW timestamp open, per-TTY isolation, root-ownership
  checks on policy files / timestamps / include fragments, LD_*
  prefix catch-all, BASH_FUNC_* prefix catch-all, shell-metacharacter
  rejection in command names, path-traversal rejection in usernames,
  argument-level wildcard matching.
- **PAM**: the Rust `pam` crate integration is stubbed in `src/auth.cyr`
  pending a libpam binding via `dynlib.cyr`. All authentication currently
  falls through to the `/usr/bin/su` shim — same security posture as the
  Rust build with the `pam` feature disabled.
- **NSS group resolution**: the Rust `getgrouplist(3)` call is replaced
  with direct parsing of `/etc/group`. This regresses LDAP/sssd support
  that was added in 0.1.x; restoring it will require a libnss binding.
  File this as a known gap for consumers using remote identity stores.
- **initgroups**: the target process's supplementary groups are cleared
  via `setgroups(0, NULL)` rather than populated. `setgid`/`setuid` still
  set the primary GID/UID correctly, but callers who rely on supplementary
  group membership of the target user will see different behaviour than
  the Rust build.

---

The remainder of 0.2.0's scope was landed in Rust before the port and
is preserved verbatim from the pre-port changelog:

### Added

- Argument-level wildcard matching in policy patterns (e.g., `/usr/bin/systemctl restart *`)
- `BASH_FUNC_*` prefix block in env sanitization (ShellShock defense)
- 8 additional unsafe env vars: `GEM_HOME`, `GEM_PATH`, `BUNDLE_GEMFILE`, `LUA_PATH`, `LUA_CPATH`, `PHPRC`, `PERL_MM_OPT`, `INPUTRC`
- `#[non_exhaustive]` on `Evaluation` struct
- `--check` / `-c` CLI flag for policy linting (detects unreachable rules, dangerous wildcards, duplicate rules, missing user/group)
- `lint_policy()` function in library API for programmatic policy validation
- `cargo-fuzz` harnesses for `parse_policy`, `validate_command`, `command_matches`, `validate_username`
- 53 new tests (130 total, up from 77) covering security-critical paths
- Architecture documentation (`docs/architecture/overview.md`)
- 4 ADRs: O_NOFOLLOW timestamps, initgroups, argument matching, env sanitization strategy
- Dependency watch tracking (`docs/development/dependency-watch.md`)
- Root glob pattern fix: `/*` now correctly matches binaries in `/`

### Changed

- Group resolution now uses `getgrouplist(3)` via NSS instead of parsing `/etc/group` directly
- Supplementary group setup uses `initgroups(3)` instead of single-GID `setgroups`
- `command_matches` now extracts the binary portion for path-level matching when commands include arguments
- Bench history script rewritten to correctly parse criterion output format

### Security

- **Authorization bypass (critical)**: `check_authorization` now receives the full command string with arguments, not just the binary path. Previously, `deny_commands` patterns with arguments (e.g., `/usr/bin/systemctl stop firewall`) were completely ineffective at runtime.
- **Timestamp TOCTOU**: `update_timestamp` now uses `O_NOFOLLOW | O_CREAT | O_TRUNC` via `nix::fcntl::open()`, eliminating the race window between the symlink check and the file write.
- **Supplementary groups**: Target process now inherits the target user's full supplementary group list via `initgroups(3)`, not just the primary GID. Missing groups could have caused privilege inconsistencies.
- **Group resolution**: Caller's group membership is now queried via NSS (`getgrouplist`), supporting LDAP/sssd environments. Previously only `/etc/group` was read.
- **ShellShock**: Environment variables matching `BASH_FUNC_*` are now blocked by prefix, preventing exported bash function injection.
- **Interpreter injection**: Added `GEM_HOME`, `GEM_PATH`, `BUNDLE_GEMFILE` (Ruby), `LUA_PATH`, `LUA_CPATH` (Lua), `PHPRC` (PHP), `PERL_MM_OPT` (Perl), `INPUTRC` (readline) to the blocked env var list.
- **Non-UTF8 paths**: Command resolution now returns an explicit error for non-UTF8 paths instead of silently passing an empty string to authorization.

### Added

- Real PAM authentication via `pam` crate (feature-gated, `--features pam`)
- `auth` module with `authenticate()`, `pam_authenticate()`, `su_authenticate()`
- PAM falls back to `/usr/bin/su` shim when PAM service is unavailable
- PAM service config example (`etc/pam.d/shakti`)
- `audit` module with structured journald logging via `tracing-journald`
- `AuditAction` enum for typed audit events (`Command`, `AuthFailure`, `TimestampInvalidated`)
- `init_tracing()` — unified tracing setup with journald + stderr layers
- Policy fragment support via `include_dir` in `[defaults]`
- Fragment files (`*.toml`) loaded in lexicographic order with security checks
- Secure memory clearing of password buffers via `zeroize` crate
- Consumer API module (`api.rs`) with `ShaktiConfig`, `Evaluation`, `AuthMode`
- `ShaktiConfig::builder()` for ergonomic programmatic configuration
- `evaluate()` / `evaluate_with_policy()` — high-level entry points for consumers
- `AuthMode::Interactive` / `TimestampOnly` / `Skip` for different consumer needs
- Non-interactive auth path for daimon (agent operations via `AuthMode::TimestampOnly`)
- Module structure: split into `policy`, `env`, `timestamp`, `validate`, `api` modules
- Library crate (`lib.rs`) alongside binary for consumer and benchmark access
- Criterion benchmarks for all hot paths (`benches/core.rs`)
- Benchmark history tracking script (`scripts/bench-history.sh`)
- Roadmap (`docs/development/roadmap.md`)
- Per-TTY timestamp isolation (prevents cross-session credential reuse)
- Timestamp file ownership verification (must be root-owned)
- Timestamp symlink detection and rejection
- Timestamp directory permissions (0700 root-only)
- Secure password input via termios echo disable with RAII drop guard
- Signal masking (SIGINT/SIGTSTP/SIGQUIT) during authentication phase
- File descriptor sanitization (close fds > stderr before exec)
- Username path-traversal validation in timestamp operations
- Shell metacharacter rejection in command names
- `is_executable` check in command resolution (was `exists()`)
- LD_* prefix catch-all in environment sanitization
- 17 interpreter injection env vars (PYTHONPATH, NODE_OPTIONS, etc.)
- 5 additional LD_* variables to explicit blocklist
- `#[non_exhaustive]` on `AuthzResult` enum
- `#[must_use]` on pure functions

### Changed

- Rebranded from `agnos-sudo` to `shakti` in all user-facing strings
- Policy file non-root ownership is now a hard failure (was a warning)
- `update_timestamp` errors are now logged (was silently ignored)
- Cleaned unused license allowances from `deny.toml`

### Security

- **Timestamp tampering**: Files are now verified for root ownership and symlink attacks
- **Terminal echo**: Passwords are no longer visible during input
- **Signal safety**: Auth phase cannot be interrupted by SIGINT leaving partial state
- **fd leaking**: Child processes no longer inherit open file descriptors
- **Environment**: All LD_* variables blocked by prefix, not just an explicit list
- **Interpreter injection**: PYTHONPATH, NODE_OPTIONS, PERL5LIB, etc. now blocked
- **Path traversal**: Usernames with `/`, `..`, null bytes rejected in timestamp paths
- **Shell injection**: Command names with `;`, `|`, `$()`, etc. now rejected
- **Command resolution**: Non-executable files and directories no longer accepted

## [0.1.0] - 2026-04-03

### Added

- Initial extraction from AGNOS monolith (`userland/agnos-sudo/`)
- PAM authentication with rate limiting (max 3 attempts)
- TOML-based policy file (`/etc/agnos/sudoers.toml`)
- Per-user, per-group, and per-command rules
- Environment sanitization (LD_*, IFS, BASH_ENV, etc.)
- Command argument validation against shell injection
- Timestamp-based credential caching (configurable TTL)
- Audit logging of all authentication attempts
- 44 tests

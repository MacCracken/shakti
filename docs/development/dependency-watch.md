# Dependency Watch

Tracked external surfaces that affect shakti. Reviewed during each
P(-1) hardening cycle. Shakti ships as a static cyrius binary with
**no external Rust crates** — the 0.1.x entries
(`pam` 0.7.0 / `users` 0.8.1 RUSTSEC advisories) are historical and
archived at the bottom of this file for reference.

## Active

### Cyrius toolchain

The pin is `[package].cyrius` in `cyrius.cyml`, and nowhere else. Upgrades
are in the CHANGELOG, each with the upstream work that touches shakti.

What shakti waits for or works around:

| Cyrius | Affects shakti | Status |
|---|---|---|
| `lib/pam.cyr` runs `unix_chkpwd` with `nullok` | The helper then accepts the empty password for an account that has none. shakti refuses an empty password itself (`pam_authenticate`, `su_authenticate`), so nothing gets through. | Changed upstream in 6.8.0; shakti's own check stays. |
| `lib/grp.cyr` keeps the text of `/etc/group` on the default allocator | A caller that resets its allocator was answered from a stale block. | Worked around by `_identity_grp_load` in `src/identity.cyr`. Fixed upstream in 6.8.1: drop the function when the pin gets there. |

Done: `getgrouplist` through a trusted `fdlopen` helper (6.1.29; ADR-010),
and undefined functions are build errors where they can be reached.
`[build] strict` also makes one public function defined in two files an
error, and shakti sets it since 0.7.5.

### Linux syscall ABI

Numbers, flags, structure offsets and wrappers come from the stdlib
(`lib/syscalls.cyr` and what it includes), one set per architecture. shakti
declares what the stdlib does not have: `SYS_CLOSE_RANGE = 436`, `O_PATH`,
`SYS_SETRLIMIT`, `RLIMIT_FSIZE` and `SIGXFSZ` in `src/main.cyr`, `O_NOCTTY` and
`SIGWINCH` in `src/session.cyr`, `ELOOP`, `CLOCK_REALTIME` and the file type
bits in `src/timestamp.cyr`, and the `prctl` options in `src/caps.cyr`.
`SYS_SETRLIMIT` is 160 on x86_64 and 164 on aarch64. The others have the same
value on both.

`src/session.cyr` (ADR-008) declares the PTY and termios ioctls
(`TIOCGPTN`/`TIOCSPTLCK`/`TIOCSCTTY`/`TIOCGWINSZ`/`TIOCSWINSZ`,
`TCGETS`/`TCSETS`). ioctl numbers and the termios struct layout
(`c_lflag @12`, `c_cc @17`) are a stable kernel ABI; cross-arch is the
only caveat (the `_IOC`-encoded `TIOCGPTN`/`TIOCSPTLCK` values differ on
MIPS/PowerPC/Alpha, not on x86_64/arm). All constants were verified
against the kernel headers via cpp before use.

### Linux capability ABI

`src/caps.cyr` pins the `CAP_*` bit table to `CAP_LAST_CAP = 40`
(`CAP_CHECKPOINT_RESTORE`, the last cap as of Linux 6.x) and uses
`_LINUX_CAPABILITY_VERSION_3` (`0x20080522` = 537396514) for `capset(2)`.
Capability bit numbers are a stable kernel ABI; the watch item is purely
*additive* — a future kernel introducing `CAP_<41+>` would need a table
bump (and a name↔bit/`caps_describe` entry) before policies could name
it. Ambient capabilities require Linux ≥ 4.3; `CAP_BPF`/`CAP_PERFMON`/
`CAP_CHECKPOINT_RESTORE` require ≥ 5.8. No drift risk on existing names.

### `/etc/passwd` + `/etc/group` format

`src/identity.cyr` parses both directly (colon-delimited,
newline-terminated). The format is stable back to V7 Unix. Risk
surface: any distro that stops maintaining `/etc/group` entries
(pure NSS deployments — LDAP only, no files backend). Those
deployments turn on `[defaults] nss_groups` (ADR-010), which asks libc
for the groups. A target user's primary group still comes from
`/etc/passwd`.

### `unix_chkpwd(8)` helper

Primary auth backend as of 0.4.x (ADR-006): `pam_authenticate` forks
Linux-PAM's setuid-root `unix_chkpwd` via `lib/pam.cyr`. Depends on the
helper being present at `/usr/sbin/unix_chkpwd` or `/usr/bin/unix_chkpwd`
and setuid-root (shipped by the distro's pam/linux-pam package).
Failure mode: a minimal system without linux-pam ships no helper —
`pam_unix_available()` returns 0 and auth degrades to the su shim below.
Tracked because it is now load-bearing for the auth path.

### `/usr/bin/su` semantics (degradation path only)

When `unix_chkpwd` is absent or unusable, auth falls through to
`/usr/bin/su -c true <user>`. Depends on `su` behaviour being:
1. Accept password on stdin.
2. Run `-c true` (succeed-or-fail with zero arg side-effects).
3. Exit 0 iff password matched the user's.

The third does not hold for uid 0, which su does not ask for a password, nor
for a name that su reads as an option (`--help` exits 0). `su_authenticate`
refuses both since 0.7.5.

Otherwise all three are POSIX-ish stable. util-linux `su(1)` and GNU coreutils
`su(1)` both satisfy them today. Failure mode: a distro replaces
`su` with one that prompts interactively instead of reading stdin
(e.g. a `doas`-symlinked variant). Low probability, and now reached only
where `unix_chkpwd` is missing or cannot be run, but tracked here.

### PAM service config (`etc/pam.d/shakti`)

Informational under the `unix_chkpwd` backend — the helper consults
`pam_unix.so`'s `/etc/shadow` directly and does not read a per-service
stack. It would become load-bearing only under a future dlopen-libpam
backend, which shakti does not plan: it would run PAM's modules inside the
setuid process. No current drift risk.

### TOML policy format

`src/policy.cyr` has its own parser, because the policy format is a small
subset of TOML on purpose: what is outside of it refuses the policy. TOML 1.0
is frozen. Should the policy ever need more of it (inline tables, dates,
multi-line strings), the stdlib's `bayan` parses the whole language; the
checks of keys and types would stay shakti's.

## Resolved

### Rust crates (pre-0.2.0)

The 0.1.x Rust build carried RUSTSEC advisories for `pam` 0.7.0 and
its transitive `users` 0.8.1. The cyrius port (0.2.0) removed every
Rust dependency; the advisories no longer apply.

Historical entries for reference:

- `users` 0.8.1 — RUSTSEC-2025-0040 (`root` appended to group
  listings), RUSTSEC-2023-0059 (unaligned read), RUSTSEC-2023-0040
  (unmaintained). **Resolved 2026-04-17** by the cyrius port —
  shakti no longer uses the `users` crate.
- `pam` 0.7.0 — the only path to `users`. **Resolved 2026-04-17** —
  the port had no PAM at first, and since 0.4.2 it asks
  `unix_chkpwd(8)` (ADR-006). Neither needs a crate.

## Review cadence

Re-run this audit at each P(-1) cycle (pre-feature hardening gate
per `CLAUDE.md`). Add a row under Active for any new external
surface the work introduces.

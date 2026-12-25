# A wrong password could authenticate under an inherited SIGCHLD = SIG_IGN (cyrius lib/pam.cyr)

**Status**: closed in shakti **0.7.5** (2026-12-24). Filed 2026-10-06 from the cyrius 6.6.20
closeout. The fault in cyrius was CYRIUS-2026-0029, fixed in cyrius 6.6.20 (`lib/pam.cyr`).

**What closed it**: item 1 under *What shakti should do* came with shakti 0.7.3, item 2 and the
`su_authenticate` hardening with 0.7.5:

- shakti sets SIGCHLD back to its default before it does anything else, so a caller's choice no
  longer reaches its children, nor the command it runs. With 0.7.4's sources on cyrius 6.7.24 a
  correct password was rejected under an ignored SIGCHLD; it is accepted now.
- The same fault sat in a second place. For a command on a PTY (`log_session`, or a target that is
  neither the caller nor root) shakti ignored the result of its own `waitpid`, and under an ignored
  SIGCHLD every such command ended with exit 0, one that had failed included, and one that never
  started because the privilege drop failed. An exit status that nobody saw is now exit 1 and a
  message.
- `su_authenticate` waits through the stdlib's `wait_pid`, which retries an interrupted wait and
  reports a child that it did not reap itself as an error. It also no longer writes the password
  to a pipe that may have lost its reader.

- Item 2 also asks for *any other disposition a setuid binary should not inherit*. That is
  SIGXFSZ. Ignored or blocked, and with the file size limit at 0, it let a caller run a command
  without a line in the audit log and with an empty transcript. shakti now lifts the limit for its
  own files, and sets SIGXFSZ back to its default and unblocks it. The other 28 standard signals
  that can be ignored or blocked were tried one at a time, each both ways, with a logged session:
  the command's exit status, its audit line and its transcript were right each time.

Tests: `tests/integration/auth.sh` (the real binary, started with SIGCHLD ignored),
`tests/integration/audit_log.sh` (started with SIGXFSZ ignored and blocked, under a file size
limit) and `tests/tcyr/auth.tcyr` (`t_unobserved_verdict_is_no_authentication` and those before it).

**Update 2026-12-10**: item 1 is done. shakti 0.7.3 pins cyrius 6.7.18, whose `lib/pam.cyr`
fails closed on an unobserved wait. The fix is CYRIUS-2026-0029; see the shakti CHANGELOG
[0.7.3]. Item 2 (reset SIGCHLD at startup) and the `su_authenticate` hardening below stayed
open until 0.7.5.

## What was wrong (in cyrius, not in shakti)

`pam_unix_authenticate` (cyrius `lib/pam.cyr`, shakti's `src/auth.cyr:35`) forked
`unix_chkpwd`, then did a blocking `sys_waitpid(pid, &status_buf, 0)`. It discarded the
return value and decoded `status_buf` anyway.

A process that **inherits SIGCHLD = SIG_IGN** keeps that setting across `execve`. A local user
who runs shakti chooses it, for example `perl -e '$SIG{CHLD}="IGNORE"; exec @ARGV' shakti ...`.
In that process the kernel reaps `unix_chkpwd` automatically. `waitpid` then fails with
ECHILD and never writes `status_buf`. The function decoded whatever was already on the stack,
and a 0 there read as "exit 0", which is `PAM_AUTH_OK`.

The cyrius RLM-01 verifier reproduced `PAM_AUTH_OK` for a **wrong** password at cyrius
6.6.19 when the stack slot held 0. Nobody tested whether shakti's real call path leaves 0 in
that slot. Treat it as exploitable.

## The cyrius fix (6.6.20)

The wait retries EINTR. Unless `waitpid` returned the helper's pid, the function returns
`PAM_AUTH_FAIL` and does not decode the buffer. shakti's `pam_authenticate` maps
`PAM_AUTH_FAIL` to 0 (rejected), so an unobserved verdict is a rejection. It does not fall
back to `su_authenticate`.

## What shakti should do

1. **Bump the cyrius pin to 6.6.20** once it is tagged. Today `cyrius.cyml` pins
   `cyrius = "6.6.2"`, which has the fail-open code. Until the pin moves, shakti is exposed.
2. **Reset SIGCHLD to SIG_DFL at startup** (and any other disposition a setuid binary should
   not inherit). The cyrius fix makes an inherited SIG_IGN fail closed, but under it every
   password, including a correct one, reads as rejected. A sudo replacement should not let the
   invoking user choose how its children are reaped. `lib/syscalls.cyr`'s
   `signal_default(SIGCHLD)` does it.

`su_authenticate` (`src/auth.cyr`) already checks `wr < 0`. It would also be safer as
`wr != pid` with an EINTR retry, the same shape as the cyrius fix.

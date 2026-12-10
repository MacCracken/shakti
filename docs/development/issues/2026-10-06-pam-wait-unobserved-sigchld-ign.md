# A wrong password could authenticate under an inherited SIGCHLD = SIG_IGN (cyrius lib/pam.cyr)

**Status**: open — fixed in cyrius **6.6.20** (`lib/pam.cyr`). The work on shakti's side is
the two items under *What shakti should do*. Filed 2026-10-06 from the cyrius 6.6.20 closeout.
The cyrius CVE id is assigned when 6.6.20 is integrated; see the cyrius CHANGELOG [6.6.20].

**Update 2026-12-10**: item 1 is done. shakti 0.7.3 pins cyrius 6.7.18, whose `lib/pam.cyr`
fails closed on an unobserved wait. The fix is CYRIUS-2026-0029; see the shakti CHANGELOG
[0.7.3]. Item 2 (reset SIGCHLD at startup) and the `su_authenticate` hardening below are still
open, so this issue stays open.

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

# ADR-012: The AGNOS Backend (elevation as a kavach grant)

## Status

Proposed (2026-12-10). Nothing here is built. It depends on kavach's
identity surface
([kavach ADR-012](https://github.com/MacCracken/kavach/blob/main/docs/adr/012-user-and-agent-ids.md)),
which is also Proposed.

Linux behaviour does not change. ADR-001 to ADR-011 stay in force there.

## Context

On 2026-12-10 the operator ruled that shakti is an AGNOS target, that users
and agents have separate ids, and that those ids are userland identities
enforced by kavach. The agnos kernel gets no uid or gid, no `setuid`, no
`capset` and no credentialed exec. This replaces the 2026-08-31 reading
("AGNOS N/A by architecture").

On Linux shakti is a setuid binary. It starts as root, asks the kernel who
called (`getuid`), checks policy, authenticates the caller with a password,
changes uid, and *becomes* the command with `execve`. On agnos (1.57.19)
every one of those steps is missing:

| Linux step | agnos |
|---|---|
| setuid bit makes shakti privileged | The bit is stored and means nothing. shakti runs with exactly what its caller has. |
| `getuid` names the caller | Always 0. |
| `setgroups` / `setgid` / `setuid`, `capset` | None, by ruling. |
| `execve` replaces the process | None. Only `spawn_path`#43 or `execwait`#37, then wait. |
| `dup2` | None. `exec_redirect`#62 arms up to four redirects for the next child. |
| openpty, `setsid`, controlling terminal | None. A `#97` channel can act as a terminal, for its owner and the owner's descendants only. |
| root-owned policy file, root-only timestamp directory | `stat` has no owner field. File modes are stored and decide nothing. |
| `unix_chkpwd` | None, and the identity plan rejects the re-typed password. |

The first row decides the design. **A tool the caller starts cannot be the
thing that grants the caller more.** On agnos, shakti as a child of the shell
is just another program of the user's.

## Decision

### 1. Elevation adds a capability and never changes the id

`shakti CMD` on agnos means: run this one command with these named kavach
capabilities, under the id of whoever asked. A user stays that user and an
agent stays that agent. There is no target user and no "root" to become.

This is ADR-007's idea with the uid transition removed. On Linux ADR-007
keeps a chosen capability *across* a change of uid; here the capability is
all there is.

### 2. Two halves: a client, and a broker the caller did not start

- **The client** runs on the caller's side. It is `shakti_elevate()` in
  `dist/shakti.cyr`, called by a program that has an identity channel. It has
  no authority. It sends a request and prints the outcome.
- **The broker** is `/bin/shakti` started in its broker role by kavach's
  identity authority, once per request. It evaluates policy, starts the
  command and waits for it. It exits when the command does, so it costs
  nothing while nobody is elevating.

The broker is not in the caller's process tree. So the caller cannot signal
it, it inherits nothing of the caller's environment or descriptors, and it
holds a channel the caller does not. Someone else starting `/bin/shakti` in
the broker role gets nothing: the authority accepts an elevation only on a
channel it gave to a broker it started. The authority starts one broker at a
time for deciding, so requests cannot fill the process table.

**Typing `shakti CMD` works in agnoshi, which makes the call itself.** It
holds the session's identity channel, and a program it starts does not (kavach
ADR-012 § 4). So `/bin/shakti` run by anything else finds no
`AGNOS_IDENT_FD`, says so, and exits with an error. It becomes useful outside
the shell when a child can be given the shell's identity, which no one has
asked for yet.

`run0` on Linux has the same shape, for the same reason: no setuid, and the
command is started by the service manager rather than by the caller.

### 3. The sequence

1. The client sends the argv, the working directory and the allowed
   environment on its identity channel. The channel says who is asking; the
   request does not.
2. The authority starts a broker and passes it the request with the caller's
   proven id.
3. The broker loads the signed policy (section 6), validates the command as
   today (`validate.cyr`), resolves it on its own fixed `PATH`, and finds the
   matching rule. No match ends here.
4. The broker calls `kavach_elevate_begin` with the rule's capabilities and
   the full command line. The authority checks each one against the caller's
   id, asks the person at the machine, and writes the audit entry.
5. The broker starts the command (section 5) and waits.
6. The broker reports the exit status, the authority records it and passes it
   to the client, and the client exits with it.

A refusal at any step starts nothing, and the client prints which step
refused.

**Two checks, both required.** kavach's record says what an id may *ever*
have. shakti's policy says which *command* turns it on. A mistake in the
policy file, or a compromised broker, cannot give an agent a capability its
record does not have.

### 4. Intent instead of a password

shakti on agnos never reads a secret. Step 4's confirmation is kavach's: the
authority prints who is asking, for which capabilities and for what command,
and the person types the short code it shows. The client never sees the
prompt or the answer. An agent's request asks the agent's owner.

- `auth.cyr`, PAM and the password reader are not built for agnos.
- **There is no timestamp cache.** "You confirmed five minutes ago" is the
  session-grants-everything model the identity plan rejects. `timestamp.cyr`
  is not built for agnos, and `-k` says there is nothing to invalidate.
- A capability whose mode for that id is `held` needs no confirmation, so a
  rule can run without a prompt. That is kavach's decision per capability and
  kind. A rule can add a confirmation (`require_auth = true`) and can never
  remove one. The broker passes that flag to `kavach_elevate_begin`.

### 5. Running the command

The broker uses `spawn_path`#43 with `SPAWN_F_ARGV | SPAWN_F_CLEANFD`, then
`waitpid`#4 with `WAIT_BLOCK`. Not `execwait`#37: its line form splits on
spaces, stops at 127 bytes, and folds every launch failure into -1.

**Limits are refusals.** agnos takes at most 16 arguments and 1024 bytes of
argv, and 16 variables and 1024 bytes of environment. Anything over is
refused before the prompt, with the limit named. A truncated command line
must never reach policy, the prompt or the audit entry.

**Environment.** Built from nothing by the broker: `PATH` (fixed), `HOME`,
`PWD` (the caller's directory, which agnos makes the child's working
directory), `SHAKTI_ID` (the caller's id), and the caller's variables that
pass the existing safe list and `env_keep`. `env.cyr`'s blocklist still wins.
With `AGNOS_IDENT_FD` the broker uses five of the 16 entries.
`SUDO_UID` and `SUDO_GID` are not set, because there is nothing true to put
in them.

**Input and output.** Two modes, chosen by where the caller's output goes:

| Mode | When | How |
|---|---|---|
| console | the caller's stdin, stdout and stderr are the console (`fd_kind`#111 = 1), and the rule does not log | The command gets the console. Interactive programs work. |
| captured | anything else: a pipe, a redirect to a file, a terminal window, or `log_session` | The broker points the command's stdout and stderr at a file with `exec_redirect`#62. The client copies the file to its own stdout as it grows. stdin is an empty pipe, so a read ends at once. |

Captured mode goes through a file because a channel cannot carry it: records
are 64 bytes and a full channel drops the oldest. The file is also the
session log (ADR-008) when the rule asks for one. Otherwise it is deleted at
the end. Interactive programs in captured mode are out of scope. ⚠ Any
process can read the file while it exists.

**Capabilities reach the command** as an identity channel to the broker
(`AGNOS_IDENT_FD`). A tool that checks, such as ark, is allowed the
capabilities of this elevation and nothing else.

**Ending it.** `waitpid` gives a status word. The client exits with the
command's code, with 128 + vector for a fault (as agnos reports it), and with
128 + signal for a kill. A cancel from the client makes the broker send
SIGTERM, which only a command that watches for it will act on, and after a
grace period `kill`#16 with `9 | KILL_TREE`. (No key raises a signal on
agnos, so Ctrl-C at the console does not cancel.) If the client disappears,
the command is left to finish and is recorded: a half-done package install is
worse than a finished one nobody is watching.

**The cost** is two of agnos's 16 process slots while the command runs.
Process-replacing exec would have made it one.

### 6. The policy file without uids

agnos gets **its own file**, `/etc/agnos/shakti.toml`, in the same grammar.
It is never the Linux `sudoers.toml`, for a safety reason: on Linux a rule
with no `capabilities` runs its commands with *full root*, and shakti 0.7.3
and earlier ignore keys they do not know. An agnos rule read by one of those
would lose its `grant` line and keep the rest. (0.7.4 and later refuse it.)

```toml
[[rules]]
user = "alice"                       # a user id's name, or user:<uuid>
commands = ["/bin/ark install *"]
grant = ["package.install"]
require_auth = true

[[rules]]
agent = "updater"                    # an agent id's name, or agent:<uuid>
commands = ["/bin/ark install *"]
deny_commands = ["/bin/ark install kernel*"]
grant = ["package.install"]
```

| Key | On agnos |
|---|---|
| `user` | Matches a user id. Names are resolved to ids at load, and an unknown name refuses the file. `*` is every user and no agent. |
| `agent` | New. Matches an agent id. `*` is every agent and no user. A rule for a user never matches that user's agents. |
| `grant` | New and required. kavach capability names. An empty list, an unknown name or a `CAP_*` name refuses the file. |
| `commands`, `deny_commands` | Unchanged, except that an empty `commands` is refused. Deny still wins inside a rule and the first matching rule still decides. |
| `require_auth` | `true` adds a confirmation. `false` defers to kavach and cannot remove one. |
| `log_session`, `env_keep`, `max_command_len`, `description` | Unchanged, within agnos's limits. |
| `group`, `run_as`, `capabilities`, `selinux_context`, `apparmor_profile`, `log_input`, `nss_groups`, `timestamp_ttl` | Refuse the file. |

**A key agnos cannot honour refuses the whole file; it is not skipped.**
Rules are first-match, so dropping a rule that would have denied can let a
later rule allow.

**The file is trusted by signature.** `load_policy`'s test (owned by root,
not world-writable) tells nothing on agnos. The broker requires a detached
sigil signature by the device key, over the file and each fragment in
`include_dir`. `shakti --sign-policy` asks the authority to sign, which needs
`identity.manage` and so a confirmation. An unsigned or altered file refuses
every request. agnova installs the first one, signed.

**`-u` is refused.** Acting as another user is a switch of session, which is
the identity plan's Layer 3, and reaching another user's data is kavach's
`data.other_user`. `-c` needs no privilege and no id: it reads, verifies and
lints the file. `-l` lists the rules for the caller's own id, so it is a shell
line like an elevation.

### 7. The library API

agnoshi, daimon and argonaut link `dist/shakti.cyr`.

- `evaluate()` stays, for `-l` and for a consumer that wants to know
  beforehand. On agnos its answer is advice. The broker decides.
- `shakti_elevate(config, argv)` is new: the sequence in section 3, from the
  client's side. agnoshi calls it from inside the shell, so a typed `shakti`
  line costs no extra process and its ADMIN lines get a real gate, which they
  do not have on agnos today (its ADR-011).
- An agent has no identity channel of its own. daimon asks on its behalf and
  names it.

### 8. The seam in the source

One source tree with a target arm per file:

- **both**: `lib`, `cli`, `validate`, `env`, `policy`, `api`, and `audit`,
  whose agnos arm sends to the authority;
- **Linux only**: `identity`, `auth`, `caps`, `lsm`, `session`, `timestamp`,
  and the drop-and-exec half of `main`;
- **agnos only**: `agnos_request` (the request codec and its limits),
  `agnos_client`, `agnos_broker`.

The Linux-only bodies sit inside `#ifndef CYRIUS_TARGET_AGNOS`. An `#ifdef`
that returns early is not enough: the rest of the function still compiles and
still needs the missing syscalls. (`timestamp.cyr` had its own `SYS_LSTAT`
and `SYS_READLINK`, which replaced agnos's numbers; since 0.7.5 it uses the
stdlib's.) The codec, the policy loader and the status mapping are pure
functions, so the host suite covers them; a wrong agnos return convention
does not show up in a host test any other way.

### 9. Audit

The authority's libro chain is the record: who, which command, which
capabilities, how it was confirmed, the exit status. It is written before the
command starts, and if it cannot be written the command does not start.
shakti does not write `/var/log/agnos/sudo.log` on agnos, because a file any
process can edit is not a trail. A refusal by shakti's own policy is sent to
the authority and recorded there too.

## What this does and does not enforce

agnos has no confinement today. A native program can open any file or arm raw
disk writes without asking shakti or anyone else, and no design in this repo
can change that. What shakti adds on agnos is a gate for everything that
*does* go through a checking tool. That covers an AI agent, which acts only
through tools and cannot type the code, for as long as no tool it may call
runs arbitrary programs unchecked. kavach ADR-012 has the full table and puts
the question to the operator.

The broker shape is right for both answers. If the kernel ever lets a parent
narrow a child, elevation has to come from outside the narrowed tree, and it
already does.

## Consequences

- **Positive**: no setuid binary and no password handling on agnos, so
  neither can be got wrong.
- **Positive**: the audit trail names the person or the agent, with the
  command, on every elevation.
- **Positive**: the environment cannot leak from caller to command. It is
  built by a process that never had the caller's.
- **Negative**: shakti does nothing on agnos until kavach's authority is
  running as the root of the process tree. With no authority it refuses.
- **Negative**: a shell in a desktop terminal window cannot elevate at first.
  Its one channel at birth is the terminal, so it has no id.
- **Negative**: a remote shell cannot elevate without someone at the console.
  That is what "physical presence" means.
- **Negative**: two policy files and two vocabularies. A shared file would be
  shorter, and unsafe while a Linux rule's empty `capabilities` means root.
- **Negative**: no interactive elevated program outside the console.

## Alternatives considered

- **Ask, then run the command as the caller's own child.** Simpler, and the
  caller keeps its terminal. Rejected: the elevation's channel would live in
  a tree the caller controls, so the caller could spend it on another
  command.
- **Put the broker's work in the authority.** Saves a process. Rejected: argv,
  environment and policy parsing is the risky part, and the authority holds
  the device key.
- **A broker that is always running.** Rejected: it holds one of 16 slots to
  serve something a person does a few times a day.
- **Let ark and the others ask kavach directly and skip shakti.** They should,
  and they will. shakti remains for commands that do not check for
  themselves, and for a policy written in terms of commands.
- **Keep the Linux file and ignore what does not apply.** Rejected in
  section 6.
- **A uid model, `setuid`, `capset` or a credentialed exec in the kernel.**
  Ruled out by the operator.

## Testing

- **Host unit**: the request codec at and past each limit; every refused
  policy key; `user` and `agent` never matching each other; a bad, missing or
  swapped signature; the status mapping.
- **Host integration**: client, broker and a test authority over kavach's
  Linux socketpair arm.
- **agnos**: on the real kernel in QEMU, with the authority in the
  `/bin/agnsh` slot: allow, deny, no answer, an over-long argv, a captured
  run larger than a pipe's 4080 bytes, a cancel, and a broker started by hand
  that gets nothing.

## References

- agnosticos `docs/development/planning/identity-and-authorization-model.md`
  (the 2026-12-10 ruling, Layer 4).
- agnos `docs/development/agnos-userland-abi.md`: rows 4, 16, 37, 43, 62, 97,
  111, and section 4.8.
- ADR-004 (environment), ADR-007 (capabilities), ADR-008 (session logging).
- [`run0(1)`](https://www.freedesktop.org/software/systemd/man/latest/run0);
  [`s6-sudod`](https://skarnet.org/software/s6/s6-sudod.html), the same split
  over a Unix socket.

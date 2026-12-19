# Agent Guidelines for privleap

This document captures security design decisions, reviewer conclusions, and
past audit findings so that future contributors (human or AI) do not re-propose
changes that have already been evaluated and resolved.

## Architecture invariants

- **No SUID binaries.** privleap runs as a background daemon (`privleapd`).
  Privilege escalation is achieved through Unix domain sockets, not SUID.
- **File permissions are the sole authentication mechanism** for socket access.
  Each comm socket is owned by its user with mode `0600`. Do not add UID peer
  credential checks (`SO_PEERCRED`) - they are redundant and can break when a
  process's UID and EUID differ.
- **One-way communication only.** stdin is never forwarded to actions. This is
  intentional to prevent interactive privilege escalation.
- **PAM environment variables are trusted.** Do not add env-var whitelisting in
  `shim.py`. If `pam_env.so` passes something through, that is the system
  administrator's decision.
- **Supplementary groups are always cleared.** `extra_groups=[]` in `shim.py`
  is the correct fix. Do not set the target user's supplementary groups -
  privleap actions are not expected to inherit them. A future
  `EnableSupplementaryGroups` config key could change this if needed.
- **No per-connection DoS rate limiting.** Each comm session runs in its own
  thread; rate limiting adds complexity without meaningful protection.

## Code style

- **Formatter:** Black. Do not reformat code in ways Black disagrees with.
- **Python version:** Targets Python 3.13+ (uses nested f-strings).
- **Comments:** Minimal. The code should be self-explanatory.

## Fixes already applied

The following bugs have been identified and fixed. Do not re-report them.

- `config_file_regex` allowed `/` and `.` (path traversal characters). Fixed:
  regex is now `r"[-A-Za-z0-9_]+\.conf\Z"`.
- `uid_regex` was missing `\Z` end anchor, accepting trailing garbage like
  `"123abc"`. Fixed: regex is now `r"[0-9]+\Z"`.
- Socket cleanup in `destroy_comm_socket()` had a non-security-sensitive
  TOCTOU race (`exists()` then `unlink()`). Fixed: call `unlink()` directly
  and catch `FileNotFoundError`.
- Config file name validation used the full path (`str(config_file)`) against
  the filename regex. Fixed: validates `config_file.name` only.

## Things that look like bugs but are not

- **Socket creation TOCTOU**: `bind()` creates the socket file with the process
  umask, leaving a window before `chmod()`/`chown()`. This is not a security
  issue, because privleapd sets a strict umask when launched. Attempting to
  fix this by setting a umask before creating a socket would break
  multithreading, because umask is a process-wide setting, not
  thread-specific.
- **Config directory permission check uses a path string** (follows symlinks,
  TOCTOU-vulnerable). However, due to the location of the path being read, the
  only way to exploit this is to have root privileges already, at which point
  exploitation becomes pointless.
- **`state_dir` and `comm_dir` are world-readable** (`0o755`), leaking which
  users have active sockets. Users with active sockets will either be logged
  in or configured as persistent users; the list of logged in users can be
  viewed with loginctl, and the list of persistent users can be found by
  reading privleap's world-readable configuration. Therefore this does not
  expose anything that isn't already public.
- **PAM handle reuse in `shim.py`**: the same handle is used for
  `calling_user` account check and `target_user` session open. PAM seems to be
  designed for this to work according to the `pam_set_item(3)` manpage, and
  this pattern seems to be what sudo and OpenDoas do.
- **Nonexistent users in `AuthorizedUsers`** do not cause errors. This is
  intentional - a config may reference a user that does not yet exist (e.g.
  `sysmaint`). Crashing would break package installation workflows.
- **`action_command` passed to `bash -c`** is not shell-escaped. This is by
  design - commands come from root-owned, permission-checked config files and
  are meant to be shell expressions.
- **`pwd.getpwall()`** is a valid (if unusual) Python stdlib function that
  returns all password database entries. It is not a typo.
- **A `failed` `leapctl@.service` unit for an undeclared disallowed account**
  (Kicksecure/privleap#6) is BY DESIGN, not a bug to suppress. The failed unit
  is a deliberate operator signal that an account tried to get a comm socket
  and was refused; declare such an account under `[expected-disallowed-users]`
  rather than hiding it with `SuccessExitStatus`. The restart LOOP is prevented
  via `RestartPreventExitStatus` (2 and 3), but the failed state is kept.
  WONTFIX per maintainer and Patrick.
- **`AuthorizedUsers` / `AuthorizedGroups` resolved once at config-parse time**
  (Kicksecure/privleap#7), cached as UIDs/GIDs. A name or group unresolvable at
  parse is honored only after `leapctl --reload`. Intentional and documented in
  `man privleap.conf.d`; consistent with how group membership is handled. Do
  not re-propose per-call re-resolution. WONTFIX.

## Exit-code contract

Follows developer-meta-files `agents/exit-codes.md`. Do not re-litigate.

- **leaprun** (Kicksecure/privleap#9): `255` = leaprun could not invoke the
  action (connection, authorization, no comm socket, or protocol failure) --
  deliberately distinct from the action's own forwarded exit code, following
  ssh. A successfully run action's exit code is forwarded verbatim (including
  `1`); a signal-killed action is `128+N`. Usage errors (unknown/illegal
  option, malformed action name, nonexistent `--user-override` account) exit
  `2`. In check mode (`-c`): `0` = all actions authorized, `1` = at least one is
  not, `255` = could not perform the query. Do NOT collapse `255` back to a
  generic `1` -- that reintroduces the connect-vs-action collision #9 fixed.
- **leapctl**: usage error `2`; nonexistent user `2`; disallowed user `3`. A
  connection failure stays `1` ON PURPOSE -- it is transient (privleapd not up
  yet) and `leapctl@.service` must RETRY it, so `1` is deliberately absent from
  `RestartPreventExitStatus`. Do NOT change leapctl's connect failure to 255.
- **shim**: an action killed by signal N exits `128+N` (e.g. 137 for SIGKILL). A
  PAM teardown failure (`close_session` / `setcred`) AFTER the action ran does NOT
  change the exit code -- the action's own status is forwarded and the teardown
  failure is warned on stderr. Overwriting it with `255` would both discard the
  action's real result (incl. success) and collide with leaprun's could-not-invoke
  `255`. A PRE-run failure (the action never started) still exits `255`.

# Agents

Detailed guidance for AI agents working on this codebase.

## Policy

- No unicode. All files must be ASCII-only.

## Reference

- [General coding guidelines](agents/guidelines.md)

## Settled decisions

- No built-in action timeout, by design -- it would reinvent `timeout(1)`. A non-terminating
  action is bounded by the caller: `timeout 60 leaprun <action> </dev/null`. leaprun traps
  SIGINT + SIGTERM and converts them to a protocol TERMINATE (privleapd then kills the action
  server-side via `action_process.terminate()`), exiting 128+signal (130 / 143). Do not add a
  client `--timeout` or a per-action timeout; an action needing a server-side bound uses
  `Command=timeout N ...`. See https://github.com/Kicksecure/privleap/issues/14

## Tests

Comprehensive privleap tests -- wire-protocol parser and authorizer fuzzers
(incl. coverage-guided Atheris and session-state fuzzers) and live-daemon
end-to-end suites -- are too high-volume for human review and live in the
AI-maintained dist-ai repo, not here:

  https://github.com/org-ai-assisted/dist-ai -> usr/share/privleap-tests/

Run them against this checkout:

    PRIVLEAP_REPO="$PWD" privleap-tests        # parser/authorizer property + fuzz
    PRIVLEAP_REPO="$PWD" privleap-tests-e2e    # live daemon over a socket (needs setup)

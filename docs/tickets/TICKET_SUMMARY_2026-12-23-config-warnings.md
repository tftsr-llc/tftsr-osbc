# Warnings of a configuration where people commit

## Description

The configuration could tell that no route was written for 911, but only `osbc-render` printed it. Whoever committed in the web interface, the CLI or the API never saw it. The case behind it: a rule with an empty prefix ("everything from the ESInet goes to the call handling system") takes no emergency calls, so a call to 911 from the ESInet is offered to the trunks in the order they are written, and can go back to the ESInet first. Ordinary calls work, so nobody notices before a real emergency call.

## Acceptance Criteria

- The warnings of the candidate and of the running configuration are in the API, the CLI and the web interface, and are seen before the commit button (before the question, in the CLI at a terminal).
- Each says what happens and what to do, in plain words. None refuses a commit. None holds an address, a path or a secret.
- An emergency call that would be offered first to the trunk it came from is told, with the trunk and the rule to add.
- A site that is set up right sees no warning. What is as it should be at many sites is a note, not a warning.
- The overview keeps a notice while the running configuration has a warning.
- The routing itself is not changed.

## Work Implemented

- `internal/config/warnings.go`: a warning has a code, a level (`warning` or `note`), a text and what to do. The warnings are `emergency_no_route`, `emergency_back_to_source` and `emergency_no_fallback`; numbers with the same fault are one warning, and a configuration with fewer than two trunks has none.
- API: `warnings` in the answers about a configuration (read, save, diff, import, commit, rollback); `config_warnings` in the status and the overview, worked out once for each version.
- CLI: `save`, `diff`, `commit`, `rollback`, `config import`, `show config running|candidate|diff`, `show status`.
- Web interface: after a save, at Review and commit before the button, after an import, and as a lasting notice on the overview.
- No alarm: an alarm tells of a condition that arises while the SBC runs, and this one is there from the commit on and ends only with another. It would also be raised at every site with two trunks and no route for 911. The notice on the overview covers it.
- Documentation: EMERGENCY, CONFIG, API, CLI, GUI, ROADMAP.

## Testing Needed

- Automated: `go test ./...` (the warnings, checked against the rules the renderer adds; every answer of the API; the CLI before and after the question; the functions of the page).
- By hand, in a browser: the look of the notices at Review and commit and on the overview, in the light and the dark theme.
- On the lab: commit a configuration with a rule for everything from one trunk and no rule for 911, see the warning, call 911 from that trunk and see it come back to it first; add the rule the warning gives, and see the call reach the other trunk.
- Owner decision, open: whether the SBC should keep a call from going back to the trunk it came from.

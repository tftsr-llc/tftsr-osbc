# Forced upgrade past a media relay that answers nothing

## Description
An upgrade waits while it cannot be known whether the media relay carries audio, and gives up after 3 minutes. A relay that runs and answers nothing therefore blocked the upgrade that would repair it. A person can now force the upgrade after accepting its risks (owner decision: a forced upgrade path that must be accepted and clearly states the risks).

## Acceptance Criteria
- A forced upgrade is never automatic and never the default.
- The risks are shown in plain words and accepted by typing `CUT ANY 911 AUDIO AND UPGRADE`, in the console, the web interface and the root command.
- The refusal of a normal upgrade for this reason says that the forced path exists and how to use it.
- Force passes over only that it is not known whether the relay carries audio; counted calls and sessions seen with recent audio are waited for as before.
- The acceptance is on record with who and from where, also in the system journal.
- Audio that the relay once reported is not forgotten when it stops answering; force passes only after 30 s without an answer.
- A forced request of the web interface older than 5 minutes is refused.

## Work Implemented
- `osbc-upgrade apply -force [-accept PHRASE]`; the hint on a refusal for an unknown relay.
- Console `upgrade apply usb|upload anyway`; web page box "Forced upgrade" and REST `force`, `confirm_force`; the helper of the web upgrade passes the accepted phrase on.
- `relay.Leftovers.Known`: a count that is cut short still says how many sessions it saw with audio.
- On a pair nothing changes: the active node is refused, the standby never asks its relay.
- Docs: CONSOLE.md, UPGRADE.md, HA-REPLICATION.md.

## Testing Needed
- Unit tests are in place. Not run: integration tests.
- On a lab SBC: stop the relay from answering (`kill -STOP` of rtpengine), check that a normal upgrade refuses with the hint, that a forced one gets through (systemd kills the stopped process at the restart), and that a test call has audio afterwards.
- The web page's box in a browser.

# Load generator for capacity testing

## Description
The target is 6000 or more concurrent calls with calls under a minute. Nothing could place that load or measure it.

## Acceptance Criteria
- A lab tool places calls at a chosen rate and number through the SBC, with audio both ways, and reports failures, setup time, loss and one-way audio, and whether the generator itself fell behind.

## Work Implemented
- `test/loadgen` (not part of the image), `docs/LOADTEST.md`, a live test of 50 calls with audio through Kamailio and RTPEngine.
- Security review: 3 medium and 2 low findings, fixed with tests; re-review clean. Accepted: a forger of the SBC's address can spoil a run.

## Testing Needed
- Against a booted SBC from a second machine: ramp to about 5000 calls with audio on 1 GbE, then 6000 signalling only; 6000 with audio needs 10 GbE.
- Trial numbers from one shared laptop VM, not capacity figures: 6000 calls signalling only failed with 64 MB of shared memory and passed with 256 MB (peak use 102 MB); 3000 calls with audio lost no packet.
- Transcoding cannot be tested: the SBC is built without it.

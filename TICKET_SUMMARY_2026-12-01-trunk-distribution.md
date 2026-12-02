# Trunk distribution and weights

## Description
A trunk with alternate addresses used only strict priority order. The operator can now choose how calls are spread over the addresses of the trunk, per trunk: failover (priority order, the default and the old behaviour), round robin, weighted, or random, with a weight (1 to 100) on each address.

## Acceptance Criteria
- `distribution` (`failover`, `round_robin`, `weighted`, `random`) and `weight` on the trunk and on each alternate are validated: unknown values, weights out of 1 to 100, and a distribution or weight on a trunk without alternates are refused with an error that names the setting.
- The rendered address list carries the weights; the call route selects with the algorithm of the distribution. A down address (probe or certificate check failed) is skipped in every mode, and a 408, 503 or silence hands the call to another address in every mode.
- A weight is accepted only with `weighted`, and a weight that would get no calls (under 1/100 of the sum, the dispatcher gives each address a share of 100 slots, rounded down) is refused.
- An emergency call is not spread: it goes to the first address that is up, whatever the distribution.
- Failover keeps to the first address; round robin splits evenly; weighted follows the weights; random uses both (live, 100 calls each).

## Work Implemented
- `internal/config`: `Distribution`, `Weight`, `Alternate.Weight`, `WeightOf`, `DistributionMode`, validation, tests.
- `internal/render/failover.go`: `rweight` attribute in `dispatcher.list`, `dispatcherAlgorithm`; unit tests.
- `test/siprobe`: a stub mode that declines calls and counts them, scenario `distribution`; live test `TestCallsAreSpreadOverTheAddressesOfATrunkAsConfigured`.
- Live test `TestAnEmergencyCallGoesToTheFirstAddressWhateverTheDistribution` (60 emergency calls on a 1:3 weighted trunk all go to the first address; a mutation that drops the rule is seen). Retransmissions select with the first-address algorithm so they do not take a turn of the round robin or the weights.
- `docs/CONFIG.md`, `docs/EMERGENCY.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- On a test SBC: a trunk with two addresses and weights 3 and 1; place 100 calls and see about 75 and 25 at the two addresses.

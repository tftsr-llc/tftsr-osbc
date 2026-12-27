# A recording started by hand after a takeover looks twice before it says there is no audio

## Description
On an HA pair, after a takeover, the media relay names no codec for a side that has sent nothing it can name. The first look at such a side cannot tell
audio from the packets counted before the takeover, so `POST /v1/recordings` answered `409 no_audio` on the first try although audio was flowing. The
watcher tries marked calls again; a start by hand did not.

## Acceptance Criteria
- A start by hand on a call with audio succeeds on the first request.
- A call that is silent is still answered `409 no_audio`.
- No other recording is held up, and no lock is held during the wait.
- The wait is inside the existing start limit, and no timeout of the chain expires first.

## Work Implemented
- `internal/siprec/media.go`: "cannot tell yet" is its own error (`errCannotTell`), which is still `ErrNoAudio` to everything else.
- `internal/siprec/control.go`: on that error only, the request waits 2 s (`lookApart`), finds the call again and starts once more. A request that is given
  up, a `DELETE` of the same call at any time while the request runs (the first dial included), and a call that ended meanwhile are respected. The stop
  made good after such a `DELETE` ends only the recording that request made.
- `internal/siprec/service.go`: a start that joins a dial in progress gets that dial's error, not `200` with `recording: false`; an emergency call still
  goes on.
- Timeouts checked: start limit 45 s (the wait is inside it) < recording client and control socket 50 s < management API write limit 60 s < CLI 18 min; the
  console sets none. A test holds the API's limit above the client's.
- Known limits: the 2 s come out of the 45 s, so with servers configured to use the whole budget the last one has 2 s less. A `DELETE` during the wait still
  answers `404 not_recorded`, and the waiting start answers `409 no_audio`. A start that joins another's dial does not give up on its own time limit.

## Testing Needed
- Done: unit tests with `-race` for `internal/siprec`, `internal/api`, `cmd/osbc-siprec`; golangci-lint with and without the integration tag.
- Open: the integration tests (`takeover_integration_test.go`), and a start by hand right after a takeover on a lab pair.

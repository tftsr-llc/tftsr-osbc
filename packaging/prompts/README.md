# Spoken messages

## no-audio.wav

Played to the dispatcher before a call with no audio path is ended (owner decision 2026-12-25; not wired into call handling yet).

Text: "This call has no audio and will be disconnected. Call back the caller now."

| | |
|---|---|
| Format | WAV, 16-bit PCM, mono, 8000 Hz (the relay encodes it into G.711) |
| Voice | synthetic US English, `slt` (from CMU ARCTIC), built into the engine |
| Engine | CMU flite 2.2 (Debian bookworm package `flite` 2.2-5), resampled and normalised to -3 dB with sox 14.4.2 |
| License | the CMU Flite license, permissive: [LICENSE.flite](LICENSE.flite). Project: http://cmuflite.org |
| sha256 | `cdbf1b85ea857a8beea98d1c5369a587c4464dc24d7bea59b53f32d7c42452e0` |

Made with (in a `python:3.12-slim-bookworm` container, after `apt-get install flite sox`):

```sh
flite -voice slt -t "This call has no audio and will be disconnected. Call back the caller now." -o raw.wav
sox -D raw.wav -r 8000 -c 1 -b 16 -e signed-integer no-audio.wav gain -n -3
```

A site may replace the file with its own recording of the same format.

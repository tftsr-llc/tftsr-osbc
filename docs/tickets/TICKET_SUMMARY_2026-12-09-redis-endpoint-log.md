# The relay no longer prints the session database password

## Description
When RTPEngine cannot parse a Redis endpoint it prints the string it was given, after the parser has cut it at the `@` of `PASSWORD@IP:PORT/DB`: what is printed is the password. The SBC keeps the password of the session database of a pair in that endpoint, and the journal is now kept on disk for 30 days.

## Acceptance Criteria
- No message of the relay holds the endpoint or the password.
- The password stays out of the process environment (a crash record in the journal would carry it).
- The package is built with the change and its release is higher than the unpatched one.

## Work Implemented
`packaging/rtpengine/rtpengine-mr26.3.1.5-redis-endpoint-log.patch` (three `die()` messages name the option, not the value), wired into the spec (Patch1, release 3), the Containerfile and the up-to-date check. Licence and build notes updated. Tried first and rejected: the daemon's `RTPENGINE_REDIS_AUTH_PW` variable. Live on the lab, a crash of the relay put the variable's value in the journal (`COREDUMP_ENVIRON`), also with `LimitCORE=0`.

## Testing Needed
`make integration` (builds the package with the patch); on a lab pair, start the relay with an unparsable endpoint and check the message holds no value; sessions replicate as before.

# MSRP relay: files (RCS)

## Description
Only short text messages crossed. An RCS file offer (RFC 5547) was refused, and there was no size or type policy for files.

## Acceptance Criteria
- Files cross only where `msrp.files` names their types and a size; both are required.
- A file type has its own size limit; a message keeps one type.
- A file sent as many chunks is slowed, not refused, and does not use the room of text messages.
- The file's description crosses in a strict form; without `msrp.files` it is refused.
- Container types (`message/*`, `multipart/*`, `application/sdp`) are refused.

## Work Implemented
`internal/msrp` (policy, pacing, SDP), `internal/config`, `internal/render`, `cmd/osbc-msrp`, manuals and configuration golden files.

## Testing Needed
- Unit and live suite.
- With an RCS client on the lab: a file transfer each way.

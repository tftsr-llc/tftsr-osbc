# Remove the price list from the repository

## Description
The project is public; its prices are internal. `docs/PRICING.md` held the price list, `docs/ROADMAP.md` quoted some of its figures and `docs/LICENSE-V2.md` a percentage of price. **They were published**: the file was in the first push to the public GitHub repository (2026-11-28) and is served from its `main` today. This change removes them from the tree; it cannot take them out of the history (see "Open").

## Acceptance Criteria
- `docs/PRICING.md` is not in the tree, no document links or names it (but the mirror plan, which says what has to leave the history), and no file carries a price figure; `internal/hygiene` fails on a price list (by name), a dollar amount (with separators, cents or a k suffix, or a small rate in prose), an amount in a currency in words, or a reference to a price list. The figures themselves are not in the test (a list would publish them again).
- The text that pointed to the price list says the prices are the owner's and are not published here.
- The public-import gate (`internal/ghimport`) refuses any path that names prices, whatever the file is called.
- The mirror plan has gate 9: the price list is in the published history, with what is to be done and that it is **open**.
- A private copy is kept outside the repository (the owner's notes).

## Work Implemented
`docs/PRICING.md` removed; links and figures removed from `README.md`, `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/LICENSING.md`, `docs/LICENSE-V2.md`, `docs/FLEET-MANAGEMENT.md`, `docs/ROADMAP.md`; `docs/PUBLIC-MIRROR.md` gate 8 reworded, gate 9 added (the license-server gate is 10, branch protection 11); `internal/hygiene/pricing_test.go`; `internal/ghimport` (`DenyNameParts`).

## Open (owner)
Mirror the removal so that the tip of the public `main` stops serving the file. The history still has it, on GitHub, on the primary (and in its pull-request refs), in backups and in every clone: rewrite it and either recreate the GitHub repository or force-push once with GitHub Support's help (gate 9). Treat the figures as disclosed.

## Testing Needed
`make test lint`; after the rewrite, the searches listed in gate 9 over a mirror clone.

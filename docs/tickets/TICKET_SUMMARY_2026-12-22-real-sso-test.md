# Sign-in tested against a real Keycloak and a real Active Directory

## Description
Single sign-on was tested only against a provider and a directory written for the tests, which answer what we think a provider answers. It is now tested against a real Keycloak and a real Active Directory domain (Samba as the domain controller), each in a container that the test makes and removes.

## Acceptance Criteria
- A sign-in through the code `osbc-api` uses gives the mapped role with a real Keycloak (confidential and public client, RS256 and ES256, groups and realm roles) and a real AD domain (LDAPS and StartTLS, `memberOf` and a group search).
- What must be refused is refused: a wrong password, a disabled user, no mapped group, a wrong client secret, an HS256 token, a used state, another browser, `*` as a name, an unencrypted directory address. A wrong service password is an outage, not a refusal.
- The tests are not part of `make integration`, whose strict run takes nothing from outside.

## Work Implemented
- `internal/sso/real_integration_test.go` (build tag `integration`) and the target `make integration-external`.
- No change to the product was needed: every case passed.
- `docs/SSO.md`: two limits that were not written down. Keycloak puts realm roles in the ID token only with a mapper; nested groups of a directory are not followed. `docs/TESTING.md`: the new target.

## Testing Needed
- `make integration-external` (about half a minute once the images are there).
- Not tested: a Microsoft domain controller, another OIDC provider (Entra ID, Okta), a sign-in through the web page of the lab against the site's own provider.

# Encrypted support bundle

## Description

A customer who needs help had to collect the version, alarms, configuration, call records, trace and journal by hand. The owner asked for one encrypted file. Decisions of 2026-12-23: only TFTSR support can open it (public key in every SBC); the private key stays in Vault; numbers and locations of callers are always included; passwords, keys, tokens and call audio never are.

## Acceptance Criteria

- An administrator makes, downloads and deletes a bundle in the web interface, over the API and with `osbc-cli`; in the console of the SBC one can be made, copied to a USB medium and deleted when `osbc-api` is down. No shell is needed for it.
- The person sees what it holds, and that it holds telephone numbers and locations of callers, before making it.
- Only the holder of the private key can open it; a changed, cut or mixed file is refused.
- No secret planted in any part comes through.
- A part that fails is named in the bundle and stops nothing.
- Calls are not disturbed.
- Who made and who downloaded a bundle is in the audit log, with its SHA-256.
- A build with a version or for the release key is refused while it carries the test key of support or the development license key. Only a test medium, with `-test` in its name, may carry them.

## Work Implemented

- `internal/support`: the sealed format, the content, the check for secrets, the list of contents, the requests. `internal/support/collect`: the 17 parts.
- `cmd/osbc-support` (root helper) with `osbc-support.path`, `.service` and the clean timer.
- `cmd/osbc-support-open` (for support, not in the product).
- `/v1/support/bundle` with the permission `support.manage` (admin only); the page **Support bundle**; `support list, show, make, download, delete` in `osbc-cli`.
- `packaging/release-keys.sh`: refuses the keys of development, asked by the Makefile, the build of the ISO and the stage that compiles every program.
- `docs/SUPPORT-BUNDLE.md`, and the API, CLI, GUI, operations and roadmap documents.

Found in the test on the lab pair and corrected:

- `journalctl --since` with `--lines` gives the oldest lines: the newest were missing. The journal is read from its end, and the bundle says from when each file covers.
- `no-redis-required = true` and words in comments were taken for passwords, so that every `true` was cut. Only a value that can be a secret is looked for everywhere, and a document stays one that can be read.
- A unit for each login session made the query slow; the free disk was looked at too seldom; the bundle before was deleted although the new one was refused; `support.made` was missing after a restart of `osbc-api`; `os-release` was missing; `chronyc` was denied by SELinux; after a loss of power the state was wrong for two minutes.

## Testing Needed

Done: unit tests of all packages, with secrets planted in every part, the journal included; the page in a real browser against the real API with a stand-in for the helper (form, progress, download). Open:

- **On the lab pair (done, 2026-12-23):** bundles of 2 hours and of 7 days on both nodes with calls (0 failed, numbers in `docs/SUPPORT-BUNDLE.md`), a search for every secret of the nodes in all forms (none found), low disk, a restart of `osbc-api`, a killed helper, a loss of power, SELinux.
- **Under a full load:** measured with 3 calls a second only.
- **The builds:** the refusal of the keys was tested without a build; the images, the test ISO and the labels were not built. A manifest that is made by hand without `-test` is not found out.
- **With Vault:** the opening tool was tested against a stand-in only.

## For the owner: the key (nothing was created)

A release cannot be built before this is done. The key lives in the mount `osbc-transit`, with a policy of its own that allows to decrypt with this key only.

1. Create the key. It cannot be exported or backed up in plain text:

   ```sh
   vault write osbc-transit/keys/osbc-support type=rsa-4096 exportable=false allow_plaintext_backup=false
   vault read osbc-transit/keys/osbc-support
   ```

   The second command must show `type rsa-4096`, `exportable false`, `allow_plaintext_backup false` and `deletion_allowed false`.

2. Allow support to use it and nothing else. Put this in `osbc-support-open.hcl`:

   ```hcl
   path "osbc-transit/decrypt/osbc-support" {
     capabilities = ["update"]
   }
   ```

   ```sh
   vault policy write osbc-support-open osbc-support-open.hcl
   vault token create -policy=osbc-support-open -no-default-policy -ttl=1h
   ```

   Better than handing out tokens: attach the policy to the login of each person in support, so that the log names the person.

3. See that Vault logs each use. The list must not be empty:

   ```sh
   vault audit list
   ```

4. Take the public key (it is not a secret):

   ```sh
   vault read -format=json osbc-transit/keys/osbc-support | jq -r '.data.keys["1"].public_key'
   ```

   Replace the content of `internal/support/support.pub` with the line `Key-Id: osbc-support-v1` and this key below it. Then run `make release-check`.

5. Rotation: `vault write -f osbc-transit/keys/osbc-support/rotate`, then step 4 with `"2"` and `osbc-support-v2`. Leave `min_decryption_version` as it is while SBCs with the old key are in use.

If the key is lost, no bundle can be opened again, by anybody.

## Decisions for the owner (the stricter choice was built)

1. **When a place of secrets cannot be read,** logs, call records and similar parts are left out. The other choice is to include them with the pattern check only.
2. **No host name in the file name or the clear header.** The customer has to say which file is of which node; inside, the bundle says so.
3. **A new bundle replaces the old one,** and one is kept for 24 hours.
4. **Administrators only.** Operators cannot make one.
5. **A bundle made in the console** is in the audit log as the command (`console.support.make`, with the person); its SHA-256 is in the status and the journal only.
6. **The private half of the test key is in the repository on purpose.** Secret scanners may report `internal/support/testdata/support-test.key`. Bundles of development builds can be opened by anybody; the page says so.

## Text for the manual: "What to send to support"

> Send one encrypted support bundle. On a pair, send one from each node.
>
> 1. Open **Support bundle** (you must be an administrator).
> 2. Choose the time in which the fault happened. If a call failed, enter its Call-ID from **Call history**.
> 3. Write what happened, when (with the time zone), and what you expected.
> 4. Press **Make the bundle** and wait until it is ready. Calls go on.
> 5. Press **Download**. Send the file and the SHA-256 the page shows to support, and say which node it is from.
>
> The bundle holds the state of the SBC, its configuration, logs, alarms and call records. **It holds telephone numbers and locations of callers.** It is encrypted, and only TFTSR support can open it; you cannot open it yourself. It never holds passwords, private keys or the sound of calls. The SBC deletes it after 24 hours.
>
> From the command line:
>
> ```text
> osbc# support make 2 note no sound from 09:15 to 09:20, Chicago time
> osbc# support download
> ```

Screenshot for this section: the page **Support bundle** with a finished bundle.

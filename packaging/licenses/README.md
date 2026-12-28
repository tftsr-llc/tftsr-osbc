# License texts shipped in the image

The SBC image installs these files in `/usr/share/licenses/osbc/`, next to the license files that the RPMs of the other components install under `/usr/share/licenses/<package>/`.

| File | What it covers |
|---|---|
| `kamailio-COPYING` | Kamailio 6.1.5 (SIP server, its `tm` module rebuilt with the patches of `packaging/kamailio/`), GNU GPL version 2 or later, upstream's `COPYING`. The Kamailio package installs no license file of its own. Project: https://www.kamailio.org |
| `duktape-LICENSE.txt` | Duktape 2.7.0, the JavaScript engine compiled into Kamailio's `app_jsdt` module, MIT license. Project: https://duktape.org |
| `rtpengine-LICENSE` | RTPEngine (media relay), GNU GPL version 3. Project: https://github.com/sipwise/rtpengine |
| `circl-LICENSE` | `github.com/cloudflare/circl` v1.6.5 (Ed448 signatures for NENA i3 logging), BSD-3-Clause, upstream's `LICENSE`. Project: https://github.com/cloudflare/circl |
| `x-crypto-LICENSE` | `golang.org/x/crypto` v0.54.0 (`cryptobyte`, used by circl), BSD-3-Clause. Project: https://pkg.go.dev/golang.org/x/crypto |
| `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.md` | OSBC itself (GNU AGPL version 3 only), the copyright and source-offer notice, and the list of every third-party component with its license |

Before any image is distributed, the corresponding source of the GPL components will be provided with it, with a written offer for it (valid three years); `NOTICE` says where to ask. Questions: support@tftsr.com.

These files are copies of upstream's texts at the versions the image ships; the hygiene tests check their content, and the image tests check that the image really contains them.

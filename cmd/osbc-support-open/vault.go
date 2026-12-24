// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// vaultClient talks to Vault. A redirect is not followed: the token goes to the server that was named and to no other.
var vaultClient = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var vaultKeyRe = regexp.MustCompile(`^([a-z0-9][a-z0-9_-]{0,63})/([a-z0-9][a-z0-9_-]{0,63})$`)

// vaultUnwrap has the transit engine of Vault unwrap the key of a bundle; the private key stays in Vault. key is MOUNT/KEY, and must be the key the bundle names:
// the token is not used for a bundle of another key. (The rules for the address and the token are those of osbc-upgrade-sign.)
func vaultUnwrap(key string) support.Unwrap {
	return func(h support.Header) ([]byte, error) {
		m := vaultKeyRe.FindStringSubmatch(key)
		if m == nil {
			return nil, errors.New("-vault-key must be MOUNT/KEY")
		}
		ver := support.VaultVersion(h.KeyID)
		if ver == 0 || h.KeyID != m[2]+"-v"+strconv.Itoa(ver) {
			return nil, fmt.Errorf("the bundle is sealed for the key %q and not for a version of %s", h.KeyID, m[2])
		}
		base, err := url.Parse(os.Getenv("VAULT_ADDR"))
		if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || (base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" {
			return nil, errors.New("VAULT_ADDR must be https://HOST[:PORT] and nothing more")
		}
		if os.Getenv("VAULT_NAMESPACE") != "" {
			return nil, errors.New("VAULT_NAMESPACE is set, and namespaces are not supported")
		}
		token := os.Getenv("VAULT_TOKEN")
		if token == "" || strings.ContainsAny(token, "\r\n") {
			return nil, errors.New("VAULT_TOKEN is not set to a token")
		}
		in, err := json.Marshal(map[string]string{"ciphertext": "vault:v" + strconv.Itoa(ver) + ":" + base64.StdEncoding.EncodeToString(h.WrappedKey)})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://"+base.Host+"/v1/"+m[1]+"/decrypt/"+m[2], bytes.NewReader(in)) //nolint:gosec // support names the server
		if err != nil {
			return nil, errors.New("the request to Vault cannot be made")
		}
		req.Header.Set("X-Vault-Token", token)
		req.Header.Set("X-Vault-Request", "true")
		resp, err := vaultClient.Do(req) //nolint:gosec // support names the server
		if err != nil {
			return nil, fmt.Errorf("vault does not answer: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK { // (the answer is not repeated)
			return nil, fmt.Errorf("vault answered %d to decrypt %s", resp.StatusCode, key)
		}
		var a struct {
			Data struct {
				Plaintext string `json:"plaintext"`
			} `json:"data"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&a); err != nil {
			return nil, errors.New("the answer of Vault cannot be read")
		}
		k, err := base64.StdEncoding.DecodeString(a.Data.Plaintext)
		if err != nil {
			return nil, errors.New("the answer of Vault holds no key")
		}
		return k, nil
	}
}

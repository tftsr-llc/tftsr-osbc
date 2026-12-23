// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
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

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// vaultClient talks to Vault. A redirect is not followed: the token goes to the server that was named and to no other.
var vaultClient = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var vaultKeyRe = regexp.MustCompile(`^([a-z0-9][a-z0-9_-]{0,63})/([a-z0-9][a-z0-9_-]{0,63})$`)

// vaultCall makes one request to the transit engine. What it says about a failure holds the status only: an answer is not repeated, and the token never is.
func vaultCall(method, key, verb string, in, out any) error {
	m := vaultKeyRe.FindStringSubmatch(key)
	if m == nil {
		return errors.New("-vault-key must be MOUNT/KEY")
	}
	base, err := url.Parse(os.Getenv("VAULT_ADDR"))
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil {
		return errors.New("VAULT_ADDR must be an https address")
	}
	// what would be left out is refused: the token would go to another application of that server, or the key would be one of another namespace
	if (base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" {
		return errors.New("VAULT_ADDR must be https://HOST[:PORT] and nothing more")
	}
	if os.Getenv("VAULT_NAMESPACE") != "" {
		return errors.New("VAULT_NAMESPACE is set, and namespaces are not supported")
	}
	token := os.Getenv("VAULT_TOKEN")
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return errors.New("VAULT_TOKEN is not set to a token")
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, "https://"+base.Host+"/v1/"+m[1]+"/"+verb+"/"+m[2], body) //nolint:gosec // the release engineer names the server; the path is checked above
	if err != nil {
		return errors.New("the request to Vault cannot be made")
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("X-Vault-Request", "true")
	resp, err := vaultClient.Do(req) //nolint:gosec // the release engineer names the server
	if err != nil {
		return fmt.Errorf("vault does not answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vault answered %d to %s %s", resp.StatusCode, verb, key)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return errors.New("the answer of Vault cannot be read")
	}
	return nil
}

// vaultPublic reads a public key of a transit key (the latest version for 0), which must be an Ed25519 key, as the hosts know no other, that cannot leave Vault.
func vaultPublic(key string, ver int) (ed25519.PublicKey, error) {
	var a struct {
		Data struct {
			Type   string `json:"type"`
			Latest int    `json:"latest_version"`
			Export bool   `json:"exportable"`
			Backup bool   `json:"allow_plaintext_backup"`
			Keys   map[string]struct {
				Public string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := vaultCall(http.MethodGet, key, "keys", nil, &a); err != nil {
		return nil, err
	}
	if a.Data.Type != "ed25519" {
		return nil, errors.New("the key in Vault is not an ed25519 key")
	}
	if a.Data.Export || a.Data.Backup {
		return nil, errors.New("the key can be exported from Vault: make one that cannot")
	}
	if ver == 0 {
		ver = a.Data.Latest
	}
	raw, err := base64.StdEncoding.DecodeString(a.Data.Keys[strconv.Itoa(ver)].Public)
	if err != nil {
		return nil, errors.New("vault gave no public key")
	}
	k, err := upgrade.ParseKey([]byte(hex.EncodeToString(raw))) // the check of the hosts
	if err != nil {
		return nil, fmt.Errorf("version %d of the key in Vault is not one the hosts take", ver)
	}
	return k, nil
}

// vaultSign has msg signed by the key in Vault. The caller checks the signature against the public key it expects.
func vaultSign(key string, ver int, msg []byte) ([]byte, error) {
	var a struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	in := map[string]any{"input": base64.StdEncoding.EncodeToString(msg)}
	if ver != 0 {
		in["key_version"] = ver
	}
	if err := vaultCall(http.MethodPost, key, "sign", in, &a); err != nil {
		return nil, err
	}
	p := strings.Split(a.Data.Signature, ":") // vault:v<version>:<base64>
	if len(p) != 3 || p[0] != "vault" {
		return nil, errors.New("vault gave no signature")
	}
	sig, err := base64.StdEncoding.DecodeString(p[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("vault gave no ed25519 signature")
	}
	return sig, nil
}

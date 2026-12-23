// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

// vaultPublic reads the latest public key of a transit key, which must be an Ed25519 key: the hosts know no other.
func vaultPublic(key string) (ed25519.PublicKey, error) {
	var a struct {
		Data struct {
			Type   string `json:"type"`
			Latest int    `json:"latest_version"`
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
	k, err := base64.StdEncoding.DecodeString(a.Data.Keys[strconv.Itoa(a.Data.Latest)].Public)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, errors.New("vault gave no public key")
	}
	return k, nil
}

// vaultSign has msg signed by the key in Vault. The caller checks the signature against the public key it expects.
func vaultSign(key string, msg []byte) ([]byte, error) {
	var a struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	in := map[string]string{"input": base64.StdEncoding.EncodeToString(msg)}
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

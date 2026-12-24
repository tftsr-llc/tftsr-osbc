// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	redfishDefaultPort  = 443
	redfishMaxPassword  = 127
	redfishMaxBody      = 64 * 1024
	redfishMaxCA        = 256 * 1024
	redfishRequestTime  = 10 * time.Second
	redfishResetPayload = `{"ResetType":"ForceOff"}`
)

// errNotThePeer is a system that reports another UUID than the peer's.
var errNotThePeer = errors.New("not the peer's")

var (
	redfishUser  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	redfishSysID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// RedfishFencer powers the peer off through the standard Redfish API (a server's BMC such as iDRAC or iLO, or a Redfish emulator in front of a virtual machine),
// with the same safety as the IPMI Fencer. It first reads the system (GET /redfish/v1/Systems/<id>) and refuses to act when the UUID it reports is not the one
// pinned in the configuration: an endpoint that is not the peer's (a typo, a spare machine, a reassigned address) that says "Off" would put two nodes in
// charge. It then sends ForceOff and succeeds only when the PowerState read back is "Off": a reset that the service accepted is not enough. The connection is
// HTTPS only and the certificate is always verified (the CA file when there is one, the system roots otherwise); redirects are refused, no proxy of the
// environment is used, an answer is read up to a cap and every request and the whole fence have a time. The password is in a file only the service can read
// (the checks of the IPMI one); it is sent as HTTP Basic and never logged, and the text of an error holds a status code and its standard name, never a body.
type RedfishFencer struct {
	Address         netip.Addr
	Port            int // 443 when zero
	User            string
	CredentialsFile string
	CAFile          string // a PEM file of the credentials folder; the system roots when empty
	SystemID        string
	SystemUUID      string
	// Pause waits between two reads of the power state (a second, by default) and ends with the context. RequestTime and TotalTime are the time of one request
	// and of the whole fence.
	Pause       func(ctx context.Context) error
	RequestTime time.Duration
	TotalTime   time.Duration

	allowLoopback bool // tests only: the fake service is on the loopback address
}

func (f *RedfishFencer) port() int {
	if f.Port == 0 {
		return redfishDefaultPort
	}
	return f.Port
}

func (f *RedfishFencer) check() error {
	if err := fenceAddrCheck(f.Address, f.allowLoopback); err != nil {
		return err
	}
	switch {
	case !redfishUser.MatchString(f.User):
		return errors.New("ha: the Redfish user of the fence is not usable")
	case !redfishSysID.MatchString(f.SystemID):
		return errors.New("ha: the Redfish system id of the fence is not usable")
	case f.port() < 1 || f.port() > 65535:
		return errors.New("ha: the Redfish port of the fence is not usable")
	case !guidRe.MatchString(f.SystemUUID) || strings.EqualFold(f.SystemUUID, "00000000-0000-0000-0000-000000000000") || strings.EqualFold(f.SystemUUID, "ffffffff-ffff-ffff-ffff-ffffffffffff"):
		return errors.New("ha: the system UUID of the peer is needed to fence it, and is not usable")
	case !filepath.IsAbs(f.CredentialsFile) || filepath.Clean(f.CredentialsFile) != f.CredentialsFile:
		return errors.New("ha: the credentials file of the fence is not an absolute, clean path")
	case f.CAFile != "" && (!filepath.IsAbs(f.CAFile) || filepath.Clean(f.CAFile) != f.CAFile):
		return errors.New("ha: the CA file of the fence is not an absolute, clean path")
	}
	return nil
}

// readPassword is the password of the credentials file, read through the checks of the IPMI one.
func readPassword(path string) (string, error) {
	f, err := openPasswordMax(path, redfishMaxPassword)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

// readCAPool is the pool of the certificates of a PEM file of the credentials folder (a regular file of the service, not writable by others, opened through
// its directory as the password file is), or the system roots (nil) when there is no file.
func readCAPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	r, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := openNoLink(r, filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("ha: the CA file of the fence: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !ownedByUs(fi) || fi.Mode().Perm()&0o022 != 0 || fi.Size() == 0 || fi.Size() > redfishMaxCA {
		return nil, errors.New("ha: the CA file of the fence must be a regular, non-empty file owned by the service and not writable by others")
	}
	b, err := io.ReadAll(io.LimitReader(f, redfishMaxCA+1))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("ha: the CA file of the fence holds no certificate in PEM")
	}
	return pool, nil
}

// client is the HTTP client of the fence: HTTPS with the certificate verified, no proxy, no redirect, no kept connection.
func (f *RedfishFencer) client(pool *x509.CertPool, reqTime time.Duration) *http.Client {
	return fenceHTTPClient(pool, reqTime)
}

// fenceHTTPClient is the HTTP client of an API fence (Redfish, Proxmox VE): HTTPS with the certificate verified (TLS 1.2 or later), no proxy, no redirect, no
// kept connection.
func fenceHTTPClient(pool *x509.CertPool, reqTime time.Duration) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            (&net.Dialer{Timeout: reqTime}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
			TLSHandshakeTimeout:    reqTime,
			ResponseHeaderTimeout:  reqTime,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 * 1024,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type redfishSystem struct {
	UUID       string `json:"UUID"`
	PowerState string `json:"PowerState"`
}

// Fence checks the system is the peer's, powers it off and waits until its power state says it is off. A nil result means the peer is confirmed powered off;
// any error means it is not.
func (f *RedfishFencer) Fence(ctx context.Context) error {
	if err := f.check(); err != nil {
		return err
	}
	pw, err := readPassword(f.CredentialsFile)
	if err != nil {
		return err
	}
	pool, err := readCAPool(f.CAFile)
	if err != nil {
		return err
	}
	reqTime, total := f.RequestTime, f.TotalTime
	if reqTime <= 0 {
		reqTime = redfishRequestTime
	}
	if total <= 0 {
		total = fenceTotalTime
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	cl := f.client(pool, reqTime)
	defer cl.CloseIdleConnections()
	u := url.URL{Scheme: "https", Host: net.JoinHostPort(f.Address.String(), strconv.Itoa(f.port())), Path: "/redfish/v1/Systems/" + f.SystemID}
	do := func(method, target string, body []byte) ([]byte, error) {
		c, cc := context.WithTimeout(ctx, reqTime)
		defer cc()
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(c, method, target, rd)
		if err != nil {
			return nil, err
		}
		req.SetBasicAuth(f.User, pw)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := cl.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) { // the URL and the operation only; never the request
				err = ue.Err
			}
			return nil, fmt.Errorf("ha: the Redfish %s failed: %w", method, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, redfishMaxBody+1))
		if err != nil {
			return nil, fmt.Errorf("ha: the Redfish %s answer could not be read: %w", method, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, fmt.Errorf("ha: the Redfish %s was answered %d %s", method, resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		if len(b) > redfishMaxBody {
			return nil, fmt.Errorf("ha: the Redfish %s answer is over %d bytes", method, redfishMaxBody)
		}
		return b, nil
	}
	// the system is read, and is the peer's: on every read, not only the first
	read := func() (string, error) {
		b, err := do(http.MethodGet, u.String(), nil)
		if err != nil {
			return "", err
		}
		var s redfishSystem
		if err := json.Unmarshal(b, &s); err != nil {
			return "", errors.New("ha: the Redfish system is not JSON")
		}
		if !strings.EqualFold(s.UUID, f.SystemUUID) {
			return "", fmt.Errorf("ha: the Redfish endpoint at %s is %w (its system UUID is %q): not fenced", f.Address, errNotThePeer, clip(s.UUID))
		}
		return s.PowerState, nil
	}
	now, err := read()
	if err != nil {
		return fmt.Errorf("ha: the identity of the Redfish system could not be confirmed: %w", err)
	}
	if askOnly(ctx) {
		switch now {
		case "Off":
			return nil
		case "": // the service does not say
			return errors.New("ha: the Redfish system does not say its power state")
		}
		return errPeerOn // on, paused, or on its way up or down
	}
	pause := f.Pause
	if pause == nil {
		pause = func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(fencePause):
				return nil
			}
		}
	}
	if err := beforePowerOff(ctx); err != nil {
		return err
	}
	// the reset may fail or time out and the system may be off all the same (it was off before, or the answer was lost): the power state is what decides
	reset := u
	reset.Path += "/Actions/ComputerSystem.Reset"
	_, resetErr := do(http.MethodPost, reset.String(), []byte(redfishResetPayload))
	last, on := resetErr, now != "" && now != "Off" // what it said before the order stands until it says something else
	for i := 0; i < fenceChecks; i++ {
		st, err := read()
		switch {
		case errors.Is(err, errNotThePeer):
			return err
		case err != nil:
			last = err
		case st == "Off":
			return nil
		default:
			on = on || st != "" // on, paused, or on its way up or down
			last = fmt.Errorf("ha: the peer is not off: its power state is %q", clip(st))
		}
		if err := pause(ctx); err != nil {
			return peerStillOn(on, errors.Join(fmt.Errorf("ha: the fence was stopped: %w", err), last))
		}
	}
	return peerStillOn(on, fmt.Errorf("ha: the peer could not be confirmed powered off: %w", last))
}

// clip is a text from the network cut and cleaned for a log line.
func clip(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 40 {
			break
		}
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

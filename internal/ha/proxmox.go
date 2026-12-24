// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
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
	proxmoxDefaultPort = 8006
	proxmoxMaxBody     = 64 * 1024
	proxmoxRequestTime = 10 * time.Second
	proxmoxMinVMID     = 100
	proxmoxMaxVMID     = 999999999
)

var (
	// user@realm!tokenname, as Proxmox writes an API token id
	proxmoxToken  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z][A-Za-z0-9._-]{0,31}![A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	proxmoxNode   = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}$`)
	proxmoxSecret = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,127}$`)
)

// ProxmoxFencer powers the peer, a Proxmox VE virtual machine, off through the Proxmox VE API, with the same safety as the Redfish one. It first reads the
// configuration of the VM (GET /api2/json/nodes/<node>/qemu/<vmid>/config) and refuses to act when the SMBIOS UUID in it (smbios1: uuid=...) is not the one
// pinned in the configuration, or when there is none: a VM id that is wrong, or re-used for another machine, that is stopped would put two nodes in charge or
// stop the wrong machine. It then sends a hard stop (POST .../status/stop, the equivalent of pulling the power) and succeeds only when the status read back is
// "stopped"; the UUID is checked again on every read. The connection is HTTPS only and the certificate is always verified (the CA file when there is one, the
// system roots otherwise: the default certificate of Proxmox is self-signed, so its CA or the certificate itself is the CA file); redirects are refused, no proxy
// of the environment is used, an answer is read up to a cap and every request and the whole fence have a time. The API token secret is in a file only the
// service can read; it is sent only in the Authorization header and never logged, and the text of an error holds a status code and its standard name, never a
// body.
type ProxmoxFencer struct {
	Address         netip.Addr
	Port            int    // 8006 when zero
	Node            string // the Proxmox node the peer VM runs on
	VMID            int
	User            string // the API token id: user@realm!tokenname
	CredentialsFile string // holds the token secret alone
	CAFile          string // a PEM file of the credentials folder; the system roots when empty
	SystemUUID      string // the SMBIOS UUID of the peer VM
	// Pause waits between two reads (a second, by default) and ends with the context. RequestTime and TotalTime are the time of one request and of the whole fence.
	Pause       func(ctx context.Context) error
	RequestTime time.Duration
	TotalTime   time.Duration

	allowLoopback bool // tests only: the fake service is on the loopback address
}

func (f *ProxmoxFencer) port() int {
	if f.Port == 0 {
		return proxmoxDefaultPort
	}
	return f.Port
}

func (f *ProxmoxFencer) check() error {
	if err := fenceAddrCheck(f.Address, f.allowLoopback); err != nil {
		return err
	}
	switch {
	case !proxmoxToken.MatchString(f.User) || len(f.User) > 128:
		return errors.New("ha: the Proxmox API token id of the fence is not usable")
	case !proxmoxNode.MatchString(f.Node):
		return errors.New("ha: the Proxmox node of the fence is not usable")
	case f.VMID < proxmoxMinVMID || f.VMID > proxmoxMaxVMID:
		return errors.New("ha: the Proxmox VM id of the fence is not usable")
	case f.port() < 1 || f.port() > 65535:
		return errors.New("ha: the Proxmox port of the fence is not usable")
	case !guidRe.MatchString(f.SystemUUID) || strings.EqualFold(f.SystemUUID, "00000000-0000-0000-0000-000000000000") || strings.EqualFold(f.SystemUUID, "ffffffff-ffff-ffff-ffff-ffffffffffff"):
		return errors.New("ha: the system UUID of the peer is needed to fence it, and is not usable")
	case !filepath.IsAbs(f.CredentialsFile) || filepath.Clean(f.CredentialsFile) != f.CredentialsFile:
		return errors.New("ha: the credentials file of the fence is not an absolute, clean path")
	case f.CAFile != "" && (!filepath.IsAbs(f.CAFile) || filepath.Clean(f.CAFile) != f.CAFile):
		return errors.New("ha: the CA file of the fence is not an absolute, clean path")
	}
	return nil
}

type pveConfig struct {
	Data struct {
		SMBIOS1 string `json:"smbios1"`
	} `json:"data"`
}

type pveStatus struct {
	Data struct {
		Status string `json:"status"`
	} `json:"data"`
}

type pveTask struct {
	Data string `json:"data"`
}

// smbiosUUID is the UUID in an smbios1 value ("uuid=...,manufacturer=..."), lower case, or "" when there is none, it is not a UUID or the value names it twice
// (which of them counts would be a guess).
func smbiosUUID(v string) string {
	got := ""
	for _, kv := range strings.Split(v, ",") {
		if k, val, ok := strings.Cut(kv, "="); ok && strings.EqualFold(strings.TrimSpace(k), "uuid") {
			if got != "" || !guidRe.MatchString(val) {
				return ""
			}
			got = strings.ToLower(val)
		}
	}
	return got
}

// Fence checks the VM is the peer's, stops it and waits until its status says it is stopped. A nil result means the peer is confirmed stopped; any error means
// it is not.
func (f *ProxmoxFencer) Fence(ctx context.Context) error {
	if err := f.check(); err != nil {
		return err
	}
	secret, err := readPassword(f.CredentialsFile)
	if err != nil {
		return err
	}
	if !proxmoxSecret.MatchString(secret) {
		return errors.New("ha: the API token secret in the credentials file of the fence is not usable")
	}
	var pool *x509.CertPool
	if pool, err = readCAPool(f.CAFile); err != nil {
		return err
	}
	reqTime, total := f.RequestTime, f.TotalTime
	if reqTime <= 0 {
		reqTime = proxmoxRequestTime
	}
	if total <= 0 {
		total = fenceTotalTime
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	cl := fenceHTTPClient(pool, reqTime)
	defer cl.CloseIdleConnections()
	auth := "PVEAPIToken=" + f.User + "=" + secret
	base := url.URL{Scheme: "https", Host: net.JoinHostPort(f.Address.String(), strconv.Itoa(f.port())), Path: "/api2/json/nodes/" + f.Node + "/qemu/" + strconv.Itoa(f.VMID) + "/"}
	at := func(p string) string {
		u := base
		u.Path += strings.TrimSuffix(p, "?current=1")
		if strings.HasSuffix(p, "?current=1") {
			u.RawQuery = "current=1" // the running configuration, not the pending one that a restart would apply
		}
		return u.String()
	}
	do := func(method, target string) ([]byte, error) {
		c, cc := context.WithTimeout(ctx, reqTime)
		defer cc()
		req, err := http.NewRequestWithContext(c, method, target, nil)
		if err != nil {
			return nil, errors.New("ha: the Proxmox request could not be made")
		}
		req.Header.Set("Authorization", auth)
		req.Header.Set("Accept", "application/json")
		resp, err := cl.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) { // the operation only; never the request
				err = ue.Err
			}
			return nil, fmt.Errorf("ha: the Proxmox %s failed: %w", method, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, proxmoxMaxBody+1))
		if err != nil {
			return nil, fmt.Errorf("ha: the Proxmox %s answer could not be read: %w", method, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, fmt.Errorf("ha: the Proxmox %s was answered %d %s", method, resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		if len(b) > proxmoxMaxBody {
			return nil, fmt.Errorf("ha: the Proxmox %s answer is over %d bytes", method, proxmoxMaxBody)
		}
		return b, nil
	}
	// the VM is the peer's: on every read, not only the first
	identity := func() error {
		b, err := do(http.MethodGet, at("config?current=1"))
		if err != nil {
			return err
		}
		var c pveConfig
		if err := json.Unmarshal(b, &c); err != nil {
			return errors.New("ha: the Proxmox VM configuration is not the JSON expected")
		}
		got := smbiosUUID(c.Data.SMBIOS1)
		switch {
		case got == "":
			return fmt.Errorf("ha: the Proxmox VM %d on %s is %w (its configuration has no SMBIOS UUID): not fenced", f.VMID, f.Address, errNotThePeer)
		case !strings.EqualFold(got, f.SystemUUID):
			return fmt.Errorf("ha: the Proxmox VM %d on %s is %w (its SMBIOS UUID is %q): not fenced", f.VMID, f.Address, errNotThePeer, clip(got))
		}
		return nil
	}
	status := func() (string, error) {
		b, err := do(http.MethodGet, at("status/current"))
		if err != nil {
			return "", err
		}
		var s pveStatus
		if err := json.Unmarshal(b, &s); err != nil {
			return "", errors.New("ha: the Proxmox VM status is not the JSON expected")
		}
		return s.Data.Status, nil
	}
	if err := identity(); err != nil {
		return fmt.Errorf("ha: the identity of the Proxmox VM could not be confirmed: %w", err)
	}
	if askOnly(ctx) {
		switch st, err := status(); {
		case err != nil:
			return fmt.Errorf("ha: the status of the Proxmox VM could not be read: %w", err)
		case st == "stopped":
			return nil
		case st == "":
			return errors.New("ha: the Proxmox VM has no status")
		}
		return errPeerOn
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
	// the stop may fail or time out and the VM may be stopped all the same (it was before, or the answer was lost): the status is what decides
	last := func() error {
		b, err := do(http.MethodPost, at("status/stop"))
		if err != nil {
			return err
		}
		var t pveTask
		if err := json.Unmarshal(b, &t); err != nil || !strings.HasPrefix(t.Data, "UPID:") {
			return errors.New("ha: the Proxmox stop did not answer with a task id")
		}
		return nil
	}()
	on := false
	for i := 0; i < fenceChecks; i++ {
		err := identity()
		var st string
		if err == nil {
			st, err = status()
		}
		switch {
		case errors.Is(err, errNotThePeer):
			return err
		case err != nil:
			last = err
		case st == "stopped":
			return nil
		default:
			on = on || st != ""
			last = fmt.Errorf("ha: the peer is not stopped: its status is %q", clip(st))
		}
		if err := pause(ctx); err != nil {
			return peerStillOn(on, errors.Join(fmt.Errorf("ha: the fence was stopped: %w", err), last))
		}
	}
	return peerStillOn(on, fmt.Errorf("ha: the peer could not be confirmed stopped: %w", last))
}

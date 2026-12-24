// SPDX-License-Identifier: AGPL-3.0-only

// Package filesweb is how the management service puts certificate, key and credential files on the host without any privilege of its own, and reads what
// it needs to know about them (docs/GUI.md, "Files"). The service leaves a request in a spool directory of its own; the root helper (cmd/osbc-files) takes
// it, checks that the file is what its name says (a certificate chain, an unencrypted private key, a short credential), writes it into one of two fixed
// folders with the owner and mode the services that read it expect, and answers. The helper also lists those folders (with the end date of each
// certificate) and reads the system GUID of this node's BMC. A private key is never read back: only its name and size are listed.
package filesweb

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// The folders a file may be put in.
const (
	AreaTLS = "tls" // /etc/osbc/tls: certificates, CA bundles and keys of the TLS contexts
	AreaHA  = "ha"  // /etc/osbc-ha: the credentials of the peer's BMC
	// AreaChannels is /etc/osbc-api: the tokens, passwords, CAs and keys the alarm and metric channels read (the service's own, mode 0600).
	AreaChannels = "channels"
	// AreaCapture is /etc/osbc-capture: the passwords of the capture receivers (the .secret files auth_key_file names), root's, read by the apply program.
	AreaCapture = "capture"
	// AreaSSO is /etc/osbc-api/sso: the client secret, the service account password and the CA certificates the single sign-on settings name (root:osbc, mode 0640).
	AreaSSO = "sso"
	// AreaSNMP is /etc/osbc-snmp-keys: the passwords of the users of the SNMPv3 agent (the .secret files the snmp section names), root's, read by the apply program.
	AreaSNMP = "snmp"
)

// The operations of a request.
const (
	OpPut    = "put"
	OpDelete = "delete"
	OpList   = "list"
	OpGUID   = "guid"
	// OpGUIDNet reads the system GUID of a BMC over the network (IPMI lanplus), with a credential file of the HA area: the peer's, which is what the fence checks.
	OpGUIDNet = "guid-net"
	// OpSystemUUID reads the SMBIOS system UUID of this host (what a Redfish service reports as the UUID of the system; on a virtual machine, the VM's).
	OpSystemUUID = "system-uuid"
	// OpPutChannels writes the channels file (alarms.json) from a checked document; OpRestartAPI restarts the management service so that it reads it.
	OpPutChannels = "put-channels"
	OpRestartAPI  = "restart-api"
)

// The kinds of file a listing tells apart.
const (
	KindCertificate = "certificate"
	KindKey         = "key"
	KindSecret      = "secret"
)

// Files and limits.
const (
	RequestFile = "request.json"
	ResultFile  = "result.json"
	// MaxContent is the most a file may hold: a long certificate chain is a few tens of kilobytes.
	MaxContent = 64 << 10
	// maxRequest is the request document: the content in base64, and the words around it.
	maxRequest      = MaxContent*4/3 + 4096
	maxResult       = 1 << 20
	maxList         = 500
	maxCerts        = 20
	maxCred         = 4096
	minSNMPPassword = 12
	maxSNMPPassword = 256
	// MaxFilesPerArea is how many files a folder may hold through this helper: a new name over it is refused.
	MaxFilesPerArea = 200
	staleTemp       = 5 * time.Minute
	// staleHeld is how long a file waits for the other file of its pair.
	staleHeld = 7 * 24 * time.Hour
)

var (
	idRE     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	tlsName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\.(pem|crt|key)$`)
	capName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.secret$`) // the form config accepts for auth_key_file (config.captureKeyRe)
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	haName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,58}\.(cred|pem)$`) // a credential, or the CA certificate of the fence's endpoint (.pem): never the key of the pair or the other files of the HA service
	chName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	bmcUser  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$`) // the IPMI limit, as ha.fence.user
	guidRE   = regexp.MustCompile(`(?i)system guid\s*:\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`)
	zeroGUID = "00000000-0000-0000-0000-000000000000"
	fullGUID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	// ErrNoLocalBMC is what the operator reads when this host's own BMC does not answer over the local interface.
	ErrNoLocalBMC = errors.New("this host has no BMC that answers locally (ipmitool mc guid failed): a virtual machine often cannot read its own BMC; use \"Read the GUID from the BMC address\" to read it over the network, or the redfish method")
	// ErrBusy says a request is waiting or being carried out.
	ErrBusy = errors.New("filesweb: another request is being carried out")
	// ErrNoAnswer says the helper did not answer in time.
	ErrNoAnswer = errors.New("filesweb: the helper did not answer")
	// ErrNoRequest says there was nothing to do.
	ErrNoRequest = errors.New("filesweb: no request is waiting")
)

// Request is what the service asks. Content is base64 in the document.
type Request struct {
	ID      string `json:"id"`
	Op      string `json:"op"`
	Area    string `json:"area,omitempty"`
	Name    string `json:"name,omitempty"`
	Content []byte `json:"content,omitempty"`
	// Address, User and Cipher are for OpGUIDNet (Name is the credential file in the HA area): the BMC address, the BMC user and the IPMI cipher suite (3 or 17; 17 when 0).
	Address string `json:"address,omitempty"`
	User    string `json:"user,omitempty"`
	Cipher  int    `json:"cipher,omitempty"`
}

// FileInfo is what a listing says about one file. A key has only its name and size.
type FileInfo struct {
	Area        string     `json:"area"`
	Name        string     `json:"name"`
	Size        int64      `json:"size"`
	Modified    time.Time  `json:"modified"`
	Kind        string     `json:"kind"`
	Subject     string     `json:"subject,omitempty"`
	Issuer      string     `json:"issuer,omitempty"`
	NotBefore   *time.Time `json:"not_before,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	Certs       int        `json:"certs,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	// Waiting says that another file was uploaded under this name and is kept aside until the rest of its pair has come (putPaired).
	Waiting bool `json:"waiting,omitempty"`
}

// Result is the helper's answer.
type Result struct {
	ID    string     `json:"id"`
	OK    bool       `json:"ok"`
	Error string     `json:"error,omitempty"`
	Files []FileInfo `json:"files,omitempty"`
	GUID  string     `json:"guid,omitempty"`
	UUID  string     `json:"uuid,omitempty"`
	// Held says that the file that was put is kept aside and not in place, and WaitsFor which files of its pair are missing (putPaired).
	Held     bool     `json:"held,omitempty"`
	WaitsFor []string `json:"waits_for,omitempty"`
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ParseGUID reads the system GUID out of what `ipmitool mc guid` prints. The all-zero and all-one values (what a BMC without an identity says) are not an identity.
func ParseGUID(out string) (string, error) {
	m := guidRE.FindStringSubmatch(out)
	if m == nil {
		return "", errors.New("the BMC did not say a system GUID")
	}
	g := strings.ToLower(m[1])
	if g == zeroGUID || g == fullGUID {
		return "", errors.New("the BMC says a GUID that is not an identity")
	}
	return g, nil
}

// ParseSystemUUID checks what /sys/class/dmi/id/product_uuid holds: one canonical UUID (any case, one trailing newline), made lower case. The all-zero and
// all-one values (what a firmware without an identity says) are not an identity.
func ParseSystemUUID(in string) (string, error) {
	if len(in) > 64 {
		return "", errors.New("the system UUID of this host is not a UUID")
	}
	g := strings.ToLower(strings.TrimSpace(in))
	if !uuidRE.MatchString(g) {
		return "", errors.New("the system UUID of this host is not a UUID")
	}
	if g == zeroGUID || g == fullGUID {
		return "", errors.New("the system UUID of this host is not an identity")
	}
	return g, nil
}

// ---- the service's side

// Client is the service's side: one request at a time, and its answer.
type Client struct {
	Dir  string
	Wait time.Duration // how long to wait for the answer (20 s when zero: longer than the helper's slowest request)
	Poll time.Duration
	mu   sync.Mutex
}

// Do leaves the request, waits for the answer and removes it. The ID is made here.
func (c *Client) Do(req Request) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wait, poll := c.Wait, c.Poll
	if wait <= 0 {
		wait = 20 * time.Second
	}
	if poll <= 0 {
		poll = 50 * time.Millisecond
	}
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat(RequestFile); err == nil {
		return Result{}, ErrBusy
	}
	_ = root.Remove(ResultFile)
	id, err := newID()
	if err != nil {
		return Result{}, err
	}
	req.ID = id
	body, err := json.Marshal(req)
	if err != nil {
		return Result{}, err
	}
	if len(body) > maxRequest {
		return Result{}, errors.New("filesweb: the file is too large")
	}
	if err := writeFile(root, RequestFile, body); err != nil {
		return Result{}, err
	}
	for end := time.Now().Add(wait); ; time.Sleep(poll) {
		b, err := readSmall(root, ResultFile, maxResult)
		if err == nil {
			var res Result
			if json.Unmarshal(b, &res) == nil && res.ID == id {
				_ = root.Remove(ResultFile)
				return res, nil
			}
		}
		if time.Now().After(end) {
			_ = root.Remove(RequestFile) // nobody took it: it must not be carried out later, when nobody waits for it
			return Result{}, ErrNoAnswer
		}
	}
}

func writeFile(root *os.Root, name string, body []byte) error {
	id, err := newID()
	if err != nil {
		return err
	}
	tmp := ".tmp-" + id
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if err == nil {
		err = f.Chmod(0o640)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}

func readSmall(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, errors.New("filesweb: not a regular file of a size that is read")
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// ---- the helper's side

// Env is what the helper uses of the host, so that a test can stand in for it.
type Env struct {
	// Owner is the user id of the management service: the spool and the request must be its own.
	Owner int
	// Areas maps an area to its folder.
	Areas map[string]string
	// TLSConfig is the TLS profile of the signalling service: a certificate and a key it uses are replaced together. Empty means none is used.
	TLSConfig string
	// GUID reads the system GUID of this node's BMC.
	GUID func() (string, error)
	// Ops, when not nil, is the only operations this helper takes (the one that reads a BMC over the network takes nothing else).
	Ops map[string]bool
	// GUIDNet runs ipmitool (argv[0]) with the arguments given and the password in the environment of that one process as IPMI_PASSWORD (never in the
	// arguments), and returns its standard output, capped. Its error must not hold the password (the helper removes it anyway).
	GUIDNet func(argv []string, password string) (string, error)
	// SystemUUID reads the SMBIOS system UUID of this host.
	SystemUUID func() (string, error)
	// Restart restarts the management service (asynchronously: the helper's answer is written first).
	Restart func() error
	Now     func() time.Time
}

func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// Handle takes the request that waits in the spool and answers it. The error is for a request that was not acted on at all.
func Handle(dir string, env Env) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || !ownedBy(fi, env.Owner) || fi.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("filesweb: %s must be a directory of the service user that others cannot reach", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	id, err := newID()
	if err != nil {
		return err
	}
	taken := ".taken-" + id
	if err := root.Rename(RequestFile, taken); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNoRequest
		}
		return err
	}
	defer func() { _ = root.Remove(taken) }()
	req, err := readRequest(root, taken, env.Owner)
	if err != nil {
		return err
	}
	res := Result{ID: req.ID}
	var rerr error
	if env.Ops != nil && !env.Ops[req.Op] {
		req.Op = "" // answered below as refused
		rerr = errors.New("this helper does not take that operation")
	}
	switch req.Op {
	case OpPut:
		res.WaitsFor, rerr = put(env, req)
		res.Held = len(res.WaitsFor) > 0
	case OpDelete:
		rerr = remove(env, req)
	case OpList:
		res.Files, rerr = list(env)
	case OpPutChannels:
		rerr = putChannels(env, req.Content)
	case OpRestartAPI:
		if env.Restart == nil {
			rerr = errors.New("this helper cannot restart the service")
		} else {
			rerr = env.Restart()
		}
	case OpSystemUUID:
		if env.SystemUUID == nil {
			rerr = errors.New("this host cannot read its system UUID")
		} else {
			res.UUID, rerr = env.SystemUUID()
		}
	case OpGUIDNet:
		res.GUID, rerr = guidNet(env, req)
	case OpGUID:
		if env.GUID == nil {
			rerr = errors.New("this host cannot read a BMC")
		} else {
			res.GUID, rerr = env.GUID()
		}
	}
	res.OK = rerr == nil
	if rerr != nil {
		res.Error = clip(rerr.Error())
		res.GUID, res.UUID = "", ""
	}
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return writeFile(root, ResultFile, b)
}

func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func readRequest(root *os.Root, name string, owner int) (Request, error) {
	li, err := root.Lstat(name)
	if err != nil || !li.Mode().IsRegular() {
		return Request{}, errors.New("filesweb: the request is not a regular file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Request{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, li) || !fi.Mode().IsRegular() {
		return Request{}, errors.New("filesweb: the request changed while it was opened")
	}
	if !ownedBy(fi, owner) || fi.Mode().Perm()&0o022 != 0 {
		return Request{}, errors.New("filesweb: the request is not the service user's, or others can write it")
	}
	if fi.Size() > maxRequest {
		return Request{}, errors.New("filesweb: the request is too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRequest+1))
	if err != nil || len(b) > maxRequest {
		return Request{}, errors.New("filesweb: the request cannot be read")
	}
	var r Request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Request{}, fmt.Errorf("filesweb: the request is not valid: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Request{}, errors.New("filesweb: the request has data after its document")
	}
	if !idRE.MatchString(r.ID) || (r.Op != OpPut && r.Op != OpDelete && r.Op != OpList && r.Op != OpGUID && r.Op != OpGUIDNet && r.Op != OpSystemUUID && r.Op != OpPutChannels && r.Op != OpRestartAPI) {
		return Request{}, errors.New("filesweb: the request is not one this helper takes")
	}
	return r, nil
}

// areaDir checks the folder of an area is a folder of this host's (not a link, not writable by others) and gives its owner and group.
func areaDir(env Env, area string) (dir string, uid, gid int, err error) {
	dir, ok := env.Areas[area]
	if !ok {
		return "", 0, 0, fmt.Errorf("there is no area %q", area)
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return "", 0, 0, fmt.Errorf("the folder of the area %q is not safe to write", area)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", 0, 0, errors.New("the folder cannot be examined")
	}
	return dir, int(st.Uid), int(st.Gid), nil
}

// NameOK says whether a name is one a folder of the area takes.
func NameOK(area, name string) bool { return nameOK(area, name) }

func nameOK(area, name string) bool {
	switch area {
	case AreaTLS:
		return tlsName.MatchString(name)
	case AreaHA:
		return haName.MatchString(name)
	case AreaCapture, AreaSNMP:
		return capName.MatchString(name)
	case AreaSSO:
		return chName.MatchString(name) && !strings.HasPrefix(name, ".tmp-")
	case AreaChannels:
		return chName.MatchString(name) && name != alarm.ChannelsFileName
	}
	return false
}

func kindOf(area, name string) string {
	switch {
	case area == AreaHA && strings.HasSuffix(name, ".pem"):
		return KindCertificate
	case area == AreaHA, area == AreaCapture, area == AreaSNMP:
		return KindSecret
	case area == AreaChannels, area == AreaSSO:
		switch {
		case strings.HasSuffix(name, ".key"):
			return KindKey
		case strings.HasSuffix(name, ".pem"), strings.HasSuffix(name, ".crt"):
			return KindCertificate
		}
		return KindSecret
	case strings.HasSuffix(name, ".key"):
		return KindKey
	}
	return KindCertificate
}

// check says whether content is a file of that kind.
func check(kind string, content []byte) error {
	if len(content) == 0 {
		return errors.New("the file is empty")
	}
	if len(content) > MaxContent {
		return fmt.Errorf("the file is larger than %d KiB", MaxContent>>10)
	}
	switch kind {
	case KindSecret:
		if len(content) > maxCred || !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
			return fmt.Errorf("a credential is text of at most %d bytes", maxCred)
		}
	case KindKey:
		return checkKey(content)
	default:
		_, err := parseCerts(content)
		return err
	}
	return nil
}

// checkSNMPPassword says whether content is a password the SNMPv3 agent takes. What it refuses cannot be seen in most editors, and would only show as a monitoring system
// that gets no answer. The agent itself takes 8 characters, for the files that are there already.
func checkSNMPPassword(content []byte) error {
	p := strings.TrimSuffix(strings.TrimSuffix(string(content), "\n"), "\r")
	switch {
	case utf8.RuneCountInString(p) < minSNMPPassword || len(p) > maxSNMPPassword:
		return fmt.Errorf("a password for SNMPv3 has %d to %d characters", minSNMPPassword, maxSNMPPassword)
	case strings.HasPrefix(p, "\ufeff"):
		return errors.New("the file begins with a byte order mark, which would be a part of the password: save it as UTF-8 without one")
	case strings.ContainsFunc(p, unicode.IsControl):
		return errors.New("a password for SNMPv3 is one line without tabs, and nothing after it")
	case strings.TrimSpace(p) != p:
		return errors.New("the password has a space at the start or the end")
	}
	return nil
}

// pemOnly walks the PEM blocks of a file and refuses anything between them that is not white space: the parser skips text before a block, and a certificate
// file or a key file is exactly its blocks.
func pemOnly(content []byte) ([]*pem.Block, error) {
	var out []*pem.Block
	rest := content
	for {
		trimmed := bytes.TrimLeft(rest, " \t\r\n")
		if len(trimmed) == 0 {
			return out, nil
		}
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
			return nil, errors.New("the file holds something that is not a PEM block")
		}
		var b *pem.Block
		b, rest = pem.Decode(trimmed)
		// the block found must be the one the text starts with: the parser skips what lies before the first block it can read
		if b == nil || !bytes.HasPrefix(trimmed, []byte("-----BEGIN "+b.Type+"-----")) {
			return nil, errors.New("the file holds a PEM block that cannot be read")
		}
		out = append(out, b)
		if len(out) > maxCerts {
			return nil, fmt.Errorf("more than %d PEM blocks", maxCerts)
		}
	}
}

func parseCerts(content []byte) ([]*x509.Certificate, error) {
	blocks, err := pemOnly(content)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, b := range blocks {
		if b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
			return nil, fmt.Errorf("a certificate file holds only certificates (found %q)", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("a certificate in the file cannot be read")
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("the file holds no PEM certificate")
	}
	return out, nil
}

func checkKey(content []byte) error {
	blocks, err := pemOnly(content)
	if err != nil || len(blocks) != 1 {
		return errors.New("a key file holds exactly one PEM private key")
	}
	b := blocks[0]
	if len(b.Headers) != 0 || b.Type == "ENCRYPTED PRIVATE KEY" {
		return errors.New("the private key is encrypted: a service cannot ask for its password, so it must be unencrypted")
	}
	switch b.Type {
	case "PRIVATE KEY":
		_, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		_, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		_, err = x509.ParseECPrivateKey(b.Bytes)
	default:
		return fmt.Errorf("the file holds a %q, not a private key", b.Type)
	}
	if err != nil {
		return errors.New("the private key cannot be read")
	}
	return nil
}

func put(env Env, req Request) (waits []string, err error) {
	if !nameOK(req.Area, req.Name) {
		return nil, errors.New("the file name is not one this area takes")
	}
	kind := kindOf(req.Area, req.Name)
	err = check(kind, req.Content)
	if err == nil && req.Area == AreaSNMP {
		err = checkSNMPPassword(req.Content)
	}
	if err != nil {
		return nil, err
	}
	dir, uid, gid, err := areaDir(env, req.Area)
	if err != nil {
		return nil, err
	}
	if err := guardStart(env, req.Area, dir, req.Name); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	sweepTemp(root, env.Now)
	if fi, err := root.Lstat(req.Name); err == nil && !fi.Mode().IsRegular() {
		return nil, errors.New("that name is not a plain file in the folder: it is not replaced")
	} else if err != nil && countFiles(root) >= MaxFilesPerArea {
		return nil, fmt.Errorf("the folder already holds %d files: remove one first", MaxFilesPerArea)
	}
	mode := os.FileMode(0o640)
	if req.Area != AreaTLS && req.Area != AreaSSO {
		mode = 0o600
	}
	if req.Area == AreaChannels {
		uid = env.Owner // the service reads these files, and refuses ones that are not its own or that others can read
	}
	if req.Area == AreaTLS {
		pairs, err := pairsIn(env, dir)
		if err != nil {
			return nil, err
		}
		return putPaired(root, pairs, req.Name, req.Content, placer{
			stage:  func(content []byte) (string, error) { return stageIn(root, content, uid, gid, mode) },
			rename: root.Rename,
		})
	}
	return nil, writeIn(root, req.Name, req.Content, uid, gid, mode)
}

// writeIn writes a file in a folder: a temporary file with the owner and mode, then a rename over the name, so that a reader sees the old file or the new one.
func writeIn(root *os.Root, name string, content []byte, uid, gid int, mode os.FileMode) error {
	tmp, err := stageIn(root, content, uid, gid, mode)
	if err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		_ = root.Remove(tmp)
		return errNotWritten
	}
	syncFolder(root)
	return nil
}

var errNotWritten = errors.New("the file could not be written")

// stageIn writes the temporary file, whole and on the disk, and gives its name.
func stageIn(root *os.Root, content []byte, uid, gid int, mode os.FileMode) (string, error) {
	id, err := newID()
	if err != nil {
		return "", err
	}
	tmp := ".tmp-" + id
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", errNotWritten
	}
	_, err = f.Write(content)
	if err == nil {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(tmp)
		return "", errNotWritten
	}
	return tmp, nil
}

// syncFolder makes the names of a folder durable. A failure is not told: the files are in place, and only a power loss could still undo it.
func syncFolder(root *os.Root) {
	if d, err := root.Open("."); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// putChannels writes the channels file after the same check the service makes of a file it is about to read: every file it names is in the folder of the area.
func putChannels(env Env, content []byte) error {
	dir, uid, gid, err := areaDir(env, AreaChannels)
	if err != nil {
		return err
	}
	if _, err := alarm.CheckChannelsDocument(content, dir); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if fi, err := root.Lstat(alarm.ChannelsFileName); err == nil && !fi.Mode().IsRegular() {
		return errors.New("the channels file is not a plain file: it is not replaced")
	}
	return writeIn(root, alarm.ChannelsFileName, content, uid, gid, 0o640)
}

func remove(env Env, req Request) error {
	if !nameOK(req.Area, req.Name) {
		return errors.New("the file name is not one this area takes")
	}
	dir, _, _, err := areaDir(env, req.Area)
	if err != nil {
		return err
	}
	if err := guardStart(env, req.Area, dir, req.Name); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	held := req.Area == AreaTLS && isHeld(root, req.Name)
	if held { // first, and also when nothing is in place under the name: it can be a key
		if err := root.Remove(heldPrefix + req.Name); err != nil {
			return errors.New("the file that waits under that name could not be removed")
		}
	}
	fi, err := root.Lstat(req.Name)
	if held && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return errors.New("there is no such file")
	}
	return root.Remove(req.Name)
}

func list(env Env) ([]FileInfo, error) {
	var out []FileInfo
	for _, area := range []string{AreaTLS, AreaHA, AreaChannels, AreaCapture, AreaSSO, AreaSNMP} {
		dir, _, _, err := areaDir(env, area)
		if err != nil {
			continue // an area that this host does not have is empty
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			continue
		}
		if area == AreaTLS {
			sweepTemp(root, env.Now) // a file that waits too long goes even when nothing is uploaded any more
		}
		d, err := root.Open(".")
		if err != nil {
			_ = root.Close()
			continue
		}
		ents, _ := d.ReadDir(-1)
		_ = d.Close()
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		if len(ents) > maxList {
			ents = ents[:maxList]
		}
		for _, e := range ents {
			if !nameOK(area, e.Name()) {
				continue
			}
			fi, err := root.Lstat(e.Name())
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			info := FileInfo{Area: area, Name: e.Name(), Size: fi.Size(), Modified: fi.ModTime().UTC(), Kind: kindOf(area, e.Name()), Waiting: isHeld(root, e.Name())}
			if info.Kind == KindCertificate && fi.Size() <= MaxContent {
				if b, err := readSmall(root, e.Name(), MaxContent); err == nil {
					if cs, err := parseCerts(b); err == nil {
						leaf := cs[0]
						nb, na := leaf.NotBefore.UTC(), leaf.NotAfter.UTC()
						sum := sha256.Sum256(leaf.Raw)
						info.Subject, info.Issuer, info.NotBefore, info.NotAfter, info.Certs = subjectOf(leaf.Subject.CommonName, leaf.Subject.String()), subjectOf(leaf.Issuer.CommonName, leaf.Issuer.String()), &nb, &na, len(cs)
						info.Fingerprint = hex.EncodeToString(sum[:])
					}
				}
			}
			out = append(out, info)
		}
		_ = root.Close()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Area != out[j].Area {
			return out[i].Area < out[j].Area
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func subjectOf(cn, full string) string {
	if cn != "" {
		return clip(cn)
	}
	return clip(full)
}

func countFiles(root *os.Root) int {
	d, err := root.Open(".")
	if err != nil {
		return 0
	}
	defer func() { _ = d.Close() }()
	ents, _ := d.ReadDir(-1)
	return len(ents)
}

// sweepTemp removes the temporary files an earlier run left (a helper that was stopped while it wrote), and the files whose pair did not come in time: they can hold
// key material.
func sweepTemp(root *os.Root, now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	d, err := root.Open(".")
	if err != nil {
		return
	}
	ents, _ := d.ReadDir(-1)
	_ = d.Close()
	for _, e := range ents {
		limit := staleTemp
		switch {
		case strings.HasPrefix(e.Name(), heldPrefix):
			limit = staleHeld
		case !strings.HasPrefix(e.Name(), ".tmp-"):
			continue
		}
		if fi, err := root.Lstat(e.Name()); err == nil && fi.Mode().IsRegular() && now().Sub(fi.ModTime()) > limit {
			_ = root.Remove(e.Name())
		}
	}
}

// ---- the GUID of a BMC over the network

// bmcAddrOK says an address may be the peer's BMC as the fence takes it (internal/ha, fenceAddrCheck): one unicast IP address, written as an address and nothing
// else, that is not an address of this node.
func bmcAddrOK(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.String() != s && a.StringExpanded() != s || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Is4In6() {
		return netip.Addr{}, errors.New("the BMC address must be one IP address of the peer's BMC (not a name, a loopback, multicast or link-local address)")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, errors.New("the addresses of this node cannot be read, so the BMC address cannot be checked")
	}
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
			return netip.Addr{}, errors.New("the BMC address is an address of this node: it must be the peer's BMC")
		}
	}
	return a, nil
}

// credPassword reads the password out of a credential file of the HA area, with the checks of the fence (internal/ha, openPassword): a plain file (not a link),
// the folder's owner's and closed to others, not empty, with one line of 1 to 20 bytes that has no white space (ipmitool cuts anything else short).
func credPassword(env Env, name string) (string, error) {
	dir, uid, _, err := areaDir(env, AreaHA)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	li, err := root.Lstat(name)
	if err != nil {
		return "", errors.New("that credential file has not been uploaded to the HA folder: upload it first")
	}
	if !li.Mode().IsRegular() {
		return "", errors.New("the credential file is not a plain file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", errors.New("the credential file cannot be opened")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, li) || !fi.Mode().IsRegular() || !ownedBy(fi, uid) || fi.Mode().Perm()&0o077 != 0 || fi.Size() == 0 || fi.Size() > maxCred {
		return "", errors.New("the credential file must be a plain, non-empty file of the folder's owner, closed to others (mode 0600)")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCred+1))
	if err != nil || len(b) > maxCred {
		return "", errors.New("the credential file cannot be read")
	}
	pw := strings.TrimSuffix(string(b), "\n")
	if len(pw) < 1 || len(pw) > 20 || strings.ContainsAny(pw, " \t\r\n\x00") {
		return "", errors.New("the BMC password in the credential file must be 1 to 20 bytes on one line with no white space")
	}
	return pw, nil
}

// guidNet reads the system GUID of the BMC at the address of the request over the network, as the fence reads it: ipmitool lanplus, the cipher suite of the
// form (3 or 17), the operator privilege, short timeouts, the password in the environment of the one process (-E).
func guidNet(env Env, req Request) (string, error) {
	if env.GUIDNet == nil {
		return "", errors.New("this helper cannot read a BMC over the network")
	}
	if req.Area != "" && req.Area != AreaHA {
		return "", errors.New("the credential file is in the HA area")
	}
	a, err := bmcAddrOK(req.Address)
	if err != nil {
		return "", err
	}
	if !bmcUser.MatchString(req.User) {
		return "", errors.New("the BMC user is 1 to 16 letters, digits, dots, dashes and underscores, beginning with a letter or a digit")
	}
	cs := "17"
	switch req.Cipher {
	case 0, 17:
	case 3:
		cs = "3"
	default:
		return "", errors.New("the cipher suite is 3 or 17")
	}
	if !nameOK(AreaHA, req.Name) || strings.HasSuffix(req.Name, ".pem") {
		return "", errors.New("the credential file name is not one the HA folder takes for a password")
	}
	pw, err := credPassword(env, req.Name)
	if err != nil {
		return "", err
	}
	argv := []string{"ipmitool", "-I", "lanplus", "-C", cs, "-L", "OPERATOR", "-H", a.String(), "-U", req.User, "-E", "-N", "2", "-R", "2", "mc", "guid"}
	out, err := env.GUIDNet(argv, pw)
	if err != nil {
		return "", errors.New("the BMC did not answer over the network: " + strings.ReplaceAll(err.Error(), pw, "***"))
	}
	return ParseGUID(out)
}

// CheckBMCRequest checks, as the helper does, the values of a read of a BMC's GUID over the network, so that the service can refuse a bad one without asking the
// helper: the address, the user, the cipher suite (3, 17, or 0 for 17) and the name of the credential file in the HA folder.
func CheckBMCRequest(address, user string, cipher int, name string) error {
	if _, err := bmcAddrOK(address); err != nil {
		return err
	}
	if !bmcUser.MatchString(user) {
		return errors.New("the BMC user is 1 to 16 letters, digits, dots, dashes and underscores, beginning with a letter or a digit")
	}
	if cipher != 0 && cipher != 3 && cipher != 17 {
		return errors.New("the cipher suite is 3 or 17")
	}
	if !nameOK(AreaHA, name) || strings.HasSuffix(name, ".pem") {
		return errors.New("the credential file name is not one the HA folder takes for a password")
	}
	return nil
}

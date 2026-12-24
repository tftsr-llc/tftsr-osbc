// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
)

// FileHelper is the root helper that puts files on the host (filesweb.Client).
type FileHelper interface {
	Do(filesweb.Request) (filesweb.Result, error)
}

// FilesResponse lists the certificate, key and credential files of the host's folders. A key has only its name and size.
type FilesResponse struct {
	Files []filesweb.FileInfo `json:"files"`
}

// FilePut is a file to put: its content in base64.
type FilePut struct {
	Content string `json:"content"`
}

// BMCGUIDResponse is the system GUID of this node's BMC, to be given to the other node of a pair (ha.fence.system_guid).
type BMCGUIDResponse struct {
	GUID string `json:"guid"`
}

// BMCGUIDNetRequest is where to read the GUID of the peer's BMC over the network: the BMC address and user of the fence form, the credential file in /etc/osbc-ha
// that was uploaded (its path as the form shows it) and the IPMI cipher suite (3 or 17; 17 when left out).
type BMCGUIDNetRequest struct {
	Address         string `json:"address"`
	User            string `json:"user"`
	CredentialsFile string `json:"credentials_file"`
	CipherSuite     int    `json:"cipher_suite,omitempty"`
}

// SystemUUIDResponse is the SMBIOS system UUID of this host, to be given to the other node of a pair (ha.fence.system_uuid, methods redfish and proxmox).
type SystemUUIDResponse struct {
	UUID string `json:"uuid"`
}

// HostInterface is a network link of this host, for the choice of a name in the configuration.
type HostInterface struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"` // ethernet, vlan or bond
	MAC       string   `json:"mac,omitempty"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses,omitempty"`
}

// FilePutResponse says whether the file is in place. One that waits is kept aside and is not used: it does not match the other file of a pair the signalling service
// uses, and is put in place with it when the files of WaitsFor have been put too.
type FilePutResponse struct {
	Waiting  bool     `json:"waiting"`
	WaitsFor []string `json:"waits_for,omitempty"`
}

// HostInterfacesResponse lists them.
type HostInterfacesResponse struct {
	Interfaces []HostInterface `json:"interfaces"`
}

// fileAreaDirs is the folder of each area on the host, for the check that a file is named by the configuration.
var fileAreaDirs = map[string]string{filesweb.AreaTLS: "/etc/osbc/tls", filesweb.AreaHA: "/etc/osbc-ha", filesweb.AreaChannels: "/etc/osbc-api", filesweb.AreaCapture: "/etc/osbc-capture", filesweb.AreaSSO: "/etc/osbc-api/sso", filesweb.AreaSNMP: "/etc/osbc-snmp-keys"}

func (s *Server) filesRoutes() []Route {
	perm := auth.PermFiles
	return []Route{
		{Method: http.MethodGet, Path: "/v1/files", OperationID: "filestore.list", Summary: "The certificate, key and credential files of the host's folders, with the end date of each certificate",
			Auth: AuthPermission, Permission: perm, Response: FilesResponse{}, Handler: s.filesList},
		{Method: http.MethodPut, Path: "/v1/files/{area}/{name}", OperationID: "filestore.put", Summary: "Put a certificate, key or credential file in a folder of the host (tls or ha); an existing file of that name is replaced. A certificate or key the signalling service uses is kept aside until the other file of its pair has come too, and both are then put in place",
			Auth: AuthPermission, Permission: perm, Request: FilePut{}, Response: FilePutResponse{}, Audited: true, MaxBody: int64(filesweb.MaxContent)*4/3 + 1024, Handler: s.filesPut},
		{Method: http.MethodDelete, Path: "/v1/files/{area}/{name}", OperationID: "filestore.remove", Summary: "Remove a file that no configuration names",
			Auth: AuthPermission, Permission: perm, Status: http.StatusNoContent, Audited: true, Handler: s.filesDelete},
		{Method: http.MethodGet, Path: "/v1/host/bmc-guid", OperationID: "hostinfo.bmcguid", Summary: "The system GUID of this node's BMC (what the other node of a pair needs in ha.fence.system_guid)",
			Auth: AuthPermission, Permission: perm, Response: BMCGUIDResponse{}, Handler: s.bmcGUID},
		{Method: http.MethodPost, Path: "/v1/host/bmc-guid-network", OperationID: "hostinfo.bmcguidnet", Summary: "The system GUID of the peer's BMC, read over the network (IPMI lanplus) with an uploaded credential file: what ha.fence.system_guid needs when this node cannot read its own BMC locally",
			Auth: AuthPermission, Permission: perm, Request: BMCGUIDNetRequest{}, Response: BMCGUIDResponse{}, Audited: true, MaxBody: 4096, Handler: s.bmcGUIDNet},
		{Method: http.MethodGet, Path: "/v1/host/system-uuid", OperationID: "hostinfo.systemuuid", Summary: "The SMBIOS system UUID of this host (what the other node of a pair needs in ha.fence.system_uuid with the redfish or proxmox method)",
			Auth: AuthPermission, Permission: perm, Response: SystemUUIDResponse{}, Handler: s.systemUUID},
		{Method: http.MethodGet, Path: "/v1/channels", OperationID: "channels.get", Summary: "Where alarms and metrics are sent (syslog, webhook, InfluxDB, OpenTelemetry, SNMPv3): the channels file",
			Auth: AuthPermission, Permission: perm, Response: alarm.ChannelsFile{}, Handler: s.channelsGet},
		{Method: http.MethodPut, Path: "/v1/channels", OperationID: "channels.put", Summary: "Replace the channels file; it is checked and built as the service builds it at its start, and takes effect when the service is restarted",
			Auth: AuthPermission, Permission: perm, Request: alarm.ChannelsFile{}, Status: http.StatusNoContent, Audited: true, Handler: s.channelsPut},
		{Method: http.MethodPost, Path: "/v1/channels/restart", OperationID: "channels.restart", Summary: "Restart the management service so that it reads the channels file; it is away for a few seconds. Refused, with nothing changed, when it would not start with its channels",
			Auth: AuthPermission, Permission: perm, Status: http.StatusNoContent, Audited: true, Handler: s.channelsRestart},
		{Method: http.MethodGet, Path: "/v1/host/interfaces", OperationID: "hostinfo.interfaces", Summary: "The network links of this host",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: HostInterfacesResponse{}, Handler: s.hostInterfaces},
	}
}

func (s *Server) filesHelper() (FileHelper, error) {
	if s.deps.Files == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host has no file helper")
	}
	return s.deps.Files, nil
}

// askHelper sends a request and turns what went wrong into an answer. The text of a refusal is the helper's, which says only what is wrong with the file.
func (s *Server) askHelper(req filesweb.Request) (filesweb.Result, error) {
	h, err := s.filesHelper()
	if err != nil {
		return filesweb.Result{}, err
	}
	return s.askHelperOf(h, req)
}

// askHelperOf is askHelper for a given helper.
func (s *Server) askHelperOf(h FileHelper, req filesweb.Request) (filesweb.Result, error) {
	res, err := h.Do(req)
	switch {
	case errors.Is(err, filesweb.ErrBusy):
		return res, errf(http.StatusConflict, "busy", "another file request is being carried out: try again")
	case errors.Is(err, filesweb.ErrNoAnswer):
		return res, errf(http.StatusServiceUnavailable, "no_answer", "the file helper did not answer")
	case err != nil:
		s.deps.Logf("api: files: %v", err)
		return res, errf(http.StatusInternalServerError, "failed", "the file helper could not be used")
	case !res.OK:
		return res, errf(http.StatusUnprocessableEntity, "rejected", "%s", res.Error)
	}
	return res, nil
}

// consoleWaits refuses a change of a file while a change of the console has not come to its end: its earlier files may go back over it.
func (s *Server) consoleWaits() error {
	if s.deps.ConsoleWaits != nil {
		if why := s.deps.ConsoleWaits(); why != "" {
			return errf(http.StatusConflict, "console_change_waits", "nothing was changed: %s", why)
		}
	}
	return nil
}

func validArea(a string) bool {
	return a == filesweb.AreaTLS || a == filesweb.AreaHA || a == filesweb.AreaChannels || a == filesweb.AreaCapture || a == filesweb.AreaSSO || a == filesweb.AreaSNMP
}

func (s *Server) filesList(*Call) (any, error) {
	res, err := s.askHelper(filesweb.Request{Op: filesweb.OpList})
	if err != nil {
		return nil, err
	}
	if res.Files == nil {
		res.Files = []filesweb.FileInfo{}
	}
	return FilesResponse{Files: res.Files}, nil
}

func (s *Server) filesPut(c *Call) (any, error) {
	if err := s.consoleWaits(); err != nil {
		return nil, err
	}
	area, name := c.R.PathValue("area"), c.R.PathValue("name")
	if !validArea(area) {
		return nil, errf(http.StatusBadRequest, "invalid", "the area is tls, ha, channels, capture, sso or snmp")
	}
	if !filesweb.NameOK(area, name) {
		return nil, errf(http.StatusBadRequest, "invalid", "that is not a file name this folder takes")
	}
	if filesweb.StartFile(area, name) { // the helper refuses it too, and is the one that counts
		return nil, errf(http.StatusBadRequest, "invalid", "%s", filesweb.ErrStartFile)
	}
	body := c.Body.(*FilePut)
	raw, err := base64.StdEncoding.DecodeString(body.Content)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "the content is not base64")
	}
	c.Target(area + "/" + name)
	res, err := s.askHelper(filesweb.Request{Op: filesweb.OpPut, Area: area, Name: name, Content: raw})
	if err != nil {
		return nil, err
	}
	if isCertificateName(area, name) {
		// a hash says which certificate it was; it is noted only once the helper has proved the file is one (a refused file may be a password, which a hash
		// would let someone check a guess against), and never for a key
		sum := sha256.Sum256(raw)
		c.Note("sha256", hex.EncodeToString(sum[:]))
		c.Note("size", itoa(len(raw)))
	}
	if area == filesweb.AreaSNMP && s.deps.FileInUse != nil && s.deps.FileInUse(fileAreaDirs[area]+"/"+name) {
		s.snmpTake.uploaded(s.deps.Now())
	}
	if res.Held {
		c.Note("waits_for", strings.Join(res.WaitsFor, ","))
	}
	return FilePutResponse{Waiting: res.Held, WaitsFor: res.WaitsFor}, nil
}

func (s *Server) filesDelete(c *Call) (any, error) {
	if err := s.consoleWaits(); err != nil {
		return nil, err
	}
	area, name := c.R.PathValue("area"), c.R.PathValue("name")
	if !validArea(area) {
		return nil, errf(http.StatusBadRequest, "invalid", "the area is tls, ha, channels, capture, sso or snmp")
	}
	if !filesweb.NameOK(area, name) {
		return nil, errf(http.StatusBadRequest, "invalid", "that is not a file name this folder takes")
	}
	if filesweb.StartFile(area, name) { // the helper refuses it too, and is the one that counts
		return nil, errf(http.StatusBadRequest, "invalid", "%s", filesweb.ErrStartFile)
	}
	c.Target(area + "/" + name)
	if s.deps.FileInUse != nil && s.deps.FileInUse(fileAreaDirs[area]+"/"+name) {
		return nil, errf(http.StatusConflict, "in_use", "a configuration names that file: change the configuration first")
	}
	if _, err := s.askHelper(filesweb.Request{Op: filesweb.OpDelete, Area: area, Name: name}); err != nil {
		return nil, err
	}
	return nil, nil
}

func (s *Server) bmcGUID(*Call) (any, error) {
	res, err := s.askHelper(filesweb.Request{Op: filesweb.OpGUID})
	if err != nil {
		return nil, err
	}
	return BMCGUIDResponse{GUID: res.GUID}, nil
}

var guidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// haCredDir is the folder of the credential files a fence uses; the form names a file by its path.
const haCredDir = "/etc/osbc-ha/" //nolint:gosec // a folder name, not a credential

func (s *Server) bmcGUIDNet(c *Call) (any, error) {
	h := s.deps.FilesNet
	if h == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host has no helper that reads a BMC over the network")
	}
	b := c.Body.(*BMCGUIDNetRequest)
	name, ok := strings.CutPrefix(b.CredentialsFile, haCredDir)
	if !ok || strings.ContainsAny(name, "/\\") {
		return nil, errf(http.StatusBadRequest, "invalid", "the credentials file is one of the folder %s", haCredDir)
	}
	if err := filesweb.CheckBMCRequest(b.Address, b.User, b.CipherSuite, name); err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "%s", err.Error())
	}
	c.Target(b.Address)
	c.Note("user", b.User)
	c.Note("file", name)
	c.Note("cipher_suite", itoa(b.CipherSuite))
	res, err := s.askHelperOf(h, filesweb.Request{Op: filesweb.OpGUIDNet, Area: filesweb.AreaHA, Name: name, Address: b.Address, User: b.User, Cipher: b.CipherSuite})
	if err != nil {
		return nil, err
	}
	if !guidRE.MatchString(res.GUID) { // the helper checks it; what is shown in the page is canonical whatever the helper says
		return nil, errf(http.StatusInternalServerError, "failed", "the file helper did not say a system GUID")
	}
	return BMCGUIDResponse{GUID: res.GUID}, nil
}

var systemUUIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (s *Server) systemUUID(*Call) (any, error) {
	res, err := s.askHelper(filesweb.Request{Op: filesweb.OpSystemUUID})
	if err != nil {
		return nil, err
	}
	if !systemUUIDRE.MatchString(res.UUID) { // the helper checks it; what is shown in the page is canonical whatever the helper says
		return nil, errf(http.StatusInternalServerError, "failed", "the file helper did not say a system UUID")
	}
	return SystemUUIDResponse{UUID: res.UUID}, nil
}

func (s *Server) hostInterfaces(*Call) (any, error) {
	read := s.deps.HostInterfaces
	if read == nil {
		read = readHostInterfaces
	}
	l, err := read()
	if err != nil {
		s.deps.Logf("api: host interfaces: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "the network links of this host cannot be read")
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	if l == nil {
		l = []HostInterface{}
	}
	return HostInterfacesResponse{Interfaces: l}, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// readHostInterfaces lists the links of this host: the NICs, VLANs and bonds (not the loopback, bridges, virtual pairs or tunnels).
func readHostInterfaces() ([]HostInterface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []HostInterface
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		kind := linkKind(i.Name)
		if kind == "" {
			continue
		}
		h := HostInterface{Name: i.Name, Kind: kind, Up: i.Flags&net.FlagUp != 0}
		if kind == "ethernet" {
			h.MAC = i.HardwareAddr.String()
		}
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				h.Addresses = append(h.Addresses, a.String())
			}
		}
		out = append(out, h)
	}
	return out, nil
}

// linkKind says what a link is by what the kernel shows in sysfs: a bond has a bonding folder, a VLAN has DEVTYPE=vlan, a NIC has a device behind it.
// Anything else (a bridge, a veth, a tunnel, a macvlan) is not a link the configuration describes.
func linkKind(name string) string {
	base := filepath.Join("/sys/class/net", filepath.Base(name))
	if _, err := os.Stat(filepath.Join(base, "bonding")); err == nil {
		return "bond"
	}
	b, err := os.ReadFile(filepath.Join(base, "uevent")) //nolint:gosec // a fixed sysfs folder; the name is a base name
	if err == nil && strings.Contains(string(b), "DEVTYPE=vlan") {
		return "vlan"
	}
	if _, err := os.Stat(filepath.Join(base, "device")); err == nil {
		return "ethernet"
	}
	return ""
}

func (s *Server) channelsDir() string {
	if s.deps.ChannelsDir != "" {
		return s.deps.ChannelsDir
	}
	return fileAreaDirs[filesweb.AreaChannels]
}

func (s *Server) channelsPath() string {
	if s.deps.ChannelsFile != "" {
		return s.deps.ChannelsFile
	}
	return filepath.Join(s.channelsDir(), alarm.ChannelsFileName)
}

func (s *Server) channelsGet(*Call) (any, error) {
	if s.deps.Files == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host has no file helper")
	}
	cf, err := s.readChannels()
	if err != nil {
		return nil, err
	}
	return cf, nil
}

// readChannels reads the channels file: none is no channels.
func (s *Server) readChannels() (alarm.ChannelsFile, error) {
	cf := alarm.ChannelsFile{Channels: []alarm.ChannelConfig{}}
	b, err := os.ReadFile(s.channelsPath()) //nolint:gosec // the channels file the service itself reads at its start
	if errors.Is(err, os.ErrNotExist) {
		return cf, nil
	}
	if err != nil || len(b) > alarm.MaxChannelsDocument {
		s.deps.Logf("api: channels file: %v", err)
		return cf, errf(http.StatusInternalServerError, "failed", "the channels file cannot be read")
	}
	if err := json.Unmarshal(b, &cf); err != nil {
		return cf, errf(http.StatusInternalServerError, "failed", "the channels file is not in the form this service reads")
	}
	if cf.Channels == nil {
		cf.Channels = []alarm.ChannelConfig{}
	}
	return cf, nil
}

func (s *Server) channelsPut(c *Call) (any, error) {
	if err := s.consoleWaits(); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host has no file helper")
	}
	cf := c.Body.(*alarm.ChannelsFile)
	if cf.Channels == nil {
		cf.Channels = []alarm.ChannelConfig{}
	}
	doc, err := json.Marshal(cf)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "the channels cannot be written")
	}
	host, _ := os.Hostname()
	// the check the service makes when it starts: a document that would stop it from starting never reaches the host
	if err := alarm.ValidateChannels(doc, s.channelsDir(), host, s.deps.Version); err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "rejected", "%s", clipError(err))
	}
	if s.deps.AuditForward != nil && slices.ContainsFunc(cf.Channels, func(ch alarm.ChannelConfig) bool { return ch.Name == alarm.CollectorChannel }) {
		return nil, errf(http.StatusUnprocessableEntity, "rejected", "%s", alarm.ErrCollectorName)
	}
	names := make([]string, 0, len(cf.Channels))
	for _, ch := range cf.Channels {
		names = append(names, ch.Name)
	}
	c.Target("alarms.json")
	c.Note("channels", strings.Join(names, ","))
	if _, err := s.askHelper(filesweb.Request{Op: filesweb.OpPutChannels, Content: doc}); err != nil {
		return nil, err
	}
	return nil, nil
}

func (s *Server) channelsRestart(c *Call) (any, error) {
	c.Target("osbc-api")
	if _, err := s.filesHelper(); err != nil {
		return nil, err
	}
	// a file that a channel names may have been replaced since the channels were saved: a service that does not start again cannot be put right from here
	host, _ := os.Hostname()
	if err := alarm.CheckStart(s.channelsPath(), host, s.deps.Version, s.deps.ChannelsState, s.deps.AuditForward != nil); err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "rejected", "the service would not start with its channels, so it is not restarted: %s", clipError(err))
	}
	if _, err := s.askHelper(filesweb.Request{Op: filesweb.OpRestartAPI}); err != nil {
		return nil, err
	}
	return nil, nil
}

// clipError is what a check said, short and on one line: it names the channel and the setting, never a secret (secrets are files, only their names are read).
func clipError(err error) string {
	m := strings.Join(strings.Fields(err.Error()), " ")
	if len(m) > 300 {
		m = m[:300]
	}
	return m
}

func isCertificateName(area, name string) bool {
	if strings.HasSuffix(name, ".key") || area == filesweb.AreaCapture || area == filesweb.AreaSNMP || (area == filesweb.AreaHA && !strings.HasSuffix(name, ".pem")) {
		return false
	}
	return area == filesweb.AreaTLS || area == filesweb.AreaHA || strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".crt")
}

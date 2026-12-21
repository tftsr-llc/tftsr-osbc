// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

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

// HostInterface is a network link of this host, for the choice of a name in the configuration.
type HostInterface struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"` // ethernet, vlan or bond
	MAC       string   `json:"mac,omitempty"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses,omitempty"`
}

// HostInterfacesResponse lists them.
type HostInterfacesResponse struct {
	Interfaces []HostInterface `json:"interfaces"`
}

// fileAreaDirs is the folder of each area on the host, for the check that a file is named by the configuration.
var fileAreaDirs = map[string]string{filesweb.AreaTLS: "/etc/osbc/tls", filesweb.AreaHA: "/etc/osbc-ha"}

func (s *Server) filesRoutes() []Route {
	perm := auth.PermFiles
	return []Route{
		{Method: http.MethodGet, Path: "/v1/files", OperationID: "filestore.list", Summary: "The certificate, key and credential files of the host's folders, with the end date of each certificate",
			Auth: AuthPermission, Permission: perm, Response: FilesResponse{}, Handler: s.filesList},
		{Method: http.MethodPut, Path: "/v1/files/{area}/{name}", OperationID: "filestore.put", Summary: "Put a certificate, key or credential file in a folder of the host (tls or ha); an existing file of that name is replaced",
			Auth: AuthPermission, Permission: perm, Request: FilePut{}, Status: http.StatusNoContent, Audited: true, MaxBody: int64(filesweb.MaxContent)*4/3 + 1024, Handler: s.filesPut},
		{Method: http.MethodDelete, Path: "/v1/files/{area}/{name}", OperationID: "filestore.remove", Summary: "Remove a file that no configuration names",
			Auth: AuthPermission, Permission: perm, Status: http.StatusNoContent, Audited: true, Handler: s.filesDelete},
		{Method: http.MethodGet, Path: "/v1/host/bmc-guid", OperationID: "hostinfo.bmcguid", Summary: "The system GUID of this node's BMC (what the other node of a pair needs in ha.fence.system_guid)",
			Auth: AuthPermission, Permission: perm, Response: BMCGUIDResponse{}, Handler: s.bmcGUID},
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

func validArea(a string) bool { return a == filesweb.AreaTLS || a == filesweb.AreaHA }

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
	area, name := c.R.PathValue("area"), c.R.PathValue("name")
	if !validArea(area) {
		return nil, errf(http.StatusBadRequest, "invalid", "the area is tls or ha")
	}
	body := c.Body.(*FilePut)
	raw, err := base64.StdEncoding.DecodeString(body.Content)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "the content is not base64")
	}
	c.Target(area + "/" + name)
	sum := sha256.Sum256(raw)
	c.Note("sha256", hex.EncodeToString(sum[:]))
	c.Note("size", itoa(len(raw)))
	if _, err := s.askHelper(filesweb.Request{Op: filesweb.OpPut, Area: area, Name: name, Content: raw}); err != nil {
		return nil, err
	}
	return nil, nil
}

func (s *Server) filesDelete(c *Call) (any, error) {
	area, name := c.R.PathValue("area"), c.R.PathValue("name")
	if !validArea(area) {
		return nil, errf(http.StatusBadRequest, "invalid", "the area is tls or ha")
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

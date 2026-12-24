// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// AdminKeyStore is the SSH keys of osbcadmin, the operator account of this SBC. The service sees what they are and may have one taken away; it can give none, so that whoever gets
// hold of an administrator's session has no login that outlives it.
type AdminKeyStore interface {
	List() (spool.AdminKeys, error)
	// Remove waits until the helper of the console has done it.
	Remove(ctx context.Context, fingerprint, by string) error
}

// ErrAdminKeyRefused is a removal that the helper of the console refused; its text says why.
type ErrAdminKeyRefused struct{ Why string }

func (e *ErrAdminKeyRefused) Error() string { return e.Why }

// AdminKeyInfo is a key of osbcadmin. User is the user who has the same key: it opens the console as osbcadmin.
type AdminKeyInfo struct {
	Type        string     `json:"type"`
	Comment     string     `json:"comment,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	Added       time.Time  `json:"added"`
	AddedBy     string     `json:"added_by"`
	LastUse     *time.Time `json:"last_use,omitempty"`
	User        string     `json:"user,omitempty"`
}

// AdminKeysResponse lists the keys of osbcadmin on this node.
type AdminKeysResponse struct {
	Keys []AdminKeyInfo `json:"keys"`
}

// AdminKeyRemoveRequest is the body of POST /v1/console/keys/remove.
type AdminKeyRemoveRequest struct {
	Fingerprint string `json:"fingerprint"`
}

func (s *Server) adminKeyRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/console/keys", OperationID: "console.keys.list", Summary: "List the SSH keys of osbcadmin, the operator account of this node",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Response: AdminKeysResponse{}, Audited: true, Handler: s.adminKeysList},
		{Method: http.MethodPost, Path: "/v1/console/keys/remove", OperationID: "console.keys.remove", Summary: "Take an SSH key from osbcadmin on this node, by its fingerprint (never with an API token)",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Request: AdminKeyRemoveRequest{}, Audited: true, Handler: s.adminKeyRemove},
	}
}

func (s *Server) adminKeysList(*Call) (any, error) {
	none := errf(http.StatusNotFound, "no_console", "this SBC has no console with keys")
	if s.deps.AdminKeys == nil {
		return nil, none
	}
	l, err := s.deps.AdminKeys.List()
	if errors.Is(err, os.ErrNotExist) {
		return nil, none
	}
	if err != nil {
		s.deps.Logf("api: the keys of osbcadmin: %v", err)
		return nil, errf(http.StatusServiceUnavailable, "console_unreadable", "the list of the keys of osbcadmin cannot be read now")
	}
	var used map[string]time.Time
	if s.deps.SSHKeyUse != nil {
		used = s.deps.SSHKeyUse()
	}
	out := AdminKeysResponse{Keys: []AdminKeyInfo{}}
	for _, k := range l.Keys {
		i := AdminKeyInfo{Type: k.Type, Comment: k.Comment, Fingerprint: k.Fingerprint, Added: k.Added, AddedBy: k.By, User: k.User}
		if t, ok := used[k.Fingerprint]; ok {
			i.LastUse = &t
		}
		out.Keys = append(out.Keys, i)
	}
	return out, nil
}

func (s *Server) adminKeyRemove(c *Call) (any, error) {
	req := c.Body.(*AdminKeyRemoveRequest)
	c.Target("osbcadmin")
	if c.P.Kind != "session" {
		return nil, errf(http.StatusForbidden, "forbidden", "an API token cannot change SSH keys")
	}
	gone := errf(http.StatusNotFound, "not_found", "osbcadmin has no such key on this node")
	if s.deps.AdminKeys == nil {
		return nil, gone
	}
	if !s.adminKey(req.Fingerprint) {
		return nil, gone
	}
	c.Note("fingerprint", req.Fingerprint)
	err := s.deps.AdminKeys.Remove(c.R.Context(), req.Fingerprint, c.P.Name)
	var no *ErrAdminKeyRefused
	if errors.As(err, &no) {
		return nil, errf(http.StatusConflict, "key_kept", "the key was not removed: %s", no.Why)
	}
	if err != nil {
		s.deps.Logf("api: removing a key of osbcadmin: %v", err)
		return nil, errf(http.StatusGatewayTimeout, "console_silent", "the SBC did not say that the key is gone: look at the list again in a minute")
	}
	return nil, nil
}

// adminKey says whether osbcadmin has the key.
func (s *Server) adminKey(fingerprint string) bool {
	if s.deps.AdminKeys == nil {
		return false
	}
	l, err := s.deps.AdminKeys.List()
	return err == nil && slices.ContainsFunc(l.Keys, func(k spool.AdminKey) bool { return k.Fingerprint == fingerprint })
}

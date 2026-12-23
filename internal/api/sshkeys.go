// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

// SSHKeyAddRequest is the body of POST /v1/users/{name}/ssh-keys. Password is the caller's own, asked for when they add a key to their own account.
type SSHKeyAddRequest struct {
	Name     string `json:"name,omitempty"`
	Key      string `json:"key"`
	Password string `json:"password,omitempty"`
}

// SSHKeyRemoveRequest is the body of POST /v1/users/{name}/ssh-keys/remove.
type SSHKeyRemoveRequest struct {
	Fingerprint string `json:"fingerprint"`
	Password    string `json:"password,omitempty"`
}

// SSHKeyInfo is a key as the lists show it. The key itself is not in it: the fingerprint names it.
type SSHKeyInfo struct {
	Name        string     `json:"name"`
	Fingerprint string     `json:"fingerprint"`
	Added       time.Time  `json:"added"`
	AddedBy     string     `json:"added_by"`
	LastUse     *time.Time `json:"last_use,omitempty"` // on this node
}

// SSHKeysResponse lists the keys of a user.
type SSHKeysResponse struct {
	Keys []SSHKeyInfo `json:"keys"`
	Max  int          `json:"max"`
}

func (s *Server) sshKeyRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/users/{name}/ssh-keys", OperationID: "users.sshkeys.list", Summary: "List the SSH keys with which a user opens the console of the SBC (your own, or with users.manage anybody's)",
			Auth: AuthToken, Response: SSHKeysResponse{}, Audited: true, Handler: s.sshKeysList},
		{Method: http.MethodPost, Path: "/v1/users/{name}/ssh-keys", OperationID: "users.sshkeys.add", Summary: "Give a user an SSH public key for the console of the SBC (your own with your password, or with users.manage anybody's; never with an API token)",
			Auth: AuthToken, Request: SSHKeyAddRequest{}, Response: SSHKeyInfo{}, Status: http.StatusCreated, Audited: true, Handler: s.sshKeyAdd},
		{Method: http.MethodPost, Path: "/v1/users/{name}/ssh-keys/remove", OperationID: "users.sshkeys.remove", Summary: "Take an SSH key from a user, by its fingerprint",
			Auth: AuthToken, Request: SSHKeyRemoveRequest{}, Audited: true, Handler: s.sshKeyRemove},
	}
}

// sshKeyUser is the user a call is about. Whoever changes their own keys types their password again: a session that was left open must not become a login of its own.
func (s *Server) sshKeyUser(c *Call, change bool, password string) (string, error) {
	name := c.R.PathValue("name")
	c.Target(s.safeTarget(name))
	if err := externalName(name); err != nil {
		return "", errf(http.StatusConflict, "external_user", "that user signs in through a provider and can have no SSH key here: their account ends there, and the SBC would not know")
	}
	if !change {
		return name, nil
	}
	if c.P.Kind != "session" {
		return "", errf(http.StatusForbidden, "forbidden", "an API token cannot change SSH keys")
	}
	if c.P.MustChange {
		return "", errf(http.StatusForbidden, "password_change_required", "change the password first (POST /v1/password)")
	}
	if c.P.Realm == "" && c.P.Name == name {
		_, err := s.deps.Auth.Login(name, password, c.Source)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			return "", errf(http.StatusForbidden, "wrong_password", "that is not your password: type it again to change your own SSH keys")
		}
		if err != nil {
			return "", err
		}
	}
	return name, nil
}

func (s *Server) sshKeysList(c *Call) (any, error) {
	name, err := s.sshKeyUser(c, false, "")
	if err != nil {
		return nil, err
	}
	keys, err := s.deps.Auth.SSHKeys(c.P, name)
	if err != nil {
		return nil, err
	}
	var used map[string]time.Time
	if s.deps.SSHKeyUse != nil {
		used = s.deps.SSHKeyUse()
	}
	out := SSHKeysResponse{Keys: []SSHKeyInfo{}, Max: auth.MaxSSHKeys}
	for _, k := range keys {
		i := sshKeyInfo(k)
		if t, ok := used[k.Fingerprint]; ok {
			i.LastUse = &t
		}
		out.Keys = append(out.Keys, i)
	}
	return out, nil
}

func sshKeyInfo(k auth.SSHKey) SSHKeyInfo {
	return SSHKeyInfo{Name: k.Name, Fingerprint: k.Fingerprint, Added: k.Added, AddedBy: k.By}
}

func (s *Server) sshKeyAdd(c *Call) (any, error) {
	req := c.Body.(*SSHKeyAddRequest)
	name, err := s.sshKeyUser(c, true, req.Password)
	if err != nil {
		return nil, err
	}
	// a key is one person's: with osbcadmin's a user would open the console as osbcadmin, and nobody would know who it was
	if p, err := sshkey.Parse(req.Key); err == nil && s.adminKey(p.Fingerprint()) {
		return nil, errf(http.StatusConflict, "key_taken", "this SSH key is one of osbcadmin, the operator account of the SBC: a key belongs to one login. Remove it there first")
	}
	k, err := s.deps.Auth.AddSSHKey(c.P, name, req.Name, req.Key)
	if errors.Is(err, auth.ErrKeyTaken) {
		return nil, errf(http.StatusConflict, "key_taken", "this SSH key is in use already: a key belongs to one user")
	}
	if err != nil {
		return nil, err
	}
	c.Note("fingerprint", k.Fingerprint)
	c.Note("key", k.Name)
	return sshKeyInfo(k), nil
}

func (s *Server) sshKeyRemove(c *Call) (any, error) {
	req := c.Body.(*SSHKeyRemoveRequest)
	name, err := s.sshKeyUser(c, true, req.Password)
	if err != nil {
		return nil, err
	}
	k, err := s.deps.Auth.RemoveSSHKey(c.P, name, req.Fingerprint)
	if errors.Is(err, auth.ErrNotFound) {
		return nil, errf(http.StatusNotFound, "not_found", "no such user or key")
	}
	if err != nil {
		return nil, err
	}
	c.Note("fingerprint", k.Fingerprint)
	c.Note("key", k.Name)
	return nil, nil
}

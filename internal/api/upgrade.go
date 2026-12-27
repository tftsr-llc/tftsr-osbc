// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

// The words an administrator types to start an upgrade, and to end the calls that are left when the wait for them is over.
const (
	upgradeConfirmation     = "UPGRADE THIS NODE"
	upgradeDropConfirmation = "UPGRADE THIS NODE AND END CALLS"
)

// UpgradeState is what the upgrade page shows: the image that is staged, how far an upload is, and what the helper last did.
type UpgradeState struct {
	Status        upgradeweb.Status  `json:"status"`
	Medium        *upgradeweb.Medium `json:"medium,omitempty"`
	UploadedBytes *int64             `json:"uploaded_bytes,omitempty"`
	MaxSize       int64              `json:"max_size"`
	ChunkSize     int                `json:"chunk_size"`
}

// UpgradeChunk is one piece of the image, at its place in it. Data is base64.
type UpgradeChunk struct {
	Offset int64  `json:"offset"`
	Data   string `json:"data"`
}

// UpgradeChunkResponse says how much of the image is there now.
type UpgradeChunkResponse struct {
	Size int64 `json:"size"`
}

// UpgradeVerifyRequest names the staged image by its hash.
type UpgradeVerifyRequest struct {
	SHA256 string `json:"sha256"`
}

// UpgradeApplyRequest starts the upgrade of this node with the staged image. Confirm is typed by the one who asks.
type UpgradeApplyRequest struct {
	SHA256           string `json:"sha256"`
	Confirm          string `json:"confirm"`
	DrainWaitSeconds int    `json:"drain_wait_seconds,omitempty"`
	DropCalls        bool   `json:"drop_calls,omitempty"`
	// ConfirmAudio is the phrase that a refusal named: needed with DropCalls while calls are up.
	ConfirmAudio string `json:"confirm_audio,omitempty"`
	// Force goes on although it is not known whether the media relay carries audio; ConfirmForce is the phrase that a refusal named with the risks.
	Force        bool   `json:"force,omitempty"`
	ConfirmForce string `json:"confirm_force,omitempty"`
}

// UpgradeAsked says the helper has the request; the state of the page shows what it does.
type UpgradeAsked struct {
	ID string `json:"id"`
}

func (s *Server) upgradeRoutes() []Route {
	perm := auth.PermUpgrade
	chunkBody := int64(upgradeweb.MaxChunk)*4/3 + 4096
	return []Route{
		{Method: http.MethodGet, Path: "/v1/upgrade", OperationID: "image.state", Summary: "The staged release image and what the upgrade helper last did",
			Auth: AuthPermission, Permission: perm, Response: UpgradeState{}, Handler: s.upgradeState},
		{Method: http.MethodPost, Path: "/v1/upgrade/upload/begin", OperationID: "image.begin", Summary: "Start staging a release image (a staged image is forgotten)",
			Auth: AuthPermission, Permission: perm, Audited: true, Handler: s.upgradeBegin},
		{Method: http.MethodPost, Path: "/v1/upgrade/upload/chunk", OperationID: "image.chunk", Summary: "Add the next piece of the image (base64, at its offset)",
			Auth: AuthPermission, Permission: perm, Request: UpgradeChunk{}, Response: UpgradeChunkResponse{}, MaxBody: chunkBody, Handler: s.upgradeChunk},
		{Method: http.MethodPost, Path: "/v1/upgrade/upload/finish", OperationID: "image.finish", Summary: "End the upload: the image is hashed and staged",
			Auth: AuthPermission, Permission: perm, Response: upgradeweb.Medium{}, Audited: true, Handler: s.upgradeFinish},
		{Method: http.MethodDelete, Path: "/v1/upgrade/medium", OperationID: "image.discard", Summary: "Forget the staged image",
			Auth: AuthPermission, Permission: perm, Status: http.StatusNoContent, Audited: true, Handler: s.upgradeDiscard},
		{Method: http.MethodPost, Path: "/v1/upgrade/verify", OperationID: "image.verify", Summary: "Ask the helper to check the staged image (osbc-upgrade verify); nothing on the host changes",
			Auth: AuthPermission, Permission: perm, Request: UpgradeVerifyRequest{}, Response: UpgradeAsked{}, Audited: true, Handler: s.upgradeVerify},
		{Method: http.MethodPost, Path: "/v1/upgrade/apply", OperationID: "image.install", Summary: "Ask the helper to upgrade THIS node with the staged image (osbc-upgrade apply): calls are drained, services restart; confirm must be \"" + upgradeConfirmation + "\"; force goes on although it is not known whether the media relay carries audio, once confirm_force accepts the risks",
			Auth: AuthPermission, Permission: perm, Request: UpgradeApplyRequest{}, Response: UpgradeAsked{}, Audited: true, Handler: s.upgradeApply},
	}
}

func (s *Server) stager() (*upgradeweb.Stager, error) {
	if s.deps.Upgrade == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host has no upgrade helper")
	}
	return s.deps.Upgrade, nil
}

// upgradeError turns what the staging said into an answer; what it does not know of stays in the log.
func (s *Server) upgradeError(err error) error {
	switch {
	case errors.Is(err, upgradeweb.ErrNotBegun):
		return errf(http.StatusConflict, "not_begun", "no upload was begun")
	case errors.Is(err, upgradeweb.ErrOffset):
		return errf(http.StatusConflict, "offset", "the piece does not follow the last one that arrived")
	case errors.Is(err, upgradeweb.ErrTooBig):
		return errf(http.StatusRequestEntityTooLarge, "too_large", "the image is larger than this host takes")
	case errors.Is(err, upgradeweb.ErrNoMedium):
		return errf(http.StatusConflict, "no_image", "no image is staged")
	case errors.Is(err, upgradeweb.ErrWrongImage):
		return errf(http.StatusConflict, "wrong_image", "that is not the image that is staged")
	case errors.Is(err, upgradeweb.ErrBusy):
		return errf(http.StatusConflict, "busy", "a request is waiting or running: wait for it to end")
	}
	s.deps.Logf("api: upgrade: %v", err)
	return errf(http.StatusInternalServerError, "failed", "the upgrade spool could not be used")
}

func (s *Server) upgradeState(*Call) (any, error) {
	st, err := s.stager()
	if err != nil {
		return nil, err
	}
	out := UpgradeState{MaxSize: st.MaxSize, ChunkSize: upgradeweb.MaxChunk}
	if out.MaxSize <= 0 {
		out.MaxSize = upgradeweb.DefaultMaxSize
	}
	if out.Status, err = st.Status(); err != nil {
		s.deps.Logf("api: upgrade status: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "what the upgrade helper said cannot be read")
	}
	if m, err := st.Medium(); err == nil {
		out.Medium = &m
	}
	if n, ok := st.Uploading(); ok {
		out.UploadedBytes = &n
	}
	return out, nil
}

func (s *Server) upgradeBegin(c *Call) (any, error) {
	st, err := s.stager()
	if err != nil {
		return nil, err
	}
	c.Target("upgrade")
	if err := st.Begin(); err != nil {
		return nil, s.upgradeError(err)
	}
	return struct{}{}, nil
}

func (s *Server) upgradeChunk(c *Call) (any, error) {
	st, err := s.stager()
	if err != nil {
		return nil, err
	}
	req := c.Body.(*UpgradeChunk)
	if req.Offset < 0 {
		return nil, errf(http.StatusBadRequest, "invalid", "the offset is not negative")
	}
	data, derr := base64.StdEncoding.Strict().DecodeString(req.Data)
	if derr != nil || len(data) == 0 || len(data) > upgradeweb.MaxChunk {
		return nil, errf(http.StatusBadRequest, "invalid", "a piece is 1 byte to %d bytes, in base64", upgradeweb.MaxChunk)
	}
	n, err := st.Append(req.Offset, data)
	if err != nil {
		return nil, s.upgradeError(err)
	}
	return UpgradeChunkResponse{Size: n}, nil
}

func (s *Server) upgradeFinish(c *Call) (any, error) {
	st, err := s.stager()
	if err != nil {
		return nil, err
	}
	c.Target("upgrade")
	m, err := st.Finish()
	if err != nil {
		return nil, s.upgradeError(err)
	}
	c.Note("sha256", m.SHA256)
	return m, nil
}

func (s *Server) upgradeDiscard(c *Call) (any, error) {
	st, err := s.stager()
	if err != nil {
		return nil, err
	}
	c.Target("upgrade")
	if err := st.Discard(); err != nil {
		return nil, s.upgradeError(err)
	}
	return nil, nil
}

func (s *Server) upgradeVerify(c *Call) (any, error) {
	st, err := s.stager()
	if err != nil {
		return nil, err
	}
	c.Target("upgrade")
	req := c.Body.(*UpgradeVerifyRequest)
	c.Note("sha256", req.SHA256)
	id, err := st.Ask(upgradeweb.Request{Op: upgradeweb.OpVerify, SHA256: req.SHA256})
	if err != nil {
		return nil, s.upgradeError(err)
	}
	c.Note("request_id", id)
	return UpgradeAsked{ID: id}, nil
}

func (s *Server) upgradeApply(c *Call) (any, error) {
	st, err := s.stager()
	if err != nil {
		return nil, err
	}
	c.Target("upgrade")
	req := c.Body.(*UpgradeApplyRequest)
	c.Note("sha256", req.SHA256)
	want := upgradeConfirmation
	if req.DropCalls {
		want = upgradeDropConfirmation
	}
	var loss ha.AudioLoss
	lost := "" // what ending the calls costs, said with the words that allow it
	if req.DropCalls && s.deps.AudioAtRisk != nil {
		if loss = s.deps.AudioAtRisk(); !loss.None() {
			noteAudio(c, loss)
			lost = "calls that do not end in time are ended (now: " + loss.String() + "): "
		}
	}
	if req.Confirm != want {
		return nil, errf(http.StatusBadRequest, "confirm", "%sto upgrade this node, confirm must be %q", lost, want)
	}
	if !loss.Confirmed(req.ConfirmAudio) { // the fixed words say nothing of how many calls there are
		return nil, errf(http.StatusConflict, "audio_at_risk", "calls that do not end in time are ended: %s", loss.Refusal())
	}
	if !loss.None() && ha.IsAudioPhrase(req.ConfirmAudio) {
		c.Note("confirmed", req.ConfirmAudio)
	}
	if req.DrainWaitSeconds < 0 || req.DrainWaitSeconds > upgradeweb.MaxDrainWait {
		return nil, errf(http.StatusBadRequest, "invalid", "the wait for calls is 0 to %d seconds", upgradeweb.MaxDrainWait)
	}
	// The active node of a pair is never upgraded in place: the role is handed over first, and the node that is then standby is upgraded. A role that
	// cannot be read is not taken for the standby's.
	if s.deps.Role != nil {
		role, configured, rerr := s.deps.Role()
		if configured && (rerr != nil || role != "standby") {
			return nil, errf(http.StatusConflict, "not_standby", "this node is in a pair and is not known to be the standby (it is %q): hand the role over first (Maintenance, Pair switchover), then upgrade the node that is standby", roleWord(role, rerr))
		}
	}
	if s.deps.UpgradeWaits != nil {
		if why := s.deps.UpgradeWaits(); why != "" {
			return nil, errf(http.StatusConflict, "console_change_waits", "nothing was changed: %s", why)
		}
	}
	accepted, by, from := "", "", ""
	if req.Force {
		if req.ConfirmForce != upgrade.ForcePhrase { // what was typed is not recorded: it can be anything
			return nil, errf(http.StatusConflict, "force_not_accepted", "nothing was done. %s\nTo go on, confirm with %q", upgrade.ForceRisks(), upgrade.ForcePhrase)
		}
		accepted, by, from = upgrade.ForcePhrase, c.P.Name, c.Source
		c.Note("forced", "true")
		c.Note("force_confirmed", accepted)
	}
	c.Note("drain_wait_seconds", strconv.Itoa(req.DrainWaitSeconds))
	if req.DropCalls {
		c.Note("drop_calls", "true")
	}
	id, err := st.Ask(upgradeweb.Request{Op: upgradeweb.OpApply, SHA256: req.SHA256, DrainWaitSeconds: req.DrainWaitSeconds, DropCalls: req.DropCalls, ForceAccepted: accepted, ForceBy: by, ForceFrom: from})
	if err != nil {
		return nil, s.upgradeError(err)
	}
	c.Note("request_id", id)
	return UpgradeAsked{ID: id}, nil
}

func roleWord(role string, err error) string {
	if err != nil || role == "" {
		return "unknown"
	}
	return role
}

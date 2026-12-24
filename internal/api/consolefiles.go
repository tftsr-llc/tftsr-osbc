// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// ConsoleFilesResponse lists the files the console of this node made: captures, and backups, which are encrypted with a passphrase the SBC does not keep.
type ConsoleFilesResponse struct {
	Files []spool.File `json:"files"`
}

func (s *Server) consoleFileRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/console/files", OperationID: "console.files.list", Summary: "List the captures and the encrypted backups that the console of this node made: each is there for a day",
			Auth: AuthPermission, Permission: auth.PermConsoleFiles, Response: ConsoleFilesResponse{}, Handler: s.consoleFilesList},
		{Method: http.MethodGet, Path: "/v1/console/files/{name}", OperationID: "console.files.download", Summary: "One of these files; every download is an audit record with the SHA-256 of the file",
			Auth: AuthPermission, Permission: auth.PermConsoleFiles, Response: Stream{ContentType: "application/octet-stream"}, Audited: true, Handler: s.consoleFileDownload},
	}
}

func (s *Server) consoleFilesList(*Call) (any, error) {
	if s.deps.ConsoleFiles == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this SBC has no console that makes files")
	}
	l, err := s.deps.ConsoleFiles.List(s.deps.Now())
	if err != nil {
		s.deps.Logf("api: the files of the console: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "the files of the console cannot be read")
	}
	return ConsoleFilesResponse{Files: l}, nil
}

// lockedFile lets the next download go when it is closed.
type lockedFile struct {
	*os.File
	done func()
	once sync.Once
}

func (f *lockedFile) Close() error {
	defer f.once.Do(f.done)
	return f.File.Close()
}

func (s *Server) consoleFileDownload(c *Call) (any, error) {
	if s.deps.ConsoleFiles == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this SBC has no console that makes files")
	}
	if !s.download.TryLock() { // the limit of the speed is for one
		return nil, errf(http.StatusConflict, "busy", "another file is being downloaded: one download at a time")
	}
	f, fi, err := s.deps.ConsoleFiles.Open(c.R.PathValue("name"), s.deps.Now())
	if err != nil {
		s.download.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return nil, errf(http.StatusNotFound, "not_found", "there is no such file: it is deleted after a day")
		}
		s.deps.Logf("api: a file of the console: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "the file cannot be read")
	}
	body := &lockedFile{File: f, done: s.download.Unlock}
	sum := sha256.New()
	if _, err = io.Copy(sum, io.LimitReader(f, fi.Size)); err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		_ = body.Close()
		return nil, errf(http.StatusInternalServerError, "failed", "the file cannot be read")
	}
	c.Target(fi.Name)
	c.Note("sha256", hex.EncodeToString(sum.Sum(nil)))
	c.Note("bytes", strconv.FormatInt(fi.Size, 10))
	return Stream{ContentType: "application/octet-stream", Filename: fi.Name, Size: fi.Size, Body: body}, nil
}

// ConsoleFiles reads them.
type ConsoleFiles interface {
	List(now time.Time) ([]spool.File, error)
	Open(name string, now time.Time) (*os.File, spool.File, error)
}

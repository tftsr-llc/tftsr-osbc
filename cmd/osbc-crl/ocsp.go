// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

const rpcTimeout = 10 * time.Second

// defaultOCSPRPC talks to the signalling service on its control socket.
func defaultOCSPRPC() binrpc.RPC {
	return func(method string, args ...any) ([]any, error) {
		return binrpc.Call(kamailioCtl[len("unix:"):], rpcTimeout, method, args...)
	}
}

// ocspRPC is the way to the signalling service (replaced in tests).
var ocspRPC = defaultOCSPRPC

// ocspFetch asks the responder of each context about its pinned certificates and keeps what verifies. A responder that cannot be reached is not a failure of
// the program: each certificate's state says it (and the alarms with it); only files that cannot be read or written are.
func ocspFetch(ctx context.Context, sources, staging string, now time.Time) error {
	srcs, err := ocsp.ReadSources(filepath.Join(sources, ocsp.SourcesFile))
	if err != nil {
		return err
	}
	if len(srcs) == 0 {
		return nil
	}
	names := make([]string, len(srcs))
	for i, s := range srcs {
		names[i] = s.Context
	}
	if err := ocsp.WriteStaged(staging, ocsp.Refresh(ctx, srcs, ocsp.ReadStaged(staging, names), now)); err != nil {
		return errors.New("the answers could not be kept")
	}
	return nil
}

// ocspInstall checks again what the fetcher kept, makes the signalling service's table of refused certificates say what the answers say, and publishes the
// state of each pinned certificate.
func ocspInstall(sources, staging, status string, now time.Time) error {
	srcs, err := ocsp.ReadSources(filepath.Join(sources, ocsp.SourcesFile))
	if err != nil {
		return err
	}
	names := make([]string, len(srcs))
	for i, s := range srcs {
		names[i] = s.Context
	}
	d, mem := ocsp.Plan(srcs, ocsp.ReadStaged(staging, names), ocsp.ReadMemory(sources), now)
	memErr := ocsp.WriteMemory(sources, mem)
	pubErr := ocsp.Publish(status, ocsp.InstallStatusDoc{Time: now.UTC(), Certs: append([]ocsp.CertState{}, d.Certs...)})
	recErr := ocsp.Reconcile(ocspRPC(), d.Refuse)
	if len(srcs) == 0 {
		return nil // no context pins a certificate: the table may not exist, and nobody reads the state
	}
	if pubErr != nil || memErr != nil {
		return errors.New("the state could not be published")
	}
	return recErr
}

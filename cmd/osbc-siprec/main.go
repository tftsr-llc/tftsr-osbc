// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-siprec is the recording client of the SBC (internal/siprec, docs/SIPREC.md). The management service asks it, over loopback, to record a call;
// it finds the call through the lookup helper (osbc-dialog), asks the media relay for a copy of the media and opens a recording session at a recording server.
//
//	osbc-siprec check -config FILE
//	osbc-siprec [run] -config FILE
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

const statusEvery = 15 * time.Second

// variables for the tests
var (
	// sweepEvery is how often the calls that are recorded are asked after: a recording of a call that ended is ended (its server must be sent the BYE).
	sweepEvery = 10 * time.Second
	// watchEvery is how often the list of calls marked for recording is read: a marked call is recorded within this time of its answer.
	watchEvery = 2 * time.Second
	// copiesEvery is how often the recordings are looked at for ones that get no audio (at most 500 each time, those of the last look last).
	copiesEvery = 5 * time.Second
	// newDialer makes the dialer to the recording servers (none may be at a loopback address, where the ones of the tests are).
	newDialer = siprec.NewDialer
)

// portTables are the kernel's tables of UDP sockets, by the process's own folder: the unit hides the rest of /proc (ProcSubset=pid).
var portTables = []string{"/proc/self/net/udp", "/proc/self/net/udp6"}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	rc := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(rc)
}

// realMain returns 2 for a mistake in the arguments or the file (the unit does not restart on it) and 1 for anything else.
func realMain(ctx context.Context, args []string, _, stderr io.Writer) int {
	mode := "run"
	if len(args) > 0 && (args[0] == "run" || args[0] == "check") {
		mode, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("osbc-siprec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	confFile := fs.String("config", "", "the configuration file (written by the SBC)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *confFile == "" {
		_, _ = fmt.Fprintln(stderr, "osbc-siprec: -config is needed, and no other argument is taken")
		return 2
	}
	f, err := os.Open(*confFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-siprec:", err)
		return 2
	}
	cfg, err := siprec.ParseServiceConfig(f)
	_ = f.Close()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-siprec: the configuration file:", err)
		return 2
	}
	if mode == "check" {
		// the files of a tls transport are read here too, so that an apply that cannot work is refused before the service is restarted
		if _, err := siprec.NewDialer(cfg, nil, nil); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-siprec:", err)
			return 2
		}
		return 0
	}
	logger := log.New(stderr, "osbc-siprec: ", 0)
	ports := &siprec.PortBudget{Total: config.MediaPortMax - config.MediaPortMin + 1, InUse: func() (int, error) {
		u, err := relay.PortsInUse(portTables, config.MediaPortMin, config.MediaPortMax)
		return u.Used, err
	}}
	role := &siprec.Role{}
	// the word about the role comes every few seconds; the address of the SBC is gone at once
	standby := func() bool { return cfg.Pair && (role.Standby() || !siprec.HoldsAddress(cfg.Local)) }
	media := &siprec.Subscriber{Left: standby, Client: &relay.Client{Addr: cfg.NG}, Pair: cfg.Pair, Ports: ports, Logf: logger.Printf}
	dialer, err := newDialer(cfg, media, logger.Printf)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-siprec:", err)
		return 2
	}
	svc := &siprec.Service{
		Group: siprec.Group{
			Servers: cfg.Servers, Mode: orDefault(cfg.Mode, siprec.ModeActiveStandby), Parallel: cfg.Parallel,
			Dialer: dialer,
			Alarm:  func(m string) { logger.Print("ALARM: ", m) },
		},
		Max:   cfg.MaxRecordings,
		Ports: ports,
		Logf:  logger.Printf,
	}
	lookup := siprec.LookupClient{Path: cfg.Lookup}
	ctl := &siprec.Control{Svc: svc, Find: lookup.Find, EndCopies: media.EndCopies, Role: role}
	sweeps, rounds, looks := time.NewTicker(sweepEvery), time.NewTicker(watchEvery), time.NewTicker(copiesEvery)
	go func() {
		defer sweeps.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sweeps.C:
				svc.Sweep(ctx, func(c context.Context, id string) error { _, err := lookup.FindContext(c, id); return err })
				media.Flush(ctx)
				svc.CheckHeard(ctx, media.Unheard)
			}
		}
	}()
	// the calls the configuration marks for recording (record on a routing rule or a trunk) are started from the signalling service's list of them
	watcher := &siprec.Watcher{Svc: svc, Pending: lookup.Pending, Find: lookup.FindContext, Logf: logger.Printf, Standby: media.HasLeft}
	media.Fresh, media.Since, media.Codecs = watcher.Fresh, watcher.ActiveSince, lookup.Codecs
	go func() {
		defer rounds.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-rounds.C:
				watcher.Round(ctx)
			}
		}
	}()
	go func() {
		defer looks.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-looks.C:
				watcher.CheckCopies(ctx, media.Broken)
			}
		}
	}()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Control)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-siprec:", err)
		return 1
	}
	srv := &http.Server{Handler: ctl, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: siprec.StartLimit + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	publish := func() {
		if cfg.Status == "" {
			return
		}
		st := svc.Stats()
		st.NotRecorded, st.NotRecordedEmergency = watcher.NotRecorded()
		if err := siprec.PublishStatus(cfg.Status, st, time.Now()); err != nil {
			logger.Print("the status was not published: ", err)
		}
	}
	publish()
	tick := time.NewTicker(statusEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			publish()
		case err := <-served:
			if !errors.Is(err, http.ErrServerClosed) {
				_, _ = fmt.Fprintln(stderr, "osbc-siprec:", err)
				return 1
			}
			return 0
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			_ = srv.Shutdown(sctx)
			cancel()
			ectx, ecancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			endAll(ectx, svc, logger)
			media.Flush(ectx)
			ecancel()
			publish()
			return 0
		}
	}
}

// endAll ends the recordings that stand: the service goes, and a recording server must not be left with sessions that nobody will end.
func endAll(ctx context.Context, svc *siprec.Service, logger *log.Logger) {
	var wg sync.WaitGroup
	for _, st := range svc.Active() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svc.Stop(ctx, st.CallID); err != nil {
				logger.Print("a recording was not ended: ", err)
			}
		}()
	}
	wg.Wait()
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// SPDX-License-Identifier: AGPL-3.0-only

package applyspool

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func cfg(port int) config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: port},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
	}
}

type fakeApplier struct {
	mu  sync.Mutex
	got []config.Config
	err error
}

func (f *fakeApplier) Apply(c config.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, c)
	return f.err
}

func (f *fakeApplier) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

func newSpool(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// runHelper plays the part of the root helper: it handles requests as they appear, until the context ends.
func runHelper(ctx context.Context, t *testing.T, dir string, ap Applier) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if _, err := Handle(dir, ap, os.Geteuid()); err != nil && !errors.Is(err, ErrNoRequest) && ctx.Err() == nil {
				t.Errorf("handle: %v", err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	// the helper has stopped before the test's temporary directory is removed (cleanups run last in, first out, and the directory's was registered
	// first): a pass that was still running when the test ended would find the spool gone and report it as a failure
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the helper did not stop")
		}
	})
}

func TestAConfigurationGoesThroughTheSpoolAndTheAnswerComesBack(t *testing.T) {
	dir := newSpool(t)
	ap := &fakeApplier{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	if err := c.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if ap.n() != 1 || ap.got[0].Listen.UDPPort != 5060 {
		t.Errorf("%+v", ap.got)
	}
	// the helper takes the request away right after its answer, which the client may have read by then
	ents, _ := os.ReadDir(dir)
	for end := time.Now().Add(10 * time.Second); len(ents) != 0 && time.Now().Before(end); ents, _ = os.ReadDir(dir) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(ents) != 0 {
		t.Errorf("the spool is not empty after an apply: %v", ents)
	}
}

func TestARefusalOfTheHelperIsTheError(t *testing.T) {
	dir := newSpool(t)
	ap := &fakeApplier{err: errors.New("the kamailio check refused the configuration: syntax error at line 3")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	err := c.Apply(cfg(5060))
	if err == nil || !strings.Contains(err.Error(), "syntax error at line 3") {
		t.Errorf("%v", err)
	}
}

func TestAHelperThatDoesNotAnswerTimesOutAndTheRequestIsWithdrawn(t *testing.T) {
	dir := newSpool(t)
	c := &Client{Dir: dir, Timeout: 150 * time.Millisecond, Poll: 5 * time.Millisecond}
	err := c.Apply(cfg(5060))
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("%v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, RequestFile)); serr == nil {
		t.Error("the request stays in the spool: the helper would apply a configuration the service has given up on")
	}
}

func TestHandleRefusesWhatIsNotAnHonestRequest(t *testing.T) {
	good := `{"id":"` + strings.Repeat("a", 32) + `","config":{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["127.0.0.1"]},"trunks":[{"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp"}],"routes":[{"name":"us","prefix":"1","trunk":"carrier-a"}]}}`
	cases := map[string]string{
		"an id that is not 32 hex digits":  strings.Replace(good, strings.Repeat("a", 32), "../../etc/passwd", 1),
		"an unknown field":                 strings.Replace(good, `{"id"`, `{"surprise":1,"id"`, 1),
		"a key twice in the configuration": strings.Replace(good, `"listen":{"address":"192.0.2.10","udp_port":5060}`, `"listen":{"address":"192.0.2.10","udp_port":5060},"Listen":{}`, 1),
		"no configuration":                 `{"id":"` + strings.Repeat("a", 32) + `"}`,
		"a second document":                good + good,
		"not JSON":                         "x",
	}
	for name, body := range cases {
		dir := newSpool(t)
		if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ap := &fakeApplier{}
		if _, err := Handle(dir, ap, os.Geteuid()); err == nil {
			t.Errorf("%s was accepted", name)
		}
		if ap.n() != 0 {
			t.Errorf("%s: the applier was called", name)
		}
		if _, err := os.Stat(filepath.Join(dir, RequestFile)); err == nil {
			t.Errorf("%s: the refused request stays and would be tried again at every start of the helper", name)
		}
	}
}

func TestHandleRefusesARequestThatIsALinkTheWrongOwnerOrTooLarge(t *testing.T) {
	ap := &fakeApplier{}
	dir := newSpool(t)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, RequestFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Handle(dir, ap, os.Geteuid()); err == nil || errors.Is(err, ErrNoRequest) {
		t.Errorf("a request that is a link: %v", err)
	}
	dir = newSpool(t)
	if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Handle(dir, ap, os.Geteuid()+1); err == nil {
		t.Error("a request owned by someone else than the service user")
	}
	dir = newSpool(t)
	if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte(strings.Repeat("x", MaxRequest+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Handle(dir, ap, os.Geteuid()); err == nil {
		t.Error("a request over the limit")
	}
	dir = newSpool(t)
	if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte("{}"), 0o666); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, RequestFile), 0o666); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := Handle(dir, ap, os.Geteuid()); err == nil {
		t.Error("a request that others can write")
	}
	if ap.n() != 0 {
		t.Error("the applier was called")
	}
}

func TestHandleRefusesASpoolDirectoryThatIsALinkOrOthersCanWrite(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Handle(link, &fakeApplier{}, os.Geteuid()); err == nil || errors.Is(err, ErrNoRequest) {
		t.Errorf("a spool that is a link: %v", err)
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o777); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := Handle(open, &fakeApplier{}, os.Geteuid()); err == nil || errors.Is(err, ErrNoRequest) {
		t.Errorf("a spool others can write: %v", err)
	}
}

func TestOldResultsAreSweptAndAnEmptySpoolIsNotAnError(t *testing.T) {
	dir := newSpool(t)
	old := filepath.Join(dir, "result-"+strings.Repeat("b", 32)+".json")
	fresh := filepath.Join(dir, "result-"+strings.Repeat("c", 32)+".json")
	for _, p := range []string{old, fresh} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(old, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := Handle(dir, &fakeApplier{}, os.Geteuid()); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("a result from two hours ago is still there")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a recent result was removed")
	}
}

func TestTwoRequestsOneAfterTheOtherEachGetTheirOwnAnswer(t *testing.T) {
	dir := newSpool(t)
	ap := &fakeApplier{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	for i := 0; i < 5; i++ {
		if err := c.Apply(cfg(5060 + i)); err != nil {
			t.Fatal(err)
		}
	}
	if ap.n() != 5 || ap.got[4].Listen.UDPPort != 5064 {
		t.Errorf("%d applies", ap.n())
	}
}

func TestTheClientChecksItsSpool(t *testing.T) {
	dir := newSpool(t)
	if err := (&Client{Dir: dir}).Check(); err != nil {
		t.Errorf("a good spool: %v", err)
	}
	if err := (&Client{Dir: filepath.Join(dir, "none")}).Check(); err == nil {
		t.Error("a spool that does not exist")
	}
	if err := os.Chmod(dir, 0o770); err != nil { //nolint:gosec // the helper joins the group of the service
		t.Fatal(err)
	}
	if err := (&Client{Dir: dir}).Check(); err != nil {
		t.Errorf("the group may use the spool: %v", err)
	}
	if err := os.Chmod(dir, 0o705); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := (&Client{Dir: dir}).Check(); err == nil {
		t.Error("a spool others can reach")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := (&Client{Dir: link}).Check(); err == nil {
		t.Error("a spool that is a link")
	}
}

func TestTheRequestIsReadableByTheHelpersGroupWhateverTheUmaskOfTheService(t *testing.T) {
	old := syscall.Umask(0o077) // the unit of the service sets UMask=0077
	defer syscall.Umask(old)
	dir := newSpool(t)
	c := &Client{Dir: dir, Timeout: 2 * time.Second, Poll: 5 * time.Millisecond}
	go func() { _ = c.Apply(cfg(5060)) }()
	var mode os.FileMode
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if fi, err := os.Stat(filepath.Join(dir, RequestFile)); err == nil {
			mode = fi.Mode().Perm()
			break
		}
	}
	if mode != 0o640 {
		t.Errorf("the request has mode %04o: the helper, which has no capability, reads it through the group, so it must be 0640", mode)
	}
	// the answer is the helper's file, in the service's group: also readable by it
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := writeResult(root, Result{ID: strings.Repeat("d", 32), OK: true}); err != nil {
		t.Fatal(err)
	}
	fi, err := root.Stat("result-" + strings.Repeat("d", 32) + ".json")
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("the answer: %v %v", fi, err)
	}
}

// ---- the unprivileged split's review ---------------------------------------------------------------

func TestAFifoInPlaceOfTheRequestCannotHangTheHelperNorLoopThePathUnit(t *testing.T) {
	dir := newSpool(t)
	if err := syscall.Mkfifo(filepath.Join(dir, RequestFile), 0o600); err != nil {
		t.Skip("no FIFOs here")
	}
	done := make(chan error, 1)
	go func() {
		_, err := Handle(dir, &fakeApplier{}, os.Geteuid())
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was taken for a request")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the helper waits on a FIFO")
	}
	if _, err := os.Lstat(filepath.Join(dir, RequestFile)); err == nil {
		t.Error("the FIFO still has the name the path unit watches: it would start the helper again at once")
	}
}

func TestARequestNeverRunsTwiceEvenIfTheHelperIsKilledWhileReadingIt(t *testing.T) {
	dir := newSpool(t)
	good := `{"id":"` + strings.Repeat("a", 32) + `","config":{}}`
	if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = Handle(dir, &fakeApplier{}, os.Geteuid()) // refused (an empty configuration), but whatever the outcome:
	if _, err := os.Lstat(filepath.Join(dir, RequestFile)); err == nil {
		t.Error("the request kept its name")
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".taken-") {
			t.Errorf("the private copy of a handled request is left: %s", e.Name())
		}
	}
}

func TestAFaultOfTheSpoolItselfIsToldApartFromARefusedRequest(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o707); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := Handle(open, &fakeApplier{}, os.Geteuid()); !errors.Is(err, ErrSpool) {
		t.Errorf("a spool others can reach: %v", err)
	}
	dir := newSpool(t)
	if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Handle(dir, &fakeApplier{}, os.Geteuid()); err == nil || errors.Is(err, ErrSpool) {
		t.Errorf("a request that is not honest is the request's fault, not the spool's: %v", err)
	}
}

func TestTheAnswerNamesTheConfigurationByItsDigest(t *testing.T) {
	dir := newSpool(t)
	doc, _ := json.Marshal(cfg(5060))
	body, _ := json.Marshal(Request{ID: strings.Repeat("a", 32), Config: doc})
	if err := os.WriteFile(filepath.Join(dir, RequestFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Handle(dir, &fakeApplier{}, os.Geteuid())
	if err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	canon, _ := json.Marshal(cfg(5060))
	sum := sha256.Sum256(canon)
	if res.Digest != hex.EncodeToString(sum[:])[:16] {
		t.Errorf("digest %q", res.Digest)
	}
}

func TestATimeoutAfterTheHelperTookTheRequestIsUncertainAndOneBeforeIsNot(t *testing.T) {
	dir := newSpool(t)
	c := &Client{Dir: dir, Timeout: 200 * time.Millisecond, Poll: 5 * time.Millisecond}
	err := c.Apply(cfg(5060))
	var te *TimeoutError
	if !errors.As(err, &te) || te.Uncertain() {
		t.Errorf("no helper took it, and it was withdrawn: %v", err)
	}
	// a helper takes the request and then does not answer in time
	dir = newSpool(t)
	c = &Client{Dir: dir, Timeout: 3 * time.Second, Poll: 5 * time.Millisecond}
	go func() { // a helper that takes the request at once and never answers (the loop runs until the client has given up, on a slow machine too)
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if err := os.Rename(filepath.Join(dir, RequestFile), filepath.Join(dir, ".taken-x")); err == nil {
				return
			}
		}
	}()
	err = c.Apply(cfg(5060))
	if !errors.As(err, &te) || !te.Uncertain() {
		t.Errorf("the helper took it: the configuration may still go live: %v", err)
	}
	if DefaultTimeout < 24*time.Minute+30*time.Second {
		t.Errorf("the client gives up before the helper's own limit (24 minutes): %s", DefaultTimeout)
	}
}

func TestAConfigurationThatNeedsALicenseIsStillNotLicensedWhenTheAnswerComesBack(t *testing.T) {
	dir := newSpool(t)
	ap := &fakeApplier{err: fmt.Errorf("%w: the emergency class needs the %q feature", render.ErrNotLicensed, "nena")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	err := c.Apply(cfg(5060))
	if !errors.Is(err, render.ErrNotLicensed) || !strings.Contains(err.Error(), "emergency class") {
		t.Errorf("the API answers 402 for it, by the sentinel: %v", err)
	}
	ap.err = errors.New("the kamailio check refused the configuration")
	if err := c.Apply(cfg(5060)); errors.Is(err, render.ErrNotLicensed) {
		t.Errorf("an ordinary refusal is not a license problem: %v", err)
	}
}

type confirmingApplier struct {
	fakeApplier
	tags []string
	cerr error
}

func (c *confirmingApplier) ConfirmNetwork(tag string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tags = append(c.tags, tag)
	return c.cerr
}

func TestTheConfirmationOfTheNetworkGoesThroughTheSpoolWithItsTag(t *testing.T) {
	dir := newSpool(t)
	ap := &confirmingApplier{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: 5 * time.Second, Poll: 5 * time.Millisecond}
	if err := c.ConfirmNetwork("0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if len(ap.tags) != 1 || ap.tags[0] != "0123456789abcdef" || ap.n() != 0 {
		t.Fatalf("tags %v, %d applies: a confirmation must not apply a configuration", ap.tags, ap.n())
	}
	ap.cerr = errors.New("no change with that tag is waiting")
	if err := c.ConfirmNetwork("fedcba9876543210"); err == nil || !strings.Contains(err.Error(), "no change") {
		t.Fatalf("a refusal of the helper is the error: %v", err)
	}
}

// A confirmation is answered to a person who waits: it is not waited for as long as an apply.
func TestAConfirmationIsNotWaitedForForEver(t *testing.T) {
	old := confirmNetworkTimeout
	confirmNetworkTimeout = 100 * time.Millisecond
	t.Cleanup(func() { confirmNetworkTimeout = old })
	c := &Client{Dir: newSpool(t), Timeout: time.Minute, Poll: 5 * time.Millisecond} // no helper answers
	said := make(chan error, 1)
	go func() { said <- c.ConfirmNetwork("0123456789abcdef") }()
	select {
	case err := <-said:
		if err == nil {
			t.Error("taken for confirmed")
		}
	case <-time.After(5 * time.Second):
		t.Error("still waiting")
	}
}

func TestAHelperWithNoHostNetworkRefusesAConfirmation(t *testing.T) {
	dir := newSpool(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, &fakeApplier{})
	c := &Client{Dir: dir, Timeout: 5 * time.Second, Poll: 5 * time.Millisecond}
	if err := c.ConfirmNetwork("0123456789abcdef"); err == nil {
		t.Fatal("a confirmation was taken for success by a helper that cannot confirm anything")
	}
}

func TestARequestThatMixesAConfirmationWithAConfigurationIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"confirm with a configuration": `{"id":"` + strings.Repeat("a", 32) + `","op":"confirm-network","tag":"x","config":{}}`,
		"apply with a tag":             `{"id":"` + strings.Repeat("a", 32) + `","tag":"x","config":{}}`,
		"a tag that is not a digest":   `{"id":"` + strings.Repeat("a", 32) + `","op":"confirm-network","tag":"x y"}`,
	} {
		dir := newSpool(t)
		if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ap := &confirmingApplier{}
		if _, err := Handle(dir, ap, os.Geteuid()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(ap.tags) != 0 || ap.n() != 0 {
			t.Errorf("%s: acted on it", name)
		}
	}
}

// A service that is newer than its helper gets an answer to an operation the helper does not know, and does not wait until its patience is at an end. Nothing is
// done, and a request that is not honest gets no answer as before.
func TestAnOperationThatIsNotKnownIsAnswered(t *testing.T) {
	id := strings.Repeat("a", 32)
	for body, answered := range map[string]bool{
		`{"id":"` + id + `","op":"reboot"}`:                          true,
		`{"id":"` + id + `","op":"reboot","tag":"x","config":{}}`:    true,
		`{"id":"` + id + `","op":"re\nboot"}`:                        false,
		`{"id":"` + id + `","op":"` + strings.Repeat("a", 65) + `"}`: false,
		`{"id":"x","op":"reboot"}`:                                   false,
		`{"id":"` + id + `","op":"reboot","surprise":1}`:             false,
		`{"id":"` + id + `","tag":"x"}`:                              false,
	} {
		dir := newSpool(t)
		if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ap := &confirmingApplier{}
		res, err := Handle(dir, ap, os.Geteuid())
		if (err == nil) != answered || res.OK || (res.ID == id) != answered || answered && !strings.Contains(res.Error, "reboot") {
			t.Errorf("%s: %+v %v", body, res, err)
		}
		if len(ap.tags) != 0 || ap.n() != 0 {
			t.Errorf("%s: acted on it", body)
		}
	}
	dir := newSpool(t)
	runHelper(t.Context(), t, dir, &fakeApplier{})
	c := &Client{Dir: dir, Timeout: time.Minute, Poll: 5 * time.Millisecond}
	start := time.Now()
	if err := c.send("something-new", cfg(5060)); err == nil || !strings.Contains(err.Error(), "something-new") || time.Since(start) > 30*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

type journalApplier struct {
	fakeApplier
	failed bool
}

func (j *journalApplier) TakeJournalRestartFailed() bool { f := j.failed; j.failed = false; return f }

// A journald that did not restart is not a failure of the apply, but the audit record of the service must say it: the answer carries it.
func TestAJournalRestartThatFailedComesBackWithTheAnswer(t *testing.T) {
	dir := newSpool(t)
	ap := &journalApplier{failed: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	if err := c.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if !c.TakeJournalRestartFailed() || c.TakeJournalRestartFailed() {
		t.Error("the failure must be reported once")
	}
	if err := c.Apply(cfg(5061)); err != nil || c.TakeJournalRestartFailed() {
		t.Errorf("an apply with no failure reports one: %v", err)
	}
}

type countingApplier struct {
	fakeApplier
	report *keepcalls.Report
}

func (c *countingApplier) TakeRestartReport() *keepcalls.Report {
	r := c.report
	c.report = nil
	return r
}

func TestWhatARestartDidToTheCallsComesBackWithTheAnswer(t *testing.T) {
	dir := newSpool(t)
	want := keepcalls.Report{Kept: 40, Cut: 2, CutUrgent: 1, WaitedSeconds: 60}
	runHelper(t.Context(), t, dir, &countingApplier{report: &want})
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	if err := c.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if got := c.TakeRestartReport(); got == nil || *got != want || c.TakeRestartReport() != nil {
		t.Errorf("%+v", got)
	}
	if err := c.Apply(cfg(5061)); err != nil || c.TakeRestartReport() != nil {
		t.Errorf("an apply without a restart reports one: %v", err)
	}
}

type reloadingApplier struct {
	fakeApplier
	reloads atomic.Int32
}

func (r *reloadingApplier) Reapply(config.Config) error { r.reloads.Add(1); return nil }

func TestALoadOfTheProfileIsNeverMadeAnApply(t *testing.T) {
	dir := newSpool(t)
	ap := &reloadingApplier{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: time.Minute, Poll: 2 * time.Millisecond}
	if err := c.Reapply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if ap.reloads.Load() != 1 || ap.n() != 0 {
		t.Errorf("%d loads, %d applies", ap.reloads.Load(), ap.n())
	}

	dir = newSpool(t) // a helper that cannot do it
	plain := &fakeApplier{}
	runHelper(ctx, t, dir, plain)
	c.Dir = dir
	if err := c.Reapply(cfg(5060)); err == nil || !strings.Contains(err.Error(), "without a restart") || plain.n() != 0 {
		t.Errorf("%v, %d applies", err, plain.n())
	}
}

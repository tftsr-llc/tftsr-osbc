// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
)

// The journal shipper (internal/logfwd) sends its own log requests through the same client: the same TLS rules, the same token.
func TestSendLogsPostsACallersRequestToTheLogsPath(t *testing.T) {
	s := &otlpSrv{}
	srv := httptest.NewTLSServer(s)
	defer srv.Close()
	dir := t.TempDir()
	o, err := NewOTLP(OTLPConfig{URL: srv.URL + "/otlp", CAFile: writePEM(t, dir, "ca.pem", srv), BearerFile: writeFile(t, dir, "tok", "otlp-tok\n")})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.SendLogs(context.Background(), []byte(`{"resourceLogs":[]}`)); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if s.paths[0] != "/otlp/v1/logs" || s.auth[0] != "Bearer otlp-tok" || s.ctype[0] != "application/json" || string(s.body[0]) != `{"resourceLogs":[]}` {
		t.Errorf("%v %v %v %s", s.paths, s.auth, s.ctype, s.body[0])
	}
	s.code = 400
	s.mu.Unlock()
	err = o.SendLogs(context.Background(), []byte(`{}`))
	var rej *Rejected
	if !errors.As(err, &rej) {
		t.Errorf("a 400 is a Rejected, got %v", err)
	}
}

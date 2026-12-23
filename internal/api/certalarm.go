// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/mgmtcert"
)

// webCertIDs are the alarms about the end of the certificate this service serves. They are not the tls.cert.expiring and tls.cert.expired of the signalling
// certificates: those follow the status of osbc-sigstatus, which would end an alarm it knows nothing of.
var webCertIDs = []string{"tls.cert.web.expiring", "tls.cert.web.expired"}

// webCertConditions says whether the certificate the service serves ends within the time the signalling certificates have, or has ended. Of the others it sends only
// the end is said, and never as critical: a client that finds another way to an authority it trusts does not mind an ended one, and a root is not looked at. It is
// one alarm: the certificate of the node when that has ended, else the one that ends first.
func webCertConditions(c tls.Certificate, now time.Time) []alarm.Condition {
	const cure = ": replace the file and restart osbc-api, which reads it only when it starts"
	var first *x509.Certificate
	chain := false // first is not the node's own
	for i, der := range c.Certificate {
		x, err := x509.ParseCertificate(der)
		if err != nil || i > 0 && mgmtcert.IsRoot(x) { // the service does not start with a certificate of its own that cannot be read
			continue
		}
		if i == 0 && !x.NotAfter.After(now) {
			return []alarm.Condition{{ID: "tls.cert.web.expired", Detail: fmt.Sprintf("the certificate %s that the web interface and the API serve ended %s%s", certName(x), day(x.NotAfter), cure)}}
		}
		if first == nil || x.NotAfter.Before(first.NotAfter) {
			first, chain = x, i > 0
		}
	}
	if first == nil || first.NotAfter.Sub(now) > certWarnBefore {
		return nil
	}
	left := first.NotAfter.Sub(now)
	when := fmt.Sprintf("ends %s (%d days)", day(first.NotAfter), int(left.Hours()/24))
	if left <= 0 {
		when = "ended " + day(first.NotAfter)
	}
	what := "the certificate " + certName(first) + " that the web interface and the API serve"
	if chain {
		what = "the certificate " + certName(first) + " that the web interface and the API send with their own"
		when += ": clients may refuse the connection"
	}
	return []alarm.Condition{{ID: "tls.cert.web.expiring", Detail: what + " " + when + cure}}
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

func certName(c *x509.Certificate) string {
	if c.Subject.CommonName == "" {
		return "with the serial number " + c.SerialNumber.Text(16)
	}
	return fmt.Sprintf("%.64q", c.Subject.CommonName)
}

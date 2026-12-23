// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// webCertIDs are the alarms about the end of the certificate this service serves. They are not the tls.cert.expiring and tls.cert.expired of the signalling
// certificates: those follow the status of osbc-sigstatus, which would end an alarm it knows nothing of.
var webCertIDs = []string{"tls.cert.web.expiring", "tls.cert.web.expired"}

// webCertConditions says whether the certificate the service serves (with the chain it sends: clients refuse one with an ended intermediate just the same) ends
// within the time the signalling certificates have, or has ended. It is one alarm, about the one that ends first.
func webCertConditions(c tls.Certificate, now time.Time) []alarm.Condition {
	var first *x509.Certificate
	for _, der := range c.Certificate {
		x, err := x509.ParseCertificate(der)
		if err != nil { // only one of the chain: the service does not start with a certificate of its own that cannot be read
			continue
		}
		if first == nil || x.NotAfter.Before(first.NotAfter) {
			first = x
		}
	}
	if first == nil {
		return nil
	}
	name := first.Subject.CommonName
	if name == "" {
		name = "serial " + first.SerialNumber.Text(16)
	}
	what := fmt.Sprintf("the certificate %.64q that the web interface and the API serve", name)
	end := first.NotAfter.UTC().Format("2006-01-02")
	const cure = ": replace the file and restart osbc-api, which reads it only when it starts"
	switch left := first.NotAfter.Sub(now); {
	case left <= 0:
		return []alarm.Condition{{ID: "tls.cert.web.expired", Detail: what + " ended " + end + cure}}
	case left <= certWarnBefore:
		return []alarm.Condition{{ID: "tls.cert.web.expiring", Detail: fmt.Sprintf("%s ends %s (%d days)%s", what, end, int(left.Hours()/24), cure)}}
	}
	return nil
}

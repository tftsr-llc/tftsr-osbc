// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"net/http"
	"slices"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

// MIBInfo is one SNMP MIB module that can be downloaded. Registered is false while the enterprise number is the one reserved for documentation (a build that is not a
// release): the OIDs change when the product has its own.
type MIBInfo struct {
	Name       string `json:"name"`
	File       string `json:"file"`
	Title      string `json:"title"`
	Enterprise string `json:"enterprise"`
	Registered bool   `json:"registered"`
}

// MIBsResponse lists the modules.
type MIBsResponse struct {
	MIBs []MIBInfo `json:"mibs"`
}

func (s *Server) mibRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/mibs", OperationID: "mibs.list", Summary: "The SNMP MIB modules of this SBC, for a monitoring system",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: MIBsResponse{}, Handler: s.mibList},
		{Method: http.MethodGet, Path: "/v1/mibs/{name}", OperationID: "mibs.get", Summary: "One MIB module as text, with the enterprise number this SBC uses (query: channel, the name of an SNMPv3 alarm channel: the root that channel sends under)",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: Text{}, Handler: s.mibGet},
	}
}

func (s *Server) mibList(*Call) (any, error) {
	out := MIBsResponse{}
	for _, m := range mib.Modules() {
		out.MIBs = append(out.MIBs, MIBInfo{Name: m.Name, File: m.File(), Title: m.Title, Enterprise: pen.OID, Registered: pen.Registered()})
	}
	return out, nil
}

func (s *Server) mibGet(c *Call) (any, error) {
	name := c.R.PathValue("name")
	enterprise := ""
	for k, v := range c.R.URL.Query() {
		if k != "channel" || len(v) != 1 {
			return nil, errf(http.StatusBadRequest, "invalid", "the query takes channel, once")
		}
		cf, err := s.readChannels()
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(cf.Channels, func(ch alarm.ChannelConfig) bool { return ch.Name == v[0] && ch.Type == "snmpv3" })
		if i < 0 {
			return nil, errf(http.StatusNotFound, "not_found", "there is no SNMPv3 channel of that name")
		}
		if name == mib.Alarm { // the other modules are of the agent, which has one root
			enterprise = cf.Channels[i].Enterprise
		}
	}
	text, err := mib.Text(name, enterprise)
	switch {
	case errors.Is(err, mib.ErrUnknown):
		return nil, errf(http.StatusNotFound, "not_found", "there is no such module")
	case err != nil:
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "the enterprise of the channel is not below %s, so no module can be made for it", pen.Arc)
	}
	return Text{ContentType: "text/plain; charset=utf-8", Filename: name + ".txt", Body: []byte(text)}, nil
}

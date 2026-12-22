// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/dashboards"
)

// DashboardView is one prebuilt dashboard in the list.
type DashboardView struct {
	UID         string   `json:"uid"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

// DashboardsResponse lists the prebuilt Grafana dashboards, and the Grafana of the configuration when there is one.
type DashboardsResponse struct {
	// GrafanaURL is the address of the Grafana that shows them (monitoring.grafana_url of the running configuration, in its canonical form); absent when
	// none is configured.
	GrafanaURL string          `json:"grafana_url,omitempty"`
	Dashboards []DashboardView `json:"dashboards"`
}

func (s *Server) dashboardRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/dashboards", OperationID: "dashboards.list", Summary: "The prebuilt Grafana dashboards of the SBC, and the address of the configured Grafana; the same permission as the status",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: DashboardsResponse{}, Handler: s.dashboardsList},
		{Method: http.MethodGet, Path: "/v1/dashboards/{uid}", OperationID: "dashboards.get", Summary: "One prebuilt dashboard as the JSON file to import into Grafana (the uid may be written with .json after it); the same permission as the status",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: Text{ContentType: "application/json"}, Handler: s.dashboardGet},
	}
}

func (s *Server) dashboardsList(*Call) (any, error) {
	list, err := dashboards.List()
	if err != nil {
		return nil, errf(http.StatusInternalServerError, "internal", "the dashboards built into this program cannot be read")
	}
	out := DashboardsResponse{Dashboards: make([]DashboardView, 0, len(list))}
	for _, d := range list {
		out.Dashboards = append(out.Dashboards, DashboardView{UID: d.UID, Title: d.Title, Description: d.Description, Tags: d.Tags})
	}
	if s.deps.GrafanaURL != nil {
		// the configuration was checked when it was stored; it is checked again, so that what is given on is always a plain address
		if base, _, err := config.ParseGrafanaURL(s.deps.GrafanaURL()); err == nil {
			out.GrafanaURL = base
		}
	}
	return out, nil
}

func (s *Server) dashboardGet(c *Call) (any, error) {
	uid := strings.TrimSuffix(c.R.PathValue("uid"), ".json")
	raw, ok := dashboards.Get(uid)
	if !ok {
		return nil, errf(http.StatusNotFound, "not_found", "there is no such dashboard")
	}
	return Text{ContentType: "application/json", Filename: uid + ".json", Body: raw}, nil
}

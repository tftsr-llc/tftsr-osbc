// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var pathParam = regexp.MustCompile(`\{([a-z_]+)\}`)

// openAPI builds the OpenAPI 3.1 document from the route table: nothing in it is written by hand, so a route and its description cannot
// drift apart. Every struct's schema refuses unknown properties, as the request decoder does.
func openAPI(routes []Route, version, sourceURL string) ([]byte, error) {
	comps := map[string]any{}
	errRef, err := schemaOf(ErrorBody{}, comps)
	if err != nil {
		return nil, err
	}
	paths := map[string]map[string]any{}
	for _, rt := range routes {
		op := map[string]any{"operationId": rt.OperationID, "summary": rt.Summary}
		if rt.Auth == AuthNone {
			op["security"] = []any{}
		} else {
			op["security"] = []any{map[string]any{"bearerAuth": []any{}}}
		}
		if rt.Permission != "" {
			op["x-permission"] = string(rt.Permission)
		}
		if rt.Audited {
			op["x-audited"] = true
		}
		var params []any
		for _, m := range pathParam.FindAllStringSubmatch(rt.Path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		responses := map[string]any{}
		ok := rt.Status
		if ok == 0 {
			ok = http.StatusOK
		}
		success := map[string]any{"description": "Success"}
		if txt, text := rt.Response.(Text); text {
			media := "text/plain"
			if txt.ContentType != "" {
				media = txt.ContentType
			}
			success["content"] = map[string]any{media: map[string]any{"schema": map[string]any{"type": "string"}}}
		} else if st, file := rt.Response.(Stream); file {
			success["content"] = map[string]any{st.ContentType: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}
		} else if rt.Response != nil {
			respSchema, err := schemaOf(rt.Response, comps)
			if err != nil {
				return nil, err
			}
			success["content"] = map[string]any{"application/json": map[string]any{"schema": respSchema}}
		} else if rt.OperationID != "openapi" && rt.Status == 0 {
			ok = http.StatusNoContent
			success["description"] = "Success, no content"
		}
		if rt.OperationID == "openapi" {
			success["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}
		}
		if rt.Request != nil {
			reqSchema, err := schemaOf(rt.Request, comps)
			if err != nil {
				return nil, err
			}
			op["requestBody"] = map[string]any{"required": !rt.NoBody, "content": map[string]any{"application/json": map[string]any{"schema": reqSchema}}}
		}
		responses[strconv.Itoa(ok)] = success
		errs := []int{http.StatusForbidden}
		if rt.Auth != AuthNone {
			errs = append(errs, http.StatusUnauthorized)
		}
		if rt.Request != nil {
			errs = append(errs, http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType)
		}
		if strings.Contains(rt.Path, "{") {
			errs = append(errs, http.StatusNotFound)
		}
		if rt.Method != http.MethodGet {
			errs = append(errs, http.StatusServiceUnavailable)
			if limitedWrite(rt) {
				errs = append(errs, http.StatusTooManyRequests)
			}
		}
		for _, code := range errs {
			responses[strconv.Itoa(code)] = map[string]any{"description": http.StatusText(code),
				"content": map[string]any{"application/json": map[string]any{"schema": errRef}}}
		}
		op["responses"] = responses
		if paths[rt.Path] == nil {
			paths[rt.Path] = map[string]any{}
		}
		paths[rt.Path][strings.ToLower(rt.Method)] = op
	}
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	doc := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "OSBC management API", "version": version, "license": map[string]any{"name": "AGPL-3.0-only", "identifier": "AGPL-3.0-only"}},
		// AGPL-3.0-only section 13: the offer reaches everybody who can read the document, which needs no login
		"externalDocs": map[string]any{"description": "Source code of this build (AGPL-3.0-only, section 13)", "url": sourceURL},
		"paths":        paths,
		"components": map[string]any{
			"schemas":         comps,
			"securitySchemes": map[string]any{"bearerAuth": map[string]any{"type": "http", "scheme": "bearer"}},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

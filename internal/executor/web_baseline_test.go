package executor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"scanner-platform/internal/taskflow"
)

func TestFilterSoft404FindingsSPA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/actuator/env":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"activeProfiles":["prod"],"propertySources":[{"name":"env"}]}`))
		default:
			// Simulate an SPA or custom 200 error page that echoes the path.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>App</title></head><body><div id="root">Page not found for ` + r.URL.Path + `</div><script src="/static/app.js"></script></body></html>`))
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	target := u.Host

	in := []taskflow.Detection{
		{Engine: "nuclei", TemplateID: "root-banner", Target: target, MatchedPath: "/", Title: "Root check", Severity: "LOW"},
		{Engine: "nuclei", TemplateID: "fake-admin", Target: target, MatchedPath: "/admin/login", Title: "False positive admin", Severity: "MEDIUM"},
		{Engine: "nuclei", TemplateID: "real-actuator", Target: target, MatchedPath: "/actuator/env", Title: "Real actuator", Severity: "HIGH"},
	}

	got := filterSoft404Findings(context.Background(), "http", []string{target}, in, 50, 5)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings after soft-404 filtering, got %d: %+v", len(got), got)
	}
	if got[0].TemplateID != "root-banner" || got[1].TemplateID != "real-actuator" {
		t.Fatalf("unexpected remaining findings: %+v", got)
	}
}

func TestFilterSoft404FindingsNormal404KeepsAll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/secret" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("exposed"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	target := u.Host
	in := []taskflow.Detection{
		{Engine: "nuclei", TemplateID: "secret-check", Target: target, MatchedPath: "/secret", Title: "Secret", Severity: "HIGH"},
	}
	got := filterSoft404Findings(context.Background(), "http", []string{target}, in, 50, 5)
	if len(got) != 1 || got[0].TemplateID != "secret-check" {
		t.Fatalf("normal 404 site must keep all findings, got %+v", got)
	}
}

func TestFilterSoft404FindingsFailSafeOnUnreachableTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	u, _ := url.Parse(srv.URL)
	target := u.Host
	srv.Close() // Force connection refused.

	in := []taskflow.Detection{
		{Engine: "nuclei", TemplateID: "check-1", Target: target, MatchedPath: "/debug", Title: "Debug", Severity: "MEDIUM"},
	}
	got := filterSoft404Findings(context.Background(), "http", []string{target}, in, 50, 2)
	if len(got) != 1 {
		t.Fatalf("probe failure must fail-safe and retain findings, got %d", len(got))
	}
}

func TestIsSoft404ResponseCases(t *testing.T) {
	htmlHeader := http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}
	jsonHeader := http.Header{"Content-Type": []string{"application/json"}}
	base := capturedResponse{
		Status:  200,
		Headers: htmlHeader,
		Body:    []byte("<html><body><h1>Not Found</h1><p>The path " + soft404ProbePath + " does not exist on this portal.</p><p>Request ID: 111111</p></body></html>"),
	}
	cases := []struct {
		name      string
		candidate capturedResponse
		path      string
		want      bool
	}{
		{
			name: "same template with different path echo and minor dynamic token",
			candidate: capturedResponse{
				Status:  200,
				Headers: htmlHeader,
				Body:    []byte("<html><body><h1>Not Found</h1><p>The path /admin/config does not exist on this portal.</p><p>Request ID: 222222</p></body></html>"),
			},
			path: "/admin/config",
			want: true,
		},
		{
			name: "different status code",
			candidate: capturedResponse{
				Status:  403,
				Headers: htmlHeader,
				Body:    base.Body,
			},
			path: "/admin",
			want: false,
		},
		{
			name: "different media type",
			candidate: capturedResponse{
				Status:  200,
				Headers: jsonHeader,
				Body:    []byte(`{"status":"ok","items":[]}`),
			},
			path: "/api/v1/info",
			want: false,
		},
		{
			name: "substantially different HTML body",
			candidate: capturedResponse{
				Status:  200,
				Headers: htmlHeader,
				Body:    []byte("<html><body>" + strings.Repeat("<div>real dashboard metric entry</div>", 20) + "</body></html>"),
			},
			path: "/metrics",
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSoft404Response(base, soft404ProbePath, tc.candidate, tc.path); got != tc.want {
				t.Fatalf("isSoft404Response()=%t, want %t", got, tc.want)
			}
		})
	}
}

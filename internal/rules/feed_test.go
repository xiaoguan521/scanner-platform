package rules

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckFeedAutoFetchesAndActivatesAndDetectsUpToDate(t *testing.T) {
	ctx := context.Background()
	manager, key := verifiedFixture(t)
	zip1 := packageZIP(t, key, "20261202.01", "nuclei/templates/a.yaml", false)
	zip2 := packageZIP(t, key, "20261202.02", "nuclei/templates/b.yaml", false)

	var currentFeed FeedIndex
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			_ = json.NewEncoder(w).Encode(currentFeed)
		case "/v1.zip":
			_, _ = w.Write(zip1)
		case "/v2.zip":
			_, _ = w.Write(zip2)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	manager.Client = srv.Client()

	currentFeed = FeedIndex{
		Latest: &FeedEntry{Version: "20261202.02", URL: srv.URL + "/v2.zip", SHA256: hashBytes(zip2)},
	}
	bundle, msg, err := manager.CheckFeed(ctx, srv.URL+"/index.json", true)
	if err != nil {
		t.Fatalf("CheckFeed(v2) error = %v", err)
	}
	if bundle.Version != "20261202.02" || !bundle.IsCurrent || !strings.Contains(msg, "已自动下载、验签并激活") {
		t.Fatalf("unexpected CheckFeed result: bundle=%+v msg=%q", bundle, msg)
	}

	// Second check for the same version reports up-to-date without re-downloading.
	bundle, msg, err = manager.CheckFeed(ctx, srv.URL+"/index.json", true)
	if err != nil {
		t.Fatalf("CheckFeed(up-to-date) error = %v", err)
	}
	if bundle.Version != "20261202.02" || !strings.Contains(msg, "当前已是最新") {
		t.Fatalf("expected up-to-date message, got bundle=%+v msg=%q", bundle, msg)
	}

	// Older version advertised by feed must be rejected by anti-rollback.
	currentFeed = FeedIndex{Version: "20261202.01", URL: srv.URL + "/v1.zip", SHA256: hashBytes(zip1)}
	if _, _, err := manager.CheckFeed(ctx, srv.URL+"/index.json", true); err == nil || !strings.Contains(err.Error(), "防回滚") {
		t.Fatalf("expected anti-rollback error, got %v", err)
	}
}

func TestValidateUpdatePolicyRejectsUnsafeValues(t *testing.T) {
	if _, err := ValidateUpdatePolicy(UpdatePolicy{Enabled: true, IntervalHours: 24}); err == nil {
		t.Fatal("enabled without feedUrl should be rejected")
	}
	if _, err := ValidateUpdatePolicy(UpdatePolicy{Enabled: true, FeedURL: "http://rules.example.com/index.json", IntervalHours: 24}); err == nil {
		t.Fatal("non-HTTPS feedUrl should be rejected")
	}
	if _, err := ValidateUpdatePolicy(UpdatePolicy{Enabled: true, FeedURL: "https://rules.example.com/index.json?token=abc", IntervalHours: 24}); err == nil {
		t.Fatal("query string in feedUrl should be rejected")
	}
	if _, err := ValidateUpdatePolicy(UpdatePolicy{Enabled: false, IntervalHours: 999}); err == nil {
		t.Fatal("interval > 720h should be rejected")
	}
	got, err := ValidateUpdatePolicy(UpdatePolicy{Enabled: true, FeedURL: "https://rules.example.com/index.json", IntervalHours: 12, AutoActivate: true})
	if err != nil || got.IntervalHours != 12 || got.LastStatus != "IDLE" {
		t.Fatalf("unexpected valid policy: %+v %v", got, err)
	}
}

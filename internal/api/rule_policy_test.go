package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"scanner-platform/internal/account"
	"scanner-platform/internal/assets"
	"scanner-platform/internal/repo"
	"scanner-platform/internal/rules"
)

func TestRuleUpdatePolicyEndpointsAndPermissions(t *testing.T) {
	ctx := context.Background()
	accounts, err := account.New(filepath.Join(t.TempDir(), "accounts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	adminPassword := "StrongAdminPass123!"
	if err := accounts.InitAdmin(ctx, "ruleadmin", adminPassword); err != nil {
		t.Fatal(err)
	}
	admin, adminToken, err := accounts.Authenticate(ctx, "ruleadmin", adminPassword)
	if err != nil {
		t.Fatal(err)
	}
	secPassword := "StrongEngineerPass1!"
	if _, err := accounts.Create(ctx, admin, "rulesec", secPassword, "security_engineer"); err != nil {
		t.Fatal(err)
	}
	_, secToken, err := accounts.Authenticate(ctx, "rulesec", secPassword)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := assets.New(accounts.SQLDB())
	if err != nil {
		t.Fatal(err)
	}
	store, err := repo.NewRuntime(accounts.SQLDB())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	handler := NewRuntimeHandler(store, NewDevelopmentHandler(accounts, registry), "", accounts)
	send := func(method, path, body, token string, mutation bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if mutation {
			r.Header.Set("X-Requested-With", "XMLHttpRequest")
		}
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, r)
		return out
	}

	// Default policy is readable by authenticated users.
	if rec := send(http.MethodGet, "/api/v1/rule-update-policy", "", secToken, false); rec.Code != http.StatusOK {
		t.Fatalf("GET policy status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Non-admin cannot modify rule auto-update policy.
	payload, _ := json.Marshal(rules.UpdatePolicy{Enabled: true, FeedURL: "https://rules.example.com/index.json", IntervalHours: 12, AutoActivate: true})
	if rec := send(http.MethodPut, "/api/v1/rule-update-policy", string(payload), secToken, true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin PUT policy, got %d", rec.Code)
	}

	// Admin saves valid policy.
	if rec := send(http.MethodPut, "/api/v1/rule-update-policy", string(payload), adminToken, true); rec.Code != http.StatusOK {
		t.Fatalf("admin PUT policy status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Security engineer can trigger an immediate check once feedUrl is set.
	rec := send(http.MethodPost, "/api/v1/rule-update-policy/check", `{}`, secToken, true)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST check status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Job    rules.Job          `json:"job"`
		Policy rules.UpdatePolicy `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Job.Kind != "CHECK_FEED" || resp.Policy.LastStatus != "QUEUED" {
		t.Fatalf("unexpected check response: %+v", resp)
	}
}

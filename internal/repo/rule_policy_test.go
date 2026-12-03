package repo

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"scanner-platform/internal/rules"
)

func TestRuleUpdatePolicyScheduleAndReportLifecycle(t *testing.T) {
	ctx := context.Background()
	store, err := OpenRuntime(filepath.Join(t.TempDir(), "runtime.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Default policy must be disabled and safe for offline environments.
	def, err := store.GetRuleUpdatePolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if def.Enabled || def.LastStatus != "IDLE" || def.IntervalHours != 24 {
		t.Fatalf("unexpected default policy: %+v", def)
	}

	// Trigger without feedUrl fails closed.
	if _, _, err := store.TriggerRuleAutoUpdate(ctx, "admin"); !errors.Is(err, ErrInvalidTask) {
		t.Fatalf("expected ErrInvalidTask without feedUrl, got %v", err)
	}

	// Save invalid policy fails closed.
	if _, err := store.SaveRuleUpdatePolicy(ctx, rules.UpdatePolicy{Enabled: true, IntervalHours: 12}, "admin"); !errors.Is(err, ErrInvalidTask) {
		t.Fatalf("expected ErrInvalidTask for missing feedUrl, got %v", err)
	}

	// Save valid enabled policy.
	saved, err := store.SaveRuleUpdatePolicy(ctx, rules.UpdatePolicy{
		Enabled:       true,
		FeedURL:       "https://rules.example.com/index.json",
		IntervalHours: 12,
		AutoActivate:  true,
	}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !saved.Enabled || saved.NextCheckAt == "" || saved.IntervalHours != 12 {
		t.Fatalf("unexpected saved policy: %+v", saved)
	}

	// Tick before due time should not queue a job.
	now := time.Now().UTC()
	if err := store.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	jobs, err := store.ListRuleJobs(ctx)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("expected 0 jobs before due time, got %+v %v", jobs, err)
	}

	// Tick after due time (reset throttle window) queues a CHECK_FEED job.
	store.ruleCheckMu.Lock()
	store.nextRuleCheck = time.Time{}
	store.ruleCheckMu.Unlock()
	if err := store.Tick(ctx, now.Add(13*time.Hour)); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimRuleJob(ctx, "updater-local")
	if err != nil || claimed == nil || claimed.Kind != "CHECK_FEED" || !claimed.AutoActivate {
		t.Fatalf("expected claimed CHECK_FEED job, got %+v %v", claimed, err)
	}

	// Duplicate manual trigger while CHECK_FEED is active returns conflict.
	if _, _, err := store.TriggerRuleAutoUpdate(ctx, "admin"); !errors.Is(err, ErrTaskConflict) {
		t.Fatalf("expected ErrTaskConflict while CHECK_FEED is active, got %v", err)
	}

	// Reporting completion updates policy status, version, and nextCheckAt.
	if err := store.ReportRuleJob(ctx, rules.Report{
		JobID:   claimed.ID,
		NodeID:  "updater-local",
		Status:  "COMPLETED",
		Version: "20261202.01",
		Message: "已自动下载、验签并激活规则版本 20261202.01",
	}); err != nil {
		t.Fatal(err)
	}
	after, err := store.GetRuleUpdatePolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.LastStatus != "UPDATED" || after.LastVersion != "20261202.01" || after.LastError != "" || after.LastJobID != claimed.ID {
		t.Fatalf("unexpected policy after completion: %+v", after)
	}

	// Manual trigger & failed report records FAILED and error message.
	manualJob, _, err := store.TriggerRuleAutoUpdate(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	claimed2, err := store.ClaimRuleJob(ctx, "updater-local")
	if err != nil || claimed2 == nil || claimed2.ID != manualJob.ID {
		t.Fatalf("expected manual CHECK_FEED job, got %+v %v", claimed2, err)
	}
	if err := store.ReportRuleJob(ctx, rules.Report{
		JobID:   manualJob.ID,
		NodeID:  "updater-local",
		Status:  "FAILED",
		Message: "规则更新源连接失败",
	}); err != nil {
		t.Fatal(err)
	}
	failed, err := store.GetRuleUpdatePolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if failed.LastStatus != "FAILED" || failed.LastError != "规则更新源连接失败" {
		t.Fatalf("unexpected policy after failure: %+v", failed)
	}
}

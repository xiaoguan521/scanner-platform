package repo

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"scanner-platform/internal/rules"
)

const ruleUpdatePolicyID = "rule-update-policy"

func decodeRuleUpdatePolicy(raw string, exists bool) (rules.UpdatePolicy, error) {
	policy := rules.DefaultUpdatePolicy()
	if !exists {
		return policy, nil
	}
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		return rules.DefaultUpdatePolicy(), fmt.Errorf("decode rule update policy: %w", err)
	}
	return rules.ValidateUpdatePolicy(policy)
}

func mergeSavedRuleUpdatePolicy(existing, input rules.UpdatePolicy, now time.Time) (rules.UpdatePolicy, error) {
	validated, err := rules.ValidateUpdatePolicy(input)
	if err != nil {
		return validated, fmt.Errorf("%w: %v", ErrInvalidTask, err)
	}
	// Preserve server-owned execution telemetry across policy configuration saves.
	validated.LastCheckedAt = existing.LastCheckedAt
	validated.LastStatus = existing.LastStatus
	validated.LastError = existing.LastError
	validated.LastVersion = existing.LastVersion
	validated.LastJobID = existing.LastJobID
	if validated.LastStatus == "" {
		validated.LastStatus = "IDLE"
	}
	if validated.Enabled {
		validated.NextCheckAt = nextRuleCheckAt(now, validated.IntervalHours)
	} else {
		validated.NextCheckAt = ""
	}
	return validated, nil
}

func nextRuleCheckAt(now time.Time, intervalHours int) string {
	if intervalHours < 1 {
		intervalHours = rules.DefaultCheckInterval
	}
	return now.UTC().Add(time.Duration(intervalHours) * time.Hour).Format(time.RFC3339Nano)
}

func applyRuleUpdateTrigger(policy rules.UpdatePolicy, jobID string, now time.Time) rules.UpdatePolicy {
	policy.LastJobID = jobID
	policy.LastStatus = "QUEUED"
	policy.LastError = ""
	policy.LastCheckedAt = now.UTC().Format(time.RFC3339Nano)
	if policy.Enabled {
		policy.NextCheckAt = nextRuleCheckAt(now, policy.IntervalHours)
	}
	return policy
}

func applyRuleUpdateReport(policy rules.UpdatePolicy, report rules.Report, now time.Time) rules.UpdatePolicy {
	policy.LastJobID = report.JobID
	policy.LastCheckedAt = now.UTC().Format(time.RFC3339Nano)
	if report.Version != "" {
		policy.LastVersion = report.Version
	}
	if report.Status == "FAILED" {
		policy.LastStatus = "FAILED"
		policy.LastError = report.Message
	} else if strings.Contains(report.Message, "当前已是最新") {
		policy.LastStatus = "UP_TO_DATE"
		policy.LastError = ""
	} else {
		policy.LastStatus = "UPDATED"
		policy.LastError = ""
	}
	if policy.Enabled {
		policy.NextCheckAt = nextRuleCheckAt(now, policy.IntervalHours)
	}
	return policy
}

func ruleUpdateDue(policy rules.UpdatePolicy, now time.Time) bool {
	if !policy.Enabled || strings.TrimSpace(policy.FeedURL) == "" {
		return false
	}
	if strings.TrimSpace(policy.NextCheckAt) == "" {
		return true
	}
	due, err := time.Parse(time.RFC3339Nano, policy.NextCheckAt)
	if err != nil {
		return true
	}
	return !due.After(now)
}

func readSQLiteRuleUpdatePolicy(ctx context.Context, q productQueryer) (rules.UpdatePolicy, error) {
	var raw string
	err := q.QueryRowContext(ctx, "SELECT data FROM product_settings WHERE id=?", ruleUpdatePolicyID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return decodeRuleUpdatePolicy("", false)
	}
	if err != nil {
		return rules.DefaultUpdatePolicy(), err
	}
	return decodeRuleUpdatePolicy(raw, true)
}

func writeSQLiteRuleUpdatePolicyTx(ctx context.Context, tx *sql.Tx, policy rules.UpdatePolicy) error {
	data, err := json.Marshal(policy)
	if err != nil {
		return fmt.Errorf("encode rule update policy: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO product_settings(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data`, ruleUpdatePolicyID, string(data))
	return err
}

func (s *RuntimeStore) GetRuleUpdatePolicy(ctx context.Context) (rules.UpdatePolicy, error) {
	return readSQLiteRuleUpdatePolicy(ctx, s.db)
}

func (s *RuntimeStore) SaveRuleUpdatePolicy(ctx context.Context, input rules.UpdatePolicy, actor string) (rules.UpdatePolicy, error) {
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return rules.UpdatePolicy{}, err
	}
	defer tx.Rollback()
	existing, err := readSQLiteRuleUpdatePolicy(ctx, tx)
	if err != nil {
		return rules.UpdatePolicy{}, err
	}
	merged, err := mergeSavedRuleUpdatePolicy(existing, input, now)
	if err != nil {
		return rules.UpdatePolicy{}, err
	}
	if err := writeSQLiteRuleUpdatePolicyTx(ctx, tx, merged); err != nil {
		return rules.UpdatePolicy{}, err
	}
	if err := logLocal(ctx, tx, actor, "update_rule_auto_policy", "settings", ruleUpdatePolicyID, merged.FeedURL); err != nil {
		return rules.UpdatePolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return rules.UpdatePolicy{}, err
	}
	return merged, nil
}

func (s *RuntimeStore) TriggerRuleAutoUpdate(ctx context.Context, actor string) (rules.Job, rules.UpdatePolicy, error) {
	return s.queueFeedCheck(ctx, actor, time.Now().UTC(), false)
}

func (s *RuntimeStore) queueFeedCheck(ctx context.Context, actor string, now time.Time, scheduled bool) (rules.Job, rules.UpdatePolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return rules.Job{}, rules.UpdatePolicy{}, err
	}
	defer tx.Rollback()
	policy, err := readSQLiteRuleUpdatePolicy(ctx, tx)
	if err != nil {
		return rules.Job{}, rules.UpdatePolicy{}, err
	}
	if strings.TrimSpace(policy.FeedURL) == "" {
		return rules.Job{}, policy, fmt.Errorf("%w: 请先配置 HTTPS 规则更新源", ErrInvalidTask)
	}
	if scheduled && !ruleUpdateDue(policy, now) {
		return rules.Job{}, policy, nil
	}
	var activeFeed int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM rule_jobs WHERE status IN ('PENDING','RUNNING') AND json_extract(data,'$.kind')='CHECK_FEED'").Scan(&activeFeed); err != nil {
		return rules.Job{}, policy, err
	}
	if activeFeed > 0 {
		if scheduled {
			return rules.Job{}, policy, nil
		}
		return rules.Job{}, policy, ErrTaskConflict
	}
	var pending int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM rule_jobs WHERE status IN ('PENDING','RUNNING')").Scan(&pending); err != nil {
		return rules.Job{}, policy, err
	}
	if pending >= 10 {
		return rules.Job{}, policy, ErrTaskConflict
	}
	job := rules.Job{
		ID:           "rules-" + randomLocalID(),
		Kind:         "CHECK_FEED",
		Status:       "PENDING",
		URL:          policy.FeedURL,
		AutoActivate: policy.AutoActivate,
		CreatedAt:    now.UTC().Format(time.RFC3339Nano),
	}
	data, _ := json.Marshal(job)
	if _, err := tx.ExecContext(ctx, "INSERT INTO rule_jobs(id,status,data,bundle,created_at) VALUES(?,?,?,?,?)", job.ID, job.Status, string(data), nil, job.CreatedAt); err != nil {
		return rules.Job{}, policy, err
	}
	updatedPolicy := applyRuleUpdateTrigger(policy, job.ID, now)
	if err := writeSQLiteRuleUpdatePolicyTx(ctx, tx, updatedPolicy); err != nil {
		return rules.Job{}, policy, err
	}
	action := "trigger_rule_auto_update"
	if scheduled {
		action = "schedule_rule_auto_update"
	}
	if err := logLocal(ctx, tx, actor, action, "rule_job", job.ID, policy.FeedURL); err != nil {
		return rules.Job{}, policy, err
	}
	if err := tx.Commit(); err != nil {
		return rules.Job{}, policy, err
	}
	return job, updatedPolicy, nil
}

func (s *RuntimeStore) tickRuleAutoUpdate(ctx context.Context, now time.Time) error {
	s.ruleCheckMu.Lock()
	if now.Before(s.nextRuleCheck) {
		s.ruleCheckMu.Unlock()
		return nil
	}
	s.nextRuleCheck = now.Add(30 * time.Second)
	s.ruleCheckMu.Unlock()

	policy, err := readSQLiteRuleUpdatePolicy(ctx, s.db)
	if err != nil || !ruleUpdateDue(policy, now) {
		return err
	}
	_, _, err = s.queueFeedCheck(ctx, "system-scheduler", now, true)
	if errors.Is(err, ErrTaskConflict) {
		return nil
	}
	return err
}

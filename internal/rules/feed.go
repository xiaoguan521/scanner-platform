package rules

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"scanner-platform/internal/versionmgr"
)

const (
	MaxFeedBytes         = 1 << 20
	DefaultCheckInterval = 24
	MaxCheckInterval     = 720
)

// UpdatePolicy defines the Server-persisted automatic rule update schedule.
// Enabled is false by default so offline or air-gapped deployments never reach
// out automatically unless an administrator explicitly configures a feed URL.
type UpdatePolicy struct {
	Enabled       bool   `json:"enabled"`
	FeedURL       string `json:"feedUrl"`
	IntervalHours int    `json:"intervalHours"`
	AutoActivate  bool   `json:"autoActivate"`
	LastCheckedAt string `json:"lastCheckedAt,omitempty"`
	NextCheckAt   string `json:"nextCheckAt,omitempty"`
	LastStatus    string `json:"lastStatus,omitempty"`
	LastError     string `json:"lastError,omitempty"`
	LastVersion   string `json:"lastVersion,omitempty"`
	LastJobID     string `json:"lastJobId,omitempty"`
}

// FeedEntry describes one signed rule bundle release advertised by an HTTPS index.
type FeedEntry struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// FeedIndex supports either top-level {version,url,sha256} or {"latest":{...}}.
type FeedIndex struct {
	Version string     `json:"version,omitempty"`
	URL     string     `json:"url,omitempty"`
	SHA256  string     `json:"sha256,omitempty"`
	Latest  *FeedEntry `json:"latest,omitempty"`
}

func DefaultUpdatePolicy() UpdatePolicy {
	return UpdatePolicy{
		Enabled:       false,
		IntervalHours: DefaultCheckInterval,
		AutoActivate:  true,
		LastStatus:    "IDLE",
	}
}

func ValidateFeedURL(raw string) error {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(raw) > 2048 {
		return fmt.Errorf("规则更新源须为无凭据的 HTTPS JSON 索引地址")
	}
	return nil
}

func ValidateUpdatePolicy(in UpdatePolicy) (UpdatePolicy, error) {
	in.FeedURL = strings.TrimSpace(in.FeedURL)
	if in.IntervalHours == 0 {
		in.IntervalHours = DefaultCheckInterval
	}
	if in.IntervalHours < 1 || in.IntervalHours > MaxCheckInterval {
		return in, fmt.Errorf("规则自动更新间隔须在 1–%d 小时之间", MaxCheckInterval)
	}
	if in.FeedURL != "" {
		if err := ValidateFeedURL(in.FeedURL); err != nil {
			return in, err
		}
	}
	if in.Enabled && in.FeedURL == "" {
		return in, fmt.Errorf("启用自动更新前须填写规则更新源 URL")
	}
	if in.LastStatus == "" {
		in.LastStatus = "IDLE"
	}
	return in, nil
}

func DecodeFeedIndex(data []byte) (FeedEntry, error) {
	var idx FeedIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return FeedEntry{}, fmt.Errorf("规则索引 JSON 格式无效")
	}
	entry := FeedEntry{Version: idx.Version, URL: idx.URL, SHA256: idx.SHA256}
	if idx.Latest != nil {
		entry = *idx.Latest
	}
	entry.Version = strings.TrimSpace(entry.Version)
	entry.URL = strings.TrimSpace(entry.URL)
	entry.SHA256 = strings.TrimSpace(entry.SHA256)
	if !ValidateVersion(entry.Version) {
		return FeedEntry{}, fmt.Errorf("规则索引版本号无效")
	}
	if err := ValidateSource(entry.URL, entry.SHA256); err != nil {
		return FeedEntry{}, err
	}
	if decoded, err := hex.DecodeString(entry.SHA256); err != nil || len(decoded) != 32 {
		return FeedEntry{}, fmt.Errorf("规则索引 SHA-256 无效")
	}
	return entry, nil
}

// CheckFeed fetches the release index from an explicit credential-free HTTPS URL,
// enforces anti-rollback before downloading, verifies signature/hashes/engine
// compatibility via Fetch, and optionally activates the new bundle.
func (m *Manager) CheckFeed(ctx context.Context, feedURL string, autoActivate bool) (Bundle, string, error) {
	if err := m.requireTrust(); err != nil {
		return Bundle{}, "", err
	}
	if err := ValidateFeedURL(feedURL); err != nil {
		return Bundle{}, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(feedURL), nil)
	if err != nil {
		return Bundle{}, "", err
	}
	client := m.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &copyClient
	response, err := client.Do(req)
	if err != nil {
		return Bundle{}, "", fmt.Errorf("规则更新源连接失败")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Bundle{}, "", fmt.Errorf("规则更新源返回 HTTP %d", response.StatusCode)
	}
	body, err := readLimited(response.Body, MaxFeedBytes)
	if err != nil {
		return Bundle{}, "", fmt.Errorf("规则索引文件过大或读取失败")
	}
	entry, err := DecodeFeedIndex(body)
	if err != nil {
		return Bundle{}, "", err
	}
	if err := m.initialize(); err != nil {
		return Bundle{}, "", err
	}
	current, err := versionmgr.ReadLocalCurrent(ctx, m.Root)
	if err != nil && !errors.Is(err, versionmgr.ErrWaitingForRules) {
		return Bundle{}, "", err
	}
	if current == entry.Version {
		return Bundle{Version: current}, "当前已是最新规则版本 " + current, nil
	}
	if current != "" && older(entry.Version, current) {
		return Bundle{}, "", fmt.Errorf("规则源版本 %s 低于当前版本 %s，已按防回滚策略拒绝", entry.Version, current)
	}
	bundle, err := m.Fetch(ctx, entry.URL, entry.SHA256)
	if err != nil {
		return Bundle{}, "", err
	}
	if !autoActivate {
		return bundle, fmt.Sprintf("已自动下载并验签规则版本 %s（待手动激活）", bundle.Version), nil
	}
	if err := m.Activate(ctx, bundle.Version, false); err != nil {
		return bundle, "", err
	}
	bundle.IsCurrent = true
	return bundle, fmt.Sprintf("已自动下载、验签并激活规则版本 %s", bundle.Version), nil
}

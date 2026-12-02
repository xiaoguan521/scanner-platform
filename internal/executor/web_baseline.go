package executor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"scanner-platform/internal/taskflow"
)

const soft404ProbePath = "/__scanner_soft404_probe_7f3a9c2e__"

// filterSoft404Findings reduces false positives on non-root web paths when a
// target answers unknown paths with HTTP 2xx (common in SPAs and custom error
// pages). It issues at most one read-only probe per target that produced a
// non-root finding, plus one read-only verification GET per distinct matched
// non-root path on soft-404 targets, strictly within the target's explicit
// IP:port and HTTP request budget.
func filterSoft404Findings(ctx context.Context, scheme string, targets []string, findings []taskflow.Detection, rate, timeout int) []taskflow.Detection {
	if len(findings) == 0 || (scheme != "http" && scheme != "https") {
		return findings
	}
	nonRootTargets := map[string]bool{}
	for _, f := range findings {
		if isNonRootPath(f.MatchedPath) {
			nonRootTargets[f.Target] = true
		}
	}
	if len(nonRootTargets) == 0 {
		return findings
	}
	if rate < 1 || rate > 250 {
		rate = 5
	}
	if timeout < 1 || timeout > 60 {
		timeout = 10
	}
	allowed := make(map[string]bool, len(targets))
	for _, t := range targets {
		if canonical, err := numericTarget(t); err == nil {
			allowed[canonical] = true
		}
	}
	budget := &identificationBudget{remaining: len(nonRootTargets) + len(findings) + 4, interval: time.Second / time.Duration(rate)}
	transport := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			canonical, err := numericTarget(address)
			if err != nil || !allowed[canonical] || network != "tcp" {
				return nil, fmt.Errorf("soft-404 probe outside explicit endpoints")
			}
			if !budget.take(ctx) {
				return nil, fmt.Errorf("soft-404 probe budget exhausted")
			}
			return (&net.Dialer{Timeout: time.Duration(timeout) * time.Second}).DialContext(ctx, network, canonical)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       time.Duration(timeout) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	baselines := make(map[string]capturedResponse, len(nonRootTargets))
	for target := range nonRootTargets {
		if !allowed[target] {
			continue
		}
		resp, err := fetchSoft404Sample(ctx, client, scheme, target, soft404ProbePath)
		if err != nil {
			continue // Fail-safe: keep findings when baseline probe cannot complete.
		}
		// Only targets returning 2xx for a nonexistent path exhibit soft-404 behavior.
		if resp.Status >= 200 && resp.Status < 300 {
			baselines[target] = resp
		}
	}
	if len(baselines) == 0 {
		return findings
	}

	samples := map[string]capturedResponse{}
	out := make([]taskflow.Detection, 0, len(findings))
	for _, f := range findings {
		base, hasSoft404 := baselines[f.Target]
		if !hasSoft404 || !isNonRootPath(f.MatchedPath) {
			out = append(out, f)
			continue
		}
		key := f.Target + "\x00" + f.MatchedPath
		sample, ok := samples[key]
		if !ok {
			resp, err := fetchSoft404Sample(ctx, client, scheme, f.Target, f.MatchedPath)
			if err != nil {
				out = append(out, f) // Fail-safe: keep finding if verification GET fails.
				continue
			}
			sample = resp
			samples[key] = resp
		}
		if isSoft404Response(base, soft404ProbePath, sample, f.MatchedPath) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func isNonRootPath(path string) bool {
	trimmed := strings.TrimSpace(path)
	return trimmed != "" && trimmed != "/"
}

func fetchSoft404Sample(ctx context.Context, client *http.Client, scheme, target, path string) (capturedResponse, error) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return capturedResponse{}, fmt.Errorf("invalid relative path")
	}
	if _, err := numericTarget(target); err != nil {
		return capturedResponse{}, err
	}
	raw := scheme + "://" + target + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return capturedResponse{}, err
	}
	req.Header.Set("User-Agent", "scanner-platform/configuration")
	if err := takeHTTPRequest(ctx, target); err != nil {
		return capturedResponse{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return capturedResponse{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return capturedResponse{}, err
	}
	return capturedResponse{URL: raw, Status: resp.StatusCode, Headers: resp.Header, Body: body}, nil
}

// isSoft404Response compares a matched response against the target's nonexistent
// path baseline. Path echoes are stripped before comparison so dynamic error
// pages that print the requested URL still match the baseline.
func isSoft404Response(base capturedResponse, basePath string, candidate capturedResponse, candidatePath string) bool {
	if base.Status != candidate.Status {
		return false
	}
	baseNorm := normalizeBodyForDiff(string(base.Body), basePath)
	candNorm := normalizeBodyForDiff(string(candidate.Body), candidatePath)
	if baseNorm == candNorm {
		return true
	}
	baseCT := mediaType(base.Headers.Get("Content-Type"))
	candCT := mediaType(candidate.Headers.Get("Content-Type"))
	if baseCT != "" && candCT != "" && baseCT != candCT {
		return false
	}
	diff := len(baseNorm) - len(candNorm)
	if diff < 0 {
		diff = -diff
	}
	maxLen := max(len(baseNorm), len(candNorm))
	if maxLen == 0 {
		return true
	}
	tolerance := max(64, maxLen/20) // 5% or 64 bytes
	if diff > tolerance {
		return false
	}
	return tokenJaccard(baseNorm, candNorm) >= 0.85
}

func normalizeBodyForDiff(body, path string) string {
	lower := strings.ToLower(body)
	if p := strings.ToLower(strings.TrimSpace(path)); p != "" && p != "/" {
		lower = strings.ReplaceAll(lower, p, "")
		if trimmed := strings.TrimPrefix(p, "/"); trimmed != "" {
			lower = strings.ReplaceAll(lower, trimmed, "")
		}
	}
	return strings.Join(strings.Fields(lower), " ")
}

func mediaType(header string) string {
	main, _, _ := strings.Cut(header, ";")
	return strings.ToLower(strings.TrimSpace(main))
}

func tokenJaccard(a, b string) float64 {
	setA := tokenSet(a)
	setB := tokenSet(b)
	if len(setA) == 0 && len(setB) == 0 {
		return 1
	}
	if len(setA) == 0 || len(setB) == 0 {
		return 0
	}
	inter := 0
	for tok := range setA {
		if setB[tok] {
			inter++
		}
	}
	union := len(setA) + len(setB) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func tokenSet(text string) map[string]bool {
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '<' || r == '>' || r == '=' || r == '"' || r == '\'' || r == '/'
	})
	if len(fields) > 2048 {
		fields = fields[:2048]
	}
	out := make(map[string]bool, len(fields))
	for _, f := range fields {
		if f != "" {
			out[f] = true
		}
	}
	return out
}

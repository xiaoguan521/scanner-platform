package api

import (
	"fmt"
	"testing"
	"time"
)

func TestLoginLimiterPrunesExpiredAndCapsMemory(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	limiter := &loginLimiter{
		now:      func() time.Time { return now },
		maxHosts: 4,
	}

	// Fill to capacity with distinct hosts.
	for i := 0; i < 4; i++ {
		host := fmt.Sprintf("192.0.2.%d:1234", i+1)
		limiter.failed(host)
		now = now.Add(time.Second)
	}
	if len(limiter.failures) != 4 {
		t.Fatalf("expected 4 tracked hosts, got %d", len(limiter.failures))
	}

	// Exceed capacity within window: oldest host (192.0.2.1) must be evicted.
	limiter.failed("192.0.2.5:1234")
	if len(limiter.failures) != 4 {
		t.Fatalf("expected map capped at 4 hosts, got %d", len(limiter.failures))
	}
	if _, exists := limiter.failures["192.0.2.1"]; exists {
		t.Fatalf("expected oldest host 192.0.2.1 to be evicted")
	}

	// Advance past window: expired entries must be pruned on next allow/failed.
	now = now.Add(2 * time.Minute)
	if !limiter.allow("192.0.2.2:9999") {
		t.Fatalf("expected expired host to be allowed")
	}
	if _, exists := limiter.failures["192.0.2.2"]; exists {
		t.Fatalf("expected expired host key to be deleted from map")
	}
	limiter.failed("192.0.2.6:1234")
	if len(limiter.failures) != 1 {
		t.Fatalf("expected expired hosts pruned, got %d entries", len(limiter.failures))
	}
}

func TestLoginLimiterBlocksAfterFiveFailuresAndResetsOnSuccess(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	limiter := &loginLimiter{now: func() time.Time { return now }}
	addr := "198.51.100.10:4444"
	for i := 0; i < 5; i++ {
		if !limiter.allow(addr) {
			t.Fatalf("expected attempt %d to be allowed", i+1)
		}
		limiter.failed(addr)
	}
	if limiter.allow(addr) {
		t.Fatalf("expected 6th attempt to be blocked")
	}
	limiter.success(addr)
	if !limiter.allow(addr) {
		t.Fatalf("expected host to be allowed after successful login")
	}
}

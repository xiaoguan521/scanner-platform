package compliance

import (
	"reflect"
	"testing"

	"scanner-platform/internal/taskflow"
)

func TestEnrichDetections(t *testing.T) {
	in := []taskflow.Detection{
		{
			Engine: "ssh-audit", TemplateID: "ssh-weak-cipher", Target: "192.0.2.10:22", Port: 22, Severity: "LOW",
		},
		{
			Engine: "tls-audit", TemplateID: "tls-cert-expired", Target: "192.0.2.10:443", Port: 443, Severity: "MEDIUM",
		},
		{
			Engine: "nuclei", TemplateID: "web-actuator-env", Target: "192.0.2.10:8080", Port: 8080, Severity: "MEDIUM", VulnCategory: "unauthorized_access",
		},
		{
			Engine: "trivy", TemplateID: "CVE-2026-0001", Target: "192.0.2.10:22", Port: 22, Severity: "HIGH",
			Package: "openssl", InstalledVersion: "3.0.1",
			Identifiers: map[string][]string{"CVE": {"CVE-2026-0001"}},
		},
		{
			Engine: "host-baseline", TemplateID: "host-ssh-permit-root-login", Target: "192.0.2.10:22", Port: 22, Severity: "MEDIUM",
		},
		{
			Engine: "trivy", TemplateID: "CVE-2026-0009", Target: "192.0.2.10:22", Port: 22, Severity: "LOW",
		},
	}

	got := EnrichDetections(in)
	if len(got) != len(in) {
		t.Fatalf("len=%d, want %d", len(got), len(in))
	}

	// Existing identifiers on input must not be mutated or lost.
	if !reflect.DeepEqual(got[3].Identifiers["CVE"], []string{"CVE-2026-0001"}) {
		t.Fatalf("existing CVE identifier lost: %+v", got[3].Identifiers)
	}
	if _, mutated := in[3].Identifiers[FrameworkMLPS2]; mutated {
		t.Fatalf("input map must not be mutated")
	}

	for i, name := range []string{"ssh-audit", "tls-audit", "web-actuator-env", "trivy-high", "host-baseline"} {
		if len(got[i].Identifiers[FrameworkMLPS2]) == 0 || len(got[i].Identifiers[FrameworkCIS]) == 0 {
			t.Fatalf("case %s missing compliance identifiers: %+v", name, got[i].Identifiers)
		}
	}
	if len(got[5].Identifiers) != 0 {
		t.Fatalf("low severity trivy finding should not be mapped to high-risk patch control: %+v", got[5].Identifiers)
	}
}

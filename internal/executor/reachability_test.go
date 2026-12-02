package executor

import (
	"strings"
	"testing"

	"scanner-platform/internal/inventory"
	"scanner-platform/internal/taskflow"
)

func TestCorrelateTrivyFindings(t *testing.T) {
	services := []taskflow.ServiceResult{
		{Port: 22, ServiceName: "ssh", Software: "OpenSSH"},
		{Port: 80, ServiceName: "http", Scheme: "http", Software: "nginx"},
		{Port: 443, ServiceName: "https", Scheme: "https", Software: "nginx", TLS: true},
		{Port: 8080, ServiceName: "http", Software: "Apache Tomcat", Quarantined: true},
	}
	runtime := []inventory.RuntimeService{
		{Name: "nginx", Manager: "process", State: "running"},
		{Name: "sshd", Manager: "systemd", State: "running"},
		{Name: "redis-server", Manager: "process", State: "running"},
		{Name: "apache2", Manager: "systemd", State: "stopped"},
		{Name: "web-cache", Manager: "container", Runtime: "docker", Image: "redis:7.2", State: "running"},
	}

	input := []taskflow.Detection{
		{
			Engine: "trivy", TemplateID: "CVE-2026-0001", Target: "192.0.2.10:22", Port: 22,
			Package: "nginx-core", InstalledVersion: "1.24.0-1", Confidence: "medium", Evidence: "dpkg",
		},
		{
			Engine: "trivy", TemplateID: "CVE-2026-0002", Target: "192.0.2.10:22", Port: 22,
			Package: "libssl3", InstalledVersion: "3.0.11-1", Confidence: "medium",
		},
		{
			Engine: "trivy", TemplateID: "CVE-2026-0003", Target: "192.0.2.10:22", Port: 22,
			Package: "redis-server", InstalledVersion: "7.0.15", Confidence: "high",
		},
		{
			Engine: "trivy", TemplateID: "CVE-2026-0004", Target: "192.0.2.10:22", Port: 22,
			Package: "apache2", InstalledVersion: "2.4.57", Confidence: "high",
		},
		{
			Engine: "trivy", TemplateID: "CVE-2026-0005", Target: "192.0.2.10:22", Port: 22,
			Package: "tomcat9", InstalledVersion: "9.0.70", Confidence: "high",
		},
		{
			Engine: "trivy", TemplateID: "CVE-2026-0006", Target: "192.0.2.10:22", Port: 22,
			Package: "libc6", InstalledVersion: "2.36", Confidence: "high",
		},
		{
			Engine: "nuclei", TemplateID: "web-csp", Target: "192.0.2.10:80", Port: 80,
			Confidence: "high", Evidence: "missing header",
		},
	}

	got := correlateTrivyFindings(input, services, runtime)
	if len(got) != len(input) {
		t.Fatalf("finding count changed: got %d, want %d", len(got), len(input))
	}

	// 1. nginx-core: exposed on 80/443 and running -> high
	if got[0].Confidence != "high" || !strings.Contains(got[0].Evidence, "已对外暴露且正在运行") || !strings.Contains(got[0].Evidence, "80/443") || !strings.Contains(got[0].Evidence, "process:nginx") {
		t.Fatalf("unexpected nginx correlation: %+v", got[0])
	}
	// Stable fingerprint fields must never be modified.
	if got[0].Target != input[0].Target || got[0].Port != input[0].Port || got[0].Package != input[0].Package || got[0].InstalledVersion != input[0].InstalledVersion || got[0].TemplateID != input[0].TemplateID {
		t.Fatalf("fingerprint-bearing fields were modified: %+v", got[0])
	}

	// 2. libssl3: exposed via TLS port 443 -> high
	if got[1].Confidence != "high" || !strings.Contains(got[1].Evidence, "TLS") || !strings.Contains(got[1].Evidence, "443") {
		t.Fatalf("unexpected openssl/TLS correlation: %+v", got[1])
	}

	// 3. redis-server: running locally (process + container), no open port -> medium
	if got[2].Confidence != "medium" || !strings.Contains(got[2].Evidence, "本地运行中") || !strings.Contains(got[2].Evidence, "container:web-cache") {
		t.Fatalf("unexpected redis correlation: %+v", got[2])
	}

	// 4. apache2: installed network daemon, stopped and no exposed port -> low
	if got[3].Confidence != "low" || !strings.Contains(got[3].Evidence, "未观察到运行中进程") {
		t.Fatalf("unexpected apache2 correlation: %+v", got[3])
	}

	// 5. tomcat9: port 8080 is quarantined, not running -> low
	if got[4].Confidence != "low" || !strings.Contains(got[4].Evidence, "未观察到运行中进程") {
		t.Fatalf("quarantined port must not count as exposed: %+v", got[4])
	}

	// 6. libc6: base system library without direct runtime match stays untouched
	if got[5].Confidence != "high" || got[5].Evidence != "" {
		t.Fatalf("base library should not be downgraded: %+v", got[5])
	}

	// 7. nuclei finding untouched
	if got[6].Confidence != "high" || got[6].Evidence != "missing header" {
		t.Fatalf("non-trivy finding should remain untouched: %+v", got[6])
	}
}

func TestCorrelateTrivyFindingsWithoutRuntimeInventoryDoesNotDowngrade(t *testing.T) {
	services := []taskflow.ServiceResult{{Port: 22, ServiceName: "ssh"}}
	input := []taskflow.Detection{
		{Engine: "trivy", TemplateID: "CVE-2026-0004", Target: "192.0.2.10:22", Package: "apache2", Confidence: "high"},
	}
	got := correlateTrivyFindings(input, services, nil)
	if got[0].Confidence != "high" {
		t.Fatalf("must not downgrade daemon when runtime inventory was not collected, got %+v", got[0])
	}
}

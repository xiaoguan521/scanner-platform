package baseline

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditRootfsConfigDetectsMisconfigurations(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	mustWrite(filepath.Join("etc", "ssh", "sshd_config"), `
# Commented safe line should be ignored
# PermitRootLogin no
PermitRootLogin yes
PermitEmptyPasswords yes
PasswordAuthentication yes
MaxAuthTries 10
Match User backup
  PermitRootLogin no
`)
	mustWrite(filepath.Join("etc", "login.defs"), "PASS_MAX_DAYS\t99999\n")
	mustWrite(filepath.Join("etc", "sysctl.conf"), "net.ipv4.tcp_syncookies = 0\n")

	findings := AuditRootfsConfig(root, "192.0.2.20", 22)
	ids := map[string]string{}
	for _, f := range findings {
		if f.Engine != HostBaselineEngine || f.DetectMethod != "configuration" || f.Confidence != "high" {
			t.Fatalf("unexpected metadata on %+v", f)
		}
		ids[f.TemplateID] = f.Severity
	}
	want := map[string]string{
		"host-ssh-permit-root-login":      "MEDIUM",
		"host-ssh-permit-empty-passwords": "HIGH",
		"host-ssh-password-auth":          "LOW",
		"host-ssh-max-auth-tries":         "LOW",
		"host-login-pass-max-days":        "LOW",
		"host-sysctl-syncookies":          "LOW",
	}
	if len(ids) != len(want) {
		t.Fatalf("got %d findings (%v), want %d (%v)", len(ids), ids, len(want), want)
	}
	for id, sev := range want {
		if ids[id] != sev {
			t.Fatalf("finding %s severity=%q, want %q", id, ids[id], sev)
		}
	}
}

func TestAuditRootfsConfigHardenedAndMissingFiles(t *testing.T) {
	root := t.TempDir()
	// Empty rootfs should cleanly produce zero findings.
	if got := AuditRootfsConfig(root, "192.0.2.20", 22); len(got) != 0 {
		t.Fatalf("empty rootfs should produce 0 findings, got %d", len(got))
	}

	sshd := filepath.Join(root, "etc", "ssh", "sshd_config")
	if err := os.MkdirAll(filepath.Dir(sshd), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sshd, []byte("PermitRootLogin no\nPermitEmptyPasswords no\nPasswordAuthentication no\nMaxAuthTries 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := AuditRootfsConfig(root, "192.0.2.20", 22); len(got) != 0 {
		t.Fatalf("hardened sshd_config should produce 0 findings, got %+v", got)
	}
}

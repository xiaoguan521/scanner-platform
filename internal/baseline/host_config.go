package baseline

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"scanner-platform/internal/taskflow"
)

const (
	// HostBaselineEngine identifies read-only host configuration baseline checks.
	HostBaselineEngine  = "host-baseline"
	maxConfigAuditBytes = 1 << 20
)

// AuditRootfsConfig inspects optional read-only system configuration files
// inside a collected rootfs directory (etc/ssh/sshd_config, etc/login.defs,
// etc/sysctl.conf). Missing files are silently skipped; sensitive credential
// files (such as /etc/shadow) are never read.
func AuditRootfsConfig(rootfsDir, host string, port int) []taskflow.Detection {
	if strings.TrimSpace(rootfsDir) == "" || strings.TrimSpace(host) == "" || port <= 0 {
		return nil
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	var findings []taskflow.Detection

	if data, ok := readBoundedRootfsFile(rootfsDir, filepath.Join("etc", "ssh", "sshd_config")); ok {
		findings = append(findings, auditSSHDConfig(data, target, port)...)
	}
	if data, ok := readBoundedRootfsFile(rootfsDir, filepath.Join("etc", "login.defs")); ok {
		findings = append(findings, auditLoginDefs(data, target, port)...)
	}
	if data, ok := readBoundedRootfsFile(rootfsDir, filepath.Join("etc", "sysctl.conf")); ok {
		findings = append(findings, auditSysctlConf(data, target, port)...)
	}
	return findings
}

func readBoundedRootfsFile(root, rel string) ([]byte, bool) {
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, false
	}
	full := filepath.Join(cleanRoot, rel)
	relCheck, err := filepath.Rel(cleanRoot, full)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return nil, false
	}
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxConfigAuditBytes {
		return nil, false
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigAuditBytes+1))
	if err != nil || len(data) > maxConfigAuditBytes {
		return nil, false
	}
	return data, true
}

func newHostBaselineDetection(target string, port int, id, title, severity, path, evidence, solution string) taskflow.Detection {
	return taskflow.Detection{
		Engine:          HostBaselineEngine,
		TemplateID:      id,
		Target:          target,
		Port:            port,
		Title:           title,
		Severity:        severity,
		MatchedPath:     path,
		Description:     "主机配置文件只读基线检查；仅分析安全配置项，未读取口令哈希或尝试登录。",
		RiskType:        "system",
		DetectMethod:    "configuration",
		Confidence:      "high",
		VulnCategory:    "misconfiguration",
		Evidence:        evidence,
		Solution:        solution,
		ContentLanguage: "zh-CN",
	}
}

func auditSSHDConfig(data []byte, target string, port int) []taskflow.Detection {
	// OpenSSH applies the first obtained value for each directive outside Match blocks.
	directives := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			break
		}
		if _, exists := directives[key]; !exists {
			directives[key] = strings.ToLower(fields[1])
		}
	}

	var out []taskflow.Detection
	if directives["permitrootlogin"] == "yes" {
		out = append(out, newHostBaselineDetection(
			target, port,
			"host-ssh-permit-root-login",
			"SSH 配置允许 root 直接登录",
			"MEDIUM",
			"/etc/ssh/sshd_config",
			"sshd_config 生效配置包含 PermitRootLogin yes",
			"在 /etc/ssh/sshd_config 中设置 PermitRootLogin no 或 prohibit-password，改用普通账号加 sudo 提权管理。",
		))
	}
	if directives["permitemptypasswords"] == "yes" {
		out = append(out, newHostBaselineDetection(
			target, port,
			"host-ssh-permit-empty-passwords",
			"SSH 配置允许空口令登录",
			"HIGH",
			"/etc/ssh/sshd_config",
			"sshd_config 生效配置包含 PermitEmptyPasswords yes",
			"在 /etc/ssh/sshd_config 中明确设置 PermitEmptyPasswords no 并重载 sshd。",
		))
	}
	if directives["passwordauthentication"] == "yes" {
		out = append(out, newHostBaselineDetection(
			target, port,
			"host-ssh-password-auth",
			"SSH 配置显式开启口令认证",
			"LOW",
			"/etc/ssh/sshd_config",
			"sshd_config 生效配置包含 PasswordAuthentication yes",
			"建议结合运维规范切换为 SSH 公钥认证并在 /etc/ssh/sshd_config 中关闭 PasswordAuthentication。",
		))
	}
	if raw, ok := directives["maxauthtries"]; ok {
		if tries, err := strconv.Atoi(raw); err == nil && tries > 6 {
			out = append(out, newHostBaselineDetection(
				target, port,
				"host-ssh-max-auth-tries",
				"SSH 单次连接最大认证尝试次数过高",
				"LOW",
				"/etc/ssh/sshd_config",
				fmt.Sprintf("sshd_config 生效配置 MaxAuthTries=%d（建议不大于 4–6）", tries),
				"在 /etc/ssh/sshd_config 中将 MaxAuthTries 收紧至 4 以下。",
			))
		}
	}
	return out
}

func auditLoginDefs(data []byte, target string, port int) []taskflow.Detection {
	var maxDays *int
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "PASS_MAX_DAYS" {
			if v, err := strconv.Atoi(fields[1]); err == nil {
				val := v
				maxDays = &val
			}
		}
	}
	if maxDays != nil && *maxDays > 90 {
		return []taskflow.Detection{newHostBaselineDetection(
			target, port,
			"host-login-pass-max-days",
			"系统口令最长有效期超过 90 天",
			"LOW",
			"/etc/login.defs",
			fmt.Sprintf("/etc/login.defs 配置 PASS_MAX_DAYS=%d（建议不超过 90 天）", *maxDays),
			"在 /etc/login.defs 中将 PASS_MAX_DAYS 调整为 90 或更短，并对既有交互账号同步策略。",
		)}
	}
	return nil
}

func auditSysctlConf(data []byte, target string, port int) []taskflow.Detection {
	var synCookies *int
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == "net.ipv4.tcp_syncookies" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				val := n
				synCookies = &val
			}
		}
	}
	if synCookies != nil && *synCookies == 0 {
		return []taskflow.Detection{newHostBaselineDetection(
			target, port,
			"host-sysctl-syncookies",
			"内核配置关闭了 TCP SYN Cookies 防护",
			"LOW",
			"/etc/sysctl.conf",
			"/etc/sysctl.conf 配置 net.ipv4.tcp_syncookies = 0",
			"在 /etc/sysctl.conf 中设置 net.ipv4.tcp_syncookies = 1 并执行 sysctl -p 生效。",
		)}
	}
	return nil
}

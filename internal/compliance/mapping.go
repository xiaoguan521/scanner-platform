// Package compliance maps normalized security detections to standard
// compliance frameworks (MLPS 2.0 / GB/T 22239-2019 and CIS Benchmarks).
package compliance

import (
	"sort"
	"strings"

	"scanner-platform/internal/taskflow"
)

const (
	FrameworkMLPS2 = "MLPS2.0"
	FrameworkCIS   = "CIS"
)

// ControlRef links a detection to a specific compliance control clause.
type ControlRef struct {
	Framework string `json:"framework"`
	ControlID string `json:"controlId"`
	Title     string `json:"title"`
}

// MapDetection returns the applicable compliance controls for a single finding.
func MapDetection(d taskflow.Detection) []ControlRef {
	id := strings.ToLower(strings.TrimSpace(d.TemplateID))
	engine := strings.ToLower(strings.TrimSpace(d.Engine))
	cat := strings.ToLower(strings.TrimSpace(d.VulnCategory))

	var refs []ControlRef
	switch {
	case engine == "ssh-audit" || strings.HasPrefix(id, "ssh-weak-"):
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.2-b", Title: "安全计算环境-身份鉴别与远程管理加密传输"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-5.2.13", Title: "Ensure only strong SSH cryptographic algorithms are used"},
		)
	case engine == "tls-audit" || strings.HasPrefix(id, "tls-"):
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.2.2-a", Title: "安全通信网络-通信传输保密性与完整性"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-WEB-TLS", Title: "Ensure strong TLS protocol, cipher suites, and valid certificates"},
		)
	case id == "host-ssh-permit-root-login":
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.3-a", Title: "安全计算环境-访问控制与特权账户限制"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-5.2.10", Title: "Ensure SSH root login is disabled"},
		)
	case id == "host-ssh-permit-empty-passwords":
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.2-a", Title: "安全计算环境-身份鉴别复杂度要求"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-5.2.11", Title: "Ensure SSH PermitEmptyPasswords is disabled"},
		)
	case id == "host-ssh-password-auth":
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.2-b", Title: "安全计算环境-远程管理强身份鉴别"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-5.2.12", Title: "Ensure SSH key-based authentication is preferred"},
		)
	case id == "host-ssh-max-auth-tries":
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.2-c", Title: "安全计算环境-登录失败处理功能"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-5.2.7", Title: "Ensure SSH MaxAuthTries is set to 4 or less"},
		)
	case id == "host-login-pass-max-days":
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.2-a", Title: "安全计算环境-口令定期更换策略"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-5.5.1.1", Title: "Ensure password expiration is 90 days or less"},
		)
	case id == "host-sysctl-syncookies":
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.5-a", Title: "安全计算环境-入侵防范与抗拒绝服务配置"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-3.2.8", Title: "Ensure TCP SYN Cookies is enabled"},
		)
	case id == "web-actuator-env" || id == "web-server-status" || cat == "unauthorized_access":
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.3-b", Title: "安全计算环境-最小权限与管理接口访问控制"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-WEB-AUTH", Title: "Ensure administrative and diagnostic endpoints require authentication"},
		)
	case strings.HasPrefix(id, "baseline-") || strings.HasPrefix(id, "web-"):
		refs = append(refs,
			ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.5-b", Title: "安全计算环境-最小化服务与安全配置基线"},
			ControlRef{Framework: FrameworkCIS, ControlID: "CIS-WEB-HEADERS", Title: "Ensure HTTP security headers and safe methods are configured"},
		)
	case engine == "trivy":
		sev := strings.ToUpper(strings.TrimSpace(d.Severity))
		if sev == "CRITICAL" || sev == "HIGH" || sev == "MEDIUM" {
			refs = append(refs,
				ControlRef{Framework: FrameworkMLPS2, ControlID: "MLPS2.0-8.1.4.5-c", Title: "安全计算环境-入侵防范与高风险漏洞及时修复"},
				ControlRef{Framework: FrameworkCIS, ControlID: "CIS-1.9", Title: "Ensure updates, patches, and security software are installed"},
			)
		}
	}
	return refs
}

// EnrichDetections attaches mapped compliance framework identifiers to a copy
// of detections without altering any stable fingerprint field.
func EnrichDetections(detections []taskflow.Detection) []taskflow.Detection {
	if len(detections) == 0 {
		return detections
	}
	out := make([]taskflow.Detection, len(detections))
	copy(out, detections)
	for i := range out {
		refs := MapDetection(out[i])
		if len(refs) == 0 {
			continue
		}
		ids := cloneIdentifiers(out[i].Identifiers)
		for _, ref := range refs {
			ids[ref.Framework] = appendUniqueSorted(ids[ref.Framework], ref.ControlID)
		}
		out[i].Identifiers = ids
	}
	return out
}

func cloneIdentifiers(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in)+2)
	for k, vals := range in {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func appendUniqueSorted(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	list = append(list, value)
	sort.Strings(list)
	return list
}

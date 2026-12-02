package executor

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"scanner-platform/internal/inventory"
	"scanner-platform/internal/taskflow"
)

type componentFamily struct {
	name            string
	networkDaemon   bool
	tlsLibrary      bool
	packagePrefixes []string
	serviceHints    []string
	runtimeHints    []string
}

var knownComponentFamilies = []componentFamily{
	{
		name:            "nginx",
		networkDaemon:   true,
		packagePrefixes: []string{"nginx", "openresty"},
		serviceHints:    []string{"nginx", "openresty"},
		runtimeHints:    []string{"nginx", "openresty"},
	},
	{
		name:            "apache",
		networkDaemon:   true,
		packagePrefixes: []string{"apache2", "httpd", "libapache2"},
		serviceHints:    []string{"apache", "httpd"},
		runtimeHints:    []string{"apache2", "httpd"},
	},
	{
		name:            "openssh",
		networkDaemon:   true,
		packagePrefixes: []string{"openssh-server", "openssh"},
		serviceHints:    []string{"ssh", "openssh"},
		runtimeHints:    []string{"sshd", "ssh", "openssh"},
	},
	{
		name:            "redis",
		networkDaemon:   true,
		packagePrefixes: []string{"redis-server", "redis"},
		serviceHints:    []string{"redis"},
		runtimeHints:    []string{"redis-server", "redis"},
	},
	{
		name:            "postgresql",
		networkDaemon:   true,
		packagePrefixes: []string{"postgresql", "postgres"},
		serviceHints:    []string{"postgres", "postgresql"},
		runtimeHints:    []string{"postgres", "postgresql"},
	},
	{
		name:            "mysql",
		networkDaemon:   true,
		packagePrefixes: []string{"mysql-server", "mysql", "mariadb-server", "mariadb"},
		serviceHints:    []string{"mysql", "mariadb"},
		runtimeHints:    []string{"mysqld", "mariadbd", "mysql", "mariadb"},
	},
	{
		name:            "tomcat",
		networkDaemon:   true,
		packagePrefixes: []string{"tomcat"},
		serviceHints:    []string{"tomcat"},
		runtimeHints:    []string{"tomcat", "catalina"},
	},
	{
		name:            "haproxy",
		networkDaemon:   true,
		packagePrefixes: []string{"haproxy"},
		serviceHints:    []string{"haproxy"},
		runtimeHints:    []string{"haproxy"},
	},
	{
		name:            "container-runtime",
		networkDaemon:   true,
		packagePrefixes: []string{"docker", "containerd", "podman", "runc"},
		serviceHints:    []string{"docker"},
		runtimeHints:    []string{"dockerd", "docker", "containerd", "podman"},
	},
	{
		name:            "openssl",
		tlsLibrary:      true,
		packagePrefixes: []string{"openssl", "libssl", "libcrypto"},
		serviceHints:    []string{"openssl"},
		runtimeHints:    []string{"openssl"},
	},
}

// correlateTrivyFindings enriches Trivy package findings with runtime and
// network-exposure context collected during the same automatic scan. It only
// adjusts Confidence and Evidence; stable fingerprint fields (AssetID, Port,
// Engine, TemplateID, Package, InstalledVersion) are never modified.
func correlateTrivyFindings(findings []taskflow.Detection, services []taskflow.ServiceResult, runtimeServices []inventory.RuntimeService) []taskflow.Detection {
	if len(findings) == 0 || (len(services) == 0 && len(runtimeServices) == 0) {
		return findings
	}
	hasRuntimeInventory := len(runtimeServices) > 0
	out := make([]taskflow.Detection, len(findings))
	copy(out, findings)

	for i := range out {
		f := &out[i]
		if f.Engine != "trivy" || strings.TrimSpace(f.Package) == "" {
			continue
		}
		family, known := matchPackageFamily(f.Package)
		exposedPorts := matchingExposedPorts(f.Package, family, known, services)
		runningNames := matchingRunningServices(f.Package, family, known, runtimeServices)

		var note string
		switch {
		case len(exposedPorts) > 0 && len(runningNames) > 0:
			f.Confidence = "high"
			note = fmt.Sprintf("运行时关联：对应组件已对外暴露且正在运行（开放端口 %s；运行态 %s）", joinPorts(exposedPorts), strings.Join(runningNames, "、"))
		case len(exposedPorts) > 0:
			f.Confidence = "high"
			if known && family.tlsLibrary {
				note = fmt.Sprintf("运行时关联：主机存在对外暴露的 TLS 服务（开放端口 %s），该加密库处于暴露链路中", joinPorts(exposedPorts))
			} else {
				note = fmt.Sprintf("运行时关联：对应服务已对外暴露（开放端口 %s）", joinPorts(exposedPorts))
			}
		case len(runningNames) > 0:
			f.Confidence = "medium"
			note = fmt.Sprintf("运行时关联：本地运行中（%s），本次授权范围内未观察到对应对外开放端口", strings.Join(runningNames, "、"))
		case known && family.networkDaemon && hasRuntimeInventory:
			f.Confidence = "low"
			note = "运行时关联：软件包已安装，但未观察到运行中进程/服务或对外暴露端口"
		}
		if note != "" {
			f.Evidence = appendEvidence(f.Evidence, note)
		}
	}
	return out
}

func matchPackageFamily(pkg string) (componentFamily, bool) {
	lower := strings.ToLower(strings.TrimSpace(pkg))
	// Strip architecture suffix (e.g. "nginx-core:amd64") or module path prefix.
	if base, _, ok := strings.Cut(lower, ":"); ok {
		lower = base
	}
	if idx := strings.LastIndex(lower, "/"); idx >= 0 {
		lower = lower[idx+1:]
	}
	for _, fam := range knownComponentFamilies {
		for _, prefix := range fam.packagePrefixes {
			if matchesTokenPrefix(lower, prefix) {
				return fam, true
			}
		}
	}
	return componentFamily{}, false
}

func matchesTokenPrefix(value, prefix string) bool {
	if value == prefix {
		return true
	}
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	rest := value[len(prefix):]
	if rest == "" {
		return true
	}
	c := rest[0]
	return c == '-' || c == '_' || c == '.' || (c >= '0' && c <= '9')
}

func matchingExposedPorts(pkg string, family componentFamily, known bool, services []taskflow.ServiceResult) []int {
	portSet := map[int]bool{}
	pkgBase := normalizePackageStem(pkg)
	for _, svc := range services {
		if svc.Quarantined || svc.Excluded || svc.Port <= 0 {
			continue
		}
		if known && family.tlsLibrary && (svc.TLS || strings.EqualFold(svc.Scheme, "https")) {
			portSet[svc.Port] = true
			continue
		}
		haystack := strings.ToLower(strings.Join([]string{svc.ServiceName, svc.Software, svc.Middleware, svc.Framework, svc.Database, svc.Application}, " "))
		if known {
			for _, hint := range family.serviceHints {
				if strings.Contains(haystack, hint) {
					portSet[svc.Port] = true
					break
				}
			}
		} else if len(pkgBase) >= 4 && strings.Contains(haystack, pkgBase) {
			portSet[svc.Port] = true
		}
	}
	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

func matchingRunningServices(pkg string, family componentFamily, known bool, runtimeServices []inventory.RuntimeService) []string {
	seen := map[string]bool{}
	out := []string{}
	pkgBase := normalizePackageStem(pkg)
	for _, rs := range runtimeServices {
		if rs.State != "running" {
			continue
		}
		nameLower := strings.ToLower(rs.Name)
		imageLower := strings.ToLower(rs.Image)
		matched := false
		if known {
			for _, hint := range family.runtimeHints {
				if matchesTokenPrefix(nameLower, hint) || (imageLower != "" && strings.Contains(imageLower, hint)) {
					matched = true
					break
				}
			}
		} else if len(pkgBase) >= 4 && (matchesTokenPrefix(nameLower, pkgBase) || (imageLower != "" && strings.Contains(imageLower, pkgBase))) {
			matched = true
		}
		if matched {
			label := rs.Manager + ":" + rs.Name
			if !seen[label] {
				seen[label] = true
				out = append(out, label)
			}
		}
	}
	sort.Strings(out)
	if len(out) > 4 {
		out = append(out[:4], fmt.Sprintf("等共 %d 项", len(out)))
	}
	return out
}

func normalizePackageStem(pkg string) string {
	lower := strings.ToLower(strings.TrimSpace(pkg))
	if base, _, ok := strings.Cut(lower, ":"); ok {
		lower = base
	}
	if idx := strings.LastIndex(lower, "/"); idx >= 0 {
		lower = lower[idx+1:]
	}
	lower = strings.TrimPrefix(lower, "lib")
	for _, suffix := range []string{"-server", "-daemon", "-common", "-core", "-bin", "-dev", "-libs", "-utils"} {
		lower = strings.TrimSuffix(lower, suffix)
	}
	return lower
}

func joinPorts(ports []int) string {
	if len(ports) > 8 {
		parts := make([]string, 8)
		for i := 0; i < 8; i++ {
			parts[i] = strconv.Itoa(ports[i])
		}
		return strings.Join(parts, "/") + fmt.Sprintf(" 等 %d 个", len(ports))
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, "/")
}

func appendEvidence(existing, note string) string {
	existing = strings.TrimSpace(existing)
	if existing == "" {
		return note
	}
	if strings.Contains(existing, note) {
		return existing
	}
	return existing + "\n" + note
}

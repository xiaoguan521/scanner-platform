// Package baseline compares explicitly collected software inventories.
package baseline

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strings"
)

type Package struct {
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
	Version      string `json:"version"`
}

type Result struct {
	Package         Package `json:"package"`
	ObservedVersion string  `json:"observedVersion,omitempty"`
	Status          string  `json:"status"`
}

// ParseDebianStatus reads the dpkg status snapshot. Only fully installed
// packages are considered; malformed or duplicate entries fail closed.
func ParseDebianStatus(r io.Reader) ([]Package, error) {
	s := bufio.NewScanner(io.LimitReader(r, 64<<20+1))
	s.Buffer(make([]byte, 4096), 1<<20)
	var out []Package
	seen := map[string]bool{}
	fields := map[string]string{}
	size := 0
	flush := func() error {
		if len(fields) == 0 {
			return nil
		}
		defer func() { fields = map[string]string{} }()
		status := strings.Fields(fields["Status"])
		if fields["Package"] == "" || len(status) != 3 || !oneOf(status[0], "unknown", "install", "hold", "deinstall", "purge") || !oneOf(status[1], "ok", "reinstreq") || !oneOf(status[2], "not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending", "installed") {
			return fmt.Errorf("invalid package status")
		}
		if status[1] != "ok" {
			return fmt.Errorf("package requires reinstallation")
		}
		if status[2] != "installed" {
			return nil
		}
		p := Package{fields["Package"], fields["Architecture"], fields["Version"]}
		if p.Name == "" || p.Architecture == "" || !validVersion(p.Version) {
			return fmt.Errorf("invalid installed package record")
		}
		key := p.Name + "\x00" + p.Architecture
		if seen[key] {
			return fmt.Errorf("duplicate installed package")
		}
		seen[key] = true
		out = append(out, p)
		if len(out) > 200000 {
			return fmt.Errorf("too many packages")
		}
		return nil
	}
	for s.Scan() {
		line := s.Text()
		size += len(line) + 1
		if size > 64<<20 {
			return nil, fmt.Errorf("package snapshot too large")
		}
		if line == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("invalid package record")
		}
		if k == "Package" || k == "Architecture" || k == "Version" || k == "Status" {
			if _, ok := fields[k]; ok {
				return nil, fmt.Errorf("duplicate package field")
			}
			fields[k] = strings.TrimSpace(v)
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("read package snapshot: %w", err)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no installed packages")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Architecture < out[j].Architecture
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func validVersion(v string) bool {
	if v == "" {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".+:~-", c)) {
			return false
		}
	}
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if i == 0 {
			return false
		}
		for _, c := range v[:i] {
			if c < '0' || c > '9' {
				return false
			}
		}
		v = v[i+1:]
	}
	return len(v) > 0 && v[0] >= '0' && v[0] <= '9' && !strings.Contains(v, ":") && !strings.HasSuffix(v, "-")
}
func digits(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}
func numeric(a, b string) int {
	a = digits(a)
	b = digits(b)
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}
func order(c byte) int {
	if c == '~' {
		return -1
	}
	if c == 0 {
		return 0
	}
	if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
		return int(c)
	}
	return int(c) + 256
}
func partCompare(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		for (len(a) > 0 && (a[0] < '0' || a[0] > '9')) || (len(b) > 0 && (b[0] < '0' || b[0] > '9')) {
			var x, y byte
			if len(a) > 0 && (a[0] < '0' || a[0] > '9') {
				x = a[0]
				a = a[1:]
			}
			if len(b) > 0 && (b[0] < '0' || b[0] > '9') {
				y = b[0]
				b = b[1:]
			}
			if order(x) != order(y) {
				if order(x) < order(y) {
					return -1
				}
				return 1
			}
		}
		i := 0
		for i < len(a) && a[i] >= '0' && a[i] <= '9' {
			i++
		}
		j := 0
		for j < len(b) && b[j] >= '0' && b[j] <= '9' {
			j++
		}
		if n := numeric(a[:i], b[:j]); n != 0 {
			return n
		}
		a = a[i:]
		b = b[j:]
	}
	return 0
}

// CompareDebianVersions uses dpkg's epoch, upstream and revision ordering.
func CompareDebianVersions(a, b string) (int, error) {
	if !validVersion(a) || !validVersion(b) {
		return 0, fmt.Errorf("invalid Debian version")
	}
	split := func(v string) (string, string, string) {
		epoch := "0"
		if i := strings.IndexByte(v, ':'); i >= 0 {
			epoch = v[:i]
			v = v[i+1:]
		}
		revision := "0"
		if i := strings.LastIndexByte(v, '-'); i >= 0 {
			revision = v[i+1:]
			v = v[:i]
		}
		return epoch, v, revision
	}
	ae, au, ar := split(a)
	be, bu, br := split(b)
	if n := numeric(ae, be); n != 0 {
		return n, nil
	}
	if n := partCompare(au, bu); n != 0 {
		return n, nil
	}
	return partCompare(ar, br), nil
}

// Compare matches only exact package name and architecture. Missing entries
// are unknown, since an incomplete inventory cannot prove absence.
func Compare(reference, observed []Package) ([]Result, error) {
	actual := map[string]string{}
	for _, p := range observed {
		key := p.Name + "\x00" + p.Architecture
		if p.Name == "" || p.Architecture == "" || !validVersion(p.Version) {
			return nil, fmt.Errorf("invalid observed package")
		}
		if _, ok := actual[key]; ok {
			return nil, fmt.Errorf("duplicate observed package")
		}
		actual[key] = p.Version
	}
	seen := map[string]bool{}
	out := make([]Result, 0, len(reference))
	for _, p := range reference {
		key := p.Name + "\x00" + p.Architecture
		if p.Name == "" || p.Architecture == "" || !validVersion(p.Version) || seen[key] {
			return nil, fmt.Errorf("invalid reference package")
		}
		seen[key] = true
		r := Result{Package: p, Status: "UNKNOWN"}
		if v, ok := actual[key]; ok {
			n, err := CompareDebianVersions(v, p.Version)
			if err != nil {
				return nil, err
			}
			r.ObservedVersion = v
			switch {
			case n < 0:
				r.Status = "LOWER"
			case n > 0:
				r.Status = "HIGHER"
			default:
				r.Status = "EQUAL"
			}
		}
		out = append(out, r)
	}
	return out, nil
}

func oneOf(value string, options ...string) bool {
	for _, option := range options {
		if value == option {
			return true
		}
	}
	return false
}

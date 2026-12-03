// Package sbom generates standard CycloneDX 1.5 software bill of materials
// documents from explicitly collected asset inventories and supports offline
// component lookup without re-scanning target hosts.
package sbom

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"scanner-platform/internal/baseline"
	"scanner-platform/internal/inventory"
)

const (
	BOMFormat   = "CycloneDX"
	SpecVersion = "1.5"
)

type Document struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    Metadata    `json:"metadata"`
	Components  []Component `json:"components"`
}

type Metadata struct {
	Timestamp string     `json:"timestamp"`
	Component *Component `json:"component,omitempty"`
}

type Component struct {
	BOMRef     string     `json:"bom-ref,omitempty"`
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ObservedComponent describes a software package, middleware, or network
// service discovered during scanning when a full dpkg status snapshot is not
// persisted.
type ObservedComponent struct {
	Type      string
	Name      string
	Version   string
	Ecosystem string
	Asset     string
}

// BuildFromObservations builds a deterministic CycloneDX 1.5 document from
// observed packages/services and runtime container inventory.
func BuildFromObservations(subjectName string, observed []ObservedComponent, runtimeServices []inventory.RuntimeService, generatedAt time.Time) Document {
	if generatedAt.IsZero() {
		generatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(subjectName) == "" {
		subjectName = "scanner-scope"
	}

	seen := map[string]bool{}
	components := make([]Component, 0, len(observed)+len(runtimeServices))
	for _, item := range observed {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			continue
		}
		typ := strings.TrimSpace(item.Type)
		if typ == "" {
			typ = "library"
		}
		ver := strings.TrimSpace(item.Version)
		eco := strings.ToLower(strings.TrimSpace(item.Ecosystem))
		key := typ + "\x00" + eco + "\x00" + strings.ToLower(name) + "\x00" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		comp := Component{
			Type:    typ,
			Name:    name,
			Version: ver,
		}
		if eco != "" && ver != "" {
			comp.PURL = fmt.Sprintf("pkg:%s/%s@%s", url.PathEscape(eco), url.PathEscape(name), url.PathEscape(ver))
			comp.BOMRef = comp.PURL
		} else {
			comp.BOMRef = fmt.Sprintf("%s:%s@%s", typ, name, ver)
		}
		if eco != "" {
			comp.Properties = append(comp.Properties, Property{Name: "scanner:ecosystem", Value: eco})
		}
		if asset := strings.TrimSpace(item.Asset); asset != "" {
			comp.Properties = append(comp.Properties, Property{Name: "scanner:asset", Value: asset})
		}
		components = append(components, comp)
	}

	seenContainers := map[string]bool{}
	for _, rs := range runtimeServices {
		if rs.Manager != "container" || strings.TrimSpace(rs.Image) == "" {
			continue
		}
		key := rs.Runtime + "\x00" + rs.Name + "\x00" + rs.Image
		if seenContainers[key] {
			continue
		}
		seenContainers[key] = true
		components = append(components, Component{
			BOMRef: fmt.Sprintf("container:%s/%s", rs.Runtime, rs.Name),
			Type:   "container",
			Name:   rs.Image,
			Properties: []Property{
				{Name: "scanner:container-name", Value: rs.Name},
				{Name: "scanner:container-runtime", Value: rs.Runtime},
				{Name: "scanner:container-state", Value: rs.State},
			},
		})
	}

	sort.Slice(components, func(i, j int) bool {
		if components[i].Type != components[j].Type {
			return components[i].Type < components[j].Type
		}
		if components[i].Name != components[j].Name {
			return components[i].Name < components[j].Name
		}
		if components[i].Version != components[j].Version {
			return components[i].Version < components[j].Version
		}
		return components[i].BOMRef < components[j].BOMRef
	})

	return Document{
		BOMFormat:   BOMFormat,
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: Metadata{
			Timestamp: generatedAt.UTC().Format(time.RFC3339),
			Component: &Component{
				Type: "device",
				Name: subjectName,
			},
		},
		Components: components,
	}
}

// BuildFromDebianPackages creates a deterministic CycloneDX 1.5 document from
// parsed dpkg packages and optional runtime container observations.
func BuildFromDebianPackages(assetName, distro string, pkgs []baseline.Package, runtimeServices []inventory.RuntimeService, generatedAt time.Time) Document {
	if generatedAt.IsZero() {
		generatedAt = time.Now().UTC()
	}
	distroNorm := strings.ToLower(strings.TrimSpace(distro))
	if distroNorm == "" {
		distroNorm = "debian"
	}

	sortedPkgs := append([]baseline.Package(nil), pkgs...)
	sort.Slice(sortedPkgs, func(i, j int) bool {
		if sortedPkgs[i].Name != sortedPkgs[j].Name {
			return sortedPkgs[i].Name < sortedPkgs[j].Name
		}
		if sortedPkgs[i].Architecture != sortedPkgs[j].Architecture {
			return sortedPkgs[i].Architecture < sortedPkgs[j].Architecture
		}
		return sortedPkgs[i].Version < sortedPkgs[j].Version
	})

	components := make([]Component, 0, len(sortedPkgs)+len(runtimeServices))
	for _, p := range sortedPkgs {
		purl := buildDebPURL(distroNorm, p.Name, p.Version, p.Architecture)
		components = append(components, Component{
			BOMRef:  purl,
			Type:    "library",
			Name:    p.Name,
			Version: p.Version,
			PURL:    purl,
			Properties: []Property{
				{Name: "scanner:ecosystem", Value: "deb"},
				{Name: "scanner:arch", Value: p.Architecture},
			},
		})
	}

	seenContainers := map[string]bool{}
	for _, rs := range runtimeServices {
		if rs.Manager != "container" || strings.TrimSpace(rs.Image) == "" {
			continue
		}
		key := rs.Runtime + "\x00" + rs.Name + "\x00" + rs.Image
		if seenContainers[key] {
			continue
		}
		seenContainers[key] = true
		components = append(components, Component{
			BOMRef: fmt.Sprintf("container:%s/%s", rs.Runtime, rs.Name),
			Type:   "container",
			Name:   rs.Image,
			Properties: []Property{
				{Name: "scanner:container-name", Value: rs.Name},
				{Name: "scanner:container-runtime", Value: rs.Runtime},
				{Name: "scanner:container-state", Value: rs.State},
			},
		})
	}

	return Document{
		BOMFormat:   BOMFormat,
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: Metadata{
			Timestamp: generatedAt.UTC().Format(time.RFC3339),
			Component: &Component{
				Type: "device",
				Name: assetName,
			},
		},
		Components: components,
	}
}

// BuildFromRootfs reads a collected Debian rootfs snapshot directory and
// builds its CycloneDX 1.5 SBOM.
func BuildFromRootfs(rootfsDir, assetName, distro string, runtimeServices []inventory.RuntimeService, generatedAt time.Time) (Document, error) {
	statusPath := filepath.Join(rootfsDir, "var", "lib", "dpkg", "status")
	f, err := os.Open(statusPath)
	if err != nil {
		return Document{}, fmt.Errorf("open dpkg status: %w", err)
	}
	defer f.Close()
	pkgs, err := baseline.ParseDebianStatus(f)
	if err != nil {
		return Document{}, fmt.Errorf("parse dpkg status: %w", err)
	}
	return BuildFromDebianPackages(assetName, distro, pkgs, runtimeServices, generatedAt), nil
}

// QueryComponents finds components matching a case-insensitive substring in
// component name or PURL, enabling rapid offline impact lookups for new CVEs.
func QueryComponents(doc Document, query string) []Component {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	var matches []Component
	for _, c := range doc.Components {
		if strings.Contains(strings.ToLower(c.Name), q) || strings.Contains(strings.ToLower(c.PURL), q) {
			matches = append(matches, c)
		}
	}
	return matches
}

func buildDebPURL(distro, name, version, arch string) string {
	base := fmt.Sprintf("pkg:deb/%s/%s@%s", url.PathEscape(distro), url.PathEscape(name), url.PathEscape(version))
	if strings.TrimSpace(arch) != "" {
		return base + "?arch=" + url.QueryEscape(arch)
	}
	return base
}

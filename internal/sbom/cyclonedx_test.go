package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scanner-platform/internal/baseline"
	"scanner-platform/internal/inventory"
)

func TestBuildFromRootfsAndQuery(t *testing.T) {
	root := t.TempDir()
	dpkgPath := filepath.Join(root, "var", "lib", "dpkg", "status")
	if err := os.MkdirAll(filepath.Dir(dpkgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	content := `Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.11-1~deb12u2

Package: nginx-core
Status: install ok installed
Architecture: amd64
Version: 1.22.1-9
`
	if err := os.WriteFile(dpkgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	ts := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	runtime := []inventory.RuntimeService{
		{Name: "edge", Manager: "container", Runtime: "docker", Image: "nginx:1.27-alpine", State: "running"},
	}

	doc, err := BuildFromRootfs(root, "192.0.2.10", "debian", runtime, ts)
	if err != nil {
		t.Fatalf("BuildFromRootfs: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" {
		t.Fatalf("unexpected BOM header: %+v", doc)
	}
	if len(doc.Components) != 3 {
		t.Fatalf("expected 3 components (2 deb + 1 container), got %d: %+v", len(doc.Components), doc.Components)
	}
	if doc.Components[0].Name != "nginx-core" || doc.Components[1].Name != "openssl" {
		t.Fatalf("components should be deterministically sorted: %+v", doc.Components)
	}

	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal CycloneDX JSON: %v", err)
	}
	var decoded Document
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal CycloneDX JSON: %v", err)
	}

	hits := QueryComponents(decoded, "nginx")
	if len(hits) != 2 {
		t.Fatalf("expected 2 nginx hits (deb + container image), got %d: %+v", len(hits), hits)
	}
	sslHits := QueryComponents(decoded, "openssl")
	if len(sslHits) != 1 || sslHits[0].Version != "3.0.11-1~deb12u2" {
		t.Fatalf("unexpected openssl query result: %+v", sslHits)
	}
}

func TestBuildFromDebianPackagesEmpty(t *testing.T) {
	doc := BuildFromDebianPackages("192.0.2.11", "", []baseline.Package{}, nil, time.Time{})
	if len(doc.Components) != 0 || doc.Metadata.Timestamp == "" {
		t.Fatalf("unexpected empty SBOM: %+v", doc)
	}
	if got := QueryComponents(doc, "   "); len(got) != 0 {
		t.Fatalf("blank query must return nil, got %+v", got)
	}
}

func TestBuildFromObservationsDeterministic(t *testing.T) {
	ts := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	obs := []ObservedComponent{
		{Type: "library", Name: "openssl", Version: "3.0.11", Ecosystem: "generic", Asset: "192.0.2.10"},
		{Type: "library", Name: "openssl", Version: "3.0.11", Ecosystem: "generic", Asset: "192.0.2.10"}, // duplicate
		{Type: "application", Name: "nginx", Version: "1.24.0", Asset: "192.0.2.10"},
	}
	containers := []inventory.RuntimeService{
		{Manager: "container", Runtime: "docker", Name: "web", Image: "nginx:1.24", State: "running"},
	}
	doc := BuildFromObservations("192.0.2.10", obs, containers, ts)
	if doc.BOMFormat != BOMFormat || doc.SpecVersion != SpecVersion {
		t.Fatalf("unexpected header: %+v", doc)
	}
	if len(doc.Components) != 3 {
		t.Fatalf("expected 3 deduplicated components, got %d: %+v", len(doc.Components), doc.Components)
	}
	if doc.Components[0].Type != "application" || doc.Components[0].Name != "nginx" {
		t.Fatalf("expected deterministic sort with application first, got %+v", doc.Components)
	}
}

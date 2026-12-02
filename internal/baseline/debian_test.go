package baseline

import (
	"strings"
	"testing"
)

func TestDebianVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"1.0~rc1", "1.0", -1}, {"1:1.0", "2.0", 1}, {"1.0-2", "1.0-10", -1}, {"1.0", "1.0-0", 0}, {"1.001", "1.1", 0}, {"1.0+abc", "1.0a", 1}, {"2.0", "1.9", 1}}
	for _, c := range cases {
		got, err := CompareDebianVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("%s vs %s = %d, %v", c.a, c.b, got, err)
		}
	}
	if _, err := CompareDebianVersions("unknown", "1"); err == nil {
		t.Fatal("invalid version accepted")
	}
}
func TestParseAndCompare(t *testing.T) {
	input := "Package: example\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\nDescription: test\n continued\n\nPackage: removed\nStatus: deinstall ok config-files\n\n"
	p, err := ParseDebianStatus(strings.NewReader(input))
	if err != nil || len(p) != 1 {
		t.Fatalf("%v %v", p, err)
	}
	results, err := Compare(p, []Package{{Name: "example", Architecture: "amd64", Version: "1.0-2"}})
	if err != nil || results[0].Status != "HIGHER" {
		t.Fatalf("%v %v", results, err)
	}
	results, err = Compare(p, nil)
	if err != nil || results[0].Status != "UNKNOWN" {
		t.Fatalf("%v %v", results, err)
	}
	for _, bad := range []string{input + input, input + "Package: truncated\nVersion: 2\n", input + "Package: invalid\nStatus: nonsense\n", "Package: bad\nStatus: install ok installed\nVersion: 1\n\n", "invalid\n"} {
		if _, err := ParseDebianStatus(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted malformed input")
		}
	}
}
func FuzzDebianVersions(f *testing.F) {
	f.Add("1.0~rc1", "1.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, e := CompareDebianVersions(a, b)
		ba, e2 := CompareDebianVersions(b, a)
		if (e == nil) != (e2 == nil) || e == nil && ab != -ba {
			t.Fatalf("comparison inconsistent")
		}
	})
}
func FuzzParseDebianStatus(f *testing.F) {
	f.Add("Package: example\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n")
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseDebianStatus(strings.NewReader(s)) })
}

func TestHeldInstalledPackage(t *testing.T) {
	input := "Package: example\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1.0\n"
	p, err := ParseDebianStatus(strings.NewReader(input))
	if err != nil || len(p) != 1 {
		t.Fatalf("held package missing: %v %v", p, err)
	}
	if _, err := ParseDebianStatus(strings.NewReader(strings.Replace(input, "hold ok", "hold reinstreq", 1))); err == nil {
		t.Fatal("reinstallation state accepted")
	}
}

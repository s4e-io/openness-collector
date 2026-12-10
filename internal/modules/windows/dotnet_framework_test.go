package windows

import (
	"reflect"
	"testing"
)

func TestMaxDottedVersion(t *testing.T) {
	got := maxDottedVersion([]string{"4.8.4161.0", "14.8.4161.0", "4.8.4811.0", "4.8.4805.0", "bad", "4.8.10011.0"}, "4.")
	if got != "4.8.10011.0" {
		t.Fatalf("numeric max: got %q", got)
	}
	if got := maxDottedVersion([]string{"14.8.4161.0"}, "4."); got != "" {
		t.Fatalf("VB runtime version must not count: got %q", got)
	}
	if got := maxDottedVersion([]string{"2.0.50727.9192", "2.0.50727.8990", "6.1.7600.0"}, "2.0.50727."); got != "2.0.50727.9192" {
		t.Fatalf("v35: got %q", got)
	}
}

func TestCollectDotNetFramework(t *testing.T) {
	dirs := map[string][]string{
		`Microsoft.NET\Framework64\v4.0.30319`: {"4.8.4161.0", "4.8.4811.0", "14.8.4161.0"},
		`Microsoft.NET\Framework\v2.0.50727`:   {},
	}
	r := dotNetFrameworkReader{
		v4Release:    func() (int, bool) { return 528449, true },
		v35Installed: func() bool { return false },
		dllVersions: func(dir string) ([]string, bool) {
			v, ok := dirs[dir]
			return v, ok
		},
	}
	got := collectDotNetFramework(r)
	want := map[string]any{"v4": map[string]any{"release": 528449, "version": "4.8.4811.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}

	// 3.5 installed, files only in the 32-bit directory.
	dirs[`Microsoft.NET\Framework\v2.0.50727`] = []string{"2.0.50727.9177", "2.0.50727.9192"}
	r.v35Installed = func() bool { return true }
	got = collectDotNetFramework(r)
	if v35, _ := got["v35"].(map[string]any); v35["version"] != "2.0.50727.9192" || v35["installed"] != true {
		t.Fatalf("v35: %#v", got["v35"])
	}

	// Nothing installed.
	r.v4Release = func() (int, bool) { return 0, false }
	r.v35Installed = func() bool { return false }
	if got := collectDotNetFramework(r); got != nil {
		t.Fatalf("want nil, got %#v", got)
	}
}

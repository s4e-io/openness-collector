package windows

import (
	"strconv"
	"strings"
)

// .NET Framework servicing evidence.
//
// Microsoft ships .NET Framework security fixes as their own monthly updates,
// separate from the Windows cumulative update, and MSRC states each fix as the
// file version it brings ("4.8.4813.0", "2.0.50727.9192"). The OS build alone
// cannot tell whether a host has them, so the collector reports:
//
//   - v4.release: the NDP\v4\Full Release value, which names the installed
//     4.x product (4.8, 4.8.1, ...),
//   - v4.version / v35.version: the highest file version among the DLLs of
//     the framework directory. Updates are cumulative and every update
//     replaces at least some of these files with its own version, so the
//     highest one is the servicing level of the installed framework.
//
// Observation only; nothing is run from the framework directories.

// dotNetFrameworkDirs are the framework directories under %WINDIR%, 64-bit first.
var dotNetFrameworkDirs = map[string][]string{
	"v4":  {`Microsoft.NET\Framework64\v4.0.30319`, `Microsoft.NET\Framework\v4.0.30319`},
	"v35": {`Microsoft.NET\Framework64\v2.0.50727`, `Microsoft.NET\Framework\v2.0.50727`},
}

// dotNetVersionPrefix keeps file versions of the framework itself: the v4
// directory also holds Visual Basic and JScript runtimes versioned 14.8.x.
var dotNetVersionPrefix = map[string]string{
	"v4":  "4.",
	"v35": "2.0.50727.",
}

// dotNetFrameworkReader abstracts registry and file access for tests.
type dotNetFrameworkReader struct {
	// v4Release returns NDP\v4\Full Release (ok=false when 4.x is absent).
	v4Release func() (int, bool)
	// v35Installed returns NDP\v3.5 Install == 1.
	v35Installed func() bool
	// dllVersions returns the file versions of *.dll directly inside one
	// %WINDIR% relative directory (ok=false when it does not exist).
	dllVersions func(dir string) ([]string, bool)
}

// collectDotNetFramework builds the dotnet_framework object, or nil when no
// .NET Framework is installed.
func collectDotNetFramework(r dotNetFrameworkReader) map[string]any {
	out := map[string]any{}
	if rel, ok := r.v4Release(); ok {
		v4 := map[string]any{"release": rel}
		if v := highestFrameworkVersion(r, "v4"); v != "" {
			v4["version"] = v
		}
		out["v4"] = v4
	}
	if r.v35Installed() {
		v35 := map[string]any{"installed": true}
		if v := highestFrameworkVersion(r, "v35"); v != "" {
			v35["version"] = v
		}
		out["v35"] = v35
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func highestFrameworkVersion(r dotNetFrameworkReader, family string) string {
	for _, dir := range dotNetFrameworkDirs[family] {
		versions, ok := r.dllVersions(dir)
		if !ok {
			continue
		}
		if v := maxDottedVersion(versions, dotNetVersionPrefix[family]); v != "" {
			return v
		}
	}
	return ""
}

// maxDottedVersion returns the highest four-part numeric version that starts
// with prefix, or "" when none does.
func maxDottedVersion(versions []string, prefix string) string {
	best := ""
	var bestParts []int
	for _, v := range versions {
		v = strings.TrimSpace(v)
		if !strings.HasPrefix(v, prefix) {
			continue
		}
		parts, ok := parseDotted(v)
		if !ok {
			continue
		}
		if best == "" || compareParts(parts, bestParts) > 0 {
			best, bestParts = v, parts
		}
	}
	return best
}

func parseDotted(v string) ([]int, bool) {
	fields := strings.Split(v, ".")
	if len(fields) != 4 {
		return nil, false
	}
	out := make([]int, 4)
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

func compareParts(a, b []int) int {
	for i := range a {
		switch {
		case a[i] < b[i]:
			return -1
		case a[i] > b[i]:
			return 1
		}
	}
	return 0
}

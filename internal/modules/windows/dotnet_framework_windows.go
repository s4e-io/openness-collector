//go:build windows

package windows

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// observeWindowsDotNetFramework reads .NET Framework servicing evidence from
// the registry and the framework DLL version resources.
func observeWindowsDotNetFramework() map[string]any {
	windir := os.Getenv("WINDIR")
	if windir == "" {
		windir = `C:\Windows`
	}
	return collectDotNetFramework(dotNetFrameworkReader{
		v4Release: func() (int, bool) {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`, registry.QUERY_VALUE)
			if err != nil {
				return 0, false
			}
			defer k.Close()
			n, _, err := k.GetIntegerValue("Release")
			if err != nil {
				return 0, false
			}
			return int(n), true
		},
		v35Installed: func() bool {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5`, registry.QUERY_VALUE)
			if err != nil {
				return false
			}
			defer k.Close()
			n, _, err := k.GetIntegerValue("Install")
			return err == nil && n == 1
		},
		dllVersions: func(dir string) ([]string, bool) {
			entries, err := os.ReadDir(filepath.Join(windir, dir))
			if err != nil {
				return nil, false
			}
			var out []string
			for _, e := range entries {
				if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".dll") {
					continue
				}
				if v, ok := fileVersion(filepath.Join(windir, dir, e.Name())); ok {
					out = append(out, v)
				}
			}
			return out, true
		},
	})
}

// fileVersion reads the fixed file version from a PE resource (no execution).
func fileVersion(path string) (string, bool) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return "", false
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return "", false
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var n uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixed), &n); err != nil || fixed == nil {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff,
		fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff), true
}

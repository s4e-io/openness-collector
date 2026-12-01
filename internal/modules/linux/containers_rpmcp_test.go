package linux

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRPMForCopy is a fake rpm that lists packages only when the root it is
// given holds an rpm database at the classic /var/lib/rpm location (the
// %_dbpath of an Enterprise Linux 8/9 host rpm). It records the root it saw.
const fakeRPMForCopy = `#!/bin/sh
root="$2"
echo "$root" > "$(dirname "$0")/rpm-root"
if [ ! -f "$root/var/lib/rpm/rpmdb.sqlite" ] && [ ! -f "$root/var/lib/rpm/Packages" ]; then
  echo "error: cannot open Packages database in $root/var/lib/rpm" >&2
  exit 1
fi
i=0
while [ $i -lt "${FAKE_RPM_COUNT:-3}" ]; do
  printf 'pkg%d\t(none)\t1.0\t%d.el8\tx86_64\n' $i $i
  i=$((i+1))
done
printf 'openssl-libs\t1\t1.1.1k\t12.el8_9\tx86_64\n'
`

// rpmCopyShim is a fake docker whose container has no visible rootfs and
// whose cp hands back the directories under image (a fake container
// filesystem), keeping symlinks as docker cp does.
func rpmCopyShim(image string) string {
	return `#!/bin/sh
case "$1" in
ps) echo '{"ID":"c0000000000002","Names":"ol8","Image":"oraclelinux:8","State":"running"}';;
inspect) echo '[{"Id":"c0000000000002","Name":"/ol8","Config":{"Image":"oraclelinux:8"},"Image":"sha256:bb","GraphDriver":{"Data":{"MergedDir":"/nonexistent/rootfs"}}}]';;
image) echo '[]';;
cp)
  src="` + image + `${2#*:}"
  if [ ! -e "$src" ] && [ ! -L "$src" ]; then
    echo "Error: Could not find the file ${2#*:} in container" >&2
    exit 1
  fi
  cp -RP "$src" "$3";;
*) exit 1;;
esac
`
}

// setupRPMCopy writes the fake docker (and rpm unless noRPM) into a PATH
// directory and returns it with the fake container filesystem root.
func setupRPMCopy(t *testing.T, noRPM bool) (bin, image string) {
	t.Helper()
	skipWithoutShellFakes(t)
	bin = t.TempDir()
	image = t.TempDir()
	writeFile(t, filepath.Join(bin, "docker"), rpmCopyShim(image), 0o755)
	if !noRPM {
		writeFile(t, filepath.Join(bin, "rpm"), fakeRPMForCopy, 0o755)
	}
	t.Setenv("PATH", bin+":/bin:/usr/bin")
	if _, err := exec.LookPath("rpm"); noRPM && err == nil {
		t.Skip("host rpm on /bin or /usr/bin")
	}
	return bin, image
}

func containerRecord(t *testing.T) (map[string]any, []string) {
	t.Helper()
	res := (&Containers{}).Run(t.Context())
	if len(res.Evidence) != 1 {
		t.Fatalf("evidence=%d errors=%v", len(res.Evidence), res.Errors)
	}
	var codes []string
	for _, e := range res.Errors {
		codes = append(codes, e.Code+"="+e.Message)
	}
	return res.Evidence[0].Value.(map[string]any), codes
}

// An RPM image whose rootfs is not visible (remote Docker socket, rootless
// runtime) is read through docker cp of /var/lib/rpm.
func TestContainersRuntimeCopyRPM(t *testing.T) {
	bin, image := setupRPMCopy(t, false)
	writeFile(t, filepath.Join(image, "var/lib/rpm/Packages"), "bdb", 0o644)
	writeFile(t, filepath.Join(image, "var/lib/rpm/Name"), "bdb", 0o644)
	v, codes := containerRecord(t)
	if v["package_source"] != "runtime_cp" || v["package_count"] != 4 || v["packages_error"] != nil {
		t.Fatalf("record: source=%v count=%v error=%v errors=%v", v["package_source"], v["package_count"], v["packages_error"], codes)
	}
	pkgs := v["packages"].([]map[string]any)
	last := pkgs[3]
	if last["name"] != "openssl-libs" || last["raw_version_string"] != "1:1.1.1k-12.el8_9" ||
		last["package_manager"] != "rpm" || last["packages_scope"] != "container" {
		t.Fatalf("%#v", last)
	}
	raw, err := os.ReadFile(filepath.Join(bin, "rpm-root"))
	if err != nil {
		t.Fatal(err)
	}
	root := strings.TrimSpace(string(raw))
	if root == "" || strings.HasPrefix(root, image) {
		t.Fatalf("rpm --root %q", root)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("temp root %s left behind: %v", root, err)
	}
	if len(codes) != 0 {
		t.Fatalf("errors=%v", codes)
	}
}

// Newer distributions keep the database under /usr/lib/sysimage/rpm, with
// /var/lib/rpm either missing or a relative symlink to it. The host rpm
// still finds it at /var/lib/rpm.
func TestContainersRuntimeCopyRPMSysimage(t *testing.T) {
	for _, link := range []bool{false, true} {
		name := "sysimage only"
		if link {
			name = "var/lib/rpm symlink"
		}
		t.Run(name, func(t *testing.T) {
			_, image := setupRPMCopy(t, false)
			writeFile(t, filepath.Join(image, "usr/lib/sysimage/rpm/rpmdb.sqlite"), "sqlite", 0o644)
			if link {
				if err := os.MkdirAll(filepath.Join(image, "var/lib"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../usr/lib/sysimage/rpm", filepath.Join(image, "var/lib/rpm")); err != nil {
					t.Fatal(err)
				}
			}
			v, codes := containerRecord(t)
			if v["package_source"] != "runtime_cp" || v["package_count"] != 4 {
				t.Fatalf("record: source=%v count=%v errors=%v", v["package_source"], v["package_count"], codes)
			}
		})
	}
}

// The package limit applies to the copied rpm database too.
func TestContainersRuntimeCopyRPMLimit(t *testing.T) {
	_, image := setupRPMCopy(t, false)
	t.Setenv("FAKE_RPM_COUNT", itoa(maxContainerPackages+5))
	writeFile(t, filepath.Join(image, "var/lib/rpm/rpmdb.sqlite"), "sqlite", 0o644)
	v, codes := containerRecord(t)
	if v["package_source"] != "runtime_cp" || v["package_count"] != maxContainerPackages ||
		v["packages_truncated"] != true || v["package_limit"] != maxContainerPackages {
		t.Fatalf("record: source=%v count=%v truncated=%v errors=%v", v["package_source"], v["package_count"], v["packages_truncated"], codes)
	}
}

// A copied rpm database that cannot be read keeps the specific error codes
// on the record instead of the rootfs_unavailable of the hidden rootfs.
func TestContainersRuntimeCopyRPMErrors(t *testing.T) {
	cases := []struct {
		name     string
		noRPM    bool
		rpm      string
		wantCode string
	}{
		{"rpm missing", true, "", pkgErrRPMUnavailable},
		{"rpm fails", false, "#!/bin/sh\necho 'error: db5 error' >&2\nexit 1\n", pkgErrReadFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin, image := setupRPMCopy(t, tc.noRPM)
			if tc.rpm != "" {
				writeFile(t, filepath.Join(bin, "rpm"), tc.rpm, 0o755)
			}
			writeFile(t, filepath.Join(image, "var/lib/rpm/rpmdb.sqlite"), "sqlite", 0o644)
			v, codes := containerRecord(t)
			pe, _ := v["packages_error"].(map[string]any)
			if pe == nil || pe["code"] != tc.wantCode || v["packages"] != nil {
				t.Fatalf("record: packages_error=%v errors=%v", v["packages_error"], codes)
			}
			found := false
			for _, c := range codes {
				if strings.HasPrefix(c, "container_packages_unread=c00000000000: "+tc.wantCode) {
					found = true
				}
			}
			if !found {
				t.Fatalf("errors=%v", codes)
			}
		})
	}
}

// Symlinks copied out of a container never lead rpm onto host files: an
// absolute /var/lib/rpm link and links inside the database are dropped.
func TestContainersRuntimeCopyRPMDropsUnsafeSymlinks(t *testing.T) {
	_, image := setupRPMCopy(t, false)
	host := t.TempDir()
	writeFile(t, filepath.Join(host, "var/lib/rpm/rpmdb.sqlite"), "host", 0o644)
	if err := os.MkdirAll(filepath.Join(image, "var/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(host, "var/lib/rpm"), filepath.Join(image, "var/lib/rpm")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(image, "usr/lib/sysimage/rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(host, "var/lib/rpm/rpmdb.sqlite"), filepath.Join(image, "usr/lib/sysimage/rpm/rpmdb.sqlite")); err != nil {
		t.Fatal(err)
	}
	v, codes := containerRecord(t)
	if v["packages"] != nil || v["package_source"] != nil || v["packages_error"] != nil {
		t.Fatalf("record: source=%v count=%v error=%v errors=%v", v["package_source"], v["package_count"], v["packages_error"], codes)
	}
}

func TestWithinRoot(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "tmp", "r")
	for p, want := range map[string]bool{
		root:                               true,
		filepath.Join(root, "var/lib/rpm"): true,
		filepath.Join(root, "var/../usr"):  true,
		filepath.Join(root, "../x"):        false,
		filepath.Join(root, "..r"):         true,
		"/etc":                             false,
	} {
		if got := withinRoot(root, p); got != want {
			t.Errorf("withinRoot(%q)=%v want %v", p, got, want)
		}
	}
}

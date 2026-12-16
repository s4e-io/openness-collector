package swinv

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultMaxScanBytes = 256 << 20 // product binaries can be large (oracle ~400MB)
	scanChunk           = 1 << 20
	scanOverlap         = 512
	maxGlobMatches      = 64
	maxSelectMatches    = 512 // select: max globs (Oracle homes can hold many oneoffs)
	maxHomeFileBytes    = 1 << 20
)

// versionHit is one value a reader found, with where it came from so the
// resolver can judge it.
type versionHit struct {
	Source string `json:"source"` // reader type
	Path   string `json:"path"`   // file or registry path read
	Value  string `json:"value"`
	gap    string // reader gap, reported only when this hit is the version
}

// fileRegexFirst scans a file in bounded chunks and returns the first capture
// of the pattern. Scanning stops at maxBytes. Binary content is fine.
func fileRegexFirst(path string, r *Reader) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	limit := r.MaxBytes
	if limit <= 0 {
		limit = defaultMaxScanBytes
	}
	rd := bufio.NewReaderSize(io.LimitReader(f, limit), scanChunk)
	buf := make([]byte, 0, scanChunk+scanOverlap)
	chunk := make([]byte, scanChunk)
	for {
		n, err := rd.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if m := r.re.FindSubmatch(buf); m != nil && len(m) > 1 {
				return string(m[1]), true
			}
			if len(buf) > scanOverlap {
				buf = append(buf[:0], buf[len(buf)-scanOverlap:]...)
			}
		}
		if err != nil {
			return "", false
		}
	}
}

// fileRegexAll returns every distinct capture in a (small) text file, in
// order of first appearance. Used for patch lists.
func fileRegexAll(path string, r *Reader) []string {
	limit := r.MaxBytes
	if limit <= 0 {
		limit = 8 << 20
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range r.re.FindAllSubmatch(b, -1) {
		v := string(m[1])
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// dirNames matches the pattern against the base names of entries under a
// glob and returns the captures (sorted). Used for Oracle oneoff patch dirs.
func dirNames(globPath string, r *Reader) []string {
	matches, _ := filepath.Glob(globPath)
	var out []string
	seen := map[string]bool{}
	for _, m := range matches {
		base := filepath.Base(m)
		if sm := r.re.FindStringSubmatch(base); sm != nil && len(sm) > 1 && !seen[sm[1]] {
			seen[sm[1]] = true
			out = append(out, sm[1])
		}
		if len(out) >= maxGlobMatches {
			break
		}
	}
	sort.Strings(out)
	return out
}

// globUnder expands a pattern relative to a base directory. Absolute patterns
// are still joined under base so container roots stay sealed.
func globUnder(base, pattern string) []string { return globUnderN(base, pattern, maxGlobMatches) }

func globUnderN(base, pattern string, limit int) []string {
	pattern = strings.TrimLeft(pattern, `/\`)
	matches, err := filepath.Glob(filepath.Join(base, pattern))
	if err != nil || len(matches) == 0 {
		return nil
	}
	sort.Strings(matches)
	if len(matches) > limit {
		matches = matches[:limit]
	}
	return matches
}

// fileRegexMax returns the highest version captured by the pattern across
// all targets and all matches in each target, with the file it came from.
func fileRegexMax(targets []string, r *Reader) (string, string, bool) {
	best, bestPath := "", ""
	for _, t := range targets {
		for _, v := range fileRegexAll(t, r) {
			if best == "" || compareVersions(v, best) > 0 {
				best, bestPath = v, t
			}
		}
	}
	return best, bestPath, best != ""
}

// compareVersions compares dotted numeric versions ("19.32.0" > "19.4.1").
// Missing fields count as 0; non-numeric fields compare as strings.
func compareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		x, y := "0", "0"
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		xi, errX := strconv.Atoi(x)
		yi, errY := strconv.Atoi(y)
		switch {
		case errX == nil && errY == nil:
			if xi != yi {
				if xi < yi {
					return -1
				}
				return 1
			}
		case x != y:
			return strings.Compare(x, y)
		}
	}
	return 0
}

// homeFileDirs reads a home file (such as /etc/oratab) under root and
// returns the distinct captured directories, mapped under root, that exist.
// Lines starting with '#' are ignored.
func homeFileDirs(root string, h *HomeFile) (string, []string) {
	files := globUnder(root, h.Path)
	if len(files) == 0 {
		return "", nil
	}
	f, err := os.Open(files[0])
	if err != nil {
		return files[0], nil
	}
	defer f.Close()
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(f, maxHomeFileBytes))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := h.re.FindStringSubmatch(line)
		if len(m) < 2 || strings.TrimSpace(m[1]) == "" {
			continue
		}
		dir := filepath.Join(root, strings.TrimSpace(m[1]))
		key := normalizeKey(dir)
		if seen[key] || !existsDir(dir) {
			continue
		}
		seen[key] = true
		out = append(out, dir)
		if len(out) >= maxGlobMatches {
			break
		}
	}
	return files[0], out
}

func existsDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

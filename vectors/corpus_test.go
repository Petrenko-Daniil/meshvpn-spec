package vectors

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// suiteFiles returns every *.json under Dir() except testdata fixtures, as
// slash-separated paths relative to Dir() with the extension removed.
func suiteFiles(t *testing.T) []string {
	t.Helper()
	root := Dir()
	var names []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// inputs/ holds raw parser fixtures (JSON-shaped but not suites);
			// testdata/ holds deliberately broken loader fixtures.
			if d.Name() == "testdata" || d.Name() == "inputs" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".json") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		names = append(names, filepath.ToSlash(strings.TrimSuffix(rel, ".json")))
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(names) == 0 {
		t.Fatalf("no suite files under %s", root)
	}
	return names
}

// knownNameMismatch lists suites whose "suite" field differs from their file
// path. Vectors.Load(path) rejects them, so they can only be read with LoadFile.
// Renaming them changes spec vectors and needs its own commit plus a
// spec/CHANGELOG.md entry; until then, this list stops new mismatches from
// slipping in silently.
var knownNameMismatch = map[string]string{
	"crypto/blake2b_256":     "crypto/blake2b-256",
	"crypto/ed25519_rfc8032": "crypto/ed25519-rfc8032",
	"crypto/ed25519_zip215":  "crypto/ed25519-zip215",
	"crypto/hkdf_sha256":     "crypto/hkdf-sha256",
}

// Every committed vector file must be a well-formed suite whose "suite" field
// equals its path (except the known exceptions above). A file that silently
// fails to load would make the consuming test skip or pass vacuously.
func TestCorpusEverySuiteLoadsWithMatchingName(t *testing.T) {
	t.Parallel()
	for _, name := range suiteFiles(t) {
		s, err := Load(name)
		if err != nil {
			if want, ok := knownNameMismatch[name]; ok && strings.Contains(err.Error(), want) {
				continue
			}
			t.Errorf("suite %s: %v", name, err)
			continue
		}
		if s.Suite != name {
			t.Errorf("suite %s: name field %q", name, s.Suite)
		}
	}
}

// The generator named in a suite must exist, otherwise the "independent
// reference" claim cannot be checked. Generators are written as
// "spec/vectors/<path>", relative to the spec module root.
func TestCorpusGeneratorsExist(t *testing.T) {
	t.Parallel()
	specRoot := filepath.Dir(Dir())
	for _, name := range suiteFiles(t) {
		s, err := Load(name)
		if err != nil {
			continue // reported by TestCorpusEverySuiteLoadsWithMatchingName
		}
		// The generator field may carry arguments or a comment after the path.
		fields := strings.Fields(s.Generator)
		if len(fields) == 0 {
			t.Errorf("suite %s: empty generator", name)
			continue
		}
		gen := filepath.FromSlash(strings.TrimPrefix(fields[0], "spec/"))
		if _, err := os.Stat(filepath.Join(specRoot, gen)); err != nil {
			t.Errorf("suite %s: generator %q: %v", name, s.Generator, err)
		}
	}
}

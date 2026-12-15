// Package vectors loads reference test vectors from spec/vectors.
//
// The file format is described in spec/vectors/README.md. Vector files are
// located relative to this package's source directory (via runtime.Caller),
// so tests in any module of the workspace can load them without knowing the
// repository layout.
//
// Typical use in a test:
//
//	suite := vectors.MustLoad(t, "cbor/canonical")
//	suite.Run(t, func(t *testing.T, c vectors.Case) {
//		var in vectors.Hex
//		c.MustInput(t, "cbor", &in)
//		...
//	})
package vectors

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Hex is a byte string that is represented in JSON as a lowercase hex string
// without a prefix. Uppercase digits, odd lengths and prefixes are rejected so
// that vector files stay canonical.
type Hex []byte

// UnmarshalJSON implements json.Unmarshaler.
func (h *Hex) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("hex: expected a JSON string: %w", err)
	}
	if s != strings.ToLower(s) {
		return fmt.Errorf("hex: %q must be lowercase", s)
	}
	v, err := hex.DecodeString(s)
	if err != nil {
		return fmt.Errorf("hex: %q: %w", s, err)
	}
	*h = v
	return nil
}

// MarshalJSON implements json.Marshaler.
func (h Hex) MarshalJSON() ([]byte, error) {
	return json.Marshal(hex.EncodeToString(h))
}

// String returns the lowercase hex form.
func (h Hex) String() string { return hex.EncodeToString(h) }

// Suite is one vector file.
type Suite struct {
	Suite       string `json:"suite"`
	Version     int    `json:"version"`
	Spec        string `json:"spec"`
	Generator   string `json:"generator"`
	Description string `json:"description"`
	Cases       []Case `json:"cases"`

	// Path is the absolute path of the file the suite was loaded from.
	Path string `json:"-"`
}

// Case is one test case of a suite. Input and Expect keep raw JSON so that
// each consumer decodes fields into the types it needs.
type Case struct {
	Name    string                     `json:"name"`
	Comment string                     `json:"comment,omitempty"`
	Input   map[string]json.RawMessage `json:"input"`
	Expect  map[string]json.RawMessage `json:"expect"`
}

// ErrMissingField is wrapped by errors for absent input/expect fields.
var ErrMissingField = errors.New("missing field")

// Dir returns the absolute path of the spec/vectors directory.
func Dir() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		panic("vectors: runtime.Caller failed")
	}
	return filepath.Dir(file)
}

// Load reads the suite with the given relative name, e.g. "cbor/canonical"
// (the ".json" extension is optional), from the spec/vectors directory.
func Load(name string) (*Suite, error) {
	if filepath.IsAbs(name) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("vectors: suite name %q must be relative and stay inside spec/vectors", name)
	}
	name = strings.TrimSuffix(name, ".json")
	return LoadFile(filepath.Join(Dir(), filepath.FromSlash(name)+".json"), name)
}

// LoadFile reads a suite from an explicit path. If wantName is not empty, the
// "suite" field of the file must equal it.
func LoadFile(path, wantName string) (*Suite, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("vectors: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s Suite
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("vectors: %s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("vectors: %s: trailing data after the suite object", path)
	}
	s.Path = path
	if err := s.validate(wantName); err != nil {
		return nil, fmt.Errorf("vectors: %s: %w", path, err)
	}
	return &s, nil
}

func (s *Suite) validate(wantName string) error {
	if s.Suite == "" {
		return errors.New(`"suite" is empty`)
	}
	if wantName != "" && s.Suite != wantName {
		return fmt.Errorf(`"suite" is %q, want %q (must match the file path)`, s.Suite, wantName)
	}
	if s.Version < 1 {
		return fmt.Errorf(`"version" must be >= 1, got %d`, s.Version)
	}
	if s.Generator == "" {
		return errors.New(`"generator" is empty: vectors must name their independent generator`)
	}
	if len(s.Cases) == 0 {
		return errors.New("no cases")
	}
	seen := make(map[string]bool, len(s.Cases))
	for i, c := range s.Cases {
		if c.Name == "" {
			return fmt.Errorf("case #%d has no name", i)
		}
		if seen[c.Name] {
			return fmt.Errorf("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true
		if c.Expect == nil {
			return fmt.Errorf("case %q has no expect object", c.Name)
		}
	}
	return nil
}

// MustLoad is Load for tests: it fails the test on error.
func MustLoad(tb testing.TB, name string) *Suite {
	tb.Helper()
	s, err := Load(name)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// Run runs fn for every case as a subtest named after the case.
func (s *Suite) Run(t *testing.T, fn func(t *testing.T, c Case)) {
	t.Helper()
	for _, c := range s.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.Comment != "" {
				t.Log(c.Comment)
			}
			fn(t, c)
		})
	}
}

// Case looks up a case by name.
func (s *Suite) Case(name string) (Case, bool) {
	for _, c := range s.Cases {
		if c.Name == name {
			return c, true
		}
	}
	return Case{}, false
}

// GetInput decodes input field key into dst.
func (c Case) GetInput(key string, dst any) error { return c.field("input", c.Input, key, dst) }

// GetExpect decodes expect field key into dst.
func (c Case) GetExpect(key string, dst any) error { return c.field("expect", c.Expect, key, dst) }

// HasInput reports whether input field key is present.
func (c Case) HasInput(key string) bool { _, ok := c.Input[key]; return ok }

// HasExpect reports whether expect field key is present.
func (c Case) HasExpect(key string) bool { _, ok := c.Expect[key]; return ok }

// ExpectError returns the expected error code of a negative case.
func (c Case) ExpectError() (code string, ok bool) {
	if !c.HasExpect("error") {
		return "", false
	}
	if err := c.GetExpect("error", &code); err != nil {
		return "", false
	}
	return code, true
}

// MustInput is GetInput that fails the test on error.
func (c Case) MustInput(tb testing.TB, key string, dst any) {
	tb.Helper()
	if err := c.GetInput(key, dst); err != nil {
		tb.Fatal(err)
	}
}

// MustExpect is GetExpect that fails the test on error.
func (c Case) MustExpect(tb testing.TB, key string, dst any) {
	tb.Helper()
	if err := c.GetExpect(key, dst); err != nil {
		tb.Fatal(err)
	}
}

func (c Case) field(section string, m map[string]json.RawMessage, key string, dst any) error {
	raw, ok := m[key]
	if !ok {
		return fmt.Errorf("case %q: %s.%s: %w", c.Name, section, key, ErrMissingField)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("case %q: %s.%s: decode into %T: %w", c.Name, section, key, dst, err)
	}
	return nil
}

package vectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestHexUnmarshal(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []byte
		ok   bool
	}{
		{`""`, []byte{}, true},
		{`"00ff"`, []byte{0, 0xff}, true},
		{`"00FF"`, nil, false},
		{`"0"`, nil, false},
		{`"0x00"`, nil, false},
		{`"zz"`, nil, false},
		{`12`, nil, false},
	} {
		var h Hex
		err := json.Unmarshal([]byte(tc.in), &h)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && !bytes.Equal(h, tc.want) {
			t.Errorf("%s: got %x want %x", tc.in, h, tc.want)
		}
	}
}

func TestHexMarshal(t *testing.T) {
	b, err := json.Marshal(Hex{0xab, 0x01})
	if err != nil || string(b) != `"ab01"` {
		t.Fatalf("got %s, %v", b, err)
	}
}

func TestLoadSample(t *testing.T) {
	s := MustLoad(t, "testdata/sample")
	if s.Suite != "testdata/sample" || len(s.Cases) != 2 {
		t.Fatalf("unexpected suite %+v", s)
	}
	if _, err := Load("testdata/sample.json"); err != nil {
		t.Fatalf("with extension: %v", err)
	}
	c, ok := s.Case("positive")
	if !ok {
		t.Fatal("case positive not found")
	}
	var b Hex
	c.MustInput(t, "bytes", &b)
	if !bytes.Equal(b, []byte{0, 0xff, 0x10}) {
		t.Fatalf("bytes = %x", b)
	}
	var text string
	c.MustInput(t, "text", &text)
	var n int64
	c.MustInput(t, "n", &n)
	var big json.Number
	c.MustInput(t, "big", &big)
	if text != "hi" || n != 42 || big.String() != "18446744073709551615" {
		t.Fatalf("got %q %d %s", text, n, big)
	}
	if _, ok := c.ExpectError(); ok {
		t.Fatal("positive case reports an error")
	}
	if !c.HasExpect("out") || c.HasInput("nope") {
		t.Fatal("Has* wrong")
	}

	err := c.GetInput("nope", &text)
	if !errors.Is(err, ErrMissingField) || !strings.Contains(err.Error(), `"positive"`) {
		t.Fatalf("missing field error: %v", err)
	}
	err = c.GetInput("text", &n)
	if err == nil || !strings.Contains(err.Error(), "input.text") {
		t.Fatalf("type error: %v", err)
	}

	neg, _ := s.Case("negative")
	if code, ok := neg.ExpectError(); !ok || code != "bad_thing" {
		t.Fatalf("ExpectError = %q, %v", code, ok)
	}
}

func TestRunNamesSubtests(t *testing.T) {
	s := MustLoad(t, "testdata/sample")
	var names []string
	s.Run(t, func(t *testing.T, c Case) {
		names = append(names, c.Name)
		if !strings.HasSuffix(t.Name(), "/"+c.Name) {
			t.Errorf("subtest name %q", t.Name())
		}
	})
	if strings.Join(names, ",") != "positive,negative" {
		t.Fatalf("ran %v", names)
	}
}

func TestLoadRejects(t *testing.T) {
	for _, name := range []string{
		"testdata/dup",
		"testdata/wrongname",
		"testdata/unknownfield",
		"testdata/nogen",
		"testdata/missing",
		"../vectors/testdata/sample",
		"/etc/passwd",
	} {
		if _, err := Load(name); err == nil {
			t.Errorf("Load(%q) succeeded, want error", name)
		}
	}
}

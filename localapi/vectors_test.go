package localapi

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"meshvpn.local/spec/vectors"
)

func assertCodeErrorDetails(t *testing.T, err error, wantCode string, wantDetails map[string]int) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %q", wantCode)
	}
	var ce *CodeError
	if !errors.As(err, &ce) {
		t.Fatalf("got %T (%v), want *CodeError %q", err, err, wantCode)
	}
	if ce.Code != wantCode {
		t.Fatalf("got code %q (%s), want %q", ce.Code, ce.Message, wantCode)
	}
	for k, want := range wantDetails {
		got, ok := ce.Details[k]
		if !ok {
			t.Fatalf("error %q missing details.%s", wantCode, k)
		}
		if gotInt, ok := got.(int); !ok || gotInt != want {
			t.Fatalf("error %q details.%s = %v (%T), want %d", wantCode, k, got, got, want)
		}
	}
}

func maxBytesForDirection(t *testing.T, dir string) uint32 {
	t.Helper()
	switch dir {
	case "request":
		return DefaultMaxRequestBytes
	case "bundle_request":
		return MaxBundleRequestBytes
	case "agent":
		return MaxAgentFrameBytes
	default:
		t.Fatalf("unknown direction %q", dir)
		return 0
	}
}

func TestVectorsFraming(t *testing.T) {
	suite := vectors.MustLoad(t, "localapi/framing")
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		var dir string
		c.MustInput(t, "direction", &dir)
		maxBytes := maxBytesForDirection(t, dir)

		if wantErr, isNeg := c.ExpectError(); isNeg {
			var wantDetails map[string]int
			if c.HasExpect("max_bytes") {
				var mb int
				c.MustExpect(t, "max_bytes", &mb)
				wantDetails = map[string]int{"max_bytes": mb}
			}
			if c.HasInput("declared_len") {
				var dl uint32
				c.MustInput(t, "declared_len", &dl)
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], dl)
				_, err := ReadFrame(&headerThenPanicReader{hdr: hdr[:]}, maxBytes)
				assertCodeErrorDetails(t, err, wantErr, wantDetails)
				return
			}
			var raw vectors.Hex
			c.MustInput(t, "frame_hex", &raw)
			_, err := ReadFrame(bytes.NewReader(raw), maxBytes)
			assertCodeErrorDetails(t, err, wantErr, wantDetails)
			return
		}

		if c.HasInput("declared_len") {
			var dl uint32
			c.MustInput(t, "declared_len", &dl)
			if dl == 0 || dl > maxBytes {
				t.Fatalf("declared_len %d outside (0, %d]", dl, maxBytes)
			}
			body := bytes.Repeat([]byte(" "), int(dl))
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], dl)
			got, err := ReadFrame(bytes.NewReader(append(hdr[:], body...)), maxBytes)
			if err != nil {
				t.Fatalf("ReadFrame boundary len %d: %v", dl, err)
			}
			if int64(len(got)) != int64(dl) {
				t.Fatalf("got len %d, want %d", len(got), dl)
			}
			return
		}

		var raw vectors.Hex
		c.MustInput(t, "frame_hex", &raw)
		got, err := ReadFrame(bytes.NewReader(raw), maxBytes)
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		var wantBody string
		c.MustExpect(t, "body_utf8", &wantBody)
		if string(got) != wantBody {
			t.Fatalf("got body %q, want %q", got, wantBody)
		}
	})
}

func synthRequest(t *testing.T, kind string) []byte {
	t.Helper()
	switch kind {
	case "invite_max":
		return []byte(`{"v":1,"id":"imp-max","cmd":"import","params":{"kind":"invite","payload":"` + strings.Repeat("a", MaxInvitePayloadBytes) + `"}}`)
	case "invite_oversized":
		return []byte(`{"v":1,"id":"imp-big","cmd":"import","params":{"kind":"invite","payload":"` + strings.Repeat("a", MaxInvitePayloadBytes+1) + `"}}`)
	case "status_oversized_frame":
		return []byte(`{"v":1,"id":"st-big","cmd":"status","params":{"x":"` + strings.Repeat("a", DefaultMaxRequestBytes) + `"}}`)
	case "bundle_decoded_oversized":
		b := make([]byte, MaxBundleDecodedBytes+1)
		b64 := base64.StdEncoding.EncodeToString(b)
		return []byte(`{"v":1,"id":"imp-big","cmd":"import","params":{"kind":"bundle","payload":"` + b64 + `"}}`)
	default:
		t.Fatalf("unknown synth request %q", kind)
		return nil
	}
}

func caseRawBytes(t *testing.T, c vectors.Case) []byte {
	t.Helper()
	if c.HasInput("synth") {
		var kind string
		c.MustInput(t, "synth", &kind)
		return synthRequest(t, kind)
	}
	if c.HasInput("raw_hex") {
		var h vectors.Hex
		c.MustInput(t, "raw_hex", &h)
		return h
	}
	var s string
	c.MustInput(t, "raw_json", &s)
	return []byte(s)
}

func TestVectorsRequests(t *testing.T) {
	suite := vectors.MustLoad(t, "localapi/requests")
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		raw := caseRawBytes(t, c)
		if wantErr, isNeg := c.ExpectError(); isNeg {
			var wantDetails map[string]int
			if c.HasExpect("details") {
				c.MustExpect(t, "details", &wantDetails)
			}
			_, err := DecodeRequest(raw)
			assertCodeErrorDetails(t, err, wantErr, wantDetails)
			return
		}
		req, err := DecodeRequest(raw)
		if err != nil {
			t.Fatalf("DecodeRequest: %v", err)
		}
		var wantV int
		var wantID, wantCmd string
		c.MustExpect(t, "v", &wantV)
		c.MustExpect(t, "id", &wantID)
		c.MustExpect(t, "cmd", &wantCmd)
		if req.V != wantV || req.ID != wantID || req.Cmd != wantCmd {
			t.Fatalf("got (%d, %q, %q), want (%d, %q, %q)", req.V, req.ID, req.Cmd, wantV, wantID, wantCmd)
		}
		if c.HasExpect("replace") {
			var wantReplace bool
			c.MustExpect(t, "replace", &wantReplace)
			ip, ok := req.Decoded.(*ImportParams)
			if !ok || ip.Replace != wantReplace {
				t.Fatalf("ImportParams.Replace mismatch: %#v, want %v", req.Decoded, wantReplace)
			}
		}
		if c.HasExpect("decoded_bundle_len") {
			var wantLen int
			c.MustExpect(t, "decoded_bundle_len", &wantLen)
			ip, ok := req.Decoded.(*ImportParams)
			if !ok || len(ip.DecodedBundle) != wantLen {
				t.Fatalf("DecodedBundle len mismatch: %#v, want %d", req.Decoded, wantLen)
			}
		}
	})
}

func TestVectorsResponses(t *testing.T) {
	suite := vectors.MustLoad(t, "localapi/responses")
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		raw := caseRawBytes(t, c)
		if wantErr, isNeg := c.ExpectError(); isNeg {
			_, err := DecodeResponse(raw)
			assertCodeErrorDetails(t, err, wantErr, nil)
			return
		}
		resp, err := DecodeResponse(raw)
		if err != nil {
			t.Fatalf("DecodeResponse: %v", err)
		}
		var wantV int
		var wantID string
		var wantOK bool
		c.MustExpect(t, "v", &wantV)
		c.MustExpect(t, "id", &wantID)
		c.MustExpect(t, "resp_ok", &wantOK)
		if resp.V != wantV || resp.ID != wantID || resp.OK != wantOK {
			t.Fatalf("got (%d, %q, %v), want (%d, %q, %v)", resp.V, resp.ID, resp.OK, wantV, wantID, wantOK)
		}
		if c.HasExpect("code") {
			var wantCode string
			var wantRetry bool
			c.MustExpect(t, "code", &wantCode)
			c.MustExpect(t, "retryable", &wantRetry)
			if resp.Error == nil || resp.Error.Code != wantCode || resp.Error.Retryable != wantRetry {
				t.Fatalf("error = %#v, want (%q, %v)", resp.Error, wantCode, wantRetry)
			}
		}
		if c.HasExpect("api_min") {
			sr, err := DecodeStatusReport(resp.Result)
			if err != nil {
				t.Fatalf("DecodeStatusReport: %v", err)
			}
			var wantMin, wantMax int
			c.MustExpect(t, "api_min", &wantMin)
			c.MustExpect(t, "api_max", &wantMax)
			if sr.APIMin == nil || *sr.APIMin != wantMin || sr.APIMax == nil || *sr.APIMax != wantMax {
				t.Fatalf("api_min/api_max mismatch: %v/%v, want %d/%d", sr.APIMin, sr.APIMax, wantMin, wantMax)
			}
		}
	})
}

func TestVectorsEvents(t *testing.T) {
	suite := vectors.MustLoad(t, "localapi/events")
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		raw := caseRawBytes(t, c)
		if wantErr, isNeg := c.ExpectError(); isNeg {
			_, err := DecodeEvent(raw)
			assertCodeErrorDetails(t, err, wantErr, nil)
			return
		}
		ev, err := DecodeEvent(raw)
		if err != nil {
			t.Fatalf("DecodeEvent: %v", err)
		}
		var wantV int
		var wantID, wantEvent, wantTS string
		var wantSeq, wantDropped uint64
		c.MustExpect(t, "v", &wantV)
		c.MustExpect(t, "id", &wantID)
		c.MustExpect(t, "event", &wantEvent)
		c.MustExpect(t, "seq", &wantSeq)
		c.MustExpect(t, "ts", &wantTS)
		c.MustExpect(t, "dropped", &wantDropped)
		if ev.V != wantV || ev.ID != wantID || ev.Event != wantEvent || ev.Seq != wantSeq || ev.TS != wantTS || ev.Dropped != wantDropped {
			t.Fatalf("event mismatch: got %+v", ev)
		}
		if _, err := json.Marshal(ev); err != nil {
			t.Fatalf("remarshal event: %v", err)
		}
	})
}

func TestVectorsSecrets(t *testing.T) {
	suite := vectors.MustLoad(t, "localapi/secrets")
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		raw := caseRawBytes(t, c)
		err := AuditAgentMessage(raw)
		if wantErr, isNeg := c.ExpectError(); isNeg {
			if err == nil {
				t.Fatalf("AuditAgentMessage passed, want %s", wantErr)
			}
			return
		}
		if err != nil {
			t.Fatalf("AuditAgentMessage failed on clean message: %v", err)
		}
	})
}

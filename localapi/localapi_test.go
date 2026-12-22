package localapi

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

type headerThenPanicReader struct {
	hdr  []byte
	sent bool
}

func (r *headerThenPanicReader) Read(p []byte) (int, error) {
	if r.sent {
		return 0, errors.New("must not read body after rejecting oversized length")
	}
	n := copy(p, r.hdr)
	r.hdr = r.hdr[n:]
	if len(r.hdr) == 0 {
		r.sent = true
	}
	return n, nil
}

func requireCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want code %q", wantCode)
	}
	var ce *CodeError
	if !errors.As(err, &ce) {
		t.Fatalf("got error %T (%v), want *CodeError %q", err, err, wantCode)
	}
	if ce.Code != wantCode {
		t.Fatalf("got code %q (%v), want %q", ce.Code, ce.Message, wantCode)
	}
}

func TestReadWriteFrame(t *testing.T) {
	body := []byte(`{"v":1,"id":"req-1","cmd":"status","params":{}}`)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, body, DefaultMaxRequestBytes); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf, DefaultMaxRequestBytes)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q, want %q", got, body)
	}
}

func TestReadFrameNegative(t *testing.T) {
	t.Run("zero_length", func(t *testing.T) {
		var hdr [4]byte
		_, err := ReadFrame(bytes.NewReader(hdr[:]), DefaultMaxRequestBytes)
		requireCode(t, err, ErrInvalidRequest)
	})
	t.Run("oversized_no_body_read", func(t *testing.T) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], MaxBundleRequestBytes+1)
		_, err := ReadFrame(&headerThenPanicReader{hdr: hdr[:]}, MaxBundleRequestBytes)
		requireCode(t, err, ErrPayloadTooLarge)
		var ce *CodeError
		errors.As(err, &ce)
		if ce.Details["max_bytes"] != MaxBundleRequestBytes {
			t.Fatalf("max_bytes = %v, want %d", ce.Details["max_bytes"], MaxBundleRequestBytes)
		}
	})
	t.Run("truncated_header", func(t *testing.T) {
		_, err := ReadFrame(bytes.NewReader([]byte{0, 0, 1}), DefaultMaxRequestBytes)
		requireCode(t, err, ErrInvalidRequest)
	})
	t.Run("truncated_body", func(t *testing.T) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 10)
		_, err := ReadFrame(io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader([]byte("{}"))), DefaultMaxRequestBytes)
		requireCode(t, err, ErrInvalidRequest)
	})
	t.Run("bad_utf8", func(t *testing.T) {
		bad := []byte{0xff, 0xfe, 0xfd}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 3)
		_, err := ReadFrame(io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader(bad)), DefaultMaxRequestBytes)
		requireCode(t, err, ErrInvalidRequest)
	})
	t.Run("encode_rejects_bad_utf8", func(t *testing.T) {
		_, err := EncodeFrame([]byte{0x80}, DefaultMaxRequestBytes)
		requireCode(t, err, ErrInvalidRequest)
	})
}

func TestDecodeRequestValidAndNegative(t *testing.T) {
	validBundle := base64.StdEncoding.EncodeToString([]byte("fake-cbor-bundle-bytes"))
	valid := []struct {
		name string
		raw  string
		cmd  string
	}{
		{"status", `{"v":1,"id":"req-1","cmd":"status","params":{}}`, CmdStatus},
		{"status_omitted_params", `{"v":1,"id":"req_2.a","cmd":"status"}`, CmdStatus},
		{"connect", `{"v":1,"id":"req-3","cmd":"connect","params":{}}`, CmdConnect},
		{"disconnect", `{"v":1,"id":"req-4","cmd":"disconnect","params":{}}`, CmdDisconnect},
		{"events_all", `{"v":1,"id":"sub-1","cmd":"events","params":{}}`, CmdEvents},
		{"events_filtered", `{"v":1,"id":"sub-2","cmd":"events","params":{"types":["status_changed","heartbeat"]}}`, CmdEvents},
		{"import_invite", `{"v":1,"id":"imp-1","cmd":"import","params":{"kind":"invite","payload":"meshvpn-invite:ZmFrZQ"}}`, CmdImport},
		{"import_invite_replace_true", `{"v":1,"id":"imp-2","cmd":"import","params":{"kind":"invite","payload":"meshvpn-invite:ZmFrZQ","replace":true}}`, CmdImport},
		{"import_bundle", `{"v":1,"id":"imp-3","cmd":"import","params":{"kind":"bundle","payload":"` + validBundle + `"}}`, CmdImport},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			req, err := DecodeRequest([]byte(tc.raw))
			if err != nil {
				t.Fatalf("DecodeRequest(%s): %v", tc.raw, err)
			}
			if req.Cmd != tc.cmd {
				t.Fatalf("cmd = %q, want %q", req.Cmd, tc.cmd)
			}
		})
	}

	neg := []struct {
		name string
		raw  []byte
		code string
	}{
		{"missing_v", []byte(`{"id":"r1","cmd":"status"}`), ErrUnsupportedVersion},
		{"v_zero", []byte(`{"v":0,"id":"r1","cmd":"status"}`), ErrUnsupportedVersion},
		{"v_two", []byte(`{"v":2,"id":"r1","cmd":"status"}`), ErrUnsupportedVersion},
		{"v_float", []byte(`{"v":1.0,"id":"r1","cmd":"status"}`), ErrUnsupportedVersion},
		{"v_string", []byte(`{"v":"1","id":"r1","cmd":"status"}`), ErrUnsupportedVersion},
		{"v_bool", []byte(`{"v":true,"id":"r1","cmd":"status"}`), ErrUnsupportedVersion},
		{"v_null", []byte(`{"v":null,"id":"r1","cmd":"status"}`), ErrUnsupportedVersion},
		{"unknown_cmd", []byte(`{"v":1,"id":"r1","cmd":"exec"}`), ErrUnknownCommand},
		{"bad_id_empty", []byte(`{"v":1,"id":"","cmd":"status"}`), ErrInvalidRequest},
		{"bad_id_space", []byte(`{"v":1,"id":"bad id","cmd":"status"}`), ErrInvalidRequest},
		{"bad_id_len65", []byte(`{"v":1,"id":"` + strings.Repeat("a", 65) + `","cmd":"status"}`), ErrInvalidRequest},
		{"unknown_envelope_field", []byte(`{"v":1,"id":"r1","cmd":"status","extra":1}`), ErrInvalidRequest},
		{"unknown_param_field", []byte(`{"v":1,"id":"r1","cmd":"connect","params":{"dns":"192.0.2.1"}}`), ErrInvalidRequest},
		{"wrong_case_key", []byte(`{"v":1,"id":"r1","Cmd":"status"}`), ErrInvalidRequest},
		{"duplicate_key", []byte(`{"v":1,"id":"r1","cmd":"status","cmd":"connect"}`), ErrInvalidRequest},
		{"params_null", []byte(`{"v":1,"id":"r1","cmd":"status","params":null}`), ErrInvalidRequest},
		{"non_object", []byte(`["status"]`), ErrInvalidRequest},
		{"trailing_garbage", []byte(`{"v":1,"id":"r1","cmd":"status"}{}`), ErrInvalidRequest},
		{"bad_utf8", []byte("{\"v\":1,\"id\":\"r1\",\"cmd\":\"status\",\"x\":\"\xff\"}"), ErrInvalidRequest},
		{"events_unknown_type", []byte(`{"v":1,"id":"r1","cmd":"events","params":{"types":["bogus"]}}`), ErrInvalidRequest},
		{"invite_too_large", []byte(`{"v":1,"id":"r1","cmd":"import","params":{"kind":"invite","payload":"` + strings.Repeat("a", MaxInvitePayloadBytes+1) + `"}}`), ErrPayloadTooLarge},
		{"bundle_bad_base64", []byte(`{"v":1,"id":"r1","cmd":"import","params":{"kind":"bundle","payload":"not-base64!!!"}}`), ErrInvalidRequest},
		{"bundle_whitespace", []byte(`{"v":1,"id":"r1","cmd":"import","params":{"kind":"bundle","payload":"ZmFr\nZQ=="}}`), ErrInvalidRequest},
		{"bundle_unpadded", []byte(`{"v":1,"id":"r1","cmd":"import","params":{"kind":"bundle","payload":"ZmFrZQ"}}`), ErrInvalidRequest},
		{"status_oversized_frame", []byte(`{"v":1,"id":"r1","cmd":"status","params":{"x":"` + strings.Repeat("a", DefaultMaxRequestBytes) + `"}}`), ErrPayloadTooLarge},
	}
	for _, tc := range neg {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeRequest(tc.raw)
			requireCode(t, err, tc.code)
		})
	}
}

func TestDecodeResponseEventAndIgnoreUnknown(t *testing.T) {
	respRaw := []byte(`{"v":1,"id":"r1","ok":true,"future_field":"ignored","result":{"state":"connected","running":true,"uptime_seconds":10,"server":"n1","transport":"vless-reality","last_error":"","api_min":1,"api_max":1,"extra_nested":true}}`)
	resp, err := DecodeResponse(respRaw)
	if err != nil {
		t.Fatalf("DecodeResponse: %v", err)
	}
	sr, err := DecodeStatusReport(resp.Result)
	if err != nil {
		t.Fatalf("DecodeStatusReport: %v", err)
	}
	if sr.StartedAt != nil || sr.UpdatedAt != nil || sr.BundleSoftExpiryAt != nil {
		t.Fatalf("expected omitted zero timestamps to be nil")
	}
	if b, err := json.Marshal(sr); err != nil {
		t.Fatalf("marshal status: %v", err)
	} else if strings.Contains(string(b), "0001-01-01") {
		t.Fatalf("zero timestamp leaked into marshaled status: %s", b)
	}

	evRaw := []byte(`{"v":1,"id":"sub-1","event":"warning","seq":1,"ts":"2026-12-22T12:00:00Z","dropped":0,"future":1,"data":{"code":"soft_expiry","message":"bundle nearing soft expiry","more":2}}`)
	ev, err := DecodeEvent(evRaw)
	if err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
	if ev.Event != EventWarning || ev.Seq != 1 {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if err := AuditAgentMessage(respRaw); err != nil {
		t.Fatalf("AuditAgentMessage(clean resp): %v", err)
	}
	if err := AuditAgentMessage(evRaw); err != nil {
		t.Fatalf("AuditAgentMessage(clean ev): %v", err)
	}
}

func TestAuditAgentMessageDetectsSecrets(t *testing.T) {
	bad := []string{
		`{"v":1,"id":"r1","ok":true,"result":{"state":"stopped","running":false,"uptime_seconds":0,"server":"","transport":"","last_error":"","bundle_token":"fake"}}`,
		`{"v":1,"id":"r1","ok":false,"error":{"code":"internal_error","message":"dial tcp 198.51.100.10:443 failed","retryable":true}}`,
		`{"v":1,"id":"r1","ok":false,"error":{"code":"internal_error","message":"connect 2001:db8::1 failed","retryable":true}}`,
		`{"v":1,"id":"r1","ok":false,"error":{"code":"internal_error","message":"dial [2001:db8::1]:443 failed","retryable":true}}`,
		`{"v":1,"id":"r1","ok":false,"error":{"code":"internal_error","message":"fetch https://authority.example.invalid/v1/bundle failed","retryable":true}}`,
		`{"v":1,"id":"r1","ok":false,"error":{"code":"invalid_input","message":"bad meshvpn-invite:ZmFrZQ","retryable":false}}`,
		`{"v":1,"id":"r1","ok":false,"error":{"code":"internal_error","message":"open /var/lib/meshvpn/device.key denied","retryable":false}}`,
		`{"v":1,"id":"r1","ok":false,"error":{"code":"internal_error","message":"goroutine 1 [running]: main.run()","retryable":true}}`,
	}
	for i, raw := range bad {
		if err := AuditAgentMessage([]byte(raw)); err == nil {
			t.Errorf("case %d: AuditAgentMessage unexpectedly passed for %s", i, raw)
		}
	}
}

func TestAuditAgentMessageScansEveryString(t *testing.T) {
	event := func(data string) string {
		return `{"v":1,"id":"sub-1","event":"path_changed","seq":1,"ts":"2026-12-22T12:00:00.5Z","dropped":0,"data":` + data + `}`
	}
	bad := []string{
		"198.51.100.10", "198.51.100.10:443", "server=198.51.100.10", "n1/reality@198.51.100.10",
		"192.0.2.0/24", "2001:db8::1", "[2001:db8::1]:443", "2001:db8::", "::1", "addr:2001:db8::1",
		"dial 2001:db8::1: refused", "https://a.example.invalid", "tcp://a.example.invalid",
		"vless:x@a.example.invalid", "/etc/meshvpn/paths.json",
	}
	for _, v := range bad {
		for _, raw := range []string{
			event(`{"server":"` + v + `"}`),
			event(`{"path_id":"` + v + `"}`),
			event(`{"future":{"list":["` + v + `"]}}`),
			event(`{"` + v + `":1}`),
		} {
			if err := AuditAgentMessage([]byte(raw)); err == nil {
				t.Errorf("AuditAgentMessage passed: %s", raw)
			}
		}
	}

	good := []string{
		"", "n1", "n1/reality", "n1/hy2@chain-1", "reality.sni1.addr0", "vless-reality", "1.2.3",
		"2026-12-22T12:00:00Z", "2026-12-22T12:00:00.123456789Z", "at 12:00:00", "status: ok",
		"00000000-0000-4000-8000-000000000001", "localapi::decode",
	}
	for _, v := range good {
		if err := AuditAgentMessage([]byte(event(`{"server":"` + v + `"}`))); err != nil {
			t.Errorf("AuditAgentMessage(%q): %v", v, err)
		}
	}

	// The correlation id is chosen by the client and echoed back to it.
	if err := AuditAgentMessage([]byte(`{"v":1,"id":"192.0.2.1","ok":true,"result":{}}`)); err != nil {
		t.Errorf("echoed id: %v", err)
	}
	if err := AuditAgentMessage([]byte(`{"v":1,"id":"r1","ok":true,"result":{"id":"192.0.2.1"}}`)); err == nil {
		t.Error("nested id with address passed")
	}
}

func TestAuditAgentMessageSizeCap(t *testing.T) {
	raw := []byte(`{"v":1,"id":"r1","ok":true,"result":{}}`)
	raw = append(raw, bytes.Repeat([]byte(" "), MaxAgentFrameBytes-len(raw))...)
	if err := AuditAgentMessage(raw); err != nil {
		t.Fatalf("at cap: %v", err)
	}
	requireCode(t, AuditAgentMessage(append(raw, ' ')), ErrPayloadTooLarge)
}

func TestDecodeRequestRejectsEmptyEventTypes(t *testing.T) {
	_, err := DecodeRequest([]byte(`{"v":1,"id":"r1","cmd":"events","params":{"types":[]}}`))
	requireCode(t, err, ErrInvalidRequest)
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestWriteFrameShortWrite(t *testing.T) {
	err := WriteFrame(shortWriter{}, []byte(`{}`), DefaultMaxRequestBytes)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("got %v, want io.ErrShortWrite", err)
	}
}

package localapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DecodeRequest strictly decodes and validates a client -> agent request JSON
// body (ADR-0039 §3.2, §5, §6, §7, §8).
//
// Rejects invalid UTF-8, non-object JSON, trailing garbage, duplicate keys,
// wrong key casing, unknown fields, non-integer numbers for integer fields,
// unsupported versions, invalid IDs, unknown commands, and oversized payloads.
func DecodeRequest(raw []byte) (Request, error) {
	if len(raw) == 0 {
		return Request{}, newCodeError(ErrInvalidRequest, "empty request body")
	}
	if len(raw) > MaxBundleRequestBytes {
		return Request{}, newPayloadTooLargeError(MaxBundleRequestBytes, "request frame exceeds 12 MiB cap")
	}
	obj, err := parseStrictObject(raw)
	if err != nil {
		return Request{}, err
	}

	// Step 3: version check before other envelope checks (ADR-0039 §5).
	vRaw, hasV := obj["v"]
	if !hasV {
		return Request{}, newUnsupportedVersionError()
	}
	v, ok := parseStrictInt64(vRaw)
	if !ok || v < MinProtocolVersion || v > MaxProtocolVersion {
		return Request{}, newUnsupportedVersionError()
	}

	// Step 4: reject unknown envelope fields (ADR-0039 §5).
	if err := rejectUnknownKeys(obj, "v", "id", "cmd", "params"); err != nil {
		return Request{}, err
	}

	// Step 5: validate correlation ID.
	id, err := requireString(obj, "id")
	if err != nil {
		return Request{}, err
	}
	if !IsValidID(id) {
		return Request{}, newCodeError(ErrInvalidRequest, "invalid correlation id")
	}

	// Step 6: validate command.
	cmd, err := requireString(obj, "cmd")
	if err != nil {
		return Request{}, err
	}
	if !IsValidCommand(cmd) {
		return Request{}, newCodeError(ErrUnknownCommand, fmt.Sprintf("unknown command %q", cmd))
	}

	// Step 7: validate optional params object (absent defaults to {}).
	var paramsObj map[string]json.RawMessage
	var paramsRaw json.RawMessage
	if pRaw, hasP := obj["params"]; hasP {
		paramsObj, err = parseStrictObject(pRaw)
		if err != nil {
			return Request{}, newCodeError(ErrInvalidRequest, "params must be a JSON object")
		}
		paramsRaw = pRaw
	} else {
		paramsObj = map[string]json.RawMessage{}
		paramsRaw = json.RawMessage(`{}`)
	}

	// Step 8 & 9: command-specific params validation and size caps.
	req := Request{
		V:      int(v),
		ID:     id,
		Cmd:    cmd,
		Params: paramsRaw,
	}

	switch cmd {
	case CmdStatus, CmdConnect, CmdDisconnect:
		if len(raw) > DefaultMaxRequestBytes {
			return Request{}, newPayloadTooLargeError(DefaultMaxRequestBytes, "request frame exceeds 128 KiB cap")
		}
		if len(paramsObj) != 0 {
			return Request{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("%s takes empty params", cmd))
		}
		req.Decoded = &EmptyParams{}

	case CmdEvents:
		if len(raw) > DefaultMaxRequestBytes {
			return Request{}, newPayloadTooLargeError(DefaultMaxRequestBytes, "request frame exceeds 128 KiB cap")
		}
		if err := rejectUnknownKeys(paramsObj, "types"); err != nil {
			return Request{}, err
		}
		ep := &EventsParams{}
		if tRaw, hasT := paramsObj["types"]; hasT {
			types, err := parseStrictStringArray(tRaw)
			if err != nil {
				return Request{}, newCodeError(ErrInvalidRequest, "events.types must be an array of strings")
			}
			if len(types) == 0 {
				return Request{}, newCodeError(ErrInvalidRequest, "events.types must not be empty")
			}
			for _, et := range types {
				if !IsValidEventType(et) {
					return Request{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("unknown event type %q", et))
				}
			}
			ep.Types = types
		}
		req.Decoded = ep

	case CmdImport:
		if err := rejectUnknownKeys(paramsObj, "kind", "payload", "replace"); err != nil {
			return Request{}, err
		}
		kind, err := requireString(paramsObj, "kind")
		if err != nil {
			return Request{}, err
		}
		if !IsValidImportKind(kind) {
			return Request{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("invalid import kind %q", kind))
		}
		if kind == ImportKindInvite && len(raw) > DefaultMaxRequestBytes {
			return Request{}, newPayloadTooLargeError(DefaultMaxRequestBytes, "invite request frame exceeds 128 KiB cap")
		}
		payload, err := requireString(paramsObj, "payload")
		if err != nil {
			return Request{}, err
		}
		if payload == "" {
			return Request{}, newCodeError(ErrInvalidRequest, "import.payload must not be empty")
		}
		replace := false
		if rRaw, hasR := paramsObj["replace"]; hasR {
			replace, ok = parseStrictBool(rRaw)
			if !ok {
				return Request{}, newCodeError(ErrInvalidRequest, "import.replace must be a boolean")
			}
		}
		ip := &ImportParams{
			Kind:    kind,
			Payload: payload,
			Replace: replace,
		}
		if kind == ImportKindInvite {
			if len(payload) > MaxInvitePayloadBytes {
				return Request{}, newPayloadTooLargeError(MaxInvitePayloadBytes, "invite payload exceeds 64 KiB cap")
			}
		} else {
			if strings.ContainsAny(payload, "\r\n \t") {
				return Request{}, newCodeError(ErrInvalidRequest, "bundle payload must be unformatted standard base64")
			}
			decoded, err := base64.StdEncoding.Strict().DecodeString(payload)
			if err != nil {
				return Request{}, newCodeError(ErrInvalidRequest, "bundle payload is not valid strict standard base64")
			}
			if len(decoded) > MaxBundleDecodedBytes {
				return Request{}, newPayloadTooLargeError(MaxBundleDecodedBytes, "decoded bundle payload exceeds 8 MiB cap")
			}
			ip.DecodedBundle = decoded
		}
		req.Decoded = ip
	}

	return req, nil
}

// DecodeAgentMessage decodes an agent -> client frame body as either a Response
// or an EventFrame (ADR-0039 §3.2, §5, §7). Exactly one of the returned
// pointers is non-nil on success.
func DecodeAgentMessage(raw []byte) (*Response, *EventFrame, error) {
	if len(raw) == 0 {
		return nil, nil, newCodeError(ErrInvalidRequest, "empty agent frame")
	}
	if len(raw) > MaxAgentFrameBytes {
		return nil, nil, newPayloadTooLargeError(MaxAgentFrameBytes, "agent frame exceeds 64 KiB cap")
	}
	obj, err := parseStrictObject(raw)
	if err != nil {
		return nil, nil, err
	}
	_, hasOK := obj["ok"]
	_, hasEvent := obj["event"]
	if hasOK && hasEvent {
		return nil, nil, newCodeError(ErrInvalidRequest, "envelope must not contain both ok and event")
	}
	if !hasOK && !hasEvent {
		return nil, nil, newCodeError(ErrInvalidRequest, "envelope must contain either ok or event")
	}
	if hasOK {
		resp, err := decodeResponseObj(obj)
		if err != nil {
			return nil, nil, err
		}
		return &resp, nil, nil
	}
	ev, err := decodeEventObj(obj)
	if err != nil {
		return nil, nil, err
	}
	return nil, &ev, nil
}

// DecodeResponse decodes an agent -> client response envelope, ignoring unknown
// optional fields per ADR-0039 §5.
func DecodeResponse(raw []byte) (Response, error) {
	if len(raw) == 0 {
		return Response{}, newCodeError(ErrInvalidRequest, "empty response body")
	}
	if len(raw) > MaxAgentFrameBytes {
		return Response{}, newPayloadTooLargeError(MaxAgentFrameBytes, "response frame exceeds 64 KiB cap")
	}
	obj, err := parseStrictObject(raw)
	if err != nil {
		return Response{}, err
	}
	return decodeResponseObj(obj)
}

func decodeResponseObj(obj map[string]json.RawMessage) (Response, error) {
	v, err := requireSupportedVersion(obj)
	if err != nil {
		return Response{}, err
	}
	id, err := requireValidID(obj)
	if err != nil {
		return Response{}, err
	}
	if _, hasEvent := obj["event"]; hasEvent {
		return Response{}, newCodeError(ErrInvalidRequest, "response must not contain event")
	}
	okRaw, hasOK := obj["ok"]
	if !hasOK {
		return Response{}, newCodeError(ErrInvalidRequest, "response missing ok")
	}
	okVal, ok := parseStrictBool(okRaw)
	if !ok {
		return Response{}, newCodeError(ErrInvalidRequest, "response.ok must be a boolean")
	}
	resRaw, hasRes := obj["result"]
	errRaw, hasErr := obj["error"]
	if okVal {
		if !hasRes || hasErr {
			return Response{}, newCodeError(ErrInvalidRequest, "success response must contain result and not error")
		}
		if _, err := parseStrictObject(resRaw); err != nil {
			return Response{}, newCodeError(ErrInvalidRequest, "response.result must be a JSON object")
		}
		return Response{V: v, ID: id, OK: true, Result: resRaw}, nil
	}
	if !hasErr || hasRes {
		return Response{}, newCodeError(ErrInvalidRequest, "error response must contain error and not result")
	}
	errObj, err := decodeErrorObject(errRaw)
	if err != nil {
		return Response{}, err
	}
	return Response{V: v, ID: id, OK: false, Error: errObj}, nil
}

func decodeErrorObject(raw json.RawMessage) (*ErrorObject, error) {
	obj, err := parseStrictObject(raw)
	if err != nil {
		return nil, newCodeError(ErrInvalidRequest, "response.error must be a JSON object")
	}
	code, err := requireString(obj, "code")
	if err != nil {
		return nil, err
	}
	if !IsValidErrorCode(code) {
		return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("unknown error code %q", code))
	}
	msg, err := requireString(obj, "message")
	if err != nil {
		return nil, err
	}
	if err := validateSanitizedMessage(msg); err != nil {
		return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("error.message: %v", err))
	}
	rRaw, hasR := obj["retryable"]
	if !hasR {
		return nil, newCodeError(ErrInvalidRequest, "error.retryable is required")
	}
	retryable, ok := parseStrictBool(rRaw)
	if !ok {
		return nil, newCodeError(ErrInvalidRequest, "error.retryable must be a boolean")
	}
	var details map[string]any
	if dRaw, hasD := obj["details"]; hasD {
		dObj, err := parseStrictObject(dRaw)
		if err != nil {
			return nil, newCodeError(ErrInvalidRequest, "error.details must be a JSON object")
		}
		details = make(map[string]any, len(dObj))
		for k, v := range dObj {
			var anyVal any
			dec := json.NewDecoder(bytes.NewReader(v))
			dec.UseNumber()
			if err := dec.Decode(&anyVal); err != nil {
				return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("error.details.%s invalid", k))
			}
			details[k] = anyVal
		}
	}
	return &ErrorObject{
		Code:      code,
		Message:   msg,
		Retryable: retryable,
		Details:   details,
	}, nil
}

// DecodeEvent decodes an agent -> client event frame, ignoring unknown optional
// fields per ADR-0039 §5.
func DecodeEvent(raw []byte) (EventFrame, error) {
	if len(raw) == 0 {
		return EventFrame{}, newCodeError(ErrInvalidRequest, "empty event body")
	}
	if len(raw) > MaxAgentFrameBytes {
		return EventFrame{}, newPayloadTooLargeError(MaxAgentFrameBytes, "event frame exceeds 64 KiB cap")
	}
	obj, err := parseStrictObject(raw)
	if err != nil {
		return EventFrame{}, err
	}
	return decodeEventObj(obj)
}

func decodeEventObj(obj map[string]json.RawMessage) (EventFrame, error) {
	v, err := requireSupportedVersion(obj)
	if err != nil {
		return EventFrame{}, err
	}
	id, err := requireValidID(obj)
	if err != nil {
		return EventFrame{}, err
	}
	if _, hasOK := obj["ok"]; hasOK {
		return EventFrame{}, newCodeError(ErrInvalidRequest, "event must not contain ok")
	}
	evType, err := requireString(obj, "event")
	if err != nil {
		return EventFrame{}, err
	}
	if !IsValidEventType(evType) {
		return EventFrame{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("unknown event type %q", evType))
	}
	seq, err := requireUint64(obj, "seq")
	if err != nil {
		return EventFrame{}, err
	}
	if seq < 1 {
		return EventFrame{}, newCodeError(ErrInvalidRequest, "event.seq must be >= 1")
	}
	ts, err := requireString(obj, "ts")
	if err != nil {
		return EventFrame{}, err
	}
	if !isValidRFC3339UTC(ts) {
		return EventFrame{}, newCodeError(ErrInvalidRequest, "event.ts must be RFC 3339 UTC")
	}
	dropped, err := requireUint64(obj, "dropped")
	if err != nil {
		return EventFrame{}, err
	}
	dataRaw, hasData := obj["data"]
	if !hasData {
		return EventFrame{}, newCodeError(ErrInvalidRequest, "event.data is required")
	}
	dataObj, err := parseStrictObject(dataRaw)
	if err != nil {
		return EventFrame{}, newCodeError(ErrInvalidRequest, "event.data must be a JSON object")
	}

	ev := EventFrame{
		V:       v,
		ID:      id,
		Event:   evType,
		Seq:     seq,
		TS:      ts,
		Dropped: dropped,
		Data:    dataRaw,
	}

	switch evType {
	case EventStatusChanged:
		sr, err := decodeStatusReportObj(dataObj)
		if err != nil {
			return EventFrame{}, err
		}
		ev.Decoded = &sr
	case EventPathChanged:
		pc, err := decodePathChangedObj(dataObj)
		if err != nil {
			return EventFrame{}, err
		}
		ev.Decoded = &pc
	case EventBundleUpdated:
		bu, err := decodeBundleUpdatedObj(dataObj)
		if err != nil {
			return EventFrame{}, err
		}
		ev.Decoded = &bu
	case EventWarning, EventError:
		md, err := decodeMessageDataObj(dataObj)
		if err != nil {
			return EventFrame{}, err
		}
		ev.Decoded = &md
	case EventHeartbeat:
		ev.Decoded = &HeartbeatData{}
	}
	return ev, nil
}

// DecodeStatusReport decodes a StatusReport JSON object (ignoring unknown optional fields).
func DecodeStatusReport(raw []byte) (StatusReport, error) {
	obj, err := parseStrictObject(raw)
	if err != nil {
		return StatusReport{}, err
	}
	return decodeStatusReportObj(obj)
}

func decodeStatusReportObj(obj map[string]json.RawMessage) (StatusReport, error) {
	state, err := requireString(obj, "state")
	if err != nil {
		return StatusReport{}, err
	}
	if !IsValidState(state) {
		return StatusReport{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("invalid status state %q", state))
	}
	mode, err := optionalString(obj, "mode")
	if err != nil {
		return StatusReport{}, err
	}
	if mode != "" && !IsValidMode(mode) {
		return StatusReport{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("invalid status mode %q", mode))
	}
	pid, hasPID, err := optionalInt64(obj, "pid")
	if err != nil {
		return StatusReport{}, err
	}
	if hasPID && pid < 0 {
		return StatusReport{}, newCodeError(ErrInvalidRequest, "status.pid must be >= 0")
	}
	running, err := requireBool(obj, "running")
	if err != nil {
		return StatusReport{}, err
	}
	startedAt, err := optionalTimestampPtr(obj, "started_at")
	if err != nil {
		return StatusReport{}, err
	}
	updatedAt, err := optionalTimestampPtr(obj, "updated_at")
	if err != nil {
		return StatusReport{}, err
	}
	uptime, err := requireInt64(obj, "uptime_seconds")
	if err != nil {
		return StatusReport{}, err
	}
	if uptime < 0 {
		return StatusReport{}, newCodeError(ErrInvalidRequest, "status.uptime_seconds must be >= 0")
	}
	pathID, err := optionalString(obj, "path_id")
	if err != nil {
		return StatusReport{}, err
	}
	server, err := requireString(obj, "server")
	if err != nil {
		return StatusReport{}, err
	}
	exit, err := optionalString(obj, "exit")
	if err != nil {
		return StatusReport{}, err
	}
	transport, err := requireString(obj, "transport")
	if err != nil {
		return StatusReport{}, err
	}
	pathState, err := optionalString(obj, "path_state")
	if err != nil {
		return StatusReport{}, err
	}
	lastError, err := requireString(obj, "last_error")
	if err != nil {
		return StatusReport{}, err
	}
	if lastError != "" {
		if err := validateSanitizedMessage(lastError); err != nil {
			return StatusReport{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("status.last_error: %v", err))
		}
	}
	bundleSeq, _, err := optionalUint64(obj, "bundle_seq")
	if err != nil {
		return StatusReport{}, err
	}
	bundleSoftExpired, err := optionalBool(obj, "bundle_soft_expired")
	if err != nil {
		return StatusReport{}, err
	}
	bundleSoftExpiryAt, err := optionalTimestampPtr(obj, "bundle_soft_expiry_at")
	if err != nil {
		return StatusReport{}, err
	}
	warning, err := optionalString(obj, "warning")
	if err != nil {
		return StatusReport{}, err
	}
	if warning != "" {
		if err := validateSanitizedMessage(warning); err != nil {
			return StatusReport{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("status.warning: %v", err))
		}
	}
	var apiMinPtr, apiMaxPtr *int
	if v, ok, err := optionalInt64(obj, "api_min"); err != nil {
		return StatusReport{}, err
	} else if ok {
		if v < 1 {
			return StatusReport{}, newCodeError(ErrInvalidRequest, "status.api_min must be >= 1")
		}
		iv := int(v)
		apiMinPtr = &iv
	}
	if v, ok, err := optionalInt64(obj, "api_max"); err != nil {
		return StatusReport{}, err
	} else if ok {
		if v < 1 {
			return StatusReport{}, newCodeError(ErrInvalidRequest, "status.api_max must be >= 1")
		}
		iv := int(v)
		apiMaxPtr = &iv
	}
	if apiMinPtr != nil && apiMaxPtr != nil && *apiMaxPtr < *apiMinPtr {
		return StatusReport{}, newCodeError(ErrInvalidRequest, "status.api_max must be >= api_min")
	}
	return StatusReport{
		State:              state,
		Mode:               mode,
		PID:                int(pid),
		Running:            running,
		StartedAt:          startedAt,
		UpdatedAt:          updatedAt,
		UptimeSeconds:      uptime,
		PathID:             pathID,
		Server:             server,
		Exit:               exit,
		Transport:          transport,
		PathState:          pathState,
		LastError:          lastError,
		BundleSeq:          bundleSeq,
		BundleSoftExpired:  bundleSoftExpired,
		BundleSoftExpiryAt: bundleSoftExpiryAt,
		Warning:            warning,
		APIMin:             apiMinPtr,
		APIMax:             apiMaxPtr,
	}, nil
}

// DecodeConnectResult decodes a connect result payload.
func DecodeConnectResult(raw []byte) (ConnectResult, error) {
	obj, err := parseStrictObject(raw)
	if err != nil {
		return ConnectResult{}, err
	}
	accepted, err := requireBool(obj, "accepted")
	if err != nil {
		return ConnectResult{}, err
	}
	sRaw, hasS := obj["status"]
	if !hasS {
		return ConnectResult{}, newCodeError(ErrInvalidRequest, "missing status")
	}
	sr, err := DecodeStatusReport(sRaw)
	if err != nil {
		return ConnectResult{}, err
	}
	return ConnectResult{Accepted: accepted, Status: sr}, nil
}

// DecodeDisconnectResult decodes a disconnect result payload.
func DecodeDisconnectResult(raw []byte) (DisconnectResult, error) {
	cr, err := DecodeConnectResult(raw)
	if err != nil {
		return DisconnectResult{}, err
	}
	return DisconnectResult(cr), nil
}

// DecodeEventsResult decodes an events initial response result payload.
func DecodeEventsResult(raw []byte) (EventsResult, error) {
	obj, err := parseStrictObject(raw)
	if err != nil {
		return EventsResult{}, err
	}
	sub, err := requireBool(obj, "subscribed")
	if err != nil {
		return EventsResult{}, err
	}
	sRaw, hasS := obj["status"]
	if !hasS {
		return EventsResult{}, newCodeError(ErrInvalidRequest, "missing status")
	}
	sr, err := DecodeStatusReport(sRaw)
	if err != nil {
		return EventsResult{}, err
	}
	return EventsResult{Subscribed: sub, Status: sr}, nil
}

// DecodeImportResult decodes an import result payload.
func DecodeImportResult(raw []byte) (ImportResult, error) {
	obj, err := parseStrictObject(raw)
	if err != nil {
		return ImportResult{}, err
	}
	kind, err := requireString(obj, "kind")
	if err != nil {
		return ImportResult{}, err
	}
	if !IsValidImportKind(kind) {
		return ImportResult{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("invalid import kind %q", kind))
	}
	res, err := requireString(obj, "result")
	if err != nil {
		return ImportResult{}, err
	}
	if !IsValidImportResult(res) {
		return ImportResult{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("invalid import result %q", res))
	}
	seq, err := requireUint64(obj, "bundle_seq")
	if err != nil {
		return ImportResult{}, err
	}
	exp, err := optionalTimestampPtr(obj, "bundle_soft_expiry_at")
	if err != nil {
		return ImportResult{}, err
	}
	return ImportResult{
		Kind:               kind,
		Result:             res,
		BundleSeq:          seq,
		BundleSoftExpiryAt: exp,
	}, nil
}

func decodePathChangedObj(obj map[string]json.RawMessage) (PathChangedData, error) {
	pathID, err := requireString(obj, "path_id")
	if err != nil {
		return PathChangedData{}, err
	}
	server, err := requireString(obj, "server")
	if err != nil {
		return PathChangedData{}, err
	}
	exit, err := optionalString(obj, "exit")
	if err != nil {
		return PathChangedData{}, err
	}
	transport, err := requireString(obj, "transport")
	if err != nil {
		return PathChangedData{}, err
	}
	pathState, err := requireString(obj, "path_state")
	if err != nil {
		return PathChangedData{}, err
	}
	reason, err := optionalString(obj, "reason")
	if err != nil {
		return PathChangedData{}, err
	}
	return PathChangedData{
		PathID:    pathID,
		Server:    server,
		Exit:      exit,
		Transport: transport,
		PathState: pathState,
		Reason:    reason,
	}, nil
}

func decodeBundleUpdatedObj(obj map[string]json.RawMessage) (BundleUpdatedData, error) {
	seq, err := requireUint64(obj, "bundle_seq")
	if err != nil {
		return BundleUpdatedData{}, err
	}
	softExp, err := optionalBool(obj, "bundle_soft_expired")
	if err != nil {
		return BundleUpdatedData{}, err
	}
	softAt, err := optionalTimestampPtr(obj, "bundle_soft_expiry_at")
	if err != nil {
		return BundleUpdatedData{}, err
	}
	return BundleUpdatedData{
		BundleSeq:          seq,
		BundleSoftExpired:  softExp,
		BundleSoftExpiryAt: softAt,
	}, nil
}

func decodeMessageDataObj(obj map[string]json.RawMessage) (MessageData, error) {
	code, err := requireString(obj, "code")
	if err != nil {
		return MessageData{}, err
	}
	msg, err := requireString(obj, "message")
	if err != nil {
		return MessageData{}, err
	}
	if err := validateSanitizedMessage(msg); err != nil {
		return MessageData{}, newCodeError(ErrInvalidRequest, fmt.Sprintf("event.data.message: %v", err))
	}
	return MessageData{Code: code, Message: msg}, nil
}

// --- strict JSON parsing helpers ---

func parseStrictObject(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, newCodeError(ErrInvalidRequest, "invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, newCodeError(ErrInvalidRequest, "invalid JSON")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, newCodeError(ErrInvalidRequest, "expected JSON object")
	}

	out := make(map[string]json.RawMessage)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, newCodeError(ErrInvalidRequest, "invalid JSON object key")
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, newCodeError(ErrInvalidRequest, "JSON object key must be string")
		}
		if _, dup := out[key]; dup {
			return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("duplicate JSON key %q", key))
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, newCodeError(ErrInvalidRequest, "invalid JSON object value")
		}
		// Recursively reject duplicate keys inside nested objects/arrays.
		if err := checkNoDuplicateKeys(val); err != nil {
			return nil, err
		}
		out[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, newCodeError(ErrInvalidRequest, "unterminated JSON object")
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, newCodeError(ErrInvalidRequest, "expected closing brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, newCodeError(ErrInvalidRequest, "trailing data after JSON object")
	}
	return out, nil
}

func checkNoDuplicateKeys(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return newCodeError(ErrInvalidRequest, "empty JSON value")
	}
	switch trimmed[0] {
	case '{':
		_, err := parseStrictObject(trimmed)
		return err
	case '[':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if _, err := dec.Token(); err != nil {
			return newCodeError(ErrInvalidRequest, "invalid JSON array")
		}
		for dec.More() {
			var elem json.RawMessage
			if err := dec.Decode(&elem); err != nil {
				return newCodeError(ErrInvalidRequest, "invalid JSON array element")
			}
			if err := checkNoDuplicateKeys(elem); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return newCodeError(ErrInvalidRequest, "unterminated JSON array")
		}
		return nil
	default:
		return nil
	}
}

func rejectUnknownKeys(obj map[string]json.RawMessage, allowed ...string) error {
	allow := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		allow[k] = struct{}{}
	}
	for k := range obj {
		if _, ok := allow[k]; !ok {
			return newCodeError(ErrInvalidRequest, fmt.Sprintf("unknown field %q", k))
		}
	}
	return nil
}

func requireSupportedVersion(obj map[string]json.RawMessage) (int, error) {
	vRaw, hasV := obj["v"]
	if !hasV {
		return 0, newUnsupportedVersionError()
	}
	v, ok := parseStrictInt64(vRaw)
	if !ok || v < MinProtocolVersion || v > MaxProtocolVersion {
		return 0, newUnsupportedVersionError()
	}
	return int(v), nil
}

func requireValidID(obj map[string]json.RawMessage) (string, error) {
	id, err := requireString(obj, "id")
	if err != nil {
		return "", err
	}
	if !IsValidID(id) {
		return "", newCodeError(ErrInvalidRequest, "invalid correlation id")
	}
	return id, nil
}

func parseStrictString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func parseStrictBool(raw json.RawMessage) (bool, bool) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func parseStrictInt64(raw json.RawMessage) (int64, bool) {
	s := string(bytes.TrimSpace(raw))
	if s == "" {
		return 0, false
	}
	if strings.ContainsAny(s, ".eE+") {
		return 0, false
	}
	// Reject leading zeros (invalid JSON anyway, double-checked here).
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	if len(s) > 2 && s[0] == '-' && s[1] == '0' {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseStrictUint64(raw json.RawMessage) (uint64, bool) {
	s := string(bytes.TrimSpace(raw))
	if s == "" || s[0] == '-' || strings.ContainsAny(s, ".eE+") {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseStrictStringArray(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '[' {
		return nil, newCodeError(ErrInvalidRequest, "expected JSON array")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if _, err := dec.Token(); err != nil {
		return nil, newCodeError(ErrInvalidRequest, "invalid JSON array")
	}
	out := make([]string, 0)
	for dec.More() {
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil, newCodeError(ErrInvalidRequest, "invalid array element")
		}
		s, ok := parseStrictString(elem)
		if !ok {
			return nil, newCodeError(ErrInvalidRequest, "array element must be string")
		}
		out = append(out, s)
	}
	if _, err := dec.Token(); err != nil {
		return nil, newCodeError(ErrInvalidRequest, "unterminated JSON array")
	}
	return out, nil
}

func requireString(obj map[string]json.RawMessage, key string) (string, error) {
	raw, ok := obj[key]
	if !ok {
		return "", newCodeError(ErrInvalidRequest, fmt.Sprintf("missing field %q", key))
	}
	s, ok := parseStrictString(raw)
	if !ok {
		return "", newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be a string", key))
	}
	return s, nil
}

func optionalString(obj map[string]json.RawMessage, key string) (string, error) {
	raw, ok := obj[key]
	if !ok {
		return "", nil
	}
	s, ok := parseStrictString(raw)
	if !ok {
		return "", newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be a string", key))
	}
	return s, nil
}

func requireBool(obj map[string]json.RawMessage, key string) (bool, error) {
	raw, ok := obj[key]
	if !ok {
		return false, newCodeError(ErrInvalidRequest, fmt.Sprintf("missing field %q", key))
	}
	b, ok := parseStrictBool(raw)
	if !ok {
		return false, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be a boolean", key))
	}
	return b, nil
}

func optionalBool(obj map[string]json.RawMessage, key string) (bool, error) {
	raw, ok := obj[key]
	if !ok {
		return false, nil
	}
	b, ok := parseStrictBool(raw)
	if !ok {
		return false, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be a boolean", key))
	}
	return b, nil
}

func requireInt64(obj map[string]json.RawMessage, key string) (int64, error) {
	raw, ok := obj[key]
	if !ok {
		return 0, newCodeError(ErrInvalidRequest, fmt.Sprintf("missing field %q", key))
	}
	v, ok := parseStrictInt64(raw)
	if !ok {
		return 0, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be an integer", key))
	}
	return v, nil
}

func optionalInt64(obj map[string]json.RawMessage, key string) (int64, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return 0, false, nil
	}
	v, ok := parseStrictInt64(raw)
	if !ok {
		return 0, false, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be an integer", key))
	}
	return v, true, nil
}

func requireUint64(obj map[string]json.RawMessage, key string) (uint64, error) {
	raw, ok := obj[key]
	if !ok {
		return 0, newCodeError(ErrInvalidRequest, fmt.Sprintf("missing field %q", key))
	}
	v, ok := parseStrictUint64(raw)
	if !ok {
		return 0, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be a non-negative integer", key))
	}
	return v, nil
}

func optionalUint64(obj map[string]json.RawMessage, key string) (uint64, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return 0, false, nil
	}
	v, ok := parseStrictUint64(raw)
	if !ok {
		return 0, false, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be a non-negative integer", key))
	}
	return v, true, nil
}

func optionalTimestampPtr(obj map[string]json.RawMessage, key string) (*string, error) {
	raw, ok := obj[key]
	if !ok {
		return nil, nil
	}
	s, ok := parseStrictString(raw)
	if !ok {
		return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be a string", key))
	}
	if !isValidRFC3339UTC(s) {
		return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("field %q must be RFC 3339 UTC", key))
	}
	return &s, nil
}

func isValidRFC3339UTC(s string) bool {
	if !strings.HasSuffix(s, "Z") {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return false
	}
	return !t.IsZero()
}

func validateSanitizedMessage(msg string) error {
	if len(msg) > MaxSanitizedMessageBytes {
		return fmt.Errorf("exceeds %d bytes", MaxSanitizedMessageBytes)
	}
	for i := 0; i < len(msg); i++ {
		if msg[i] < 0x20 || msg[i] == 0x7f {
			return fmt.Errorf("contains control character")
		}
	}
	return nil
}

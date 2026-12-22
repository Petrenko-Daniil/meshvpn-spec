// Package localapi defines the v0-draft wire schema, framing, strict decoders,
// and secret-free audit helpers for the local agent IPC API (ADR-0039).
package localapi

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

// Protocol versions supported by this contract (ADR-0039 §5).
const (
	ProtocolVersion    = 1
	MinProtocolVersion = 1
	MaxProtocolVersion = 1
)

// Default OS endpoints (ADR-0039 §3.1).
const (
	DefaultLinuxSocketPath = "/run/meshvpn/agent.sock"
	DefaultWindowsPipePath = `\\.\pipe\meshvpn-agent`
)

// Hard frame and payload limits (ADR-0039 §3.2, §7.2, §7.6, §8).
const (
	FrameHeaderBytes         = 4
	DefaultMaxRequestBytes   = 128 << 10 // 131072 (128 KiB)
	MaxBundleRequestBytes    = 12 << 20  // 12582912 (12 MiB)
	MaxAgentFrameBytes       = 64 << 10  // 65536 (64 KiB)
	MaxInvitePayloadBytes    = 64 << 10  // 65536 (64 KiB)
	MaxBundleDecodedBytes    = 8 << 20   // 8388608 (8 MiB)
	MaxSanitizedMessageBytes = 512
	MaxIDLength              = 64
)

// Recommended operational defaults (ADR-0039 §3.2, §7.5, §9).
const (
	DefaultFrameTimeout   = 10 * time.Second
	DefaultHeartbeatEvery = 15 * time.Second
	DefaultEventQueueSize = 64
	DefaultMaxConnections = 16
	DefaultMaxEventStream = 4
)

// Commands defined in v1 (ADR-0039 §6).
const (
	CmdStatus     = "status"
	CmdConnect    = "connect"
	CmdDisconnect = "disconnect"
	CmdEvents     = "events"
	CmdImport     = "import"
)

// Tunnel lifecycle states (ADR-0039 §7.2).
const (
	StateStarting   = "starting"
	StateConnecting = "connecting"
	StateConnected  = "connected"
	StateDegraded   = "degraded"
	StateNoPath     = "no_path"
	StateStopping   = "stopping"
	StateStopped    = "stopped"
	StateError      = "error"
)

// Operating modes (ADR-0039 §7.2).
const (
	ModeTun   = "tun"
	ModeProxy = "proxy"
)

// Event types defined in v1 (ADR-0039 §7.5).
const (
	EventStatusChanged = "status_changed"
	EventPathChanged   = "path_changed"
	EventBundleUpdated = "bundle_updated"
	EventWarning       = "warning"
	EventError         = "error"
	EventHeartbeat     = "heartbeat"
)

// Import kinds and results (ADR-0039 §7.6).
const (
	ImportKindInvite = "invite"
	ImportKindBundle = "bundle"

	ImportResultEnrolled    = "enrolled"
	ImportResultUpdated     = "updated"
	ImportResultNotModified = "not_modified"
)

// Error codes defined in v1 (ADR-0039 §8).
const (
	ErrInvalidRequest     = "invalid_request"
	ErrUnknownCommand     = "unknown_command"
	ErrUnsupportedVersion = "unsupported_version"
	ErrUnauthorized       = "unauthorized"
	ErrPayloadTooLarge    = "payload_too_large"
	ErrRateLimited        = "rate_limited"
	ErrBusy               = "busy"
	ErrNotEnrolled        = "not_enrolled"
	ErrAlreadyEnrolled    = "already_enrolled"
	ErrInvalidInput       = "invalid_input"
	ErrStaleBundle        = "stale_bundle"
	ErrUnsupported        = "unsupported"
	ErrTimeout            = "timeout"
	ErrInternalError      = "internal_error"
)

var (
	idRegexp = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

	validCommands = map[string]struct{}{
		CmdStatus:     {},
		CmdConnect:    {},
		CmdDisconnect: {},
		CmdEvents:     {},
		CmdImport:     {},
	}

	validStates = map[string]struct{}{
		StateStarting:   {},
		StateConnecting: {},
		StateConnected:  {},
		StateDegraded:   {},
		StateNoPath:     {},
		StateStopping:   {},
		StateStopped:    {},
		StateError:      {},
	}

	validModes = map[string]struct{}{
		ModeTun:   {},
		ModeProxy: {},
	}

	validEventTypes = map[string]struct{}{
		EventStatusChanged: {},
		EventPathChanged:   {},
		EventBundleUpdated: {},
		EventWarning:       {},
		EventError:         {},
		EventHeartbeat:     {},
	}

	validImportKinds = map[string]struct{}{
		ImportKindInvite: {},
		ImportKindBundle: {},
	}

	validImportResults = map[string]struct{}{
		ImportResultEnrolled:    {},
		ImportResultUpdated:     {},
		ImportResultNotModified: {},
	}

	errorRetryable = map[string]bool{
		ErrInvalidRequest:     false,
		ErrUnknownCommand:     false,
		ErrUnsupportedVersion: false,
		ErrUnauthorized:       false,
		ErrPayloadTooLarge:    false,
		ErrRateLimited:        true,
		ErrBusy:               true,
		ErrNotEnrolled:        false,
		ErrAlreadyEnrolled:    false,
		ErrInvalidInput:       false,
		ErrStaleBundle:        false,
		ErrUnsupported:        false,
		ErrTimeout:            true,
		ErrInternalError:      true,
	}
)

// CodeError carries a stable ADR-0039 §8 error code and optional structured details.
type CodeError struct {
	Code    string
	Message string
	Details map[string]any
}

// Error implements error.
func (e *CodeError) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Retryable reports whether this error code is retryable per ADR-0039 §8.
func (e *CodeError) Retryable() bool {
	return errorRetryable[e.Code]
}

// ToErrorObject converts a CodeError into a wire ErrorObject.
func (e *CodeError) ToErrorObject() *ErrorObject {
	return &ErrorObject{
		Code:      e.Code,
		Message:   e.Message,
		Retryable: e.Retryable(),
		Details:   e.Details,
	}
}

func newCodeError(code, msg string) *CodeError {
	return &CodeError{Code: code, Message: msg}
}

func newUnsupportedVersionError() *CodeError {
	return &CodeError{
		Code:    ErrUnsupportedVersion,
		Message: "unsupported protocol version",
		Details: map[string]any{
			"min_v": MinProtocolVersion,
			"max_v": MaxProtocolVersion,
		},
	}
}

func newPayloadTooLargeError(maxBytes int, msg string) *CodeError {
	return &CodeError{
		Code:    ErrPayloadTooLarge,
		Message: msg,
		Details: map[string]any{
			"max_bytes": maxBytes,
		},
	}
}

// IsValidID reports whether id matches ^[A-Za-z0-9._-]{1,64}$.
func IsValidID(id string) bool { return idRegexp.MatchString(id) }

// IsValidCommand reports whether cmd is one of the five v1 commands.
func IsValidCommand(cmd string) bool { _, ok := validCommands[cmd]; return ok }

// IsValidState reports whether state is a defined tunnel lifecycle state.
func IsValidState(state string) bool { _, ok := validStates[state]; return ok }

// IsValidMode reports whether mode is "tun" or "proxy".
func IsValidMode(mode string) bool { _, ok := validModes[mode]; return ok }

// IsValidEventType reports whether eventType is one of the six v1 event types.
func IsValidEventType(eventType string) bool { _, ok := validEventTypes[eventType]; return ok }

// IsValidImportKind reports whether kind is "invite" or "bundle".
func IsValidImportKind(kind string) bool { _, ok := validImportKinds[kind]; return ok }

// IsValidImportResult reports whether result is a valid import outcome.
func IsValidImportResult(result string) bool { _, ok := validImportResults[result]; return ok }

// IsValidErrorCode reports whether code is defined in ADR-0039 §8.
func IsValidErrorCode(code string) bool { _, ok := errorRetryable[code]; return ok }

// RetryableForCode returns the ADR-0039 §8 retryable flag for code.
func RetryableForCode(code string) (retryable, ok bool) {
	retryable, ok = errorRetryable[code]
	return retryable, ok
}

// Request is a client -> agent IPC request envelope (ADR-0039 §7.1).
type Request struct {
	V      int             `json:"v"`
	ID     string          `json:"id"`
	Cmd    string          `json:"cmd"`
	Params json.RawMessage `json:"params,omitempty"`

	// Decoded holds the strictly decoded command-specific params struct
	// (*EmptyParams, *EventsParams, or *ImportParams) when returned by DecodeRequest.
	Decoded any `json:"-"`
}

// Response is an agent -> client IPC response envelope (ADR-0039 §7.1).
type Response struct {
	V      int             `json:"v"`
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *ErrorObject    `json:"error,omitempty"`
}

// ErrorObject is the structured error carried in failed responses (ADR-0039 §8).
type ErrorObject struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Retryable bool           `json:"retryable"`
	Details   map[string]any `json:"details,omitempty"`
}

// EventFrame is a server-pushed event frame sent after events subscription (ADR-0039 §7.1, §7.5).
type EventFrame struct {
	V       int             `json:"v"`
	ID      string          `json:"id"`
	Event   string          `json:"event"`
	Seq     uint64          `json:"seq"`
	TS      string          `json:"ts"`
	Dropped uint64          `json:"dropped"`
	Data    json.RawMessage `json:"data"`

	// Decoded holds the typed event payload struct when returned by DecodeEvent.
	Decoded any `json:"-"`
}

// EmptyParams represents the empty object params for status, connect, and disconnect.
type EmptyParams struct{}

// EventsParams holds params for the events command (ADR-0039 §7.5).
type EventsParams struct {
	Types []string `json:"types,omitempty"`
}

// ImportParams holds params for the import command (ADR-0039 §7.6).
type ImportParams struct {
	Kind    string `json:"kind"`
	Payload string `json:"payload"`
	Replace bool   `json:"replace,omitempty"`

	// DecodedBundle holds the decoded canonical CBOR bytes when Kind == "bundle"
	// and returned by DecodeRequest.
	DecodedBundle []byte `json:"-"`
}

// StatusReport is the secret-free runtime status snapshot (ADR-0039 §7.2).
// Pointer fields for timestamps ensure unset timestamps are omitted on the wire.
type StatusReport struct {
	State              string  `json:"state"`
	Mode               string  `json:"mode,omitempty"`
	PID                int     `json:"pid,omitempty"`
	Running            bool    `json:"running"`
	StartedAt          *string `json:"started_at,omitempty"`
	UpdatedAt          *string `json:"updated_at,omitempty"`
	UptimeSeconds      int64   `json:"uptime_seconds"`
	PathID             string  `json:"path_id,omitempty"`
	Server             string  `json:"server"`
	Exit               string  `json:"exit,omitempty"`
	Transport          string  `json:"transport"`
	PathState          string  `json:"path_state,omitempty"`
	LastError          string  `json:"last_error"`
	BundleSeq          uint64  `json:"bundle_seq,omitempty"`
	BundleSoftExpired  bool    `json:"bundle_soft_expired,omitempty"`
	BundleSoftExpiryAt *string `json:"bundle_soft_expiry_at,omitempty"`
	Warning            string  `json:"warning,omitempty"`
	APIMin             *int    `json:"api_min,omitempty"`
	APIMax             *int    `json:"api_max,omitempty"`
}

// ConnectResult is the result payload for connect (ADR-0039 §7.3).
type ConnectResult struct {
	Accepted bool         `json:"accepted"`
	Status   StatusReport `json:"status"`
}

// DisconnectResult is the result payload for disconnect (ADR-0039 §7.4).
type DisconnectResult struct {
	Accepted bool         `json:"accepted"`
	Status   StatusReport `json:"status"`
}

// EventsResult is the initial response payload for events (ADR-0039 §7.5).
type EventsResult struct {
	Subscribed bool         `json:"subscribed"`
	Status     StatusReport `json:"status"`
}

// ImportResult is the result payload for import (ADR-0039 §7.6).
type ImportResult struct {
	Kind               string  `json:"kind"`
	Result             string  `json:"result"`
	BundleSeq          uint64  `json:"bundle_seq"`
	BundleSoftExpiryAt *string `json:"bundle_soft_expiry_at,omitempty"`
}

// PathChangedData is the payload of a path_changed event (ADR-0039 §7.5).
type PathChangedData struct {
	PathID    string `json:"path_id"`
	Server    string `json:"server"`
	Exit      string `json:"exit,omitempty"`
	Transport string `json:"transport"`
	PathState string `json:"path_state"`
	Reason    string `json:"reason,omitempty"`
}

// BundleUpdatedData is the payload of a bundle_updated event (ADR-0039 §7.5).
type BundleUpdatedData struct {
	BundleSeq          uint64  `json:"bundle_seq"`
	BundleSoftExpired  bool    `json:"bundle_soft_expired,omitempty"`
	BundleSoftExpiryAt *string `json:"bundle_soft_expiry_at,omitempty"`
}

// MessageData is the payload of warning and error events (ADR-0039 §7.5).
type MessageData struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// HeartbeatData is the payload of a heartbeat event (ADR-0039 §7.5).
type HeartbeatData struct{}

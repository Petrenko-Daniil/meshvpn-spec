# Local Agent IPC API (spec v0-draft)

> **Status: v0-draft** (2026-12-23). Wire schema and reference test vectors for the local IPC API
> between the unprivileged desktop UI and the privileged Go agent.
>
> **Authoritative decision:** [ADR-0039](../../docs/adr/0039-local-agent-api.md) (accepted,
> issue #26). If this document disagrees with ADR-0039, ADR-0039 takes precedence.
>
> Vectors: `spec/vectors/localapi/`. Implementation of the agent listener and UI client is out of
> scope for this package (`spec/` contains only the shared wire contract, types, strict decoders,
> redaction audit helper, and reference vectors).

## 1. Transport and endpoints

Defined by ADR-0039 §3.1 and §12 (D1, D2):

- Linux: `/run/meshvpn/agent.sock` (`AF_UNIX`, `SOCK_STREAM`), directory `root:meshvpn` mode `0750`,
  socket mode `0660`.
- Windows: `\\.\pipe\meshvpn-agent` (byte stream), `FILE_FLAG_FIRST_PIPE_INSTANCE`,
  `PIPE_REJECT_REMOTE_CLIENTS`, protected DACL granting `SYSTEM`, `Administrators`, and the SID of
  the user who ran `service install`.

No TCP or loopback listener is opened. Peer authentication rules are specified in ADR-0039 §4.

## 2. Framing

Every message on the stream is a single length-prefixed UTF-8 JSON object (ADR-0039 §3.2):

```text
[4-byte big-endian uint32 length][length bytes of UTF-8 JSON object]
```

Hard size caps:

| Constant | Bytes | Meaning |
|---|---:|---|
| `DefaultMaxRequestBytes` | `131072` (128 KiB) | Default max request frame body length |
| `MaxBundleRequestBytes` | `12582912` (12 MiB) | Elevated max request frame body length for `import` with `kind: "bundle"` |
| `MaxAgentFrameBytes` | `65536` (64 KiB) | Max response or event frame body length |
| `MaxInvitePayloadBytes` | `65536` (64 KiB) | Max UTF-8 length of `import.payload` for `kind: "invite"` |
| `MaxBundleDecodedBytes` | `8388608` (8 MiB) | Max decoded byte length of `import.payload` for `kind: "bundle"` |
| `MaxSanitizedMessageBytes` | `512` | Max UTF-8 length of `error.message`, `status.last_error`, and event `warning`/`error` `message` |

Frame reading enforces `length > 0` (`invalid_request`) and `length <= maxBytes`
(`payload_too_large` with `details: {"max_bytes": maxBytes}`) **before** allocating the body
buffer. Body bytes must be valid UTF-8.

Recommended defaults from ADR-0039:

- Frame read/write deadline: `10 s`
- Event heartbeat interval: `15 s`
- Per-subscriber event queue: `64` events
- Connection caps: `16` total, `4` `events` streams

## 3. Envelopes and version negotiation

Every envelope carries integer protocol version `"v": 1` (`ProtocolVersion = 1`,
`MinProtocolVersion = 1`, `MaxProtocolVersion = 1`).

- **Request:** `{ "v": 1, "id": "<id>", "cmd": "<cmd>", "params": { ... } }`
  - `id`: required ASCII string, length `1..64`, characters `[A-Za-z0-9._-]`.
  - `cmd`: required, one of `"status"`, `"connect"`, `"disconnect"`, `"events"`, `"import"`.
  - `params`: optional object; defaults to `{}` if omitted. `null` is rejected.
  - Unknown fields, duplicate object keys, non-exact key casing, non-integer numeric fields,
    invalid UTF-8, non-object JSON, and trailing non-whitespace bytes are rejected.
- **Success response:** `{ "v": 1, "id": "<id>", "ok": true, "result": { ... } }`
- **Error response:** `{ "v": 1, "id": "<id>", "ok": false, "error": { "code", "message", "retryable", "details"? } }`
- **Event frame:** `{ "v": 1, "id": "<id>", "event": "<type>", "seq": <uint64 >= 1>, "ts": "<RFC3339 UTC>", "dropped": <uint64>, "data": { ... } }`

Additive evolution within `v = 1`:

- The agent **must** reject unknown fields in requests (`invalid_request`).
- Clients **must** ignore unknown optional fields in responses and events.

### Deterministic request decode/check order

1. Frame length: `0` → `invalid_request`; `> MaxBundleRequestBytes` → `payload_too_large` (`max_bytes = 12582912`).
2. UTF-8 validity and strict single JSON object syntax with no duplicate keys and no trailing garbage → `invalid_request`.
3. Version field `"v"`: missing, non-integer, or outside `[1, 1]` → `unsupported_version` with `details: {"min_v": 1, "max_v": 1}`.
4. Envelope field names: unknown field → `invalid_request`.
5. `"id"`: missing, non-string, or not matching `^[A-Za-z0-9._-]{1,64}$` → `invalid_request`.
6. `"cmd"`: missing or non-string → `invalid_request`; not in the five v1 commands → `unknown_command`.
7. `"params"`: if present, must be a JSON object (`null` or other type → `invalid_request`).
8. Per-command `params` unknown fields, required fields, types, and value bounds (`invalid_request`).
9. Request size caps:
   - Non-`import` requests and `import` with `kind != "bundle"`: frame length `> DefaultMaxRequestBytes` → `payload_too_large` (`max_bytes = 131072`).
   - `import` with `kind == "invite"`: `len(payload)` UTF-8 bytes `> MaxInvitePayloadBytes` → `payload_too_large` (`max_bytes = 65536`).
   - `import` with `kind == "bundle"`: strict standard base64 decode, decoded length `> MaxBundleDecodedBytes` → `payload_too_large` (`max_bytes = 8388608`).

## 4. Commands

| Command | Params | Result |
|---|---|---|
| `status` | `{}` | `StatusReport` (optional `api_min`, `api_max`) |
| `connect` | `{}` | `{ "accepted": bool, "status": StatusReport }` |
| `disconnect` | `{}` | `{ "accepted": bool, "status": StatusReport }` |
| `events` | `{ "types"?: [event_type, ...] }` (one or more if present) | `{ "subscribed": bool, "status": StatusReport }` |
| `import` | `{ "kind": "invite"\|"bundle", "payload": string, "replace"?: bool }` | `{ "kind", "result": "enrolled"\|"updated"\|"not_modified", "bundle_seq": uint64, "bundle_soft_expiry_at"?: string }` |

Per ADR-0039 §12 (D3), `replace: true` remains valid in the wire schema and is rejected by the
agent handler with `unauthorized`.

## 5. Error codes

| Code | Retryable | Details |
|---|---|---|
| `invalid_request` | `false` | — |
| `unknown_command` | `false` | — |
| `unsupported_version` | `false` | `min_v`, `max_v` |
| `unauthorized` | `false` | — |
| `payload_too_large` | `false` | `max_bytes` |
| `rate_limited` | `true` | — |
| `busy` | `true` | — |
| `not_enrolled` | `false` | — |
| `already_enrolled` | `false` | — |
| `invalid_input` | `false` | — |
| `stale_bundle` | `false` | — |
| `unsupported` | `false` | — |
| `timeout` | `true` | — |
| `internal_error` | `true` | — |

## 6. Secret-free audit (`AuditAgentMessage`)

Separately from client decoding (which ignores unknown optional fields per ADR-0039 §5),
`AuditAgentMessage` enforces ADR-0039 §10 on agent → app messages:

- Rejects forbidden field names anywhere in the JSON object tree (private keys, `master_secret`,
  `pseudo_secret`, `sub_secret`, `cred_n`, `bundle_token`, `sub_token`, `network_id`, `device_id`,
  `authority_url`, server IPs/ports/hostnames/SNIs, Reality keys/short IDs, XHTTP paths, raw
  bundles/views, PSKs, UUIDs, etc.).
- Rejects sensitive content in **every string value and field name**, known or unknown: URLs
  (any `scheme://`), `meshvpn-invite:` URIs, share-link schemes, IPv4/IPv6 addresses (alone or
  inside other text), privileged filesystem paths, and Go stack traces. This includes identifier
  fields such as `server`, `exit`, `path_id` and `transport`, so identifiers must not be built from
  addresses. The only exception is a well-formed top-level `id`: the client chose it.
- Rejects control characters and lengths `> 512` bytes in free-text fields (`error.message`,
  `status.last_error`, `status.warning`, event `warning`/`error` `message`).
- Rejects input longer than `MaxAgentFrameBytes` (`payload_too_large`) before parsing it.

## 7. Open ambiguities noted from ADR-0039

The following details are not fully pinned by ADR-0039; this package documents the conservative
choice made for strict decoding/validation and leaves them open for project-lead confirmation:

1. **Oversized/malformed frame response:** whether the agent replies with an `error` frame before
   closing or silently drops when `id` is unknown or frame length exceeds `12 MiB`.
2. **`params: null`:** rejected here as `invalid_request` (ADR says `params` is an optional object).
3. **Timestamps:** RFC 3339 UTC ending in `Z` (with optional fractional seconds) is accepted; zero
   timestamps must be omitted (`status.go` currently uses `time.Time` with `omitempty`, which emits
   `0001-01-01T00:00:00Z`).
4. **`path_state` and event `reason`/`code` enums:** ADR-0039 does not enumerate values for
   `StatusReport.path_state`, `path_changed.reason`, or event `warning`/`error` `code`; left as
   strings here.
5. **`api_min` / `api_max` pairing:** optional individually or required all-or-none.
6. **`events.types` edge cases:** duplicate entries.
7. **`events` `seq` vs `dropped` and "terminal" events:** whether `seq` skips dropped events and
   which events are terminal.
8. **Forward-compatible unknown `event` type names** within `v = 1`.
9. **`import` `bundle` base64 strictness** (padding, line breaks) and `kind: "invite"` JSON-escaped
   expansion near the `128 KiB` frame cap.
10. **`path_changed` required fields** when no path is selected (empty string vs non-empty).
11. **`import` result `bundle_seq` == 0** and matching request/response `kind`.
12. **Check precedence** when multiple errors occur simultaneously (e.g., bad `v` + unknown `cmd`).

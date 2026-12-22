#!/usr/bin/env python3
"""Independent reference generator for local agent IPC API vectors (ADR-0039, v0-draft).

Suites written next to this file:
- framing.json    4-byte big-endian length-prefixed UTF-8 frames and hard caps
- requests.json   v=1 client -> agent request envelopes, commands, version negotiation,
                  strict decoding errors, and import payload limits
- responses.json  v=1 agent -> client success/error envelopes, all 14 error codes,
                  and forward-compatible unknown optional fields
- events.json     v=1 agent -> client event frames for all 6 event types and errors
- secrets.json    ADR-0039 §10 secret-free audit vectors for agent -> app messages

Python 3 standard library only. Deterministic: fixed fake inputs, no randomness, no clock.

Usage:
    python3 -I spec/vectors/localapi/gen_reference.py          # rewrite suites
    python3 -I spec/vectors/localapi/gen_reference.py --check  # exit 1 if any file differs
"""

import base64
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/localapi/gen_reference.py"
SPEC = "docs/adr/0039-local-agent-api.md"

DEFAULT_MAX_REQUEST = 128 * 1024
MAX_BUNDLE_REQUEST = 12 * 1024 * 1024
MAX_AGENT_FRAME = 64 * 1024
MAX_INVITE_PAYLOAD = 64 * 1024
MAX_BUNDLE_DECODED = 8 * 1024 * 1024
MAX_SANITIZED_MSG = 512

BUNDLE_SAMPLE_BYTES = b"meshvpn-fake-cbor-bundle-0001"
BUNDLE_SAMPLE_B64 = base64.b64encode(BUNDLE_SAMPLE_BYTES).decode("ascii")

INVITE_SAMPLE_URI = "meshvpn-invite:ZmFrZS1pbnZpdGUtMDAwMQ"
INVITE_SAMPLE_JSON = json.dumps(
    {"v": 1, "token": "fake-invite-token-0001", "note": "doc-only"},
    separators=(",", ":"),
)

ERROR_CODES = [
    ("invalid_request", False),
    ("unknown_command", False),
    ("unsupported_version", False),
    ("unauthorized", False),
    ("payload_too_large", False),
    ("rate_limited", True),
    ("busy", True),
    ("not_enrolled", False),
    ("already_enrolled", False),
    ("invalid_input", False),
    ("stale_bundle", False),
    ("unsupported", False),
    ("timeout", True),
    ("internal_error", True),
]


def frame_hex(body: bytes) -> str:
    return (struct.pack(">I", len(body)) + body).hex()


def compact(obj) -> str:
    return json.dumps(obj, separators=(",", ":"))


def status_obj(**overrides):
    base = {
        "state": "connected",
        "mode": "tun",
        "pid": 1234,
        "running": True,
        "started_at": "2026-12-22T12:00:00Z",
        "updated_at": "2026-12-22T12:01:00Z",
        "uptime_seconds": 60,
        "path_id": "p1",
        "server": "entry-a",
        "exit": "exit-b",
        "transport": "vless-reality",
        "path_state": "healthy",
        "last_error": "",
        "bundle_seq": 42,
    }
    base.update(overrides)
    return base


def build_framing():
    req_body = compact({"v": 1, "id": "req-1", "cmd": "status", "params": {}}).encode("utf-8")
    resp_body = compact({"v": 1, "id": "req-1", "ok": True, "result": {}}).encode("utf-8")
    cases = [
        {
            "name": "valid_request_frame",
            "comment": "Valid 4-byte big-endian length prefix with UTF-8 JSON request.",
            "input": {"direction": "request", "frame_hex": frame_hex(req_body)},
            "expect": {"ok": True, "body_utf8": req_body.decode("utf-8")},
        },
        {
            "name": "valid_agent_frame",
            "comment": "Valid 4-byte big-endian length prefix for agent response frame.",
            "input": {"direction": "agent", "frame_hex": frame_hex(resp_body)},
            "expect": {"ok": True, "body_utf8": resp_body.decode("utf-8")},
        },
        {
            "name": "boundary_default_request_exact",
            "comment": "Request frame exactly at 128 KiB (131072 bytes) is allowed by framing.",
            "input": {"direction": "request", "declared_len": DEFAULT_MAX_REQUEST, "header_only": True},
            "expect": {"ok": True, "accepted": True},
        },
        {
            "name": "boundary_bundle_request_exact",
            "comment": "Bundle request frame exactly at 12 MiB (12582912 bytes) is allowed by framing.",
            "input": {"direction": "bundle_request", "declared_len": MAX_BUNDLE_REQUEST, "header_only": True},
            "expect": {"ok": True, "accepted": True},
        },
        {
            "name": "boundary_agent_exact",
            "comment": "Agent frame exactly at 64 KiB (65536 bytes) is allowed by framing.",
            "input": {"direction": "agent", "declared_len": MAX_AGENT_FRAME, "header_only": True},
            "expect": {"ok": True, "accepted": True},
        },
        {
            "name": "zero_length_frame",
            "comment": "Zero-length frame is a protocol error.",
            "input": {"direction": "request", "frame_hex": "00000000"},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "truncated_header",
            "comment": "Fewer than 4 bytes before EOF.",
            "input": {"direction": "request", "frame_hex": "000001"},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "truncated_body",
            "comment": "Declared length exceeds available bytes before EOF.",
            "input": {"direction": "request", "frame_hex": "0000000a7b7d"},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "oversized_default_request",
            "comment": "Request frame declaring 128 KiB + 1 must be rejected before allocating body.",
            "input": {"direction": "request", "declared_len": DEFAULT_MAX_REQUEST + 1, "header_only": True},
            "expect": {"error": "payload_too_large", "max_bytes": DEFAULT_MAX_REQUEST},
        },
        {
            "name": "oversized_bundle_request",
            "comment": "Request frame declaring 12 MiB + 1 must be rejected before allocating body.",
            "input": {"direction": "bundle_request", "declared_len": MAX_BUNDLE_REQUEST + 1, "header_only": True},
            "expect": {"error": "payload_too_large", "max_bytes": MAX_BUNDLE_REQUEST},
        },
        {
            "name": "oversized_agent_frame",
            "comment": "Agent response/event frame declaring 64 KiB + 1 must be rejected before allocating body.",
            "input": {"direction": "agent", "declared_len": MAX_AGENT_FRAME + 1, "header_only": True},
            "expect": {"error": "payload_too_large", "max_bytes": MAX_AGENT_FRAME},
        },
        {
            "name": "invalid_utf8_body",
            "comment": "Frame body containing invalid UTF-8 bytes must be rejected.",
            "input": {"direction": "request", "frame_hex": frame_hex(b"\xff\xfe\xfd")},
            "expect": {"error": "invalid_request"},
        },
    ]
    return {
        "suite": "localapi/framing",
        "version": 1,
        "spec": SPEC + " §3.2",
        "generator": GEN,
        "description": "Length-prefixed UTF-8 framing, exact size boundaries, truncation, and oversized-header rejection before body allocation.",
        "cases": cases,
    }


def build_requests():
    cases = [
        {
            "name": "status_empty_params",
            "input": {"raw_json": compact({"v": 1, "id": "req-1", "cmd": "status", "params": {}})},
            "expect": {"ok": True, "v": 1, "id": "req-1", "cmd": "status"},
        },
        {
            "name": "status_omitted_params",
            "input": {"raw_json": compact({"v": 1, "id": "req_2.a", "cmd": "status"})},
            "expect": {"ok": True, "v": 1, "id": "req_2.a", "cmd": "status"},
        },
        {
            "name": "connect_valid",
            "input": {"raw_json": compact({"v": 1, "id": "req-3", "cmd": "connect", "params": {}})},
            "expect": {"ok": True, "v": 1, "id": "req-3", "cmd": "connect"},
        },
        {
            "name": "disconnect_valid",
            "input": {"raw_json": compact({"v": 1, "id": "req-4", "cmd": "disconnect", "params": {}})},
            "expect": {"ok": True, "v": 1, "id": "req-4", "cmd": "disconnect"},
        },
        {
            "name": "events_all",
            "input": {"raw_json": compact({"v": 1, "id": "sub-1", "cmd": "events", "params": {}})},
            "expect": {"ok": True, "v": 1, "id": "sub-1", "cmd": "events"},
        },
        {
            "name": "events_filtered",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-2",
                    "cmd": "events",
                    "params": {"types": ["status_changed", "path_changed", "heartbeat"]},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-2", "cmd": "events"},
        },
        {
            "name": "import_invite_uri",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "imp-1",
                    "cmd": "import",
                    "params": {"kind": "invite", "payload": INVITE_SAMPLE_URI},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "imp-1", "cmd": "import", "replace": False},
        },
        {
            "name": "import_invite_json",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "imp-2",
                    "cmd": "import",
                    "params": {"kind": "invite", "payload": INVITE_SAMPLE_JSON},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "imp-2", "cmd": "import", "replace": False},
        },
        {
            "name": "import_invite_replace_true_schema_valid",
            "comment": "Per ADR-0039 §12 D3, replace=true stays in the wire schema; the agent handler rejects it with unauthorized.",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "imp-3",
                    "cmd": "import",
                    "params": {"kind": "invite", "payload": INVITE_SAMPLE_URI, "replace": True},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "imp-3", "cmd": "import", "replace": True},
        },
        {
            "name": "import_bundle_valid",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "imp-4",
                    "cmd": "import",
                    "params": {"kind": "bundle", "payload": BUNDLE_SAMPLE_B64},
                })
            },
            "expect": {
                "ok": True,
                "v": 1,
                "id": "imp-4",
                "cmd": "import",
                "replace": False,
                "decoded_bundle_len": len(BUNDLE_SAMPLE_BYTES),
            },
        },
        {
            "name": "id_max_len_64",
            "input": {"raw_json": compact({"v": 1, "id": "a" * 64, "cmd": "status"})},
            "expect": {"ok": True, "v": 1, "id": "a" * 64, "cmd": "status"},
        },
        {
            "name": "invite_payload_exact_64k",
            "input": {"synth": "invite_max"},
            "expect": {"ok": True, "v": 1, "id": "imp-max", "cmd": "import", "replace": False},
        },
        # --- Version negotiation negatives ---
        {
            "name": "version_missing",
            "input": {"raw_json": compact({"id": "r1", "cmd": "status"})},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        {
            "name": "version_zero",
            "input": {"raw_json": compact({"v": 0, "id": "r1", "cmd": "status"})},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        {
            "name": "version_negative",
            "input": {"raw_json": compact({"v": -1, "id": "r1", "cmd": "status"})},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        {
            "name": "version_two",
            "input": {"raw_json": compact({"v": 2, "id": "r1", "cmd": "status"})},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        {
            "name": "version_float",
            "input": {"raw_json": '{"v":1.0,"id":"r1","cmd":"status"}'},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        {
            "name": "version_string",
            "input": {"raw_json": compact({"v": "1", "id": "r1", "cmd": "status"})},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        {
            "name": "version_bool",
            "input": {"raw_json": compact({"v": True, "id": "r1", "cmd": "status"})},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        {
            "name": "version_null",
            "input": {"raw_json": compact({"v": None, "id": "r1", "cmd": "status"})},
            "expect": {"error": "unsupported_version", "details": {"min_v": 1, "max_v": 1}},
        },
        # --- Strict envelope & command negatives ---
        {
            "name": "unknown_command",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "shell"})},
            "expect": {"error": "unknown_command"},
        },
        {
            "name": "id_empty",
            "input": {"raw_json": compact({"v": 1, "id": "", "cmd": "status"})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "id_too_long_65",
            "input": {"raw_json": compact({"v": 1, "id": "a" * 65, "cmd": "status"})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "id_invalid_char",
            "input": {"raw_json": compact({"v": 1, "id": "req/1", "cmd": "status"})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "unknown_envelope_field",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "status", "extra": True})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "unknown_param_field_connect",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "connect", "params": {"dns": "192.0.2.1"}})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "unknown_param_field_import",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "cmd": "import",
                    "params": {"kind": "invite", "payload": INVITE_SAMPLE_URI, "path": "/etc/passwd"},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "wrong_key_case",
            "input": {"raw_json": '{"v":1,"id":"r1","Cmd":"status"}'},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "duplicate_key",
            "input": {"raw_json": '{"v":1,"id":"r1","cmd":"status","cmd":"connect"}'},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "params_null",
            "input": {"raw_json": '{"v":1,"id":"r1","cmd":"status","params":null}'},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "non_object_array",
            "input": {"raw_json": '["status"]'},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "non_object_string",
            "input": {"raw_json": '"status"'},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "trailing_garbage",
            "input": {"raw_json": '{"v":1,"id":"r1","cmd":"status"}{}'},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "bad_utf8_in_json",
            "input": {"raw_hex": (b'{"v":1,"id":"r1","cmd":"status","x":"\xff"}').hex()},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "events_unknown_event_type",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "events", "params": {"types": ["unknown_ev"]}})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "events_empty_types",
            "comment": "ADR-0039 §7.5: a types filter, when present, lists one or more event types.",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "events", "params": {"types": []}})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "import_bad_kind",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "import", "params": {"kind": "file", "payload": "x"}})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "import_empty_payload",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "import", "params": {"kind": "invite", "payload": ""}})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "import_replace_non_bool",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "cmd": "import",
                    "params": {"kind": "invite", "payload": INVITE_SAMPLE_URI, "replace": "yes"},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "import_bundle_bad_base64",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "cmd": "import", "params": {"kind": "bundle", "payload": "not!b64"}})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "import_bundle_unpadded_base64",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "cmd": "import",
                    "params": {"kind": "bundle", "payload": BUNDLE_SAMPLE_B64.rstrip("=")},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "import_bundle_whitespace_base64",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "cmd": "import",
                    "params": {"kind": "bundle", "payload": "ZmFr\nZQ=="},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        # --- Size limit negatives (synthesized in test) ---
        {
            "name": "status_frame_over_128k",
            "input": {"synth": "status_oversized_frame"},
            "expect": {"error": "payload_too_large", "details": {"max_bytes": DEFAULT_MAX_REQUEST}},
        },
        {
            "name": "invite_payload_over_64k",
            "input": {"synth": "invite_oversized"},
            "expect": {"error": "payload_too_large", "details": {"max_bytes": MAX_INVITE_PAYLOAD}},
        },
        {
            "name": "bundle_decoded_over_8m",
            "input": {"synth": "bundle_decoded_oversized"},
            "expect": {"error": "payload_too_large", "details": {"max_bytes": MAX_BUNDLE_DECODED}},
        },
    ]
    return {
        "suite": "localapi/requests",
        "version": 1,
        "spec": SPEC + " §5–§8",
        "generator": GEN,
        "description": "Strict request decoding for all v1 commands, version negotiation, unknown-field/duplicate-key/bad-UTF-8 rejection, and import size limits.",
        "cases": cases,
    }


def build_responses():
    cases = [
        {
            "name": "status_ok_with_versions",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "req-1",
                    "ok": True,
                    "result": status_obj(api_min=1, api_max=1),
                })
            },
            "expect": {"ok": True, "v": 1, "id": "req-1", "resp_ok": True, "api_min": 1, "api_max": 1},
        },
        {
            "name": "status_ok_stopped_omitted_zero_ts",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "req-2",
                    "ok": True,
                    "result": {
                        "state": "stopped",
                        "running": False,
                        "uptime_seconds": 0,
                        "server": "",
                        "transport": "",
                        "last_error": "",
                    },
                })
            },
            "expect": {"ok": True, "v": 1, "id": "req-2", "resp_ok": True},
        },
        {
            "name": "connect_ok",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "req-3",
                    "ok": True,
                    "result": {"accepted": True, "status": status_obj(state="starting")},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "req-3", "resp_ok": True},
        },
        {
            "name": "disconnect_ok",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "req-4",
                    "ok": True,
                    "result": {"accepted": True, "status": status_obj(state="stopping")},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "req-4", "resp_ok": True},
        },
        {
            "name": "events_subscribed_ok",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "ok": True,
                    "result": {"subscribed": True, "status": status_obj()},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-1", "resp_ok": True},
        },
        {
            "name": "import_updated_ok",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "imp-1",
                    "ok": True,
                    "result": {
                        "kind": "bundle",
                        "result": "updated",
                        "bundle_seq": 43,
                        "bundle_soft_expiry_at": "2027-01-15T00:00:00Z",
                    },
                })
            },
            "expect": {"ok": True, "v": 1, "id": "imp-1", "resp_ok": True},
        },
        {
            "name": "success_ignores_unknown_optional_fields",
            "comment": "ADR-0039 §5: clients must ignore unknown optional fields in v=1 responses.",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "req-5",
                    "ok": True,
                    "future_envelope_field": "ignored",
                    "result": status_obj(future_result_field=123),
                })
            },
            "expect": {"ok": True, "v": 1, "id": "req-5", "resp_ok": True, "ignored_unknown": True},
        },
    ]

    for code, retryable in ERROR_CODES:
        err_obj = {
            "code": code,
            "message": f"error: {code}",
            "retryable": retryable,
        }
        if code == "unsupported_version":
            err_obj["details"] = {"min_v": 1, "max_v": 1}
        elif code == "payload_too_large":
            err_obj["details"] = {"max_bytes": DEFAULT_MAX_REQUEST}
        cases.append({
            "name": f"error_{code}",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "err-1",
                    "ok": False,
                    "error": err_obj,
                })
            },
            "expect": {
                "ok": True,
                "v": 1,
                "id": "err-1",
                "resp_ok": False,
                "code": code,
                "retryable": retryable,
            },
        })

    cases.extend([
        {
            "name": "neg_missing_version",
            "input": {"raw_json": compact({"id": "r1", "ok": True, "result": {}})},
            "expect": {"error": "unsupported_version"},
        },
        {
            "name": "neg_unsupported_version",
            "input": {"raw_json": compact({"v": 2, "id": "r1", "ok": True, "result": {}})},
            "expect": {"error": "unsupported_version"},
        },
        {
            "name": "neg_both_result_and_error",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": True,
                    "result": {},
                    "error": {"code": "busy", "message": "busy", "retryable": True},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_neither_result_nor_error",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True})},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_unknown_error_code",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "made_up", "message": "nope", "retryable": False},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_error_message_too_long",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "internal_error", "message": "x" * (MAX_SANITIZED_MSG + 1), "retryable": True},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_error_message_control_char",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "internal_error", "message": "line1\nline2", "retryable": True},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_bad_utf8",
            "input": {"raw_hex": (b'{"v":1,"id":"r1","ok":true,"result":{"x":"\xfe"}}').hex()},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_duplicate_key",
            "input": {"raw_json": '{"v":1,"id":"r1","ok":true,"ok":false,"result":{}}'},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_trailing_garbage",
            "input": {"raw_json": '{"v":1,"id":"r1","ok":true,"result":{}}garbage'},
            "expect": {"error": "invalid_request"},
        },
    ])
    return {
        "suite": "localapi/responses",
        "version": 1,
        "spec": SPEC + " §5, §7, §8",
        "generator": GEN,
        "description": "Response envelopes for all 5 commands and all 14 error codes, unknown-field tolerance, and negative decoding cases.",
        "cases": cases,
    }


def build_events():
    cases = [
        {
            "name": "status_changed",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "status_changed",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:00Z",
                    "dropped": 0,
                    "data": status_obj(),
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-1", "event": "status_changed", "seq": 1, "ts": "2026-12-22T12:00:00Z", "dropped": 0},
        },
        {
            "name": "path_changed",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "path_changed",
                    "seq": 2,
                    "ts": "2026-12-22T12:00:05.500Z",
                    "dropped": 0,
                    "data": {
                        "path_id": "p2",
                        "server": "entry-b",
                        "exit": "exit-c",
                        "transport": "awg",
                        "path_state": "healthy",
                        "reason": "primary_switch",
                    },
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-1", "event": "path_changed", "seq": 2, "ts": "2026-12-22T12:00:05.500Z", "dropped": 0},
        },
        {
            "name": "bundle_updated",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "bundle_updated",
                    "seq": 3,
                    "ts": "2026-12-22T12:00:10Z",
                    "dropped": 0,
                    "data": {
                        "bundle_seq": 43,
                        "bundle_soft_expired": False,
                        "bundle_soft_expiry_at": "2027-01-15T00:00:00Z",
                    },
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-1", "event": "bundle_updated", "seq": 3, "ts": "2026-12-22T12:00:10Z", "dropped": 0},
        },
        {
            "name": "warning_with_dropped",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "warning",
                    "seq": 10,
                    "ts": "2026-12-22T12:00:20Z",
                    "dropped": 4,
                    "data": {"code": "bundle_soft_expiry", "message": "active bundle is past soft expiry"},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-1", "event": "warning", "seq": 10, "ts": "2026-12-22T12:00:20Z", "dropped": 4},
        },
        {
            "name": "error_event",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "error",
                    "seq": 11,
                    "ts": "2026-12-22T12:00:25Z",
                    "dropped": 0,
                    "data": {"code": "timeout", "message": "control transition timed out"},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-1", "event": "error", "seq": 11, "ts": "2026-12-22T12:00:25Z", "dropped": 0},
        },
        {
            "name": "heartbeat_ignores_unknown_optional_fields",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "heartbeat",
                    "seq": 12,
                    "ts": "2026-12-22T12:00:30Z",
                    "dropped": 0,
                    "future": True,
                    "data": {"future_data": 1},
                })
            },
            "expect": {"ok": True, "v": 1, "id": "sub-1", "event": "heartbeat", "seq": 12, "ts": "2026-12-22T12:00:30Z", "dropped": 0, "ignored_unknown": True},
        },
        # --- Negative event cases ---
        {
            "name": "neg_seq_zero",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "heartbeat",
                    "seq": 0,
                    "ts": "2026-12-22T12:00:30Z",
                    "dropped": 0,
                    "data": {},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_missing_dropped",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "heartbeat",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:30Z",
                    "data": {},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_dropped_negative",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "heartbeat",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:30Z",
                    "dropped": -1,
                    "data": {},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_non_utc_timestamp",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "heartbeat",
                    "seq": 1,
                    "ts": "2026-12-22T15:00:30+03:00",
                    "dropped": 0,
                    "data": {},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_unknown_event_type",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "secret_dump",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:30Z",
                    "dropped": 0,
                    "data": {},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_bad_utf8",
            "input": {"raw_hex": (b'{"v":1,"id":"sub-1","event":"heartbeat","seq":1,"ts":"2026-12-22T12:00:30Z","dropped":0,"data":{"x":"\x80"}}').hex()},
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_event_message_control_char",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "warning",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:30Z",
                    "dropped": 0,
                    "data": {"code": "warn", "message": "bad\x07bell"},
                })
            },
            "expect": {"error": "invalid_request"},
        },
        {
            "name": "neg_event_message_too_long",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "error",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:30Z",
                    "dropped": 0,
                    "data": {"code": "err", "message": "e" * (MAX_SANITIZED_MSG + 1)},
                })
            },
            "expect": {"error": "invalid_request"},
        },
    ]
    return {
        "suite": "localapi/events",
        "version": 1,
        "spec": SPEC + " §7.1, §7.5",
        "generator": GEN,
        "description": "Event frames for all 6 v1 event types, backpressure dropped counter, unknown-field tolerance, and negative cases.",
        "cases": cases,
    }


def build_secrets():
    cases = [
        {
            "name": "clean_status_response",
            "input": {"raw_json": compact({"v": 1, "id": "req-1", "ok": True, "result": status_obj()})},
            "expect": {"ok": True},
        },
        {
            "name": "clean_warning_event",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "warning",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:00Z",
                    "dropped": 0,
                    "data": {"code": "soft_expiry", "message": "active bundle is past soft expiry"},
                })
            },
            "expect": {"ok": True},
        },
        # --- Forbidden key names (ADR-0039 §10) ---
        {
            "name": "leak_field_private_key",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(private_key="fake-ed25519-sk")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_master_secret",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(master_secret="0011223344556677")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_bundle_token",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(bundle_token="fake-bundle-token")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_sub_token",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(sub_token="fake-sub-token")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_network_id",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(network_id="fake-network-id")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_device_id",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(device_id="fake-device-id")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_server_ip",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(server_ip="198.51.100.10")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_authority_url",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(authority_url="https://authority.example.invalid")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_reality_public_key",
            "input": {"raw_json": compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(reality_public_key="fake-reality-pk")})},
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        {
            "name": "leak_field_nested_psk",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {
                        "code": "internal_error",
                        "message": "failed",
                        "retryable": True,
                        "details": {"psk": "fake-awg-psk"},
                    },
                })
            },
            "expect": {"error": "secret_leaked", "reason": "forbidden_field"},
        },
        # --- Forbidden content in free-text fields ---
        {
            "name": "leak_text_ipv4_port",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "internal_error", "message": "dial tcp 198.51.100.10:443 failed", "retryable": True},
                })
            },
            "expect": {"error": "secret_leaked", "reason": "ip_address"},
        },
        {
            "name": "leak_text_ipv6_bracketed",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "internal_error", "message": "dial [2001:db8::1]:443 failed", "retryable": True},
                })
            },
            "expect": {"error": "secret_leaked", "reason": "ip_address"},
        },
        {
            "name": "leak_text_authority_url",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "timeout", "message": "fetch https://authority.example.invalid/v1/bundle failed", "retryable": True},
                })
            },
            "expect": {"error": "secret_leaked", "reason": "url"},
        },
        {
            "name": "leak_text_invite_uri",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "invalid_input", "message": "bad invite meshvpn-invite:ZmFrZQ", "retryable": False},
                })
            },
            "expect": {"error": "secret_leaked", "reason": "url"},
        },
        {
            "name": "leak_text_unix_path",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "internal_error", "message": "open /var/lib/meshvpn/device.key denied", "retryable": False},
                })
            },
            "expect": {"error": "secret_leaked", "reason": "path"},
        },
        {
            "name": "leak_text_windows_path",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "internal_error", "message": r"open C:\ProgramData\MeshVPN\device.key denied", "retryable": False},
                })
            },
            "expect": {"error": "secret_leaked", "reason": "path"},
        },
        {
            "name": "leak_text_stack_trace",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "r1",
                    "ok": False,
                    "error": {"code": "internal_error", "message": "goroutine 1 [running]: main.serve()", "retryable": True},
                })
            },
            "expect": {"error": "secret_leaked", "reason": "stack_trace"},
        },
        {
            "name": "leak_text_status_last_error_ip",
            "input": {
                "raw_json": compact({
                    "v": 1,
                    "id": "sub-1",
                    "event": "status_changed",
                    "seq": 1,
                    "ts": "2026-12-22T12:00:00Z",
                    "dropped": 0,
                    "data": status_obj(last_error="unreachable 203.0.113.5"),
                })
            },
            "expect": {"error": "secret_leaked", "reason": "ip_address"},
        },
    ]
    def path_event(**data):
        base = {"path_id": "n1/reality", "server": "n1", "transport": "vless-reality", "path_state": "healthy"}
        base.update(data)
        return compact({
            "v": 1,
            "id": "sub-1",
            "event": "path_changed",
            "seq": 1,
            "ts": "2026-12-22T12:00:00.123Z",
            "dropped": 0,
            "data": base,
        })

    def status_resp(**overrides):
        return compact({"v": 1, "id": "r1", "ok": True, "result": status_obj(**overrides)})

    cases.append({
        "name": "clean_identifiers_and_timestamps",
        "comment": "Path identifiers, versions and timestamps are not addresses or URLs.",
        "input": {"raw_json": path_event(path_id="n1/hy2@chain-1.addr0", exit="n2", build="1.2.3")},
        "expect": {"ok": True},
    })
    for name, raw, reason in [
        ("leak_path_changed_server_ipv4", path_event(server="198.51.100.10"), "ip_address"),
        ("leak_path_changed_exit_ipv6", path_event(exit="2001:db8::"), "ip_address"),
        ("leak_path_changed_path_id_labeled_ipv4", path_event(path_id="n1/reality@198.51.100.10"), "ip_address"),
        ("leak_status_transport_ipv6_loopback", status_resp(transport="::1"), "ip_address"),
        ("leak_unknown_field_url", status_resp(future_field="https://authority.example.invalid"), "url"),
        ("leak_unknown_nested_field_ipv4", status_resp(future={"list": ["peer=203.0.113.5"]}), "ip_address"),
        ("leak_field_name_ipv4", status_resp(future={"203.0.113.5": 1}), "ip_address"),
    ]:
        cases.append({
            "name": name,
            "input": {"raw_json": raw},
            "expect": {"error": "secret_leaked", "reason": reason},
        })
    return {
        "suite": "localapi/secrets",
        "version": 1,
        "spec": SPEC + " §10",
        "generator": GEN,
        "description": "Negative and control vectors verifying ADR-0039 §10 secret-free rules for agent -> app messages.",
        "cases": cases,
    }


def main():
    check = "--check" in sys.argv[1:]
    suites = {
        "framing.json": build_framing(),
        "requests.json": build_requests(),
        "responses.json": build_responses(),
        "events.json": build_events(),
        "secrets.json": build_secrets(),
    }
    stale = False
    for name, data in suites.items():
        path = os.path.join(HERE, name)
        rendered = json.dumps(data, indent=2) + "\n"
        if check:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    existing = f.read()
            except FileNotFoundError:
                print(f"localapi vectors: missing {path}", file=sys.stderr)
                stale = True
                continue
            if existing != rendered:
                print(f"localapi vectors: stale {path}", file=sys.stderr)
                stale = True
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(rendered)
    if check and stale:
        sys.exit(1)


if __name__ == "__main__":
    main()

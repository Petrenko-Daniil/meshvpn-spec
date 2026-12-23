#!/usr/bin/env python3
"""Reference generator for Authority and Sync v1 wire contracts (spec/proto/authority/README.md, v0-draft).

Writes (next to this script):
- encoding.json  canonical CBOR bytes of all authority wire messages; unknown fields; decode errors
- digest.json    chain_tree_digest, copies_hash, ops_digest, bucket_hash, frontier_hash, bundle_token,
                 sub_token
- sync_limits.json negative vectors for SyncOps list/cursor limits, RangeSkipHash length,
                 cursor-progress checks, and SyncDigest bucket-prefix extension checks
- telemetry.json   negative vectors for SubmitTelemetry, TeleCohort, and DirectUsageAttribution
                 (spec/proto/authority/README.md §10)

Independent of any Go implementation (AGENTS.md section 4): Python standard library only.
Canonical CBOR, BLAKE2b-256 and label primitives are reused from the chain/cbor generators.
read_reference.py re-verifies every case from the bytes with separately written code.

Deterministic: fixed public seeds, fixed timestamps, no randomness, no clock.

Usage: python3 -I gen_reference.py           # rewrite the JSON files
       python3 -I gen_reference.py --check   # exit 1 if a file differs
"""

import base64
import binascii
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import urllib.parse

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/authority/gen_reference.py"
SPEC = "spec/proto/authority/README.md; ADR-0016, ADR-0031"


def _load(name, rel):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, os.path.join(OUT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CB = _load("auth_cbor_ref", "../cbor/gen_reference.py")
CH = _load("auth_chain_ref", "../chain/gen_reference.py")

enc, blake, label, lp, u64 = CH.enc, CH.blake, CH.label, CH.lp, CH.u64

MAX_INT64 = (1 << 63) - 1


class Fail(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ---- schemas (spec/proto/authority/README.md §4) -----------------------------------------
# field -> (name, type, required)

SCHEMAS = {
    "SubmitOpRequest": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("op", "bytes", True),
        4: ("aums", ["bytes"], False),
    },
    "SubmitOpResponse": {
        1: ("version", "u8", True),
        2: ("status", "u8", True),
        3: ("op_hash", "bytes", True),
        4: ("reason", "text", False),
    },
    "SyncDigestRequest": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("mode", "u8", True),
        4: ("prefix", "bytes", False),
        5: ("cursor", "bytes", False),
        6: ("limit", "u32", False),
    },
    "SyncDigestResponse": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("chain_head", "bytes", True),
        4: ("chain_tree_digest", "bytes", True),
        5: ("ops_digest", "bytes", True),
        6: ("op_count", "u64", True),
        7: ("state_digest", "bytes", False),
        8: ("authors", ["AuthorFrontier"], False),
        9: ("buckets", ["BucketDigest"], False),
        10: ("hashes", ["OpDigestEntry"], False),
        11: ("chain_entries", ["ChainDigestEntry"], False),
        12: ("next_cursor", "bytes", False),
    },
    "AuthorFrontier": {
        1: ("key", "bytes", True),
        2: ("incarnation", "u64", True),
        3: ("contiguous_seq", "u64", True),
        4: ("max_seq", "u64", True),
        5: ("max_hlc", "u64", True),
        6: ("frontier_hash", "bytes", True),
    },
    "BucketDigest": {
        1: ("prefix", "bytes", True),
        2: ("count", "u64", True),
        3: ("hash", "bytes", True),
    },
    "ChainDigestEntry": {
        1: ("aum_hash", "bytes", True),
        2: ("sigs_hash", "bytes", True),
    },
    "OpDigestEntry": {
        1: ("op_hash", "bytes", True),
        2: ("copies_hash", "bytes", True),
    },
    "SyncOpsRequest": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("aum_ids", ["bytes"], False),
        4: ("op_ids", ["bytes"], False),
        5: ("ranges", ["AuthorRange"], False),
        6: ("max_ops", "u32", False),
        7: ("max_bytes", "u32", False),
        8: ("cursor", "bytes", False),
    },
    "AuthorRange": {
        1: ("key", "bytes", True),
        2: ("incarnation", "u64", True),
        3: ("after_seq", "u64", True),
    },
    "SyncOpsResponse": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("aums", ["bytes"], False),
        4: ("ops", ["bytes"], False),
        5: ("missing_ids", ["bytes"], False),
        6: ("next_cursor", "bytes", False),
    },
    "GetBundleRequest": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("audience", "Audience", True),
        4: ("known_seq", "u64", False),
        5: ("known_bundle_hash", "bytes", False),
        6: ("known_chain_head", "bytes", False),
        7: ("known_ops_digest", "bytes", False),
        8: ("known_op_count", "u64", False),
        9: ("pop", "BundlePop", False),
    },
    "BundlePop": {
        1: ("challenge_id", "bytes", True),
        2: ("proof", "bytes", True),
    },
    "Audience": {
        1: ("kind", "u8", True),
        2: ("id", "bytes", True),
    },
    "GetBundleResponse": {
        1: ("version", "u8", True),
        2: ("status", "u8", True),
        3: ("chain_head", "bytes", True),
        4: ("ops_digest", "bytes", True),
        5: ("bundle", "bytes", False),
        6: ("seq", "u64", False),
    },
    "GetBundleChallengeRequest": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("device_id", "bytes", True),
    },
    "GetBundleChallengeResponse": {
        1: ("version", "u8", True),
        2: ("challenge_id", "bytes", True),
        3: ("box", "bytes", True),
        4: ("expires_at", "u64", True),
    },
    "HealthResponse": {
        1: ("version", "u8", True),
        2: ("ok", "bool", True),
        3: ("network_id", "bytes", False),
        4: ("authority_id", "bytes", False),
        5: ("time_hlc", "u64", False),
        6: ("chain_head", "bytes", False),
        7: ("ops_digest", "bytes", False),
        8: ("proto_min", "u16", False),
        9: ("proto_max", "u16", False),
    },
    "ErrorResponse": {
        1: ("version", "u8", True),
        2: ("code", "text", True),
        3: ("message", "text", False),
        4: ("detail", "text", False),
    },
    "SubmitTelemetryRequest": {
        1: ("version", "u8", True),
        2: ("network_id", "bytes", True),
        3: ("sender_kind", "u8", True),
        4: ("sender_id", "bytes", True),
        5: ("seq", "u64", True),
        6: ("interval_start", "u64", True),
        7: ("interval_end", "u64", True),
        8: ("own_degraded", "bool", False),
        9: ("paths", ["PathQualitySample"], False),
        10: ("usage", ["SeatTrafficSample"], False),
    },
    "PathQualitySample": {
        1: ("target_kind", "u8", True),
        2: ("target_id", "bytes", True),
        3: ("seat_idx", "u16", False),
        4: ("tier", "u8", True),
        5: ("profile", "u8", False),
        6: ("rtt_p50_ms", "u32", False),
        7: ("rtt_p95_ms", "u32", False),
        8: ("loss_ppm", "u32", False),
        9: ("success_class", "u8", False),
        10: ("success_count", "u32", False),
        11: ("failures", ["FailureClassCount"], False),
        12: ("throughput_buckets", ["ThroughputBucket"], False),
    },
    "FailureClassCount": {
        1: ("class", "u8", True),
        2: ("count", "u32", True),
    },
    "ThroughputBucket": {
        1: ("bucket", "u8", True),
        2: ("count", "u32", True),
    },
    "SeatTrafficSample": {
        1: ("resource_id", "bytes", True),
        2: ("seat_idx", "u16", False),
        3: ("consumer", "bytes", False),
        4: ("up_bytes", "u64", True),
        5: ("down_bytes", "u64", True),
        6: ("probe_bytes", "u64", False),
        7: ("demand_bps", "u64", False),
    },
    "SubmitTelemetryResponse": {
        1: ("version", "u8", True),
        2: ("status", "u8", True),
        3: ("accepted_seq", "u64", True),
        4: ("server_time", "u64", True),
        5: ("next_min_interval_s", "u32", False),
        6: ("reason", "text", False),
    },
    "TeleCohort": {
        1: ("version", "u8", True),
        2: ("resource_id", "bytes", True),
        3: ("cohort", "text", True),
        4: ("window_end", "u64", True),
        5: ("device_count", "u32", True),
        6: ("rtt_p50_ms", "u32", False),
        7: ("rtt_p95_ms", "u32", False),
        8: ("success_ppm", "u32", False),
        9: ("goodput", "u64", False),
        10: ("own_degraded", "bool", False),
        11: ("failures", ["FailureClassCount"], False),
    },
    "DirectUsageAttribution": {
        1: ("version", "u8", True),
        2: ("resource_id", "bytes", True),
        3: ("period_start", "u64", True),
        4: ("window_end", "u64", True),
        5: ("provider_delta", "u64", True),
        6: ("client_sum", "u64", True),
        7: ("shortfall_streak", "u16", True),
        8: ("unreliable", "bool", False),
    },
}

LIMIT = {"u8": 255, "u16": 65535, "u32": 2**32 - 1, "u64": 2**64 - 1}


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def empty(v):
    return v is False or (not isinstance(v, bool) and v in (0, b"", "", [], {}))


def check_type(t, v):
    if v is None:
        raise Fail("non_canonical_record")
    if isinstance(t, list):
        if not isinstance(v, list):
            raise Fail("type")
        for x in v:
            check_type(t[0], x)
        return
    if t in LIMIT:
        if not (is_int(v) and 0 <= v <= LIMIT[t]):
            raise Fail("type")
    elif t == "bool":
        if not isinstance(v, bool):
            raise Fail("type")
    elif t == "bytes":
        if not isinstance(v, bytes):
            raise Fail("type")
    elif t == "text":
        if not isinstance(v, str):
            raise Fail("type")
    elif t in SCHEMAS:
        check_record(t, v)
    else:
        raise AssertionError(t)


def check_record(name, m):
    if not isinstance(m, dict) or not all(is_int(k) and k >= 0 for k in m):
        raise Fail("record_key" if isinstance(m, dict) else "type")
    for f, (_, t, req) in SCHEMAS[name].items():
        if f not in m:
            if req:
                raise Fail("missing_field")
            continue
        check_type(t, m[f])
        if not req and empty(m[f]):
            raise Fail("non_canonical_record")


def strictly_ascending(xs):
    return all(a < b for a, b in zip(xs, xs[1:]))


def check_lengths(name, m):
    def need32(*vals):
        for v in vals:
            if len(v) != 32:
                raise Fail("bad_length")

    if name == "SubmitOpRequest":
        need32(m[2])
        if len(m[3]) == 0:
            raise Fail("bad_length")
        if any(len(a) == 0 for a in m.get(4, [])):
            raise Fail("bad_length")
    elif name == "SubmitOpResponse":
        need32(m[3])
    elif name == "SyncDigestRequest":
        need32(m[2])
        if 4 in m and not (1 <= len(m[4]) <= 4):
            raise Fail("bad_length")
    elif name == "SyncDigestResponse":
        need32(m[2], m[3], m[4], m[5])
        if 7 in m:
            need32(m[7])
        for a in m.get(8, []):
            need32(a[1], a[6])
        for b in m.get(9, []):
            if not (1 <= len(b[1]) <= 4) or len(b[3]) != 32:
                raise Fail("bad_length")
        for e in m.get(10, []):
            need32(e[1], e[2])
        for ce in m.get(11, []):
            need32(ce[1], ce[2])
    elif name == "SyncOpsRequest":
        need32(m[2])
        for h in m.get(3, []) + m.get(4, []):
            need32(h)
        for r in m.get(5, []):
            need32(r[1])
    elif name == "SyncOpsResponse":
        need32(m[2])
        if any(len(a) == 0 for a in m.get(3, [])):
            raise Fail("bad_length")
        if any(len(o) == 0 for o in m.get(4, [])):
            raise Fail("bad_length")
        for h in m.get(5, []):
            need32(h)
    elif name == "GetBundleRequest":
        need32(m[2])
        if not (1 <= len(m[3][2]) <= 64):
            raise Fail("bad_length")
        for f in (5, 6, 7):
            if f in m:
                need32(m[f])
        if 9 in m:
            if len(m[9][1]) != 16 or len(m[9][2]) != 32:
                raise Fail("bad_length")
    elif name == "GetBundleResponse":
        need32(m[3], m[4])
        if 5 in m and len(m[5]) == 0:
            raise Fail("bad_length")
    elif name == "GetBundleChallengeRequest":
        need32(m[2])
        if not (1 <= len(m[3]) <= 64):
            raise Fail("bad_length")
    elif name == "GetBundleChallengeResponse":
        if len(m[2]) != 16 or len(m[3]) != 80:
            raise Fail("bad_length")
    elif name == "HealthResponse":
        need32(*(m[f] for f in (3, 4, 6, 7) if f in m))
    elif name == "ErrorResponse":
        if len(m[2].encode("utf-8")) == 0:
            raise Fail("bad_length")
    elif name == "SubmitTelemetryRequest":
        need32(m[2])
        if m[3] == 1:
            if not (1 <= len(m[4]) <= 32):
                raise Fail("bad_length")
        elif m[3] == 2:
            if len(m[4]) != 32:
                raise Fail("bad_length")
        for p in m.get(9, []):
            if p[1] == 1 and len(p[2]) != 16:
                raise Fail("bad_length")
            elif p[1] == 2 and not (1 <= len(p[2]) <= 32):
                raise Fail("bad_length")
        for u in m.get(10, []):
            if 2 in u:
                if len(u[1]) != 16:
                    raise Fail("bad_length")
            else:
                if not (1 <= len(u[1]) <= 32):
                    raise Fail("bad_length")
            if 3 in u and not (1 <= len(u[3]) <= 32):
                raise Fail("bad_length")
    elif name == "TeleCohort":
        if len(m[2]) != 16:
            raise Fail("bad_length")
    elif name == "DirectUsageAttribution":
        if len(m[2]) != 16:
            raise Fail("bad_length")


def check_values(name, m):
    if name == "SubmitOpResponse":
        if m[2] not in (1, 2, 3, 4):
            raise Fail("bad_value")
    elif name == "SyncDigestRequest":
        if m[3] not in (1, 2, 3, 4):
            raise Fail("bad_value")
        if 6 in m and m[6] < 1:
            raise Fail("bad_value")
    elif name == "SyncDigestResponse":
        for a in m.get(8, []):
            if a[4] < a[3] or max(a[2], a[3], a[4], a[5]) > MAX_INT64:
                raise Fail("bad_value")
        for b in m.get(9, []):
            if b[2] < 1:
                raise Fail("bad_value")
    elif name == "SyncOpsRequest":
        if any(max(r[2], r[3]) > MAX_INT64 for r in m.get(5, [])):
            raise Fail("bad_value")
        if 6 in m and m[6] < 1:
            raise Fail("bad_value")
        if 7 in m and m[7] < 1:
            raise Fail("bad_value")
    elif name == "GetBundleRequest":
        if m[3][1] not in (1, 2):
            raise Fail("bad_value")
        if 4 in m and (m[4] < 1 or m[4] > MAX_INT64):
            raise Fail("bad_value")
        if 8 in m and (m[8] < 1 or m[8] > MAX_INT64):
            raise Fail("bad_value")
    elif name == "GetBundleResponse":
        if m[2] not in (1, 2, 3):
            raise Fail("bad_value")
        if 6 in m and m[6] < 1:
            raise Fail("bad_value")
    elif name == "GetBundleChallengeResponse":
        if m[4] < 1 or m[4] > MAX_INT64:
            raise Fail("bad_value")
    elif name == "HealthResponse":
        if 8 in m and 9 in m and (m[8] < 1 or m[9] < m[8]):
            raise Fail("bad_value")
    elif name == "SubmitTelemetryRequest":
        if m[3] not in (1, 2):
            raise Fail("bad_value")
        if m[5] < 1 or m[5] > MAX_INT64:
            raise Fail("bad_value")
        if m[6] % 60 != 0 or m[7] % 60 != 0 or m[7] <= m[6] or (m[7] - m[6]) > 3600:
            raise Fail("bad_value")
        if len(m.get(9, [])) > 64 or len(m.get(10, [])) > 128:
            raise Fail("bad_value")
        for p in m.get(9, []):
            if p[1] not in (1, 2):
                raise Fail("bad_value")
            if 3 in p and p[3] > 65534:
                raise Fail("bad_value")
            if p[4] not in (1, 2, 3):
                raise Fail("bad_value")
            if 5 in p and p[5] not in (1, 2):
                raise Fail("bad_value")
            if 6 in p and 7 in p and p[7] < p[6]:
                raise Fail("bad_value")
            if 8 in p and p[8] > 1_000_000:
                raise Fail("bad_value")
            if 9 in p and p[9] not in (1, 2, 3, 4):
                raise Fail("bad_value")
            if len(p.get(11, [])) > 16 or len(p.get(12, [])) > 8:
                raise Fail("bad_value")
            for fc in p.get(11, []):
                if fc[1] not in range(1, 11) or fc[2] < 1:
                    raise Fail("bad_value")
            for tb in p.get(12, []):
                if tb[1] > 6 or tb[2] < 1:
                    raise Fail("bad_value")
        for u in m.get(10, []):
            if 2 in u and u[2] > 65534:
                raise Fail("bad_value")
            if 6 in u and u[6] > u[4] + u[5]:
                raise Fail("bad_value")
    elif name == "SubmitTelemetryResponse":
        if m[2] not in (1, 2, 3):
            raise Fail("bad_value")
    elif name == "TeleCohort":
        if not valid_cohort(m[3]):
            raise Fail("bad_value")
        if m[4] % 60 != 0 or m[5] < 5:
            raise Fail("bad_value")
        if 8 in m and m[8] > 1_000_000:
            raise Fail("bad_value")
        for fc in m.get(11, []):
            if fc[1] not in range(1, 11) or fc[2] < 1:
                raise Fail("bad_value")
    elif name == "DirectUsageAttribution":
        if bool(m.get(8, False)) != (m[7] >= 3):
            raise Fail("bad_value")


def check_fields(name, m):
    if name == "SubmitOpResponse":
        if (m[2] in (3, 4)) != (4 in m):
            raise Fail("bad_fields")
    elif name == "SyncDigestRequest":
        if 4 in m and m[3] not in (2, 3):
            raise Fail("bad_fields")
    elif name == "SyncDigestResponse":
        present = sum(1 for f in (8, 9, 10, 11) if f in m)
        if present > 1:
            raise Fail("bad_fields")
    elif name == "SyncOpsRequest":
        if not any(f in m for f in (3, 4, 5, 8)):
            raise Fail("bad_fields")
    elif name == "GetBundleRequest":
        if 9 in m and m[3][1] == 2:
            raise Fail("bad_fields")
    elif name == "GetBundleResponse":
        if (m[2] == 1) != (5 in m):
            raise Fail("bad_fields")
    elif name == "HealthResponse":
        # Anonymous callers get only {Version, OK}; authenticated callers get all of 3..9.
        present = sum(1 for f in HEALTH_STATE if f in m)
        if present not in (0, len(HEALTH_STATE)):
            raise Fail("bad_fields")
    elif name == "SubmitTelemetryRequest":
        for p in m.get(9, []):
            if 3 in p and p[1] != 1:
                raise Fail("bad_fields")
    elif name == "SubmitTelemetryResponse":
        if (m[2] == 3) != (6 in m):
            raise Fail("bad_fields")


HEALTH_STATE = (3, 4, 5, 6, 7, 8, 9)


def valid_cohort(s):
    if not isinstance(s, str):
        return False
    parts = s.split("/")
    if len(parts) not in (2, 3):
        return False
    cc, asn = parts[0], parts[1]
    if len(cc) != 2 or not all("A" <= ch <= "Z" for ch in cc):
        return False
    if not asn.startswith("AS"):
        return False
    num = asn[2:]
    if not (1 <= len(num) <= 10) or num[0] == "0" or not all("0" <= ch <= "9" for ch in num):
        return False
    if len(parts) == 3 and (not parts[2] or not all(
            ("a" <= ch <= "z") or ("0" <= ch <= "9") or ch in "_-" for ch in parts[2])):
        return False
    return True


def check_order(name, m):
    if name == "SyncDigestResponse":
        if 8 in m and not strictly_ascending([(a[1], a[2]) for a in m[8]]):
            raise Fail("bad_order")
        if 9 in m and not strictly_ascending([b[1] for b in m[9]]):
            raise Fail("bad_order")
        if 10 in m and not strictly_ascending([e[1] for e in m[10]]):
            raise Fail("bad_order")
        if 11 in m and not strictly_ascending([ce[1] for ce in m[11]]):
            raise Fail("bad_order")
    elif name == "SyncOpsRequest":
        if 3 in m and not strictly_ascending(m[3]):
            raise Fail("bad_order")
        if 4 in m and not strictly_ascending(m[4]):
            raise Fail("bad_order")
        if 5 in m and not strictly_ascending([(r[1], r[2]) for r in m[5]]):
            raise Fail("bad_order")
    elif name == "SyncOpsResponse":
        if 5 in m and not strictly_ascending(m[5]):
            raise Fail("bad_order")
    elif name == "SubmitTelemetryRequest":
        if 9 in m and not strictly_ascending([(p[1], p[2], p.get(3, 0)) for p in m[9]]):
            raise Fail("bad_order")
        for p in m.get(9, []):
            if 11 in p and not strictly_ascending([fc[1] for fc in p[11]]):
                raise Fail("bad_order")
            if 12 in p and not strictly_ascending([tb[1] for tb in p[12]]):
                raise Fail("bad_order")
        if 10 in m and not strictly_ascending([(u[1], u.get(2, 0), u.get(3, b"")) for u in m[10]]):
            raise Fail("bad_order")
    elif name == "TeleCohort":
        if 11 in m and not strictly_ascending([fc[1] for fc in m[11]]):
            raise Fail("bad_order")


def decode_and_check(raw, name):
    try:
        CB.check(raw)
    except CB.Bad as e:
        raise Fail(e.code)
    m = CH.dec(raw)
    check_record(name, m)
    if m[1] != 1:
        raise Fail("bad_version")
    check_lengths(name, m)
    check_values(name, m)
    check_fields(name, m)
    check_order(name, m)
    return m


# ---- JSON description helpers ------------------------------------------------------------

def describe(name, m):
    out, unknown = {}, {}
    for f in sorted(m):
        v = m[f]
        if f not in SCHEMAS[name]:
            unknown[str(f)] = enc(v).hex()
            continue
        key, t, _ = SCHEMAS[name][f]
        out[key] = djs(t, v)
    if unknown:
        out["unknown"] = unknown
    return out


def djs(t, v):
    if isinstance(t, list):
        return [djs(t[0], x) for x in v]
    if t in SCHEMAS:
        return describe(t, v)
    if isinstance(v, bytes):
        return v.hex()
    return v


# ---- Digest & token derivations (spec/proto/authority/README.md §5) ----------------------

def chain_tree_digest(entries):
    """entries: iterable of (aum_hash, normalized_sigs_cbor_or_sigs_hash_pair)."""
    items = []
    for aum_hash, sigs_hash in entries:
        if len(aum_hash) != 32 or len(sigs_hash) != 32:
            raise Fail("bad_length")
        items.append((aum_hash, sigs_hash))
    items.sort(key=lambda x: x[0])
    if len(items) > MAX_INT64:
        raise Fail("bad_integer")
    buf = bytearray(label("sync/chain-tree"))
    buf += u64(len(items))
    for ah, sh in items:
        buf += ah + sh
    return blake(bytes(buf))


MAX_COPIES = 4  # stored signature copies per op_hash (README §5.2, §7.1)


def merge_copies(ops):
    """ops: iterable of (op_hash, [author sig, ...]) for stored copies, in any order, with repeats.
    Returns {op_hash: sorted distinct author sigs, capped at the MAX_COPIES bytewise smallest}."""
    out = {}
    for h, sigs in ops:
        if len(h) != 32:
            raise Fail("bad_length")
        for sig in sigs:
            if len(sig) != 64:
                raise Fail("bad_length")
        out.setdefault(h, set()).update(sigs)
    res = {}
    for h, sigs in out.items():
        if not sigs:
            raise Fail("no_copies")
        res[h] = sorted(sigs)[:MAX_COPIES]
    return res


def copies_hash(sigs):
    """sigs: the stored distinct 64-byte author signatures of one op (already capped)."""
    buf = bytearray(label("sync/op-copies"))
    buf += u64(len(sigs))
    for sig in sorted(sigs):
        buf += sig
    return blake(bytes(buf))


def ops_digest(ops):
    merged = merge_copies(ops)
    if len(merged) > MAX_INT64:
        raise Fail("bad_integer")
    buf = bytearray(label("sync/ops-set"))
    buf += u64(len(merged))
    for h in sorted(merged):
        buf += h + copies_hash(merged[h])
    return blake(bytes(buf))


def bucket_hash(prefix, ops):
    if not (1 <= len(prefix) <= 4):
        raise Fail("bad_length")
    merged = merge_copies(ops)
    matched = sorted(h for h in merged if h.startswith(prefix))
    if not matched:
        raise Fail("empty_bucket")
    buf = bytearray(label("sync/bucket"))
    buf += lp(prefix) + u64(len(matched))
    for h in matched:
        buf += h + copies_hash(merged[h])
    return len(matched), blake(bytes(buf))


def frontier_hash(author_key, incarnation, ops):
    """ops: iterable of (seq, op_hash, hlc)."""
    if len(author_key) != 32:
        raise Fail("bad_length")
    if not (0 <= incarnation <= MAX_INT64):
        raise Fail("bad_integer")
    seen = set()
    for seq, h, time_hlc in ops:
        if len(h) != 32:
            raise Fail("bad_length")
        if not (1 <= seq <= MAX_INT64) or not (0 <= time_hlc <= MAX_INT64):
            raise Fail("bad_integer")
        seen.add((seq, h, time_hlc))
    ordered = sorted(seen, key=lambda x: (x[0], x[1]))
    if not ordered:
        raise Fail("empty_frontier")
    seqs = {x[0] for x in ordered}
    contig = 0
    while (contig + 1) in seqs:
        contig += 1
    max_seq = max(seqs)
    max_hlc = max(x[2] for x in ordered)
    buf = bytearray(label("sync/author"))
    buf += lp(author_key) + u64(incarnation) + u64(len(ordered))
    for seq, h, _ in ordered:
        buf += u64(seq) + h
    return contig, max_seq, max_hlc, blake(bytes(buf))


def derive_token(sub_secret, purpose, user_id, device_id):
    if len(sub_secret) != 32:
        raise Fail("bad_length")
    if len(user_id) != 16:  # user_id is exactly 16 bytes (CONTROL_PLANE §5.1a)
        raise Fail("bad_length")
    if purpose == "bundle-token":
        if not (1 <= len(device_id) <= 32):
            raise Fail("bad_length")
    elif purpose == "sub-token":
        if len(device_id) > 32:
            raise Fail("bad_length")
    else:
        raise ValueError(purpose)
    msg = label(purpose) + lp(user_id) + lp(device_id)
    raw = hmac.new(sub_secret, msg, hashlib.sha256).digest()[:24]
    return raw, base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# ---- Fixed deterministic fixtures --------------------------------------------------------

def h256(tag):
    return blake(tag.encode("utf-8"))


NET_ID = h256("auth-vec/network")
AUTH_ID = hashlib.sha256(b"auth-vec/authority-node").digest()
OP_HASH_1 = h256("auth-vec/op-1")
OP_HASH_2 = h256("auth-vec/op-2")
OP_HASH_3 = h256("auth-vec/op-3")
CHAIN_HEAD = h256("auth-vec/aum-head")
CHAIN_TREE = h256("auth-vec/chain-tree")
OPS_DIG = h256("auth-vec/ops-digest")
STATE_DIG = h256("auth-vec/state-digest")
KEY_A = h256("auth-vec/author-a")
KEY_B = h256("auth-vec/author-b")
FRONT_A = h256("auth-vec/front-a")
FRONT_B = h256("auth-vec/front-b")
AUM_1 = h256("auth-vec/aum-1")
AUM_2 = h256("auth-vec/aum-2")
SIGS_1 = h256("auth-vec/sigs-1")
SIGS_2 = h256("auth-vec/sigs-2")
BUNDLE_HASH = h256("auth-vec/bundle-1")
DEV_ID = b"dev-laptop-01"
NODE_ID = hashlib.sha256(b"auth-vec/node-nl").digest()
SUB_SECRET_G0 = hashlib.sha256(b"auth-vec/sub-secret-g0").digest()
USER_ID_1 = bytes.fromhex("00112233445566778899aabbccddeeff")
COPIES_1 = h256("auth-vec/copies-1")
COPIES_2 = h256("auth-vec/copies-2")
COPIES_3 = h256("auth-vec/copies-3")
POP_CHALLENGE_ID = h256("auth-vec/pop-challenge-id")[:16]
POP_PROOF = h256("auth-vec/pop-proof")
POP_BOX = (h256("auth-vec/pop-box-0") + h256("auth-vec/pop-box-1") + h256("auth-vec/pop-box-2"))[:80]
POP_EXPIRES_AT = 1800000060


def fake_sig(tag):
    return h256(tag + "/r") + h256(tag + "/s")


SIG_1A = fake_sig("auth-vec/sig-1a")
SIG_1B = fake_sig("auth-vec/sig-1b")
SIG_2A = fake_sig("auth-vec/sig-2a")
SIG_3A = fake_sig("auth-vec/sig-3a")
HLC_1 = (1734268800000 << 16) | 1
HLC_2 = (1734268805000 << 16) | 3


def sorted_hashes(*hs):
    return sorted(hs)


OUTPUTS = {}


def write(suite, description, cases):
    names = [c["name"] for c in cases]
    assert len(set(names)) == len(names), suite
    doc = {
        "suite": suite,
        "version": 1,
        "spec": SPEC,
        "generator": GEN,
        "description": description,
        "cases": cases,
    }
    OUTPUTS[suite.split("/")[1] + ".json"] = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


# ---- Suite 1: authority/encoding ---------------------------------------------------------

def gen_encoding():
    cases = []

    def ok(name, comment, rec, m):
        raw = enc(m)
        decode_and_check(raw, rec)
        cases.append({
            "name": name,
            "comment": comment,
            "input": {"record": rec, "cbor": raw.hex()},
            "expect": {"decoded": describe(rec, m)},
        })

    def err_raw(name, comment, rec, raw, want_code):
        try:
            decode_and_check(raw, rec)
        except Fail as e:
            assert e.code == want_code, f"{name}: got {e.code}, want {want_code}"
        else:
            raise AssertionError(f"{name}: expected {want_code}, succeeded")
        cases.append({
            "name": name,
            "comment": comment,
            "input": {"record": rec, "cbor": raw.hex()},
            "expect": {"error": want_code},
        })

    def err(name, comment, rec, m, want_code):
        err_raw(name, comment, rec, enc(m), want_code)

    # Positive cases for all wire records
    ok("submit-op-req-minimal", "SubmitOpRequest without accompanying AUMs",
       "SubmitOpRequest", {1: 1, 2: NET_ID, 3: b"\xa1\x01\x01"})
    ok("submit-op-req-with-aums-unknown", "SubmitOpRequest with AUMs and unknown field 99 preserved",
       "SubmitOpRequest", {1: 1, 2: NET_ID, 3: b"\xa1\x01\x01", 4: [b"\xa1\x01\x01", b"\xa1\x01\x02"], 99: "extra"})
    ok("submit-op-resp-accepted", "SubmitOpResponse accepted (status=1)",
       "SubmitOpResponse", {1: 1, 2: 1, 3: OP_HASH_1})
    ok("submit-op-resp-duplicate", "SubmitOpResponse duplicate (status=2)",
       "SubmitOpResponse", {1: 1, 2: 2, 3: OP_HASH_1})
    ok("submit-op-resp-rejected", "SubmitOpResponse rejected (status=3) with reason",
       "SubmitOpResponse", {1: 1, 2: 3, 3: OP_HASH_1, 4: "bad_signature"})
    ok("submit-op-resp-stored", "SubmitOpResponse stored (status=4): passed the storage rule, "
       "not valid now; Reason is the current evaluation code",
       "SubmitOpResponse", {1: 1, 2: 4, 3: OP_HASH_1, 4: "missing_deps"})

    ok("sync-digest-req-summary", "SyncDigestRequest mode=1 (summary)",
       "SyncDigestRequest", {1: 1, 2: NET_ID, 3: 1})
    ok("sync-digest-req-buckets", "SyncDigestRequest mode=2 (buckets) with prefix and limit",
       "SyncDigestRequest", {1: 1, 2: NET_ID, 3: 2, 4: b"\xab", 6: 256})
    ok("sync-digest-req-hashes", "SyncDigestRequest mode=3 (hashes) with prefix and cursor",
       "SyncDigestRequest", {1: 1, 2: NET_ID, 3: 3, 4: b"\xab", 5: OP_HASH_1, 6: 512})
    ok("sync-digest-req-chain", "SyncDigestRequest mode=4 (chain)",
       "SyncDigestRequest", {1: 1, 2: NET_ID, 3: 4})

    k_lo, k_hi = sorted_hashes(KEY_A, KEY_B)
    ok("sync-digest-resp-summary", "SyncDigestResponse summary with sorted AuthorFrontiers and state_digest",
       "SyncDigestResponse", {
           1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 42, 7: STATE_DIG,
           8: [
               {1: k_lo, 2: 1, 3: 20, 4: 20, 5: HLC_1, 6: FRONT_A},
               {1: k_hi, 2: 7, 3: 10, 4: 22, 5: HLC_2, 6: FRONT_B},
           ],
       })
    ok("sync-digest-resp-buckets", "SyncDigestResponse buckets mode with sorted prefixes",
       "SyncDigestResponse", {
           1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 12,
           9: [
               {1: b"\x0f", 2: 5, 3: OP_HASH_1},
               {1: b"\xf0", 2: 7, 3: OP_HASH_2},
           ],
       })
    op_entries = [{1: h, 2: c} for h, c in sorted(
        [(OP_HASH_1, COPIES_1), (OP_HASH_2, COPIES_2), (OP_HASH_3, COPIES_3)])]
    ok("sync-digest-resp-hashes", "SyncDigestResponse hashes mode with OpDigestEntries "
       "(op_hash, copies_hash) sorted by op_hash and next_cursor",
       "SyncDigestResponse", {
           1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 3,
           10: op_entries,
           12: op_entries[-1][1],
       })
    a_lo, a_hi = sorted_hashes(AUM_1, AUM_2)
    ok("sync-digest-resp-chain", "SyncDigestResponse chain mode with sorted ChainDigestEntries",
       "SyncDigestResponse", {
           1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 0,
           11: [
               {1: a_lo, 2: SIGS_1},
               {1: a_hi, 2: SIGS_2},
           ],
       })

    ok("sync-ops-req-ids", "SyncOpsRequest by sorted aum_ids and op_ids",
       "SyncOpsRequest", {
           1: 1, 2: NET_ID,
           3: sorted_hashes(AUM_1, AUM_2),
           4: sorted_hashes(OP_HASH_1, OP_HASH_2),
           6: 256, 7: 2 << 20,
       })
    ok("sync-ops-req-ranges", "SyncOpsRequest by sorted AuthorRanges",
       "SyncOpsRequest", {
           1: 1, 2: NET_ID,
           5: [
               {1: k_lo, 2: 0, 3: 0},
               {1: k_hi, 2: 3, 3: 15},
           ],
       })
    ok("sync-ops-req-cursor", "SyncOpsRequest continuation by cursor only",
       "SyncOpsRequest", {1: 1, 2: NET_ID, 8: b"\x01\x02\x03"})
    ok("sync-ops-resp", "SyncOpsResponse with AUMs, Ops, sorted missing_ids and next_cursor",
       "SyncOpsResponse", {
           1: 1, 2: NET_ID,
           3: [b"\xa1\x01\x01"],
           4: [b"\xa1\x01\x02", b"\xa1\x01\x03"],
           5: sorted_hashes(OP_HASH_1, OP_HASH_3),
           6: b"\x09\x0a",
       })

    ok("get-bundle-req-node-initial", "GetBundleRequest initial fetch for node audience",
       "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 2, 2: NODE_ID}})
    ok("get-bundle-req-device-conditional", "GetBundleRequest conditional fetch for device audience (admin mTLS omits Pop)",
       "GetBundleRequest", {
           1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID},
           4: 11, 5: BUNDLE_HASH, 6: CHAIN_HEAD, 7: OPS_DIG, 8: 42,
       })
    ok("get-bundle-req-device-initial-pop", "GetBundleRequest initial device fetch with BundlePop (ADR-0036)",
       "GetBundleRequest", {
           1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID},
           9: {1: POP_CHALLENGE_ID, 2: POP_PROOF},
       })
    ok("get-bundle-req-device-conditional-pop", "GetBundleRequest conditional device fetch with BundlePop (ADR-0036)",
       "GetBundleRequest", {
           1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID},
           4: 11, 5: BUNDLE_HASH, 6: CHAIN_HEAD, 7: OPS_DIG, 8: 42,
           9: {1: POP_CHALLENGE_ID, 2: POP_PROOF},
       })
    ok("get-bundle-resp-ok", "GetBundleResponse ok with bundle and seq",
       "GetBundleResponse", {1: 1, 2: 1, 3: CHAIN_HEAD, 4: OPS_DIG, 5: b"\xa1\x01\x01", 6: 12})
    ok("get-bundle-resp-not-modified", "GetBundleResponse not_modified without bundle",
       "GetBundleResponse", {1: 1, 2: 2, 3: CHAIN_HEAD, 4: OPS_DIG, 6: 11})
    ok("get-bundle-resp-stale", "GetBundleResponse stale without bundle",
       "GetBundleResponse", {1: 1, 2: 3, 3: CHAIN_HEAD, 4: OPS_DIG})
    ok("get-bundle-challenge-req", "GetBundleChallengeRequest for device PoP (ADR-0036)",
       "GetBundleChallengeRequest", {1: 1, 2: NET_ID, 3: DEV_ID})
    ok("get-bundle-challenge-req-unknown", "GetBundleChallengeRequest preserving unknown integer field",
       "GetBundleChallengeRequest", {1: 1, 2: NET_ID, 3: DEV_ID, 99: b"\xca\xfe"})
    ok("get-bundle-challenge-resp", "GetBundleChallengeResponse with 16-byte id and 80-byte sealed box (ADR-0036)",
       "GetBundleChallengeResponse", {1: 1, 2: POP_CHALLENGE_ID, 3: POP_BOX, 4: POP_EXPIRES_AT})

    ok("health-resp-anonymous", "HealthResponse to an anonymous caller: only Version and OK",
       "HealthResponse", {1: 1, 2: True})
    ok("health-resp", "HealthResponse to an authenticated (mTLS) caller with state digests "
       "and protocol range",
       "HealthResponse", {
           1: 1, 2: True, 3: NET_ID, 4: AUTH_ID, 5: HLC_1,
           6: CHAIN_HEAD, 7: OPS_DIG, 8: 1, 9: 1,
       })
    ok("error-resp-minimal", "ErrorResponse minimal (no message/detail)",
       "ErrorResponse", {1: 1, 2: "unauthorized"})
    ok("error-resp-full", "ErrorResponse with message and detail",
       "ErrorResponse", {1: 1, 2: "bad_cbor", 3: "invalid canonical CBOR", 4: "non_minimal"})

    # Negative cases covering CBOR errors and every schema/validation error in order
    err_raw("err-cbor-non-minimal", "non-minimal integer encoding in CBOR",
            "ErrorResponse", bytes.fromhex("a2011801026161"), "non_minimal")
    err_raw("err-cbor-key-order", "unsorted CBOR map keys",
            "ErrorResponse", bytes.fromhex("a20261610101"), "key_order")
    err_raw("err-cbor-trailing", "trailing bytes after CBOR item",
            "ErrorResponse", enc({1: 1, 2: "bad"}) + b"\x00", "trailing_bytes")
    err_raw("err-cbor-record-key", "negative map key rejected with record_key",
            "ErrorResponse", enc({-1: 1, 1: 1, 2: "x"}), "record_key")
    err("err-type-int-field", "wrong CBOR type for Version",
        "ErrorResponse", {1: "1", 2: "bad"}, "type")
    err("err-type-u8-overflow", "integer > 255 for u8 status",
        "SubmitOpResponse", {1: 1, 2: 256, 3: OP_HASH_1}, "type")
    err("err-missing-field", "missing required NetworkID",
        "SubmitOpRequest", {1: 1, 3: b"\x01"}, "missing_field")
    err("err-missing-nested-field", "missing required Audience.ID",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 1}}, "missing_field")
    err("err-null-known-field", "null in optional known field gives non_canonical_record",
        "ErrorResponse", {1: 1, 2: "bad", 3: None}, "non_canonical_record")
    err("err-empty-optional-field", "empty optional Reason written explicitly",
        "SubmitOpResponse", {1: 1, 2: 1, 3: OP_HASH_1, 4: ""}, "non_canonical_record")
    err("err-empty-optional-zero", "optional KnownSeq written as 0",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID}, 4: 0}, "non_canonical_record")
    err("err-bad-version", "Version != 1",
        "ErrorResponse", {1: 2, 2: "bad"}, "bad_version")
    err("err-bad-length-network-id", "31-byte NetworkID",
        "SyncDigestRequest", {1: 1, 2: NET_ID[:31], 3: 1}, "bad_length")
    err("err-bad-length-audience-id", "65-byte Audience.ID",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 1, 2: b"a" * 65}}, "bad_length")
    err("err-bad-length-prefix", "5-byte SyncDigestRequest.Prefix",
        "SyncDigestRequest", {1: 1, 2: NET_ID, 3: 2, 4: b"12345"}, "bad_length")
    err("err-bad-length-empty-op", "empty Op in SubmitOpRequest",
        "SubmitOpRequest", {1: 1, 2: NET_ID, 3: b""}, "bad_length")
    err("err-bad-length-empty-error-code", "empty ErrorResponse.Code",
        "ErrorResponse", {1: 1, 2: ""}, "bad_length")
    err("err-bad-value-submit-status", "SubmitOpResponse.Status = 5",
        "SubmitOpResponse", {1: 1, 2: 5, 3: OP_HASH_1}, "bad_value")
    err("err-bad-value-digest-mode", "SyncDigestRequest.Mode = 5",
        "SyncDigestRequest", {1: 1, 2: NET_ID, 3: 5}, "bad_value")
    err("err-bad-value-max-seq-lt-contig", "AuthorFrontier.MaxSeq < ContiguousSeq",
        "SyncDigestResponse", {
            1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 5,
            8: [{1: KEY_A, 2: 1, 3: 5, 4: 4, 5: HLC_1, 6: FRONT_A}],
        }, "bad_value")
    err("err-bad-value-after-seq-u63", "AuthorRange.AfterSeq = 2^63 (integers that are hashed stay < 2^63)",
        "SyncOpsRequest", {1: 1, 2: NET_ID, 5: [{1: KEY_A, 2: 0, 3: 1 << 63}]}, "bad_value")
    err("err-bad-value-max-hlc-u63", "AuthorFrontier.MaxHLC = 2^63",
        "SyncDigestResponse", {
            1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 1,
            8: [{1: KEY_A, 2: 1, 3: 1, 4: 1, 5: 1 << 63, 6: FRONT_A}],
        }, "bad_value")
    err("err-bad-value-audience-kind", "Audience.Kind = 3",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 3, 2: DEV_ID}}, "bad_value")
    err("err-bad-value-proto-range", "HealthResponse.ProtoMax < ProtoMin",
        "HealthResponse", {
            1: 1, 2: True, 3: NET_ID, 4: AUTH_ID, 5: HLC_1,
            6: CHAIN_HEAD, 7: OPS_DIG, 8: 2, 9: 1,
        }, "bad_value")
    err("err-bad-fields-reason-on-accepted", "SubmitOpResponse accepted must not carry Reason",
        "SubmitOpResponse", {1: 1, 2: 1, 3: OP_HASH_1, 4: "unused"}, "bad_fields")
    err("err-bad-fields-missing-reason-on-rejected", "SubmitOpResponse rejected must carry Reason",
        "SubmitOpResponse", {1: 1, 2: 3, 3: OP_HASH_1}, "bad_fields")
    err("err-bad-fields-missing-reason-on-stored", "SubmitOpResponse stored must carry Reason",
        "SubmitOpResponse", {1: 1, 2: 4, 3: OP_HASH_1}, "bad_fields")
    err("err-bad-fields-health-partial", "HealthResponse carries some but not all of fields 3..9",
        "HealthResponse", {1: 1, 2: True, 3: NET_ID, 4: AUTH_ID}, "bad_fields")
    err("err-bad-fields-prefix-in-summary", "SyncDigestRequest prefix disallowed in mode=1",
        "SyncDigestRequest", {1: 1, 2: NET_ID, 3: 1, 4: b"\xaa"}, "bad_fields")
    err("err-bad-fields-multiple-modes-in-resp", "SyncDigestResponse cannot carry both Authors and Buckets",
        "SyncDigestResponse", {
            1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 1,
            8: [{1: KEY_A, 2: 1, 3: 1, 4: 1, 5: HLC_1, 6: FRONT_A}],
            9: [{1: b"\x01", 2: 1, 3: OP_HASH_1}],
        }, "bad_fields")
    err("err-bad-fields-empty-sync-ops-req", "SyncOpsRequest with none of aum_ids/op_ids/ranges/cursor",
        "SyncOpsRequest", {1: 1, 2: NET_ID}, "bad_fields")
    err("err-bad-fields-ok-without-bundle", "GetBundleResponse status=1 requires Bundle",
        "GetBundleResponse", {1: 1, 2: 1, 3: CHAIN_HEAD, 4: OPS_DIG}, "bad_fields")
    err("err-bad-fields-stale-with-bundle", "GetBundleResponse status=3 forbids Bundle",
        "GetBundleResponse", {1: 1, 2: 3, 3: CHAIN_HEAD, 4: OPS_DIG, 5: b"\x01"}, "bad_fields")
    err("err-bad-order-hashes", "SyncDigestResponse.Hashes not strictly ascending",
        "SyncDigestResponse", {
            1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 2,
            10: list(reversed(op_entries[:2])),
        }, "bad_order")
    err("err-bad-length-op-digest-entry", "OpDigestEntry.CopiesHash of 31 bytes",
        "SyncDigestResponse", {
            1: 1, 2: NET_ID, 3: CHAIN_HEAD, 4: CHAIN_TREE, 5: OPS_DIG, 6: 1,
            10: [{1: OP_HASH_1, 2: COPIES_1[:31]}],
        }, "bad_length")
    err("err-bad-order-op-ids-dup", "SyncOpsRequest.OpIDs contains duplicate",
        "SyncOpsRequest", {1: 1, 2: NET_ID, 4: [OP_HASH_1, OP_HASH_1]}, "bad_order")
    err("err-bad-order-ranges", "SyncOpsRequest.Ranges unsorted",
        "SyncOpsRequest", {
            1: 1, 2: NET_ID,
            5: [{1: k_hi, 2: 1, 3: 0}, {1: k_lo, 2: 1, 3: 0}],
        }, "bad_order")

    # GetBundle PoP and GetBundleChallenge negative cases (ADR-0036)
    err("err-missing-pop-proof", "BundlePop missing required Proof",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID}, 9: {1: POP_CHALLENGE_ID}}, "missing_field")
    err("err-null-pop", "GetBundleRequest optional Pop written as null",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID}, 9: None}, "non_canonical_record")
    err("err-bad-length-pop-challenge-id", "BundlePop.ChallengeID of 15 bytes",
        "GetBundleRequest", {
            1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID},
            9: {1: POP_CHALLENGE_ID[:15], 2: POP_PROOF},
        }, "bad_length")
    err("err-bad-length-pop-proof", "BundlePop.Proof of 31 bytes",
        "GetBundleRequest", {
            1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID},
            9: {1: POP_CHALLENGE_ID, 2: POP_PROOF[:31]},
        }, "bad_length")
    err("err-bad-value-known-seq-u63", "GetBundleRequest.KnownSeq = 2^63 exceeds u63 bound",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID}, 4: 1 << 63}, "bad_value")
    err("err-bad-value-known-op-count-u63", "GetBundleRequest.KnownOpCount = 2^63 exceeds u63 bound",
        "GetBundleRequest", {1: 1, 2: NET_ID, 3: {1: 1, 2: DEV_ID}, 8: 1 << 63}, "bad_value")
    err("err-bad-fields-pop-on-node-audience", "GetBundleRequest forbids Pop when Audience.Kind == 2 (node)",
        "GetBundleRequest", {
            1: 1, 2: NET_ID, 3: {1: 2, 2: NODE_ID},
            9: {1: POP_CHALLENGE_ID, 2: POP_PROOF},
        }, "bad_fields")
    err("err-bad-version-challenge-req", "GetBundleChallengeRequest Version != 1",
        "GetBundleChallengeRequest", {1: 2, 2: NET_ID, 3: DEV_ID}, "bad_version")
    err("err-bad-length-challenge-req-network-id", "GetBundleChallengeRequest 31-byte NetworkID",
        "GetBundleChallengeRequest", {1: 1, 2: NET_ID[:31], 3: DEV_ID}, "bad_length")
    err("err-bad-length-challenge-req-device-id", "GetBundleChallengeRequest empty DeviceID",
        "GetBundleChallengeRequest", {1: 1, 2: NET_ID, 3: b""}, "bad_length")
    err("err-missing-challenge-resp-expires", "GetBundleChallengeResponse missing required ExpiresAt",
        "GetBundleChallengeResponse", {1: 1, 2: POP_CHALLENGE_ID, 3: POP_BOX}, "missing_field")
    err("err-bad-length-challenge-resp-id", "GetBundleChallengeResponse 15-byte ChallengeID",
        "GetBundleChallengeResponse", {1: 1, 2: POP_CHALLENGE_ID[:15], 3: POP_BOX, 4: POP_EXPIRES_AT}, "bad_length")
    err("err-bad-length-challenge-resp-box", "GetBundleChallengeResponse 79-byte Box (must be 80)",
        "GetBundleChallengeResponse", {1: 1, 2: POP_CHALLENGE_ID, 3: POP_BOX[:79], 4: POP_EXPIRES_AT}, "bad_length")
    err("err-bad-value-challenge-resp-expires-zero", "GetBundleChallengeResponse ExpiresAt = 0",
        "GetBundleChallengeResponse", {1: 1, 2: POP_CHALLENGE_ID, 3: POP_BOX, 4: 0}, "bad_value")
    err("err-bad-value-challenge-resp-expires-u63", "GetBundleChallengeResponse ExpiresAt = 2^63",
        "GetBundleChallengeResponse", {1: 1, 2: POP_CHALLENGE_ID, 3: POP_BOX, 4: 1 << 63}, "bad_value")

    write("authority/encoding",
          "Canonical CBOR wire encodings and validation errors for authority/sync v1 endpoints.",
          cases)


# ---- Suite 2: authority/digest -----------------------------------------------------------

def gen_digest():
    cases = []

    # 1. chain_tree_digest
    ct1 = chain_tree_digest([(AUM_1, SIGS_1)])
    ct2 = chain_tree_digest([(AUM_1, SIGS_1), (AUM_2, SIGS_2)])
    ct2_rev = chain_tree_digest([(AUM_2, SIGS_2), (AUM_1, SIGS_1)])
    ct2_sigchg = chain_tree_digest([(AUM_1, SIGS_1), (AUM_2, h256("auth-vec/sigs-2-merged"))])
    assert ct2 == ct2_rev and ct2 != ct2_sigchg
    cases.append({
        "name": "chain-tree-single",
        "comment": "chain_tree_digest for a single AUM",
        "input": {"kind": "chain_tree_digest", "entries": [{"aum_hash": AUM_1.hex(), "sigs_hash": SIGS_1.hex()}]},
        "expect": {"digest": ct1.hex()},
    })
    cases.append({
        "name": "chain-tree-multi-order-independent",
        "comment": "input order does not affect chain_tree_digest; normalized_sigs changes alter digest",
        "input": {
            "kind": "chain_tree_digest",
            "entries": [
                {"aum_hash": AUM_2.hex(), "sigs_hash": SIGS_2.hex()},
                {"aum_hash": AUM_1.hex(), "sigs_hash": SIGS_1.hex()},
            ],
        },
        "expect": {"digest": ct2.hex()},
    })
    cases.append({
        "name": "chain-tree-sig-merged",
        "comment": "adding a recovery signature to an existing AUM changes sigs_hash and chain_tree_digest",
        "input": {
            "kind": "chain_tree_digest",
            "entries": [
                {"aum_hash": AUM_1.hex(), "sigs_hash": SIGS_1.hex()},
                {"aum_hash": AUM_2.hex(), "sigs_hash": h256("auth-vec/sigs-2-merged").hex()},
            ],
        },
        "expect": {"digest": ct2_sigchg.hex()},
    })

    # 2. copies_hash and ops_digest over (op_hash, copies_hash) (README §5.2)
    def ops_json(ops):
        return [{"op_hash": h.hex(), "sigs": [x.hex() for x in sigs]} for h, sigs in ops]

    ch_1 = copies_hash([SIG_1A])
    ch_1ab = copies_hash([SIG_1A, SIG_1B])
    assert ch_1 != ch_1ab and ch_1ab == copies_hash([SIG_1B, SIG_1A])
    cases.append({
        "name": "copies-hash-single",
        "comment": "copies_hash of an op with one stored copy (one author signature)",
        "input": {"kind": "copies_hash", "sigs": [SIG_1A.hex()]},
        "expect": {"digest": ch_1.hex()},
    })
    cases.append({
        "name": "copies-hash-two-copies",
        "comment": "two copies with different author signatures; order-independent",
        "input": {"kind": "copies_hash", "sigs": [SIG_1B.hex(), SIG_1A.hex()]},
        "expect": {"digest": ch_1ab.hex()},
    })
    many = [fake_sig("auth-vec/sig-many-%d" % i) for i in range(6)]
    ops_many = [(OP_HASH_1, many)]
    capped = merge_copies(ops_many)[OP_HASH_1]
    assert len(capped) == MAX_COPIES and capped == sorted(many)[:MAX_COPIES]
    cases.append({
        "name": "ops-digest-copies-capped",
        "comment": "six distinct copies of one op: only the 4 bytewise smallest signatures are "
                   "stored and digested",
        "input": {"kind": "ops_digest", "ops": ops_json(ops_many)},
        "expect": {"digest": ops_digest(ops_many).hex(),
                   "copies_hashes": {OP_HASH_1.hex(): copies_hash(capped).hex()}},
    })
    od_empty = ops_digest([])
    cases.append({
        "name": "ops-digest-empty",
        "comment": "ops_digest for empty set (n = 0)",
        "input": {"kind": "ops_digest", "ops": []},
        "expect": {"digest": od_empty.hex(), "copies_hashes": {}},
    })
    multi = [(OP_HASH_3, [SIG_3A]), (OP_HASH_1, [SIG_1A]), (OP_HASH_2, [SIG_2A]), (OP_HASH_1, [SIG_1A])]
    od_multi = ops_digest(multi)
    assert od_multi == ops_digest([(OP_HASH_1, [SIG_1A]), (OP_HASH_2, [SIG_2A]), (OP_HASH_3, [SIG_3A])])

    def chs(ops):
        return {h.hex(): copies_hash(sg).hex() for h, sg in sorted(merge_copies(ops).items())}

    cases.append({
        "name": "ops-digest-dedup-and-sort",
        "comment": "ops_digest deduplicates copies, sorts by op_hash and hashes (op_hash, copies_hash)",
        "input": {"kind": "ops_digest", "ops": ops_json(multi)},
        "expect": {"digest": od_multi.hex(), "copies_hashes": chs(multi)},
    })
    second = multi + [(OP_HASH_1, [SIG_1B])]
    od_second = ops_digest(second)
    assert od_second != od_multi
    cases.append({
        "name": "ops-digest-second-copy",
        "comment": "same op_hash set, but one replica also holds a second signature copy of op 1: "
                   "ops_digest differs, so sync transfers the copy",
        "input": {"kind": "ops_digest", "ops": ops_json(second)},
        "expect": {"digest": od_second.hex(), "copies_hashes": chs(second)},
    })

    # 3. bucket_hash
    # Use synthetic op hashes with controlled first bytes 0x0a and 0xf1
    bh_a1 = b"\x0a\x11" + h256("bkt-a1")[2:]
    bh_a2 = b"\x0a\x22" + h256("bkt-a2")[2:]
    bh_b1 = b"\xf1\x00" + h256("bkt-b1")[2:]
    bops = [(bh_b1, [SIG_3A]), (bh_a2, [SIG_2A]), (bh_a1, [SIG_1A, SIG_1B])]
    cnt_a, dig_a = bucket_hash(b"\x0a", bops)
    cnt_a2, dig_a2 = bucket_hash(b"\x0a\x11", bops)
    cases.append({
        "name": "bucket-hash-1byte",
        "comment": "1-byte prefix bucket filters matching ops and hashes (op_hash, copies_hash) "
                   "sorted by op_hash",
        "input": {"kind": "bucket_hash", "prefix": "0a", "ops": ops_json(bops)},
        "expect": {"count": cnt_a, "digest": dig_a.hex()},
    })
    cases.append({
        "name": "bucket-hash-2byte",
        "comment": "2-byte recursive sub-bucket prefix",
        "input": {"kind": "bucket_hash", "prefix": "0a11", "ops": ops_json(bops)},
        "expect": {"count": cnt_a2, "digest": dig_a2.hex()},
    })

    # 4. frontier_hash
    c1, ms1, mh1, fh1 = frontier_hash(KEY_A, 1, [(1, OP_HASH_1, HLC_1), (2, OP_HASH_2, HLC_2)])
    c_gap, ms_gap, mh_gap, fh_gap = frontier_hash(KEY_A, 1, [(1, OP_HASH_1, HLC_1), (3, OP_HASH_3, HLC_2)])
    c_no1, ms_no1, mh_no1, fh_no1 = frontier_hash(KEY_A, 1, [(2, OP_HASH_2, HLC_1), (3, OP_HASH_3, HLC_2)])
    c_eqv, ms_eqv, mh_eqv, fh_eqv = frontier_hash(
        KEY_A, 1, [(1, OP_HASH_1, HLC_1), (2, OP_HASH_2, HLC_2), (2, OP_HASH_3, HLC_2)])
    assert fh1 != fh_eqv
    cases.append({
        "name": "frontier-contiguous",
        "comment": "contiguous author chain seq 1..2",
        "input": {
            "kind": "frontier_hash", "key": KEY_A.hex(), "incarnation": 1,
            "ops": [{"seq": 2, "op_hash": OP_HASH_2.hex(), "hlc": HLC_2},
                    {"seq": 1, "op_hash": OP_HASH_1.hex(), "hlc": HLC_1}],
        },
        "expect": {"contiguous_seq": c1, "max_seq": ms1, "max_hlc": mh1, "digest": fh1.hex()},
    })
    cases.append({
        "name": "frontier-gap-at-2",
        "comment": "missing seq=2 keeps contiguous_seq at 1 while max_seq is 3",
        "input": {
            "kind": "frontier_hash", "key": KEY_A.hex(), "incarnation": 1,
            "ops": [{"seq": 1, "op_hash": OP_HASH_1.hex(), "hlc": HLC_1},
                    {"seq": 3, "op_hash": OP_HASH_3.hex(), "hlc": HLC_2}],
        },
        "expect": {"contiguous_seq": c_gap, "max_seq": ms_gap, "max_hlc": mh_gap, "digest": fh_gap.hex()},
    })
    cases.append({
        "name": "frontier-gap-at-1",
        "comment": "missing seq=1 yields contiguous_seq = 0",
        "input": {
            "kind": "frontier_hash", "key": KEY_A.hex(), "incarnation": 1,
            "ops": [{"seq": 2, "op_hash": OP_HASH_2.hex(), "hlc": HLC_1},
                    {"seq": 3, "op_hash": OP_HASH_3.hex(), "hlc": HLC_2}],
        },
        "expect": {"contiguous_seq": c_no1, "max_seq": ms_no1, "max_hlc": mh_no1, "digest": fh_no1.hex()},
    })
    cases.append({
        "name": "frontier-equivocation",
        "comment": "two distinct ops at seq=2 produce a distinct frontier_hash even with identical max_seq",
        "input": {
            "kind": "frontier_hash", "key": KEY_A.hex(), "incarnation": 1,
            "ops": [{"seq": 1, "op_hash": OP_HASH_1.hex(), "hlc": HLC_1},
                    {"seq": 2, "op_hash": OP_HASH_2.hex(), "hlc": HLC_2},
                    {"seq": 2, "op_hash": OP_HASH_3.hex(), "hlc": HLC_2}],
        },
        "expect": {"contiguous_seq": c_eqv, "max_seq": ms_eqv, "max_hlc": mh_eqv, "digest": fh_eqv.hex()},
    })

    # 5. bundle_token and sub_token
    bt_raw, bt_tok = derive_token(SUB_SECRET_G0, "bundle-token", USER_ID_1, DEV_ID)
    st_dev_raw, st_dev_tok = derive_token(SUB_SECRET_G0, "sub-token", USER_ID_1, DEV_ID)
    st_usr_raw, st_usr_tok = derive_token(SUB_SECRET_G0, "sub-token", USER_ID_1, b"")
    assert bt_tok != st_dev_tok and st_dev_tok != st_usr_tok and len(bt_tok) == 32 and len(st_dev_tok) == 32
    cases.append({
        "name": "bundle-token-device",
        "comment": "device bundle_token derived from sub_secret[g] with L(\"bundle-token\")",
        "input": {"kind": "bundle_token", "sub_secret": SUB_SECRET_G0.hex(),
                  "user_id": USER_ID_1.hex(), "device_id": DEV_ID.hex()},
        "expect": {"raw": bt_raw.hex(), "token": bt_tok},
    })
    cases.append({
        "name": "sub-token-device",
        "comment": "device-scoped sub_token differs from bundle_token via domain label",
        "input": {"kind": "sub_token", "sub_secret": SUB_SECRET_G0.hex(),
                  "user_id": USER_ID_1.hex(), "device_id": DEV_ID.hex()},
        "expect": {"raw": st_dev_raw.hex(), "token": st_dev_tok},
    })
    cases.append({
        "name": "sub-token-user",
        "comment": "user-scoped sub_token with empty device_id",
        "input": {"kind": "sub_token", "sub_secret": SUB_SECRET_G0.hex(),
                  "user_id": USER_ID_1.hex(), "device_id": ""},
        "expect": {"raw": st_usr_raw.hex(), "token": st_usr_tok},
    })

    # Negative derivation cases
    try:
        derive_token(SUB_SECRET_G0[:31], "sub-token", USER_ID_1, DEV_ID)
    except Fail as e:
        cases.append({
            "name": "token-err-bad-secret-len",
            "comment": "sub_secret must be 32 bytes",
            "input": {"kind": "sub_token", "sub_secret": SUB_SECRET_G0[:31].hex(),
                      "user_id": USER_ID_1.hex(), "device_id": DEV_ID.hex()},
            "expect": {"error": e.code},
        })
    try:
        derive_token(SUB_SECRET_G0, "sub-token", USER_ID_1[:15], DEV_ID)
    except Fail as e:
        cases.append({
            "name": "token-err-user-id-len",
            "comment": "user_id must be exactly 16 bytes (CONTROL_PLANE §5.1a)",
            "input": {"kind": "sub_token", "sub_secret": SUB_SECRET_G0.hex(),
                      "user_id": USER_ID_1[:15].hex(), "device_id": DEV_ID.hex()},
            "expect": {"error": e.code},
        })
    try:
        derive_token(SUB_SECRET_G0, "bundle-token", USER_ID_1, b"")
    except Fail as e:
        cases.append({
            "name": "bundle-token-err-empty-device",
            "comment": "bundle_token requires non-empty device_id (1..32 bytes)",
            "input": {"kind": "bundle_token", "sub_secret": SUB_SECRET_G0.hex(),
                      "user_id": USER_ID_1.hex(), "device_id": ""},
            "expect": {"error": e.code},
        })

    write("authority/digest",
          "Sync digest hashes (chain_tree_digest, copies_hash, ops_digest, bucket_hash, frontier_hash) "
          "and sub_secret[g] tokens. ops_digest/bucket_hash inputs list stored op copies as "
          "(op_hash, author signatures); copies of one op_hash merge, at most 4 smallest kept.",
          cases)


# ---- invite.json (spec/proto/authority/README.md §5.6) -----------------------------------

INVITE_PREFIX = "meshvpn-invite:"


def b64url_nopad_decode(s):
    if not isinstance(s, str) or "=" in s or any(c.isspace() for c in s):
        raise Fail("bad_base64")
    pad = (-len(s)) % 4
    if pad == 3:
        raise Fail("bad_base64")
    try:
        raw = base64.urlsafe_b64decode(s + ("=" * pad))
    except (binascii.Error, ValueError):
        raise Fail("bad_base64")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        raise Fail("bad_base64")
    return raw


def decode_hex_bytes(s, lo, hi):
    if not isinstance(s, str):
        raise Fail("bad_json")
    try:
        b = bytes.fromhex(s)
    except ValueError:
        raise Fail("bad_length")
    if len(b) * 2 != len(s) or not (lo <= len(b) <= hi):
        raise Fail("bad_length")
    return b


def validate_invite_obj(inv):
    if not isinstance(inv, dict):
        raise Fail("bad_json")
    ver = inv.get("version")
    if type(ver) is not int:
        raise Fail("bad_json")
    for req_str in ("network_id", "device_id", "bundle_token"):
        if req_str not in inv or type(inv[req_str]) is not str:
            raise Fail("bad_json")
    auths = inv.get("authorities")
    if type(auths) is not list:
        raise Fail("bad_json")
    for a in auths:
        if type(a) is not dict or "url" not in a or type(a["url"]) is not str:
            raise Fail("bad_json")
        for opt_s in ("pin_key", "pin_id"):
            if opt_s in a and type(a[opt_s]) is not str:
                raise Fail("bad_json")
        if "webpki" in a and type(a["webpki"]) is not bool:
            raise Fail("bad_json")

    if ver != 1:
        raise Fail("bad_version")
    nid = decode_hex_bytes(inv["network_id"], 32, 32)
    did = decode_hex_bytes(inv["device_id"], 1, 64)
    tok_str = inv["bundle_token"]
    try:
        tok = b64url_nopad_decode(tok_str)
    except Fail:
        raise Fail("bad_length")
    if len(tok) != 24:
        raise Fail("bad_length")
    if len(auths) == 0:
        raise Fail("bad_value")

    norm_auths = []
    for a in auths:
        u = urllib.parse.urlsplit(a["url"])
        if u.scheme != "https" or not u.netloc:
            raise Fail("bad_value")
        na = {"url": a["url"]}
        pk_s = a.get("pin_key", "")
        pi_s = a.get("pin_id", "")
        wp = a.get("webpki", False)
        if pk_s != "":
            na["pin_key"] = decode_hex_bytes(pk_s, 32, 32).hex()
        if pi_s != "":
            na["pin_id"] = decode_hex_bytes(pi_s, 32, 32).hex()
        if wp:
            na["webpki"] = True
        if pk_s == "" and pi_s == "" and not wp:
            raise Fail("bad_fields")
        norm_auths.append(na)

    norm = {
        "version": 1,
        "network_id": nid.hex(),
        "device_id": did.hex(),
        "bundle_token": tok_str,
        "authorities": norm_auths,
    }
    return norm, nid, did, tok


def parse_invite_arg(arg):
    s = arg.strip()
    if s.startswith(INVITE_PREFIX):
        raw = b64url_nopad_decode(s[len(INVITE_PREFIX):])
    else:
        raw = s.encode("utf-8")
    try:
        inv = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise Fail("bad_json")
    return validate_invite_obj(inv)


def encode_invite(inv):
    norm, nid, did, tok = validate_invite_obj(inv)
    raw_json = json.dumps(norm, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    uri = INVITE_PREFIX + base64.urlsafe_b64encode(raw_json).rstrip(b"=").decode("ascii")
    return raw_json.decode("utf-8"), uri, nid, did, tok


def gen_invite():
    cases = []
    _, bt_tok = derive_token(SUB_SECRET_G0, "bundle-token", USER_ID_1, DEV_ID)
    pin_key_1 = CH.public_of(h256("invite authority 1 sign"))
    pin_key_2 = CH.public_of(h256("invite authority 2 sign"))
    pin_id_2 = hashlib.sha256(label("node-id") + lp(pin_key_2)).digest()

    inv_single = {
        "version": 1,
        "network_id": NET_ID.hex(),
        "device_id": DEV_ID.hex(),
        "bundle_token": bt_tok,
        "authorities": [
            {"url": "https://198.51.100.10:8443", "pin_key": pin_key_1.hex()},
        ],
    }
    j1, u1, nid1, did1, tok1 = encode_invite(inv_single)
    cases.append({
        "name": "encode-pin-key",
        "comment": "minimal v1 invite with a single Ed25519 pin_key authority",
        "input": {"kind": "encode", "invite": inv_single},
        "expect": {
            "json": j1,
            "uri": u1,
            "network_id": nid1.hex(),
            "device_id": did1.hex(),
            "bundle_token": tok1.hex(),
        },
    })

    inv_multi = {
        "version": 1,
        "network_id": NET_ID.hex(),
        "device_id": DEV_ID.hex(),
        "bundle_token": bt_tok,
        "authorities": [
            {"url": "https://198.51.100.10:8443", "pin_key": pin_key_1.hex()},
            {"url": "https://192.0.2.20:8443", "pin_id": pin_id_2.hex()},
            {"url": "https://auth.example.net", "webpki": True},
        ],
    }
    j2, u2, nid2, did2, tok2 = encode_invite(inv_multi)
    cases.append({
        "name": "encode-multi-authority",
        "comment": "multiple authorities covering pin_key, pin_id, and webpki",
        "input": {"kind": "encode", "invite": inv_multi},
        "expect": {
            "json": j2,
            "uri": u2,
            "network_id": nid2.hex(),
            "device_id": did2.hex(),
            "bundle_token": tok2.hex(),
        },
    })

    def parse_case(name, comment, arg):
        try:
            norm, nid, did, tok = parse_invite_arg(arg)
            exp = {
                "version": norm["version"],
                "network_id": nid.hex(),
                "device_id": did.hex(),
                "bundle_token": tok.hex(),
                "authorities": norm["authorities"],
            }
        except Fail as e:
            exp = {"error": e.code}
        cases.append({
            "name": name,
            "comment": comment,
            "input": {"kind": "parse", "arg": arg},
            "expect": exp,
        })

    inv_secret = dict(inv_single, authorities=[
        {"url": "https://198.51.100.10:8443" + secret_path("api a"), "pin_key": pin_key_1.hex()},
        {"url": "https://auth.example.net" + secret_path("api b"), "webpki": True},
    ])
    j3, u3, nid3, did3, tok3 = encode_invite(inv_secret)
    cases.append({
        "name": "encode-secret-path",
        "comment": "authority URLs carry a secret base path (§2.6); the version stays 1",
        "input": {"kind": "encode", "invite": inv_secret},
        "expect": {"json": j3, "uri": u3, "network_id": nid3.hex(), "device_id": did3.hex(),
                   "bundle_token": tok3.hex()},
    })
    parse_case("parse-secret-path", "the path of an authority URL is kept as is", u3)

    parse_case("parse-uri-whitespace", "meshvpn-invite: URI with surrounding whitespace",
               "  " + u1 + "\n")
    parse_case("parse-json-multi", "raw JSON invite document with multiple authorities", j2)
    inv_1b = dict(inv_single, device_id="01")
    _, u_1b, _, _, _ = encode_invite(inv_1b)
    parse_case("parse-device-id-1b", "minimum 1-byte device_id", u_1b)
    inv_64b = dict(inv_single, device_id=(b"\xab" * 64).hex())
    _, u_64b, _, _, _ = encode_invite(inv_64b)
    parse_case("parse-device-id-64b", "maximum 64-byte device_id", u_64b)

    def make_uri(obj):
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return INVITE_PREFIX + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    parse_case("err-bad-base64", "invalid base64url character in URI payload",
               INVITE_PREFIX + "not!valid!b64")
    parse_case("err-padded-base64", "padded base64url in URI payload is rejected",
               INVITE_PREFIX + base64.urlsafe_b64encode(b"{}").decode("ascii"))
    parse_case("err-bad-json", "malformed JSON inside valid base64url URI",
               INVITE_PREFIX + base64.urlsafe_b64encode(b"{bad").rstrip(b"=").decode("ascii"))
    parse_case("err-bad-version", "unsupported invite version 2",
               make_uri(dict(inv_single, version=2)))
    parse_case("err-network-id-len", "network_id of 31 bytes",
               make_uri(dict(inv_single, network_id=NET_ID[:31].hex())))
    parse_case("err-device-id-empty", "empty device_id",
               make_uri(dict(inv_single, device_id="")))
    parse_case("err-device-id-too-long", "device_id of 65 bytes",
               make_uri(dict(inv_single, device_id=(b"\xab" * 65).hex())))
    parse_case("err-bundle-token-len", "bundle_token encoding 23 bytes instead of 24",
               make_uri(dict(inv_single, bundle_token=base64.urlsafe_b64encode(b"\x11" * 23).rstrip(b"=").decode("ascii"))))
    parse_case("err-bundle-token-padded", "bundle_token with trailing '=' padding",
               make_uri(dict(inv_single, bundle_token=base64.urlsafe_b64encode(b"\x11" * 24).decode("ascii") + "=")))
    parse_case("err-no-authorities", "empty authorities list",
               make_uri(dict(inv_single, authorities=[])))
    parse_case("err-authority-http", "plain http:// authority URL is rejected",
               make_uri(dict(inv_single, authorities=[{"url": "http://198.51.100.10:8443", "pin_key": pin_key_1.hex()}])))
    parse_case("err-authority-no-host", "https URL without host is rejected",
               make_uri(dict(inv_single, authorities=[{"url": "https:///v1", "pin_key": pin_key_1.hex()}])))
    parse_case("err-authority-pin-key-len", "pin_key of 31 bytes",
               make_uri(dict(inv_single, authorities=[{"url": "https://198.51.100.10:8443", "pin_key": pin_key_1[:31].hex()}])))
    parse_case("err-authority-pin-id-len", "pin_id of 31 bytes",
               make_uri(dict(inv_single, authorities=[{"url": "https://198.51.100.10:8443", "pin_id": pin_id_2[:31].hex()}])))
    parse_case("err-authority-unpinned", "https authority with neither pin_key, pin_id, nor webpki=true",
               make_uri(dict(inv_single, authorities=[{"url": "https://198.51.100.10:8443"}])))
    parse_case("err-order-version-before-lengths",
               "bad_version takes precedence over bad_length when both apply",
               make_uri(dict(inv_single, version=2, network_id="00")))

    write("authority/invite",
          "Device enrollment invite v1 JSON and meshvpn-invite:<base64url> URI encoding, parsing, "
          "and deterministic validation order (spec/proto/authority/README.md §5.6).",
          cases)


# ---- Suite: authority/url (spec/proto/authority/README.md §2.6) -----------------------

def secret_path(name):
    """A fake secret base path derived from a public seed."""
    raw = blake(b"meshvpn url vectors, public seed: " + name.encode())[:16]
    return "/" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def join_url(base, endpoint):
    u = urllib.parse.urlsplit(base)
    return "%s://%s%s%s" % (u.scheme, u.netloc.rsplit("@", 1)[-1], u.path.rstrip("/"), endpoint)


def is_sub_path(rest):
    if rest == "/v1/sub":
        return True
    if not rest.startswith("/v1/sub/"):
        return False
    token = rest[len("/v1/sub/"):]
    return "/" not in token and token not in (".", "..")


def route(api_paths, sub_paths, listener, path):
    if listener == "main":
        for p in api_paths:
            if path.startswith(p + "/v1/"):
                return {"class": "api", "endpoint": path[len(p):]}
    for q in sub_paths:
        if path.startswith(q) and is_sub_path(path[len(q):]):
            return {"class": "subscription", "endpoint": path[len(q):]}
    return {"class": "site"}


def gen_url():
    cases = []
    url_ok = _load("auth_oplog_ref", "../oplog/gen_reference.py").authority_url_ok
    api, sub, old = secret_path("api a"), secret_path("sub a"), secret_path("api old")
    host = "https://198.51.100.10:8443"

    def join(name, comment, base, endpoint, want):
        assert join_url(base, endpoint) == want, (name, join_url(base, endpoint))
        cases.append({"name": name, "comment": comment,
                      "input": {"kind": "join", "base": base, "endpoint": endpoint}, "expect": {"url": want}})

    join("join-secret-path", "the base path is kept", host + api, "/v1/bundle", host + api + "/v1/bundle")
    join("join-trailing-slash", "trailing slashes of the base path are removed", host + api + "//", "/v1/ops",
         host + api + "/v1/ops")
    join("join-no-path", "a URL without a base path", host, "/v1/health", host + "/v1/health")
    join("join-root-slash", "a bare slash is no base path", host + "/", "/v1/health", host + "/v1/health")
    join("join-proxy-path", "a deeper base path behind a reverse proxy", "https://auth.example.net/a/b" + api,
         "/v1/sync/ops", "https://auth.example.net/a/b" + api + "/v1/sync/ops")
    join("join-drops-extras", "userinfo, query and fragment are dropped",
         "https://u:p@198.51.100.10:8443" + api + "?q=1#f", "/v1/bundle/challenge",
         host + api + "/v1/bundle/challenge")
    join("join-ipv6", "IPv6 literal host", "https://[2001:db8::1]:8443" + api, "/v1/bundle",
         "https://[2001:db8::1]:8443" + api + "/v1/bundle")

    def validate(name, comment, url, ok):
        assert url_ok(url) == ok, (name, url)
        cases.append({"name": name, "comment": comment, "input": {"kind": "validate", "url": url},
                      "expect": {"valid": ok}})

    validate("url-secret-path", "AuthorityList URL with a secret path", host + api, True)
    validate("url-no-path", "no base path", host, True)
    validate("url-hostname", "host name, default port", "https://auth.example.net" + api, True)
    validate("url-ipv6", "bracketed IPv6", "https://[2001:db8::1]" + api, True)
    validate("url-port-max", "port 65535", "https://192.0.2.1:65535", True)
    for n, comment, u in (
            ("url-http", "not https", "http://192.0.2.1"),
            ("url-no-host", "empty host", "https:///p"),
            ("url-userinfo", "userinfo", "https://u@192.0.2.1"),
            ("url-query", "query", host + api + "?a=1"),
            ("url-fragment", "fragment", host + api + "#a"),
            ("url-trailing-slash", "trailing slash", host + api + "/"),
            ("url-empty-segment", "empty segment", host + "//p"),
            ("url-dot-segment", "dot segment", host + "/./p"),
            ("url-percent", "percent-encoding", host + "/%41"),
            ("url-port-zero", "port with a leading zero", "https://192.0.2.1:0443"),
            ("url-port-range", "port above 65535", "https://192.0.2.1:65536"),
            ("url-port-empty", "colon without a port", "https://192.0.2.1:"),
            ("url-unbracketed-ipv6", "IPv6 without brackets", "https://2001:db8::1"),
            ("url-space", "space in the path", host + "/a b"),
            ("url-newline", "trailing newline", host + "\n")):
        validate(n, comment, u, False)

    def rt(name, comment, path, want, listener="main", apis=(api,), subs=(sub,), endpoint=None):
        got = route(apis, subs, listener, path)
        assert got == ({"class": want} if want == "site" else {"class": want, "endpoint": endpoint}), (name, got)
        cases.append({"name": name, "comment": comment,
                      "input": {"kind": "route", "api_paths": list(apis), "sub_paths": list(subs),
                                "listener": listener, "path": path}, "expect": got})

    token = "A" * 32
    rt("api-bundle", "endpoint under the API path", api + "/v1/bundle", "api", endpoint="/v1/bundle")
    rt("api-unknown-endpoint", "unknown path inside the API path stays an API error", api + "/v1/nope", "api",
       endpoint="/v1/nope")
    rt("api-dot-segment", "not cleaned or redirected", api + "/v1/../x", "api", endpoint="/v1/../x")
    rt("root-health", "no secret path", "/v1/health", "site")
    rt("root-ops", "no secret path", "/v1/ops", "site")
    rt("root-sub", "no secret path", "/v1/sub", "site")
    rt("root", "the site root", "/", "site")
    rt("wrong-secret", "another installation's path", secret_path("api b") + "/v1/health", "site")
    rt("secret-alone", "the secret without an endpoint", api, "site")
    rt("secret-slash", "the secret without /v1/", api + "/", "site")
    rt("secret-v1", "without the slash after v1", api + "/v1", "site")
    rt("secret-prefix-only", "secret followed by more characters", api + "x/v1/health", "site")
    rt("secret-truncated", "secret one character short", api[:-1] + "/v1/health", "site")
    rt("secret-wrong-case", "comparison is case-sensitive", api.swapcase() + "/v1/health", "site")
    rt("secret-percent-encoded", "no percent-decoding", "/%%%02X" % ord(api[1]) + api[2:] + "/v1/health", "site")
    rt("double-slash", "no path cleaning", "/" + api + "/v1/health", "site")
    rt("sub-token", "subscription with a token", sub + "/v1/sub/" + token, "subscription",
       endpoint="/v1/sub/" + token)
    rt("sub-bare", "bearer form", sub + "/v1/sub", "subscription", endpoint="/v1/sub")
    rt("sub-empty-token", "empty token segment", sub + "/v1/sub/", "subscription", endpoint="/v1/sub/")
    rt("sub-two-segments", "not a subscription form", sub + "/v1/sub/a/b", "site")
    rt("sub-dot-token", "dot segment as token", sub + "/v1/sub/..", "site")
    rt("sub-path-no-api", "the subscription path serves nothing else", sub + "/v1/health", "site")
    rt("public-sub", "public subscription listener", sub + "/v1/sub/" + token, "subscription",
       listener="sub", endpoint="/v1/sub/" + token)
    rt("public-sub-no-api", "the API is not on the public subscription listener", api + "/v1/health", "site",
       listener="sub")
    rt("public-sub-api-path", "the API path does not serve subscriptions there", api + "/v1/sub/" + token,
       "site", listener="sub")
    rt("rotation-old", "the previous path is still accepted", old + "/v1/bundle", "api", apis=(api, old),
       endpoint="/v1/bundle")
    rt("rotation-removed", "a removed path", old + "/v1/bundle", "site")
    rt("legacy-root", "migration: \"\" serves the root", "/v1/bundle", "api", apis=(api, ""),
       endpoint="/v1/bundle")
    rt("legacy-root-secret", "the secret path works beside the root", api + "/v1/bundle", "api",
       apis=(api, ""), endpoint="/v1/bundle")
    rt("legacy-root-site", "only /v1/ paths belong to the API at the root", "/index.html", "site",
       apis=("",), subs=("",))
    rt("legacy-root-public-sub", "migration on the public listener", "/v1/sub/" + token, "subscription",
       listener="sub", subs=(sub, ""), endpoint="/v1/sub/" + token)

    write("authority/url",
          "Authority URL handling: request URL construction, AuthorityList URL validity and "
          "classification of request paths (spec/proto/authority/README.md §2.6, spec/oplog/README.md §5.5).",
          cases)


# ---- Suite 4: authority/sync_limits (spec/proto/authority/README.md §4.2–§4.3) -----------

MAX_SYNC_OPS_AUM_IDS = 256
MAX_SYNC_OPS_OP_IDS = 1024
MAX_SYNC_OPS_RANGES = 256


def check_sync_ops_limits(target, aum_ids_count, op_ids_count, ranges_count, range_skip_hash):
    if target not in ("request", "cursor"):
        raise ValueError(target)
    if (aum_ids_count > MAX_SYNC_OPS_AUM_IDS
            or op_ids_count > MAX_SYNC_OPS_OP_IDS
            or ranges_count > MAX_SYNC_OPS_RANGES):
        raise Fail("payload_too_large")
    if target == "cursor" and len(range_skip_hash) not in (0, 32):
        raise Fail("bad_length")


def check_cursor_progress(phase, cursor, next_cursor, items_count, missing_count):
    if len(next_cursor) == 0:
        return
    if next_cursor == cursor:
        raise Fail("bad_value")
    if phase in ("summary", "chain", "buckets", "hashes", "ranges"):
        if items_count == 0:
            raise Fail("bad_value")
    elif phase in ("aums", "ops"):
        if items_count == 0 and missing_count == 0:
            raise Fail("bad_value")
    else:
        raise ValueError(phase)


def check_bucket_prefix(query_prefix, bucket_prefix):
    if len(query_prefix) < 4:
        if len(bucket_prefix) != len(query_prefix) + 1 or not bucket_prefix.startswith(query_prefix):
            raise Fail("bad_value")
    elif bucket_prefix != query_prefix:
        raise Fail("bad_value")


def gen_sync_limits():
    cases = []

    def add_err(name, comment, inp, want_code, fn):
        try:
            fn()
        except Fail as e:
            assert e.code == want_code, f"{name}: got {e.code}, want {want_code}"
        else:
            raise AssertionError(f"{name}: expected {want_code}, succeeded")
        cases.append({
            "name": name,
            "comment": comment,
            "input": inp,
            "expect": {"error": want_code},
        })

    # SyncOps request and decoded-cursor list limits (413 payload_too_large)
    for target in ("request", "cursor"):
        for field, count in (
            ("aum_ids_count", MAX_SYNC_OPS_AUM_IDS + 1),
            ("op_ids_count", MAX_SYNC_OPS_OP_IDS + 1),
            ("ranges_count", MAX_SYNC_OPS_RANGES + 1),
        ):
            inp = {
                "kind": "sync_ops_limits",
                "target": target,
                "aum_ids_count": 0,
                "op_ids_count": 0,
                "ranges_count": 0,
                "range_skip_hash": "",
            }
            inp[field] = count
            short = field.replace("_count", "").replace("_", "-")
            add_err(
                f"sync-ops-{target}-{short}-over-limit",
                f"SyncOps {target} exceeds {short} cap ({count - 1})",
                inp,
                "payload_too_large",
                lambda t=target, i=inp: check_sync_ops_limits(
                    t, i["aum_ids_count"], i["op_ids_count"], i["ranges_count"],
                    bytes.fromhex(i["range_skip_hash"])),
            )

    # Decoded SyncOps cursor RangeSkipHash length (400 bad_length)
    for label_s, skip in (("31b", OP_HASH_1[:31]), ("33b", OP_HASH_1 + b"\x00")):
        inp = {
            "kind": "sync_ops_limits",
            "target": "cursor",
            "aum_ids_count": 0,
            "op_ids_count": 0,
            "ranges_count": 0,
            "range_skip_hash": skip.hex(),
        }
        add_err(
            f"sync-ops-cursor-range-skip-hash-{label_s}",
            f"decoded SyncOps cursor RangeSkipHash length {len(skip)} (must be 0 or 32)",
            inp,
            "bad_length",
            lambda s=skip: check_sync_ops_limits("cursor", 0, 0, 0, s),
        )

    # Repeating or non-progressing NextCursor checks across all paginated sync phases
    cur_prev = bytes.fromhex("0102")
    cur_next = bytes.fromhex("010203")
    for phase in ("summary", "chain", "buckets", "hashes", "aums", "ops", "ranges"):
        inp_empty = {
            "kind": "sync_cursor_progress",
            "phase": phase,
            "cursor": cur_prev.hex(),
            "next_cursor": cur_next.hex(),
            "items_count": 0,
            "missing_count": 0,
        }
        add_err(
            f"cursor-{phase}-empty-progress",
            f"{phase} response sets NextCursor with no page progress",
            inp_empty,
            "bad_value",
            lambda p=phase: check_cursor_progress(p, cur_prev, cur_next, 0, 0),
        )
        inp_repeat = {
            "kind": "sync_cursor_progress",
            "phase": phase,
            "cursor": cur_prev.hex(),
            "next_cursor": cur_prev.hex(),
            "items_count": 1,
            "missing_count": 0,
        }
        add_err(
            f"cursor-{phase}-repeat",
            f"{phase} response repeats the request Cursor even with an item",
            inp_repeat,
            "bad_value",
            lambda p=phase: check_cursor_progress(p, cur_prev, cur_prev, 1, 0),
        )

    # Ranges cannot claim progress using MissingIDs alone
    inp_range_missing = {
        "kind": "sync_cursor_progress",
        "phase": "ranges",
        "cursor": cur_prev.hex(),
        "next_cursor": cur_next.hex(),
        "items_count": 0,
        "missing_count": 1,
    }
    add_err(
        "cursor-ranges-missing-only-no-progress",
        "ranges response with NextCursor and only MissingIDs (no Ops) makes no progress",
        inp_range_missing,
        "bad_value",
        lambda: check_cursor_progress("ranges", cur_prev, cur_next, 0, 1),
    )

    # SyncDigest mode=buckets prefix extension checks
    for name, comment, qp, bp in (
        ("bucket-prefix-root-len-2", "root query expects 1-byte bucket prefix, got 2 bytes", "", "0102"),
        ("bucket-prefix-same-depth", "depth-1 query expects 2-byte prefix, got same depth-1 prefix", "01", "01"),
        ("bucket-prefix-wrong-parent", "depth-1 query prefix does not match returned bucket prefix", "01", "0201"),
        ("bucket-prefix-skip-depth", "depth-1 query expects 2-byte prefix, got 3 bytes", "01", "010203"),
        ("bucket-prefix-max-depth-mismatch", "depth-4 query requires exact prefix match", "01020304", "01020305"),
    ):
        inp = {
            "kind": "bucket_prefix",
            "query_prefix": qp,
            "bucket_prefix": bp,
        }
        add_err(
            name,
            comment,
            inp,
            "bad_value",
            lambda q=qp, b=bp: check_bucket_prefix(bytes.fromhex(q), bytes.fromhex(b)),
        )

    write("authority/sync_limits",
          "Negative conformance vectors for SyncOps request/cursor list limits, RangeSkipHash length, "
          "sync cursor-progress rules, and SyncDigest bucket-prefix extension checks "
          "(spec/proto/authority/README.md §4.2–§4.3).",
          cases)


# ---- Suite 5: authority/telemetry (spec/proto/authority/README.md §10) ------------------

TELE_RES_1 = h256("auth-vec/tele-res-1")[:16]
TELE_RES_2 = h256("auth-vec/tele-res-2")[:16]
TELE_NOW = 1800000600  # multiple of 60
TELE_START = TELE_NOW - 600
TELE_END = TELE_NOW
MAX_TELE_BODY = 32 * 1024


def check_telemetry_protocol(inp):
    action = inp["action"]
    if action == "auth":
        sender_kind = inp["sender_kind"]
        sender_id = bytes.fromhex(inp["sender_id"])
        cred_id = bytes.fromhex(inp["credential_id"])
        if sender_kind not in (1, 2):
            raise Fail("bad_value")
        if sender_id != cred_id:
            raise Fail("forbidden")
    elif action == "size":
        if inp["body_bytes"] > MAX_TELE_BODY:
            raise Fail("payload_too_large")
    elif action == "interval":
        start = inp["interval_start"]
        end = inp["interval_end"]
        now = inp["authority_now"]
        if start % 60 != 0 or end % 60 != 0 or end <= start or (end - start) > 3600:
            raise Fail("bad_interval")
        if abs(end - now) > 600:
            raise Fail("clock_skew")
    elif action == "replay":
        seq = inp["seq"]
        last_seq = inp["last_seq"]
        req_hash = bytes.fromhex(inp["req_hash"])
        last_hash = bytes.fromhex(inp["last_req_hash"])
        start = inp["interval_start"]
        last_end = inp["last_interval_end"]
        if seq == last_seq and req_hash == last_hash:
            return {"status": "duplicate"}
        if seq <= last_seq:
            raise Fail("stale_seq")
        if start < last_end:
            raise Fail("overlapping_interval")
    else:
        raise ValueError(action)
    return {"ok": True}


def gen_telemetry():
    cases = []

    def bad_cbor(name, comment, rec, m, want_code):
        raw = enc(m)
        try:
            decode_and_check(raw, rec)
        except Fail as e:
            assert e.code == want_code, f"{name}: got {e.code}, want {want_code}"
        else:
            raise AssertionError(f"{name}: expected {want_code}, succeeded")
        cases.append({
            "name": name,
            "comment": comment,
            "input": {"kind": "cbor", "record": rec, "cbor": raw.hex()},
            "expect": {"error": want_code},
        })

    def bad_proto(name, comment, inp, want_code):
        try:
            check_telemetry_protocol(inp)
        except Fail as e:
            assert e.code == want_code, f"{name}: got {e.code}, want {want_code}"
        else:
            raise AssertionError(f"{name}: expected {want_code}, succeeded")
        cases.append({
            "name": name,
            "comment": comment,
            "input": dict({"kind": "telemetry_check"}, **inp),
            "expect": {"error": want_code},
        })

    def req(over=None):
        m = {1: 1, 2: NET_ID, 3: 1, 4: DEV_ID, 5: 1, 6: TELE_START, 7: TELE_END}
        if over:
            m.update(over)
        return m

    def path_sample(over=None):
        p = {1: 1, 2: TELE_RES_1, 4: 1}
        if over:
            p.update(over)
        return p

    def usage_sample(over=None):
        u = {1: TELE_RES_1, 4: 1000, 5: 2000}
        if over:
            u.update(over)
        return u

    def tele_cohort(over=None):
        c = {1: 1, 2: TELE_RES_1, 3: "DE/AS64500", 4: TELE_END, 5: 5}
        if over:
            c.update(over)
        return c

    def attr(over=None):
        a = {1: 1, 2: TELE_RES_1, 3: TELE_START, 4: TELE_END, 5: 1000, 6: 900, 7: 0}
        if over:
            a.update(over)
        return a

    # SubmitTelemetryRequest schema / encoding rejections
    bad_cbor("req-bad-version", "SubmitTelemetryRequest Version != 1",
             "SubmitTelemetryRequest", req({1: 2}), "bad_version")
    m_nonet = req()
    del m_nonet[2]
    bad_cbor("req-missing-network-id", "SubmitTelemetryRequest missing required NetworkID",
             "SubmitTelemetryRequest", m_nonet, "missing_field")
    bad_cbor("req-null-paths", "SubmitTelemetryRequest optional Paths written as null",
             "SubmitTelemetryRequest", req({9: None}), "non_canonical_record")
    bad_cbor("req-empty-paths", "SubmitTelemetryRequest optional Paths written as []",
             "SubmitTelemetryRequest", req({9: []}), "non_canonical_record")
    bad_cbor("req-false-own-degraded", "SubmitTelemetryRequest optional OwnDegraded written as false",
             "SubmitTelemetryRequest", req({8: False}), "non_canonical_record")
    bad_cbor("req-network-id-31b", "SubmitTelemetryRequest 31-byte NetworkID",
             "SubmitTelemetryRequest", req({2: NET_ID[:31]}), "bad_length")
    bad_cbor("req-device-sender-id-empty", "device SenderID empty (must be 1..32 B)",
             "SubmitTelemetryRequest", req({3: 1, 4: b""}), "bad_length")
    bad_cbor("req-device-sender-id-33b", "device SenderID 33 bytes (must be 1..32 B)",
             "SubmitTelemetryRequest", req({3: 1, 4: b"d" * 33}), "bad_length")
    bad_cbor("req-node-sender-id-31b", "node SenderID 31 bytes (must be 32 B)",
             "SubmitTelemetryRequest", req({3: 2, 4: NODE_ID[:31]}), "bad_length")
    bad_cbor("req-sender-kind-3", "SubmitTelemetryRequest SenderKind outside 1..2",
             "SubmitTelemetryRequest", req({3: 3}), "bad_value")
    bad_cbor("req-seq-zero", "SubmitTelemetryRequest Seq = 0 (must be 1..2^63-1)",
             "SubmitTelemetryRequest", req({5: 0}), "bad_value")
    bad_cbor("req-seq-u63", "SubmitTelemetryRequest Seq = 2^63 exceeds u63 bound",
             "SubmitTelemetryRequest", req({5: 1 << 63}), "bad_value")
    bad_cbor("req-interval-start-unaligned", "IntervalStart not a multiple of 60",
             "SubmitTelemetryRequest", req({6: TELE_START + 1}), "bad_value")
    bad_cbor("req-interval-end-unaligned", "IntervalEnd not a multiple of 60",
             "SubmitTelemetryRequest", req({7: TELE_END + 30}), "bad_value")
    bad_cbor("req-interval-equal", "IntervalEnd == IntervalStart",
             "SubmitTelemetryRequest", req({7: TELE_START}), "bad_value")
    bad_cbor("req-interval-too-long", "IntervalEnd - IntervalStart = 3660 > 3600",
             "SubmitTelemetryRequest", req({7: TELE_START + 3660}), "bad_value")
    too_many_paths = [path_sample({1: 1, 2: TELE_RES_1, 3: i}) if i else path_sample() for i in range(65)]
    bad_cbor("req-paths-over-cap", "Paths exceeds cap (64 items)",
             "SubmitTelemetryRequest", req({9: too_many_paths}), "bad_value")
    too_many_usage = [usage_sample({1: TELE_RES_1, 2: i}) if i else usage_sample() for i in range(129)]
    bad_cbor("req-usage-over-cap", "Usage exceeds cap (128 items)",
             "SubmitTelemetryRequest", req({10: too_many_usage}), "bad_value")
    r_lo, r_hi = sorted((TELE_RES_1, TELE_RES_2))
    bad_cbor("req-paths-unsorted", "Paths not strictly ascending by (TargetKind, TargetID, SeatIdx)",
             "SubmitTelemetryRequest", req({9: [path_sample({2: r_hi}), path_sample({2: r_lo})]}), "bad_order")
    bad_cbor("req-paths-duplicate", "Paths contains duplicate (TargetKind, TargetID, SeatIdx)",
             "SubmitTelemetryRequest", req({9: [path_sample(), path_sample()]}), "bad_order")
    bad_cbor("req-usage-unsorted", "Usage not strictly ascending by (ResourceID, SeatIdx, Consumer)",
             "SubmitTelemetryRequest", req({10: [usage_sample({1: r_hi}), usage_sample({1: r_lo})]}), "bad_order")

    # PathQualitySample rejections
    bad_cbor("path-target-kind-3", "PathQualitySample TargetKind outside 1..2",
             "SubmitTelemetryRequest", req({9: [path_sample({1: 3})]}), "bad_value")
    bad_cbor("path-resource-seat-target-15b", "TargetKind=1 TargetID 15 bytes (must be 16 B)",
             "SubmitTelemetryRequest", req({9: [path_sample({1: 1, 2: TELE_RES_1[:15]})]}), "bad_length")
    bad_cbor("path-native-target-empty", "TargetKind=2 TargetID empty (must be 1..32 B)",
             "SubmitTelemetryRequest", req({9: [path_sample({1: 2, 2: b""})]}), "bad_length")
    bad_cbor("path-native-target-33b", "TargetKind=2 TargetID 33 bytes (must be 1..32 B)",
             "SubmitTelemetryRequest", req({9: [path_sample({1: 2, 2: b"n" * 33})]}), "bad_length")
    bad_cbor("path-seat-idx-on-native", "SeatIdx forbidden when TargetKind == 2 (native_path)",
             "SubmitTelemetryRequest", req({9: [path_sample({1: 2, 2: b"entry-1", 3: 1})]}), "bad_fields")
    bad_cbor("path-seat-idx-65535", "PathQualitySample SeatIdx = 65535 (must be 0..65534)",
             "SubmitTelemetryRequest", req({9: [path_sample({3: 65535})]}), "bad_value")
    bad_cbor("path-tier-4", "PathQualitySample Tier outside 1..3",
             "SubmitTelemetryRequest", req({9: [path_sample({4: 4})]}), "bad_value")
    bad_cbor("path-profile-3", "PathQualitySample Profile outside 1..2",
             "SubmitTelemetryRequest", req({9: [path_sample({5: 3})]}), "bad_value")
    bad_cbor("path-rtt-p95-lt-p50", "PathQualitySample RTTp95Ms < RTTp50Ms",
             "SubmitTelemetryRequest", req({9: [path_sample({6: 120, 7: 80})]}), "bad_value")
    bad_cbor("path-loss-ppm-over-million", "PathQualitySample LossPPM > 1_000_000",
             "SubmitTelemetryRequest", req({9: [path_sample({8: 1_000_001})]}), "bad_value")
    bad_cbor("path-success-class-5", "PathQualitySample SuccessClass outside 1..4",
             "SubmitTelemetryRequest", req({9: [path_sample({9: 5})]}), "bad_value")
    bad_cbor("path-failure-class-11", "FailureClassCount Class outside 1..10",
             "SubmitTelemetryRequest", req({9: [path_sample({11: [{1: 11, 2: 1}]})]}), "bad_value")
    bad_cbor("path-failure-count-zero", "FailureClassCount Count = 0 (must be >= 1)",
             "SubmitTelemetryRequest", req({9: [path_sample({11: [{1: 1, 2: 0}]})]}), "bad_value")
    bad_cbor("path-failures-unsorted", "PathQualitySample Failures not strictly ascending by Class",
             "SubmitTelemetryRequest", req({9: [path_sample({11: [{1: 2, 2: 1}, {1: 1, 2: 1}]})]}), "bad_order")
    bad_cbor("path-throughput-bucket-7", "ThroughputBucket Bucket > 6",
             "SubmitTelemetryRequest", req({9: [path_sample({12: [{1: 7, 2: 1}]})]}), "bad_value")
    bad_cbor("path-throughput-count-zero", "ThroughputBucket Count = 0 (must be >= 1)",
             "SubmitTelemetryRequest", req({9: [path_sample({12: [{1: 0, 2: 0}]})]}), "bad_value")
    bad_cbor("path-throughput-unsorted", "ThroughputBuckets not strictly ascending by Bucket",
             "SubmitTelemetryRequest", req({9: [path_sample({12: [{1: 2, 2: 1}, {1: 1, 2: 1}]})]}), "bad_order")
    bad_cbor("path-throughput-over-cap", "ThroughputBuckets exceeds cap (8 items)",
             "SubmitTelemetryRequest",
             req({9: [path_sample({12: [{1: i, 2: 1} for i in range(9)]})]}), "bad_value")

    # SeatTrafficSample rejections
    bad_cbor("usage-resource-15b-with-seat", "SeatTrafficSample with SeatIdx requires 16-byte ResourceID",
             "SubmitTelemetryRequest", req({10: [usage_sample({1: TELE_RES_1[:15], 2: 1})]}), "bad_length")
    bad_cbor("usage-resource-33b", "SeatTrafficSample ResourceID > 32 bytes",
             "SubmitTelemetryRequest", req({10: [usage_sample({1: b"r" * 33})]}), "bad_length")
    bad_cbor("usage-consumer-33b", "SeatTrafficSample Consumer > 32 bytes",
             "SubmitTelemetryRequest", req({10: [usage_sample({3: b"c" * 33})]}), "bad_length")
    bad_cbor("usage-seat-idx-65535", "SeatTrafficSample SeatIdx = 65535 (must be 0..65534)",
             "SubmitTelemetryRequest", req({10: [usage_sample({2: 65535})]}), "bad_value")
    bad_cbor("usage-probe-gt-total", "SeatTrafficSample ProbeBytes > UpBytes + DownBytes",
             "SubmitTelemetryRequest", req({10: [usage_sample({4: 100, 5: 200, 6: 301})]}), "bad_value")

    # SubmitTelemetryResponse rejections
    bad_cbor("resp-status-4", "SubmitTelemetryResponse Status outside 1..3",
             "SubmitTelemetryResponse", {1: 1, 2: 4, 3: 1, 4: TELE_NOW}, "bad_value")
    bad_cbor("resp-reason-on-accepted", "SubmitTelemetryResponse accepted forbids Reason",
             "SubmitTelemetryResponse", {1: 1, 2: 1, 3: 1, 4: TELE_NOW, 6: "unused"}, "bad_fields")
    bad_cbor("resp-reason-on-duplicate", "SubmitTelemetryResponse duplicate forbids Reason",
             "SubmitTelemetryResponse", {1: 1, 2: 2, 3: 1, 4: TELE_NOW, 6: "unused"}, "bad_fields")
    bad_cbor("resp-missing-reason-on-rejected", "SubmitTelemetryResponse rejected requires Reason",
             "SubmitTelemetryResponse", {1: 1, 2: 3, 3: 1, 4: TELE_NOW}, "bad_fields")

    # TeleCohort & DirectUsageAttribution rejections (§10.6)
    bad_cbor("cohort-resource-15b", "TeleCohort ResourceID must be 16 bytes",
             "TeleCohort", tele_cohort({2: TELE_RES_1[:15]}), "bad_length")
    bad_cbor("cohort-invalid-grammar", "TeleCohort Cohort must match CC/AS<n>[/<type>]",
             "TeleCohort", tele_cohort({3: "de/AS1"}), "bad_value")
    bad_cbor("cohort-window-unaligned", "TeleCohort WindowEnd must be a multiple of 60",
             "TeleCohort", tele_cohort({4: TELE_END + 1}), "bad_value")
    bad_cbor("cohort-k-anonymity-4", "TeleCohort DeviceCount < 5 violates k-anonymity",
             "TeleCohort", tele_cohort({5: 4}), "bad_value")
    bad_cbor("cohort-success-ppm-over-million", "TeleCohort SuccessPPM > 1_000_000",
             "TeleCohort", tele_cohort({8: 1_000_001}), "bad_value")
    bad_cbor("cohort-failures-unsorted", "TeleCohort Failures not strictly ascending by Class",
             "TeleCohort", tele_cohort({11: [{1: 3, 2: 1}, {1: 2, 2: 1}]}), "bad_order")
    bad_cbor("attr-resource-15b", "DirectUsageAttribution ResourceID must be 16 bytes",
             "DirectUsageAttribution", attr({2: TELE_RES_1[:15]}), "bad_length")
    bad_cbor("attr-unreliable-below-streak", "DirectUsageAttribution Unreliable=true with ShortfallStreak < 3",
             "DirectUsageAttribution", attr({7: 2, 8: True}), "bad_value")
    bad_cbor("attr-missing-unreliable-at-streak-3", "DirectUsageAttribution Unreliable must be true when ShortfallStreak >= 3",
             "DirectUsageAttribution", attr({7: 3}), "bad_value")

    # Protocol / §10.2 & §10.4 rejections
    bad_proto("proto-device-sender-mismatch", "device SenderID does not match bundle_token device_id",
              {"action": "auth", "sender_kind": 1, "sender_id": DEV_ID.hex(),
               "credential_id": b"other-device".hex()}, "forbidden")
    bad_proto("proto-node-sender-mismatch", "node SenderID does not match mTLS node_id",
              {"action": "auth", "sender_kind": 2, "sender_id": NODE_ID.hex(),
               "credential_id": AUTH_ID.hex()}, "forbidden")
    bad_proto("proto-body-over-32k", "SubmitTelemetry request body exceeds 32 KiB cap",
              {"action": "size", "body_bytes": MAX_TELE_BODY + 1}, "payload_too_large")
    bad_proto("proto-bad-interval-unaligned", "SubmitTelemetry IntervalStart not aligned to 60 s",
              {"action": "interval", "interval_start": TELE_START + 15,
               "interval_end": TELE_END, "authority_now": TELE_NOW}, "bad_interval")
    bad_proto("proto-bad-interval-over-3600", "SubmitTelemetry interval longer than 3600 s",
              {"action": "interval", "interval_start": TELE_END - 3660,
               "interval_end": TELE_END, "authority_now": TELE_NOW}, "bad_interval")
    bad_proto("proto-clock-skew-future", "SubmitTelemetry IntervalEnd more than 600 s ahead of authority_now",
              {"action": "interval", "interval_start": TELE_NOW + 60,
               "interval_end": TELE_NOW + 660, "authority_now": TELE_NOW}, "clock_skew")
    bad_proto("proto-clock-skew-past", "SubmitTelemetry IntervalEnd more than 600 s behind authority_now",
              {"action": "interval", "interval_start": TELE_NOW - 1260,
               "interval_end": TELE_NOW - 660, "authority_now": TELE_NOW}, "clock_skew")
    bad_proto("proto-stale-seq-lower", "SubmitTelemetry Seq < last_seq rejected as stale_seq",
              {"action": "replay", "seq": 4, "last_seq": 5,
               "req_hash": OP_HASH_1.hex(), "last_req_hash": OP_HASH_2.hex(),
               "interval_start": TELE_END, "last_interval_end": TELE_END}, "stale_seq")
    bad_proto("proto-stale-seq-same-diff-hash", "SubmitTelemetry Seq == last_seq with different payload hash",
              {"action": "replay", "seq": 5, "last_seq": 5,
               "req_hash": OP_HASH_1.hex(), "last_req_hash": OP_HASH_2.hex(),
               "interval_start": TELE_END, "last_interval_end": TELE_END}, "stale_seq")
    bad_proto("proto-overlapping-interval", "SubmitTelemetry Seq > last_seq with IntervalStart < last_interval_end",
              {"action": "replay", "seq": 6, "last_seq": 5,
               "req_hash": OP_HASH_1.hex(), "last_req_hash": OP_HASH_2.hex(),
               "interval_start": TELE_END - 60, "last_interval_end": TELE_END}, "overlapping_interval")

    write("authority/telemetry",
          "Negative conformance vectors for SubmitTelemetry requests/responses, TeleCohort, "
          "DirectUsageAttribution, and §10.2/§10.4 auth, size, interval, clock-skew, and replay "
          "checks (spec/proto/authority/README.md §10).",
          cases)


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        sys.exit("usage: gen_reference.py [--check]")
    CH.self_test()
    gen_encoding()
    gen_digest()
    gen_invite()
    gen_url()
    gen_sync_limits()
    gen_telemetry()
    diff = False
    for name, content in sorted(OUTPUTS.items()):
        path = os.path.join(OUT, name)
        if check:
            try:
                with open(path, encoding="utf-8") as f:
                    if f.read() == content:
                        continue
            except FileNotFoundError:
                pass
            print(f"vectors-check: {path} is stale (authority)", file=sys.stderr)
            diff = True
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
    if check and diff:
        sys.exit(1)
    if check:
        print("ok")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Independent reader for authority/sync v1 vectors (spec/proto/authority/README.md, v0-draft).

Reads every case of spec/vectors/authority/*.json and recomputes the expected output from the
inputs alone. Shares no code with gen_reference.py or any sibling generator/reader: the strict
RFC 8949 + ADR-0016 CBOR decoder, canonical encoder, schema parser, validation rules, BLAKE2b-256
digests, and HMAC-SHA256 token derivations are implemented independently from the spec text.

Usage: python3 -I read_reference.py      # exit 1 and list any mismatched cases
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_INT64 = (1 << 63) - 1


class Err(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ---- Strict CBOR decoder & canonical encoder (RFC 8949 §4.2 + ADR-0016) ------------------

class Map(dict):
    pass


class Arr(list):
    pass


def cbor_decode(buf):
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(buf):
            raise Err("truncated")
        out = buf[pos:pos + n]
        pos += n
        return out

    def head():
        ib = take(1)[0]
        major, ai = ib >> 5, ib & 0x1F
        if ai <= 23:
            return major, ai, ai
        if ai in (24, 25, 26, 27):
            w = 1 << (ai - 24)
            val = int.from_bytes(take(w), "big")
            if major != 7:
                floor = 24 if w == 1 else 1 << (4 * w)
                if val < floor:
                    raise Err("non_minimal")
            return major, ai, val
        if ai == 31 and major in (2, 3, 4, 5):
            raise Err("indefinite_length")
        raise Err("malformed")

    def item():
        major, ai, val = head()
        if major == 0:
            return val
        if major == 1:
            if val > MAX_INT64:
                raise Err("int_range")
            return -1 - val
        if major == 2:
            return bytes(take(val))
        if major == 3:
            try:
                return bytes(take(val)).decode("utf-8")
            except UnicodeDecodeError:
                raise Err("invalid_utf8")
        if major == 4:
            return Arr(item() for _ in range(val))
        if major == 5:
            m = Map()
            last = None
            for _ in range(val):
                ks = pos
                if ks < len(buf) and (buf[ks] >> 5) > 3:
                    raise Err("key_type")
                k = item()
                kb = buf[ks:pos]
                if last is not None and kb == last:
                    raise Err("duplicate_key")
                if last is not None and kb < last:
                    raise Err("key_order")
                last = kb
                m[k] = item()
            return m
        if major == 6:
            raise Err("tag")
        if ai in (25, 26, 27):
            raise Err("float")
        if ai == 24:
            raise Err("malformed" if val < 32 else "simple_value")
        if ai == 20:
            return False
        if ai == 21:
            return True
        if ai == 22:
            return None
        raise Err("simple_value")

    v = item()
    if pos != len(buf):
        raise Err("trailing_bytes")
    return v


def cbor_encode_head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < (1 << 32):
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")


def cbor_encode(v):
    if v is None:
        return b"\xf6"
    if v is False:
        return b"\xf4"
    if v is True:
        return b"\xf5"
    if type(v) is int:
        return cbor_encode_head(0, v) if v >= 0 else cbor_encode_head(1, -1 - v)
    if type(v) is bytes:
        return cbor_encode_head(2, len(v)) + v
    if type(v) is str:
        b = v.encode("utf-8")
        return cbor_encode_head(3, len(b)) + b
    if isinstance(v, list):
        return cbor_encode_head(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        pairs = sorted((cbor_encode(k), cbor_encode(x)) for k, x in v.items())
        return cbor_encode_head(5, len(pairs)) + b"".join(a + b for a, b in pairs)
    raise TypeError(type(v))


# ---- Schema (spec/proto/authority/README.md §4) ------------------------------------------

SCHEMA_TEXT = """
SubmitOpRequest    | 1 version u8 req | 2 network_id bytes req | 3 op bytes req | 4 aums bytes[] opt
SubmitOpResponse   | 1 version u8 req | 2 status u8 req | 3 op_hash bytes req | 4 reason text opt
SyncDigestRequest  | 1 version u8 req | 2 network_id bytes req | 3 mode u8 req | 4 prefix bytes opt
                     | 5 cursor bytes opt | 6 limit u32 opt
SyncDigestResponse | 1 version u8 req | 2 network_id bytes req | 3 chain_head bytes req
                     | 4 chain_tree_digest bytes req | 5 ops_digest bytes req | 6 op_count u64 req
                     | 7 state_digest bytes opt | 8 authors AuthorFrontier[] opt
                     | 9 buckets BucketDigest[] opt | 10 hashes OpDigestEntry[] opt
                     | 11 chain_entries ChainDigestEntry[] opt | 12 next_cursor bytes opt
AuthorFrontier     | 1 key bytes req | 2 incarnation u64 req | 3 contiguous_seq u64 req
                     | 4 max_seq u64 req | 5 max_hlc u64 req | 6 frontier_hash bytes req
BucketDigest       | 1 prefix bytes req | 2 count u64 req | 3 hash bytes req
ChainDigestEntry   | 1 aum_hash bytes req | 2 sigs_hash bytes req
OpDigestEntry      | 1 op_hash bytes req | 2 copies_hash bytes req
SyncOpsRequest     | 1 version u8 req | 2 network_id bytes req | 3 aum_ids bytes[] opt
                     | 4 op_ids bytes[] opt | 5 ranges AuthorRange[] opt | 6 max_ops u32 opt
                     | 7 max_bytes u32 opt | 8 cursor bytes opt
AuthorRange        | 1 key bytes req | 2 incarnation u64 req | 3 after_seq u64 req
SyncOpsResponse    | 1 version u8 req | 2 network_id bytes req | 3 aums bytes[] opt | 4 ops bytes[] opt
                     | 5 missing_ids bytes[] opt | 6 next_cursor bytes opt
GetBundleRequest   | 1 version u8 req | 2 network_id bytes req | 3 audience Audience req
                     | 4 known_seq u64 opt | 5 known_bundle_hash bytes opt
                     | 6 known_chain_head bytes opt | 7 known_ops_digest bytes opt
                     | 8 known_op_count u64 opt | 9 pop BundlePop opt
BundlePop          | 1 challenge_id bytes req | 2 proof bytes req
Audience           | 1 kind u8 req | 2 id bytes req
GetBundleResponse  | 1 version u8 req | 2 status u8 req | 3 chain_head bytes req
                     | 4 ops_digest bytes req | 5 bundle bytes opt | 6 seq u64 opt
GetBundleChallengeRequest  | 1 version u8 req | 2 network_id bytes req | 3 device_id bytes req
GetBundleChallengeResponse | 1 version u8 req | 2 challenge_id bytes req | 3 box bytes req
                           | 4 expires_at u64 req
HealthResponse     | 1 version u8 req | 2 ok bool req | 3 network_id bytes opt | 4 authority_id bytes opt
                     | 5 time_hlc u64 opt | 6 chain_head bytes opt | 7 ops_digest bytes opt
                     | 8 proto_min u16 opt | 9 proto_max u16 opt
ErrorResponse      | 1 version u8 req | 2 code text req | 3 message text opt | 4 detail text opt
SubmitTelemetryRequest  | 1 version u8 req | 2 network_id bytes req | 3 sender_kind u8 req
                        | 4 sender_id bytes req | 5 seq u64 req | 6 interval_start u64 req
                        | 7 interval_end u64 req | 8 own_degraded bool opt
                        | 9 paths PathQualitySample[] opt | 10 usage SeatTrafficSample[] opt
PathQualitySample       | 1 target_kind u8 req | 2 target_id bytes req | 3 seat_idx u16 opt
                        | 4 tier u8 req | 5 profile u8 opt | 6 rtt_p50_ms u32 opt
                        | 7 rtt_p95_ms u32 opt | 8 loss_ppm u32 opt | 9 success_class u8 opt
                        | 10 success_count u32 opt | 11 failures FailureClassCount[] opt
                        | 12 throughput_buckets ThroughputBucket[] opt
FailureClassCount       | 1 class u8 req | 2 count u32 req
ThroughputBucket        | 1 bucket u8 req | 2 count u32 req
SeatTrafficSample       | 1 resource_id bytes req | 2 seat_idx u16 opt | 3 consumer bytes opt
                        | 4 up_bytes u64 req | 5 down_bytes u64 req | 6 probe_bytes u64 opt
                        | 7 demand_bps u64 opt
SubmitTelemetryResponse | 1 version u8 req | 2 status u8 req | 3 accepted_seq u64 req
                        | 4 server_time u64 req | 5 next_min_interval_s u32 opt | 6 reason text opt
TeleCohort              | 1 version u8 req | 2 resource_id bytes req | 3 cohort text req
                        | 4 window_end u64 req | 5 device_count u32 req | 6 rtt_p50_ms u32 opt
                        | 7 rtt_p95_ms u32 opt | 8 success_ppm u32 opt | 9 goodput u64 opt
                        | 10 own_degraded bool opt | 11 failures FailureClassCount[] opt
DirectUsageAttribution  | 1 version u8 req | 2 resource_id bytes req | 3 period_start u64 req
                        | 4 window_end u64 req | 5 provider_delta u64 req | 6 client_sum u64 req
                        | 7 shortfall_streak u16 req | 8 unreliable bool opt
"""


def parse_schemas():
    out = {}
    for line in SCHEMA_TEXT.strip().splitlines():
        parts = [p.strip() for p in line.split("|")]
        if parts[0]:
            cur = out.setdefault(parts[0], {})
            fields = parts[1:]
        else:
            fields = parts[1:]
        for item in fields:
            if not item:
                continue
            num_s, name, typ, req_s = item.split()
            cur[int(num_s)] = (name, typ, req_s == "req")
    return out


SCHEMAS = parse_schemas()
UINT_MAX = {"u8": 255, "u16": 65535, "u32": (1 << 32) - 1, "u64": (1 << 64) - 1}


def is_empty_opt(v):
    return v is False or (type(v) is not bool and v in (0, b"", "", [], {}))


def validate_record(name, m):
    if type(m) is not Map:
        raise Err("type")
    for k in m:
        if type(k) is not int or k < 0:
            raise Err("record_key")
    schema = SCHEMAS[name]
    for f, (_, typ, req) in schema.items():
        if f not in m:
            if req:
                raise Err("missing_field")
            continue
        v = m[f]
        if v is None:
            raise Err("non_canonical_record")
        validate_type(typ, v)
        if not req and is_empty_opt(v):
            raise Err("non_canonical_record")


def validate_type(typ, v):
    if typ.endswith("[]"):
        if type(v) is not Arr:
            raise Err("type")
        sub = typ[:-2]
        for elem in v:
            if elem is None:
                raise Err("non_canonical_record")
            validate_type(sub, elem)
        return
    if typ in UINT_MAX:
        if type(v) is not int or not (0 <= v <= UINT_MAX[typ]):
            raise Err("type")
    elif typ == "bool":
        if type(v) is not bool:
            raise Err("type")
    elif typ == "bytes":
        if type(v) is not bytes:
            raise Err("type")
    elif typ == "text":
        if type(v) is not str:
            raise Err("type")
    elif typ in SCHEMAS:
        validate_record(typ, v)
    else:
        raise AssertionError(typ)


def asc(xs):
    return all(a < b for a, b in zip(xs, xs[1:]))


def valid_cohort_str(s):
    parts = s.split("/") if type(s) is str else []
    if len(parts) not in (2, 3):
        return False
    cc, asn = parts[0], parts[1]
    if len(cc) != 2 or not cc.isascii() or not cc.isupper() or not cc.isalpha():
        return False
    if not asn.startswith("AS") or not (1 <= len(asn[2:]) <= 10) or asn[2] == "0" or not asn[2:].isdigit():
        return False
    if len(parts) == 3:
        nt = parts[2]
        if not nt or not all(("a" <= ch <= "z") or ("0" <= ch <= "9") or ch in "_-" for ch in nt):
            return False
    return True


def validate_semantic(name, m):
    if m[1] != 1:
        raise Err("bad_version")

    # 1. lengths
    def b32(val):
        if len(val) != 32:
            raise Err("bad_length")

    if name == "SubmitOpRequest":
        b32(m[2])
        if len(m[3]) == 0 or any(len(a) == 0 for a in m.get(4, [])):
            raise Err("bad_length")
    elif name == "SubmitOpResponse":
        b32(m[3])
    elif name == "SyncDigestRequest":
        b32(m[2])
        if 4 in m and not (1 <= len(m[4]) <= 4):
            raise Err("bad_length")
    elif name == "SyncDigestResponse":
        for f in (2, 3, 4, 5):
            b32(m[f])
        if 7 in m:
            b32(m[7])
        for a in m.get(8, []):
            b32(a[1])
            b32(a[6])
        for b in m.get(9, []):
            if not (1 <= len(b[1]) <= 4) or len(b[3]) != 32:
                raise Err("bad_length")
        for e in m.get(10, []):
            b32(e[1])
            b32(e[2])
        for ce in m.get(11, []):
            b32(ce[1])
            b32(ce[2])
    elif name == "SyncOpsRequest":
        b32(m[2])
        for h in m.get(3, []) + m.get(4, []):
            b32(h)
        for r in m.get(5, []):
            b32(r[1])
    elif name == "SyncOpsResponse":
        b32(m[2])
        if any(len(a) == 0 for a in m.get(3, [])) or any(len(o) == 0 for o in m.get(4, [])):
            raise Err("bad_length")
        for h in m.get(5, []):
            b32(h)
    elif name == "GetBundleRequest":
        b32(m[2])
        if not (1 <= len(m[3][2]) <= 64):
            raise Err("bad_length")
        for f in (5, 6, 7):
            if f in m:
                b32(m[f])
        if 9 in m:
            if len(m[9][1]) != 16 or len(m[9][2]) != 32:
                raise Err("bad_length")
    elif name == "GetBundleResponse":
        b32(m[3])
        b32(m[4])
        if 5 in m and len(m[5]) == 0:
            raise Err("bad_length")
    elif name == "GetBundleChallengeRequest":
        b32(m[2])
        if not (1 <= len(m[3]) <= 64):
            raise Err("bad_length")
    elif name == "GetBundleChallengeResponse":
        if len(m[2]) != 16 or len(m[3]) != 80:
            raise Err("bad_length")
    elif name == "HealthResponse":
        for f in (3, 4, 6, 7):
            if f in m:
                b32(m[f])
    elif name == "ErrorResponse":
        if len(m[2]) == 0:
            raise Err("bad_length")
    elif name == "SubmitTelemetryRequest":
        b32(m[2])
        if (m[3] == 1 and not (1 <= len(m[4]) <= 32)) or (m[3] == 2 and len(m[4]) != 32):
            raise Err("bad_length")
        for p in m.get(9, []):
            if (p[1] == 1 and len(p[2]) != 16) or (p[1] == 2 and not (1 <= len(p[2]) <= 32)):
                raise Err("bad_length")
        for u in m.get(10, []):
            if (2 in u and len(u[1]) != 16) or (2 not in u and not (1 <= len(u[1]) <= 32)):
                raise Err("bad_length")
            if 3 in u and not (1 <= len(u[3]) <= 32):
                raise Err("bad_length")
    elif name in ("TeleCohort", "DirectUsageAttribution"):
        if len(m[2]) != 16:
            raise Err("bad_length")

    # 2. values
    if name == "SubmitOpResponse" and m[2] not in (1, 2, 3, 4):
        raise Err("bad_value")
    if name == "SyncDigestRequest":
        if m[3] not in (1, 2, 3, 4) or (6 in m and m[6] < 1):
            raise Err("bad_value")
    if name == "SyncDigestResponse":
        if any(a[4] < a[3] or max(a[2], a[3], a[4], a[5]) > MAX_INT64 for a in m.get(8, [])) \
                or any(b[2] < 1 for b in m.get(9, [])):
            raise Err("bad_value")
    if name == "SyncOpsRequest":
        if (6 in m and m[6] < 1) or (7 in m and m[7] < 1) \
                or any(max(r[2], r[3]) > MAX_INT64 for r in m.get(5, [])):
            raise Err("bad_value")
    if name == "GetBundleRequest":
        if m[3][1] not in (1, 2) or (4 in m and (m[4] < 1 or m[4] > MAX_INT64)) \
                or (8 in m and (m[8] < 1 or m[8] > MAX_INT64)):
            raise Err("bad_value")
    if name == "GetBundleResponse":
        if m[2] not in (1, 2, 3) or (6 in m and m[6] < 1):
            raise Err("bad_value")
    if name == "GetBundleChallengeResponse":
        if m[4] < 1 or m[4] > MAX_INT64:
            raise Err("bad_value")
    if name == "HealthResponse" and 8 in m and 9 in m and (m[8] < 1 or m[9] < m[8]):
        raise Err("bad_value")
    if name == "SubmitTelemetryRequest":
        if m[3] not in (1, 2) or m[5] < 1 or m[5] > MAX_INT64:
            raise Err("bad_value")
        if m[6] % 60 != 0 or m[7] % 60 != 0 or m[7] <= m[6] or m[7] - m[6] > 3600:
            raise Err("bad_value")
        if len(m.get(9, [])) > 64 or len(m.get(10, [])) > 128:
            raise Err("bad_value")
        for p in m.get(9, []):
            if p[1] not in (1, 2) or (3 in p and p[3] > 65534) or p[4] not in (1, 2, 3):
                raise Err("bad_value")
            if (5 in p and p[5] not in (1, 2)) or (6 in p and 7 in p and p[7] < p[6]):
                raise Err("bad_value")
            if (8 in p and p[8] > 1_000_000) or (9 in p and p[9] not in (1, 2, 3, 4)):
                raise Err("bad_value")
            if len(p.get(11, [])) > 16 or len(p.get(12, [])) > 8:
                raise Err("bad_value")
            if any(fc[1] < 1 or fc[1] > 10 or fc[2] < 1 for fc in p.get(11, [])):
                raise Err("bad_value")
            if any(tb[1] > 6 or tb[2] < 1 for tb in p.get(12, [])):
                raise Err("bad_value")
        for u in m.get(10, []):
            if (2 in u and u[2] > 65534) or (6 in u and u[6] > u[4] + u[5]):
                raise Err("bad_value")
    if name == "SubmitTelemetryResponse" and m[2] not in (1, 2, 3):
        raise Err("bad_value")
    if name == "TeleCohort":
        if not valid_cohort_str(m[3]) or m[4] % 60 != 0 or m[5] < 5:
            raise Err("bad_value")
        if 8 in m and m[8] > 1_000_000:
            raise Err("bad_value")
        if any(fc[1] < 1 or fc[1] > 10 or fc[2] < 1 for fc in m.get(11, [])):
            raise Err("bad_value")
    if name == "DirectUsageAttribution" and bool(m.get(8, False)) != (m[7] >= 3):
        raise Err("bad_value")

    # 3. field combinations
    if name == "SubmitOpResponse" and ((m[2] >= 3) != (4 in m)):
        raise Err("bad_fields")
    if name == "HealthResponse" and len([f for f in range(3, 10) if f in m]) not in (0, 7):
        raise Err("bad_fields")
    if name == "SyncDigestRequest" and 4 in m and m[3] not in (2, 3):
        raise Err("bad_fields")
    if name == "SyncDigestResponse" and sum(1 for f in (8, 9, 10, 11) if f in m) > 1:
        raise Err("bad_fields")
    if name == "SyncOpsRequest" and not any(f in m for f in (3, 4, 5, 8)):
        raise Err("bad_fields")
    if name == "GetBundleRequest" and 9 in m and m[3][1] == 2:
        raise Err("bad_fields")
    if name == "GetBundleResponse" and ((m[2] == 1) != (5 in m)):
        raise Err("bad_fields")
    if name == "SubmitTelemetryRequest" and any(3 in p and p[1] != 1 for p in m.get(9, [])):
        raise Err("bad_fields")
    if name == "SubmitTelemetryResponse" and ((m[2] == 3) != (6 in m)):
        raise Err("bad_fields")

    # 4. order
    if name == "SyncDigestResponse":
        if 8 in m and not asc([(a[1], a[2]) for a in m[8]]):
            raise Err("bad_order")
        if 9 in m and not asc([b[1] for b in m[9]]):
            raise Err("bad_order")
        if 10 in m and not asc([e[1] for e in m[10]]):
            raise Err("bad_order")
        if 11 in m and not asc([ce[1] for ce in m[11]]):
            raise Err("bad_order")
    if name == "SyncOpsRequest":
        if 3 in m and not asc(m[3]):
            raise Err("bad_order")
        if 4 in m and not asc(m[4]):
            raise Err("bad_order")
        if 5 in m and not asc([(r[1], r[2]) for r in m[5]]):
            raise Err("bad_order")
    if name == "SyncOpsResponse" and 5 in m and not asc(m[5]):
        raise Err("bad_order")
    if name == "SubmitTelemetryRequest":
        if 9 in m and not asc([(p[1], p[2], p.get(3, 0)) for p in m[9]]):
            raise Err("bad_order")
        for p in m.get(9, []):
            if (11 in p and not asc([fc[1] for fc in p[11]])) or (12 in p and not asc([tb[1] for tb in p[12]])):
                raise Err("bad_order")
        if 10 in m and not asc([(u[1], u.get(2, 0), u.get(3, b"")) for u in m[10]]):
            raise Err("bad_order")
    if name == "TeleCohort" and 11 in m and not asc([fc[1] for fc in m[11]]):
        raise Err("bad_order")


def to_json_val(typ, v):
    if typ.endswith("[]"):
        sub = typ[:-2]
        return [to_json_val(sub, x) for x in v]
    if typ in SCHEMAS:
        return describe_rec(typ, v)
    if type(v) is bytes:
        return v.hex()
    return v


def describe_rec(name, m):
    out = {}
    unk = {}
    schema = SCHEMAS[name]
    for f in sorted(m):
        if f not in schema:
            unk[str(f)] = cbor_encode(m[f]).hex()
        else:
            key, typ, _ = schema[f]
            out[key] = to_json_val(typ, m[f])
    if unk:
        out["unknown"] = unk
    return out


# ---- Digest and token helpers ------------------------------------------------------------

def blake256(b):
    return hashlib.blake2b(b, digest_size=32).digest()


def lp(b):
    return len(b).to_bytes(2, "big") + b


def L(name):
    return lp(("meshvpn/v1/" + name).encode("ascii"))


def u64be(n):
    return n.to_bytes(8, "big")


def run_encoding(case):
    rec = case["input"]["record"]
    raw = bytes.fromhex(case["input"]["cbor"])
    try:
        m = cbor_decode(raw)
        validate_record(rec, m)
        validate_semantic(rec, m)
        if cbor_encode(m) != raw:
            raise Err("roundtrip_mismatch")
    except Err as e:
        return {"error": e.code}
    return {"decoded": describe_rec(rec, m)}


def stored_copies(ops):
    """Union of author signatures per op_hash, keeping the 4 bytewise smallest (README §5.2)."""
    acc = {}
    for o in ops:
        h = bytes.fromhex(o["op_hash"])
        sigs = [bytes.fromhex(x) for x in o["sigs"]]
        if len(h) != 32 or any(len(x) != 64 for x in sigs):
            raise Err("bad_length")
        acc.setdefault(h, set()).update(sigs)
    return {h: sorted(v)[:4] for h, v in acc.items()}


def copies_digest(sigs):
    return blake256(L("sync/op-copies") + u64be(len(sigs)) + b"".join(sorted(sigs)))


def run_digest(case):
    inp = case["input"]
    kind = inp["kind"]
    try:
        if kind == "chain_tree_digest":
            items = []
            for e in inp["entries"]:
                ah = bytes.fromhex(e["aum_hash"])
                sh = bytes.fromhex(e["sigs_hash"])
                if len(ah) != 32 or len(sh) != 32:
                    raise Err("bad_length")
                items.append((ah, sh))
            items.sort(key=lambda x: x[0])
            payload = L("sync/chain-tree") + u64be(len(items)) + b"".join(a + s for a, s in items)
            return {"digest": blake256(payload).hex()}

        if kind == "copies_hash":
            return {"digest": copies_digest([bytes.fromhex(x) for x in inp["sigs"]]).hex()}

        if kind == "ops_digest":
            stored = stored_copies(inp["ops"])
            payload = L("sync/ops-set") + u64be(len(stored)) + b"".join(
                h + copies_digest(stored[h]) for h in sorted(stored))
            return {"digest": blake256(payload).hex(),
                    "copies_hashes": {h.hex(): copies_digest(stored[h]).hex() for h in sorted(stored)}}

        if kind == "bucket_hash":
            pref = bytes.fromhex(inp["prefix"])
            if not (1 <= len(pref) <= 4):
                raise Err("bad_length")
            stored = stored_copies(inp["ops"])
            matched = [h for h in sorted(stored) if h[:len(pref)] == pref]
            payload = L("sync/bucket") + lp(pref) + u64be(len(matched)) + b"".join(
                h + copies_digest(stored[h]) for h in matched)
            return {"count": len(matched), "digest": blake256(payload).hex()}

        if kind == "frontier_hash":
            key = bytes.fromhex(inp["key"])
            inc = inp["incarnation"]
            if len(key) != 32:
                raise Err("bad_length")
            if not (0 <= inc <= MAX_INT64):
                raise Err("bad_integer")
            seen = set()
            for o in inp["ops"]:
                h = bytes.fromhex(o["op_hash"])
                if len(h) != 32:
                    raise Err("bad_length")
                seen.add((o["seq"], h, o["hlc"]))
            ordered = sorted(seen, key=lambda x: (x[0], x[1]))
            seqs = {x[0] for x in ordered}
            contig = 0
            while (contig + 1) in seqs:
                contig += 1
            payload = (
                L("sync/author") + lp(key) + u64be(inc) + u64be(len(ordered))
                + b"".join(u64be(s) + h for s, h, _ in ordered)
            )
            return {
                "contiguous_seq": contig,
                "max_seq": max(seqs),
                "max_hlc": max(x[2] for x in ordered),
                "digest": blake256(payload).hex(),
            }

        if kind in ("bundle_token", "sub_token"):
            sec = bytes.fromhex(inp["sub_secret"])
            uid = bytes.fromhex(inp["user_id"])
            did = bytes.fromhex(inp["device_id"])
            if len(sec) != 32 or len(uid) != 16:
                raise Err("bad_length")
            if kind == "bundle_token" and not (1 <= len(did) <= 32):
                raise Err("bad_length")
            if kind == "sub_token" and len(did) > 32:
                raise Err("bad_length")
            lbl = "bundle-token" if kind == "bundle_token" else "sub-token"
            raw = hmac.new(sec, L(lbl) + lp(uid) + lp(did), hashlib.sha256).digest()[:24]
            tok = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
            return {"raw": raw.hex(), "token": tok}

        raise AssertionError(kind)
    except Err as e:
        return {"error": e.code}


def b64url_nopad_dec(s):
    if type(s) is not str or "=" in s or any(ch.isspace() for ch in s):
        raise Err("bad_base64")
    rem = len(s) % 4
    if rem == 1:
        raise Err("bad_base64")
    try:
        raw = base64.urlsafe_b64decode(s + "=" * ((4 - rem) % 4))
    except (binascii.Error, ValueError):
        raise Err("bad_base64")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        raise Err("bad_base64")
    return raw


def hex_bytes(s, lo, hi):
    if type(s) is not str:
        raise Err("bad_json")
    try:
        b = bytes.fromhex(s)
    except ValueError:
        raise Err("bad_length")
    if len(b) * 2 != len(s) or not (lo <= len(b) <= hi):
        raise Err("bad_length")
    return b


def check_invite(inv):
    if type(inv) is not dict:
        raise Err("bad_json")
    if type(inv.get("version")) is not int:
        raise Err("bad_json")
    for k in ("network_id", "device_id", "bundle_token"):
        if type(inv.get(k)) is not str:
            raise Err("bad_json")
    auths = inv.get("authorities")
    if type(auths) is not list:
        raise Err("bad_json")
    for a in auths:
        if type(a) is not dict or type(a.get("url")) is not str:
            raise Err("bad_json")
        for k in ("pin_key", "pin_id"):
            if k in a and type(a[k]) is not str:
                raise Err("bad_json")
        if "webpki" in a and type(a["webpki"]) is not bool:
            raise Err("bad_json")
    if inv["version"] != 1:
        raise Err("bad_version")
    nid = hex_bytes(inv["network_id"], 32, 32)
    did = hex_bytes(inv["device_id"], 1, 64)
    try:
        tok = b64url_nopad_dec(inv["bundle_token"])
    except Err:
        raise Err("bad_length")
    if len(tok) != 24:
        raise Err("bad_length")
    if not auths:
        raise Err("bad_value")
    norm_auths = []
    for a in auths:
        u = urllib.parse.urlsplit(a["url"])
        if u.scheme != "https" or not u.netloc:
            raise Err("bad_value")
        na = {"url": a["url"]}
        pk = a.get("pin_key", "")
        pi = a.get("pin_id", "")
        wp = a.get("webpki", False)
        if pk != "":
            na["pin_key"] = hex_bytes(pk, 32, 32).hex()
        if pi != "":
            na["pin_id"] = hex_bytes(pi, 32, 32).hex()
        if wp:
            na["webpki"] = True
        if pk == "" and pi == "" and not wp:
            raise Err("bad_fields")
        norm_auths.append(na)
    return {
        "version": 1,
        "network_id": nid.hex(),
        "device_id": did.hex(),
        "bundle_token": inv["bundle_token"],
        "authorities": norm_auths,
    }, nid, did, tok


def run_invite(case):
    inp = case["input"]
    kind = inp["kind"]
    try:
        if kind == "encode":
            norm, nid, did, tok = check_invite(inp["invite"])
            raw_json = json.dumps(norm, separators=(",", ":"), ensure_ascii=False)
            uri = "meshvpn-invite:" + base64.urlsafe_b64encode(raw_json.encode("utf-8")).rstrip(b"=").decode("ascii")
            return {
                "json": raw_json,
                "uri": uri,
                "network_id": nid.hex(),
                "device_id": did.hex(),
                "bundle_token": tok.hex(),
            }
        if kind == "parse":
            s = inp["arg"].strip()
            if s.startswith("meshvpn-invite:"):
                raw = b64url_nopad_dec(s[len("meshvpn-invite:"):])
            else:
                raw = s.encode("utf-8")
            try:
                inv = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise Err("bad_json")
            norm, nid, did, tok = check_invite(inv)
            return {
                "version": norm["version"],
                "network_id": nid.hex(),
                "device_id": did.hex(),
                "bundle_token": tok.hex(),
                "authorities": norm["authorities"],
            }
        raise AssertionError(kind)
    except Err as e:
        return {"error": e.code}


# ---- authority/url (spec/proto/authority/README.md §2.6) ------------------------------------

def chars_in(s, extra):
    return bool(s) and all(c.isascii() and (c.isalnum() or c in extra) for c in s)


def url_valid(u):
    if len(u.encode()) > 256 or u[:8] != "https://":
        return False
    netloc, *segments = u[8:].split("/")
    if netloc[:1] == "[":
        host, sep, tail = netloc[1:].partition("]")
        if not sep or not chars_in(host, ":.") or any(c.isalpha() and c.lower() > "f" for c in host):
            return False
        if tail and tail[0] != ":":
            return False
        port = tail[1:] if tail else None
    else:
        host, sep, port = netloc.partition(":")
        port = port if sep else None
        if not chars_in(host, ".-"):
            return False
    if port is not None and not (port.isascii() and port.isdigit() and port[0] != "0" and int(port) < 65536):
        return False
    return all(s not in (".", "..") and chars_in(s, "._~-") for s in segments)


def run_url(case):
    inp = case["input"]
    if inp["kind"] == "validate":
        return {"valid": url_valid(inp["url"])}
    if inp["kind"] == "join":
        scheme, _, rest = inp["base"].partition("://")
        rest = rest.split("#")[0].split("?")[0]
        netloc, slash, path = rest.partition("/")
        path = (slash + path).rstrip("/")
        return {"url": scheme + "://" + netloc.split("@")[-1] + path + inp["endpoint"]}
    if inp["kind"] != "route":
        raise AssertionError(inp["kind"])
    path = inp["path"]
    # split at the endpoint marker: what stands before it must be exactly a configured path
    cuts = [i for i in range(len(path)) if path.startswith("/v1/", i)]
    if inp["listener"] == "main":
        for base in inp["api_paths"]:
            if len(base) in cuts and path[:len(base)] == base:
                return {"class": "api", "endpoint": path[len(base):]}
    for base in inp["sub_paths"]:
        if len(base) in cuts and path[:len(base)] == base:
            parts = path[len(base):].split("/")  # "", "v1", "sub"[, token]
            if parts[2:3] == ["sub"] and len(parts) <= 4 and parts[3:] not in (["."], [".."]):
                return {"class": "subscription", "endpoint": path[len(base):]}
    return {"class": "site"}


def run_sync_limits(case):
    inp = case["input"]
    kind = inp["kind"]
    try:
        if kind == "sync_ops_limits":
            target = inp["target"]
            if target not in ("request", "cursor"):
                raise ValueError(target)
            if (inp["aum_ids_count"] > 256
                    or inp["op_ids_count"] > 1024
                    or inp["ranges_count"] > 256):
                raise Err("payload_too_large")
            skip = bytes.fromhex(inp["range_skip_hash"])
            if target == "cursor" and len(skip) not in (0, 32):
                raise Err("bad_length")
            return {"ok": True}
        if kind == "sync_cursor_progress":
            phase = inp["phase"]
            cur = bytes.fromhex(inp["cursor"])
            nxt = bytes.fromhex(inp["next_cursor"])
            items = inp["items_count"]
            missing = inp["missing_count"]
            if nxt:
                if nxt == cur:
                    raise Err("bad_value")
                if phase in ("summary", "chain", "buckets", "hashes", "ranges"):
                    if items == 0:
                        raise Err("bad_value")
                elif phase in ("aums", "ops"):
                    if items == 0 and missing == 0:
                        raise Err("bad_value")
                else:
                    raise ValueError(phase)
            return {"ok": True}
        if kind == "bucket_prefix":
            qp = bytes.fromhex(inp["query_prefix"])
            bp = bytes.fromhex(inp["bucket_prefix"])
            if len(qp) < 4:
                if len(bp) != len(qp) + 1 or bp[:len(qp)] != qp:
                    raise Err("bad_value")
            elif bp != qp:
                raise Err("bad_value")
            return {"ok": True}
        raise AssertionError(kind)
    except Err as e:
        return {"error": e.code}


def run_telemetry(case):
    inp = case["input"]
    kind = inp["kind"]
    if kind == "cbor":
        return run_encoding(case)
    try:
        if kind != "telemetry_check":
            raise AssertionError(kind)
        action = inp["action"]
        if action == "auth":
            if inp["sender_kind"] not in (1, 2):
                raise Err("bad_value")
            if bytes.fromhex(inp["sender_id"]) != bytes.fromhex(inp["credential_id"]):
                raise Err("forbidden")
        elif action == "size":
            if inp["body_bytes"] > 32 * 1024:
                raise Err("payload_too_large")
        elif action == "interval":
            s, e, now = inp["interval_start"], inp["interval_end"], inp["authority_now"]
            if s % 60 != 0 or e % 60 != 0 or e <= s or e - s > 3600:
                raise Err("bad_interval")
            if abs(e - now) > 600:
                raise Err("clock_skew")
        elif action == "replay":
            seq, last_seq = inp["seq"], inp["last_seq"]
            rh, lh = bytes.fromhex(inp["req_hash"]), bytes.fromhex(inp["last_req_hash"])
            if seq == last_seq and rh == lh:
                return {"status": "duplicate"}
            if seq <= last_seq:
                raise Err("stale_seq")
            if inp["interval_start"] < inp["last_interval_end"]:
                raise Err("overlapping_interval")
        else:
            raise ValueError(action)
        return {"ok": True}
    except Err as e:
        return {"error": e.code}


def main():
    if sys.argv[1:]:
        sys.exit("usage: read_reference.py")
    bad = total = 0
    runners = {
        "authority/encoding": run_encoding,
        "authority/digest": run_digest,
        "authority/invite": run_invite,
        "authority/url": run_url,
        "authority/sync_limits": run_sync_limits,
        "authority/telemetry": run_telemetry,
    }
    for fn in ("encoding.json", "digest.json", "invite.json", "url.json", "sync_limits.json", "telemetry.json"):
        with open(os.path.join(HERE, fn), encoding="utf-8") as f:
            suite = json.load(f)
        fn_run = runners[suite["suite"]]
        for c in suite["cases"]:
            total += 1
            got = fn_run(c)
            if got != c["expect"]:
                bad += 1
                print("authority/read_reference: %s/%s: got %s want %s" % (
                    suite["suite"], c["name"], json.dumps(got)[:300], json.dumps(c["expect"])[:300]))
    print("authority/read_reference: %d cases, %d mismatches" % (total, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

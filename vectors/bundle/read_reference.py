#!/usr/bin/env python3
"""Independent reader for the bundle vectors (spec/bundle/README.md, v0-draft).

Reads every case of spec/vectors/bundle/*.json and recomputes the expected result from the
input bytes alone. It shares no code with gen_reference.py or the sibling generators: the
strict CBOR decoder, the schema table, Ed25519 (ZIP 215) verification in affine coordinates,
X25519, XChaCha20-Poly1305, the minimal AUM chain model and the bundle checks are written
here again from the spec text. Hashes are computed from byte spans of the input (a record
without field 23 is its own entries minus that one), not by re-encoding decoded values.

Usage: python3 -I read_reference.py      # exit 1 and list the cases that do not match
"""

import functools
import hashlib
import hmac
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


class Err(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail


# ---- strict CBOR (RFC 8949 §4.2 + ADR-0016) -------------------------------------------

class Map(dict):
    """Decoded map; .span[key] = (start, end) of the key+value bytes; .start/.end of the map."""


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
            width = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
            raw = take(width)
            val = int.from_bytes(raw, "big")
            if major != 7:
                floor = 24 if width == 1 else 1 << (8 * width // 2)
                if val < floor:
                    raise Err("non_minimal")
            return major, ai, val
        if ai == 31 and major in (2, 3, 4, 5):
            raise Err("indefinite_length")
        raise Err("malformed")

    def value():
        start = pos
        major, ai, val = head()
        if major == 0:
            return val
        if major == 1:
            if val > 2**63 - 1:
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
            return Arr(value() for _ in range(val))
        if major == 5:
            m = Map()
            m.span = {}
            m.start = start
            last = None
            for _ in range(val):
                ks = pos
                if ks < len(buf) and buf[ks] >> 5 > 3:
                    raise Err("key_type")
                k = value()
                kb = buf[ks:pos]
                if last is not None and kb == last:
                    raise Err("duplicate_key")
                if last is not None and kb < last:
                    raise Err("key_order")
                last = kb
                v = value()
                m[k] = v
                m.span[k] = (ks, pos)
            m.end = pos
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

    v = value()
    if pos != len(buf):
        raise Err("trailing_bytes")
    return v


def map_header(n):
    if n < 24:
        return bytes([0xA0 | n])
    if n < 256:
        return bytes([0xB8, n])
    return bytes([0xB9]) + n.to_bytes(2, "big")


def without_sigs(buf, m):
    """Bytes of record m (decoded from buf) without field 23, from spans."""
    parts = [buf[s:e] for k, (s, e) in sorted(m.span.items(), key=lambda kv: kv[1]) if k != 23]
    return map_header(len(parts)) + b"".join(parts)


def blake256(b):
    return hashlib.blake2b(b, digest_size=32).digest()


def lpref(b):
    return len(b).to_bytes(2, "big") + b


def L(name):
    return lpref(("meshvpn/v1/" + name).encode())


# ---- schema (README §4) -------------------------------------------------------------
# "<field> <name> <type> <req|opt>"; list types end with [].

SCHEMA_TEXT = """
NetworkBundle | 1 version u8 req | 2 network_id bytes req | 3 audience Audience req | 4 seq u64 req
  | 5 created u64 req | 6 not_after u64 req | 7 chain bytes[] req | 8 chain_head bytes req
  | 9 ops bytes[] opt | 10 snapshots bytes[] opt | 11 legacy_view ClientView opt | 12 device_creds bytes opt
  | 13 mirrors text[] opt | 14 node_keys NodeKeyBox[] opt | 15 node_slots NodeSlots opt
  | 16 node_ext_creds NodeExtCredBox[] opt | 17 sealed_view bytes opt
  | 18 authority_list bytes opt | 23 signatures sigs req
NodeKeyBox | 1 generation u64 req | 2 box bytes req
NodeExtCredBox | 1 resource_id bytes req | 2 seat_idx u16 req | 3 box bytes req
NodeSlots | 1 secret_gen u64 req | 2 g_rotated_at u64 opt | 3 g_grace u64 opt | 4 slots NodeSlot[] req
NodeSlot | 1 uid bytes req | 2 slot u64 req | 3 cred_gen u64 req | 4 c_changed_at u64 opt
  | 5 c_grace u64 opt | 6 slot_gen u64 req | 7 c_d_changed_at u64 opt | 8 c_d_grace u64 opt
  | 9 interval u64 opt | 10 soft_expiry u64 opt | 11 awg NodeAwgPeer[] opt
NodeAwgPeer | 1 slot_gen u64 req | 2 ipv4 bytes opt | 3 ipv6 bytes opt
Audience | 1 kind u8 req | 2 id bytes req
ClientView | 1 version u8 req | 2 device_id bytes req | 3 bucket bytes req | 4 entries EntryPoint[] req
  | 5 nodes LogicalNode[] req | 6 paths CandidatePath[] opt | 7 edges EdgeEstimate[] opt
  | 8 exit_classes ExitClass[] opt | 9 tactics Tactics req | 10 probe_sink ProbeSink opt
  | 11 authority_list bytes opt
ProbeSink | 1 address bytes opt | 2 port u16 req | 3 paths text[] opt
EntryPoint | 1 ref bytes req | 2 node bytes req | 3 bucket bytes req | 4 address bytes req | 5 port u16 req
  | 6 transport Transport req | 7 not_after u64 opt
LogicalNode | 1 ref bytes req | 2 overlay bytes req | 3 inbounds OverlayInbound[] opt | 4 region text opt
  | 5 caps u64 opt | 6 tags text[] opt | 7 provider bytes opt | 8 standing u8 opt | 9 exit_trust u8 opt
OverlayInbound | 1 ref bytes req | 2 port u16 req | 3 transport Transport req
Transport | 1 protocol text req | 2 params params opt
CandidatePath | 1 id bytes req | 2 entry bytes req | 3 exit bytes req | 4 hops bytes[] opt | 5 token bytes opt
  | 6 estimate Estimate opt | 7 not_after u64 opt
EdgeEstimate | 1 from bytes req | 2 to bytes req | 3 estimate Estimate req
Estimate | 1 rtt_p50_ms u32 req | 2 rtt_p95_ms u32 opt | 3 loss_ppm u32 opt | 4 goodput_kbps u32 opt
  | 5 freeze_ppm u32 opt | 6 not_after u64 req
ExitClass | 1 name text req | 2 exits bytes[] req
Tactics | 1 soft_expiry_ms u64 req | 2 probe ProbeBudget req | 3 switching Switching req
  | 4 classes ClassPolicy[] opt | 5 warm_standby bool opt | 6 first_hop text[] opt | 7 nesting pairs opt
ProbeBudget | 1 handshakes_per_hour u32 req | 2 bytes_per_hour u64 req | 3 parallel_tls_per_sni u32 req
  | 4 stagger_ms u32 req | 5 new_tls_interval_ms u64 req
Switching | 1 upgrade_gain_ppm u32 req | 2 upgrade_hold_ms u64 req | 3 min_path_life_ms u64 req
  | 4 freeze_ms u64 req | 5 max_hops u8 req
ClassPolicy | 1 name text req | 2 pin_ms u64 req | 3 max_rtt_ms u32 opt | 4 needs_udp bool opt | 5 max_hops u8 opt
DeviceCreds | 1 version u8 req | 2 device_id bytes req | 3 creds NodeCred[] req
  | 4 bundle_token bytes opt
NodeCred | 1 target bytes req | 2 secret bytes req | 3 user text opt | 4 addr4 bytes opt | 5 addr6 bytes opt
  | 6 not_after u64 opt
EdgeSnapshot | 1 version u8 req | 2 network_id bytes req | 3 node bytes req | 4 created u64 req
  | 5 edges SnapshotEdge[] req | 23 signatures sigs req
SnapshotEdge | 1 to bytes req | 2 estimate Estimate req | 3 link text opt
ViewFixture | 1 version u8 req | 2 view ClientView req | 3 creds DeviceCreds req
NodeExtOutbound | 1 version u8 req | 2 resource_id bytes req | 3 seat_idx u16 req | 4 lease_epoch u64 req
  | 5 provider bytes req | 6 outbound_tag text req | 7 endpoints ExternalEndpoint[] req | 8 not_after u64 req
  | 9 profile DeviceProfile opt | 10 allowed_users text[] req
ExternalEndpoint | 1 ref bytes req | 2 label text opt | 3 protocol text req | 4 host text req
  | 5 resolved_ips bytes[] opt | 6 port u16 req | 7 transport params opt | 8 creds params req
  | 9 region_hint text opt
DeviceProfile | 1 version u8 req | 2 hwid text req | 3 user_agent text opt | 4 device_os text opt
  | 5 os_version text opt | 6 device_model text opt
"""


def parse_schema(text):
    out, cur = {}, None
    for line in text.strip().splitlines():
        parts = [p.strip() for p in line.split("|")]
        if parts[0]:
            cur = out.setdefault(parts[0], {})
        for p in parts[1:]:
            num, name, typ, req = p.split()
            cur[int(num)] = (name, typ, req == "req")
    return out


SCHEMA = parse_schema(SCHEMA_TEXT)
UMAX = {"u8": 8, "u16": 16, "u32": 32, "u64": 64}


def uint(v):
    return type(v) is int and v >= 0


def is_empty(v):
    return v is False or v == 0 and type(v) is int or v in (b"", "") or (isinstance(v, (list, dict)) and not v)


class Tree:
    """Records found while validating, by schema name."""

    def __init__(self):
        self.recs = []

    def of(self, name):
        return [m for n, m in self.recs if n == name]


def validate_value(typ, v, tree):
    if v is None:
        raise Err("non_canonical_record")
    if typ.endswith("[]"):
        if type(v) is not Arr:
            raise Err("type")
        for x in v:
            validate_value(typ[:-2], x, tree)
    elif typ in UMAX:
        if not uint(v) or v >= 1 << UMAX[typ]:
            raise Err("type")
    elif typ == "bool":
        if type(v) is not bool:
            raise Err("type")
    elif typ in ("bytes", "text"):
        if type(v) is not {"bytes": bytes, "text": str}[typ]:
            raise Err("type")
    elif typ == "params":
        if type(v) is not Map or any(type(k) is not str for k in v):
            raise Err("type")
        for x in v.values():
            if not (type(x) in (str, bytes, bool) or uint(x)):
                raise Err("type")
    elif typ == "sigs":
        if type(v) is not Arr or any(type(p) is not Arr or len(p) != 2 or
                                     any(type(x) is not bytes for x in p) for p in v):
            raise Err("type")
    elif typ == "pairs":
        if type(v) is not Arr or any(type(p) is not Arr or len(p) != 2 or
                                     any(type(x) is not str for x in p) for p in v):
            raise Err("type")
    else:
        validate_record(typ, v, tree)


def validate_record(name, m, tree):
    if type(m) is not Map:
        raise Err("type")
    for k in m:
        if type(k) is not int or k < 0:
            raise Err("record_key")
    tree.recs.append((name, m))
    for num in sorted(SCHEMA[name]):
        _, typ, req = SCHEMA[name][num]
        if num not in m:
            if req:
                raise Err("non_canonical_record")
        elif not req and is_empty(m[num]):
            raise Err("non_canonical_record")
        else:
            validate_value(typ, m[num], tree)


def load(buf, name):
    """§6 step 1a-1e; returns (record, tree)."""
    m = cbor_decode(buf)
    tree = Tree()
    validate_record(name, m, tree)
    static(tree, name)
    return m, tree


def length_ok(b, lo, hi):
    return lo <= len(b) <= hi


def static(tree, top):
    for n in ("NetworkBundle", "ClientView", "ViewFixture", "DeviceCreds"):
        if any(m[1] != 1 for m in tree.of(n)):
            raise Err("bad_version")
    ref_checks = []
    for m in tree.of("NetworkBundle"):
        if len(m[2]) != 32 or len(m[8]) != 32:
            raise Err("bad_length")
    for m in tree.of("Audience"):
        ref_checks.append((m[2], 1, 64))
    for m in tree.of("ClientView"):
        ref_checks += [(m[2], 1, 64), (m[3], 1, 32)]
    for m in tree.of("EntryPoint"):
        ref_checks += [(m[1], 1, 32), (m[2], 1, 32), (m[4], 4, 4) if len(m[4]) < 16 else (m[4], 16, 16)]
    for m in tree.of("LogicalNode"):
        ref_checks += [(m[1], 1, 32), (m[2], 4, 4) if len(m[2]) < 16 else (m[2], 16, 16)]
    for m in tree.of("OverlayInbound"):
        ref_checks.append((m[1], 1, 32))
    for m in tree.of("CandidatePath"):
        ref_checks += [(x, 1, 32) for x in [m[1], m[2], m[3]] + list(m.get(4, []))]
        if 5 in m:
            ref_checks.append((m[5], 1, 64))
    for m in tree.of("EdgeEstimate"):
        ref_checks += [(m[1], 1, 32), (m[2], 1, 32)]
    for m in tree.of("ExitClass"):
        ref_checks += [(x, 1, 32) for x in m[2]]
    for m in tree.of("NodeCred"):
        ref_checks.append((m[1], 1, 32))
        if 4 in m:
            ref_checks.append((m[4], 4, 4))
        if 5 in m:
            ref_checks.append((m[5], 16, 16))
    for m in tree.of("ProbeSink"):
        if 1 in m:
            ref_checks.append((m[1], 4, 4) if len(m[1]) < 16 else (m[1], 16, 16))
    for m in tree.of("DeviceCreds"):
        if 4 in m:
            ref_checks.append((m[4], 24, 24))
    for m in tree.of("NodeSlot"):
        ref_checks.append((m[1], 16, 16))
    for m in tree.of("LogicalNode"):
        if 7 in m:
            ref_checks.append((m[7], 1, 32))
    for m in tree.of("NodeExtCredBox"):
        ref_checks.append((m[1], 16, 16))
    for m in tree.of("NodeAwgPeer"):
        if 2 in m:
            ref_checks.append((m[2], 4, 4))
        if 3 in m:
            ref_checks.append((m[3], 16, 16))
    for b, lo, hi in ref_checks:
        if not length_ok(b, lo, hi):
            raise Err("bad_length")
    for m in tree.of("NetworkBundle"):
        if m[4] == 0 or m[6] <= m[5]:
            raise Err("bad_value")
    for m in tree.of("Audience"):
        if m[1] not in (1, 2):
            raise Err("bad_value")
    for m in tree.of("EntryPoint"):
        if m[5] == 0:
            raise Err("bad_value")
    for m in tree.of("OverlayInbound"):
        if m[2] == 0:
            raise Err("bad_value")
    for m in tree.of("ProbeSink"):
        if m[2] == 0:
            raise Err("bad_value")
        if 3 in m and any(len(p) < 2 or not p.startswith("/") for p in m[3]):
            raise Err("bad_value")
    for m in tree.of("NodeKeyBox"):
        if m[1] >= 1 << 63:
            raise Err("bad_value")
    for n in ("NodeSlots", "NodeSlot", "NodeAwgPeer"):
        for m in tree.of(n):
            if any(type(x) is int and x >= 1 << 63 for x in m.values()):
                raise Err("bad_value")
    for m in tree.of("Estimate"):
        if max(m.get(3, 0), m.get(5, 0)) > 10**6:
            raise Err("bad_value")
    for m in tree.of("Switching") + tree.of("ClassPolicy"):
        if 5 in m and m[5] not in (1, 2, 3, 4):
            raise Err("bad_value")
    for m in tree.of("ExitClass"):
        if len(m[2]) == 0:
            raise Err("bad_value")
    for m in tree.of("LogicalNode"):
        if m.get(8, 1) not in (1, 2) or m.get(9, 0) > 100:
            raise Err("bad_value")
    if top == "NetworkBundle":
        b = tree.of("NetworkBundle")[0]
        present = set(b)
        if b[3][1] == 1 and not ({12, 17} <= present and not (present & {10, 11, 14, 15, 16, 18})):
            raise Err("bad_fields")
        if b[3][1] == 2 and present & {11, 12, 17}:
            raise Err("bad_fields")


# ---- view (§6.1), creds (§6.2), effective (§7) ------------------------------------------

def strictly_up(seq):
    seq = list(seq)
    return all(seq[i] < seq[i + 1] for i in range(len(seq) - 1))


def view_checks(v):
    entries, nodes = v[4], v[5]
    paths, edges, classes, tac = v.get(6, []), v.get(7, []), v.get(8, []), v[9]
    orders = [[x[1] for x in entries], [x[1] for x in nodes], [x[1] for x in paths],
              [(x[1], x[2]) for x in edges], [x[1].encode() for x in classes],
              [x[1].encode() for x in tac.get(4, [])], [x.encode() for x in tac.get(6, [])]]
    orders += [[i[1] for i in n.get(3, [])] for n in nodes]
    orders += [[t.encode() for t in n.get(6, [])] for n in nodes]
    orders += [list(c[2]) for c in classes]
    if 10 in v and 3 in v[10]:
        orders.append([p.encode() for p in v[10][3]])
    for o in orders:
        if not strictly_up(o):
            raise Err("bad_order")
    seen = set()
    for r in [x[1] for x in entries] + [x[1] for x in nodes] + [x[1] for x in paths] + \
            [i[1] for n in nodes for i in n.get(3, [])]:
        if r in seen:
            raise Err("duplicate_ref")
        seen.add(r)
    for e in entries:
        if e[3] != v[3]:
            raise Err("entry_not_in_bucket")
    known = set(x[1] for x in nodes)
    for e in entries:
        if e[2] not in known:
            raise Err("unknown_ref")
    for p in paths:
        for r in [p[2], p[3]] + list(p.get(4, [])):
            if r not in known:
                raise Err("unknown_ref")
    for e in edges:
        if e[1] not in known or e[2] not in known:
            raise Err("unknown_ref")
    for c in classes:
        if not set(c[2]) <= known:
            raise Err("unknown_ref")
    with_entries = set(e[2] for e in entries)
    max_hops = tac[3][5]
    for p in paths:
        has_hops, has_token = 4 in p, 5 in p
        if has_hops and has_token:
            raise Err("bad_path")
        if p[2] not in with_entries:
            raise Err("bad_path")
        if has_hops:
            hops = list(p[4])
            if hops[-1] != p[3] or p[2] in hops or len(hops) != len(set(hops)) or len(hops) + 1 > max_hops:
                raise Err("bad_path")
        elif not has_token and p[3] != p[2]:
            raise Err("bad_path")


def creds_checks(c, v, device_id):
    if c[2] != device_id:
        raise Err("wrong_audience")
    targets = [x[1] for x in c[3]]
    if not strictly_up(targets):
        raise Err("bad_order")
    allowed = set(e[1] for e in v[4])
    for n in v[5]:
        allowed |= set(i[1] for i in n.get(3, []))
    if not set(targets) <= allowed:
        raise Err("unknown_ref")


def live(m, field, now):
    return field not in m or now <= m[field]


def effective_view(v, now, creds=None):
    ents = [e for e in v[4] if live(e, 7, now)]
    entry_nodes = set(e[2] for e in ents)
    paths = [{"id": p[1].hex(), "estimate": 6 in p and live(p[6], 6, now)}
             for p in v.get(6, []) if live(p, 7, now) and p[2] in entry_nodes]
    out = {"entries": [e[1].hex() for e in ents], "paths": paths,
           "edges": [[e[1].hex(), e[2].hex()] for e in v.get(7, []) if live(e[3], 6, now)]}
    if creds is not None:
        out["creds"] = [x[1].hex() for x in creds[3] if live(x, 6, now)]
    return out


# ---- Ed25519 verification (RFC 8032 §5.1.7, ZIP 215), affine coordinates ---------------

FP = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
DCONST = -121665 * pow(121666, FP - 2, FP) % FP


def inv(x):
    return pow(x, FP - 2, FP)


def ed_add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = DCONST * x1 * x2 * y1 * y2 % FP
    return ((x1 * y2 + x2 * y1) * inv(1 + t) % FP, (y1 * y2 + x1 * x2) * inv(1 - t) % FP)


def ed_mul(k, p):
    acc = (0, 1)
    for bit in bin(k)[2:]:
        acc = ed_add(acc, acc)
        if bit == "1":
            acc = ed_add(acc, p)
    return acc


def ed_point(b):
    """ZIP 215 decoding: y may be non-canonical (>= p), x = 0 with sign 1 allowed."""
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    y = (n & ((1 << 255) - 1)) % FP
    xx = (y * y - 1) * inv(DCONST * y * y + 1) % FP
    x = pow(xx, (FP + 3) // 8, FP)
    if (x * x - xx) % FP:
        x = x * pow(2, (FP - 1) // 4, FP) % FP
    if (x * x - xx) % FP:
        return None
    if (x & 1) != (n >> 255):
        x = (FP - x) % FP
    return (x, y)


BASE = ed_point((4 * inv(5) % FP).to_bytes(32, "little"))


@functools.lru_cache(maxsize=None)
def ed_verify(pub, msg, sig):
    if len(sig) != 64:
        return False
    a, r = ed_point(pub), ed_point(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= ORDER:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % ORDER
    lhs = ed_mul(8 * s, BASE)
    rhs = ed_add(ed_mul(8, r), ed_mul(8 * k, a))
    return lhs == rhs


# ---- X25519 (RFC 7748) and XChaCha20-Poly1305 ---------------------------------------------

def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") % (1 << 255) % FP
    a, b, c, d = 1, 0, x1, 1          # (x2, z2), (x3, z3)
    for i in range(254, -1, -1):
        bit = (n >> i) & 1
        if bit:
            a, b, c, d = c, d, a, b
        e, f = (a + b) % FP, (a - b) % FP
        g, h = (c + d) % FP, (c - d) % FP
        ee, ff = e * e % FP, f * f % FP
        da, cb = h * e % FP, g * f % FP
        c, d = (da + cb) ** 2 % FP, x1 * (da - cb) ** 2 % FP
        a, b = ee * ff % FP, (ee - ff) * (ee + 121665 * (ee - ff)) % FP
        if bit:
            a, b, c, d = c, d, a, b
    return (a * inv(b) % FP).to_bytes(32, "little")


def rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def chacha_rounds(st):
    w = list(st)
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = rotl(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = rotl(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = rotl(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = rotl(w[b] ^ w[c], 7)
    return w


def words(b):
    return [int.from_bytes(b[i:i + 4], "little") for i in range(0, len(b), 4)]


SIGMA = words(b"expand 32-byte k")


def chacha_stream(key, nonce12, counter, n):
    out = b""
    while len(out) < n:
        st = SIGMA + words(key) + [counter] + words(nonce12)
        w = chacha_rounds(st)
        out += b"".join(((x + y) & 0xFFFFFFFF).to_bytes(4, "little") for x, y in zip(w, st))
        counter += 1
    return out[:n]


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc, p = 0, (1 << 130) - 5
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16] + b"\x01"
        acc = (acc + int.from_bytes(blk, "little")) * r % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def xchacha_open(key, nonce24, data, aad, err_code="creds_open_failed"):
    w = chacha_rounds(SIGMA + words(key) + words(nonce24[:16]))
    sub = b"".join(x.to_bytes(4, "little") for x in w[0:4] + w[12:16])
    nonce12 = b"\0" * 4 + nonce24[16:]
    ct, tag = data[:-16], data[-16:]
    otk = chacha_stream(sub, nonce12, 0, 32)

    def pad(b):
        return b + b"\0" * (-len(b) % 16)
    mac = poly1305(otk, pad(aad) + pad(ct) + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little"))
    if not hmac.compare_digest(mac, tag):
        raise Err(err_code)
    return bytes(x ^ y for x, y in zip(ct, chacha_stream(sub, nonce12, 1, len(ct))))


def open_sealed(sk, box, purpose, network_id, recipient_id, gen, err_code):
    """ADR-0020 Open for any purpose."""
    if len(sk) != 32 or len(box) < 48:
        raise Err(err_code)
    epk = box[:32]
    shared = x25519(sk, epk)
    if shared == bytes(32):
        raise Err(err_code)
    pk = x25519(sk, (9).to_bytes(32, "little"))
    prk = hmac.new(epk + pk, shared, hashlib.sha256).digest()
    key = hmac.new(prk, b"meshvpn/sealedbox/v2" + b"\x01", hashlib.sha256).digest()
    aad = L("sealedbox/" + purpose) + lpref(network_id) + lpref(recipient_id) + gen.to_bytes(8, "big")
    return xchacha_open(key, bytes(24), box[32:], aad, err_code), aad, pk


def open_device_creds(sk, box, network_id, device_id, seq):
    """ADR-0020 Open with purpose device-creds (README §5.1)."""
    return open_sealed(sk, box, "device-creds", network_id, device_id, seq, "creds_open_failed")


def open_node_key(sk, box, network_id, node_id, gen):
    """ADR-0020 Open with purpose k-node (README §5.2)."""
    return open_sealed(sk, box, "k-node", network_id, node_id, gen, "node_key_open_failed")


def open_node_ext(sk, box, network_id, node_id, seq):
    """ADR-0020 Open with purpose node-ext-creds (README §5.3), generation = bundle seq."""
    return open_sealed(sk, box, "node-ext-creds", network_id, node_id, seq, "node_ext_creds_open_failed")


# ---- NodeExtOutbound (spec/extsub §4.4): CBOR, schema, Version, then value rules in pre-order ----

EXT_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "awg"}
TAG_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
HWID_CHARS = set("0123456789abcdefABCDEF-")


def valid_user_key(s):
    parts = s.split(":")
    if len(parts) != 2:
        return False
    h, ds = parts
    if len(h) != 32 or not set(h) <= set("0123456789abcdef"):
        return False
    if not ds or (len(ds) > 1 and ds[0] == "0") or not set(ds) <= set("0123456789"):
        return False
    return int(ds) < (1 << 63)


def ext_values(name, m):
    if name == "NodeExtOutbound":
        if len(m[2]) != 16 or len(m[5]) != 16:
            raise Err("bad_length")
        if m[3] > 65534 or m[4] >= 1 << 63 or not 1 <= len(m[6]) <= 64 or not set(m[6]) <= TAG_CHARS:
            raise Err("bad_value")
        if any(not valid_user_key(u) for u in m[10]):
            raise Err("bad_value")
        if not strictly_up(e[1] for e in m[7]):
            raise Err("bad_order")
        if not strictly_up(u.encode() for u in m[10]):
            raise Err("bad_order")
    elif name == "ExternalEndpoint":
        if len(m[1]) != 16:
            raise Err("bad_length")
        if m[3] not in EXT_PROTOCOLS or not m[4] or m[6] == 0 or len(m.get(2, "")) > 64:
            raise Err("bad_value")
        if any(len(a) not in (4, 16) for a in m.get(5, [])):
            raise Err("bad_length")
    elif name == "DeviceProfile":
        if not 16 <= len(m[2]) <= 64 or not set(m[2]) <= HWID_CHARS:
            raise Err("bad_value")


def load_ext_outbound(pt):
    """README §6.5 step 3 on the opened plaintext; every failure is bad_node_ext_creds."""
    try:
        m = cbor_decode(pt)
        tree = Tree()
        validate_record("NodeExtOutbound", m, tree)
        if any(r[1] != 1 for n, r in tree.recs if n in ("NodeExtOutbound", "DeviceProfile")):
            raise Err("bad_version")
        for name, r in tree.recs:
            ext_values(name, r)
    except Err:
        raise Err("bad_node_ext_creds")
    return m


# ---- minimal AUM chain (CONTROL_PLANE §3.4-3.5): Genesis, AddKey, RemoveKey, UpdateKey, NoOp ----

def key_id_of(kd):
    return blake256(L("key-id") + kd[1].to_bytes(8, "big") + lpref(kd[2]))


def check_chain(bundle):
    """README §6 step 4. Returns (head hash, active keys {key_id: KeyDef}, path)."""
    if not bundle[7]:
        raise Err("bad_chain", "empty")
    keys, revoked, threshold, prev, path = {}, set(), None, None, []
    for i, raw in enumerate(bundle[7]):
        try:
            a = cbor_decode(raw)
        except Err as e:
            raise Err("bad_chain", e.code)
        if type(a) is not Map or any(type(k) is not int for k in a):
            raise Err("bad_chain", "type")
        h = blake256(without_sigs(raw, a))
        if i == 0 and h != bundle[2]:
            raise Err("bad_chain", "genesis_mismatch")
        if i > 0 and a.get(3) != prev:
            raise Err("bad_chain", "not_linear")
        kind = a.get(2)
        if i == 0 and kind != 1:
            raise Err("bad_chain", "bad_prev")
        if kind not in (1, 2, 3, 4, 8):
            raise SystemExit("read_reference: AUM kind %r is not supported by this reader" % kind)
        if kind == 1:
            if i != 0:
                raise Err("bad_chain", "bad_prev")
            kd = a[4]
            keys = {key_id_of(kd): kd}
            threshold = a[8][2]
        msg = L("aum") + h
        good, broken = set(), False
        for kid, sig in a.get(23, []):
            kd = keys.get(kid)
            if kd is None:
                continue
            if ed_verify(kd[2], msg, sig):
                good.add(kid)
            else:
                broken = True
        weight = sum(keys[k][4] for k in good if "chain:*" in keys[k][5])
        if weight < threshold:
            raise Err("bad_chain", "bad_signature" if broken else "insufficient_weight")
        if kind == 2:
            keys[key_id_of(a[4])] = a[4]
        elif kind == 3:
            if a[5] not in keys:
                raise Err("bad_chain", "already_revoked" if a[5] in revoked else "unknown_key")
            del keys[a[5]]
            revoked.add(a[5])
        elif kind == 4:
            if a[5] not in keys:
                raise Err("bad_chain", "unknown_key")
            updated = Map(keys[a[5]])
            updated[4], updated[5] = a[6][1], a[6][2]
            keys[a[5]] = updated
        prev = h
        path.append(h)
    if prev != bundle[8]:
        raise Err("bad_chain_head")
    return prev, keys, path


# ---- bundle (§6) --------------------------------------------------------------------

def check_bundle(buf, ctx):
    try:
        b, tree = load(buf, "NetworkBundle")
        if b[2] != ctx["pinned"]:
            raise Err("wrong_network")
        if (b[3][1], b[3][2]) != (ctx["kind"], ctx["id"]):
            raise Err("wrong_audience")
        head, keys, path = check_chain(b)
        bh = blake256(without_sigs(buf, b))
        msg = L("bundle") + bh
        issuer, failed = None, False
        for kid, sig in b[23]:
            if kid not in keys or "bundle:issue" not in keys[kid][5]:
                continue
            if not ed_verify(keys[kid][2], msg, sig):
                failed = True
            elif issuer is None:
                issuer = kid
        if issuer is None:
            raise Err("bad_signature" if failed else "unauthorized_issuer")
        if ctx["now"] > b[6]:
            raise Err("expired")
        op_hashes = []
        for raw in b.get(9, []):
            try:
                op = cbor_decode(raw)
            except Err:
                raise Err("bad_op")
            if type(op) is not Map or any(type(k) is not int or k < 0 for k in op):
                raise Err("bad_op")
            op_hashes.append(blake256(without_sigs(raw, op)))
        if not strictly_up(op_hashes):
            raise Err("ops_order")
        for raw in b.get(10, []):
            try:
                sn, _ = load(raw, "EdgeSnapshot")
            except Err:
                raise Err("bad_snapshot")
            if sn[1] != 1 or sn[2] != b[2]:
                raise Err("bad_snapshot")
        out_creds = None
        out_node_keys = None
        if b[3][1] == 1:
            # §6.1: open the sealed view (generation = Seq), then its decode, audience and view checks.
            view_pt = open_sealed(ctx["sk"], b[17], "device-view", b[2], b[3][2], b[4], "view_open_failed")[0]
            try:
                v, _ = load(view_pt, "ClientView")
            except Err:
                raise Err("bad_view")
            if v[2] != b[3][2]:
                raise Err("wrong_audience")
            view_checks(v)
            pt, _, _ = open_device_creds(ctx["sk"], b[12], b[2], b[3][2], b[4])
            try:
                creds, _ = load(pt, "DeviceCreds")
            except Err:
                raise Err("bad_creds")
            creds_checks(creds, v, b[3][2])
            out_creds = (pt, creds, view_pt)
        elif b[3][1] == 2 and 14 in b:
            if not strictly_up([nk[1] for nk in b[14]]):
                raise Err("bad_order")
            out_node_keys = []
            for nk in b[14]:
                kpt, _, _ = open_node_key(ctx["node_sk"], nk[2], b[2], b[3][2], nk[1])
                if len(kpt) != 32:
                    raise Err("bad_node_key")
                out_node_keys.append({"generation": nk[1], "key": kpt.hex()})
        if b[3][1] == 2 and 15 in b:
            ns = b[15]
            if not strictly_up([(x[1], x[2]) for x in ns[4]]):
                raise Err("bad_order")
            if any(not strictly_up([p[1] for p in x.get(11, [])]) for x in ns[4]):
                raise Err("bad_order")
            for x in ns[4]:
                for p in x.get(11, []):
                    if not (x[6] - 1 <= p[1] <= x[6]) or not ({2, 3} & set(p)):
                        raise Err("bad_node_slots")
            if 14 in b and ns[1] != max(nk[1] for nk in b[14]):
                raise Err("bad_node_slots")
        out_ext = None
        if b[3][1] == 2 and 16 in b:
            if not strictly_up((x[1], x[2]) for x in b[16]):
                raise Err("bad_order")
            out_ext = []
            for x in b[16]:
                xpt, _, _ = open_node_ext(ctx["node_sk"], x[3], b[2], b[3][2], b[4])
                o = load_ext_outbound(xpt)
                if o[2] != x[1] or o[3] != x[2]:
                    raise Err("bad_node_ext_creds")
                attach(o, xpt)
                out_ext.append({"resource_id": x[1].hex(), "seat_idx": x[2], "plaintext": xpt.hex(),
                                "outbound": named("NodeExtOutbound", o)})
        result = "ok"
        loc = ctx.get("local")
        if loc is not None:
            if loc["chain"][-1] not in path:
                raise Err("stale_chain" if head in loc["chain"] else "chain_diverged")
            if b[4] < loc["seq"]:
                raise Err("rollback")
            if b[4] == loc["seq"]:
                if bh != loc["bundle_hash"]:
                    raise Err("seq_conflict")
                result = "duplicate"
    except Err as e:
        r = {"error": e.code}
        if e.detail is not None:
            r["chain_error"] = e.detail
        return r
    r = {"result": result, "bundle_hash": bh.hex(), "chain_head": head.hex(), "issuer": issuer.hex()}
    if out_creds:
        r["view"] = out_creds[2].hex()
        r["creds"] = out_creds[0].hex()
        r["effective"] = effective_view(load(out_creds[2], "ClientView")[0], ctx["now"], out_creds[1])
    if out_node_keys is not None:
        r["node_keys"] = out_node_keys
    if out_ext is not None:
        r["node_ext_creds"] = out_ext
    return r


# ---- suites ---------------------------------------------------------------------------

def hx(s):
    return bytes.fromhex(s)


def named(name, m):
    """Named JSON form of a record, as in expect.decoded."""
    out, unknown = {}, {}
    for k in sorted(m):
        if k not in SCHEMA[name]:
            s, e = m.span[k]
            klen = len(cbor_key(k))
            unknown[str(k)] = m.buf[s + klen:e].hex()
            continue
        fname, typ, _ = SCHEMA[name][k]
        out[fname] = named_value(typ, m[k], m.buf)
    if unknown:
        out["unknown"] = unknown
    return out


def cbor_key(k):
    return bytes([k]) if k < 24 else bytes([0x18, k])


def attach(v, buf):
    if type(v) is Map:
        v.buf = buf
        for x in v.values():
            attach(x, buf)
    elif type(v) is Arr:
        for x in v:
            attach(x, buf)


def named_value(typ, v, buf):
    if typ.endswith("[]"):
        return [named_value(typ[:-2], x, buf) for x in v]
    if typ in SCHEMA:
        return named(typ, v)
    if typ == "sigs":
        return [{"key_id": a.hex(), "signature": s.hex()} for a, s in v]
    if typ == "params":
        return {k: (x.hex() if type(x) is bytes else x) for k, x in sorted(v.items())}
    if typ == "pairs":
        return [list(p) for p in v]
    return v.hex() if type(v) is bytes else v


def run_encoding(c):
    i = c["input"]
    if i["record"] == "sealedbox":
        pt, aad, pk = open_device_creds(hx(i["device_sk"]), hx(i["box"]), hx(i["network_id"]),
                                        hx(i["device_id"]), i["seq"])
        return {"aad": aad.hex(), "device_pk": pk.hex(), "plaintext": pt.hex()}
    if i["record"] == "k-node-box":
        pt, aad, pk = open_node_key(hx(i["node_sk"]), hx(i["box"]), hx(i["network_id"]),
                                    hx(i["node_id"]), i["generation"])
        return {"aad": aad.hex(), "node_pk": pk.hex(), "plaintext": pt.hex()}
    if i["record"] == "node-ext-creds-box":
        pt, aad, pk = open_node_ext(hx(i["node_sk"]), hx(i["box"]), hx(i["network_id"]),
                                    hx(i["node_id"]), i["seq"])
        return {"aad": aad.hex(), "node_pk": pk.hex(), "plaintext": pt.hex()}
    buf = hx(i["cbor"])
    try:
        m, _ = load(buf, i["record"])
    except Err as e:
        return {"error": e.code}
    attach(m, buf)
    out = {"decoded": named(i["record"], m)}
    if 23 in SCHEMA[i["record"]]:
        unsigned = without_sigs(buf, m)
        h = blake256(unsigned)
        lbl = {"NetworkBundle": "bundle", "EdgeSnapshot": "edge-snapshot"}[i["record"]]
        out.update(unsigned=unsigned.hex(), hash=h.hex(), sig_msg=(L(lbl) + h).hex())
    return out


def run_verify(c):
    i = c["input"]
    ctx = {"pinned": hx(i["pinned_network_id"]), "kind": i["audience_kind"], "id": hx(i["audience_id"]),
           "now": i["now"], "sk": hx(i.get("device_sk", "")), "node_sk": hx(i.get("node_sk", ""))}
    if "local" in i:
        ctx["local"] = {"seq": i["local"]["seq"], "bundle_hash": hx(i["local"]["bundle_hash"]),
                        "chain": [hx(x) for x in i["local"]["chain"]]}
    return check_bundle(hx(i["bundle"]), ctx)


def run_authority_list(c):
    got = run_verify(c)
    if "error" in got:
        return got
    out = {"result": got["result"], "bundle_hash": got["bundle_hash"]}
    buf = hx(c["input"]["bundle"])
    carried = load(buf, "NetworkBundle")[0]
    if c["input"]["audience_kind"] == 1:
        carried = load(hx(got["view"]), "ClientView")[0]
        field = 11
    else:
        field = 18
    if field in carried:
        out["authority_list"] = carried[field].hex()
    return out


def run_clientview(c):
    i = c["input"]
    try:
        m, _ = load(hx(i["cbor"]), i["record"])
        fixture = i["record"] == "ViewFixture"
        v = m[2] if fixture else m
        if v[2] != hx(i["device_id"]):
            raise Err("wrong_audience")
        view_checks(v)
        if fixture:
            creds_checks(m[3], v, hx(i["device_id"]))
        return {"result": "ok", "effective": effective_view(v, i["now"], m[3] if fixture else None)}
    except Err as e:
        return {"error": e.code}


def run_project(c):
    """Checks README §9 properties of expect.view against the model; returns problems."""
    i, e = c["input"], c["expect"]
    model, bucket, variant = i["model"], hx(i["bucket"]), i["variant"]
    raw = hx(e["view"])
    problems = []
    try:
        v, _ = load(raw, "ClientView")
        if v[2] != hx(i["device_id"]) or v[3] != bucket:
            problems.append("device or bucket")
        view_checks(v)
    except Err as err:
        return ["view invalid: " + err.code]
    want = sorted((hx(p["ref"]), hx(n["ref"]), hx(p["address"]), p["port"], p["protocol"])
                  for n in model["nodes"] for p in n["public"] if p["bucket"] == i["bucket"])
    got = sorted((x[1], x[2], x[4], x[5], x[6][1]) for x in v[4])
    if want != got:
        problems.append("entries are not exactly the bucket's endpoints")
    forbidden = set(hx(p["address"]) for n in model["nodes"] for p in n["public"] if p["bucket"] != i["bucket"])
    forbidden |= set(ed["link"].encode() for ed in model["edges"])
    if forbidden != set(hx(x) for x in e["must_not_contain"]):
        problems.append("must_not_contain differs from the reader's leak list")
    for x in sorted(forbidden):
        if x in raw:
            problems.append("view contains forbidden bytes " + x.hex())
    entry_nodes = set(x[2] for x in v[4])
    other_entries = set(hx(n["ref"]) for n in model["nodes"]
                        if any(p["bucket"] is not None for p in n["public"])) - entry_nodes
    if any(x[1] in other_entries for x in v.get(7, [])):
        problems.append("edge from an entry of another bucket")
    if variant == "paths":
        if v.get(7) or any(4 in p for p in v.get(6, [])):
            problems.append("paths variant carries graph data")
        if any(5 not in p and p[2] != p[3] for p in v.get(6, [])):
            problems.append("multi-hop path without token")
        exits = set(p[3] for p in v.get(6, []))
        if set(x[1] for x in v[5]) != entry_nodes | exits:
            problems.append("paths variant: nodes != entries + exits")
    else:
        if any(5 in p for p in v.get(6, [])):
            problems.append("logical variant carries tokens")
        if set(x[1] for x in v[5]) != set(hx(n["ref"]) for n in model["nodes"]):
            problems.append("logical variant: nodes != all model nodes")
    if [x[1].hex() for x in v[4]] != e["entries"] or [x[1].hex() for x in v[5]] != e["nodes"]:
        problems.append("expect.entries / expect.nodes")
    if "probe_sink" in model:
        attach(v, raw)
        if 10 not in v or named("ProbeSink", v[10]) != model["probe_sink"]:
            problems.append("probe_sink not propagated")
    elif 10 in v:
        problems.append("unexpected probe_sink")
    return problems


# ---- gateway logical exits (README §4.2.3) -------------------------------------------------

def cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | ai]) + n.to_bytes(width, "big")
    raise ValueError(n)


def cbor_encode(v):
    """Canonical CBOR (RFC 8949 §4.2.1) of uint / bytes / text / list / dict."""
    if type(v) is int:
        return cbor_head(0, v)
    if type(v) is bytes:
        return cbor_head(2, len(v)) + v
    if type(v) is str:
        b = v.encode()
        return cbor_head(3, len(b)) + b
    if type(v) is list:
        return cbor_head(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    items = sorted((cbor_encode(k), cbor_encode(x)) for k, x in v.items())
    return cbor_head(5, len(items)) + b"".join(k + x for k, x in items)


def seat_derive(resource_id, seat_idx):
    def h(name):
        return blake256(L(name) + lpref(resource_id) + seat_idx.to_bytes(8, "big"))
    return {"ext_ref": h("ext-exit")[:16], "ext_inbound": h("ext-exit-in")[:16],
            "ext_path": h("ext-exit-path")[:16], "ext_addr": bytes([0xFD]) + h("ext-exit-addr")[:15]}


def run_gateway(c):
    i = c["input"]
    d = seat_derive(hx(i["resource_id"]), i["seat_idx"])
    if i["kind"] == "derive":
        out = {k: v.hex() for k, v in d.items()}
        out["ext_port"] = 1080
        out["outbound_tag"] = "ext-" + d["ext_ref"].hex()
        return out
    node = {1: d["ext_ref"], 2: d["ext_addr"], 3: [{1: d["ext_inbound"], 2: 1080, 3: {1: "socks"}}],
            5: 0b101, 7: hx(i["provider_domain_id"])}       # caps: exit (bit 2) | UDP (bit 0)
    if i["standing"] == 2:
        node[8] = 2
    if i.get("exit_trust"):
        node[9] = i["exit_trust"]
    path = {1: d["ext_path"], 2: hx(i["gateway_ref"]), 3: d["ext_ref"], 4: [d["ext_ref"]]}
    out = {"logical_node": cbor_encode(node).hex(), "candidate_path": cbor_encode(path).hex()}
    for rec, key in (("LogicalNode", "logical_node"), ("CandidatePath", "candidate_path")):
        try:
            load(hx(out[key]), rec)
        except Err as e:
            out[key] = "invalid: " + e.code
    return out


def self_test():
    pub = hx("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig = hx("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
             "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    assert ed_verify(pub, b"\x72", sig) and not ed_verify(pub, b"\x73", sig)       # RFC 8032 §7.1 test 2
    assert x25519(hx("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                  hx("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")) == \
        hx("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")    # RFC 7748 §5.2
    blk = chacha_stream(bytes(range(32)), hx("000000090000004a00000000"), 1, 16)
    assert blk == hx("10f1e7e4d13b5915500fdd1fa32071c4")                         # RFC 8439 §2.3.2
    assert poly1305(hx("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
                    b"Cryptographic Forum Research Group") == hx("a8061dc1305136c6c22b8baf0c0127a9")  # §2.5.2


def run_project_errors(c):
    inp = c["input"]
    kind = inp["kind"]
    variant, bucket, model = inp["variant"], hx(inp["bucket"]), inp["model"]
    if kind == "reject":
        if variant not in ("logical", "paths"):
            return {"error": "unknown_variant"}
        if len(bucket) == 0:
            return {"error": "empty_bucket"}
        ps = model.get("probe_sink")
        if ps and ps.get("address"):
            addr = ps["address"]
            for n in model["nodes"]:
                for p in n["public"]:
                    if p["bucket"] != inp["bucket"] and p["address"] == addr:
                        return {"error": "probe_sink_leak"}
        return {"error": "unexpected_ok"}
    if kind == "gateway_isolation":
        entries = {hx(n["ref"]) for n in model["nodes"] if any(p["bucket"] == inp["bucket"] for p in n["public"])}
        kept_nodes = {hx(n["ref"]) for n in model["nodes"] if not n.get("via") or hx(n["via"]) in entries}
        kept_paths = {hx(p["id"]) for p in model["paths"] if hx(p["entry"]) in entries}
        gw_nodes = [hx(n["ref"]) for n in model["nodes"] if n.get("via")]
        gw_paths = [hx(p["id"]) for p in model["paths"] if hx(p["exit"]) in gw_nodes]
        has_node = any(r in kept_nodes for r in gw_nodes)
        has_path = any(p in kept_paths for p in gw_paths)
        out = {"contains_node": has_node, "contains_path": has_path}
        if has_node:
            out["node_ref"] = gw_nodes[0].hex()
            out["path_id"] = gw_paths[0].hex()
        out["must_not_contain"] = c["expect"]["must_not_contain"]
        return out
    return {"error": "unknown_kind"}


def main():
    if sys.argv[1:]:
        sys.exit("usage: read_reference.py")
    self_test()
    runners = {"bundle/encoding": run_encoding, "bundle/verify": run_verify,
               "bundle/clientview": run_clientview, "bundle/gateway": run_gateway,
               "bundle/project_errors": run_project_errors, "bundle/authority_list": run_authority_list}
    bad = total = 0
    for fn in ("encoding.json", "verify.json", "clientview.json", "project.json", "gateway.json", "project_errors.json",
               "authority_list.json"):
        with open(os.path.join(HERE, fn), encoding="utf-8") as f:
            suite = json.load(f)
        for c in suite["cases"]:
            total += 1
            if suite["suite"] == "bundle/project":
                problems = run_project(c)
            else:
                got = runners[suite["suite"]](c)
                problems = [] if got == c["expect"] else ["got %s" % json.dumps(got)[:400]]
            if problems:
                bad += 1
                print("bundle/read_reference: %s/%s: %s" % (suite["suite"], c["name"], "; ".join(problems)))
    print("bundle/read_reference: %d cases, %d mismatches" % (total, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

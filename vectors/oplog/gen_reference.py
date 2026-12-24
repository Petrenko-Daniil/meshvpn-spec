#!/usr/bin/env python3
"""Reference generator for the config log Op record and merge (spec/oplog/README.md, v0-draft).

Writes (next to this script):
- encoding.json  ops -> unsigned / signed canonical bytes, op_hash, sig_msg; decode errors
- validate.json  chain + ops + now -> status of every op copy (README §6), State, state_digest
- merge.json     LWW, Tombstone, monotonic Revoke, permutations and duplicates -> one digest

Independent of any Go implementation (AGENTS.md section 4): Python standard library only.
Canonical CBOR, Ed25519 (ZIP 215) and the AUM chain model are reused from the chain generator,
which self-tests them on RFC 8032 vectors. read_reference.py re-verifies every case from the bytes
with separately written code.

Deterministic: fixed public seeds, fixed times, no randomness, no clock.

Usage: python3 -I gen_reference.py           # rewrite the JSON files
       python3 -I gen_reference.py --check   # exit 1 if a file differs
"""

import base64
import importlib.util
import itertools
import json
import os
import re
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/oplog/gen_reference.py"
SPEC = "spec/oplog/README.md; CONTROL_PLANE §4.3-4.7; ADR-0016, ADR-0018, ADR-0021, ADR-0027, ADR-0030"
SPEC_RES = "spec/oplog/README.md §5, §5.2-§5.4, §6; ADR-0032, ADR-0033"


def _load(name, rel):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, os.path.join(OUT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CH = _load("oplog_chain_ref", "../chain/gen_reference.py")
enc, dec, blake, label, sign, verify = CH.enc, CH.dec, CH.blake, CH.label, CH.sign, CH.verify

PUT, TOMB, SETADD, SETREM, REVOKE = 1, 2, 3, 4, 5
NETWORK, NODE, PROFILE, USER, DEVICE, AWGL = 1, 2, 3, 4, 5, 6
RES, SEAT, GROUP, POLICY, POOL = 7, 8, 9, 10, 11
AUTHLIST = 12
DELTA = 300_000
U63_MAX = (1 << 63) - 1

SCOPES = {
    (NETWORK, PUT): "network:write",
    (AUTHLIST, PUT): "network:write",
    (NODE, PUT): "nodes:write", (NODE, TOMB): "nodes:write", (NODE, REVOKE): "nodes:revoke",
    (PROFILE, PUT): "nodes:write", (PROFILE, TOMB): "nodes:write",
    (USER, PUT): "users:write", (USER, TOMB): "users:write",
    (DEVICE, PUT): "users:write", (DEVICE, TOMB): "users:write", (DEVICE, REVOKE): "users:write",
    # (USER, PUT) and (DEVICE, PUT) may also be authorized by the narrower "users:create" scope
    # (README SS5.2, SS6 steps 3, 8c); see CREATE_SCOPE and Log.created below.
    (AWGL, PUT): "awg:lease", (AWGL, TOMB): "awg:lease",
    (RES, PUT): "res:write", (RES, TOMB): "res:write", (RES, REVOKE): "res:write",
    (SEAT, PUT): "res:lease", (SEAT, TOMB): "res:lease",
    (GROUP, PUT): "users:write", (GROUP, TOMB): "users:write",
    (POLICY, PUT): "res:policy", (POLICY, TOMB): "res:policy",
    (POOL, PUT): "res:policy", (POOL, TOMB): "res:policy",
}


class Fail(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ---- hash, signature ------------------------------------------------------------------

def unsigned(op):
    return enc({k: v for k, v in op.items() if k != 23})


def op_hash(op):
    return blake(unsigned(op))


def sig_msg(h):
    return label("op") + h


# ---- decode (README §2) -----------------------------------------------------------------

def is_uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**64


def empty(v):
    return v in (0, b"", "", [], {}) and not isinstance(v, bool) or v is False


# record name -> {field: (type, required)}; types: uint, bytes, rec:<name>, any, bytes_list, sigs, fields
SCHEMA = {
    "Op": {1: ("uint", True), 2: ("bytes", True), 3: ("rec:SignerID", True), 4: ("uint", True),
           5: ("bytes", False), 6: ("bytes", True), 7: ("uint", True), 8: ("any", False),
           9: ("rec:OpBody", True), 10: ("bytes_list", False), 23: ("sigs", True)},
    "SignerID": {1: ("bytes", True), 2: ("uint", True)},
    "OpBody": {1: ("rec:EntityRef", True), 2: ("uint", True), 3: ("fields", False)},
    "EntityRef": {1: ("uint", True), 2: ("bytes", True)},
}


def check_type(t, v):
    if v is None:
        raise Fail("type")
    if t == "uint" and not is_uint(v) or t == "bytes" and not isinstance(v, bytes):
        raise Fail("type")
    if t.startswith("rec:"):
        check_record(t[4:], v)
    if t == "bytes_list" and not (isinstance(v, list) and all(isinstance(x, bytes) for x in v)):
        raise Fail("type")
    if t == "sigs" and not (isinstance(v, list) and all(
            isinstance(p, list) and len(p) == 2 and all(isinstance(x, bytes) for x in p) for p in v)):
        raise Fail("type")
    if t == "fields" and not (isinstance(v, dict) and all(is_uint(k) for k in v)):
        raise Fail("type")


def check_record(name, m):
    if not isinstance(m, dict) or not all(is_uint(k) for k in m):
        raise Fail("type")
    for f, (t, req) in SCHEMA[name].items():
        if f not in m:
            if req:
                raise Fail("missing_field")
            continue
        check_type(t, m[f])
        if not req and t != "any" and empty(m[f]):
            raise Fail("non_canonical_record")


def decode(raw):
    """README §2 decode checks; raises Fail. Inputs of the vectors are always canonical CBOR."""
    op = dec(raw)
    check_record("Op", op)
    if op[1] != 1:
        raise Fail("bad_version")
    lens = [op[2], op[6], op[3][1]] + ([op[5]] if 5 in op else []) + op.get(10, []) + [p[0] for p in op[23]]
    if any(len(b) != 32 for b in lens) or any(len(p[1]) != 64 for p in op[23]) \
            or not 1 <= len(op[9][1][2]) <= 32:
        raise Fail("bad_length")
    if op[4] < 1 or op[9][2] < 1 or op[9][1][1] < 1 or (5 in op) != (op[4] > 1) or not op[23]:
        raise Fail("bad_value")
    for seq in (op.get(10, []), [p[0] for p in op[23]]):
        if any(a >= b for a, b in zip(seq, seq[1:])):
            raise Fail("bad_order")
    return op


# ---- body checks (README §5, §6 step 7) ---------------------------------------------------

def sorted_strict(xs):
    return all(a < b for a, b in zip(xs, xs[1:]))


def text_list(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v) and sorted_strict(
        [x.encode() for x in v])


def is_u63(v):
    return is_uint(v) and v <= U63_MAX


def b4(v):
    return isinstance(v, bytes) and len(v) == 4


def b16(v):
    return isinstance(v, bytes) and len(v) == 16


def b32(v):
    return isinstance(v, bytes) and len(v) == 32


def ref(v):
    return isinstance(v, bytes) and 1 <= len(v) <= 32


def lease_id(node_id, uid_n, slot, slot_gen):
    return blake(label("awg-lease") + CH.lp(node_id) + CH.lp(uid_n) + CH.u64(slot) + CH.u64(slot_gen))


def endpoint(v):
    if not isinstance(v, dict) or not all(is_uint(k) for k in v):
        return False
    for f in (1, 2, 3, 4):
        if f not in v:
            return False
    if 5 in v and not ref(v[5]):
        return False
    return ref(v[1]) and isinstance(v[2], bytes) and len(v[2]) in (4, 16) and is_uint(v[3]) \
        and 1 <= v[3] <= 65535 and ref(v[4])


def scalar(v):
    return isinstance(v, (str, bytes, bool)) or is_uint(v)


def scalar_map(v):
    return isinstance(v, dict) and all(isinstance(k, str) and scalar(x) for k, x in v.items())


def reality_pub(v):
    if not isinstance(v, dict) or not all(is_uint(k) for k in v) or 1 not in v or not b32(v[1]):
        return False
    if 2 in v:
        sids = v[2]
        if not (isinstance(sids, list) and sids and all(isinstance(x, bytes) and 1 <= len(x) <= 8 for x in sids)
                and sorted_strict(sids)):
            return False
    return True


def hysteria2_pub(v):
    if not isinstance(v, dict) or not all(is_uint(k) for k in v) or 1 not in v or not b32(v[1]):
        return False
    if 2 in v and not (isinstance(v[2], bytes) and 1 <= len(v[2]) <= 256):
        return False
    return True


def awg_pub(v):
    if not isinstance(v, dict) or not all(is_uint(k) for k in v) or 1 not in v or not b32(v[1]):
        return False
    if 2 in v and not (isinstance(v[2], str) and v[2] != ""):
        return False
    if 3 in v and not (isinstance(v[3], str) and v[3] != ""):
        return False
    if 4 in v and not (scalar_map(v[4]) and len(v[4]) > 0):
        return False
    return True


def uint_in(lo, hi):
    return lambda v: is_uint(v) and lo <= v <= hi


U32 = uint_in(0, (1 << 32) - 1)
PPM = uint_in(0, 1_000_000)
TAG_RE = re.compile(r"[a-z0-9._:-]{1,64}")
PROVIDER_RE = re.compile(r"[a-z0-9._-]{1,64}")
COHORT_RE = re.compile(r"[A-Z]{2}(/AS[1-9][0-9]{0,9})?")


def is_bool(v):
    return isinstance(v, bool)


def text_len(lo, hi):
    return lambda v: isinstance(v, str) and lo <= len(v.encode()) <= hi


def is_tag(v):
    return isinstance(v, str) and TAG_RE.fullmatch(v) is not None


def tag_list(v):
    return isinstance(v, list) and all(is_tag(x) for x in v) and sorted_strict([x.encode() for x in v])


def bytes_list(lo, hi):
    return lambda v: isinstance(v, list) and all(isinstance(x, bytes) and lo <= len(x) <= hi for x in v) \
        and sorted_strict(v)


def uint_list(v):
    return isinstance(v, list) and all(is_u63(x) for x in v) and sorted_strict(v)


def sealed(v):
    return isinstance(v, bytes) and len(v) >= 40


def record(checks, extra=None):
    """A §5.3 record: uint keys, known keys checked, unknown keys ignored, then a cross-field rule."""
    def f(v):
        if not isinstance(v, dict) or not all(is_uint(k) for k in v):
            return False
        if not all(k not in checks or checks[k](x) for k, x in v.items()):
            return False
        return extra is None or extra(v)
    return f


SELECTOR = record({1: bytes_list(1, 32), 2: bytes_list(16, 16), 3: bytes_list(1, 32), 4: bytes_list(16, 16),
                   5: tag_list, 6: uint_in(1, 3)})
RES_SELECTOR = record({1: bytes_list(16, 16), 2: tag_list, 3: uint_list})
PERIOD = record({1: is_u63, 2: uint_in(1, 3), 3: uint_in(1, 366)},
                lambda v: 1 in v and 2 in v and (3 in v) == (v[2] in (2, 3)))
LEND = record({1: is_bool, 2: SELECTOR, 3: is_bool, 4: U32, 5: is_u63, 6: uint_in(1, 2), 7: U32},
              lambda v: (7 in v) == (v.get(6, 1) == 2))
TIER = record({1: U32, 2: U32, 3: U32, 4: U32, 5: is_u63})
MONITOR = record({1: uint_in(1, 2), 2: TIER, 3: TIER, 4: TIER})
PACING_DEFAULTS = {1: 700_000, 2: 750_000, 3: 850_000, 4: 950_000}
PACING = record({1: PPM, 2: PPM, 3: PPM, 4: PPM, 5: uint_in(1, 2), 6: PPM, 7: uint_in(1, (1 << 32) - 1),
                 8: uint_in(1, (1 << 32) - 1)},
                lambda v: [v.get(k, d) for k, d in sorted(PACING_DEFAULTS.items())]
                == sorted(v.get(k, d) for k, d in PACING_DEFAULTS.items()))
LOAN = record({1: is_bool, 2: U32, 3: U32, 4: U32, 5: U32, 6: U32})


def classes(v):
    return isinstance(v, list) and all(isinstance(x, str) and x for x in v) and sorted_strict([x.encode() for x in v])


def shrink_order(v):
    return isinstance(v, list) and all(is_uint(x) and 1 <= x <= 255 for x in v) and len(set(v)) == len(v)


RESOURCE_FIELDS = {
    1: text_len(1, 64), 2: lambda v: isinstance(v, str) and PROVIDER_RE.fullmatch(v) is not None,
    3: uint_in(1, 2), 4: uint_in(1, 2), 5: sealed, 6: is_u63, 7: is_u63, 8: uint_in(1, 2), 9: uint_in(1, 3),
    10: uint_in(1, 65535), 11: b16, 12: uint_in(0, 65535), 13: b32, 14: b16, 15: uint_in(1, 3), 16: PERIOD,
    17: is_u63, 18: is_u63, 19: uint_in(1, 3), 20: lambda v: isinstance(v, str) and COHORT_RE.fullmatch(v) is not None,
    21: uint_in(1, 3), 22: is_u63, 23: is_u63, 24: b32, 25: b32, 26: uint_in(900, 86400), 27: is_bool,
    28: uint_in(1, 3), 29: tag_list, 30: MONITOR, 31: PACING, 32: LOAN, 33: uint_in(0, 100),
    34: uint_in(0, 65535), 35: uint_in(1, U63_MAX)}
SEAT_FIELDS = {1: b16, 2: uint_in(0, 65534), 3: is_u63, 4: uint_in(1, 2), 5: ref, 6: is_u63, 7: uint_in(1, 4),
               8: is_u63, 9: sealed, 10: is_u63, 11: b16, 12: is_u63, 13: is_u63, 14: is_u63}
GROUP_FIELDS = {1: text_len(1, 64), 2: uint_in(1, 2), 3: uint_in(0, 65535), 4: tag_list}
POLICY_FIELDS = {1: text_len(1, 64), 2: RES_SELECTOR, 3: SELECTOR, 4: uint_in(1, 3), 5: uint_in(1, 2),
                 6: uint_in(0, 65535), 7: uint_in(1, 65535), 8: classes, 9: shrink_order, 10: LEND, 11: is_u63,
                 12: b32, 13: b16}
POOL_FIELDS = {1: text_len(1, 64), 2: RES_SELECTOR, 3: uint_in(1, 2), 4: b16, 5: SELECTOR, 6: PPM, 7: PPM,
               8: uint_in(1, 65535), 9: uint_in(1, 3), 10: is_u63, 11: uint_in(1, 2), 12: b32, 13: b16}


def creator_id(lbl, creator_key, nonce):
    return blake(label(lbl) + CH.lp(creator_key) + CH.lp(nonce))[:16]


def seat_lease_id(resource, seat_idx, epoch):
    return blake(label("seat-lease") + CH.lp(resource) + CH.u64(seat_idx) + CH.u64(epoch))


CREATOR = {RES: ("resource-id", 13, 14), POLICY: ("policy-id", 12, 13), POOL: ("pool-id", 12, 13),
           USER: ("user-id", 7, 8), DEVICE: ("device-id", 9, 10)}
CREATE_SCOPE_ACTIONS = {(USER, PUT), (DEVICE, PUT)}


FIELD_CHECKS = {
    NETWORK: {1: lambda v: isinstance(v, str), 2: lambda v: isinstance(v, str)},
    NODE: {1: b32, 2: b32,
           3: lambda v: text_list(v) and all(v),
           4: lambda v: isinstance(v, bytes) and len(v) in (4, 16),
           5: lambda v: isinstance(v, list) and all(endpoint(e) for e in v)
           and sorted_strict([e[1] for e in v]),
           6: lambda v: isinstance(v, str), 7: text_list,
           8: reality_pub, 9: hysteria2_pub, 10: awg_pub},
    PROFILE: {1: lambda v: isinstance(v, str) and v != "",
              2: scalar_map},
    USER: {1: lambda v: isinstance(v, str), 2: lambda v: v in (1, 2) and is_uint(v), 3: is_u63, 4: is_u63},
    DEVICE: {1: ref, 2: b32, 3: lambda v: is_uint(v) and v in (1, 2, 3, 4), 4: lambda v: isinstance(v, str),
             5: is_u63, 6: is_u63, 7: lambda v: isinstance(v, bool), 8: is_u63},
    AWGL: {1: b32, 2: b16, 3: is_u63, 4: is_u63, 5: b4},
    RES: RESOURCE_FIELDS, SEAT: SEAT_FIELDS, GROUP: GROUP_FIELDS, POLICY: POLICY_FIELDS, POOL: POOL_FIELDS,
}
FIELD_CHECKS[AUTHLIST] = {1: lambda v: authority_entries(v)}
FIELD_CHECKS[USER].update({5: bytes_list(16, 16), 6: tag_list, 7: b32, 8: b16})
FIELD_CHECKS[DEVICE].update({9: b32, 10: b16})
FIELD_CHECKS[NODE].update({11: bytes_list(16, 16), 12: uint_in(0, 100)})


def combos_ok(etype, f):
    """§6 step 7d: field combinations inside one op."""
    if etype == USER and 4 in f and 3 not in f or etype == DEVICE and 8 in f and 6 not in f:
        return False
    if etype == USER and (7 in f) != (8 in f) or etype == DEVICE and (9 in f) != (10 in f):
        return False
    if etype == RES:
        if 12 in f and 11 not in f or (13 in f) != (14 in f):
            return False
        if 10 in f and f.get(9) == 3 or 26 in f and f.get(4) == 2:
            return False
    if etype == SEAT:
        if (4 in f) != (5 in f) or 4 in f and not {1, 2, 3, 7} <= set(f):
            return False
        if (6 in f) != (f.get(4) == 1) or (9 in f) != (10 in f):
            return False
        if 14 in f and (3 not in f or f[14] >= f[3]):
            return False
        if f.get(4) == 2 and len(f[5]) != 32:
            return False
    if etype in (POLICY, POOL) and (12 in f) != (13 in f):
        return False
    if etype == POOL and 6 in f and 7 in f and f[7] < f[6]:
        return False
    return True


def ids_ok(etype, eid, f):
    """§6 step 7e: derived entity ids."""
    if etype == AWGL and {1, 2, 3, 4} <= set(f) and eid != lease_id(f[1], f[2], f[3], f[4]):
        return False
    if etype == SEAT and {1, 2, 3} <= set(f) and eid != seat_lease_id(f[1], f[2], f[3]):
        return False
    if etype in CREATOR:
        lbl, ck, nonce = CREATOR[etype]
        if ck in f and eid != creator_id(lbl, f[ck], f[nonce]):
            return False
    return True


def body_ok(op):
    b = op[9]
    etype, eid, action, fields = b[1][1], b[1][2], b[2], b.get(3)
    # 7a shape
    if action == PUT and not fields or action != PUT and fields is not None:
        return False
    # 7b entity id
    if etype in (NETWORK, AUTHLIST) and eid != op[2]:
        return False
    if etype == AUTHLIST and (1 not in (fields or {}) or 10 in op):
        return False
    if etype in (AWGL, SEAT) and len(eid) != 32 or etype in (RES, GROUP, POLICY, POOL) and len(eid) != 16:
        return False
    f = fields or {}
    # 7c fields
    checks = FIELD_CHECKS[etype]
    if not all(k not in checks or checks[k](v) for k, v in f.items()):
        return False
    # 7d combinations, 7e derived ids
    return combos_ok(etype, f) and ids_ok(etype, eid, f)


# ---- AuthorityList (README §5.5) -----------------------------------------------------

URL_RE = re.compile(r"https://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(:[1-9][0-9]{0,4})?((?:/[A-Za-z0-9._~-]+)*)")


def authority_url_ok(u):
    if not isinstance(u, str) or len(u.encode()) > 256:
        return False
    m = URL_RE.fullmatch(u)
    if not m or m.group(2) and int(m.group(2)[1:]) > 65535:
        return False
    return not any(seg in (".", "..") for seg in m.group(3).split("/"))


def authority_url(v):
    return isinstance(v, dict) and all(is_uint(k) for k in v) and authority_url_ok(v.get(1)) \
        and (2 not in v or v[2] is True)


def authority_entry(v):
    if not (isinstance(v, dict) and all(is_uint(k) for k in v) and b32(v.get(1)) and b32(v.get(2))):
        return False
    urls = v.get(3)
    return isinstance(urls, list) and 1 <= len(urls) <= 4 and all(authority_url(x) for x in urls) \
        and sorted_strict([x[1].encode() for x in urls])


def authority_entries(v):
    return isinstance(v, list) and 1 <= len(v) <= 32 and all(authority_entry(e) for e in v) \
        and sorted_strict([e[1] for e in v])


ISSUER_LABEL = re.compile(r"authority ([0-9a-f]{64})")


def issuer_node(kd):
    """node_id of an authority issuer key (README §5.2), else None."""
    m = ISSUER_LABEL.fullmatch(kd.get(6, "")) if kd.get(3) == CH.SERVICE else None
    return bytes.fromhex(m.group(1)) if m else None


# ---- validation and merge (README §6, §7) ------------------------------------------------

def order_key(op, h):
    return (op[7], op[3][1], op[3][2], h)


class Log:
    def __init__(self, chain, ops_raw, now):
        self.chain, self.now = chain, now
        self.copies = []          # (raw, op or None, decode error)
        for raw in ops_raw:
            try:
                self.copies.append((raw, decode(raw), None))
            except Fail as e:
                self.copies.append((raw, None, e.code))
        self.by_hash = {}
        for _, op, _ in self.copies:
            if op is not None:
                self.by_hash.setdefault(op_hash(op), []).append(op)
        self.memo = {}

    def valid(self, h, seen=()):
        if h not in self.by_hash or h in seen:
            return False
        if h not in self.memo:
            self.memo[h] = any(self.status(op, seen + (h,)) == "ok" for op in self.by_hash[h])
        return self.memo[h]

    def status(self, op, seen=()):
        try:
            self.check(op, seen)
            return "ok"
        except Fail as e:
            return e.code

    def check(self, op, seen):
        c = self.chain
        if op[2] != c.genesis:
            raise Fail("wrong_network")
        if 8 in op:
            raise Fail("unsupported_delegation")
        th, kid = op[6], op[3][1]
        if th not in c.path():
            raise Fail("unknown_trust_head")
        kd = c.aums[th]["state"].keys.get(kid)
        if kd is None:
            raise Fail("not_authorized")
        h = op_hash(op)
        pair = [p for p in op[23] if p[0] == kid]
        if not pair or not verify(kd[2], sig_msg(h), pair[0][1]):
            raise Fail("bad_signature")
        if c.aums[c.head()]["state"].revoked.get(kid) == CH.FULL:
            raise Fail("author_revoked")
        if kd.get(7) and op[7] > kd[7]:
            raise Fail("key_expired")
        scope = SCOPES.get((op[9][1][1], op[9][2]))
        if scope is None:
            raise Fail("unsupported_body")
        own_only = scope not in kd[5] and scope.startswith("res:") and scope + "@own" in kd[5]
        create_only = scope not in kd[5] and not own_only \
            and (op[9][1][1], op[9][2]) in CREATE_SCOPE_ACTIONS and "users:create" in kd[5]
        if scope not in kd[5] and not own_only and not create_only:
            raise Fail("no_scope")
        if 5 in op and op[5] in self.by_hash:
            prev = self.by_hash[op[5]][0]
            if (prev[3][1], prev[3][2]) != (op[3][1], op[3][2]) or prev[4] != op[4] - 1:
                raise Fail("bad_prev")
        if any(not self.valid(d, seen) for d in op.get(10, [])):
            raise Fail("missing_deps")
        if op[7] >> 16 > (self.now >> 16) + DELTA:
            raise Fail("future")
        if not body_ok(op):
            raise Fail("bad_body")
        if own_only and not self.owned(op):
            raise Fail("not_owner")
        if create_only and not self.created(op):
            raise Fail("not_creator")
        if op[9][1][1] == SEAT and issuer_node(kd) is not None and not self.allocated(op, issuer_node(kd)):
            raise Fail("not_allocator")

    # ---- §6 step 8: the op and its Deps only --------------------------------------------

    def dep_puts(self, op, etype, eid=None):
        """Put ops among Deps (valid by step 5) of entity type etype (and id eid if given)."""
        out = []
        for d in op.get(10, []):
            x = self.by_hash[d][0]
            if x[9][2] == PUT and x[9][1][1] == etype and (eid is None or x[9][1][2] == eid):
                out.append(x)
        return out

    def identity(self, op):
        """SeatLease fields 1..3 of the op itself or of a Put of the same entity in Deps."""
        for x in [op] + self.dep_puts(op, SEAT, op[9][1][2]):
            f = x[9].get(3) or {}
            if x[9][2] == PUT and {1, 2, 3} <= set(f):
                return f[1], f[2], f[3]
        return None

    def resource_dep(self, op, resource, field, value):
        return any(x[9][3].get(field) == value for x in self.dep_puts(op, RES, resource))

    def owned(self, op):
        etype, eid, author = op[9][1][1], op[9][1][2], op[3][1]
        if etype == SEAT:
            ident = self.identity(op)
            return ident is not None and self.resource_dep(op, ident[0], 13, author)
        ck = CREATOR[etype][1]
        creators = [x for x in [op] + self.dep_puts(op, etype, eid) if x[9][2] == PUT and ck in x[9][3]]
        if not any(x[9][3][ck] == author for x in creators):
            return False
        if etype in (POLICY, POOL) and op[9][2] == PUT and 2 in op[9][3]:
            sel = op[9][3][2]
            if 2 in sel or 3 in sel:
                return False
            return all(self.resource_dep(op, r, 13, author) for r in sel.get(1, []))
        return True

    def created(self, op):
        """§6 step 8c: the op is self-created under "users:create" (USER or DEVICE Put only)."""
        etype, author, f = op[9][1][1], op[3][1], op[9][3]
        ck = CREATOR[etype][1]
        if f.get(ck) != author:
            return False
        if etype != DEVICE:
            return True
        user_id = f.get(1)
        if user_id is None:
            return False
        uck = CREATOR[USER][1]
        return any(x[9][3].get(uck) == author for x in self.dep_puts(op, USER, user_id))

    def allocated(self, op, node):
        ident = self.identity(op)
        return ident is not None and self.resource_dep(op, ident[0], 24, node)

    def statuses(self):
        return [err if op is None else self.status(op) for _, op, err in self.copies]

    def state(self):
        out, revoked = self.visible()
        st = {1: self.chain.genesis, 2: [{1: t, 2: i, 3: out[(t, i)]} for t, i in sorted(out)]}
        if revoked:
            st[3] = [[t, i] for t, i in sorted(revoked)]
        return enc(st)

    def visible(self):
        """README §7: {(type, id): visible fields} of existing entities, and the revoked set."""
        ents = {}
        for h in sorted(self.by_hash):
            if not self.valid(h):
                continue
            op = self.by_hash[h][0]
            e = ents.setdefault((op[9][1][1], op[9][1][2]), {"revoked": False, "tomb": None, "fields": {}})
            k, action = order_key(op, h), op[9][2]
            if action == REVOKE:
                e["revoked"] = True
            elif action == TOMB:
                e["tomb"] = max(e["tomb"] or k, k)
            elif action == PUT:
                for f, v in op[9][3].items():
                    if f not in e["fields"] or e["fields"][f][0] < k:
                        e["fields"][f] = (k, v)
        out, revoked = {}, set()
        for (t, i), e in ents.items():
            if e["revoked"]:
                revoked.add((t, i))
                continue
            vis = {f: v for f, (k, v) in e["fields"].items() if e["tomb"] is None or k > e["tomb"]}
            if vis:
                out[(t, i)] = vis
        return out, revoked

    # ---- seat projection (README §5.4) ---------------------------------------------------

    def seats(self):
        vis, _ = self.visible()
        ops = {h: self.by_hash[h][0] for h in sorted(self.by_hash) if self.valid(h)}
        by_seat = {}
        for h, o in ops.items():
            b = o[9]
            if b[1][1] != SEAT or b[2] != PUT or 4 not in b[3]:
                continue
            rv = vis.get((RES, b[3][1]))
            if rv is None or rv.get(3) != 1:
                continue
            by_seat.setdefault((b[3][1], b[3][2]), {}).setdefault(b[1][2], []).append(h)
        views, alarms = [], []
        for seat in sorted(by_seat):
            view = Seat(self, ops, vis, seat, by_seat[seat], alarms).walk()
            if view is not None:
                views.append(view)
        out = {1: self.chain.genesis, 2: views}
        if alarms:
            out[3] = sorted(alarms)
        return enc(out)


def phys(t):
    return t >> 16


def holder_of(f):
    return (f[4], f[5]) + ((0,) if 6 not in f else (1, f[6]))


class Seat:
    """The walk of README §5.4 over the epochs of one seat."""

    def __init__(self, log, ops, vis, seat, epochs, alarms):
        self.log, self.ops, self.vis, self.seat, self.alarms = log, ops, vis, seat, alarms
        self.r, self.idx = seat
        rv = vis[(RES, self.r)]
        self.rv = rv
        self.delivery = rv.get(8, 1)
        self.p = {"rebind": rv.get(21, 3), "cooldown": rv.get(22, 0),
                  "dwell": rv.get(23, 604800 if self.delivery == 2 else 0),
                  "loan": rv.get(32, {}).get(1, False), "max_src": rv.get(34, 2), "period": rv.get(35, 2592000)}
        self.assign = epochs                                    # lease id -> [op_hash]
        self.h = {e: min(hs, key=self.ckey) for e, hs in epochs.items()}
        self.links = {e: self.link_map(e) for e in epochs}

    def f(self, h):
        return self.ops[h][9][3]

    def anchored(self, h):
        o = self.ops[h]
        deps = [self.ops[d] for d in o.get(10, [])]
        if not any(d[9][2] == PUT and d[9][1][1] == RES and d[9][1][2] == self.r and 3 in d[9][3] for d in deps):
            return False
        return all(o[7] > d[7] for d in deps)

    def ckey(self, h):
        return (0 if self.anchored(h) else 1, self.ops[h][7], h, holder_of(self.f(h)))

    def link_map(self, e):
        """{P: link(e, P)} over the other epochs P of the seat."""
        out = {}
        for d in self.ops[self.h[e]].get(10, []):
            x = self.ops[d]
            pid = x[9][1][2]
            if x[9][1][1] == SEAT and x[9][2] == PUT and pid != e and pid in self.assign \
                    and x[9][3].get(7) in (2, 3):
                if pid not in out or order_key(self.ops[out[pid]], out[pid]) < order_key(x, d):
                    out[pid] = d
        return out

    def lease(self, e):
        return self.vis.get((SEAT, e), {})

    def state(self, e):
        return self.lease(e).get(7, 3)

    def epoch(self, e):
        return self.f(self.h[e])[3]

    def time(self, e):
        return self.ops[self.h[e]][7]

    def gone(self, e):
        f = self.f(self.h[e])
        if f[4] == 1:
            dev = self.vis.get((DEVICE, f[5]))
            return dev is None or dev.get(5) != f[6]
        return (NODE, f[5]) not in self.vis

    def alarm(self, code, h):
        self.alarms.append([self.r, self.idx, code, h])

    def sources(self, chain, t):
        return sum(1 for x in chain[1:] if phys(self.time(x)) > phys(t) - 1000 * self.p["period"])

    def gate(self, n, cur, chain):
        hn, hc = self.h[n], self.h[cur]
        fn, fc = self.f(hn), self.f(hc)
        tn = self.ops[hn][7]
        link = self.ops[self.links[n][cur]]
        if self.epoch(n) <= self.epoch(cur):                                   # a
            return "seat_rebind_blocked"
        is_return, is_loan = 14 in fc, 14 in fn                                # b
        if is_return and (len(chain) < 2 or holder_of(fn) != holder_of(self.f(self.h[chain[-2]]))):
            return "seat_rebind_blocked"
        if is_loan and not (self.p["loan"] is True and 14 not in fc and fn[14] == self.epoch(cur)
                            and link[9][3][7] == 3):
            return "seat_rebind_blocked"
        special = is_loan or is_return
        if not special:                                                        # c
            pol = self.p["rebind"]
            if pol == 1:
                return "seat_rebind_blocked"
            if pol == 2:
                o = self.ops[hn]
                kd = self.log.chain.aums[o[6]]["state"].keys[o[3][1]]
                if not ("res:write" in kd[5] or "res:write@own" in kd[5] and self.rv.get(13) == o[3][1]):
                    return "seat_rebind_blocked"
        if tn < self.lease(cur).get(8, 0):                                     # d
            return "seat_rebind_blocked"
        if not special and phys(tn) < phys(link[7]) + 1000 * self.p["cooldown"]:
            return "seat_rebind_blocked"
        gone = self.gone(cur)
        if not special and not gone and phys(tn) < phys(self.time(cur)) + 1000 * self.p["dwell"]:   # e
            return "seat_rebind_blocked"
        if not gone and self.sources(chain, tn) >= self.p["max_src"]:          # f
            return "seat_source_budget"
        return None

    def walk(self):
        for e, hs in self.assign.items():                                      # 1
            for h in hs:
                if h != self.h[e] and holder_of(self.f(h)) != holder_of(self.f(self.h[e])):
                    self.alarm("seat_conflict", h)
        key = lambda e: self.ckey(self.h[e])
        roots = [e for e in self.assign if not self.links[e]]
        decided = set()
        if not roots:                                                          # 2
            for e in self.assign:
                self.alarm("seat_conflict", self.h[e])
            return None
        cur = min(roots, key=key)
        chain = [cur]
        decided.update(roots)
        for e in roots:
            if e != cur:
                self.alarm("seat_conflict", self.h[e])
        while self.state(cur) in (2, 3):                                       # 3
            ok = []
            for n in [e for e in self.assign if e not in decided and cur in self.links[e]]:
                code = self.gate(n, cur, chain)
                decided.add(n)
                if code:
                    self.alarm(code, self.h[n])
                else:
                    ok.append(n)
            if not ok:
                break
            w = min(ok, key=key)
            for e in ok:
                if e != w:
                    self.alarm("seat_conflict", self.h[e])
            chain.append(w)
            cur = w
        for e in self.assign:                                                  # 4
            if e not in decided:
                self.alarm("seat_rebind_blocked" if cur in self.links[e] else "seat_conflict", self.h[e])
        f = self.f(self.h[cur])
        mode = self.rv.get(9, 2)
        cap = self.rv.get(10, 4 if mode == 2 else 0)
        shed = mode in (1, 2) and self.idx >= cap
        not_after = self.lease(cur).get(13)
        compiled = self.state(cur) in (1, 4) and not self.gone(cur) and self.rv.get(28, 1) == 1 and not shed \
            and (not_after is None or not_after > phys(self.log.now) // 1000)
        holder = [f[4], f[5]] + ([f[6]] if 6 in f else [])
        return {1: self.r, 2: self.idx, 3: self.epoch(cur), 4: cur, 5: self.h[cur], 6: self.state(cur),
                7: holder, 8: compiled, 9: self.sources(chain, self.time(cur))}


# ---- fixtures --------------------------------------------------------------------------

def seed(name):
    return blake(b"meshvpn oplog test vectors, public seed: " + name.encode())


SEEDS = dict(CH.SEEDS)
KID = dict(CH.KID)
for _n in ("owner", "nouser"):
    SEEDS[_n] = seed(_n)
    KID[_n] = CH.key_id(1, CH.public_of(SEEDS[_n]))
PUB = {n: CH.public_of(s) for n, s in SEEDS.items()}

OWNER_SCOPES = ["awg:lease", "network:write", "nodes:revoke", "nodes:write", "users:write"]
EXPIRY = (5000 << 16)


def owner_kd(name="owner", scopes=OWNER_SCOPES, not_after=None):
    return CH.keydef("root", CH.ADMIN, 10, scopes, name, not_after=not_after, public=PUB[name])


def build_chain():
    """H0 Genesis(root) -> H1 AddKey owner -> H2 AddKey admin2 (policy:write only) -> H3 AddKey
    nouser (users:write, NotAfter) -> H4 AddKey admin -> H5 AddKey service -> H6 RemoveKey admin
    forward -> H7 RemoveKey service full. Returns (aums, hashes)."""
    CH.CLOCK[0] = 1 << 16
    g = CH.genesis()
    a = [g]

    def push(m):
        a.append(CH.signed(m, "root"))
        return CH.aum_hash(a[-1])

    h0 = CH.aum_hash(g)
    h1 = push(CH.aum(CH.ADDKEY, h0, key=owner_kd()))
    h2 = push(CH.aum(CH.ADDKEY, h1, key=CH.KD["admin2"]))
    h3 = push(CH.aum(CH.ADDKEY, h2, key=owner_kd("nouser", ["users:write"], not_after=EXPIRY)))
    h4 = push(CH.aum(CH.ADDKEY, h3, key=CH.KD["admin"]))
    h5 = push(CH.aum(CH.ADDKEY, h4, key=CH.KD["service"]))
    h6 = push(CH.aum(CH.REMOVEKEY, h5, key_id=KID["admin"], revoke={1: CH.FORWARD}))
    h7 = push(CH.aum(CH.REMOVEKEY, h6, key_id=KID["service"], revoke={1: CH.FULL}))
    return a, [h0, h1, h2, h3, h4, h5, h6, h7]


AUMS, H = build_chain()
GEN_HASH = H[0]
HEAD = H[-1]
NOW = 1000 << 16


def mkchain():
    c = CH.Chain()
    for m in AUMS:
        assert c.add(enc(m)) == "ok"
    assert c.head() == HEAD
    return c


CHAIN = mkchain()

OWNER = "owner"
INC = 0x1122334455667788


def op(etype, eid, action, fields=None, *, t=100, seq=1, prev=None, author=OWNER, inc=INC, th=None,
       net=None, deps=None, extra=None, body_extra=None):
    body = {1: {1: etype, 2: eid}, 2: action}
    if fields is not None:
        body[3] = fields
    if body_extra:
        body.update(body_extra)
    m = {1: 1, 2: net or GEN_HASH, 3: {1: KID[author], 2: inc}, 4: seq, 6: th or HEAD,
         7: t << 16, 9: body}
    if prev is not None:
        m[5] = prev
    if deps:
        m[10] = sorted(deps)
    m.update(extra or {})
    return m


def signed(m, *signers, sigs=None):
    h = op_hash(m)
    out = dict(m)
    pairs = [[KID[s], sign(SEEDS[s], sig_msg(h))] for s in signers] + list(sigs or [])
    out[23] = sorted(pairs)
    return out


def s(m, signer=OWNER):
    return signed(m, signer)


def flip(sig):
    return sig[:5] + bytes([sig[5] ^ 1]) + sig[6:]


NODE_A = b"node-a"
PROF = b"reality-main"
USER_A = b"user-alice"
DEV_A = b"dev-alice-phone"
DEV_MANUAL = b"dev-alice-router"
OVERLAY = bytes.fromhex("fd000000000000000000000000000001")
LEASE_NODE_ID = blake(b"node-a-id")
LEASE_UID = blake(b"uid-node-a-alice")[:16]
LEASE_A = lease_id(LEASE_NODE_ID, LEASE_UID, 0, 0)

NODE_FIELDS = {1: PUB["admin2"], 2: blake(b"box key of node a"), 3: ["entry", "exit", "relay"],
               4: OVERLAY,
               5: [{1: b"ep1", 2: bytes([192, 0, 2, 10]), 3: 443, 4: PROF, 5: b"bucket-1"},
                   {1: b"ep2", 2: bytes([198, 51, 100, 7]), 3: 8443, 4: PROF}],
               6: "EU", 7: ["home", "vps"],
               8: {1: blake(b"reality pub node a"), 2: [bytes.fromhex("0102"), bytes.fromhex("6ba85179e30d4fc2")]},
               9: {1: blake(b"hy2 cert sha256 node a"), 2: blake(b"hy2 spki node a")},
               10: {1: blake(b"awg pub node a"), 2: "10.77.0.0/16", 3: "fd6d:6573:6876::/64",
                    4: {"h1": 1001, "h2": 1002, "h3": 1003, "h4": 1004, "jc": 4, "jmax": 50, "jmin": 8,
                        "s1": 15, "s2": 18}}}
PROFILE_FIELDS = {1: "vless", 2: {"security": "reality", "sni": "www.example.com", "short_id": b"\x01\x02",
                                  "port_hopping": False, "mtu": 1350}}
USER_FIELDS = {1: "Alice", 2: 1, 3: 0}
DEVICE_FIELDS = {1: USER_A, 2: blake(b"box key of alice phone"), 3: 1, 4: "phone", 5: 0, 6: 0, 7: False}
MANUAL_DEVICE_FIELDS = {1: USER_A, 3: 4, 4: "router", 5: 1, 6: 0, 7: True}
LEASE_FIELDS = {1: LEASE_NODE_ID, 2: LEASE_UID, 3: 0, 4: 0, 5: bytes([10, 77, 0, 2])}
NETWORK_FIELDS = {1: "example-net", 2: "100.64.0.0/10"}


# ---- JSON helpers ----------------------------------------------------------------------

def js(v):
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, list):
        return [js(x) for x in v]
    if isinstance(v, dict):
        return {str(k): js(x) for k, x in v.items()}
    return v


OUTPUTS = {}


def write(suite, description, cases, spec=SPEC):
    names = [c["name"] for c in cases]
    assert len(names) == len(set(names)), suite
    OUTPUTS[suite.split("/")[1] + ".json"] = json.dumps({
        "suite": suite, "version": 1, "spec": spec, "generator": GEN,
        "description": description, "cases": cases}, indent=2, ensure_ascii=False) + "\n"


def log_case(name, comment, ops, now=NOW, orders=(), expect=None, chain=None, aums=None, seats=False):
    chain, aums = chain or CHAIN, aums or AUMS
    raws = [m if isinstance(m, bytes) else enc(m) for m in ops]
    log = Log(chain, raws, now)
    st, statuses = log.state(), log.statuses()
    proj = log.seats() if seats else None
    if expect is not None:
        assert statuses == expect, (name, statuses)
    for o in orders:
        alt = Log(chain, [raws[i] for i in o], now)
        assert alt.state() == st, (name, o)
        assert not seats or alt.seats() == proj, (name, o)
    inp = {"aums": [enc(m).hex() for m in aums], "ops": [r.hex() for r in raws], "now": now}
    if orders:
        inp["orders"] = [list(o) for o in orders]
    exp = {"statuses": statuses, "state": st.hex(), "digest": blake(st).hex()}
    if seats:
        exp["projection"] = proj.hex()
        exp["projection_digest"] = blake(proj).hex()
    return {"name": name, "comment": comment, "input": inp, "expect": exp}


# ---- encoding.json ---------------------------------------------------------------------

def gen_encoding():
    cases = []
    good = [
        ("network-put", "Put of the Network entity: id = network_id", op(NETWORK, GEN_HASH, PUT, NETWORK_FIELDS)),
        ("node-put", "Put of a Node with every field, endpoints sorted by ref",
         op(NODE, NODE_A, PUT, NODE_FIELDS)),
        ("profile-put", "Put of a TransportProfile: params map with text keys and scalar values",
         op(PROFILE, PROF, PUT, PROFILE_FIELDS)),
        ("user-put", "Put of a User", op(USER, USER_A, PUT, USER_FIELDS)),
        ("user-put-cred-grace", "Put of User.cred_gen = 3 with cred_grace = 86400 s (c_grace of this change)",
         op(USER, USER_A, PUT, {3: 3, 4: 86400})),
        ("device-put-slot-grace", "Put of Device.slot_gen = 2 with slot_grace = 64800 s (c_d_grace)",
         op(DEVICE, DEV_A, PUT, {6: 2, 8: 64800})),
        ("device-put", "Put of a native Device with slot, slot_gen and manual=false",
         op(DEVICE, DEV_A, PUT, DEVICE_FIELDS)),
        ("device-manual-put", "Put of a manual third-party Device slot without box_key",
         op(DEVICE, DEV_MANUAL, PUT, MANUAL_DEVICE_FIELDS)),
        ("awg-lease-put", "Put of an AwgLease with deterministic lease_id",
         op(AWGL, LEASE_A, PUT, LEASE_FIELDS)),
        ("awg-lease-tombstone", "Tombstone of an AwgLease frees the IPv4",
         op(AWGL, LEASE_A, TOMB)),
        ("node-tombstone", "Tombstone: no field 3 in the body", op(NODE, NODE_A, TOMB)),
        ("device-revoke", "Revoke: no field 3 in the body", op(DEVICE, DEV_A, REVOKE)),
        ("seq2-prev-deps", "Seq 2 with PrevByAuthor and sorted Deps",
         op(USER, USER_A, PUT, {1: "Al"}, seq=2, prev=blake(b"prev"), deps=[blake(b"d2"), blake(b"d1")])),
        ("unknown-fields", "Unknown fields in Op (30), SignerID (9), OpBody (7), EntityRef (5): kept, hashed",
         op(USER, USER_A, PUT, {1: "Bob", 99: "future field"}, extra={30: "x"})),
    ]
    good[-1][2][3] = {1: KID[OWNER], 2: INC, 9: 1}
    good[-1][2][9][7] = [1]
    good[-1][2][9][1] = {1: USER, 2: USER_A, 5: b"u"}
    for name, comment, m in good:
        sm = s(m)
        h = op_hash(sm)
        cases.append({"name": name, "comment": comment,
                      "input": {"op": enc(sm).hex()},
                      "expect": {"result": "ok", "unsigned": unsigned(sm).hex(), "op_hash": h.hex(),
                                 "sig_msg": sig_msg(h).hex(), "author_key": KID[OWNER].hex()}})
    assert len(sig_msg(blake(b""))) == 47

    def bad(name, comment, m, code, raw=None):
        raw = raw if raw is not None else enc(m)
        try:
            decode(raw)
            got = "ok"
        except Fail as e:
            got = e.code
        assert got == code, (name, got)
        cases.append({"name": name, "comment": comment, "input": {"op": raw.hex()},
                      "expect": {"result": code}})

    base = op(USER, USER_A, PUT, USER_FIELDS)
    sig = [[KID[OWNER], bytes(64)]]

    def mut(**kw):
        m = dict(base)
        m[23] = sig
        for k, v in kw.items():
            f = int(k[1:])
            if v is None:
                m.pop(f, None)
            else:
                m[f] = v
        return m

    bad("missing-signatures", "Field 23 is required", mut(f23=None), "missing_field")
    bad("missing-body", "Field 9 is required", mut(f9=None), "missing_field")
    bad("missing-entity-id", "EntityRef.ID is required", mut(f9={1: {1: USER}, 2: PUT, 3: {1: "x"}}),
        "missing_field")
    bad("null-trust-head", "null in a required byte string", mut(f6=None) | {6: None}, "type",
        raw=enc(mut() | {6: None}))
    bad("wrong-type-seq", "Seq as a byte string", mut(f4=b"\x01"), "type")
    bad("empty-deps", "Optional Deps written as []", mut(f10=[]), "non_canonical_record")
    bad("empty-fields", "Optional OpBody.Fields written as {}", mut(f9={1: {1: USER, 2: USER_A}, 2: TOMB, 3: {}}),
        "non_canonical_record")
    bad("version-2", "Version must be 1", mut(f1=2), "bad_version")
    bad("short-network", "Network is 31 bytes", mut(f2=GEN_HASH[:31]), "bad_length")
    bad("long-entity-id", "Entity id is 33 bytes", mut(f9={1: {1: USER, 2: bytes(33)}, 2: TOMB}), "bad_length")
    bad("short-sig", "Signature of 63 bytes", mut(f23=[[KID[OWNER], bytes(63)]]), "bad_length")
    bad("seq-zero", "Seq must be >= 1", mut(f4=0), "bad_value")
    bad("seq2-without-prev", "PrevByAuthor required when Seq > 1", mut(f4=2), "bad_value")
    bad("seq1-with-prev", "PrevByAuthor forbidden when Seq = 1", mut(f5=blake(b"p")), "bad_value")
    bad("no-signatures", "Field 23 present but empty", mut(f23=[]), "bad_value")
    bad("deps-unsorted", "Deps not strictly ascending", mut(f10=[blake(b"b"), blake(b"a")]
                                                          if blake(b"b") > blake(b"a") else [blake(b"a"), blake(b"b")]),
        "bad_order")
    bad("deps-duplicate", "Deps with a repeated hash", mut(f10=[blake(b"a"), blake(b"a")]), "bad_order")
    write("oplog/encoding", "Op records -> canonical unsigned bytes, op_hash, sig_msg = L(\"op\") || op_hash; "
          "decode errors in the order of README §2", cases)


# ---- validate.json ---------------------------------------------------------------------

def gen_validate():
    cases = []
    u = op(USER, USER_A, PUT, USER_FIELDS)
    su = s(u)
    good_sig = su[23][0][1]

    def one(name, comment, m, code, now=NOW):
        cases.append(log_case(name, comment, [m], now=now, expect=[code]))

    one("ok", "A valid Put by the owner key", su, "ok")
    one("wrong-network", "Op for another network", s(op(USER, USER_A, PUT, USER_FIELDS, net=blake(b"other"))),
        "wrong_network")
    one("delegation", "Delegation (field 8) is reserved in v0",
        s(op(USER, USER_A, PUT, USER_FIELDS, extra={8: {1: b"x"}})), "unsupported_delegation")
    one("unknown-trust-head", "TrustHead not on the chain path",
        s(op(USER, USER_A, PUT, USER_FIELDS, th=blake(b"nowhere"))), "unknown_trust_head")
    one("key-not-yet-added", "TrustHead = Genesis: the owner key did not exist yet",
        s(op(USER, USER_A, PUT, USER_FIELDS, th=H[0])), "not_authorized")
    one("outsider-key", "Author key never in the chain", s(op(USER, USER_A, PUT, USER_FIELDS, author="outsider"),
                                                             "outsider"), "not_authorized")
    one("bad-signature", "Author pair with a flipped bit", dict(su) | {23: [[KID[OWNER], flip(good_sig)]]},
        "bad_signature")
    one("wrong-author-key", "Signed by admin2 (active), Author says owner: no owner pair",
        signed(u, "admin2"), "bad_signature")
    one("signature-over-aum-label", "Owner signature over L(\"aum\") || op_hash: domain separation",
        dict(u) | {23: [[KID[OWNER], sign(SEEDS[OWNER], CH.sig_msg(op_hash(u)))]]}, "bad_signature")
    one("extra-foreign-pair-ignored", "Valid owner pair plus a garbage pair of another key",
        signed(u, OWNER, sigs=[[KID["admin2"], bytes(64)]]), "ok")
    one("forward-removed-before", "admin removed forward after TrustHead H4: still valid",
        s(op(NODE, NODE_A, PUT, {6: "EU"}, author="admin", th=H[4]), "admin"), "ok")
    one("forward-removed-at", "admin removed forward, TrustHead after the removal: not active there",
        s(op(NODE, NODE_A, PUT, {6: "EU"}, author="admin", th=H[6]), "admin"), "not_authorized")
    one("full-removed", "service key removed in full mode at the head: invalid even with an old TrustHead",
        s(op(USER, USER_A, PUT, USER_FIELDS, author="service", th=H[5]), "service"), "author_revoked")
    one("key-expired", "Key NotAfter < Time", s(op(USER, USER_A, PUT, USER_FIELDS, author="nouser", t=6000),
                                               "nouser"), "key_expired")
    one("key-not-expired", "Key NotAfter = Time is still valid",
        s(op(USER, USER_A, PUT, USER_FIELDS, author="nouser", t=5000), "nouser"), "ok")
    one("unsupported-action", "SetAdd is reserved", s(op(USER, USER_A, SETADD, {3: 1})), "unsupported_body")
    one("unsupported-entity", "Entity type 99 is unknown", s(op(99, b"x", PUT, {1: 1})), "unsupported_body")
    one("revoke-user", "Revoke is not defined for User", s(op(USER, USER_A, REVOKE)), "unsupported_body")
    one("tombstone-network", "Tombstone is not defined for Network", s(op(NETWORK, GEN_HASH, TOMB)),
        "unsupported_body")
    one("no-scope", "nouser has only users:write", s(op(NODE, NODE_A, PUT, {6: "EU"}, author="nouser"), "nouser"),
        "no_scope")
    one("no-scope-policy", "admin2 has only policy:write",
        s(op(USER, USER_A, PUT, USER_FIELDS, author="admin2"), "admin2"), "no_scope")
    one("future", "Time > now + 5 min", s(op(USER, USER_A, PUT, USER_FIELDS, t=1000 + DELTA + 1)), "future")
    one("future-edge", "Time = now + 5 min is applied", s(op(USER, USER_A, PUT, USER_FIELDS, t=1000 + DELTA)), "ok")
    one("future-now-later", "The same op once now has caught up",
        s(op(USER, USER_A, PUT, USER_FIELDS, t=1000 + DELTA + 1)), "ok", now=(1001 << 16))
    for name, m, cm in (
        ("put-without-fields", op(USER, USER_A, PUT), "Put needs Fields"),
        ("tombstone-with-fields", op(USER, USER_A, TOMB, {1: "x"}), "Tombstone carries no Fields"),
        ("network-wrong-id", op(NETWORK, b"net", PUT, {1: "n"}), "Network entity id must be network_id"),
        ("node-bad-key", op(NODE, NODE_A, PUT, {1: b"short"}), "sign_key must be 32 bytes"),
        ("node-roles-unsorted", op(NODE, NODE_A, PUT, {3: ["relay", "entry"]}), "roles strictly ascending"),
        ("node-endpoint-port", op(NODE, NODE_A, PUT, {5: [{1: b"e", 2: bytes(4), 3: 0, 4: PROF}]}), "port 0"),
        ("profile-empty-protocol", op(PROFILE, PROF, PUT, {1: ""}), "protocol non-empty"),
        ("user-bad-status", op(USER, USER_A, PUT, {2: 3}), "status 1 or 2"),
        ("device-bad-kind", op(DEVICE, DEV_A, PUT, {3: 7}), "kind 1..4"),
        ("node-bad-reality-key", op(NODE, NODE_A, PUT, {8: {1: b"short"}}), "reality public_key must be 32 bytes"),
        ("node-bad-reality-sids", op(NODE, NODE_A, PUT, {8: {1: blake(b"r"), 2: [b"\x02", b"\x01"]}}),
         "reality short_ids strictly ascending"),
        ("node-bad-hy2-cert", op(NODE, NODE_A, PUT, {9: {1: b"short"}}), "hysteria2 cert_sha256 must be 32 bytes"),
        ("node-bad-awg-key", op(NODE, NODE_A, PUT, {10: {1: b"short"}}), "awg public_key must be 32 bytes"),
        ("node-empty-awg-obfs", op(NODE, NODE_A, PUT, {10: {1: blake(b"a"), 4: {}}}), "awg obfs non-empty when set"),
        ("device-slot-overflow", op(DEVICE, DEV_A, PUT, {5: U63_MAX + 1}), "slot must fit u63"),
        ("device-slot-gen-overflow", op(DEVICE, DEV_A, PUT, {6: U63_MAX + 1}), "slot_gen must fit u63"),
        ("device-bad-manual", op(DEVICE, DEV_A, PUT, {7: 1}), "manual must be bool"),
        ("user-cred-grace-alone", op(USER, USER_A, PUT, {4: 3600}), "cred_grace only with cred_gen"),
        ("user-cred-grace-overflow", op(USER, USER_A, PUT, {3: 1, 4: U63_MAX + 1}), "cred_grace must fit u63"),
        ("device-slot-grace-alone", op(DEVICE, DEV_A, PUT, {8: 3600}), "slot_grace only with slot_gen"),
        ("awg-lease-short-id", op(AWGL, b"short", PUT, {5: bytes([10, 77, 0, 2])}), "AwgLease id must be 32 bytes"),
        ("awg-lease-wrong-id", op(AWGL, blake(b"wrong"), PUT, LEASE_FIELDS), "AwgLease id must match lease_id hash"),
        ("awg-lease-bad-ipv4", op(AWGL, LEASE_A, PUT, {5: bytes([10, 77, 0])}), "AwgLease ipv4 must be 4 bytes"),
    ):
        one(name, cm, s(m), "bad_body")
    one("user-cred-grace-ok", "cred_grace together with cred_gen is valid",
        s(op(USER, USER_A, PUT, {3: 1, 4: 86400})), "ok")
    one("device-manual-no-box-key", "Manual third-party slot without box_key is valid",
        s(op(DEVICE, DEV_MANUAL, PUT, MANUAL_DEVICE_FIELDS)), "ok")
    one("awg-lease-ok", "Valid AwgLease Put by owner with awg:lease scope",
        s(op(AWGL, LEASE_A, PUT, LEASE_FIELDS)), "ok")
    one("awg-lease-partial-ipv4", "Partial AwgLease Put updating only ipv4 is valid",
        s(op(AWGL, LEASE_A, PUT, {5: bytes([10, 77, 0, 9])})), "ok")
    one("awg-lease-no-scope", "nouser lacks awg:lease scope",
        s(op(AWGL, LEASE_A, PUT, LEASE_FIELDS, author="nouser"), "nouser"), "no_scope")
    one("awg-lease-revoke-unsupported", "Revoke is not defined for AwgLease",
        s(op(AWGL, LEASE_A, REVOKE)), "unsupported_body")
    one("unknown-field-ok", "Unknown field ids of a known entity are not checked",
        s(op(DEVICE, DEV_A, PUT, {11: [1, "x"]})), "ok")

    # Prev and Deps need sets.
    a1 = s(op(USER, USER_A, PUT, {1: "A"}, t=101))
    a2 = s(op(USER, USER_A, PUT, {1: "B"}, t=102, seq=2, prev=op_hash(a1)))
    a3bad = s(op(USER, USER_A, PUT, {1: "C"}, t=103, seq=3, prev=op_hash(a1)))
    other_inc = s(op(USER, USER_A, PUT, {1: "D"}, t=104, seq=2, prev=op_hash(a1), inc=7))
    cases.append(log_case("prev-chain", "Seq 1 -> 2 consistent; seq 3 pointing at seq 1 and seq 2 of another "
                          "incarnation pointing at it are bad_prev",
                          [a1, a2, a3bad, other_inc], expect=["ok", "ok", "bad_prev", "bad_prev"]))
    cases.append(log_case("prev-missing", "PrevByAuthor not in the set (a slice): not an error", [a2], expect=["ok"]))
    d_ok = s(op(DEVICE, DEV_A, PUT, DEVICE_FIELDS, t=110, deps=[op_hash(a1)]))
    bad_dep = dict(a1) | {23: [[KID[OWNER], flip(a1[23][0][1])]]}
    bad_dep_op = s(op(USER, b"user-bob", PUT, {1: "Bob"}, t=120))
    bad_dep_op = dict(bad_dep_op) | {23: [[KID[OWNER], flip(bad_dep_op[23][0][1])]]}
    d_bad = s(op(DEVICE, b"dev-bob", PUT, DEVICE_FIELDS, t=121, deps=[op_hash(bad_dep_op)]))
    d_missing = s(op(DEVICE, b"dev-carol", PUT, DEVICE_FIELDS, t=122, deps=[blake(b"absent")]))
    cases.append(log_case("deps", "Dep present and valid -> ok; dep only with a bad signature -> missing_deps; "
                          "dep absent -> missing_deps; a bad copy of a valid op does not hurt",
                          [a1, bad_dep, d_ok, bad_dep_op, d_bad, d_missing],
                          expect=["ok", "bad_signature", "ok", "bad_signature", "missing_deps", "missing_deps"]))
    write("oplog/validate", "Chain + op copies + now -> status of every copy (README §6), State, state_digest",
          cases)


# ---- merge.json ------------------------------------------------------------------------

def perms(n, k=6):
    """A fixed list of orders over n ops: reversed, rotations, and duplicates."""
    idx = list(range(n))
    out = [idx[::-1], idx[1:] + idx[:1], idx + idx, idx[::-1] + idx[:2]]
    for p in itertools.islice(itertools.permutations(idx), 1, k):
        out.append(list(p))
    return out


def gen_merge():
    cases = []

    def case(name, comment, ops, expect=None, orders=True):
        cases.append(log_case(name, comment, ops, orders=perms(len(ops)) if orders else (), expect=expect))

    p1 = s(op(USER, USER_A, PUT, {1: "Alice", 2: 1}, t=100))
    p2 = s(op(USER, USER_A, PUT, {1: "Alicia"}, t=200))
    case("lww-time", "Later HLC wins field 1; field 2 stays from the earlier Put", [p1, p2])
    q1 = s(op(USER, USER_A, PUT, {1: "by-owner"}, t=300))
    q2 = s(op(USER, USER_A, PUT, {1: "by-admin"}, t=300, author="admin", th=H[4]), "admin")
    case("lww-tie-author", "Equal HLC: greater Author.Key wins (owner %s admin)" %
         ("<" if KID[OWNER] < KID["admin"] else ">"), [q1, q2])
    r1 = s(op(USER, USER_A, PUT, {1: "inc-low"}, t=300, inc=1))
    r2 = s(op(USER, USER_A, PUT, {1: "inc-high"}, t=300, inc=2))
    case("lww-tie-incarnation", "Equal HLC and key: greater incarnation wins", [r1, r2])
    h1 = s(op(USER, USER_A, PUT, {1: "x"}, t=300))
    h2 = s(op(USER, USER_A, PUT, {1: "y"}, t=300))
    case("lww-tie-hash", "Equal HLC and author: greater op_hash wins (%s)" %
         ("second" if op_hash(h2) > op_hash(h1) else "first"), [h1, h2])
    put_a = s(op(NODE, NODE_A, PUT, NODE_FIELDS, t=100))
    tomb = s(op(NODE, NODE_A, TOMB, t=200))
    put_late = s(op(NODE, NODE_A, PUT, {6: "US"}, t=300))
    case("tombstone-after-put", "Tombstone newer than every Put: entity gone", [put_a, tomb])
    case("put-after-tombstone", "A later Put revives only its own fields; older fields stay deleted",
         [put_a, tomb, put_late])
    tomb_eq = s(op(NODE, NODE_A, TOMB, t=100))
    case("tombstone-same-time", "Tombstone and Put with equal HLC: op_hash decides", [put_a, tomb_eq])
    rev = s(op(NODE, NODE_A, REVOKE, t=150))
    put_after_rev = s(op(NODE, NODE_A, PUT, NODE_FIELDS | {6: "back"}, t=900))
    case("revoke-monotonic", "Revoke at t=150, Put at t=900: the node never returns",
         [put_a, rev, put_after_rev])
    drev = s(op(DEVICE, DEV_A, REVOKE, t=50))
    dput = s(op(DEVICE, DEV_A, PUT, DEVICE_FIELDS, t=500))
    dtomb = s(op(DEVICE, DEV_A, TOMB, t=600))
    case("revoke-before-any-put", "Revoke with no Put: revoked set only, later Put and Tombstone ignored",
         [dput, drev, dtomb])
    bad_copy = dict(p1) | {23: [[KID[OWNER], flip(p1[23][0][1])]]}
    case("signature-variants", "A bad-signature copy of a valid op: the op applies once", [bad_copy, p1, p1],
         expect=["bad_signature", "ok", "ok"])
    case("invalid-op-not-applied", "A no_scope Put is stored but not applied",
         [p1, s(op(USER, USER_A, PUT, {1: "evil"}, t=999, author="admin2"), "admin2")],
         expect=["ok", "no_scope"])
    case("empty", "No ops: empty entity list", [], orders=False)
    full = [s(op(NETWORK, GEN_HASH, PUT, NETWORK_FIELDS, t=10)),
            s(op(PROFILE, PROF, PUT, PROFILE_FIELDS, t=11)),
            put_a, s(op(NODE, b"node-b", PUT, NODE_FIELDS | {6: "AS"}, t=12)),
            s(op(USER, USER_A, PUT, USER_FIELDS, t=13)), s(op(USER, b"user-bob", PUT, {1: "Bob"}, t=14)),
            s(op(DEVICE, DEV_A, PUT, DEVICE_FIELDS, t=15)),
            s(op(DEVICE, DEV_MANUAL, PUT, MANUAL_DEVICE_FIELDS, t=15)),
            s(op(DEVICE, b"dev-bob", PUT, DEVICE_FIELDS | {1: b"user-bob"}, t=16)),
            s(op(AWGL, LEASE_A, PUT, LEASE_FIELDS, t=16)),
            s(op(USER, b"user-bob", TOMB, t=17)), s(op(DEVICE, b"dev-bob", REVOKE, t=18)),
            s(op(NODE, b"node-b", PUT, {3: ["relay"]}, t=19)),
            s(op(USER, USER_A, PUT, {3: 1}, t=20)),
            s(op(DEVICE, DEV_A, PUT, {6: 1}, t=21)),
            s(op(AWGL, LEASE_A, PUT, {5: bytes([10, 77, 0, 5])}, t=22))]
    case("network-all-entities", "Every entity type, puts, a tombstone, a revoke: many orders, one digest", full)
    write("oplog/merge", "LWW by (Time, Author, op_hash), Tombstone, monotonic Revoke; every listed order "
          "and duplicate gives the same State", cases)


# ---- resource layer fixtures (README §5, §5.2-§5.4) -----------------------------------------

for _n in ("resadmin", "delegate", "issuer", "issuer2", "hosted", "adminlabel", "webkey"):
    SEEDS[_n] = seed(_n)
    KID[_n] = CH.key_id(1, CH.public_of(SEEDS[_n]))
    PUB[_n] = CH.public_of(SEEDS[_n])

NODE_GW = blake(b"gateway node 1 id")
NODE_GW2 = blake(b"gateway node 2 id")


def build_res_chain():
    """The chain of build_chain() plus H8 resadmin (res:*, users:write, nodes:write), H9 delegate (res:*@own),
    H10 issuer (authority of NODE_GW), H11 issuer2 (authority of NODE_GW2), H12 hosted admin service key
    (res:lease), H13 an admin key labelled like an issuer key, H14 webkey (res:lease, users:create, ADR-0041
    addendum)."""
    a, hs = list(AUMS), list(H)

    def push(kd):
        a.append(CH.signed(CH.aum(CH.ADDKEY, hs[-1], key=kd), "root"))
        hs.append(CH.aum_hash(a[-1]))

    def kd(name, role, weight, scopes, lbl):
        return CH.keydef(name, role, weight, scopes, lbl, public=PUB[name])

    push(kd("resadmin", CH.ADMIN, 10, ["nodes:write", "res:lease", "res:policy", "res:write", "users:write"],
            "resource admin"))
    push(kd("delegate", CH.ADMIN, 10, ["res:lease@own", "res:policy@own", "res:write@own"], "delegate"))
    push(kd("issuer", CH.SERVICE, 0, ["awg:lease", "bundle:issue", "res:lease"], "authority " + NODE_GW.hex()))
    push(kd("issuer2", CH.SERVICE, 0, ["awg:lease", "bundle:issue", "res:lease"], "authority " + NODE_GW2.hex()))
    push(kd("hosted", CH.SERVICE, 0, ["res:lease"], "hosted admin"))
    push(kd("adminlabel", CH.ADMIN, 10, ["res:lease"], "authority " + NODE_GW.hex()))
    push(kd("webkey", CH.SERVICE, 0, ["res:lease", "users:create"], "web"))
    return a, hs


AUMS_R, H_R = build_res_chain()
HEAD_R = H_R[-1]


def mkchain_r():
    c = CH.Chain()
    for m in AUMS_R:
        assert c.add(enc(m)) == "ok"
    assert c.head() == HEAD_R
    return c


CHAIN_R = mkchain_r()
T0 = 1_000_000_000                       # ms; seat cases run around this physical time
NOW_R = (T0 + 40 * 86_400_000) << 16      # 40 days later
SEALED = blake(b"fake sealed source, not a real ciphertext") + bytes(16)    # 48 bytes
SEALED_PROFILE = blake(b"fake sealed profile, not a real ciphertext") + bytes(8)
USER_ID = blake(b"user alice id")[:16]
GROUP_U = blake(b"group users vip")[:16]
GROUP_N = blake(b"group nodes eu")[:16]
DEV1, DEV2, DEV3 = b"dev-1-phone", b"dev-2-laptop", b"dev-3-router"


def rop(etype, eid, action, fields=None, **kw):
    kw.setdefault("th", HEAD_R)
    kw.setdefault("t", T0)
    return op(etype, eid, action, fields, **kw)


def resource(creator, nonce, extra=None, author="resadmin", t=T0, deps=None):
    """A Resource Put with a creator-derived id; returns (signed op, resource_id)."""
    rid = creator_id("resource-id", KID[creator], nonce)
    f = {1: "backup subscription", 3: 1, 4: 2, 5: SEALED, 6: 0, 9: 1, 10: 2, 13: KID[creator], 14: nonce}
    f.update(extra or {})
    f = {k: v for k, v in f.items() if v is not None}
    return signed(rop(RES, rid, PUT, f, author=author, t=t, deps=deps), author), rid


def assign(rid, idx, epoch, holder, state=1, extra=None, author="resadmin", t=T0, deps=None):
    """A SeatLease assignment: identity, holder, state. holder = (kind, id[, slot])."""
    f = {1: rid, 2: idx, 3: epoch, 4: holder[0], 5: holder[1], 7: state}
    if len(holder) > 2:
        f[6] = holder[2]
    f.update(extra or {})
    return signed(rop(SEAT, seat_lease_id(rid, idx, epoch), PUT, f, author=author, t=t, deps=deps), author)


def lease_put(rid, idx, epoch, fields, author="resadmin", t=T0, deps=None):
    return signed(rop(SEAT, seat_lease_id(rid, idx, epoch), PUT, fields, author=author, t=t, deps=deps), author)


def hs(*ops):
    return [op_hash(o) for o in ops]


# ---- resources.json ------------------------------------------------------------------------

def gen_resources():
    cases = []

    def one(name, comment, ops, codes, now=NOW_R):
        cases.append(log_case(name, comment, ops, now=now, expect=codes, chain=CHAIN_R, aums=AUMS_R))

    n1, n2 = blake(b"nonce 1")[:16], blake(b"nonce 2")[:16]
    full_fields = {
        1: "backup subscription", 2: "provider-a.example", 3: 1, 4: 1, 5: SEALED, 6: 0, 7: 3, 8: 2, 9: 1, 10: 3,
        11: USER_ID, 12: 1, 13: KID["resadmin"], 14: n1, 15: 2, 16: {1: 1_700_000_000, 2: 1},
        17: 500 * 10**9, 18: 1_800_000_000, 19: 3, 20: "DE/AS64500", 21: 2, 22: 3600, 23: 604800,
        24: NODE_GW, 25: NODE_GW2, 26: 3600, 27: True, 28: 1, 29: ["geo:de", "tier:backup"],
        30: {1: 2, 2: {1: 30, 5: 5 << 20}, 4: {1: 60}}, 31: {1: 600_000, 2: 750_000, 5: 1, 6: 50_000},
        32: {1: True, 2: 600, 3: 1800}, 33: 40, 34: 3, 35: 86400 * 7, 99: "unknown field"}
    rid1 = creator_id("resource-id", KID["resadmin"], n1)
    full = s(rop(RES, rid1, PUT, full_fields, author="resadmin"), "resadmin")
    one("resource-every-field", "Resource Put with every field 1..35 (and an unknown field 99) by a res:write key",
        [full], ["ok"])
    r_own, rid_own = resource("delegate", n2, author="delegate")
    r_adm, rid_adm = resource("resadmin", n2)
    one("resource-for-delegate", "A full-scope key creates a resource owned by another key (creator_key = delegate)",
        [resource("delegate", n1)[0]], ["ok"])
    one("resource-no-scope", "The owner key has no res:write", [resource("owner", n1, author="owner")[0]],
        ["no_scope"])
    one("resource-random-id", "Ids without creator fields are random 16 bytes (full scope)",
        [s(rop(RES, blake(b"random id")[:16], PUT, {1: "r", 3: 1}, author="resadmin"), "resadmin")], ["ok"])
    one("resource-tombstone-revoke", "Tombstone and Revoke of a Resource need res:write",
        [s(rop(RES, rid_adm, TOMB, author="resadmin"), "resadmin"), s(rop(RES, rid_adm, REVOKE, author="resadmin"),
                                                                       "resadmin")], ["ok", "ok"])

    # @own (step 8a)
    upd_ok = s(rop(RES, rid_own, PUT, {28: 2}, author="delegate", t=T0 + 1, deps=hs(r_own)), "delegate")
    upd_nodep = s(rop(RES, rid_own, PUT, {28: 2}, author="delegate", t=T0 + 1), "delegate")
    upd_other = s(rop(RES, rid_adm, PUT, {28: 2}, author="delegate", t=T0 + 1, deps=hs(r_adm)), "delegate")
    tomb_own = s(rop(RES, rid_own, TOMB, author="delegate", t=T0 + 2, deps=hs(r_own)), "delegate")
    rev_own = s(rop(RES, rid_own, REVOKE, author="delegate", t=T0 + 3, deps=hs(r_own)), "delegate")
    one("own-resource", "@own: create own resource; update and tombstone/revoke with the creation op in Deps; "
        "without it, or on another creator's resource -> not_owner",
        [r_own, r_adm, upd_ok, upd_nodep, upd_other, tomb_own, rev_own],
        ["ok", "ok", "ok", "not_owner", "not_owner", "ok", "ok"])
    one("own-resource-other-creator", "@own key cannot create a resource for another creator",
        [resource("resadmin", n1, author="delegate")[0]], ["not_owner"])
    one("own-resource-random-id", "@own key cannot create a random-id resource (no owner)",
        [s(rop(RES, blake(b"random id")[:16], PUT, {1: "r"}, author="delegate"), "delegate")], ["not_owner"])
    one("own-bad-body-first", "Step 7 runs before step 8: a malformed @own op is bad_body, not not_owner",
        [s(rop(RES, rid_adm, PUT, {3: 9}, author="delegate"), "delegate")], ["bad_body"])

    sl_ok = assign(rid_own, 0, 0, (2, NODE_GW), author="delegate", t=T0 + 5, deps=hs(r_own))
    sl_nodep = assign(rid_own, 0, 1, (2, NODE_GW), author="delegate", t=T0 + 5)
    sl_other = assign(rid_adm, 0, 0, (2, NODE_GW), author="delegate", t=T0 + 5, deps=hs(r_adm))
    sl_partial = lease_put(rid_own, 0, 0, {7: 3}, author="delegate", t=T0 + 6, deps=hs(r_own, sl_ok))
    sl_partial_noid = lease_put(rid_own, 0, 0, {7: 2}, author="delegate", t=T0 + 6, deps=hs(r_own))
    sl_tomb = signed(rop(SEAT, seat_lease_id(rid_own, 0, 0), TOMB, author="delegate", t=T0 + 7,
                         deps=hs(r_own, sl_ok)), "delegate")
    one("own-seat-lease", "@own SeatLease: identity from the op or a same-entity Put in Deps, plus the own "
        "Resource op in Deps",
        [r_own, r_adm, sl_ok, sl_nodep, sl_other, sl_partial, sl_partial_noid, sl_tomb],
        ["ok", "ok", "ok", "not_owner", "not_owner", "ok", "not_owner", "ok"])

    pid_own = creator_id("policy-id", KID["delegate"], n1)
    pol = {1: "family", 2: {1: [rid_own]}, 3: {1: [USER_ID]}, 4: 1, 5: 1, 6: 10, 7: 2, 12: KID["delegate"], 13: n1}
    p_ok = s(rop(POLICY, pid_own, PUT, pol, author="delegate", t=T0 + 5, deps=hs(r_own)), "delegate")
    p_tags = s(rop(POLICY, pid_own, PUT, pol | {2: {1: [rid_own], 2: ["geo:de"]}}, author="delegate", t=T0 + 6,
                   deps=hs(r_own)), "delegate")
    p_other = s(rop(POLICY, pid_own, PUT, pol | {2: {1: sorted([rid_own, rid_adm])}}, author="delegate", t=T0 + 7,
                    deps=hs(r_own, r_adm)), "delegate")
    p_nodep = s(rop(POLICY, pid_own, PUT, pol, author="delegate", t=T0 + 8), "delegate")
    p_partial = s(rop(POLICY, pid_own, PUT, {6: 20}, author="delegate", t=T0 + 9, deps=hs(p_ok)), "delegate")
    qid_own = creator_id("pool-id", KID["delegate"], n2)
    q_ok = s(rop(POOL, qid_own, PUT, {1: "users", 2: {1: [rid_own]}, 3: 1, 5: {6: 1}, 6: 500_000, 7: 900_000,
                                      12: KID["delegate"], 13: n2}, author="delegate", t=T0 + 5, deps=hs(r_own)),
             "delegate")
    q_kinds = s(rop(POOL, qid_own, PUT, {2: {3: [1]}, 12: KID["delegate"], 13: n2}, author="delegate", t=T0 + 6),
                "delegate")
    one("own-policy-pool", "@own policies and pools: resources only by explicit own ids with creation ops in Deps; "
        "tags, kinds or another creator's resource -> not_owner",
        [r_own, r_adm, p_ok, p_tags, p_other, p_nodep, p_partial, q_ok, q_kinds],
        ["ok", "ok", "ok", "not_owner", "not_owner", "not_owner", "ok", "ok", "not_owner"])

    # single-allocator rule (step 8b)
    r_alloc, rid_alloc = resource("resadmin", blake(b"nonce alloc")[:16], {24: NODE_GW})
    r_noalloc, rid_noalloc = resource("resadmin", blake(b"nonce noalloc")[:16])
    a_ok = assign(rid_alloc, 0, 0, (2, NODE_GW), author="issuer", t=T0 + 5, deps=hs(r_alloc))
    a_nodep = assign(rid_alloc, 0, 1, (2, NODE_GW), author="issuer", t=T0 + 5)
    a_none = assign(rid_noalloc, 0, 0, (2, NODE_GW), author="issuer", t=T0 + 5, deps=hs(r_noalloc))
    a_other = assign(rid_alloc, 1, 0, (2, NODE_GW2), author="issuer2", t=T0 + 5, deps=hs(r_alloc))
    a_tomb = signed(rop(SEAT, seat_lease_id(rid_alloc, 0, 0), TOMB, author="issuer", t=T0 + 6,
                        deps=hs(r_alloc, a_ok)), "issuer")
    a_hosted = assign(rid_noalloc, 1, 0, (2, NODE_GW), author="hosted", t=T0 + 5)
    a_label = assign(rid_noalloc, 2, 0, (2, NODE_GW), author="adminlabel", t=T0 + 5)
    a_res = s(rop(RES, rid_alloc, PUT, {28: 2}, author="issuer", t=T0 + 5), "issuer")
    one("allocator", "Issuer keys write leases only with a Resource op naming their node as allocator_node in Deps "
        "(not_allocator otherwise); the hosted service key and an admin key with an issuer-like label are not "
        "issuer keys; issuer keys cannot write resources",
        [r_alloc, r_noalloc, a_ok, a_nodep, a_none, a_other, a_tomb, a_hosted, a_label, a_res],
        ["ok", "ok", "ok", "not_allocator", "not_allocator", "not_allocator", "ok", "ok", "ok", "no_scope"])

    # groups, membership, tags
    one("groups-and-tags", "Group of each kind, User.groups/tags, Node.groups/exit_trust",
        [s(rop(GROUP, GROUP_U, PUT, {1: "vip", 2: 1, 3: 5, 4: ["tier:vip"]})),
         s(rop(GROUP, GROUP_N, PUT, {1: "eu nodes", 2: 2})),
         s(rop(USER, USER_ID, PUT, {1: "Alice", 5: [GROUP_U], 6: ["geo:de", "tier:vip"]})),
         s(rop(NODE, NODE_GW, PUT, {6: "EU", 11: [GROUP_N], 12: 80})),
         s(rop(GROUP, GROUP_U, TOMB, t=T0 + 1))], ["ok"] * 5)
    one("group-no-scope", "Group needs users:write", [s(rop(GROUP, GROUP_U, PUT, {1: "g"}, author="delegate"),
                                                        "delegate")], ["no_scope"])

    # users:create scope (ADR-0041 addendum, §6 step 8c)
    def user_create(nonce, extra=None, author="webkey", t=T0):
        uid = creator_id("user-id", KID["webkey"], nonce)
        f = {1: "New User", 7: KID["webkey"], 8: nonce}
        f.update(extra or {})
        return s(rop(USER, uid, PUT, f, author=author, t=t), author), uid

    def device_create(nonce, user_id, deps, extra=None, author="webkey", t=T0):
        did = creator_id("device-id", KID["webkey"], nonce)
        f = {1: user_id, 3: 1, 9: KID["webkey"], 10: nonce}
        f.update(extra or {})
        return s(rop(DEVICE, did, PUT, f, author=author, t=t, deps=deps), author), did

    nu1, nu2, nu3 = (blake(b"webkey user nonce 1")[:16], blake(b"webkey user nonce 2")[:16],
                     blake(b"webkey user nonce 3")[:16])
    nd1 = blake(b"webkey device nonce")[:16]
    u_ok, uid_ok = user_create(nu1)
    d_ok, did_ok = device_create(nd1, uid_ok, deps=hs(u_ok))
    one("webkey-create-user-device", "users:create enrolls a new User and its first Device, linked by Deps",
        [u_ok, d_ok], ["ok", "ok"])

    u_no_nonce = s(rop(USER, creator_id("user-id", KID["webkey"], nu2), PUT, {1: "No Nonce"}, author="webkey"),
                   "webkey")
    one("webkey-create-missing-creator-fields", "A users:create Put without creator_key/id_nonce is not_creator "
        "(its own identity is unverifiable, not merely bad_body: a random id with no creator fields is bad_body "
        "only when it fails length/shape, which this op does not)",
        [u_no_nonce], ["not_creator"])

    u_other, uid_other = user_create(nu3, author="resadmin")  # created by resadmin, not webkey
    d_no_dep, did_no_dep = device_create(blake(b"webkey device nonce 2")[:16], uid_other, deps=[])
    one("webkey-create-device-no-user-dep", "A Device claiming users:create without the User's own creation Put "
        "(by the same author) in Deps is not_creator", [u_other, d_no_dep], ["ok", "not_creator"])

    edit_other = s(rop(USER, USER_ID, PUT, {1: "Renamed"}, author="webkey", t=T0 + 1), "webkey")
    one("webkey-edit-existing-user", "users:create cannot edit a pre-existing User it did not create "
        "(no creator_key/id_nonce of its own -> not_creator, never reaching the other key's data)",
        [s(rop(USER, USER_ID, PUT, {1: "Alice"})), edit_other], ["ok", "not_creator"])

    self_edit = s(rop(USER, uid_ok, PUT, {1: "Renamed Self", 7: KID["webkey"], 8: nu1}, author="webkey", t=T0 + 1,
                      deps=hs(u_ok)), "webkey")
    one("webkey-self-edit-own-creation", "users:create may still re-Put an id it created itself, repeating its own "
        "creator_key/id_nonce (same boundary as res:write@own elsewhere in this scope family: it can only ever "
        "touch what it created, and only by proving its own creatorship again on every op)",
        [u_ok, self_edit], ["ok", "ok"])

    tomb_own = s(rop(USER, uid_ok, TOMB, author="webkey", t=T0 + 2), "webkey")
    one("webkey-tombstone-no-scope", "users:create grants no Tombstone, even of its own User", [u_ok, tomb_own],
        ["ok", "no_scope"])
    revoke_dev = s(rop(DEVICE, did_ok, REVOKE, author="webkey", t=T0 + 2), "webkey")
    one("webkey-revoke-no-scope", "users:create grants no Device Revoke", [u_ok, d_ok, revoke_dev],
        ["ok", "ok", "no_scope"])
    group_put = s(rop(GROUP, GROUP_U, PUT, {1: "vip"}, author="webkey"), "webkey")
    one("webkey-group-no-scope", "users:create grants no access to Group at all", [group_put], ["no_scope"])
    for name, etype, act in (("seat-revoke", SEAT, REVOKE), ("group-revoke", GROUP, REVOKE),
                             ("policy-revoke", POLICY, REVOKE), ("pool-revoke", POOL, REVOKE)):
        eid = bytes(32) if etype == SEAT else bytes(16)
        one(name, "Revoke is not defined for this entity", [s(rop(etype, eid, act, author="resadmin"), "resadmin")],
            ["unsupported_body"])

    # step 7 body checks
    rid0 = blake(b"plain resource")[:16]
    lid = seat_lease_id(rid0, 0, 0)
    good_seat = {1: rid0, 2: 0, 3: 0, 4: 1, 5: DEV1, 6: 0, 7: 1}
    pid = blake(b"plain policy")[:16]
    qid = blake(b"plain pool")[:16]
    bad = [
        ("resource-short-id", RES, rid0[:15], {1: "r"}, "Resource id is 16 bytes"),
        ("resource-label-long", RES, rid0, {1: "x" * 65}, "label 1..64 bytes"),
        ("resource-label-empty", RES, rid0, {1: ""}, "label 1..64 bytes"),
        ("resource-provider-upper", RES, rid0, {2: "Provider"}, "provider [a-z0-9._-]"),
        ("resource-kind-3", RES, rid0, {3: 3}, "kind 1..2"),
        ("resource-sealed-short", RES, rid0, {5: bytes(39)}, "source_sealed >= 40 bytes"),
        ("resource-capacity-zero", RES, rid0, {10: 0}, "capacity 1..65535"),
        ("resource-pool-seats-alone", RES, rid0, {12: 1}, "pool_seats only with owner_user"),
        ("resource-creator-alone", RES, rid0, {13: KID["resadmin"]}, "creator_key only with id_nonce"),
        ("resource-creator-mismatch", RES, rid0, {13: KID["resadmin"], 14: n1}, "id must match the derivation"),
        ("resource-capacity-unlimited", RES, rid0, {9: 3, 10: 5}, "no capacity with capacity_mode unlimited"),
        ("resource-refresh-inline", RES, rid0, {4: 2, 26: 3600}, "no refresh_sec for inline sources"),
        ("resource-refresh-low", RES, rid0, {26: 899}, "refresh_sec 900..86400"),
        ("resource-period-days", RES, rid0, {16: {1: 0, 2: 2}}, "Period.Days required for unit 2"),
        ("resource-period-month-days", RES, rid0, {16: {1: 0, 2: 1, 3: 30}}, "Period.Days only for unit 2/3"),
        ("resource-cohort", RES, rid0, {20: "de/AS1"}, "home_cohort grammar"),
        ("resource-cohort-as0", RES, rid0, {20: "DE/AS0123"}, "ASN without leading zero"),
        ("resource-tags-unsorted", RES, rid0, {29: ["b:x", "a:x"]}, "tags strictly ascending"),
        ("resource-tag-space", RES, rid0, {29: ["a b"]}, "tag grammar"),
        ("resource-pacing-order", RES, rid0, {31: {1: 900_000}}, "Lo <= Target with defaults"),
        ("resource-pacing-ppm", RES, rid0, {31: {6: 1_000_001}}, "ppm <= 1000000"),
        ("resource-monitor-tier", RES, rid0, {30: {2: {1: 1 << 32}}}, "TierParams uint32"),
        ("resource-loan-bool", RES, rid0, {32: {1: 1}}, "LoanParams.Enabled bool"),
        ("resource-exit-trust", RES, rid0, {33: 101}, "exit_trust 0..100"),
        ("resource-budget-period", RES, rid0, {35: 0}, "source_period_sec >= 1"),
        ("seat-short-id", SEAT, lid[:31], {7: 2}, "SeatLease id 32 bytes"),
        ("seat-wrong-id", SEAT, blake(b"wrong"), good_seat, "id must equal lease_id"),
        ("seat-holder-alone", SEAT, lid, {4: 2, 5: NODE_GW}, "holder only with identity and state"),
        ("seat-holder-no-state", SEAT, lid, {k: v for k, v in good_seat.items() if k != 7}, "holder needs state"),
        ("seat-device-no-slot", SEAT, lid, {k: v for k, v in good_seat.items() if k != 6}, "slot iff device holder"),
        ("seat-node-slot", SEAT, lid, good_seat | {4: 2, 5: NODE_GW}, "no slot for a node holder"),
        ("seat-node-short-id", SEAT, lid, {k: v for k, v in good_seat.items() if k != 6} | {4: 2},
         "node holder id 32 bytes"),
        ("seat-slot-alone", SEAT, lid, {6: 0}, "slot without holder"),
        ("seat-profile-no-gen", SEAT, lid, {9: SEALED_PROFILE}, "profile_sealed with secret_gen"),
        ("seat-gen-no-profile", SEAT, lid, {10: 0}, "secret_gen with profile_sealed"),
        ("seat-profile-short", SEAT, lid, {9: bytes(39), 10: 0}, "profile_sealed >= 40 bytes"),
        ("seat-loan-not-less", SEAT, lid, good_seat | {14: 0}, "loan_of_epoch < lease_epoch"),
        ("seat-loan-alone", SEAT, lid, {14: 0}, "loan_of_epoch only with lease_epoch"),
        ("seat-idx-max", SEAT, seat_lease_id(rid0, 65535, 0), good_seat | {2: 65535}, "seat_idx 0..65534"),
        ("seat-state-5", SEAT, lid, {7: 5}, "state 1..4"),
        ("group-short-id", GROUP, b"g", {1: "g"}, "Group id 16 bytes"),
        ("group-kind-3", GROUP, GROUP_U, {2: 3}, "kind 1..2"),
        ("policy-selector-users", POLICY, pid, {3: {1: [b"b", b"a"]}}, "Selector lists strictly ascending"),
        ("policy-selector-all", POLICY, pid, {3: {6: 4}}, "Selector.All 1..3"),
        ("policy-resources-len", POLICY, pid, {2: {1: [bytes(15)]}}, "ResourceSelector.Resources 16 bytes"),
        ("policy-shrink-dup", POLICY, pid, {9: [3, 1, 3]}, "shrink_order without duplicates"),
        ("policy-classes-empty", POLICY, pid, {8: [""]}, "classes non-empty text"),
        ("policy-lend-dwell", POLICY, pid, {10: {1: True, 6: 2}}, "LendParams.DwellS required for return 2"),
        ("policy-max-seats-zero", POLICY, pid, {7: 0}, "max_seats 1..65535"),
        ("policy-creator-mismatch", POLICY, pid, {12: KID["resadmin"], 13: n1}, "policy id derivation"),
        ("pool-ceil-below", POOL, qid, {6: 600_000, 7: 500_000}, "ceil_ppm >= guaranteed_ppm"),
        ("pool-ppm", POOL, qid, {6: 1_000_001}, "guaranteed_ppm <= 1000000"),
        ("pool-parent-len", POOL, qid, {4: bytes(32)}, "parent 16 bytes"),
        ("user-groups-len", USER, USER_ID, {5: [bytes(15)]}, "User.groups 16-byte ids"),
        ("user-tags-unsorted", USER, USER_ID, {6: ["z", "a"]}, "User.tags sorted"),
        ("node-groups-unsorted", NODE, NODE_GW, {11: [GROUP_U, GROUP_N] if GROUP_U > GROUP_N else [GROUP_N, GROUP_U]},
         "Node.groups sorted"),
        ("node-exit-trust", NODE, NODE_GW, {12: 101}, "Node.exit_trust 0..100"),
    ]
    for name, etype, eid, fields, comment in bad:
        author = "owner" if etype in (USER, NODE, GROUP) else "resadmin"
        one(name, comment, [s(rop(etype, eid, PUT, fields, author=author), author)], ["bad_body"])
    okb = [
        ("seat-device-ok", SEAT, lid, good_seat | {9: SEALED_PROFILE, 10: 0, 11: USER_ID, 12: 0, 13: 1_800_000_000}),
        ("seat-node-ok", SEAT, lid, {k: v for k, v in good_seat.items() if k != 6} | {4: 2, 5: NODE_GW}),
        ("seat-partial-ok", SEAT, lid, {7: 2, 8: (T0 + 1800_000) << 16}),
        ("seat-loan-ok", SEAT, seat_lease_id(rid0, 0, 3), good_seat | {3: 3, 14: 2}),
        ("policy-full-ok", POLICY, pid, {1: "p", 2: {2: ["geo:de"], 3: [1, 2]}, 3: {2: [GROUP_U], 5: ["tier:vip"], 6: 3},
                                         4: 2, 5: 2, 6: 0, 7: 1, 8: ["bulk", "web"], 9: [6, 1], 10: {1: True, 6: 2, 7: 60},
                                         11: 1}),
        ("pool-full-ok", POOL, qid, {1: "q", 2: {1: [rid0]}, 3: 2, 4: blake(b"parent")[:16], 5: {4: [GROUP_N]}, 6: 0,
                                     7: 1_000_000, 8: 3, 9: 2, 10: 10**9, 11: 2}),
        ("resource-period-days-ok", RES, rid0, {16: {1: 0, 2: 3, 3: 30}, 20: "DE", 31: {1: 0, 2: 0, 3: 0, 4: 0}}),
    ]
    for name, etype, eid, fields in okb:
        one(name, "Valid " + name.rsplit("-", 1)[0], [s(rop(etype, eid, PUT, fields, author="resadmin"), "resadmin")],
            ["ok"])
    write("oplog/resources", "Resource layer: entities 7..11, User/Node fields, @own (not_owner), single allocator "
          "(not_allocator), step 7 sub-steps; State", cases, spec=SPEC_RES)


# ---- seats.json ----------------------------------------------------------------------------

GW, GW2 = (2, NODE_GW), (2, NODE_GW2)
D1, D2, D3 = (1, DEV1, 0), (1, DEV2, 1), (1, DEV3, 0)
DAY = 86_400_000


def gen_seats():
    cases = []
    nonce = blake(b"seat resource nonce")[:16]
    holders = [s(rop(USER, USER_ID, PUT, {1: "Alice"}, t=T0 - 100)),
               s(rop(DEVICE, DEV1, PUT, {1: USER_ID, 3: 1, 5: 0, 6: 0}, t=T0 - 100)),
               s(rop(DEVICE, DEV2, PUT, {1: USER_ID, 3: 3, 5: 1, 6: 0}, t=T0 - 100)),
               s(rop(DEVICE, DEV3, PUT, {1: USER_ID, 3: 4, 5: 0, 6: 0}, t=T0 - 100)),
               s(rop(NODE, NODE_GW, PUT, {6: "EU"}, t=T0 - 100)),
               s(rop(NODE, NODE_GW2, PUT, {6: "US"}, t=T0 - 100))]

    def case(name, comment, build, res_extra=None, now=NOW_R, bad=()):
        """build(r_op, rid) -> list of case ops; bad = indices (into the case ops) that are not ok."""
        r_op, rid = resource("resadmin", nonce, res_extra)
        ops = build(r_op, rid)
        allops = holders + [r_op] + ops
        log = Log(CHAIN_R, [enc(m) for m in allops], now)
        st = log.statuses()
        want = ["ok"] * (len(holders) + 1) + ["ok" if i not in bad else st[len(holders) + 1 + i]
                                               for i in range(len(ops))]
        assert st == want and all(st[len(holders) + 1 + i] != "ok" for i in bad), (name, st)
        cases.append(log_case(name, comment, allops, now=now, orders=perms(len(allops)), chain=CHAIN_R,
                              aums=AUMS_R, seats=True))

    def rel(rid, idx, epoch, t, state=3, extra=None, deps=None, author="resadmin"):
        return lease_put(rid, idx, epoch, {7: state} | (extra or {}), t=t, deps=deps, author=author)

    def chain_of(rid, r, steps, idx=0, author="resadmin"):
        """steps: [(epoch, holder, t_assign, t_release or None, extra)] linked one after another."""
        out, prev_rel = [], None
        for epoch, holder, ta, tr, extra in steps:
            deps = hs(r) + ([op_hash(prev_rel)] if prev_rel else [])
            a = assign(rid, idx, epoch, holder, t=ta, deps=deps, extra=extra, author=author)
            out.append(a)
            prev_rel = None
            if tr is not None:
                prev_rel = rel(rid, idx, epoch, tr, deps=hs(a))
                out.append(prev_rel)
        return out

    T = T0
    case("single", "One anchored epoch held by a gateway node: compiled, no sources used",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10, deps=hs(r))])
    case("root-conflict-hlc", "Two unanchored assignments of epoch 0 with different holders: smaller HLC wins",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 20), assign(rid, 0, 0, GW2, t=T + 10)])
    case("root-conflict-anchored", "An anchored assignment beats an unanchored one with a smaller HLC",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 20, deps=hs(r)), assign(rid, 0, 0, GW2, t=T + 10)])
    case("root-conflict-hash", "Equal HLC, both unanchored: smaller op_hash wins",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10), assign(rid, 0, 0, GW2, t=T + 10)])
    case("root-anchor-needs-later-time", "Deps contain the resource op but Time is not greater: unanchored",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T, deps=hs(r)), assign(rid, 0, 0, GW2, t=T - 1)])
    case("repeat-same-holder", "A later assignment of the same epoch and holder is a repetition: no alarm",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10, deps=hs(r)),
                         assign(rid, 0, 0, GW, t=T + 30, extra={12: 1})])
    case("roots-two-epochs", "Two unlinked epochs (0 and 3) of one seat: conflict order decides, the other "
         "raises seat_conflict",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10, deps=hs(r)), assign(rid, 0, 3, GW2, t=T + 5, deps=hs(r))])
    case("rebind-after-release", "Epoch 0 released, epoch 1 linked to the release op: new holder, one source",
         lambda r, rid: chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)]))

    def reactivated(r, rid):
        a0 = assign(rid, 0, 0, GW, t=T + 10, deps=hs(r))
        r0 = rel(rid, 0, 0, T + 20, deps=hs(a0))
        back = rel(rid, 0, 0, T + 25, state=1, deps=hs(r0))
        return [a0, r0, back, assign(rid, 0, 1, GW2, t=T + 30, deps=hs(r, r0))]
    case("rebind-while-active", "Epoch 0 released and set active again (aborted loan): the successor waits, "
         "seat_rebind_blocked", reactivated)
    case("rebind-never", "rebind_policy never: no successor",
         lambda r, rid: chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)]),
         res_extra={21: 1})
    case("manual-only", "rebind_policy manual_only: the hosted service key (res:lease) is blocked on seat 0, "
         "the resource admin (res:write) passes on seat 1",
         lambda r, rid: chain_of(rid, r, [(0, GW, T + 10, T + 20, None)], idx=0)
         + [assign(rid, 0, 1, GW2, t=T + 30, author="hosted",
                   deps=hs(r, rel(rid, 0, 0, T + 20, deps=hs(assign(rid, 0, 0, GW, t=T + 10, deps=hs(r))))))]
         + chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)], idx=1),
         res_extra={21: 2})

    def cooldown_until(r, rid):
        out = []
        for idx, t1 in ((0, T + 999), (1, T + 1000)):
            a0 = assign(rid, idx, 0, GW, t=T + 10, deps=hs(r))
            r0 = rel(rid, idx, 0, T + 20, state=2, extra={8: (T + 1000) << 16}, deps=hs(a0))
            out += [a0, r0, assign(rid, idx, 1, GW2, t=t1, deps=hs(r, r0))]
        return out
    case("cooldown-until", "cooldown_until = T+1000 ms: a successor at T+999 is blocked, at T+1000 it passes",
         cooldown_until)

    def cooldown_sec(r, rid):
        out = []
        for idx, t1 in ((0, T + 20 + 59_999), (1, T + 20 + 60_000)):
            out += chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, t1, None, None)], idx=idx)
        return out
    case("cooldown-sec", "cooldown_sec = 60: the successor needs 60 s after the release op",
         cooldown_sec, res_extra={22: 60})

    def dwell(r, rid):
        out = []
        for idx, t1 in ((0, T + 10 + 604_800_000 - 1), (1, T + 10 + 604_800_000)):
            out += chain_of(rid, r, [(0, D1 if idx == 0 else D3, T + 10, T + 20, None),
                                     (1, D2, t1, None, None)], idx=idx)
        return out
    case("min-dwell-direct", "direct delivery: min_dwell_sec defaults to 7 days, measured from the holder op",
         dwell, res_extra={8: 2})
    case("min-dwell-holder-gone", "The holder of epoch 0 is revoked: min_dwell_sec no longer applies",
         lambda r, rid: chain_of(rid, r, [(0, D1, T + 10, T + 20, None), (1, D2, T + 30, None, None)])
         + [s(rop(DEVICE, DEV1, REVOKE, t=T + 25))], res_extra={8: 2})
    case("min-dwell-huge", "min_dwell_sec = 2^63-1: no overflow, the successor is blocked",
         lambda r, rid: chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)]),
         res_extra={23: U63_MAX})
    steps4 = [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, T + 40, None), (2, GW, T + 50, T + 60, None),
              (3, GW2, T + 70, None, None)]
    case("source-budget", "Default budget of 2 sources per 30 days: the third new epoch raises seat_source_budget",
         lambda r, rid: chain_of(rid, r, steps4))
    case("source-budget-window", "source_period_sec = 15: only epochs within 15 s of the new one count",
         lambda r, rid: chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 10_000, T + 10_010, None),
                                          (2, GW, T + 20_000, T + 20_010, None), (3, GW2, T + 30_000, None, None)]),
         res_extra={35: 15})
    case("source-budget-zero", "max_sources_per_period = 0: the seat never gets a new source",
         lambda r, rid: chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)]),
         res_extra={34: 0})
    case("source-budget-holder-gone", "max_sources_per_period = 0 but the gateway node is revoked: rebind allowed",
         lambda r, rid: chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)])
         + [s(rop(NODE, NODE_GW, REVOKE, t=T + 25))], res_extra={34: 0})

    def loan(return_holder=D1, link_state=3, t_return=T + 2000):
        def build(r, rid):
            a0 = assign(rid, 0, 0, D1, t=T + 10, deps=hs(r), extra={11: USER_ID})
            d0 = rel(rid, 0, 0, T + 20, state=4, deps=hs(a0))
            r0 = rel(rid, 0, 0, T + 30, state=link_state, deps=hs(d0))
            a1 = assign(rid, 0, 1, D2, t=T + 40, deps=hs(r, r0), extra={11: USER_ID, 13: 2_000_000, 14: 0})
            d1 = rel(rid, 0, 1, T + 50, state=4, deps=hs(a1))
            c1 = rel(rid, 0, 1, T + 60, state=2, extra={8: (T + 2000) << 16}, deps=hs(d1))
            a2 = assign(rid, 0, 2, return_holder, t=t_return, deps=hs(r, c1), extra={11: USER_ID})
            return [a0, d0, r0, a1, d1, c1, a2]
        return build
    loan_res = {8: 2, 32: {1: True}}
    case("loan", "direct seat lent: drain, release, loan epoch (loan_of_epoch = 0), drain, rest, return to the "
         "owner device; loans skip min_dwell_sec", loan(), res_extra=loan_res)
    case("loan-disabled", "Resource.loan not enabled: the loan epoch is blocked", loan(), res_extra={8: 2})
    case("loan-from-cooldown", "A loan must follow a release (state 3), not a cooldown", loan(link_state=2),
         res_extra=loan_res)
    case("loan-return-wrong-holder", "The epoch after a loan must return the seat to the owner's holder",
         loan(return_holder=D3), res_extra=loan_res)
    case("loan-early-return", "The return waits for cooldown_until of the loan epoch", loan(t_return=T + 1999),
         res_extra=loan_res)
    case("capacity-shed", "capacity_mode fixed, capacity 2: seat 2 is shed (not compiled), seat 1 is compiled",
         lambda r, rid: [assign(rid, 1, 0, GW, t=T + 10, deps=hs(r)), assign(rid, 2, 0, GW2, t=T + 10, deps=hs(r))])
    case("capacity-unknown-default", "capacity_mode unknown without capacity: soft cap 4, seat 3 compiled, seat 4 shed",
         lambda r, rid: [assign(rid, 3, 0, GW, t=T + 10, deps=hs(r)), assign(rid, 4, 0, GW2, t=T + 10, deps=hs(r))],
         res_extra={9: 2, 10: None})
    na = phys(NOW_R) // 1000
    case("not-after", "not_after = now (seconds): not compiled; not_after = now + 1: compiled",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10, deps=hs(r), extra={13: na}),
                         assign(rid, 1, 0, GW2, t=T + 10, deps=hs(r), extra={13: na + 1})])
    case("holder-gone-slot", "Device holder whose slot differs from Device.slot: not compiled",
         lambda r, rid: [assign(rid, 0, 0, (1, DEV2, 0), t=T + 10, deps=hs(r))])
    case("resource-paused", "Resource status paused: not compiled", lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10,
                                                                                             deps=hs(r))],
         res_extra={28: 2})
    case("resource-node-traffic", "kind node_traffic has no seats", lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10,
                                                                                            deps=hs(r))],
         res_extra={3: 2})
    case("resource-revoked", "A revoked resource has no seats",
         lambda r, rid: [assign(rid, 0, 0, GW, t=T + 10, deps=hs(r)),
                         s(rop(RES, rid, REVOKE, author="resadmin", t=T + 20), "resadmin")])

    def tomb(r, rid):
        out = chain_of(rid, r, [(0, GW, T + 10, T + 20, None)])
        t0 = signed(rop(SEAT, seat_lease_id(rid, 0, 0), TOMB, author="resadmin", t=T + 25), "resadmin")
        a1 = assign(rid, 0, 1, GW2, t=T + 30, deps=hs(r, out[1]))
        a_only = assign(rid, 1, 0, GW, t=T + 10, deps=hs(r))
        t1 = signed(rop(SEAT, seat_lease_id(rid, 1, 0), TOMB, author="resadmin", t=T + 25), "resadmin")
        return out + [t0, a1, a_only, t1]
    case("tombstoned-epoch", "A tombstoned epoch counts as released and still links its successor (seat 0); "
         "a tombstoned current epoch is not compiled (seat 1)", tomb)

    def succ_conflict(r, rid):
        out = chain_of(rid, r, [(0, GW, T + 10, T + 20, None)])
        return out + [assign(rid, 0, 1, GW2, t=T + 40, deps=hs(r, out[1])),
                      assign(rid, 0, 2, GW, t=T + 30, deps=hs(out[1]))]
    case("successor-conflict", "Two successors of one release: the anchored one wins over an unanchored one "
         "with a smaller HLC", succ_conflict)

    def loser_desc(r, rid):
        a0 = assign(rid, 0, 0, GW, t=T + 10, deps=hs(r))
        a5 = assign(rid, 0, 5, GW2, t=T + 5)
        r5 = rel(rid, 0, 5, T + 6, deps=hs(a5))
        return [a0, a5, r5, assign(rid, 0, 6, GW2, t=T + 30, deps=hs(r, r5))]
    case("loser-descendant", "The successor of a losing root raises seat_conflict", loser_desc)

    def cycle(r, rid):
        ra, rb = rel(rid, 0, 0, T + 5), rel(rid, 0, 1, T + 5)
        return [ra, rb, assign(rid, 0, 0, GW, t=T + 10, deps=hs(r, rb)), assign(rid, 0, 1, GW2, t=T + 10, deps=hs(r, ra))]
    case("no-root", "Two epochs linked to each other: no root, both raise seat_conflict, no view", cycle)

    def lower_epoch(r, rid):
        out = chain_of(rid, r, [(3, GW, T + 10, T + 20, None)])
        return out + [assign(rid, 0, 1, GW2, t=T + 30, deps=hs(r, out[1]))]
    case("epoch-not-greater", "A successor with a smaller lease_epoch is blocked", lower_epoch)

    def by_issuer(r, rid):
        return chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)], author="issuer")
    case("allocator-chain", "Leases written by the allocator_node's issuer key are projected like any other",
         by_issuer, res_extra={24: NODE_GW})
    write("oplog/seats", "Seat projection (README §5.4): chain + op copies + now -> statuses, State, "
          "SeatProjection and projection_digest; every listed order gives the same projection", cases, spec=SPEC_RES)


# ---- seat_limits.json ----------------------------------------------------------------------

def gen_seat_limits():
    """Additive negative and boundary seat-limit vectors (spec/oplog/README.md §5.4)."""
    cases = []
    nonce = blake(b"seat limits resource nonce")[:16]
    holders = [s(rop(USER, USER_ID, PUT, {1: "Alice"}, t=T0 - 100)),
               s(rop(DEVICE, DEV1, PUT, {1: USER_ID, 3: 1, 5: 0, 6: 0}, t=T0 - 100)),
               s(rop(DEVICE, DEV2, PUT, {1: USER_ID, 3: 3, 5: 1, 6: 0}, t=T0 - 100)),
               s(rop(DEVICE, DEV3, PUT, {1: USER_ID, 3: 4, 5: 0, 6: 0}, t=T0 - 100)),
               s(rop(NODE, NODE_GW, PUT, {6: "EU"}, t=T0 - 100)),
               s(rop(NODE, NODE_GW2, PUT, {6: "US"}, t=T0 - 100))]

    def case(name, comment, build, res_extra=None, creator="resadmin", author="resadmin", now=NOW_R, expect_bad=()):
        r_op, rid = resource(creator, nonce, res_extra, author=author)
        ops = build(r_op, rid)
        allops = holders + [r_op] + ops
        log = Log(CHAIN_R, [enc(m) for m in allops], now)
        st = log.statuses()
        bad_set = {len(holders) + 1 + i for i in expect_bad}
        assert all((s == "ok") == (i not in bad_set) for i, s in enumerate(st)), (name, st)
        cases.append(log_case(name, comment, allops, now=now, orders=perms(len(allops)), chain=CHAIN_R,
                              aums=AUMS_R, seats=True))

    def rel(rid, idx, epoch, t, state=3, extra=None, deps=None, author="resadmin"):
        return lease_put(rid, idx, epoch, {7: state} | (extra or {}), t=t, deps=deps, author=author)

    def chain_of(rid, r, steps, idx=0, author="resadmin"):
        out, prev_rel = [], None
        for epoch, holder, ta, tr, extra in steps:
            deps = hs(r) + ([op_hash(prev_rel)] if prev_rel else [])
            a = assign(rid, idx, epoch, holder, t=ta, deps=deps, extra=extra, author=author)
            out.append(a)
            prev_rel = None
            if tr is not None:
                prev_rel = rel(rid, idx, epoch, tr, deps=hs(a))
                out.append(prev_rel)
        return out

    T = T0
    loan_res = {8: 2, 32: {1: True}}

    def loan_of_loan(r, rid):
        a0 = assign(rid, 0, 0, D1, t=T + 10, deps=hs(r), extra={11: USER_ID})
        r0 = rel(rid, 0, 0, T + 20, state=3, deps=hs(a0))
        a1 = assign(rid, 0, 1, D2, t=T + 30, deps=hs(r, r0), extra={11: USER_ID, 14: 0})
        r1 = rel(rid, 0, 1, T + 40, state=3, deps=hs(a1))
        a2 = assign(rid, 0, 2, D3, t=T + 50, deps=hs(r, r1), extra={11: USER_ID, 14: 1})
        return [a0, r0, a1, r1, a2]
    case("loan-of-loan", "A loan epoch cannot branch off another loan epoch (seat_rebind_blocked)",
         loan_of_loan, res_extra=loan_res)

    def loan_wrong_epoch(r, rid):
        a0 = assign(rid, 0, 2, D1, t=T + 10, deps=hs(r), extra={11: USER_ID})
        r0 = rel(rid, 0, 2, T + 20, state=3, deps=hs(a0))
        a1 = assign(rid, 0, 3, D2, t=T + 30, deps=hs(r, r0), extra={11: USER_ID, 14: 1})
        return [a0, r0, a1]
    case("loan-wrong-epoch", "loan_of_epoch != epoch(cur) raises seat_rebind_blocked",
         loan_wrong_epoch, res_extra=loan_res)

    def manual_only_own(r, rid):
        a0 = assign(rid, 0, 0, GW, t=T + 10, deps=hs(r))
        r0 = rel(rid, 0, 0, T + 20, deps=hs(a0))
        a1 = assign(rid, 0, 1, GW2, t=T + 30, author="delegate", deps=hs(r, r0))
        return [a0, r0, a1]
    case("manual-only-own-allowed", "rebind_policy manual_only allows res:write@own on its own resource",
         manual_only_own, res_extra={21: 2}, creator="delegate", author="delegate")
    case("manual-only-own-other", "res:write@own cannot rebind another creator's resource (rejected as not_owner)",
         manual_only_own, res_extra={21: 2}, creator="resadmin", author="resadmin", expect_bad=(2,))

    def revoked_rebind(r, rid):
        return (chain_of(rid, r, [(0, GW, T + 10, T + 20, None), (1, GW2, T + 30, None, None)])
                + [s(rop(NODE, NODE_GW, REVOKE, t=T + 25))])
    case("holder-gone-keeps-rebind-never", "Revoking the holder does not lift rebind_policy never",
         revoked_rebind, res_extra={21: 1})
    case("holder-gone-keeps-cooldown", "Revoking the holder does not lift cooldown_sec",
         revoked_rebind, res_extra={22: 60})

    def loan_budget(r, rid):
        a0 = assign(rid, 0, 0, D1, t=T + 10, deps=hs(r), extra={11: USER_ID})
        r0 = rel(rid, 0, 0, T + 20, state=3, deps=hs(a0))
        a1 = assign(rid, 0, 1, D2, t=T + 30, deps=hs(r, r0), extra={11: USER_ID, 14: 0})
        r1 = rel(rid, 0, 1, T + 40, state=3, deps=hs(a1))
        a2 = assign(rid, 0, 2, D1, t=T + 50, deps=hs(r, r1), extra={11: USER_ID})
        r2 = rel(rid, 0, 2, T + 60, state=3, deps=hs(a2))
        a3 = assign(rid, 0, 3, D2, t=T + 70, deps=hs(r, r2), extra={11: USER_ID})
        return [a0, r0, a1, r1, a2, r2, a3]
    case("source-budget-loan-and-return",
         "Loan and return consume the default 2 sources per 30 days; epoch 3 raises seat_source_budget",
         loan_budget, res_extra=loan_res)

    case("capacity-unlimited", "capacity_mode unlimited (3) compiles high seat_idx without shedding",
         lambda r, rid: [assign(rid, 5, 0, GW, t=T + 10, deps=hs(r))], res_extra={9: 3, 10: None})
    case("capacity-unknown-explicit", "capacity_mode unknown (2) with explicit capacity 2 sheds seat 2 only",
         lambda r, rid: [assign(rid, 1, 0, GW, t=T + 10, deps=hs(r)),
                         assign(rid, 2, 0, GW2, t=T + 10, deps=hs(r))], res_extra={9: 2, 10: 2})
    case("state-draining-cooldown-released", "draining is compiled; cooldown and released are not compiled",
         lambda r, rid: [assign(rid, 0, 0, GW, state=4, t=T + 10, deps=hs(r)),
                         assign(rid, 1, 0, GW, state=2, t=T + 10, deps=hs(r)),
                         assign(rid, 2, 0, GW, state=3, t=T + 10, deps=hs(r))], res_extra={9: 3, 10: None})

    write("oplog/seat_limits", "Additive negative and boundary seat-limit vectors (spec/oplog/README.md §5.4): "
          "loan-of-loan, loan_of_epoch mismatch, manual_only with res:write@own, revoked holder keeping "
          "rebind_policy/cooldown_sec, loan+return consuming source budget, capacity modes, and seat states.",
          cases, spec=SPEC_RES)


# ---- authority_list.json (README §5.5; spec/proto/authority/README.md §4.8) -------------

class Recipient(Log):
    """A recipient holds only the bundle's chain: §6 steps 4, 5 and 8 do not apply."""

    def valid(self, h, seen=()):
        return True


def accept_list(chain, now, raw, stored=None):
    """spec/proto/authority §4.8: result of one AuthorityList op against the stored one."""
    try:
        m = decode(raw)
    except Fail as e:
        return {"error": e.code}
    if m[2] != chain.genesis:
        return {"error": "wrong_network"}
    if m[9][1][1] != AUTHLIST:
        return {"error": "not_authority_list"}
    status = Recipient(chain, [raw], now).status(m)
    if status != "ok":
        return {"error": status}
    h = op_hash(m)
    if stored is not None:
        old = decode(stored)
        if op_hash(old) == h:
            return {"result": "unchanged", "op_hash": h.hex()}
        revoked = chain.aums[chain.head()]["state"].revoked.get(old[3][1]) == CH.FULL
        if not revoked and order_key(m, h) <= order_key(old, op_hash(old)):
            return {"error": "stale_list"}
    return {"result": "accepted", "op_hash": h.hex()}


def usable_entries(chain, raw):
    nodes = set()
    for kd in chain.aums[chain.head()]["state"].keys.values():
        if issuer_node(kd) is not None and "bundle:issue" in kd[5]:
            nodes.add(issuer_node(kd))
    entries = decode(raw)[9][3][1]
    kept = [e for e in entries if e[1] in nodes] or entries
    return [e[1].hex() for e in kept]


def al_path(name):
    """A fake secret base path derived from a public seed."""
    return "/" + base64.urlsafe_b64encode(blake(b"meshvpn url vectors, public seed: " + name.encode())[:16]) \
        .rstrip(b"=").decode("ascii")


AL_NODE = {n: blake(b"authority list node " + n.encode()) for n in "abcd"}
AL_NODE = dict(zip("abcd", sorted(AL_NODE.values())))   # names follow node_id order


def al_entry(n, *urls, sign_key=None):
    urls = urls or ("https://192.0.2.%d:8443%s" % (10 + "abcd".index(n), al_path("api " + n)),)
    return {1: AL_NODE[n], 2: sign_key or CH.public_of(seed("authority " + n)),
            3: [{1: u} if isinstance(u, str) else u for u in urls]}


def al_chain():
    """build_chain() plus: list admin keys (one later removed forward, one full) and the issuer
    keys of authorities a and b; c's issuer key is removed, d never had one."""
    for n in ("lister", "lister2"):
        SEEDS[n] = seed(n)
        KID[n] = CH.key_id(1, CH.public_of(SEEDS[n]))
        PUB[n] = CH.public_of(SEEDS[n])
    CH.CLOCK[0] = 100 << 16
    a, hs = list(AUMS), [CH.aum_hash(x) for x in AUMS]

    def push(kind, **f):
        a.append(CH.signed(CH.aum(kind, hs[-1], **f), "root"))
        hs.append(CH.aum_hash(a[-1]))

    push(CH.ADDKEY, key=owner_kd("lister", ["network:write"]))
    push(CH.ADDKEY, key=owner_kd("lister2", ["network:write"]))
    for n in "abc":
        PUB["issuer " + n] = CH.public_of(seed("issuer " + n))
        push(CH.ADDKEY, key=CH.keydef("root", CH.SERVICE, 0, ["awg:lease", "bundle:issue"],
                                      "authority " + AL_NODE[n].hex(), public=PUB["issuer " + n]))
    push(CH.REMOVEKEY, key_id=CH.key_id(1, PUB["issuer c"]), revoke={1: CH.FORWARD})
    before = list(a)
    push(CH.REMOVEKEY, key_id=KID["lister"], revoke={1: CH.FORWARD})
    push(CH.REMOVEKEY, key_id=KID["lister2"], revoke={1: CH.FULL})

    def model(aums):
        c = CH.Chain()
        for m in aums:
            assert c.add(enc(m)) == "ok"
        return c

    return (a, model(a), hs[-1]), (before, model(before), CH.aum_hash(before[-1]))


def gen_authority_list():
    (aums, chain, head), (aums0, chain0, head0) = al_chain()
    cases = []

    def lop(entries, *, signer=OWNER, t=100, th=None, seq=1, **kw):
        return s(op(AUTHLIST, kw.pop("eid", GEN_HASH), PUT, {1: entries}, t=t, author=signer,
                    th=th or head, seq=seq, **kw), signer)

    def acc(name, comment, raw, want, stored=None, c=None, now=NOW):
        a_, ch_ = (aums0, chain0) if c else (aums, chain)
        raw = raw if isinstance(raw, bytes) else enc(raw)
        got = accept_list(ch_, now, raw, None if stored is None else enc(stored))
        assert got.get("error", got.get("result")) == want, (name, got)
        inp = {"kind": "accept", "aums": [enc(m).hex() for m in a_], "now": now, "op": raw.hex()}
        if stored is not None:
            inp["stored"] = enc(stored).hex()
        cases.append({"name": name, "comment": comment, "input": inp, "expect": got})

    full = [al_entry("a"), al_entry("b", "https://198.51.100.7" + al_path("api b"),
                                    {1: "https://auth.example.net" + al_path("api b"), 2: True}),
            al_entry("d", "https://[2001:db8::1]:8443" + al_path("api d"))]
    good = lop(full)
    newer = lop([al_entry("a")], t=200)
    acc("first-list", "no stored list: secret paths, IPv6, DNS with webpki", good, "accepted")
    acc("newer", "later Time replaces the stored list", newer, "accepted", stored=good)
    acc("same-op", "the stored op again", good, "unchanged", stored=good)
    acc("rollback", "older than the stored list", good, "stale_list", stored=newer)
    tie = sorted([lop([al_entry("a")]), lop([al_entry("b")])], key=op_hash)
    acc("tie-hash-greater", "equal Time and Author: the greater op_hash wins", tie[1], "accepted", stored=tie[0])
    acc("tie-hash-smaller", "equal Time and Author: the smaller op_hash loses", tie[0], "stale_list", stored=tie[1])
    acc("path-without-secret", "a URL with no base path is valid (migration)",
        lop([al_entry("a", "https://192.0.2.10:8443")]), "accepted")
    acc("future", "Time more than 5 minutes ahead", lop(full, t=NOW_T + DELTA + 1), "future")
    acc("decode-error", "not an op record", enc({1: 1}), "missing_field")
    acc("wrong-network", "op of another network",
        lop(full, net=blake(b"other network"), eid=blake(b"other network")), "wrong_network")
    acc("not-a-list", "a Network op in the list field",
        s(op(NETWORK, GEN_HASH, PUT, NETWORK_FIELDS, th=head)), "not_authority_list")
    acc("tombstone", "only Put is defined", s(op(AUTHLIST, GEN_HASH, TOMB, th=head)), "unsupported_body")
    acc("revoke", "only Put is defined", s(op(AUTHLIST, GEN_HASH, REVOKE, th=head)), "unsupported_body")
    forged = dict(good)
    forged[23] = [[forged[23][0][0], flip(forged[23][0][1])]]
    acc("bad-signature", "altered signature", forged, "bad_signature")
    acc("no-scope", "signer without network:write", lop(full, signer="nouser"), "no_scope")
    acc("issuer-key-cannot-sign", "an authority issuer key is not an author of lists",
        signed_by_seed(op(AUTHLIST, GEN_HASH, PUT, {1: full}, th=head), seed("issuer a")), "no_scope")
    acc("unknown-signer", "key not in the chain at TrustHead", lop(full, signer="lister", th=GEN_HASH),
        "not_authorized")
    acc("forward-removed-old-head", "forward removal keeps ops made before it",
        lop(full, signer="lister", th=head0), "accepted")
    acc("forward-removed-new-head", "the removed key is unknown at the new head",
        lop(full, signer="lister"), "not_authorized")
    stolen = lop([al_entry("b")], signer="lister2", t=300, th=head0)
    acc("floor-while-key-active", "the stored list of an active admin sets the version floor",
        lop(full, th=head0), "stale_list", stored=stolen, c=True)
    acc("floor-dropped-after-full-revocation", "the stored list's author is revoked in full mode",
        good, "accepted", stored=stolen)
    acc("revoked-author", "a list signed by a fully revoked key is rejected", stolen, "author_revoked")

    def bad(name, comment, entries, **kw):
        acc(name, comment, lop(entries, **kw), "bad_body")

    a = al_entry("a")
    bad("empty-list", "an empty list is invalid", [])
    bad("too-many-entries", "33 entries", [{1: bytes([i]) * 32, 2: a[2], 3: a[3]} for i in range(33)])
    bad("unsorted-entries", "entries not ascending by node_id", [al_entry("b"), a])
    bad("duplicate-node", "one node_id twice", [a, a])
    bad("short-sign-key", "sign_key of 31 bytes", [al_entry("a", sign_key=b"k" * 31)])
    bad("no-urls", "urls empty", [{1: a[1], 2: a[2], 3: []}])
    bad("five-urls", "more than 4 urls", [al_entry("a", *["https://192.0.2.%d" % i for i in range(1, 6)])])
    bad("unsorted-urls", "urls not ascending", [al_entry("a", "https://192.0.2.2", "https://192.0.2.1")])
    bad("http-url", "scheme must be https", [al_entry("a", "http://192.0.2.10:8443")])
    bad("url-query", "query is not allowed", [al_entry("a", "https://192.0.2.10/p?x=1")])
    bad("url-userinfo", "userinfo is not allowed", [al_entry("a", "https://u@192.0.2.10")])
    bad("url-trailing-slash", "trailing slash is not canonical", [al_entry("a", "https://192.0.2.10/p/")])
    bad("url-dot-segment", "dot segment", [al_entry("a", "https://192.0.2.10/p/..")])
    bad("url-port-range", "port above 65535", [al_entry("a", "https://192.0.2.10:65536")])
    bad("url-too-long", "257 bytes", [al_entry("a", "https://192.0.2.10/" + "p" * 238)])
    bad("webpki-false-written", "an empty optional field is omitted, never written",
        [al_entry("a", {1: "https://192.0.2.10", 2: False})])
    bad("wrong-entity-id", "id must be network_id", full, eid=blake(b"not the network"))
    bad("with-deps", "an AuthorityList op has no Deps", full, deps=[blake(b"dep")])
    acc("missing-entries-field", "Put without field 1",
        s(op(AUTHLIST, GEN_HASH, PUT, {2: 1}, th=head)), "bad_body")

    def usable(name, comment, entries, want):
        raw = enc(lop(entries))
        got = usable_entries(chain, raw)
        assert got == [AL_NODE[n].hex() for n in want], (name, got)
        cases.append({"name": name, "comment": comment,
                      "input": {"kind": "usable", "aums": [enc(m).hex() for m in aums], "op": raw.hex()},
                      "expect": {"node_ids": got}})

    every = [al_entry(n) for n in "abcd"]
    usable("skip-without-issuer-key", "c's issuer key was removed, d never had one", every, "ab")
    usable("filter-would-empty", "no entry has an issuer key: the filter is ignored",
           [al_entry("c"), al_entry("d")], "cd")

    def state(name, comment, ops, codes):
        c = log_case(name, comment, ops, expect=codes, chain=chain, aums=aums,
                     orders=[list(range(len(ops)))[::-1]])
        c["input"] = dict(kind="state", **c["input"])
        cases.append(c)

    state("latest-put-wins", "the winning op is the one an authority attaches", [good, newer], ["ok", "ok"])
    state("invalid-newer-ignored", "a newer invalid list does not replace a valid one",
          [good, lop([], t=200)], ["ok", "bad_body"])

    write("oplog/authority_list",
          "AuthorityList (entity 12): recipient acceptance, version floor, usable entries and the "
          "winning op (spec/oplog/README.md §5.5, spec/proto/authority/README.md §4.8).", cases,
          spec="spec/oplog/README.md §5.5; spec/proto/authority/README.md §4.8; ADR-0042")


def signed_by_seed(m, sk):
    kid = CH.key_id(1, CH.public_of(sk))
    out = dict(m)
    out[3] = {1: kid, 2: m[3][2]}
    out[23] = [[kid, sign(sk, sig_msg(op_hash(out)))]]
    return out


NOW_T = NOW >> 16


def main():
    CH.self_test()
    gen_encoding()
    gen_validate()
    gen_merge()
    gen_resources()
    gen_seats()
    gen_seat_limits()
    gen_authority_list()
    check = "--check" in sys.argv[1:]
    bad = False
    for name, text in sorted(OUTPUTS.items()):
        path = os.path.join(OUT, name)
        if check:
            try:
                with open(path, encoding="utf-8") as f:
                    same = f.read() == text
            except FileNotFoundError:
                same = False
            if not same:
                print("oplog vectors: %s differs from generator output" % name)
                bad = True
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

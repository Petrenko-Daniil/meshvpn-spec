#!/usr/bin/env python3
"""Independent reader for the oplog vectors (spec/oplog/README.md, v0-draft).

Reads every case of spec/vectors/oplog/*.json and recomputes the expected result from the input
bytes alone. It shares no code with gen_reference.py or the chain generator: the op checks, the
linear chain model, the merge and the canonical encoder of the State are written here again from
the README. Strict CBOR decoding with byte spans and ZIP-215 verification come from the bundle
reader (itself independent of every generator). op_hash is computed from byte spans of the input
(the record without field 23), not by re-encoding decoded values.

Usage: python3 -I read_reference.py      # exit 1 and list the cases that do not match
"""

import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("oplog_bundle_reader", os.path.join(HERE, "../bundle/read_reference.py"))
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

Err, cbor_decode, without_sigs, blake256, L, ed_verify = R.Err, R.cbor_decode, R.without_sigs, R.blake256, R.L, R.ed_verify
Map, Arr = R.Map, R.Arr


# ---- canonical encoder (for the State record) ------------------------------------------

def hd(major, n):
    for lim, ai, w in ((24, None, 0), (1 << 8, 24, 1), (1 << 16, 25, 2), (1 << 32, 26, 4), (1 << 64, 27, 8)):
        if n < lim:
            return bytes([major << 5 | (n if ai is None else ai)]) + (n.to_bytes(w, "big") if w else b"")
    raise ValueError(n)


def cb(v):
    if v is True or v is False:
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return hd(0, v) if v >= 0 else hd(1, -1 - v)
    if isinstance(v, bytes):
        return hd(2, len(v)) + v
    if isinstance(v, str):
        return hd(3, len(v.encode())) + v.encode()
    if isinstance(v, list):
        return hd(4, len(v)) + b"".join(cb(x) for x in v)
    if isinstance(v, dict):
        kv = sorted((cb(k), cb(x)) for k, x in v.items())
        return hd(5, len(kv)) + b"".join(a + b for a, b in kv)
    raise TypeError(type(v))


# ---- chain: a valid linear AUM path (kinds 1-4, 8) ------------------------------------------

def key_id(kd):
    return blake256(L("key-id") + kd[1].to_bytes(8, "big") + R.lpref(kd[2]))


def read_chain(aums):
    keys, revoked, at, path = {}, {}, {}, []
    for raw in aums:
        a = cbor_decode(raw)
        h = blake256(without_sigs(raw, a))
        kind = a[2]
        if kind in (1, 2):
            keys[key_id(a[4])] = a[4]
        elif kind == 3:
            keys.pop(a[5], None)
            revoked[a[5]] = max(revoked.get(a[5], 0), a[7][1])
        elif kind == 4:
            kd = dict(keys[a[5]])
            kd[4], kd[5] = a[6][1], a[6][2]
            keys[a[5]] = kd
        elif kind != 8:
            raise SystemExit("oplog/read_reference: AUM kind %d not supported" % kind)
        at[h] = dict(keys)
        path.append(h)
    return {"network": path[0], "at": at, "revoked": revoked}


# ---- op decode (README §2) ------------------------------------------------------------------

def u(v):
    return type(v) is int and v >= 0


REQ = {"op": {1, 2, 3, 4, 6, 7, 9, 23}, "signer": {1, 2}, "body": {1, 2}, "ref": {1, 2}}


def need(m, kind):
    if type(m) is not Map or not all(u(k) for k in m):
        raise Err("type")


def parse(raw):
    op = cbor_decode(raw)
    need(op, "op")
    # types and presence, field by field in key order (first failing field gives the code)
    types = {1: "u", 2: "b", 3: "signer", 4: "u", 5: "b", 6: "b", 7: "u", 9: "body", 10: "bl", 23: "sg"}
    for f in sorted(set(types) | REQ["op"]):
        if f not in op:
            if f in REQ["op"]:
                raise Err("missing_field")
            continue
        v, t = op[f], types[f]
        if t == "u" and not u(v) or t == "b" and type(v) is not bytes:
            raise Err("type")
        if t == "signer":
            need(v, "signer")
            for g in (1, 2):
                if g not in v:
                    raise Err("missing_field")
            if type(v[1]) is not bytes or not u(v[2]):
                raise Err("type")
        if t == "body":
            need(v, "body")
            for g in (1, 2, 3):
                if g not in v:
                    if g in REQ["body"]:
                        raise Err("missing_field")
                    continue
                if g == 1:
                    need(v[1], "ref")
                    for x in (1, 2):
                        if x not in v[1]:
                            raise Err("missing_field")
                    if not u(v[1][1]) or type(v[1][2]) is not bytes:
                        raise Err("type")
                if g == 2 and not u(v[2]):
                    raise Err("type")
                if g == 3:
                    if type(v[3]) is not Map or not all(u(k) for k in v[3]):
                        raise Err("type")
                    if not v[3]:
                        raise Err("non_canonical_record")
        if t == "bl":
            if type(v) is not Arr or any(type(x) is not bytes for x in v):
                raise Err("type")
            if not v:
                raise Err("non_canonical_record")
        if t == "sg" and (type(v) is not Arr or any(type(p) is not Arr or len(p) != 2 or
                                                   any(type(x) is not bytes for x in p) for p in v)):
            raise Err("type")
        if t == "b" and f == 5 and not v:
            raise Err("non_canonical_record")
    if op[1] != 1:
        raise Err("bad_version")
    b32 = [op[2], op[6], op[3][1]] + ([op[5]] if 5 in op else []) + list(op.get(10, [])) + [p[0] for p in op[23]]
    if any(len(x) != 32 for x in b32) or any(len(p[1]) != 64 for p in op[23]) or not 0 < len(op[9][1][2]) <= 32:
        raise Err("bad_length")
    if op[4] == 0 or op[9][2] == 0 or op[9][1][1] == 0 or (5 in op) != (op[4] > 1) or len(op[23]) == 0:
        raise Err("bad_value")
    for xs in (list(op.get(10, [])), [p[0] for p in op[23]]):
        for i in range(1, len(xs)):
            if not xs[i - 1] < xs[i]:
                raise Err("bad_order")
    return op, blake256(without_sigs(raw, op))


# ---- validation (README §6) ---------------------------------------------------------------

RIGHTS = {(1, 1): "network:write", (12, 1): "network:write", (2, 1): "nodes:write", (2, 2): "nodes:write", (2, 5): "nodes:revoke",
          (3, 1): "nodes:write", (3, 2): "nodes:write", (4, 1): "users:write", (4, 2): "users:write",
          (5, 1): "users:write", (5, 2): "users:write", (5, 5): "users:write",
          (6, 1): "awg:lease", (6, 2): "awg:lease",
          (7, 1): "res:write", (7, 2): "res:write", (7, 5): "res:write",
          (8, 1): "res:lease", (8, 2): "res:lease", (9, 1): "users:write", (9, 2): "users:write",
          (10, 1): "res:policy", (10, 2): "res:policy", (11, 1): "res:policy", (11, 2): "res:policy"}
# (4, 1) User Put and (5, 1) Device Put may also be authorized by the narrower "users:create" scope
# (README §5.2, §6 steps 3, 8c); see CREATE_SCOPE_ACTIONS and Reader.create_ok below.
CREATE_SCOPE_ACTIONS = {(4, 1), (5, 1)}


def asc(xs):
    return all(xs[i - 1] < xs[i] for i in range(1, len(xs)))


def is_text(v):
    return type(v) is str


def texts(v):
    return type(v) is Arr and all(is_text(x) for x in v) and asc([x.encode() for x in v])


def u63(v):
    return type(v) is int and 0 <= v < (1 << 63)


def k4(v):
    return type(v) is bytes and len(v) == 4


def k16(v):
    return type(v) is bytes and len(v) == 16


def k32(v):
    return type(v) is bytes and len(v) == 32


def idref(v):
    return type(v) is bytes and 0 < len(v) <= 32


def smap(v):
    return type(v) is Map and all(is_text(k) and (type(x) in (str, bytes, bool) or u(x)) for k, x in v.items())


def reality_f(v):
    if type(v) is not Map or not all(u(k) for k in v) or 1 not in v or not k32(v[1]):
        return False
    if 2 in v:
        sids = v[2]
        if type(sids) is not Arr or len(sids) == 0:
            return False
        if not all(type(x) is bytes and 1 <= len(x) <= 8 for x in sids) or not asc(sids):
            return False
    return True


def hy2_f(v):
    if type(v) is not Map or not all(u(k) for k in v) or 1 not in v or not k32(v[1]):
        return False
    return 2 not in v or (type(v[2]) is bytes and 1 <= len(v[2]) <= 256)


def awg_f(v):
    if type(v) is not Map or not all(u(k) for k in v) or 1 not in v or not k32(v[1]):
        return False
    if 2 in v and not (is_text(v[2]) and len(v[2]) > 0):
        return False
    if 3 in v and not (is_text(v[3]) and len(v[3]) > 0):
        return False
    if 4 in v and not (smap(v[4]) and len(v[4]) > 0):
        return False
    return True


def ep(e):
    if type(e) is not Map or not {1, 2, 3, 4} <= set(e):
        return False
    return idref(e[1]) and type(e[2]) is bytes and len(e[2]) in (4, 16) and u(e[3]) and 0 < e[3] < 65536 \
        and idref(e[4]) and (5 not in e or idref(e[5]))


FIELDS = {
    1: {1: is_text, 2: is_text},
    2: {1: k32, 2: k32, 3: lambda v: texts(v) and "" not in v,
        4: lambda v: type(v) is bytes and len(v) in (4, 16),
        5: lambda v: type(v) is Arr and all(ep(e) for e in v) and asc([e[1] for e in v]), 6: is_text, 7: texts,
        8: reality_f, 9: hy2_f, 10: awg_f},
    3: {1: lambda v: is_text(v) and len(v) > 0, 2: smap},
    4: {1: is_text, 2: lambda v: v in (1, 2) and type(v) is int, 3: u63, 4: u63, 7: k32, 8: k16},
    5: {1: idref, 2: k32, 3: lambda v: type(v) is int and 1 <= v <= 4, 4: is_text,
        5: u63, 6: u63, 7: lambda v: type(v) is bool, 8: u63, 9: k32, 10: k16},
    6: {1: k32, 2: k16, 3: u63, 4: u63, 5: k4},
}
FIELDS[12] = {1: lambda v: list_entries(v)}

# ---- resource layer (README §5 entities 7..11, §5.3 records) -------------------------------

def rng(lo, hi):
    return lambda v: type(v) is int and lo <= v <= hi


U8, U16, U32, U63 = rng(0, 255), rng(0, 65535), rng(0, (1 << 32) - 1), u63


def chars(v, alphabet):
    return all(c in alphabet for c in v)


TAG_CH = set("abcdefghijklmnopqrstuvwxyz0123456789._:-")


def is_tag(v):
    return is_text(v) and 1 <= len(v) <= 64 and chars(v, TAG_CH)


def tags(v):
    return type(v) is Arr and all(is_tag(x) for x in v) and asc([x.encode() for x in v])


def label64(v):
    return is_text(v) and 1 <= len(v.encode()) <= 64


def bytes_list(lo, hi):
    return lambda v: type(v) is Arr and all(type(x) is bytes and lo <= len(x) <= hi for x in v) and asc(list(v))


def sealed(v):
    return type(v) is bytes and len(v) >= 40


def is_bool(v):
    return type(v) is bool


def cohort(v):
    if not is_text(v) or len(v) < 2 or not chars(v[:2], set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")):
        return False
    rest = v[2:]
    if rest == "":
        return True
    n = rest[3:]
    return rest[:3] == "/AS" and 1 <= len(n) <= 10 and chars(n, set("0123456789")) and n[0] != "0"


def record(spec, extra=None):
    """A §5.3 record: map with uint keys; unknown keys ignored; known keys typed."""
    def chk(v):
        if type(v) is not Map or not all(u(k) for k in v):
            return False
        if not all(f not in v or t(v[f]) for f, t in spec.items()):
            return False
        return extra is None or extra(v)
    return chk


SELECTOR = record({1: bytes_list(1, 32), 2: bytes_list(16, 16), 3: bytes_list(1, 32), 4: bytes_list(16, 16),
                   5: tags, 6: rng(1, 3)})
RES_SELECTOR = record({1: bytes_list(16, 16), 2: tags,
                       3: lambda v: type(v) is Arr and all(u63(x) for x in v) and asc(list(v))})
PERIOD = record({1: U63, 2: rng(1, 3), 3: rng(1, 366)},
                lambda v: 1 in v and 2 in v and ((3 in v) == (v[2] in (2, 3))))
LEND = record({1: is_bool, 2: SELECTOR, 3: is_bool, 4: U32, 5: U63, 6: rng(1, 2), 7: U32},
              lambda v: (7 in v) == (v.get(6, 1) == 2))
TIER = record({1: U32, 2: U32, 3: U32, 4: U32, 5: U63})
MONITOR = record({1: rng(1, 2), 2: TIER, 3: TIER, 4: TIER})
PACING_DEF = {1: 700000, 2: 750000, 3: 850000, 4: 950000}
PACING = record({1: rng(0, 10 ** 6), 2: rng(0, 10 ** 6), 3: rng(0, 10 ** 6), 4: rng(0, 10 ** 6), 5: rng(1, 2),
                 6: rng(0, 10 ** 6), 7: rng(1, (1 << 32) - 1), 8: rng(1, (1 << 32) - 1)},
                lambda v: v.get(1, 700000) <= v.get(2, 750000) <= v.get(3, 850000) <= v.get(4, 950000))
LOAN = record({1: is_bool, 2: U32, 3: U32, 4: U32, 5: U32, 6: U32})

FIELDS[2].update({11: bytes_list(16, 16), 12: rng(0, 100)})
FIELDS[4].update({5: bytes_list(16, 16), 6: tags})
FIELDS[7] = {1: label64, 2: lambda v: is_text(v) and 1 <= len(v) <= 64 and chars(v, set("abcdefghijklmnopqrstuvwxyz0123456789._-")),
             3: rng(1, 2), 4: rng(1, 2), 5: sealed, 6: U63, 7: U63, 8: rng(1, 2), 9: rng(1, 3), 10: rng(1, 65535),
             11: k16, 12: U16, 13: k32, 14: k16, 15: rng(1, 3), 16: PERIOD, 17: U63, 18: U63, 19: rng(1, 3),
             20: cohort, 21: rng(1, 3), 22: U63, 23: U63, 24: k32, 25: k32, 26: rng(900, 86400), 27: is_bool,
             28: rng(1, 3), 29: tags, 30: MONITOR, 31: PACING, 32: LOAN, 33: rng(0, 100), 34: U16,
             35: rng(1, (1 << 63) - 1)}
FIELDS[8] = {1: k16, 2: rng(0, 65534), 3: U63, 4: rng(1, 2), 5: idref, 6: U63, 7: rng(1, 4), 8: U63, 9: sealed,
             10: U63, 11: k16, 12: U63, 13: U63, 14: U63}
FIELDS[9] = {1: label64, 2: rng(1, 2), 3: U16, 4: tags}
FIELDS[10] = {1: label64, 2: RES_SELECTOR, 3: SELECTOR, 4: rng(1, 3), 5: rng(1, 2), 6: U16, 7: rng(1, 65535),
              8: lambda v: texts(v) and "" not in v,
              9: lambda v: type(v) is Arr and all(rng(1, 255)(x) for x in v) and len(set(v)) == len(v),
              10: LEND, 11: U63, 12: k32, 13: k16}
FIELDS[11] = {1: label64, 2: RES_SELECTOR, 3: rng(1, 2), 4: k16, 5: SELECTOR, 6: rng(0, 10 ** 6),
              7: rng(0, 10 ** 6), 8: rng(1, 65535), 9: rng(1, 3), 10: U63, 11: rng(1, 2), 12: k32, 13: k16}
CREATOR = {7: (13, 14, "resource-id"), 10: (12, 13, "policy-id"), 11: (12, 13, "pool-id"),
           4: (7, 8, "user-id"), 5: (9, 10, "device-id")}


# ---- AuthorityList (README §5.5), checked by hand rather than with a URL library ------------

ALNUM = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def list_url(u):
    if not is_text(u) or len(u.encode()) > 256 or not u.startswith("https://"):
        return False
    authority, slash, path = u[8:].partition("/")
    if authority.startswith("["):
        host, bracket, port = authority[1:].partition("]")
        if not bracket or not host or not chars(host, set("0123456789abcdefABCDEF:.")):
            return False
        if port and not port.startswith(":"):
            return False
        has_port, port = bool(port), port[1:]
    else:
        host, colon, port = authority.partition(":")
        has_port = bool(colon)
        if not host or not chars(host, ALNUM | set(".-")):
            return False
    if has_port and not (port and chars(port, set("0123456789")) and port[0] != "0" and int(port) <= 65535):
        return False
    return not slash or all(seg not in ("", ".", "..") and chars(seg, ALNUM | set("._~-"))
                            for seg in path.split("/"))


def list_entries(v):
    if type(v) is not Arr or not 1 <= len(v) <= 32:
        return False
    for e in v:
        if type(e) is not Map or not {1, 2, 3} <= set(e) or not k32(e[1]) or not k32(e[2]):
            return False
        urls = e[3]
        if type(urls) is not Arr or not 1 <= len(urls) <= 4:
            return False
        for x in urls:
            if type(x) is not Map or 1 not in x or not list_url(x[1]) or (2 in x and x[2] is not True):
                return False
        if not asc([x[1].encode() for x in urls]):
            return False
    return asc([e[1] for e in v])


def combos_ok(etype, f):
    if etype == 4:
        return not (4 in f and 3 not in f) and (7 in f) == (8 in f)
    if etype == 5:
        return not (8 in f and 6 not in f) and (9 in f) == (10 in f)
    if etype == 7:
        return not ((12 in f and 11 not in f) or ((13 in f) != (14 in f)) or (10 in f and f.get(9) == 3)
                    or (26 in f and f.get(4) == 2))
    if etype == 8:
        if (4 in f) != (5 in f) or (4 in f and not {1, 2, 3, 7} <= set(f)):
            return False
        if (6 in f) != (f.get(4) == 1) or (9 in f) != (10 in f):
            return False
        if 14 in f and not (3 in f and f[14] < f[3]):
            return False
        return not (f.get(4) == 2 and len(f[5]) != 32)
    if etype in (10, 11):
        if (12 in f) != (13 in f):
            return False
        return not (etype == 11 and 6 in f and 7 in f and f[7] < f[6])
    return True


def seat_lease_id(res, idx, epoch):
    return blake256(L("seat-lease") + R.lpref(res) + idx.to_bytes(8, "big") + epoch.to_bytes(8, "big"))


def issuer_node(kd):
    lab = kd.get(6)
    if kd.get(3) != 4 or not is_text(lab) or not lab.startswith("authority "):
        return None
    hx = lab[len("authority "):]
    if len(hx) != 64 or not chars(hx, set("0123456789abcdef")):
        return None
    return bytes.fromhex(hx)


def put_of(o, t, i):
    return o[9][2] == 1 and o[9][1][1] == t and o[9][1][2] == i and 3 in o[9]


class Reader:
    def __init__(self, ch, raws, now):
        self.ch, self.now = ch, now
        self.copies, self.ops = [], {}
        for raw in raws:
            try:
                op, h = parse(raw)
                self.copies.append((op, h, None))
                self.ops.setdefault(h, []).append(op)
            except Err as e:
                self.copies.append((None, None, e.code))
        self.cache = {}

    def ok(self, h, stack):
        if h not in self.ops or h in stack:
            return False
        if h not in self.cache:
            self.cache[h] = any(self.check(op, h, stack | {h}) == "ok" for op in self.ops[h])
        return self.cache[h]

    def check(self, op, h, stack=frozenset()):
        ch = self.ch
        if op[2] != ch["network"]:
            return "wrong_network"
        if 8 in op:
            return "unsupported_delegation"
        if op[6] not in ch["at"]:
            return "unknown_trust_head"
        kid = op[3][1]
        kd = ch["at"][op[6]].get(kid)
        if kd is None:
            return "not_authorized"
        if not any(p[0] == kid and ed_verify(kd[2], L("op") + h, p[1]) for p in op[23]):
            return "bad_signature"
        if ch["revoked"].get(kid) == 2:
            return "author_revoked"
        if kd.get(7, 0) and op[7] > kd[7]:
            return "key_expired"
        etype, action = op[9][1][1], op[9][2]
        right = RIGHTS.get((etype, action))
        if right is None:
            return "unsupported_body"
        own_only, create_only = False, False
        if right not in kd[5]:
            if right.startswith("res:") and right + "@own" in kd[5]:
                own_only = True
            elif (etype, action) in CREATE_SCOPE_ACTIONS and "users:create" in kd[5]:
                create_only = True
            else:
                return "no_scope"
        if 5 in op and op[5] in self.ops:
            p = self.ops[op[5]][0]
            if p[3][1] != kid or p[3][2] != op[3][2] or p[4] + 1 != op[4]:
                return "bad_prev"
        for d in op.get(10, []):
            if not self.ok(d, stack):
                return "missing_deps"
        if (op[7] >> 16) - (self.now >> 16) > 300_000:
            return "future"
        fields = op[9].get(3)
        if (action == 1) != (fields is not None):
            return "bad_body"
        if etype in (1, 12) and op[9][1][2] != op[2]:
            return "bad_body"
        if etype == 12 and (1 not in (fields or {}) or 10 in op):
            return "bad_body"
        eid = op[9][1][2]
        if etype in (6, 8) and len(eid) != 32 or etype in (7, 9, 10, 11) and len(eid) != 16:
            return "bad_body"
        for f, v in (fields or {}).items():
            if f in FIELDS[etype] and not FIELDS[etype][f](v):
                return "bad_body"
        if fields and not combos_ok(etype, fields):
            return "bad_body"
        if etype == 6 and fields and {1, 2, 3, 4} <= set(fields):
            want_id = blake256(L("awg-lease") + R.lpref(fields[1]) + R.lpref(fields[2])
                               + fields[3].to_bytes(8, "big") + fields[4].to_bytes(8, "big"))
            if eid != want_id:
                return "bad_body"
        if etype == 8 and fields and {1, 2, 3} <= set(fields):
            if eid != seat_lease_id(fields[1], fields[2], fields[3]):
                return "bad_body"
        if etype in CREATOR and fields:
            fk, fn, lab = CREATOR[etype]
            if fk in fields and eid != blake256(L(lab) + R.lpref(fields[fk]) + R.lpref(fields[fn]))[:16]:
                return "bad_body"
        deps = [self.ops[d][0] for d in op.get(10, [])]
        if own_only and not self.owner_ok(op, etype, eid, kid, deps):
            return "not_owner"
        if create_only and not self.create_ok(etype, fields, kid, deps):
            return "not_creator"
        node = issuer_node(kd) if etype == 8 else None
        if node is not None:
            ident = self.identity(op, eid, deps)
            if ident is None or not any(put_of(d, 7, ident[0]) and d[9][3].get(24) == node for d in deps):
                return "not_allocator"
        return "ok"

    @staticmethod
    def identity(op, eid, deps):
        for o in [op] + deps:
            if put_of(o, 8, eid) and {1, 2, 3} <= set(o[9][3]):
                f = o[9][3]
                return f[1], f[2], f[3]
        return None

    def owner_ok(self, op, etype, eid, kid, deps):
        def created_by(t, i, ops):
            fk = CREATOR[t][0]
            return any(put_of(o, t, i) and o[9][3].get(fk) == kid for o in ops)
        if etype == 7:
            return created_by(7, eid, [op] + deps)
        if etype == 8:
            ident = self.identity(op, eid, deps)
            return ident is not None and created_by(7, ident[0], deps)
        if not created_by(etype, eid, [op] + deps):
            return False
        sel = (op[9].get(3) or {}).get(2)
        if sel is None:
            return True
        if sel.get(2) or sel.get(3):
            return False
        return all(created_by(7, rid, deps) for rid in sel.get(1, []))

    def create_ok(self, etype, fields, kid, deps):
        """README §6 step 8c: "users:create" self-creation check (User or Device Put only)."""
        f = fields or {}
        fk = CREATOR[etype][0]
        if f.get(fk) != kid:
            return False
        if etype != 5:
            return True
        user_id = f.get(1)
        if user_id is None:
            return False
        uck = CREATOR[4][0]
        return any(put_of(o, 4, user_id) and o[9][3].get(uck) == kid for o in deps)

    def statuses(self):
        return [err if op is None else self.check(op, h) for op, h, err in self.copies]

    def state(self):
        rev, ents = self.merged()
        st = {1: self.ch["network"], 2: [{1: t, 2: i, 3: ents[(t, i)]} for t, i in sorted(ents)]}
        if rev:
            st[3] = [[t, i] for t, i in sorted(rev)]
        return cb(st)

    def merged(self):
        rev, tomb, win = set(), {}, {}
        for h, copies in self.ops.items():
            if not self.ok(h, frozenset()):
                continue
            op = copies[0]
            ent = (op[9][1][1], op[9][1][2])
            key = (op[7], op[3][1], op[3][2], h)
            act = op[9][2]
            if act == 5:
                rev.add(ent)
            elif act == 2:
                if ent not in tomb or tomb[ent] < key:
                    tomb[ent] = key
            else:
                for f, v in op[9][3].items():
                    cur = win.get((ent, f))
                    if cur is None or cur[0] < key:
                        win[(ent, f)] = (key, v)
        ents = {}
        for (ent, f), (key, v) in win.items():
            if ent in rev or (ent in tomb and key <= tomb[ent]):
                continue
            ents.setdefault(ent, {})[f] = v
        return rev, ents


# ---- seat projection (README §5.4) ----------------------------------------------------------

def okey(o, h):
    return (o[7], o[3][1], o[3][2], h)


def phys(t):
    return t >> 16


def projection(rd):
    _, ents = rd.merged()
    valid = {h: c[0] for h, c in rd.ops.items() if rd.ok(h, frozenset())}

    def res_params(r):
        f = ents.get((7, r), {})
        delivery = f.get(8, 1)
        mode = f.get(9, 2)
        return {"rebind": f.get(21, 3), "cooldown": f.get(22, 0),
                "dwell": f.get(23, 604800 if delivery == 2 else 0),
                "loan": type(f.get(32)) is Map and f[32].get(1) is True,
                "max_src": f.get(34, 2), "src_period": f.get(35, 2592000), "status": f.get(28),
                "mode": mode, "capacity": f.get(10, 4 if mode == 2 else 0), "creator": f.get(13)}

    def has_seats(r):
        return (7, r) in ents and ents[(7, r)].get(3) == 1

    def holder(o):
        f = o[9][3]
        return (f[4], f[5]) + ((f[6],) if 6 in f else ())

    def holder_key(hd):
        return (hd[0], hd[1], (0,) if len(hd) == 2 else (1, hd[2]))

    def anchored(o):
        deps = [valid[d] for d in o.get(10, [])]
        r = o[9][3][1]
        return any(put_of(d, 7, r) and 3 in d[9][3] for d in deps) and all(o[7] > d[7] for d in deps)

    def ckey(h):
        o = valid[h]
        return (0 if anchored(o) else 1, o[7], h, holder_key(holder(o)))

    # assignments grouped by seat and epoch entity
    seats = {}
    for h, o in valid.items():
        if put_of(o, 8, o[9][1][2]) and 4 in o[9][3] and has_seats(o[9][3][1]):
            f = o[9][3]
            seats.setdefault((f[1], f[2]), {}).setdefault(o[9][1][2], []).append(h)

    views, alarms = [], []
    for (r, idx) in sorted(seats):
        P = res_params(r)
        eps = seats[(r, idx)]
        hop = {e: min(hs, key=ckey) for e, hs in eps.items()}

        def alarm(code, h):
            alarms.append((r, idx, code, h))

        # step 1
        for e, hs in eps.items():
            for h in hs:
                if h != hop[e] and holder(valid[h]) != holder(valid[hop[e]]):
                    alarm("seat_conflict", h)

        def state(e):
            return ents.get((8, e), {}).get(7, 3)

        def link(e, p):
            ls = [(okey(valid[d], d), d) for d in valid[hop[e]].get(10, [])
                  if put_of(valid[d], 8, p) and valid[d][9][3].get(7) in (2, 3)]
            return max(ls)[1] if ls else None

        links = {e: {p for p in eps if p != e and link(e, p) is not None} for e in eps}
        roots = [e for e in eps if not links[e]]
        decided = set()
        if not roots:
            for e in eps:
                alarm("seat_conflict", hop[e])
            continue
        roots.sort(key=lambda e: ckey(hop[e]))
        cur = roots[0]
        chain = [cur]
        decided.add(cur)
        for e in roots[1:]:
            alarm("seat_conflict", hop[e])
            decided.add(e)

        def T(e):
            return valid[hop[e]][7]

        def gone(e):
            hd = holder(valid[hop[e]])
            if hd[0] == 1:
                dev = ents.get((5, hd[1]))
                return dev is None or dev.get(5) != (hd[2] if len(hd) > 2 else None)
            if hd[0] == 2:
                return (2, hd[1]) not in ents
            return False  # holder_kind outside 1..2 cannot pass step 7c

        def budget(n_time):
            return sum(1 for e in chain[1:] if phys(T(e)) > phys(n_time) - 1000 * P["src_period"])

        while state(cur) in (2, 3):
            N = [n for n in eps if n not in decided and cur in links[n]]
            passed = []
            hc = valid[hop[cur]][9][3]
            for n in N:
                decided.add(n)
                hn = valid[hop[n]]
                fn = hn[9][3]
                Lh = link(n, cur)
                Lo = valid[Lh]
                code = None
                is_ret = 14 in hc
                is_loan = 14 in fn
                if not fn[3] > hc[3]:
                    code = "seat_rebind_blocked"
                elif is_ret and (len(chain) < 2 or holder(hn) != holder(valid[hop[chain[-2]]])):
                    code = "seat_rebind_blocked"
                elif is_loan and not (P["loan"] and 14 not in hc and fn[14] == hc[3] and Lo[9][3].get(7) == 3):
                    code = "seat_rebind_blocked"
                elif not (is_loan or is_ret) and (
                        P["rebind"] == 1 or P["rebind"] == 2 and not manual_ok(rd, hn, P["creator"])):
                    code = "seat_rebind_blocked"
                elif hn[7] < ents.get((8, cur), {}).get(8, 0) or not (is_loan or is_ret) and \
                        phys(hn[7]) < phys(Lo[7]) + 1000 * P["cooldown"]:
                    code = "seat_rebind_blocked"
                elif not (is_loan or is_ret) and not gone(cur) and phys(hn[7]) < phys(T(cur)) + 1000 * P["dwell"]:
                    code = "seat_rebind_blocked"
                elif not gone(cur) and budget(hn[7]) >= P["max_src"]:
                    code = "seat_source_budget"
                if code:
                    alarm(code, hop[n])
                else:
                    passed.append(n)
            if not passed:
                break
            passed.sort(key=lambda e: ckey(hop[e]))
            cur = passed[0]
            chain.append(cur)
            for n in passed[1:]:
                alarm("seat_conflict", hop[n])
        for e in eps:
            if e not in decided:
                alarm("seat_rebind_blocked" if cur in links[e] else "seat_conflict", hop[e])

        hc = valid[hop[cur]][9][3]
        st = state(cur)
        na = ents.get((8, cur), {}).get(13)
        compiled = (st in (1, 4) and not gone(cur) and P["status"] in (None, 1)
                    and not (P["mode"] in (1, 2) and idx >= P["capacity"])
                    and (na is None or na > phys(rd.now) // 1000))
        views.append({1: r, 2: idx, 3: hc[3], 4: cur, 5: hop[cur], 6: st, 7: list(holder(valid[hop[cur]])),
                      8: compiled, 9: budget(T(cur))})

    out = {1: rd.ch["network"], 2: views}
    if alarms:
        out[3] = [list(a) for a in sorted(alarms, key=lambda a: (a[0], a[1], a[2].encode(), a[3]))]
    return cb(out)


def manual_ok(rd, o, creator):
    kd = rd.ch["at"][o[6]][o[3][1]]
    return "res:write" in kd[5] or ("res:write@own" in kd[5] and creator == o[3][1])


def run_encoding(c):
    raw = bytes.fromhex(c["input"]["op"])
    try:
        op, h = parse(raw)
    except Err as e:
        return {"result": e.code}
    return {"result": "ok", "unsigned": without_sigs(raw, op).hex(), "op_hash": h.hex(),
            "sig_msg": (L("op") + h).hex(), "author_key": op[3][1].hex()}


def run_log(c):
    ch = read_chain([bytes.fromhex(a) for a in c["input"]["aums"]])
    raws = [bytes.fromhex(o) for o in c["input"]["ops"]]
    r = Reader(ch, raws, c["input"]["now"])
    st = r.state()
    got = {"statuses": r.statuses(), "state": st.hex(), "digest": blake256(st).hex()}
    seats = "projection" in c["expect"]
    if seats:
        pj = projection(r)
        got["projection"], got["projection_digest"] = pj.hex(), blake256(pj).hex()
    for order in c["input"].get("orders", []):
        alt = Reader(ch, [raws[i] for i in order], c["input"]["now"])
        if alt.state() != st or seats and projection(alt) != pj:
            got["order_mismatch"] = order
            break
    return got


# ---- oplog/authority_list (spec/proto/authority/README.md §4.8) -----------------------------

class Recipient(Reader):
    def ok(self, h, stack):
        return True  # a recipient has no log: Deps are not looked up (§6 steps 4, 5, 8 skipped)


def order_key(o, h):
    return (o[7], o[3][1], o[3][2], h)


def run_accept(c):
    i = c["input"]
    ch = read_chain([bytes.fromhex(a) for a in i["aums"]])
    raw = bytes.fromhex(i["op"])
    try:
        op, h = parse(raw)
    except Err as e:
        return {"error": e.code}
    if op[2] != ch["network"]:
        return {"error": "wrong_network"}
    if op[9][1][1] != 12:
        return {"error": "not_authority_list"}
    status = Recipient(ch, [raw], i["now"]).check(op, h)
    if status != "ok":
        return {"error": status}
    if "stored" in i:
        old, old_h = parse(bytes.fromhex(i["stored"]))
        if old_h == h:
            return {"result": "unchanged", "op_hash": h.hex()}
        if ch["revoked"].get(old[3][1]) != 2 and not order_key(op, h) > order_key(old, old_h):
            return {"error": "stale_list"}
    return {"result": "accepted", "op_hash": h.hex()}


def run_usable(c):
    ch = read_chain([bytes.fromhex(a) for a in c["input"]["aums"]])
    head_keys = list(ch["at"].values())[-1]
    live = {issuer_node(kd) for kd in head_keys.values() if "bundle:issue" in kd[5]} - {None}
    op, _ = parse(bytes.fromhex(c["input"]["op"]))
    entries = op[9][3][1]
    kept = [e for e in entries if e[1] in live] or entries
    return {"node_ids": [e[1].hex() for e in kept]}


def run_authority_list(c):
    return {"accept": run_accept, "usable": run_usable, "state": run_log}[c["input"]["kind"]](c)


def main():
    if sys.argv[1:]:
        sys.exit("usage: read_reference.py")
    R.self_test()
    bad = total = 0
    for fn in ("encoding.json", "validate.json", "merge.json", "resources.json", "seats.json", "seat_limits.json",
               "authority_list.json"):
        if fn in ("resources.json", "seats.json") and not os.path.exists(os.path.join(HERE, fn)):
            print("oplog/read_reference: %s not present yet, skipped" % fn)
            continue
        with open(os.path.join(HERE, fn), encoding="utf-8") as f:
            suite = json.load(f)
        run = {"oplog/encoding": run_encoding, "oplog/authority_list": run_authority_list}.get(suite["suite"], run_log)
        for c in suite["cases"]:
            total += 1
            got = run(c)
            if got != c["expect"]:
                bad += 1
                print("oplog/read_reference: %s/%s: got %s" % (suite["suite"], c["name"], json.dumps(got)[:400]))
    print("oplog/read_reference: %d cases, %d mismatches" % (total, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

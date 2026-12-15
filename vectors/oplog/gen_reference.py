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

import importlib.util
import itertools
import json
import os
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/oplog/gen_reference.py"
SPEC = "spec/oplog/README.md; CONTROL_PLANE §4.3-4.7; ADR-0016, ADR-0018, ADR-0021, ADR-0027, ADR-0030"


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
DELTA = 300_000
U63_MAX = (1 << 63) - 1

SCOPES = {
    (NETWORK, PUT): "network:write",
    (NODE, PUT): "nodes:write", (NODE, TOMB): "nodes:write", (NODE, REVOKE): "nodes:revoke",
    (PROFILE, PUT): "nodes:write", (PROFILE, TOMB): "nodes:write",
    (USER, PUT): "users:write", (USER, TOMB): "users:write",
    (DEVICE, PUT): "users:write", (DEVICE, TOMB): "users:write", (DEVICE, REVOKE): "users:write",
    (AWGL, PUT): "awg:lease", (AWGL, TOMB): "awg:lease",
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
}


def body_ok(op):
    b = op[9]
    etype, eid, action, fields = b[1][1], b[1][2], b[2], b.get(3)
    if action == PUT and not fields or action != PUT and fields is not None:
        return False
    if etype == NETWORK and eid != op[2]:
        return False
    if etype == AWGL and len(eid) != 32:
        return False
    checks = FIELD_CHECKS[etype]
    if not all(f not in checks or checks[f](v) for f, v in (fields or {}).items()):
        return False
    # A grace window belongs to the generation change it is written with:
    # User.cred_grace (4) only together with cred_gen (3), Device.slot_grace (8) with slot_gen (6).
    if fields and (etype == USER and 4 in fields and 3 not in fields
                   or etype == DEVICE and 8 in fields and 6 not in fields):
        return False
    if etype == AWGL and fields and {1, 2, 3, 4} <= set(fields):
        if eid != lease_id(fields[1], fields[2], fields[3], fields[4]):
            return False
    return True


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
        if scope not in kd[5]:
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

    def statuses(self):
        return [err if op is None else self.status(op) for _, op, err in self.copies]

    def state(self):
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
        out, revoked = [], []
        for (t, i) in sorted(ents):
            e = ents[(t, i)]
            if e["revoked"]:
                revoked.append([t, i])
                continue
            vis = {f: v for f, (k, v) in e["fields"].items() if e["tomb"] is None or k > e["tomb"]}
            if vis:
                out.append({1: t, 2: i, 3: vis})
        st = {1: self.chain.genesis, 2: out}
        if revoked:
            st[3] = revoked
        return enc(st)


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


def write(suite, description, cases):
    names = [c["name"] for c in cases]
    assert len(names) == len(set(names)), suite
    OUTPUTS[suite.split("/")[1] + ".json"] = json.dumps({
        "suite": suite, "version": 1, "spec": SPEC, "generator": GEN,
        "description": description, "cases": cases}, indent=2, ensure_ascii=False) + "\n"


def log_case(name, comment, ops, now=NOW, orders=(), expect=None):
    raws = [m if isinstance(m, bytes) else enc(m) for m in ops]
    log = Log(CHAIN, raws, now)
    st, statuses = log.state(), log.statuses()
    if expect is not None:
        assert statuses == expect, (name, statuses)
    for o in orders:
        alt = Log(CHAIN, [raws[i] for i in o], now)
        assert alt.state() == st, (name, o)
    inp = {"aums": [enc(m).hex() for m in AUMS], "ops": [r.hex() for r in raws], "now": now}
    if orders:
        inp["orders"] = [list(o) for o in orders]
    return {"name": name, "comment": comment, "input": inp,
            "expect": {"statuses": statuses, "state": st.hex(), "digest": blake(st).hex()}}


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
    one("unsupported-entity", "Entity type 9 is unknown", s(op(9, b"x", PUT, {1: 1})), "unsupported_body")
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
        s(op(DEVICE, DEV_A, PUT, {9: [1, "x"]})), "ok")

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


def main():
    CH.self_test()
    gen_encoding()
    gen_validate()
    gen_merge()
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

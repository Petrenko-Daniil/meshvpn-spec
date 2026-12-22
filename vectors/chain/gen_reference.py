#!/usr/bin/env python3
"""Reference generator for the AUM trust chain (CONTROL_PLANE §3.4-3.7, ADR-0021).

Writes (next to this script):
- encoding.json         AUM kinds -> canonical CBOR, aum_hash, signed message; key_id
- encoding_errors.json  negative AUM decode/static-check cases (CONTROL_PLANE §3.4-3.5)
- validate.json         AUM sequences -> per-step result, head and chain state
- fork.json             branches from one parent -> winning head
- revoke.json           forward/full revocation, signer_status queries

Independent of the Go implementation under test (AGENTS.md section 4): plain
stdlib Python. Canonical CBOR is encoded and decoded by hand (RFC 8949 §4.2
plus ADR-0016); edwards25519 is written from RFC 8032 §5.1 in extended
coordinates; signatures are verified with ZIP 215 rules (lax decoding,
cofactored equation, S < L). Self-checks: RFC 8032 §7.1 tests 1-3.

The chain model below follows the text of §3.5 check by check, in the same
order, so every error code in the vectors is the first failing check.

Deterministic: keys come from fixed public seeds, no randomness, no clock.

Usage: python3 -I gen_reference.py           # rewrite the JSON files
       python3 -I gen_reference.py --check   # exit 1 if a file differs
"""

import hashlib
import json
import os
import struct
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/chain/gen_reference.py"
SPEC = "docs/CONTROL_PLANE.md §3.4-3.7; ADR-0016, ADR-0017, ADR-0021"

# ---- canonical CBOR ---------------------------------------------------------
# Python values: int >= 0 -> uint, bytes -> bstr, str -> tstr, list -> array,
# dict with int keys -> map, None -> null.


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
        if n < 1 << (8 * struct.calcsize(fmt)):
            return bytes([major << 5 | ai]) + struct.pack(fmt, n)
    raise ValueError("integer out of range")


def enc(v):
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


class DecodeError(Exception):
    pass


def dec(b):
    """Decode one well-formed definite-length item; re-encoding must give b."""
    def item(i):
        ib = b[i]
        major, ai = ib >> 5, ib & 31
        i += 1
        if major == 7:
            if ai in (20, 21, 22):
                return {20: False, 21: True, 22: None}[ai], i
            raise DecodeError("simple")
        if ai < 24:
            n = ai
        elif ai <= 27:
            size = 1 << (ai - 24)
            n = int.from_bytes(b[i:i + size], "big")
            i += size
        else:
            raise DecodeError("indefinite")
        if major == 0:
            return n, i
        if major == 1:
            return -1 - n, i
        if major == 2:
            return bytes(b[i:i + n]), i + n
        if major == 3:
            return b[i:i + n].decode("utf-8"), i + n
        if major == 4:
            out = []
            for _ in range(n):
                x, i = item(i)
                out.append(x)
            return out, i
        if major == 5:
            out = {}
            for _ in range(n):
                k, i = item(i)
                x, i = item(i)
                out[k] = x
            return out, i
        raise DecodeError("tag")
    v, end = item(0)
    if end != len(b) or enc(v) != b:
        raise DecodeError("not canonical CBOR (not produced by these vectors)")
    return v


# ---- edwards25519 / Ed25519 (RFC 8032), ZIP 215 verification ----------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
D2 = 2 * D % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENT = (0, 1, 1, 0)


def padd(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * D2 * t2 % P
    d = z1 * 2 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def pmul(k, p):
    r = IDENT
    while k:
        if k & 1:
            r = padd(r, p)
        p = padd(p, p)
        k >>= 1
    return r


def peq(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % P == 0 and (p[1] * q[2] - q[1] * p[2]) % P == 0


def decode_lax(b):
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    sign = n >> 255
    y = (n & ((1 << 255) - 1)) % P
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    vx2 = v * x * x % P
    if vx2 == u:
        pass
    elif vx2 == (-u) % P:
        x = x * SQRT_M1 % P
    else:
        return None
    if x & 1:
        x = P - x
    if sign:
        x = (-x) % P
    return (x, y, 1, x * y % P)


def pencode(p):
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


B = decode_lax((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def admission(pub):
    """ADR-0017 section 1; returns the first failing check or None."""
    if len(pub) != 32:
        return "bad_length"
    pt = decode_lax(pub)
    if pt is None:
        return "not_on_curve"
    if pencode(pt) != pub:
        return "non_canonical"
    if peq(pmul(8, pt), IDENT):
        return "small_order"
    return None


def h512(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    return a, h[32:]


def public_of(seed):
    return pencode(pmul(expand(seed)[0], B))


def sign(seed, msg, r_bytes=None):
    """RFC 8032 signature; with r_bytes, R is replaced by an alternative
    encoding of the same point (signature malleability under ZIP 215)."""
    a, prefix = expand(seed)
    pub = pencode(pmul(a, B))
    r = h512(prefix, msg) % L
    rb = pencode(pmul(r, B)) if r_bytes is None else r_bytes
    k = h512(rb, pub, msg) % L
    return rb + ((r + k * a) % L).to_bytes(32, "little")


def verify(pub, msg, sig):
    if len(sig) != 64:
        return False
    A, R = decode_lax(pub), decode_lax(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= L:
        return False
    k = h512(sig[:32], pub, msg) % L
    return peq(pmul(8, pmul(s, B)), pmul(8, padd(R, pmul(k, A))))


def self_test():
    for sk, pk, msg, sig in (
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ):
        sk, pk, msg, sig = (bytes.fromhex(v) for v in (sk, pk, msg, sig))
        assert public_of(sk) == pk and sign(sk, msg) == sig and verify(pk, msg, sig)
        assert not verify(pk, msg + b"x", sig)
    assert admission(bytes(32)) is not None


# ---- §5.1a primitives, hashes ------------------------------------------------

def lp(b):
    assert len(b) < 1 << 16
    return struct.pack(">H", len(b)) + b


def u64(n):
    return struct.pack(">Q", n)


def label(name):
    return lp(b"meshvpn/v1/" + name.encode("ascii"))


def blake(b):
    return hashlib.blake2b(b, digest_size=32).digest()


def key_id(ktype, public):
    return blake(label("key-id") + u64(ktype) + lp(public))


def unsigned_bytes(aum):
    return enc({k: v for k, v in aum.items() if k != 23})


def aum_hash(aum):
    return blake(unsigned_bytes(aum))


def sig_msg(h):
    return label("aum") + h


# ---- record schemas (§3.4) -----------------------------------------------------
# field -> (type, required). Types: uint, u8, u16, bytes, text, texts, or a
# nested schema name. Unknown fields are allowed everywhere and kept.

SCHEMAS = {
    "AUM": {1: ("u8", True), 2: ("u8", True), 3: ("bytes", False), 4: ("KeyDef", False),
            5: ("bytes", False), 6: ("KeyUpdate", False), 7: ("RevokeSpec", False),
            8: ("ChainParams", False), 9: ("ChainState", False), 10: ("uint", True),
            11: ("LogAnchor", False), 23: ("sigs", False)},
    "KeyDef": {1: ("u8", True), 2: ("bytes", True), 3: ("u8", True), 4: ("u16", True),
               5: ("texts", True), 6: ("text", False), 7: ("uint", False)},
    "KeyUpdate": {1: ("u16", True), 2: ("texts", True)},
    "ChainParams": {1: ("text", True), 2: ("u16", True)},
    "RevokeSpec": {1: ("u8", True)},
    "LogAnchor": {1: ("bytes", True), 2: ("bytes", True)},
    "ChainState": {1: ("ChainParams", True), 2: ("keydefs", True), 3: ("revoked", False),
                   4: ("LogAnchor", False)},
}
LIMIT = {"u8": 255, "u16": 65535, "uint": 2**64 - 1}


def empty(v):
    return v in (0, b"", "", []) and not isinstance(v, bool)


def check_value(t, v):
    """Returns 'type' or 'non_canonical_record' or None."""
    if v is None:
        return "non_canonical_record"
    if t in LIMIT:
        return None if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= LIMIT[t] else "type"
    if t == "bytes":
        return None if isinstance(v, bytes) else "type"
    if t == "text":
        return None if isinstance(v, str) else "type"
    if t == "texts":
        return None if isinstance(v, list) and all(isinstance(x, str) for x in v) else "type"
    if t == "sigs":
        ok = isinstance(v, list) and all(
            isinstance(e, list) and len(e) == 2 and all(isinstance(x, bytes) for x in e) for e in v)
        return None if ok else "type"
    if t == "keydefs":
        if not isinstance(v, list):
            return "type"
        for x in v:
            err = check_record("KeyDef", x)
            if err:
                return err
        return None
    if t == "revoked":
        ok = isinstance(v, list) and all(
            isinstance(e, list) and len(e) == 2 and isinstance(e[0], bytes)
            and isinstance(e[1], int) and not isinstance(e[1], bool) for e in v)
        return None if ok else "type"
    return check_record(t, v)


def check_record(name, m):
    if not isinstance(m, dict):
        return "type"
    if any(not isinstance(k, int) or isinstance(k, bool) or k < 0 for k in m):
        return "record_key"
    for f, (t, req) in sorted(SCHEMAS[name].items()):
        if f not in m:
            if req:
                return "non_canonical_record"
            continue
        v = m[f]
        if not req and empty(v):
            return "non_canonical_record"
        err = check_value(t, v)
        if err:
            return err
    return None


# ---- chain model (§3.5-3.7) ------------------------------------------------------

GENESIS, ADDKEY, REMOVEKEY, UPDATEKEY, UPDATEPARAMS, CHECKPOINT, ANCHORLOG, NOOP = range(1, 9)
KIND_FIELDS = {GENESIS: {4, 8}, ADDKEY: {4}, REMOVEKEY: {5, 7}, UPDATEKEY: {5, 6},
               UPDATEPARAMS: {8}, CHECKPOINT: {9}, ANCHORLOG: {11}, NOOP: set()}
PAYLOAD = {4, 5, 6, 7, 8, 9, 11}
FORWARD, FULL = 1, 2
CHAIN = "chain:*"


class State:
    def __init__(self, params, keys, revoked, anchor):
        self.params = dict(params)      # {1: name, 2: threshold}
        self.keys = dict(keys)          # key_id -> KeyDef map
        self.revoked = dict(revoked)    # key_id -> mode
        self.anchor = anchor            # LogAnchor map or None

    def copy(self):
        return State(self.params, {k: dict(v) for k, v in self.keys.items()}, self.revoked, self.anchor)

    def to_map(self):
        m = {1: dict(self.params), 2: [self.keys[k] for k in sorted(self.keys)]}
        if self.revoked:
            m[3] = [[k, self.revoked[k]] for k in sorted(self.revoked)]
        if self.anchor:
            m[4] = self.anchor
        return m

    def cbor(self):
        return enc(self.to_map())

    def chain_weight(self, kids):
        return sum(self.keys[k][4] for k in kids if k in self.keys and CHAIN in self.keys[k][5])

    def manageable(self):
        return self.chain_weight(self.keys) >= self.params[2]


def kid_of(kd):
    return key_id(kd[1], kd[2])


def normalise(state, h, sigs):
    best = {}
    for kid, sig in sigs:
        kd = state.keys.get(kid)
        if kd is None or not verify(kd[2], sig_msg(h), sig):
            continue
        if kid not in best or sig < best[kid]:
            best[kid] = sig
    return [[k, best[k]] for k in sorted(best)]


def static_checks(m):
    """§3.5 checks 1-4 that need no chain state."""
    err = check_record("AUM", m)
    if err:
        return err
    if m[1] != 1:
        return "bad_version"
    kind = m[2]
    if kind not in KIND_FIELDS:
        return "bad_kind"
    want = KIND_FIELDS[kind] | ({3} if kind != GENESIS else set())
    if {f for f in m if f in PAYLOAD | {3}} != want:
        return "bad_fields"
    if any(len(x) != 32 for x in [m.get(3, b"\0" * 32), m.get(5, b"\0" * 32)]
           + ([m[11][1], m[11][2]] if 11 in m else [])):
        return "bad_length"
    scopes = []
    if 4 in m:
        kd = m[4]
        if kd[1] not in (1, 2, 3) or kd[3] not in (1, 2, 3, 4):
            return "bad_value"
        scopes.append(kd[5])
    if 6 in m:
        scopes.append(m[6][2])
    for sc in scopes:
        bs = [s.encode() for s in sc]
        if any(a >= b for a, b in zip(bs, bs[1:])):
            return "bad_value"
    if 7 in m and m[7][1] not in (FORWARD, FULL):
        return "bad_value"
    if 8 in m and m[8][2] < 1:
        return "bad_value"
    if 4 in m:
        if m[4][1] != 1:
            return "unsupported_key_type"
        if admission(m[4][2]):
            return "key_not_admissible"
    if kind == GENESIS and m[4][3] != 1:
        return "bad_genesis"
    return None


class Chain:
    def __init__(self):
        self.aums = {}       # hash -> {"m": map, "prev": hash|None, "state": State after}
        self.genesis = None

    def state_before(self, m):
        if m[2] == GENESIS:
            kd = m[4]
            return State(m[8], {kid_of(kd): kd}, {}, None)
        return self.aums[m[3]]["state"]

    def add(self, raw):
        try:
            m = dec(raw)
        except DecodeError:
            raise AssertionError("vectors only use canonical CBOR inputs")
        err = static_checks(m)
        if err:
            return err
        h = aum_hash(m)
        if h in self.aums:  # check 5: dedup, merge signature sets
            rec = self.aums[h]
            s = self.state_before(rec["m"])
            rec["m"][23] = normalise(s, h, rec["m"].get(23, []) + m.get(23, []))
            if not rec["m"][23]:
                del rec["m"][23]
            return "merged"
        if m[2] == GENESIS:  # check 6
            if self.genesis is not None:
                return "bad_prev"
        elif m[3] not in self.aums:
            return "bad_prev"
        s = self.state_before(m)
        raw_sigs = m.get(23, [])
        norm = normalise(s, h, raw_sigs)  # check 7
        if s.chain_weight(k for k, _ in norm) < s.params[2]:
            bad = any(k in s.keys and not verify(s.keys[k][2], sig_msg(h), sg) for k, sg in raw_sigs)
            return "bad_signature" if bad else "insufficient_weight"
        n = s.copy()  # check 8 and apply
        kind = m[2]
        if kind == ADDKEY:
            kid = kid_of(m[4])
            if kid in s.keys:
                return "duplicate_key"
            if kid in s.revoked:
                return "key_revoked"
            n.keys[kid] = m[4]
        elif kind == REMOVEKEY:
            kid, mode = m[5], m[7][1]
            if kid in s.keys:
                del n.keys[kid]
                n.revoked[kid] = mode
            elif s.revoked.get(kid) == FORWARD and mode == FULL:
                n.revoked[kid] = FULL
            elif kid in s.revoked:
                return "already_revoked"
            else:
                return "unknown_key"
        elif kind == UPDATEKEY:
            if m[5] not in s.keys:
                return "unknown_key"
            n.keys[m[5]][4] = m[6][1]
            n.keys[m[5]][5] = m[6][2]
        elif kind == UPDATEPARAMS:
            n.params = m[8]
        elif kind == CHECKPOINT:
            if enc(m[9]) != s.cbor():
                return "bad_checkpoint"
        elif kind == ANCHORLOG:
            n.anchor = m[11]
        if not n.manageable():  # check 9
            return "unmanageable"
        m = dict(m)
        if norm:
            m[23] = norm
        else:
            m.pop(23, None)
        self.aums[h] = {"m": m, "prev": m.get(3), "state": n}
        if kind == GENESIS:
            self.genesis = h
        return "ok"

    def weight(self, h):
        rec = self.aums[h]
        s = self.state_before(rec["m"])
        return s.chain_weight(k for k, _ in rec["m"].get(23, []))

    def head(self):
        if self.genesis is None:
            return None
        cur = self.genesis
        while True:
            kids = [h for h, r in self.aums.items() if r["prev"] == cur]
            if not kids:
                return cur
            cur = min(kids, key=lambda h: (-self.weight(h), self.aums[h]["m"][2] != REMOVEKEY, h))

    def path(self):
        out, h = [], self.head()
        while h is not None:
            out.append(h)
            h = self.aums[h]["prev"]
        return out

    def signer_status(self, trust_head, kid):
        if trust_head not in self.path():
            return "unknown_trust_head"
        head_state = self.aums[self.head()]["state"]
        if head_state.revoked.get(kid) == FULL:
            return "revoked_full"
        if kid in self.aums[trust_head]["state"].keys:
            return "valid"
        return "not_authorized"


# ---- fixtures ------------------------------------------------------------------

def seed(name):
    return blake(b"meshvpn chain test vectors, public seed: " + name.encode())


SEEDS = {n: seed(n) for n in ("root", "rec1", "rec2", "admin", "admin2", "service",
                              "heavy", "attacker", "outsider", "root2")}
PUB = {n: public_of(s) for n, s in SEEDS.items()}
KID = {n: key_id(1, p) for n, p in PUB.items()}


def keydef(name, role, weight, scopes, lbl=None, not_after=None, ktype=1, public=None):
    m = {1: ktype, 2: PUB[name] if public is None else public, 3: role, 4: weight, 5: list(scopes)}
    if lbl:
        m[6] = lbl
    if not_after:
        m[7] = not_after
    return m


ROOT, RECOVERY, ADMIN, SERVICE = 1, 2, 3, 4
KD = {
    "root": keydef("root", ROOT, 100, [CHAIN], "root"),
    "rec1": keydef("rec1", RECOVERY, 50, [CHAIN], "recovery 1"),
    "rec2": keydef("rec2", RECOVERY, 50, [CHAIN], "recovery 2"),
    "admin": keydef("admin", ADMIN, 10, ["nodes:write", "users:write"], "laptop"),
    "admin2": keydef("admin2", ADMIN, 10, ["policy:write"]),
    "service": keydef("service", SERVICE, 1, ["billing:write"], "billing"),
    "heavy": keydef("heavy", ADMIN, 200, ["nodes:write"], "admin with a large weight, no chain:*"),
    "attacker": keydef("attacker", ROOT, 100, [CHAIN], "attacker"),
    "root2": keydef("root2", ROOT, 100, [CHAIN], "new root"),
}
PARAMS = {1: "example-net", 2: 100}

CLOCK = [1 << 16]


def created():
    CLOCK[0] += 1 << 16  # HLC: +1 ms per AUM, counter 0; informative only
    return CLOCK[0]


def aum(kind, prev=None, fields=None, **f):
    m = {1: 1, 2: kind, 10: f.pop("created", None) or created()}
    if prev is not None:
        m[3] = prev
    names = {"key": 4, "key_id": 5, "update": 6, "revoke": 7, "params": 8, "checkpoint": 9,
             "anchor": 11}
    for k, v in f.items():
        m[names[k]] = v
    m.update(fields or {})
    return m


def signed(m, *signers, extra=()):
    h = aum_hash(m)
    sigs = [[KID[s], sign(SEEDS[s], sig_msg(h))] for s in signers] + [list(e) for e in extra]
    out = dict(m)
    if sigs:
        out[23] = sigs
    return out


def genesis(**kw):
    return signed(aum(GENESIS, key=KD["root"], params=PARAMS, **kw), "root")


def add(prev, name, *signers):
    return signed(aum(ADDKEY, prev, key=KD[name]), *signers)


def remove(prev, name, mode, *signers):
    return signed(aum(REMOVEKEY, prev, key_id=KID[name], revoke={1: mode}), *signers)


# ---- JSON helpers --------------------------------------------------------------

FIELD_NAMES = {
    "AUM": {1: "version", 2: "kind", 3: "prev", 4: "key", 5: "key_id", 6: "update", 7: "revoke",
            8: "params", 9: "checkpoint", 10: "created", 11: "log_anchor", 23: "signatures"},
    "KeyDef": {1: "type", 2: "public", 3: "role", 4: "weight", 5: "scopes", 6: "label", 7: "not_after"},
    "KeyUpdate": {1: "weight", 2: "scopes"},
    "ChainParams": {1: "network_name", 2: "chain_threshold"},
    "RevokeSpec": {1: "mode"},
    "LogAnchor": {1: "checkpoint_op", 2: "state_digest"},
    "ChainState": {1: "params", 2: "keys", 3: "revoked", 4: "log_anchor"},
}
SUB = {("AUM", 4): "KeyDef", ("AUM", 6): "KeyUpdate", ("AUM", 7): "RevokeSpec",
       ("AUM", 8): "ChainParams", ("AUM", 9): "ChainState", ("AUM", 11): "LogAnchor",
       ("ChainState", 1): "ChainParams", ("ChainState", 4): "LogAnchor"}


def js(v):
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, list):
        return [js(x) for x in v]
    return v


def describe(name, m):
    """Named JSON form of a record; unknown fields go to "unknown" as raw CBOR hex."""
    out, unknown = {}, {}
    for f in sorted(m):
        v = m[f]
        if f not in FIELD_NAMES[name]:
            unknown[str(f)] = enc(v).hex()
            continue
        key = FIELD_NAMES[name][f]
        if (name, f) in SUB:
            out[key] = describe(SUB[(name, f)], v)
        elif name == "ChainState" and f == 2:
            out[key] = [describe("KeyDef", x) for x in v]
        elif name == "ChainState" and f == 3:
            out[key] = [{"key_id": k.hex(), "mode": md} for k, md in v]
        elif name == "AUM" and f == 23:
            out[key] = [{"key_id": k.hex(), "signature": s.hex()} for k, s in v]
        else:
            out[key] = js(v)
    if unknown:
        out["unknown"] = unknown
    return out


OUTPUTS = {}


def write(suite, description, cases):
    names = [c["name"] for c in cases]
    assert len(names) == len(set(names)), suite
    OUTPUTS[suite.split("/")[1] + ".json"] = json.dumps({
        "suite": suite, "version": 1, "spec": SPEC, "generator": GEN,
        "description": description, "cases": cases}, indent=2, ensure_ascii=False) + "\n"


def run(aums, queries=()):
    c = Chain()
    results, heads = [], []
    for m in aums:
        results.append(c.add(enc(m)))
        heads.append(js(c.head()))
    exp = {"results": results, "heads": heads}
    h = c.head()
    if h is not None:
        rec = c.aums[h]
        exp["head"] = h.hex()
        exp["network_id"] = c.genesis.hex()
        exp["state"] = rec["state"].cbor().hex()
        exp["head_signatures"] = [{"key_id": k.hex(), "signature": s.hex()} for k, s in rec["m"].get(23, [])]
    if queries:
        exp["statuses"] = [c.signer_status(th, kid) for kid, th in queries]
    return c, exp


def chain_case(name, comment, aums, expect_last=None, queries=()):
    c, exp = run(aums, queries)
    if expect_last is not None:
        assert exp["results"][-1] == expect_last, (name, exp["results"])
    inp = {"aums": [enc(m).hex() for m in aums]}
    if queries:
        inp["queries"] = [{"key_id": k.hex(), "trust_head": t.hex()} for k, t in queries]
    return {"name": name, "comment": comment, "input": inp, "expect": exp}, c


# ---- encoding.json ---------------------------------------------------------------

def gen_encoding():
    cases = []
    for name, kt, pub, cm in (
        ("key-id-root", 1, PUB["root"], "ed25519 key"),
        ("key-id-admin", 1, PUB["admin"], "ed25519 key"),
        ("key-id-type-bound", 2, PUB["root"], "same 32 bytes as key-id-root under type 2: a different key_id"),
    ):
        cases.append({"name": name, "comment": cm,
                      "input": {"type": kt, "public": pub.hex()},
                      "expect": {"key_id": key_id(kt, pub).hex(),
                                 "preimage": (label("key-id") + u64(kt) + lp(pub)).hex()}})
    assert cases[0]["expect"]["key_id"] != cases[2]["expect"]["key_id"]

    g = genesis(created=1 << 16)
    gh = aum_hash(g)
    st = State(PARAMS, {KID["root"]: KD["root"]}, {}, None)
    anchor = {1: blake(b"checkpoint op"), 2: blake(b"state digest")}
    kinds = [
        ("genesis", "Genesis: root key and params, signed by the root key itself", g),
        ("add-key", "AddKey recovery key, signed by root",
         signed(aum(ADDKEY, gh, key=KD["rec1"], created=2 << 16), "root")),
        ("add-key-optional-fields", "AddKey with label and not_after; scopes sorted bytewise",
         signed(aum(ADDKEY, gh, key=keydef("admin", ADMIN, 10, ["nodes:write", "users:write"],
                                           "laptop", not_after=(1 << 40) << 16), created=2 << 16), "root")),
        ("add-key-empty-scopes", "AddKey without scopes: required field 5 encoded as an empty array (0x80); no label",
         signed(aum(ADDKEY, gh, key=keydef("service", SERVICE, 0, []), created=2 << 16), "root")),
        ("remove-key-forward", "RemoveKey, mode forward (1)",
         signed(aum(REMOVEKEY, gh, key_id=KID["admin"], revoke={1: FORWARD}, created=3 << 16), "root")),
        ("remove-key-full", "RemoveKey, mode full (2)",
         signed(aum(REMOVEKEY, gh, key_id=KID["admin"], revoke={1: FULL}, created=3 << 16), "root")),
        ("update-key", "UpdateKey: weight and scopes replaced as a whole",
         signed(aum(UPDATEKEY, gh, key_id=KID["root"], update={1: 120, 2: [CHAIN, "log:checkpoint"]},
                    created=4 << 16), "root")),
        ("update-key-zero", "UpdateKey to weight 0 and no scopes: both required fields present",
         signed(aum(UPDATEKEY, gh, key_id=KID["admin"], update={1: 0, 2: []}, created=4 << 16), "root")),
        ("update-params", "UpdateParams, empty network name kept as required text \"\"",
         signed(aum(UPDATEPARAMS, gh, params={1: "", 2: 150}, created=5 << 16), "root")),
        ("checkpoint", "Checkpoint carrying ChainState of the state after genesis",
         signed(aum(CHECKPOINT, gh, checkpoint=st.to_map(), created=6 << 16), "root")),
        ("anchor-log", "AnchorLog with an op-log checkpoint anchor",
         signed(aum(ANCHORLOG, gh, anchor=anchor, created=7 << 16), "root")),
        ("noop", "NoOp: no payload fields", signed(aum(NOOP, gh, created=8 << 16), "root")),
        ("multi-signed", "two signatures, sorted by key_id",
         signed(aum(NOOP, gh, created=9 << 16), *sorted(["root", "rec1"], key=lambda n: KID[n]))),
        ("unsigned", "no signatures: field 23 omitted, signed and unsigned bytes are equal",
         aum(NOOP, gh, created=10 << 16)),
        ("unknown-field", "unknown field 12 (map) is kept and is part of aum_hash",
         signed(aum(NOOP, gh, created=11 << 16, fields={12: {1: "future"}}), "root")),
    ]
    for name, comment, m in kinds:
        assert static_checks(m) is None, name
        h = aum_hash(m)
        for kid, s in m.get(23, []):
            assert verify(next(PUB[n] for n in PUB if KID[n] == kid), sig_msg(h), s)
        cases.append({"name": name, "comment": comment, "input": {"aum": describe("AUM", m)},
                      "expect": {"signed": enc(m).hex(), "unsigned": unsigned_bytes(m).hex(),
                                 "aum_hash": h.hex(), "sig_msg": sig_msg(h).hex()}})
    write("chain/encoding",
          "AUM byte layout. input.aum is the record with named fields (binary as hex, "
          "enums as numbers, unknown fields as raw CBOR hex by field number); "
          "signed = canonical CBOR with field 23, unsigned = without field 23, "
          "aum_hash = BLAKE2b-256(unsigned), sig_msg = L(\"aum\") || aum_hash is what "
          "Ed25519 signs. key_id cases: key_id = BLAKE2b-256(L(\"key-id\") || u64(type) || "
          "lp(public)), preimage given for debugging.", cases)


# ---- encoding_errors.json ----------------------------------------------------------

def gen_encoding_errors():
    """Negative decode and static-check vectors for AUM records (CONTROL_PLANE §3.4-3.5)."""
    cases = []
    g = genesis(created=1 << 16)
    gh = aum_hash(g)
    st = State(PARAMS, {KID["root"]: KD["root"]}, {}, None)
    anchor = {1: blake(b"checkpoint op"), 2: blake(b"state digest")}

    def add_err(name, comment, raw, want_code):
        cases.append({
            "name": name,
            "comment": comment,
            "input": {"cbor": raw.hex()},
            "expect": {"error": want_code},
        })

    def add_map_err(name, comment, m, want_code):
        got = static_checks(m)
        if want_code not in ("non_canonical_record", "type"):
            assert got == want_code, f"{name}: got {got}, want {want_code}"
        add_err(name, comment, enc(m), want_code)

    # 1. Canonical CBOR rejections
    g_raw = enc(g)
    assert g_raw[1:3] == b"\x01\x01"
    add_err("cbor-non-minimal-version", "Version 1 encoded as 0x18 0x01",
            bytes([g_raw[0], 0x01, 0x18, 0x01]) + g_raw[3:], "non_minimal")
    noop_min = {1: 1, 2: NOOP, 3: gh, 10: 1}
    noop_raw = enc(noop_min)
    assert noop_raw[:5] == b"\xa4\x01\x01\x02\x08"
    add_err("cbor-key-order", "AUM map keys 1 and 2 out of canonical order",
            b"\xa4\x02\x08\x01\x01" + noop_raw[5:], "key_order")
    add_err("cbor-duplicate-key", "duplicate map key 1",
            b"\xa2\x01\x01\x01\x01", "duplicate_key")
    add_err("cbor-trailing-bytes", "trailing byte after valid Genesis AUM",
            g_raw + b"\x00", "trailing_bytes")
    add_err("cbor-indefinite-map", "indefinite-length CBOR map header",
            b"\xbf" + noop_raw[1:] + b"\xff", "indefinite_length")
    add_err("cbor-float-created", "Created encoded as float16 instead of uint64",
            enc({1: 1, 2: NOOP, 3: gh, 10: "@f@"}).replace(enc("@f@"), b"\xf9\x3c\x00"), "float")
    add_err("cbor-negative-key", "negative integer record key",
            enc({-1: 1, 1: 1, 2: NOOP, 3: gh, 10: 1}), "record_key")

    # 2. Schema canonicality (ADR-0016): null required fields, empty optionals, wrong pair arity
    add_map_err("null-keydef-public", "null in required KeyDef.public",
                signed(aum(ADDKEY, gh, key={**KD["admin2"], 2: None}), "root"), "non_canonical_record")
    add_map_err("null-keydef-scopes", "null in required KeyDef.scopes",
                signed(aum(ADDKEY, gh, key={**KD["admin2"], 5: None}), "root"), "non_canonical_record")
    add_map_err("null-update-scopes", "null in required KeyUpdate.scopes",
                signed(aum(UPDATEKEY, gh, key_id=KID["admin"], update={1: 10, 2: None}), "root"),
                "non_canonical_record")
    add_map_err("null-checkpoint-keys", "null in required ChainState.keys",
                signed(aum(CHECKPOINT, gh, checkpoint={1: PARAMS, 2: None}), "root"),
                "non_canonical_record")
    add_map_err("null-anchor-checkpoint-op", "null in required LogAnchor.checkpoint_op",
                signed(aum(ANCHORLOG, gh, anchor={1: None, 2: anchor[2]}), "root"),
                "non_canonical_record")
    add_map_err("null-anchor-state-digest", "null in required LogAnchor.state_digest",
                signed(aum(ANCHORLOG, gh, anchor={1: anchor[1], 2: None}), "root"),
                "non_canonical_record")
    add_map_err("empty-optional-prev", "empty byte string written for optional Prev",
                aum(NOOP, b""), "non_canonical_record")
    add_map_err("empty-optional-label", "empty string written for optional KeyDef.label",
                signed(aum(ADDKEY, gh, key={**KD["admin2"], 6: ""}), "root"), "non_canonical_record")
    add_map_err("empty-optional-not-after", "explicit 0 written for optional KeyDef.not_after",
                signed(aum(ADDKEY, gh, key={**KD["admin2"], 7: 0}), "root"), "non_canonical_record")
    add_map_err("empty-optional-signatures", "empty array written for optional Signatures",
                {**aum(NOOP, gh), 23: []}, "non_canonical_record")
    add_map_err("empty-optional-revoked", "empty array written for optional ChainState.revoked",
                signed(aum(CHECKPOINT, gh, checkpoint={**st.to_map(), 3: []}), "root"),
                "non_canonical_record")
    add_map_err("sig-pair-1-elem", "signature array entry with 1 element instead of 2",
                {**aum(NOOP, gh), 23: [[KID["root"]]]}, "type")
    add_map_err("sig-pair-3-elem", "signature array entry with 3 elements instead of 2",
                {**aum(NOOP, gh), 23: [[KID["root"], bytes(64), KID["root"]]]}, "type")
    add_map_err("revoked-pair-1-elem", "ChainState.revoked entry with 1 element instead of 2",
                signed(aum(CHECKPOINT, gh, checkpoint={**st.to_map(), 3: [[KID["admin"]]]}), "root"), "type")
    add_map_err("revoked-pair-3-elem", "ChainState.revoked entry with 3 elements instead of 2",
                signed(aum(CHECKPOINT, gh, checkpoint={**st.to_map(), 3: [[KID["admin"], 1, 2]]}), "root"), "type")
    add_map_err("version-as-text", "Version field encoded as text instead of uint8",
                {1: "1", 2: NOOP, 3: gh, 10: 1}, "type")

    # 3. Static check rejections (§3.5 steps 1-4)
    add_map_err("bad-version-0", "Version 0 rejected",
                {1: 0, 2: NOOP, 3: gh, 10: 1}, "bad_version")
    add_map_err("bad-version-2", "Version 2 rejected",
                {1: 2, 2: NOOP, 3: gh, 10: 1}, "bad_version")
    add_map_err("bad-kind-0", "Kind 0 rejected",
                aum(0, gh), "bad_kind")
    add_map_err("bad-kind-9", "Kind 9 rejected",
                aum(9, gh), "bad_kind")
    add_map_err("genesis-missing-params", "Genesis missing required Params field 8",
                aum(GENESIS, key=KD["root"]), "bad_fields")
    add_map_err("genesis-missing-key", "Genesis missing required Key field 4",
                aum(GENESIS, params=PARAMS), "bad_fields")
    add_map_err("remove-key-with-key", "RemoveKey carries forbidden Key field 4",
                aum(REMOVEKEY, gh, key=KD["admin2"], key_id=KID["admin"], revoke={1: FORWARD}), "bad_fields")
    add_map_err("update-key-missing-update", "UpdateKey missing required Update field 6",
                aum(UPDATEKEY, gh, key_id=KID["admin"]), "bad_fields")
    add_map_err("update-params-missing-prev", "UpdateParams missing required Prev field 3",
                aum(UPDATEPARAMS, params=PARAMS), "bad_fields")
    add_map_err("checkpoint-missing-state", "Checkpoint missing required Checkpoint field 9",
                aum(CHECKPOINT, gh), "bad_fields")
    add_map_err("anchor-log-missing-anchor", "AnchorLog missing required LogAnchor field 11",
                aum(ANCHORLOG, gh), "bad_fields")
    add_map_err("prev-33b", "Prev of 33 bytes (must be 32)",
                aum(NOOP, gh + b"\x00"), "bad_length")
    add_map_err("key-id-33b", "RemoveKey KeyID of 33 bytes (must be 32)",
                aum(REMOVEKEY, gh, key_id=KID["admin"] + b"\x00", revoke={1: FORWARD}), "bad_length")
    add_map_err("anchor-checkpoint-op-31b", "LogAnchor CheckpointOp of 31 bytes (must be 32)",
                aum(ANCHORLOG, gh, anchor={1: anchor[1][:31], 2: anchor[2]}), "bad_length")
    add_map_err("anchor-state-digest-33b", "LogAnchor StateDigest of 33 bytes (must be 32)",
                aum(ANCHORLOG, gh, anchor={1: anchor[1], 2: anchor[2] + b"\x00"}), "bad_length")
    add_map_err("key-type-0", "KeyDef.Type 0 outside 1..3",
                aum(ADDKEY, gh, key=keydef("admin2", ADMIN, 1, [], ktype=0)), "bad_value")
    add_map_err("key-type-4", "KeyDef.Type 4 outside 1..3",
                aum(ADDKEY, gh, key=keydef("admin2", ADMIN, 1, [], ktype=4)), "bad_value")
    add_map_err("key-role-0", "KeyDef.Role 0 outside 1..4",
                aum(ADDKEY, gh, key=keydef("admin2", 0, 1, [])), "bad_value")
    add_map_err("revoke-mode-0", "RevokeSpec.Mode 0 outside 1..2",
                aum(REMOVEKEY, gh, key_id=KID["admin"], revoke={1: 0}), "bad_value")
    add_map_err("update-key-unsorted-scopes", "KeyUpdate.Scopes not strictly byte-ascending",
                aum(UPDATEKEY, gh, key_id=KID["admin"], update={1: 10, 2: ["users:write", "nodes:write"]}),
                "bad_value")
    add_map_err("update-key-dup-scopes", "KeyUpdate.Scopes contains duplicate",
                aum(UPDATEKEY, gh, key_id=KID["admin"], update={1: 10, 2: ["nodes:write", "nodes:write"]}),
                "bad_value")
    add_map_err("genesis-zero-threshold", "Genesis ChainThreshold 0",
                aum(GENESIS, key=KD["root"], params={1: "example-net", 2: 0}), "bad_value")
    add_map_err("key-type-3-reserved", "KeyDef.Type 3 (webauthn-ed25519) is reserved",
                aum(ADDKEY, gh, key=keydef("admin2", ADMIN, 1, [], ktype=3)), "unsupported_key_type")
    add_map_err("bad-genesis-recovery", "Genesis KeyDef.Role must be root (1), got recovery (2)",
                aum(GENESIS, key=keydef("rec1", RECOVERY, 100, [CHAIN]), params=PARAMS), "bad_genesis")
    add_map_err("key-not-admissible-short", "Genesis KeyDef.Public of 31 bytes",
                aum(GENESIS, key=keydef("root", ROOT, 100, [CHAIN], public=PUB["root"][:31]), params=PARAMS),
                "key_not_admissible")

    write("chain/encoding_errors",
          "Negative decode and static-check vectors for AUM records (docs/CONTROL_PLANE.md §3.4-3.5, "
          "ADR-0016, ADR-0017, ADR-0021). input.cbor is the raw encoded AUM bytes; expect.error is "
          "the first failing decode or §3.5 step 1-4 error code.", cases)


# ---- validate.json -----------------------------------------------------------------

def base():
    """genesis, +rec1, +rec2, +admin; returns (list, head hash)."""
    g = genesis()
    a1 = add(aum_hash(g), "rec1", "root")
    a2 = add(aum_hash(a1), "rec2", "root")
    a3 = add(aum_hash(a2), "admin", "root")
    return [g, a1, a2, a3], aum_hash(a3)


def flip(sig, i=40):
    b = bytearray(sig)
    b[i] ^= 1
    return bytes(b)


def small_order_key():
    return (P - 1).to_bytes(32, "little")  # (0, -1), order 2


def gen_validate():
    cases = []

    def case(name, comment, aums, last):
        cases.append(chain_case(name, comment, aums, last)[0])

    seq, h = base()
    g = seq[0]
    gh = aum_hash(g)
    case("genesis", "a lone genesis; network_id = head", [g], "ok")
    case("setup", "genesis, then root adds two recovery keys and an admin", seq, "ok")
    case("add-service-key", "a key without chain:* is added normally",
         seq + [add(h, "service", "root")], "ok")
    case("recovery-quorum", "rec1 + rec2 = 100 reach the threshold without root",
         seq + [add(h, "admin2", "rec1", "rec2")], "ok")
    case("update-key", "root lowers its weight to 60; rec1+rec2 still keep the chain manageable",
         seq + [signed(aum(UPDATEKEY, h, key_id=KID["root"], update={1: 60, 2: [CHAIN]}), "root")], "ok")
    case("update-key-drop-chain-scope", "root loses chain:*; recovery keys keep 100",
         seq + [signed(aum(UPDATEKEY, h, key_id=KID["root"], update={1: 100, 2: ["nodes:write"]}), "root")], "ok")
    case("update-params", "threshold raised to 150 (root + one recovery)",
         seq + [signed(aum(UPDATEPARAMS, h, params={1: "renamed", 2: 150}), "root")], "ok")
    st = run(seq)[0].aums[h]["state"]
    case("checkpoint", "Checkpoint equal to the state at prev",
         seq + [signed(aum(CHECKPOINT, h, checkpoint=st.to_map()), "root")], "ok")
    case("anchor-log", "AnchorLog stores the anchor in ChainState field 4",
         seq + [signed(aum(ANCHORLOG, h, anchor={1: blake(b"op"), 2: blake(b"digest")}), "root")], "ok")
    case("noop", "NoOp changes nothing but the head", seq + [signed(aum(NOOP, h), "root")], "ok")
    case("unknown-field-kept", "unknown field 12 is accepted and kept",
         seq + [signed(aum(NOOP, h, fields={12: "future"}), "root")], "ok")
    case("remove-key-forward", "admin revoked in forward mode",
         seq + [remove(h, "admin", FORWARD, "root")], "ok")
    case("remove-own-key", "rec1 signs its own removal together with rec2",
         seq + [remove(h, "rec1", FORWARD, "rec1", "rec2")], "ok")
    m = aum(NOOP, h)
    hm = aum_hash(m)
    case("extra-signatures-dropped",
         "valid root signature plus an invalid rec1 signature, an outsider signature and a "
         "62-byte signature: all extras dropped by normalisation",
         seq + [signed(m, "root", extra=[
             [KID["rec1"], flip(sign(SEEDS["rec1"], sig_msg(hm)))],
             [KID["outsider"], sign(SEEDS["outsider"], sig_msg(hm))],
             [KID["rec2"], sign(SEEDS["rec2"], sig_msg(hm))[:62]]])], "ok")
    dup = seq + [add(h, "admin2", "root")]
    case("redelivery-merged", "the same AUM delivered twice", dup + [dup[-1]], "merged")

    # signature errors
    case("unsigned", "no field 23", seq + [aum(NOOP, h)], "insufficient_weight")
    case("one-recovery-only", "rec1 alone has 50 < 100", seq + [add(h, "admin2", "rec1")], "insufficient_weight")
    heavy = seq + [add(h, "heavy", "root")]
    hh = aum_hash(heavy[-1])
    case("weight-without-chain-scope", "a key of weight 200 without chain:* adds no chain weight",
         heavy + [add(hh, "admin2", "heavy")], "insufficient_weight")
    case("outsider-key", "valid signature by a key not in the chain", seq + [add(h, "admin2", "outsider")],
         "insufficient_weight")
    m = aum(ADDKEY, h, key=KD["admin2"])
    hm = aum_hash(m)
    s1 = sign(SEEDS["rec1"], sig_msg(hm))
    r_alt = (P + 1).to_bytes(32, "little")  # identity with y = p + 1
    a, _ = expand(SEEDS["rec1"])
    k = h512(r_alt, PUB["rec1"], sig_msg(hm)) % L
    s1b = r_alt + (k * a % L).to_bytes(32, "little")
    assert verify(PUB["rec1"], sig_msg(hm), s1b) and s1 != s1b
    case("duplicate-signer-counted-once", "two different valid signatures by rec1 count 50, not 100",
         seq + [signed(m, extra=[[KID["rec1"], s1], [KID["rec1"], s1b]])], "insufficient_weight")
    m = aum(NOOP, h)
    case("bad-signature", "root signature with one bit flipped in S",
         seq + [signed(m, extra=[[KID["root"], flip(sign(SEEDS["root"], sig_msg(aum_hash(m))))]])],
         "bad_signature")
    m = aum(NOOP, h)
    case("signature-without-domain-label", "root signed the bare aum_hash instead of L(\"aum\") || aum_hash",
         seq + [signed(m, extra=[[KID["root"], sign(SEEDS["root"], aum_hash(m))]])], "bad_signature")
    g2 = aum(GENESIS, key=KD["root"], params=PARAMS)
    case("genesis-unsigned", "genesis must be signed by its own root key", [g2], "insufficient_weight")
    case("genesis-signed-by-other", "genesis signed by a key it does not declare",
         [signed(aum(GENESIS, key=KD["root"], params=PARAMS), "rec1")], "insufficient_weight")

    # prev
    case("unknown-prev", "prev names no known AUM", seq + [add(blake(b"nowhere"), "admin2", "root")], "bad_prev")
    case("second-genesis", "a different genesis after the first one",
         seq + [signed(aum(GENESIS, key=KD["root2"], params=PARAMS), "root2")], "bad_prev")
    case("no-genesis", "first AUM is not a genesis", [add(gh, "rec1", "root")], "bad_prev")
    bad = add(h, "admin2", "rec1")
    case("child-of-invalid", "an AUM whose prev was rejected",
         seq + [bad, add(aum_hash(bad), "service", "root")], "bad_prev")

    # static checks
    case("bad-version", "version 2", seq + [signed(aum(NOOP, h, fields={1: 2}), "root")], "bad_version")
    case("bad-kind-zero", "kind 0", seq + [signed(aum(0, h), "root")], "bad_kind")
    case("bad-kind-nine", "kind 9", seq + [signed(aum(9, h), "root")], "bad_kind")
    case("genesis-with-prev", "genesis must not have field 3",
         [signed(aum(GENESIS, gh, key=KD["root"], params=PARAMS), "root")], "bad_fields")
    case("add-key-with-key-id", "AddKey with an extra field 5",
         seq + [signed(aum(ADDKEY, h, key=KD["admin2"], key_id=KID["admin2"]), "root")], "bad_fields")
    case("remove-key-without-mode", "RemoveKey without field 7",
         seq + [signed(aum(REMOVEKEY, h, key_id=KID["admin"]), "root")], "bad_fields")
    case("noop-without-prev", "non-genesis without field 3", seq + [signed(aum(NOOP), "root")], "bad_fields")
    case("short-prev", "prev of 31 bytes", seq + [signed(aum(NOOP, h[:31]), "root")], "bad_length")
    case("short-key-id", "RemoveKey key_id of 31 bytes",
         seq + [signed(aum(REMOVEKEY, h, key_id=KID["admin"][:31], revoke={1: FORWARD}), "root")], "bad_length")
    case("bad-role", "role 5", seq + [signed(aum(ADDKEY, h, key=keydef("admin2", 5, 1, [])), "root")], "bad_value")
    case("unsorted-scopes", "scopes not in bytewise order",
         seq + [signed(aum(ADDKEY, h, key=keydef("admin2", ADMIN, 1, ["users:write", "nodes:write"])), "root")],
         "bad_value")
    case("duplicate-scope", "a scope listed twice",
         seq + [signed(aum(ADDKEY, h, key=keydef("admin2", ADMIN, 1, ["nodes:write", "nodes:write"])), "root")],
         "bad_value")
    case("bad-revoke-mode", "revoke mode 3",
         seq + [signed(aum(REMOVEKEY, h, key_id=KID["admin"], revoke={1: 3}), "root")], "bad_value")
    case("zero-threshold", "ChainThreshold 0",
         seq + [signed(aum(UPDATEPARAMS, h, params={1: "x", 2: 0}), "root")], "bad_value")
    case("webauthn-reserved", "key type 2 is reserved",
         seq + [signed(aum(ADDKEY, h, key=keydef("admin2", ADMIN, 1, [], ktype=2)), "root")],
         "unsupported_key_type")
    case("small-order-key", "AddKey of the order-2 point (0, -1)",
         seq + [signed(aum(ADDKEY, h, key=keydef("admin2", ADMIN, 1, [], public=small_order_key())), "root")],
         "key_not_admissible")
    case("non-canonical-key", "AddKey of the identity encoded with y = p + 1 (non-canonical comes first)",
         seq + [signed(aum(ADDKEY, h, key=keydef("admin2", ADMIN, 1, [], public=(P + 1).to_bytes(32, "little"))),
                       "root")],
         "key_not_admissible")
    case("short-key", "AddKey of a 31-byte key",
         seq + [signed(aum(ADDKEY, h, key=keydef("admin2", ADMIN, 1, [], public=PUB["admin2"][:31])), "root")],
         "key_not_admissible")
    case("genesis-not-root", "genesis key with role admin",
         [signed(aum(GENESIS, key=keydef("root", ADMIN, 100, [CHAIN]), params=PARAMS), "root")], "bad_genesis")

    # schema canonicality (ADR-0016)
    case("explicit-empty-label", "KeyDef label \"\" written instead of omitted",
         seq + [signed(aum(ADDKEY, h, key={**KD["admin2"], 6: ""}), "root")], "non_canonical_record")
    m = aum(NOOP, h)
    del m[10]
    case("missing-created", "required field 10 absent", seq + [signed(m, "root")], "non_canonical_record")
    case("null-key-id", "null in known field 5",
         seq + [signed(aum(REMOVEKEY, h, key_id=None, revoke={1: FORWARD}), "root")], "non_canonical_record")
    case("kind-as-text", "field 2 is a text string", seq + [signed(aum("noop", h), "root")], "type")

    # state checks
    case("duplicate-key", "AddKey of a key already in the chain (other label and weight, same key_id)",
         seq + [signed(aum(ADDKEY, h, key=keydef("rec1", RECOVERY, 70, [CHAIN])), "root")], "duplicate_key")
    case("remove-unknown-key", "RemoveKey of a key never added", seq + [remove(h, "admin2", FULL, "root")],
         "unknown_key")
    case("update-unknown-key", "UpdateKey of a key never added",
         seq + [signed(aum(UPDATEKEY, h, key_id=KID["admin2"], update={1: 1, 2: []}), "root")], "unknown_key")
    case("bad-checkpoint", "Checkpoint with a wrong threshold",
         seq + [signed(aum(CHECKPOINT, h, checkpoint={**st.to_map(), 1: {1: "example-net", 2: 99}}), "root")],
         "bad_checkpoint")
    g1 = genesis()
    case("remove-last-chain-key", "root is the only chain:* key", [g1, remove(aum_hash(g1), "root", FULL, "root")],
         "unmanageable")
    case("update-root-below-threshold", "root weight 50 with no recovery keys",
         [g1, signed(aum(UPDATEKEY, aum_hash(g1), key_id=KID["root"], update={1: 50, 2: [CHAIN]}), "root")],
         "unmanageable")
    case("threshold-above-total", "threshold 250 > 100 + 50 + 50",
         seq + [signed(aum(UPDATEPARAMS, h, params={1: "x", 2: 250}), "root")], "unmanageable")
    case("genesis-weight-below-threshold", "genesis root weight 50 < threshold 100: its own signature is too light",
         [signed(aum(GENESIS, key=keydef("root", ROOT, 50, [CHAIN]), params=PARAMS), "root")],
         "insufficient_weight")
    write("chain/validate",
          "AUM sequences applied in order. input.aums are signed canonical CBOR records; "
          "expect.results gives the result of each step: \"ok\", \"merged\" (same aum_hash "
          "already accepted, signature sets merged) or the error code of the first failing "
          "check of CONTROL_PLANE §3.5. Rejected AUMs are not stored. heads = head after each "
          "step (null before genesis); head, network_id, state (ChainState canonical CBOR at "
          "head) and head_signatures (normalised field 23 of the head) describe the end.", cases)


# ---- fork.json ------------------------------------------------------------------

def gen_fork():
    cases = []
    g = genesis()
    a1 = add(aum_hash(g), "rec1", "root")
    a2 = add(aum_hash(a1), "rec2", "root")
    seq, h = [g, a1, a2], aum_hash(a2)

    def case(name, comment, aums, want_head, extra_check=None):
        c, chain = chain_case(name, comment, aums)
        assert c["expect"]["head"] == aum_hash(want_head).hex(), name
        assert all(r in ("ok", "merged") or name.startswith("invalid") for r in c["expect"]["results"]), name
        cases.append(c)
        return chain

    x = add(h, "admin", "root")
    y = add(h, "admin2", "root", "rec1")
    case("heavier-wins", "root (100) vs root+rec1 (150): the heavier child wins whatever the hashes",
         seq + [x, y], y)

    def tie_pair(lower_first):
        while True:
            p = add(h, "admin", "rec1", "rec2")
            q = remove(h, "rec2", FORWARD, "root")
            if (aum_hash(q) > aum_hash(p)) == lower_first:
                return p, q
    p, q = tie_pair(True)
    case("remove-key-wins-tie", "equal weight 100; RemoveKey wins although its hash is larger",
         seq + [p, q], q)

    while True:
        x = add(h, "admin", "root")
        y = add(h, "admin2", "root")
        if aum_hash(y) < aum_hash(x):
            break
    case("lower-hash-wins", "equal weight, same kind: the smaller aum_hash wins (y delivered second)",
         seq + [x, y], y)
    case("lower-hash-wins-reordered", "the same AUMs as lower-hash-wins in another order",
         seq + [y, x], y)

    x = add(h, "admin", "root")
    x2 = add(aum_hash(x), "service", "root")
    x3 = signed(aum(NOOP, aum_hash(x2)), "root")
    x4 = signed(aum(NOOP, aum_hash(x3)), "root", "rec1", "rec2")
    y = add(h, "admin2", "root", "rec2")
    case("length-ignored", "a 4-AUM branch of weight 100 at the fork loses to one AUM of weight 150",
         seq + [x, x2, x3, x4, y], y)

    m = aum(ADDKEY, h, key=KD["admin"])
    hm = aum_hash(m)
    s_std = sign(SEEDS["root"], sig_msg(hm))
    a, _ = expand(SEEDS["root"])
    r_alt = (1 | (1 << 255)).to_bytes(32, "little")  # identity encoded as "-0"
    s_alt = r_alt + (h512(r_alt, PUB["root"], sig_msg(hm)) % L * a % L).to_bytes(32, "little")
    assert verify(PUB["root"], sig_msg(hm), s_alt)
    v1 = signed(m, extra=[[KID["root"], s_std]])
    v2 = signed(m, extra=[[KID["root"], s_alt]])
    assert aum_hash(v1) == aum_hash(v2) and enc(v1) != enc(v2)
    case("same-aum-other-r-encoding",
         "the same AUM twice with different, both valid, root signatures (one with R = identity "
         "as \"-0\"): one AUM, not a fork; the smaller signature is kept",
         seq + [v1, v2], v1)
    v3 = signed(m, "rec1")
    case("same-aum-other-signer", "the same AUM from root, then from rec1: sets merged, weight 150",
         seq + [v1, v3], v1)

    while True:
        x = add(h, "admin", "root")
        y = add(h, "admin2", "root")
        if aum_hash(y) < aum_hash(x):
            break
    x_more = signed({k: v for k, v in x.items() if k != 23}, "rec1")
    case("merge-flips-winner",
         "x and y tie at 100 and y has the smaller hash; then x arrives again with rec1's "
         "signature, its weight becomes 150 and x wins",
         seq + [x, y, x_more], x)

    att = add(h, "attacker", "root")
    att2 = remove(aum_hash(att), "rec1", FULL, "attacker")
    att3 = remove(aum_hash(att2), "rec2", FULL, "attacker")
    rv = remove(h, "root", FULL, "rec1", "rec2")
    case("revocation-fork",
         "root is stolen: the thief adds his key and removes both recovery keys; recovery "
         "keys fork at the parent with RemoveKey(root, full): 100 vs 100, RemoveKey wins, "
         "the thief's whole branch is discarded",
         seq + [att, att2, att3, rv], rv)

    x = add(h, "admin", "root")
    w = add(h, "admin2", "rec1")
    case("invalid-child-ignored", "a too-light sibling is rejected and takes no part in the choice",
         seq + [x, w], x)
    write("chain/fork",
          "Fork resolution (CONTROL_PLANE §3.6). Same format as chain/validate. The head is "
          "found by descending from genesis; among children the winner has the larger chain "
          "weight of its normalised signatures (in the parent's state), then is a RemoveKey, "
          "then has the smaller aum_hash (bytewise). heads shows the head after every step.",
          cases)


# ---- revoke.json -----------------------------------------------------------------

def gen_revoke():
    cases = []
    seq, h = base()
    gh = aum_hash(seq[0])
    before = h

    def case(name, comment, aums, last, queries=()):
        cases.append(chain_case(name, comment, aums, last, queries)[0])

    rf = remove(h, "admin", FORWARD, "root")
    after = aum_hash(rf)
    n1 = signed(aum(NOOP, after), "root")
    case("forward-admin",
         "admin revoked forward: ops with trust_head before the revocation stay valid, later ones "
         "are not; before admin was added it was never authorized",
         seq + [rf, n1], "ok",
         [(KID["admin"], before), (KID["admin"], after), (KID["admin"], aum_hash(n1)),
          (KID["admin"], gh), (KID["root"], aum_hash(n1))])
    rl = remove(h, "admin", FULL, "root")
    case("full-admin", "admin revoked full: every op of the key is invalid whatever its trust_head",
         seq + [rl], "ok", [(KID["admin"], before), (KID["admin"], aum_hash(rl)), (KID["admin"], gh)])
    up = remove(after, "admin", FULL, "root")
    case("forward-upgraded-to-full", "a forward-revoked key found compromised later: RemoveKey full again",
         seq + [rf, up], "ok", [(KID["admin"], before), (KID["admin"], aum_hash(up))])
    case("full-again", "full after full", seq + [rl, remove(aum_hash(rl), "admin", FULL, "root")], "already_revoked")
    case("full-to-forward", "a full revocation cannot be downgraded",
         seq + [rl, remove(aum_hash(rl), "admin", FORWARD, "root")], "already_revoked")
    case("forward-again", "forward after forward", seq + [rf, remove(after, "admin", FORWARD, "root")],
         "already_revoked")
    case("re-add-forward-revoked", "a revoked key never returns",
         seq + [rf, add(after, "admin", "root")], "key_revoked")
    case("re-add-full-revoked", "a revoked key never returns", seq + [rl, add(aum_hash(rl), "admin", "root")],
         "key_revoked")
    r1 = remove(h, "rec1", FORWARD, "root")
    case("forward-revoked-recovery-signs", "rec1 revoked forward no longer counts: rec1 + rec2 = 50",
         seq + [r1, add(aum_hash(r1), "admin2", "rec1", "rec2")], "insufficient_weight")
    r1f = remove(h, "rec1", FULL, "root")
    case("full-revoked-recovery-signs", "rec1 revoked full no longer counts: rec1 + rec2 = 50",
         seq + [r1f, add(aum_hash(r1f), "admin2", "rec1", "rec2")], "insufficient_weight")
    rr = remove(h, "root", FULL, "rec1", "rec2")
    case("root-revoked-by-recovery", "recovery quorum revokes root; root alone can no longer sign",
         seq + [rr, add(aum_hash(rr), "admin2", "root")], "insufficient_weight",
         [(KID["root"], gh), (KID["rec1"], aum_hash(rr))])
    nr = add(aum_hash(rr), "root2", "rec1", "rec2")
    case("root-replaced", "recovery quorum revokes root and adds a new root",
         seq + [rr, nr, signed(aum(NOOP, aum_hash(nr)), "root2")], "ok",
         [(KID["root"], before), (KID["root2"], aum_hash(nr))])
    g1 = genesis()
    case("revoke-last-chain-key", "forward or full, the last chain:* key cannot go",
         [g1, remove(aum_hash(g1), "root", FORWARD, "root")], "unmanageable")
    x = add(h, "admin2", "root")
    y = remove(h, "admin", FULL, "rec1", "rec2")
    case("losing-branch-trust-head",
         "a trust_head on the losing branch is unknown to signer_status; RemoveKey wins the tie",
         seq + [x, y], "ok", [(KID["admin2"], aum_hash(x)), (KID["admin"], before)])
    write("chain/revoke",
          "Key revocation in the chain (CONTROL_PLANE §3.7). Same format as chain/validate; "
          "input.queries ask signer_status(head, trust_head, key_id) after the last step, "
          "expect.statuses answers: revoked_full if the key is fully revoked at head, else "
          "valid if the key is active in the state at trust_head, else not_authorized; "
          "unknown_trust_head if trust_head is not on the path from genesis to head.", cases)


# ---- main -------------------------------------------------------------------------

def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit("usage: gen_reference.py [--check]")
    self_test()
    gen_encoding()
    gen_validate()
    gen_fork()
    gen_revoke()
    gen_encoding_errors()
    fail = False
    for name, text in OUTPUTS.items():
        path = os.path.join(OUT, name)
        if check:
            try:
                with open(path, encoding="utf-8") as f:
                    same = f.read() == text
            except FileNotFoundError:
                same = False
            if not same:
                print("chain/gen_reference: %s differs from generator output" % path)
                fail = True
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()

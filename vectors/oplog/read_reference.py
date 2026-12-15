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

RIGHTS = {(1, 1): "network:write", (2, 1): "nodes:write", (2, 2): "nodes:write", (2, 5): "nodes:revoke",
          (3, 1): "nodes:write", (3, 2): "nodes:write", (4, 1): "users:write", (4, 2): "users:write",
          (5, 1): "users:write", (5, 2): "users:write", (5, 5): "users:write",
          (6, 1): "awg:lease", (6, 2): "awg:lease"}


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
    4: {1: is_text, 2: lambda v: v in (1, 2) and type(v) is int, 3: u63, 4: u63},
    5: {1: idref, 2: k32, 3: lambda v: type(v) is int and 1 <= v <= 4, 4: is_text,
        5: u63, 6: u63, 7: lambda v: type(v) is bool, 8: u63},
    6: {1: k32, 2: k16, 3: u63, 4: u63, 5: k4},
}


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
        if right not in kd[5]:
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
        if etype == 1 and op[9][1][2] != op[2]:
            return "bad_body"
        if etype == 6 and len(op[9][1][2]) != 32:
            return "bad_body"
        for f, v in (fields or {}).items():
            if f in FIELDS[etype] and not FIELDS[etype][f](v):
                return "bad_body"
        if fields and ((etype == 4 and 4 in fields and 3 not in fields)
                       or (etype == 5 and 8 in fields and 6 not in fields)):
            return "bad_body"
        if etype == 6 and fields and {1, 2, 3, 4} <= set(fields):
            want_id = blake256(L("awg-lease") + R.lpref(fields[1]) + R.lpref(fields[2])
                               + fields[3].to_bytes(8, "big") + fields[4].to_bytes(8, "big"))
            if op[9][1][2] != want_id:
                return "bad_body"
        return "ok"

    def statuses(self):
        return [err if op is None else self.check(op, h) for op, h, err in self.copies]

    def state(self):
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
        st = {1: self.ch["network"], 2: [{1: t, 2: i, 3: ents[(t, i)]} for t, i in sorted(ents)]}
        if rev:
            st[3] = [[t, i] for t, i in sorted(rev)]
        return cb(st)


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
    for order in c["input"].get("orders", []):
        alt = Reader(ch, [raws[i] for i in order], c["input"]["now"]).state()
        if alt != st:
            got["order_mismatch"] = order
            break
    return got


def main():
    if sys.argv[1:]:
        sys.exit("usage: read_reference.py")
    R.self_test()
    bad = total = 0
    for fn in ("encoding.json", "validate.json", "merge.json"):
        with open(os.path.join(HERE, fn), encoding="utf-8") as f:
            suite = json.load(f)
        run = run_encoding if suite["suite"] == "oplog/encoding" else run_log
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

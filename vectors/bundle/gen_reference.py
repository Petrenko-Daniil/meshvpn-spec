#!/usr/bin/env python3
"""Reference generator for NetworkBundle / ClientView (spec/bundle/README.md, v0-draft).

Writes (next to this script):
- encoding.json   records -> canonical bytes, hashes, signed messages; decode errors
- verify.json     signed bundles + recipient context -> result of spec §6 (code or ok)
- clientview.json standalone views / ViewFixtures -> §6.1 checks and §7 effective view
- project.json    network model -> ClientView by the §9 projection rule (both projection variants)
- gateway.json    gateway logical exits (§4.2.3): seat derivations and the projected records

Independent of any Go implementation (AGENTS.md section 4): Python standard library only.
Primitives are reused from sibling generators that self-test them on RFC vectors:
canonical CBOR checks (cbor/), Ed25519 with ZIP 215 and the AUM chain model (chain/),
X25519 + XChaCha20-Poly1305 sealed box v2 (sealedbox/), NodeExtOutbound (extsub/). The bundle
model below follows spec/bundle/README.md §6 check by check, so every code is the first failing check.
read_reference.py re-verifies every case from the bytes with separately written code.

Deterministic: fixed public seeds, fixed times, no randomness, no clock.

Usage: python3 -I gen_reference.py           # rewrite the JSON files
       python3 -I gen_reference.py --check   # exit 1 if a file differs
"""

import hashlib
import importlib.util
import json
import os
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/bundle/gen_reference.py"
SPEC = "spec/bundle/README.md; ADR-0016, ADR-0020, ADR-0021, ADR-0027, ADR-0030"


def _load(name, rel):
    sys.dont_write_bytecode = True  # no __pycache__ next to the sibling generators
    spec = importlib.util.spec_from_file_location(name, os.path.join(OUT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CB = _load("bundle_cbor_ref", "../cbor/gen_reference.py")
CH = _load("bundle_chain_ref", "../chain/gen_reference.py")
SB = _load("bundle_sealedbox_ref", "../sealedbox/gen_reference.py")
EX = _load("bundle_extsub_ref", "../extsub/gen_reference.py")  # NodeExtOutbound (spec/extsub §4.4)

enc, dec, blake, label, lp, u64 = CH.enc, CH.dec, CH.blake, CH.label, CH.lp, CH.u64


class Fail(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail


# ---- schemas (README §4) ----------------------------------------------------------
# field -> (name, type, required). Types: u8 u16 u32 u64 bool bytes text params sigs pairs,
# a record name, or [type] for a list.

SCHEMAS = {
    "NetworkBundle": {1: ("version", "u8", True), 2: ("network_id", "bytes", True),
                      3: ("audience", "Audience", True), 4: ("seq", "u64", True),
                      5: ("created", "u64", True), 6: ("not_after", "u64", True),
                      7: ("chain", ["bytes"], True), 8: ("chain_head", "bytes", True),
                      9: ("ops", ["bytes"], False), 10: ("snapshots", ["bytes"], False),
                      11: ("legacy_view", "ClientView", False), 12: ("device_creds", "bytes", False),
                      13: ("mirrors", ["text"], False), 14: ("node_keys", ["NodeKeyBox"], False),
                      15: ("node_slots", "NodeSlots", False),
                      16: ("node_ext_creds", ["NodeExtCredBox"], False),
                      17: ("sealed_view", "bytes", False),
                      18: ("authority_list", "bytes", False),
                      23: ("signatures", "sigs", True)},
    "NodeKeyBox": {1: ("generation", "u64", True), 2: ("box", "bytes", True)},
    "NodeExtCredBox": {1: ("resource_id", "bytes", True), 2: ("seat_idx", "u16", True),
                       3: ("box", "bytes", True)},
    "NodeSlots": {1: ("secret_gen", "u64", True), 2: ("g_rotated_at", "u64", False),
                  3: ("g_grace", "u64", False), 4: ("slots", ["NodeSlot"], True)},
    "NodeSlot": {1: ("uid", "bytes", True), 2: ("slot", "u64", True), 3: ("cred_gen", "u64", True),
                 4: ("c_changed_at", "u64", False), 5: ("c_grace", "u64", False),
                 6: ("slot_gen", "u64", True), 7: ("c_d_changed_at", "u64", False),
                 8: ("c_d_grace", "u64", False), 9: ("interval", "u64", False),
                 10: ("soft_expiry", "u64", False), 11: ("awg", ["NodeAwgPeer"], False)},
    "NodeAwgPeer": {1: ("slot_gen", "u64", True), 2: ("ipv4", "bytes", False), 3: ("ipv6", "bytes", False)},
    "Audience": {1: ("kind", "u8", True), 2: ("id", "bytes", True)},
    "ClientView": {1: ("version", "u8", True), 2: ("device_id", "bytes", True),
                   3: ("bucket", "bytes", True), 4: ("entries", ["EntryPoint"], True),
                   5: ("nodes", ["LogicalNode"], True), 6: ("paths", ["CandidatePath"], False),
                   7: ("edges", ["EdgeEstimate"], False), 8: ("exit_classes", ["ExitClass"], False),
                   9: ("tactics", "Tactics", True), 10: ("probe_sink", "ProbeSink", False),
                   11: ("authority_list", "bytes", False)},
    "ProbeSink": {1: ("address", "bytes", False), 2: ("port", "u16", True), 3: ("paths", ["text"], False)},
    "EntryPoint": {1: ("ref", "bytes", True), 2: ("node", "bytes", True), 3: ("bucket", "bytes", True),
                   4: ("address", "bytes", True), 5: ("port", "u16", True),
                   6: ("transport", "Transport", True), 7: ("not_after", "u64", False)},
    "LogicalNode": {1: ("ref", "bytes", True), 2: ("overlay", "bytes", True),
                    3: ("inbounds", ["OverlayInbound"], False), 4: ("region", "text", False),
                    5: ("caps", "u64", False), 6: ("tags", ["text"], False),
                    7: ("provider", "bytes", False), 8: ("standing", "u8", False),
                    9: ("exit_trust", "u8", False)},
    "OverlayInbound": {1: ("ref", "bytes", True), 2: ("port", "u16", True),
                       3: ("transport", "Transport", True)},
    "Transport": {1: ("protocol", "text", True), 2: ("params", "params", False)},
    "CandidatePath": {1: ("id", "bytes", True), 2: ("entry", "bytes", True), 3: ("exit", "bytes", True),
                      4: ("hops", ["bytes"], False), 5: ("token", "bytes", False),
                      6: ("estimate", "Estimate", False), 7: ("not_after", "u64", False)},
    "EdgeEstimate": {1: ("from", "bytes", True), 2: ("to", "bytes", True),
                     3: ("estimate", "Estimate", True)},
    "Estimate": {1: ("rtt_p50_ms", "u32", True), 2: ("rtt_p95_ms", "u32", False),
                 3: ("loss_ppm", "u32", False), 4: ("goodput_kbps", "u32", False),
                 5: ("freeze_ppm", "u32", False), 6: ("not_after", "u64", True)},
    "ExitClass": {1: ("name", "text", True), 2: ("exits", ["bytes"], True)},
    "Tactics": {1: ("soft_expiry_ms", "u64", True), 2: ("probe", "ProbeBudget", True),
                3: ("switching", "Switching", True), 4: ("classes", ["ClassPolicy"], False),
                5: ("warm_standby", "bool", False), 6: ("first_hop", ["text"], False),
                7: ("nesting", "pairs", False)},
    "ProbeBudget": {1: ("handshakes_per_hour", "u32", True), 2: ("bytes_per_hour", "u64", True),
                    3: ("parallel_tls_per_sni", "u32", True), 4: ("stagger_ms", "u32", True),
                    5: ("new_tls_interval_ms", "u64", True)},
    "Switching": {1: ("upgrade_gain_ppm", "u32", True), 2: ("upgrade_hold_ms", "u64", True),
                  3: ("min_path_life_ms", "u64", True), 4: ("freeze_ms", "u64", True),
                  5: ("max_hops", "u8", True)},
    "ClassPolicy": {1: ("name", "text", True), 2: ("pin_ms", "u64", True), 3: ("max_rtt_ms", "u32", False),
                    4: ("needs_udp", "bool", False), 5: ("max_hops", "u8", False)},
    "DeviceCreds": {1: ("version", "u8", True), 2: ("device_id", "bytes", True),
                    3: ("creds", ["NodeCred"], True), 4: ("bundle_token", "bytes", False)},
    "NodeCred": {1: ("target", "bytes", True), 2: ("secret", "bytes", True), 3: ("user", "text", False),
                 4: ("addr4", "bytes", False), 5: ("addr6", "bytes", False), 6: ("not_after", "u64", False)},
    "EdgeSnapshot": {1: ("version", "u8", True), 2: ("network_id", "bytes", True), 3: ("node", "bytes", True),
                     4: ("created", "u64", True), 5: ("edges", ["SnapshotEdge"], True),
                     23: ("signatures", "sigs", True)},
    "SnapshotEdge": {1: ("to", "bytes", True), 2: ("estimate", "Estimate", True), 3: ("link", "text", False)},
    "ViewFixture": {1: ("version", "u8", True), 2: ("view", "ClientView", True),
                    3: ("creds", "DeviceCreds", True)},
}
LIMIT = {"u8": 255, "u16": 65535, "u32": 2**32 - 1, "u64": 2**64 - 1}


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def empty(v):
    return v is False or (not isinstance(v, bool) and v in (0, b"", "", [], {}))


def check_type(t, v, out):
    if v is None:
        raise Fail("non_canonical_record")
    if isinstance(t, list):
        if not isinstance(v, list):
            raise Fail("type")
        for x in v:
            check_type(t[0], x, out)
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
    elif t == "params":
        if not isinstance(v, dict) or not all(isinstance(k, str) for k in v):
            raise Fail("type")
        if not all(isinstance(x, (str, bytes, int)) for x in v.values()):
            raise Fail("type")
        if any(is_int(x) and x < 0 for x in v.values()):
            raise Fail("type")
    elif t == "sigs":
        if not (isinstance(v, list) and all(isinstance(e, list) and len(e) == 2 and
                                            all(isinstance(x, bytes) for x in e) for e in v)):
            raise Fail("type")
    elif t == "pairs":
        if not (isinstance(v, list) and all(isinstance(e, list) and len(e) == 2 and
                                            all(isinstance(x, str) for x in e) for e in v)):
            raise Fail("type")
    else:
        check_record(t, v, out)


def check_record(name, m, out):
    """Schema check; appends (name, map) of every record in the tree to out."""
    if not isinstance(m, dict):
        raise Fail("type")
    if any(not is_int(k) or k < 0 for k in m):
        raise Fail("record_key")
    out.append((name, m))
    for f, (_, t, req) in sorted(SCHEMAS[name].items()):
        if f not in m:
            if req:
                raise Fail("non_canonical_record")
            continue
        if not req and empty(m[f]):
            raise Fail("non_canonical_record")
        check_type(t, m[f], out)


def decode(raw, name):
    """Strict decode of a record: core/cbor codes, then schema. Returns (map, records)."""
    try:
        CB.check(raw)
    except CB.Bad as e:
        raise Fail(e.code)
    m = dec(raw)
    recs = []
    check_record(name, m, recs)
    return m, recs


REF_FIELDS = {"EntryPoint": (1, 2), "LogicalNode": (1,), "OverlayInbound": (1,),
              "CandidatePath": (1, 2, 3), "EdgeEstimate": (1, 2)}


def static_checks(recs, top):
    """README §6 step 1 b-e on a decoded record tree."""
    for name, m in recs:
        if name in ("NetworkBundle", "ClientView", "ViewFixture", "DeviceCreds") and m[1] != 1:
            raise Fail("bad_version")
    for name, m in recs:
        lens = []
        if name == "NetworkBundle":
            if len(m[2]) != 32 or len(m[8]) != 32:
                raise Fail("bad_length")
        if name == "Audience" or name == "ClientView":
            if not 1 <= len(m[2]) <= 64:
                raise Fail("bad_length")
        if name == "ClientView":
            lens.append(m[3])
        for f in REF_FIELDS.get(name, ()):
            lens.append(m[f])
        if name == "CandidatePath":
            lens += m.get(4, [])
            if 5 in m and not 1 <= len(m[5]) <= 64:
                raise Fail("bad_length")
        if name == "ExitClass":
            lens += m[2]
        if any(not 1 <= len(x) <= 32 for x in lens):
            raise Fail("bad_length")
        if name == "EntryPoint" and len(m[4]) not in (4, 16):
            raise Fail("bad_length")
        if name == "LogicalNode" and len(m[2]) not in (4, 16):
            raise Fail("bad_length")
        if name == "LogicalNode" and 7 in m and not 1 <= len(m[7]) <= 32:
            raise Fail("bad_length")
        if name == "NodeExtCredBox" and len(m[1]) != 16:
            raise Fail("bad_length")
        if name == "NodeCred" and (not 1 <= len(m[1]) <= 32 or len(m.get(4, b"1234")) != 4 or
                                   len(m.get(5, b"0123456789abcdef")) != 16):
            raise Fail("bad_length")
        if name == "ProbeSink" and 1 in m and len(m[1]) not in (4, 16):
            raise Fail("bad_length")
        if name == "DeviceCreds" and 4 in m and len(m[4]) != 24:
            raise Fail("bad_length")
        if name == "NodeSlot" and len(m[1]) != 16:
            raise Fail("bad_length")
        if name == "NodeAwgPeer" and (len(m.get(2, b"1234")) != 4 or len(m.get(3, bytes(16))) != 16):
            raise Fail("bad_length")
    for name, m in recs:
        if name == "NetworkBundle" and (m[4] < 1 or m[6] <= m[5]):
            raise Fail("bad_value")
        if name == "Audience" and m[1] not in (1, 2):
            raise Fail("bad_value")
        if name == "EntryPoint" and m[5] < 1:
            raise Fail("bad_value")
        if name == "OverlayInbound" and m[2] < 1:
            raise Fail("bad_value")
        if name == "ProbeSink":
            if m[2] < 1:
                raise Fail("bad_value")
            if 3 in m and any(len(p) < 2 or not p.startswith("/") for p in m[3]):
                raise Fail("bad_value")
        if name == "NodeKeyBox" and m[1] > (1 << 63) - 1:
            raise Fail("bad_value")
        if name in ("NodeSlots", "NodeSlot", "NodeAwgPeer") and any(
                is_int(x) and x > (1 << 63) - 1 for x in m.values()):
            raise Fail("bad_value")
        if name == "Estimate" and (m.get(3, 0) > 1000000 or m.get(5, 0) > 1000000):
            raise Fail("bad_value")
        if name == "Switching" and not 1 <= m[5] <= 4:
            raise Fail("bad_value")
        if name == "ClassPolicy" and 5 in m and not 1 <= m[5] <= 4:
            raise Fail("bad_value")
        if name == "ExitClass" and not m[2]:
            raise Fail("bad_value")
        if name == "LogicalNode" and (m.get(8, 1) not in (1, 2) or m.get(9, 0) > 100):
            raise Fail("bad_value")
    if top == "NetworkBundle":
        b = recs[0][1]
        kind = b[3][1]
        if kind == 1 and (17 not in b or 12 not in b or 10 in b or 11 in b or 14 in b or 15 in b or 16 in b or 18 in b):
            raise Fail("bad_fields")
        if kind == 2 and (11 in b or 12 in b or 17 in b):
            raise Fail("bad_fields")


# ---- view checks (§6.1), creds (§6.2), effective view (§7) -------------------------

def with_(d, upd):
    n = dict(d)
    n.update(upd)
    return n


def ascending(xs):
    return all(a < b for a, b in zip(xs, xs[1:]))


def check_view(v):
    entries, nodes = v[4], v[5]
    paths, edges, classes = v.get(6, []), v.get(7, []), v.get(8, [])
    tac = v[9]
    lists = [[e[1] for e in entries], [n[1] for n in nodes], [p[1] for p in paths],
             [(e[1], e[2]) for e in edges], [c[1].encode() for c in classes],
             [c[1].encode() for c in tac.get(4, [])], [s.encode() for s in tac.get(6, [])]]
    for n in nodes:
        lists.append([i[1] for i in n.get(3, [])])
        lists.append([t.encode() for t in n.get(6, [])])
    for c in classes:
        lists.append(c[2])
    if 10 in v and 3 in v[10]:
        lists.append([p.encode() for p in v[10][3]])
    if not all(ascending(x) for x in lists):
        raise Fail("bad_order")
    refs = [e[1] for e in entries] + [n[1] for n in nodes] + [p[1] for p in paths] + \
        [i[1] for n in nodes for i in n.get(3, [])]
    if len(set(refs)) != len(refs):
        raise Fail("duplicate_ref")
    if any(e[3] != v[3] for e in entries):
        raise Fail("entry_not_in_bucket")
    node_refs = {n[1] for n in nodes}
    used = [e[2] for e in entries] + [x for p in paths for x in [p[2], p[3]] + p.get(4, [])] + \
        [x for e in edges for x in (e[1], e[2])] + [x for c in classes for x in c[2]]
    if any(r not in node_refs for r in used):
        raise Fail("unknown_ref")
    entry_nodes = {e[2] for e in entries}
    for p in paths:
        hops = p.get(4, [])
        if 4 in p and 5 in p:
            raise Fail("bad_path")
        if p[2] not in entry_nodes:
            raise Fail("bad_path")
        if 4 in p:
            if len(set(hops)) != len(hops) or p[2] in hops or hops[-1] != p[3] or \
                    1 + len(hops) > tac[3][5]:
                raise Fail("bad_path")
        elif 5 not in p and p[3] != p[2]:
            raise Fail("bad_path")


def check_creds(c, view, device_id):
    if c[2] != device_id:
        raise Fail("wrong_audience")
    targets = [x[1] for x in c[3]]
    if not ascending(targets):
        raise Fail("bad_order")
    known = {e[1] for e in view[4]} | {i[1] for n in view[5] for i in n.get(3, [])}
    if any(t not in known for t in targets):
        raise Fail("unknown_ref")


def decode_creds(pt):
    try:
        c, recs = decode(pt, "DeviceCreds")
    except Fail:
        raise Fail("bad_creds")
    try:
        static_checks(recs, "DeviceCreds")
    except Fail:
        raise Fail("bad_creds")
    return c


def expired(not_after, now):
    return not_after is not None and now > not_after


def effective(v, now, creds=None):
    entries = [e for e in v[4] if not expired(e.get(7), now)]
    live = {e[2] for e in entries}
    paths = []
    for p in v.get(6, []):
        if expired(p.get(7), now) or p[2] not in live:
            continue
        est = 6 in p and not expired(p[6][6], now)
        paths.append({"id": p[1].hex(), "estimate": est})
    edges = [[e[1].hex(), e[2].hex()] for e in v.get(7, []) if not expired(e[3][6], now)]
    out = {"entries": [e[1].hex() for e in entries], "paths": paths, "edges": edges}
    if creds is not None:
        out["creds"] = [x[1].hex() for x in creds[3] if not expired(x.get(6), now)]
    return out


# ---- bundle verification (§6) ----------------------------------------------------

DEVICE, NODE = 1, 2
SCOPE = "bundle:issue"


def bundle_hash(m):
    return blake(enc({k: x for k, x in m.items() if k != 23}))


def bundle_msg(h):
    return label("bundle") + h


def verify_chain(m):
    """§6 step 4: returns (chain model, head hash) or raises Fail(bad_chain, detail)."""
    aums = m[7]
    if not aums:
        raise Fail("bad_chain", "empty")
    chain, prev = CH.Chain(), None
    for i, raw in enumerate(aums):
        try:
            CB.check(raw)
        except CB.Bad as e:
            raise Fail("bad_chain", e.code)
        a = dec(raw)
        err = CH.check_record("AUM", a) if isinstance(a, dict) else "type"
        if err:
            raise Fail("bad_chain", err)
        h = CH.aum_hash(a)
        if i == 0 and h != m[2]:
            raise Fail("bad_chain", "genesis_mismatch")
        if i > 0 and a.get(3) != prev:
            raise Fail("bad_chain", "not_linear")
        r = chain.add(raw)
        if r != "ok":
            raise Fail("bad_chain", r)
        prev = h
    if prev != m[8]:
        raise Fail("bad_chain_head")
    return chain, prev


def check_node_slots(ns, node_keys):
    """README §6.4 (node audience, field 15)."""
    slots = ns[4]
    if not ascending([(sl[1], sl[2]) for sl in slots]):
        raise Fail("bad_order")
    for sl in slots:
        if not ascending([p[1] for p in sl.get(11, [])]):
            raise Fail("bad_order")
    for sl in slots:
        for p in sl.get(11, []):
            if p[1] not in (sl[6], sl[6] - 1) or (2 not in p and 3 not in p):
                raise Fail("bad_node_slots")
    if node_keys and ns[1] != max(nk[1] for nk in node_keys):
        raise Fail("bad_node_slots")


def check_node_ext_creds(m, node_sk):
    """README §6.5 (node audience, field 16): order, then per box open and decode."""
    boxes = m[16]
    if not ascending([(x[1], x[2]) for x in boxes]):
        raise Fail("bad_order")
    out = []
    for x in boxes:
        try:
            pt = SB.sealedbox_open(node_sk, x[3], "node-ext-creds", m[2], m[3][2], m[4])
        except Exception:
            raise Fail("node_ext_creds_open_failed")
        try:
            o = EX.decode(pt, "NodeExtOutbound")
        except EX.Fail:
            raise Fail("bad_node_ext_creds")
        if o[2] != x[1] or o[3] != x[2]:
            raise Fail("bad_node_ext_creds")
        out.append({"resource_id": x[1].hex(), "seat_idx": x[2], "plaintext": pt.hex(),
                    "outbound": EX.describe("NodeExtOutbound", o)})
    return out


def verify(raw, ctx):
    """Returns the expect dict of a verify case."""
    try:
        m, recs = decode(raw, "NetworkBundle")
        static_checks(recs, "NetworkBundle")
        if m[2] != ctx["pinned"]:
            raise Fail("wrong_network")
        if m[3][1] != ctx["kind"] or m[3][2] != ctx["id"]:
            raise Fail("wrong_audience")
        chain, head = verify_chain(m)
        state = chain.aums[head]["state"]
        h = bundle_hash(m)
        issuer, bad = None, False
        for kid, sig in m[23]:
            kd = state.keys.get(kid)
            if kd is None or SCOPE not in kd[5]:
                continue
            if CH.verify(kd[2], bundle_msg(h), sig):
                issuer = issuer or kid
            else:
                bad = True
        if issuer is None:
            raise Fail("bad_signature" if bad else "unauthorized_issuer")
        if ctx["now"] > m[6]:
            raise Fail("expired")
        hashes = []
        for op in m.get(9, []):
            try:
                CB.check(op)
            except CB.Bad:
                raise Fail("bad_op")
            o = dec(op)
            if not isinstance(o, dict) or any(not is_int(k) or k < 0 for k in o):
                raise Fail("bad_op")
            hashes.append(blake(enc({k: x for k, x in o.items() if k != 23})))
        if not ascending(hashes):
            raise Fail("ops_order")
        for sn in m.get(10, []):
            try:
                s, _ = decode(sn, "EdgeSnapshot")
            except Fail:
                raise Fail("bad_snapshot")
            if s[1] != 1 or s[2] != m[2]:
                raise Fail("bad_snapshot")
        creds = None
        node_keys_out = None
        view_m = view_pt = None
        if m[3][1] == DEVICE:
            # §6.1: open the sealed view, then its step 1-4 checks.
            try:
                view_pt = SB.sealedbox_open(ctx["device_sk"], m[17], "device-view", m[2], m[3][2], m[4])
            except Exception:
                raise Fail("view_open_failed")
            try:
                view_m, view_recs = decode(view_pt, "ClientView")
                static_checks(view_recs, "ClientView")
            except Fail:
                raise Fail("bad_view")
            if view_m[2] != m[3][2]:
                raise Fail("wrong_audience")
            check_view(view_m)
            try:
                pt = SB.sealedbox_open(ctx["device_sk"], m[12], "device-creds", m[2], m[3][2], m[4])
            except Exception:
                raise Fail("creds_open_failed")
            creds = decode_creds(pt)
            check_creds(creds, view_m, m[3][2])
        elif m[3][1] == NODE and 14 in m:
            nks = m[14]
            if not ascending([nk[1] for nk in nks]):
                raise Fail("bad_order")
            node_keys_out = []
            for nk in nks:
                try:
                    kpt = SB.sealedbox_open(ctx["node_sk"], nk[2], "k-node", m[2], m[3][2], nk[1])
                except Exception:
                    raise Fail("node_key_open_failed")
                if len(kpt) != 32:
                    raise Fail("bad_node_key")
                node_keys_out.append({"generation": nk[1], "key": kpt.hex()})
        if m[3][1] == NODE and 15 in m:
            check_node_slots(m[15], m.get(14))
        ext_out = None
        if m[3][1] == NODE and 16 in m:
            ext_out = check_node_ext_creds(m, ctx["node_sk"])
        result = "ok"
        loc = ctx.get("local")
        if loc:
            path = [CH.aum_hash(dec(a)) for a in m[7]]
            if loc["chain"][-1] not in path:
                raise Fail("stale_chain" if head in loc["chain"] else "chain_diverged")
            if m[4] < loc["seq"]:
                raise Fail("rollback")
            if m[4] == loc["seq"]:
                if h != loc["bundle_hash"]:
                    raise Fail("seq_conflict")
                result = "duplicate"
    except Fail as e:
        out = {"error": e.code}
        if e.detail:
            out["chain_error"] = e.detail
        return out
    out = {"result": result, "bundle_hash": h.hex(), "chain_head": head.hex(), "issuer": issuer.hex()}
    if creds is not None:
        out["view"] = view_pt.hex()
        out["creds"] = pt.hex()
        out["effective"] = effective(view_m, ctx["now"], creds)
    if node_keys_out is not None:
        out["node_keys"] = node_keys_out
    if ext_out is not None:
        out["node_ext_creds"] = ext_out
    return out


# ---- fixtures ---------------------------------------------------------------------

def seed(name):
    return blake(b"meshvpn bundle test vectors, public seed: " + name.encode())


ED = {n: seed(n) for n in ("root", "issuer", "noscope", "outsider", "issuer2", "node-s5", "other-root")}
PUB = {n: CH.public_of(s) for n, s in ED.items()}
KID = {n: CH.key_id(1, p) for n, p in PUB.items()}

DEVICE_SK = seed("device x25519")
DEVICE_PK = SB.x25519(DEVICE_SK, SB.BASEPOINT)
OTHER_SK = seed("other device x25519")
NODE_SK = seed("node s5 x25519")
NODE_PK = SB.x25519(NODE_SK, SB.BASEPOINT)
OTHER_NODE_SK = seed("other node x25519")
OTHER_NODE_PK = SB.x25519(OTHER_NODE_SK, SB.BASEPOINT)
K_NODE_0 = seed("K_N[0] node s5")
K_NODE_1 = seed("K_N[1] node s5")
BUNDLE_TOKEN_RAW = seed("bundle-token device")[:24]  # stand-in for HMAC(sub_secret[g], ...)[0:24]
DEVICE_ID = b"device-laptop-01"
OTHER_DEVICE = b"device-phone-02"
NODE_ID = hashlib.sha256(label("node-id") + lp(PUB["node-s5"])).digest()  # ADR-0019

MS = 1797033600000          # 2026-12-12T00:00:00Z
HOUR, DAY = 3600000, 86400000


def hlc(ms):
    return ms << 16


NOW = hlc(MS + 12 * HOUR)


def keydef(name, role, weight, scopes, lbl):
    return {1: 1, 2: PUB[name], 3: role, 4: weight, 5: sorted(scopes, key=str.encode), 6: lbl}


def aum(kind, prev, t, **f):
    m = {1: 1, 2: kind, 10: hlc(MS - 30 * DAY + t)}
    if prev is not None:
        m[3] = prev
    for k, v in f.items():
        m[{"key": 4, "key_id": 5, "revoke": 7, "params": 8}[k]] = v
    return m


def sign_aum(m, *signers):
    h = CH.aum_hash(m)
    out = dict(m)
    out[23] = [[KID[s], CH.sign(ED[s], CH.sig_msg(h))] for s in signers]
    return out


def chain_fixture(root="root"):
    g = sign_aum(aum(CH.GENESIS, None, 0, key=keydef(root, 1, 100, [CH.CHAIN], "root"),
                     params={1: "example-net", 2: 100}), root)
    a1 = sign_aum(aum(CH.ADDKEY, CH.aum_hash(g), 1,
                      key=keydef("issuer", 3, 10, ["bundle:issue", "nodes:write", "users:write"], "owner laptop")),
                  root)
    a2 = sign_aum(aum(CH.ADDKEY, CH.aum_hash(a1), 2, key=keydef("noscope", 3, 10, ["nodes:write"], "no bundle scope")),
                  root)
    return [g, a1, a2]


CHAIN = chain_fixture()
NETWORK_ID = CH.aum_hash(CHAIN[0])


def chash(a):
    return CH.aum_hash(a)


def raw_chain(aums):
    return [enc(a) for a in aums]


def ip(*parts):
    return bytes(parts)


def ip6(last):
    return bytes.fromhex("fd00000000000000000000000000") + last.to_bytes(2, "big")


REALITY = {"security": "reality", "sni": "www.example.com", "pbk": seed("reality pbk s4"),
           "sid": bytes.fromhex("6ba85179e30d4fc2"), "flow": "xtls-rprx-vision"}
XHTTP = {"network": "xhttp", "path": "/x7", "security": "tls", "sni": "cdn.example.net", "mode": "packet-up"}
HY2 = {"obfs": "salamander", "sni": "www.example.org"}
OVERLAY_TLS = {"security": "tls", "sni": "ov.mesh.internal", "pin": seed("overlay tls key")}


def est(p50, nd, **kw):
    m = {1: p50, 6: nd}
    for k, f in (("p95", 2), ("loss", 3), ("goodput", 4), ("freeze", 5)):
        if k in kw:
            m[f] = kw[k]
    return m


BUCKET_A, BUCKET_B, BUCKET_DEFAULT = b"bucket-a", b"bucket-b", b"default"
LINKS = ("link:wireguard", "link:xhttp")
PROBE_SINK_EXPLICIT = {1: ip(127, 0, 0, 1), 2: 18480,
                       3: ["/bytes/<n>", "/generate_204", "/hold", "/ping"]}
PROBE_SINK_OVERLAY = {2: 18080}

# Network model shared by project.json and the views of verify.json. Public addresses use
# documentation ranges; "public" of nodes that are not entries of the bucket must never leak.
MODEL_NODES = [
    {"ref": b"s2", "overlay": ip6(2), "public": [{"ref": b"s2/pub", "bucket": None, "address": ip(203, 0, 113, 2),
                                                  "port": 443, "protocol": "vless", "params": REALITY}],
     "inbounds": [{"ref": b"s2/ov", "port": 8443, "protocol": "vless", "params": OVERLAY_TLS}],
     "region": "EU", "caps": 7, "tags": ["dc", "eu-west"]},
    {"ref": b"s3", "overlay": ip6(3), "public": [],
     "inbounds": [{"ref": b"s3/ov", "port": 8443, "protocol": "vless", "params": OVERLAY_TLS}],
     "region": "EU", "caps": 5, "tags": []},
    {"ref": b"s4", "overlay": ip6(4),
     "public": [{"ref": b"s4/reality", "bucket": BUCKET_A, "address": ip(198, 51, 100, 4), "port": 443,
                 "protocol": "vless", "params": REALITY}],
     "inbounds": [], "region": "EU", "caps": 1, "tags": []},
    {"ref": b"s5", "overlay": ip6(5),
     "public": [{"ref": b"s5/hy2", "bucket": BUCKET_A, "address": ip(198, 51, 100, 5), "port": 8443,
                 "protocol": "hysteria2", "params": HY2},
                {"ref": b"s5/xhttp", "bucket": BUCKET_A, "address": ip(198, 51, 100, 5), "port": 443,
                 "protocol": "vless", "params": XHTTP},
                {"ref": b"s5/xhttp-b", "bucket": BUCKET_B, "address": ip(198, 51, 100, 55), "port": 443,
                 "protocol": "vless", "params": XHTTP}],
     "inbounds": [{"ref": b"s5/ov", "port": 8443, "protocol": "vless", "params": OVERLAY_TLS}],
     "region": "EU", "caps": 7, "tags": []},
    {"ref": b"s6", "overlay": ip6(6),
     "public": [{"ref": b"s6/reality", "bucket": BUCKET_B, "address": ip(198, 51, 100, 6), "port": 443,
                 "protocol": "vless", "params": REALITY}],
     "inbounds": [{"ref": b"s6/ov", "port": 8443, "protocol": "vless", "params": OVERLAY_TLS}],
     "region": "NA", "caps": 5, "tags": []},
    {"ref": b"s7", "overlay": ip6(7),
     "public": [{"ref": b"s7/pub", "bucket": None, "address": ip(203, 0, 113, 7), "port": 443,
                 "protocol": "trojan", "params": {}}],
     "inbounds": [], "region": "EU", "caps": 0, "tags": ["transit"]},
]
VALID_TO = hlc(MS + DAY)
STALE = hlc(MS + 6 * HOUR)  # already expired at NOW
MODEL_EDGES = [  # raw snapshot data: (from, to, estimate, link transport)
    (b"s4", b"s2", est(120, VALID_TO, p95=410, loss=40000), "link:xhttp"),
    (b"s5", b"s2", est(41, VALID_TO, p95=60, loss=1000, goodput=90000), "link:wireguard"),
    (b"s5", b"s3", est(55, STALE, p95=80), "link:wireguard"),
    (b"s5", b"s7", est(20, VALID_TO), "link:wireguard"),
    (b"s6", b"s2", est(30, VALID_TO), "link:wireguard"),
    (b"s7", b"s3", est(25, VALID_TO, freeze=2000), "link:xhttp"),
]
MODEL_PATHS = [  # issued by a planner / aggregator: (id, entry, exit, hops, token, estimate, not_after)
    (b"p1", b"s5", b"s2", [b"s2"], b"pa1.mesh", est(98, VALID_TO, p95=140), None),
    (b"p2", b"s4", b"s3", [b"s2", b"s3"], b"pa2.mesh", est(160, VALID_TO), VALID_TO),
    (b"p3", b"s6", b"s2", [b"s2"], b"pb3.mesh", est(40, VALID_TO), None),
    (b"p4", b"s5", b"s5", [], None, est(30, STALE), None),
]
MODEL_CLASSES = [("banking", [b"s2"]), ("gaming", [b"s6"]), ("generic", [b"s2", b"s3", b"s5", b"s6"])]
TACTICS = {
    1: 72 * HOUR,
    2: {1: 60, 2: 8 << 20, 3: 2, 4: 250, 5: 10 * 60000},
    3: {1: 150000, 2: 5 * 60000, 3: 10 * 60000, 4: 4000, 5: 3},
    4: [{1: "banking", 2: 2 * HOUR}, {1: "gaming", 2: 30 * 60000, 3: 120, 4: True},
        {1: "generic", 2: 30 * 60000}],
    5: True,
    6: ["hysteria2", "vless"],
    7: [["hysteria2", "vless"], ["vless", "vless"], ["vless", "hysteria2"]],
}


def transport(protocol, params):
    t = {1: protocol}
    if params:
        t[2] = dict(params)
    return t


def project(variant, bucket, device_id, nodes_src=None, probe_sink=None):
    """README §9. variant: "logical" (option B) or "paths" (opaque path tokens)."""
    src = MODEL_NODES if nodes_src is None else nodes_src
    entries, entry_nodes, other_entries = [], set(), set()
    for n in src:
        for p in n["public"]:
            if p["bucket"] == bucket:
                e = {1: p["ref"], 2: n["ref"], 3: bucket, 4: p["address"], 5: p["port"],
                     6: transport(p["protocol"], p["params"])}
                entries.append(e)
                entry_nodes.add(n["ref"])
    for n in src:
        if n["ref"] not in entry_nodes and any(p["bucket"] is not None for p in n["public"]):
            other_entries.add(n["ref"])
    paths = []
    for pid, entry, exit_, hops, token, e, nd in MODEL_PATHS:
        if entry not in entry_nodes:
            continue
        p = {1: pid, 2: entry, 3: exit_}
        if variant == "logical" and hops:
            p[4] = list(hops)
        if variant == "paths" and token:
            p[5] = token
        if e:
            p[6] = dict(e)
        if nd:
            p[7] = nd
        paths.append(p)
    if variant == "logical":
        keep = {n["ref"] for n in src}
    else:
        keep = entry_nodes | {p[3] for p in paths}
    nodes = []
    for n in src:
        if n["ref"] not in keep:
            continue
        x = {1: n["ref"], 2: n["overlay"]}
        if n["inbounds"]:
            x[3] = [{1: i["ref"], 2: i["port"], 3: transport(i["protocol"], i["params"])} for i in n["inbounds"]]
        if n["region"]:
            x[4] = n["region"]
        if n["caps"]:
            x[5] = n["caps"]
        if n["tags"]:
            x[6] = sorted(n["tags"])
        nodes.append(x)
    edges = []
    if variant == "logical":
        for f, t, e, _link in MODEL_EDGES:
            if f not in other_entries and f in keep and t in keep:
                edges.append({1: f, 2: t, 3: dict(e)})
    classes = []
    for name, exits in MODEL_CLASSES:
        ex = sorted(x for x in exits if x in keep)
        if ex:
            classes.append({1: name, 2: ex})
    v = {1: 1, 2: device_id, 3: bucket, 4: sorted(entries, key=lambda e: e[1]),
         5: sorted(nodes, key=lambda n: n[1]), 9: TACTICS}
    if paths:
        v[6] = sorted(paths, key=lambda p: p[1])
    if edges:
        v[7] = sorted(edges, key=lambda e: (e[1], e[2]))
    if classes:
        v[8] = classes
    if probe_sink is not None:
        v[10] = dict(probe_sink)
    return v


def leak_list(bucket, nodes_src=None):
    """Byte strings that must not appear in a view for this bucket."""
    src = MODEL_NODES if nodes_src is None else nodes_src
    out = []
    for n in src:
        for p in n["public"]:
            if p["bucket"] != bucket:
                out.append(p["address"])
    return out + [s.encode() for s in LINKS]


def creds_for(view, device_id, extra=None):
    targets = [e[1] for e in view[4]] + [i[1] for n in view[5] for i in n.get(3, [])]
    creds = []
    for t in sorted(targets):
        c = {1: t, 2: seed("cred " + t.decode())[:16]}
        if t == b"s5/hy2":
            c[3] = seed("uid s5").hex()[:32] + ":0"
        creds.append(c)
    m = {1: 1, 2: device_id, 3: creds}
    if extra:
        m.update(extra)
    return m


def seal(plaintext, seq, network_id=None, device_id=DEVICE_ID, pk=None):
    esk = seed("esk %d" % seq)
    _, _, _, box = SB.sealedbox_seal(esk, pk or DEVICE_PK, "device-creds", network_id or NETWORK_ID,
                                     device_id, seq, plaintext)
    return box


def seal_view(view_cbor, seq, network_id=None, device_id=DEVICE_ID, pk=None):
    """Sealed device view (README §5.4): purpose device-view, generation = bundle Seq."""
    esk = seed("esk device-view %d" % seq)
    _, _, _, box = SB.sealedbox_seal(esk, pk or DEVICE_PK, "device-view", network_id or NETWORK_ID,
                                     device_id, seq, view_cbor)
    return box


def seal_knode(key_bytes, gen, network_id=None, node_id=NODE_ID, pk=None):
    esk = seed("esk k-node %d" % gen)
    _, _, _, box = SB.sealedbox_seal(esk, pk or NODE_PK, "k-node", network_id or NETWORK_ID,
                                     node_id, gen, key_bytes)
    return box


# ---- gateway logical exits (README §4.2.3, §5.3, §6.5; ADR-0032) -----------------------

EXT_PORT = 1080
CAP_UDP, CAP_EXIT = 1, 4


def ext_ids(resource_id, seat_idx):
    """README §4.2.3: (ext_ref, ext_inbound, ext_path, ext_addr) of a gateway seat."""
    tail = lp(resource_id) + u64(seat_idx)
    ext_ref = blake(label("ext-exit") + tail)[:16]
    ext_in = blake(label("ext-exit-in") + tail)[:16]
    ext_path = blake(label("ext-exit-path") + tail)[:16]
    ext_addr = b"\xfd" + blake(label("ext-exit-addr") + tail)[:15]
    return ext_ref, ext_in, ext_path, ext_addr


def outbound_tag(resource_id, seat_idx):
    return "ext-" + ext_ids(resource_id, seat_idx)[0].hex()


def gateway_records(gateway_ref, resource_id, seat_idx, provider, standing=1, exit_trust=None):
    """README §4.2.3 item 2: the LogicalNode and CandidatePath a device gets for a delivered seat."""
    ext_ref, ext_in, ext_path, ext_addr = ext_ids(resource_id, seat_idx)
    node = {1: ext_ref, 2: ext_addr, 3: [{1: ext_in, 2: EXT_PORT, 3: {1: "socks"}}], 5: CAP_EXIT | CAP_UDP,
            7: provider}
    if standing == 2:
        node[8] = 2
    if exit_trust:
        node[9] = exit_trust
    path = {1: ext_path, 2: gateway_ref, 3: ext_ref, 4: [ext_ref]}
    return node, path


GW_RES_A = seed("gateway resource a")[:16]   # fake 16-byte Resource entity ids
GW_RES_B = seed("gateway resource b")[:16]
GW_PROVIDER_A = EX.provider_domain_id("acme-vpn.example", GW_RES_A)
GW_PROVIDER_B = EX.provider_domain_id(None, GW_RES_B)
GW_PROFILE = {1: 1, 2: "123e4567-e89b-42d3-a456-426614174000", 3: "v2rayN/7.12.7", 6: "server-gw"}


def ext_outbound(resource_id, seat_idx, provider, lease_epoch=3, not_after=None, endpoints=None,
                 allowed_users=None, **over):
    """NodeExtOutbound (spec/extsub §4.4) the issuer seals for the gateway node."""
    m = {1: 1, 2: resource_id, 3: seat_idx, 4: lease_epoch, 5: provider,
         6: outbound_tag(resource_id, seat_idx),
         7: EX.endpoints() if endpoints is None else endpoints,
         8: not_after if not_after is not None else hlc(MS + 30 * DAY),
         10: [f"{UID_S1.hex()}:0", f"{UID_S1.hex()}:1"] if allowed_users is None else allowed_users}
    for k, v in over.items():
        f = int(k[1:])
        if v is None:
            m.pop(f, None)
        else:
            m[f] = v
    return m


def seal_ext(plaintext, seq, network_id=None, node_id=None, pk=None, tag=""):
    esk = seed("esk node-ext-creds %d %s" % (seq, tag))
    _, _, _, box = SB.sealedbox_seal(esk, pk or NODE_PK, "node-ext-creds", network_id or NETWORK_ID,
                                     node_id or NODE_ID, seq, plaintext)
    return box


def ext_box(resource_id, seat_idx, plaintext=None, seq=7, **kw):
    """NodeExtCredBox; plaintext defaults to the canonical NodeExtOutbound of the seat."""
    if plaintext is None:
        prov = GW_PROVIDER_A if resource_id == GW_RES_A else GW_PROVIDER_B
        plaintext = enc(ext_outbound(resource_id, seat_idx, prov))
    return {1: resource_id, 2: seat_idx,
            3: seal_ext(plaintext, seq, tag="%s/%d" % (resource_id.hex(), seat_idx), **kw)}


def ext_boxes(seq=7):
    """Two boxes sorted by (ResourceID, SeatIdx): one with two allowed users, one empty pool seat."""
    return sorted([ext_box(GW_RES_A, 0, seq=seq),
                   ext_box(GW_RES_B, 65534, plaintext=enc(ext_outbound(
                       GW_RES_B, 65534, GW_PROVIDER_B, lease_epoch=11, endpoints=EX.endpoints()[:1],
                       allowed_users=[], f9=GW_PROFILE)), seq=seq)],
                  key=lambda x: (x[1], x[2]))


UID_S1 = bytes.fromhex("00112233445566778899aabbccddeeff")  # fake uid_N values
UID_S2 = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")
T_ROT = 1765411200  # Unix seconds, 2025-12-11T00:00:00Z


def node_slots(secret_gen=1, slots=None, **top):
    """NodeSlots fixture: uid S1 slot 0 in c_d_grace with two AWG peers, slot 1 on a daily timer,
    uid S2 slot 0 plain; g_grace open for g-1."""
    if slots is None:
        slots = [
            {1: UID_S1, 2: 0, 3: 2, 4: T_ROT - 3600, 5: 86400, 6: 1, 7: T_ROT, 8: 64800,
             11: [{1: 0, 2: ip(10, 77, 0x12, 0x34), 3: ip6(0x1234)},
                  {1: 1, 2: ip(10, 77, 0x56, 0x78), 3: ip6(0x5678)}]},
            {1: UID_S1, 2: 1, 3: 2, 6: 0, 9: 86400, 10: 259200},
            {1: UID_S2, 2: 0, 3: 0, 6: 0, 11: [{1: 0, 2: ip(10, 77, 0x9a, 0xbc)}]},
        ]
    m = {1: secret_gen, 4: slots}
    if secret_gen >= 1 and "rot" not in top:
        m[2], m[3] = T_ROT, 2 * 86400
    m.update({k: v for k, v in top.items() if isinstance(k, int)})
    return m


def gateway_view(standing=2, exit_trust=80):
    """Logical bucket-a view plus the gateway exit of seat (resource a, 1) held by entry node s5."""
    v = project("logical", BUCKET_A, DEVICE_ID)
    node, path = gateway_records(b"s5", GW_RES_A, 1, GW_PROVIDER_A, standing, exit_trust)
    v[5] = sorted(v[5] + [node], key=lambda n: n[1])
    v[6] = sorted(v.get(6, []) + [path], key=lambda p: p[1])
    return v


def placeholder_op(n):
    """Opaque stand-in for an Op record (the oplog encoding was not fixed when this suite was written)."""
    return enc({1: 1, 2: NETWORK_ID, 4: n, 9: {1: "placeholder op", 2: n}})


def sorted_ops(ops):
    return sorted(ops, key=lambda o: blake(enc({k: x for k, x in dec(o).items() if k != 23})))


def bundle(seq=7, view=None, creds=None, kind=DEVICE, aud=DEVICE_ID, chain=None, signers=("issuer",),
           created=None, not_after=None, ops=None, snapshots=None, mirrors=None, node_keys=None,
           node_slots=None, node_ext_creds=None, extra=None, sealed=None, sealed_view=None, post=None):
    chain = CHAIN if chain is None else chain
    m = {1: 1, 2: NETWORK_ID, 3: {1: kind, 2: aud}, 4: seq,
         5: created if created is not None else hlc(MS),
         6: not_after if not_after is not None else hlc(MS + 30 * DAY),
         7: raw_chain(chain), 8: chash(chain[-1]) if chain else bytes(32)}
    if ops:
        m[9] = ops
    if snapshots:
        m[10] = snapshots
    if kind == DEVICE:
        v = view if view is not None else project("logical", BUCKET_A, aud)
        m[17] = sealed_view if sealed_view is not None else seal_view(enc(v), seq, device_id=aud)
        m[12] = sealed if sealed is not None else seal(enc(creds or creds_for(v, aud)), seq, device_id=aud)
    if mirrors:
        m[13] = mirrors
    if node_keys:
        m[14] = node_keys
    if node_slots:
        m[15] = node_slots
    if node_ext_creds:
        m[16] = node_ext_creds
    if extra:
        m.update(extra)
    if post:
        post(m)
    h = bundle_hash(m)
    m[23] = [[KID[s], CH.sign(ED[s], bundle_msg(h))] for s in signers]
    return m


def snapshot(network_id=None, extra_edge=None):
    edges = [{1: hashlib.sha256(b"peer s2").digest(), 2: est(41, VALID_TO, p95=60, loss=1000), 3: "link:wireguard"},
             {1: hashlib.sha256(b"peer s3").digest(), 2: est(55, VALID_TO)}]
    m = {1: 1, 2: network_id or NETWORK_ID, 3: NODE_ID, 4: hlc(MS + HOUR), 5: edges}
    h = blake(enc(m))
    m[23] = [[KID["node-s5"], CH.sign(ED["node-s5"], label("edge-snapshot") + h)]]
    return m


# ---- output helpers ---------------------------------------------------------------

OUTPUTS = {}


def describe(name, m):
    """Named JSON form; unknown fields go to "unknown" as raw CBOR hex."""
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
    if t == "sigs":
        return [{"key_id": k.hex(), "signature": s.hex()} for k, s in v]
    if t == "params":
        return {k: (x.hex() if isinstance(x, bytes) else x) for k, x in sorted(v.items())}
    if isinstance(v, bytes):
        return v.hex()
    return v


def write(suite, description, cases, spec=SPEC):
    names = [c["name"] for c in cases]
    assert len(set(names)) == len(names), suite
    doc = {"suite": suite, "version": 1, "spec": spec, "generator": GEN, "description": description,
           "cases": cases}
    OUTPUTS[suite.split("/")[1] + ".json"] = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


# ---- encoding.json ----------------------------------------------------------------

def gen_encoding():
    cases = []

    def signed_case(name, comment, rec, m, lbl):
        unsigned = enc({k: x for k, x in m.items() if k != 23})
        h = blake(unsigned)
        cases.append({"name": name, "comment": comment, "input": {"record": rec, "cbor": enc(m).hex()},
                      "expect": {"decoded": describe(rec, m), "unsigned": unsigned.hex(), "hash": h.hex(),
                                 "sig_msg": (label(lbl) + h).hex()}})

    def plain_case(name, comment, rec, m):
        raw = enc(m)
        _, recs = decode(raw, rec)
        static_checks(recs, rec)
        cases.append({"name": name, "comment": comment, "input": {"record": rec, "cbor": raw.hex()},
                      "expect": {"decoded": describe(rec, m)}})

    b = bundle(mirrors=["https://mirror.example.net/b/9f2c"], ops=sorted_ops([placeholder_op(1), placeholder_op(2)]))
    signed_case("bundle-device", "device bundle: chain genesis..head, two placeholder ops, logical view, "
                "sealed creds, a mirror; signed by the issuer key over L(\"bundle\") || bundle_hash",
                "NetworkBundle", b, "bundle")
    nb = bundle(kind=NODE, aud=NODE_ID, snapshots=[enc(snapshot())], ops=[placeholder_op(3)])
    signed_case("bundle-node", "node bundle: no view, no creds, one raw edge snapshot", "NetworkBundle", nb, "bundle")
    nbk = bundle(kind=NODE, aud=NODE_ID, ops=[placeholder_op(3)],
                 node_keys=[{1: 0, 2: seal_knode(K_NODE_0, 0)}, {1: 1, 2: seal_knode(K_NODE_1, 1)}])
    signed_case("bundle-node-keys", "node bundle with sealed K_N[g] for generations 0 and 1 (purpose k-node)",
                "NetworkBundle", nbk, "bundle")
    nbs = bundle(kind=NODE, aud=NODE_ID, ops=[placeholder_op(3)],
                 node_keys=[{1: 0, 2: seal_knode(K_NODE_0, 0)}, {1: 1, 2: seal_knode(K_NODE_1, 1)}],
                 node_slots=node_slots())
    signed_case("bundle-node-slots", "node bundle with K_N[0], K_N[1] during g_grace and NodeSlots "
                "(field 15): window parameters and per-slot (uid_N, d, c, c_d, grace timings, timer, "
                "AWG addresses per slot_gen); times in Unix seconds", "NetworkBundle", nbs, "bundle")
    signed_case("edge-snapshot", "node-signed edge snapshot; link is node-only diagnostics; node = node_id "
                "(ADR-0019) of the signing key", "EdgeSnapshot", snapshot(), "edge-snapshot")
    v = project("paths", BUCKET_A, DEVICE_ID)
    plain_case("clientview-paths", "opaque-path variant: entries of bucket-a, entry and exit nodes only, "
               "token paths, no edges", "ClientView", v)
    plain_case("clientview-logical", "variant B: all nodes as overlay identities, filtered edges, hop paths",
               "ClientView", project("logical", BUCKET_A, DEVICE_ID))
    plain_case("clientview-probe-sink", "logical view with explicit ProbeSink (address, port, standard path set)",
               "ClientView", project("logical", BUCKET_A, DEVICE_ID, probe_sink=PROBE_SINK_EXPLICIT))
    plain_case("clientview-probe-sink-overlay", "logical view with ProbeSink omitting address/paths (exit overlay + defaults)",
               "ClientView", project("logical", BUCKET_A, DEVICE_ID, probe_sink=PROBE_SINK_OVERLAY))
    c = creds_for(v, DEVICE_ID)
    c[3][0][4] = ip(10, 77, 0, 2)
    c[3][0][5] = ip6(0x77)
    c[3][0][6] = VALID_TO
    plain_case("device-creds", "plaintext of the device-creds box; first cred has AWG addresses and an expiry",
               "DeviceCreds", c)
    ct = dict(c)
    ct[4] = BUNDLE_TOKEN_RAW
    plain_case("device-creds-bundle-token", "device-creds plaintext with the raw 24-byte bundle_token "
               "of the current secret generation (field 4)", "DeviceCreds", ct)
    plain_case("view-fixture", "unsigned milestone A/A2 fixture: view + plaintext creds", "ViewFixture",
               {1: 1, 2: v, 3: creds_for(v, DEVICE_ID)})

    pt = enc(creds_for(v, DEVICE_ID))
    box = seal(pt, 7)
    cases.append({"name": "device-creds-box", "comment": "sealed box v2 with purpose device-creds: "
                  "recipient_id = device_id, generation = bundle seq; esk is a fixed test value",
                  "input": {"record": "sealedbox", "network_id": NETWORK_ID.hex(), "device_id": DEVICE_ID.hex(),
                            "seq": 7, "device_sk": DEVICE_SK.hex(), "box": box.hex()},
                  "expect": {"aad": SB.sealedbox_aad("device-creds", NETWORK_ID, DEVICE_ID, 7).hex(),
                             "device_pk": DEVICE_PK.hex(), "plaintext": pt.hex()}})
    kbox = seal_knode(K_NODE_1, 1)
    cases.append({"name": "k-node-box", "comment": "sealed box v2 with purpose k-node: "
                  "recipient_id = node_id, generation = secret gen g, plaintext = raw 32-byte K_N[g]",
                  "input": {"record": "k-node-box", "network_id": NETWORK_ID.hex(), "node_id": NODE_ID.hex(),
                            "generation": 1, "node_sk": NODE_SK.hex(), "box": kbox.hex()},
                  "expect": {"aad": SB.sealedbox_aad("k-node", NETWORK_ID, NODE_ID, 1).hex(),
                             "node_pk": NODE_PK.hex(), "plaintext": K_NODE_1.hex()}})

    def bad(name, comment, rec, raw, code):
        try:
            _, recs = decode(raw, rec)
            static_checks(recs, rec)
        except Fail as e:
            assert e.code == code, (name, e.code)
        else:
            raise AssertionError(name)
        cases.append({"name": name, "comment": comment, "input": {"record": rec, "cbor": raw.hex()},
                      "expect": {"error": code}})

    good = enc(v)
    assert good[0] == 0xa8  # map(8), first key 1
    bad("view-key-order", "fields 1 and 2 swapped", "ClientView",
        bytes([0xa8]) + enc(2)[:1] + enc(v[2]) + b"\x01\x01" + good[4 + len(enc(v[2])):], "key_order")
    bad("view-non-minimal-version", "version 1 written as 0x1801", "ClientView",
        bytes([0xa8, 0x01, 0x18, 0x01]) + good[3:], "non_minimal")
    bad("view-trailing", "one extra byte", "ClientView", good + b"\x00", "trailing_bytes")
    bad("view-float", "region as a float", "ClientView",
        enc(with_(v, {5: [with_(v[5][0], {4: "@float@"})] + v[5][1:]})).replace(enc("@float@"), b"\xf9\x3c\x00"),
        "float")
    vv = dict(v)
    vv[6] = []
    bad("view-empty-optional", "paths written as an empty array instead of being omitted", "ClientView",
        enc(vv), "non_canonical_record")
    vv = dict(v)
    vv[7] = None
    bad("view-null-optional", "edges written as null", "ClientView", enc(vv), "non_canonical_record")
    t = dict(v[9])
    t[5] = False
    bad("tactics-false-bool", "warm_standby false written explicitly (false is empty)", "ClientView",
        enc(with_(v, {9: t})), "non_canonical_record")
    e = dict(v[4][0])
    del e[3]
    bad("entry-without-bucket", "EntryPoint without its required bucket", "ClientView",
        enc(with_(v, {4: [e] + v[4][1:]})), "non_canonical_record")
    e = dict(v[4][0])
    e[5] = 70000
    bad("entry-port-u16", "port above 65535 is a type error (uint16)", "ClientView",
        enc(with_(v, {4: [e] + v[4][1:]})), "type")
    tr = dict(v[4][0][6])
    tr[2] = dict(tr[2], extra=[1])
    bad("params-array", "transport params value must be text, bytes or uint", "ClientView",
        enc(with_(v, {4: [with_(v[4][0], {6: tr})] + v[4][1:]})), "type")
    bad("bundle-text-key", "record keys must be unsigned integers", "DeviceCreds",
        enc({1: 1, 2: DEVICE_ID, 3: [], "x": 1}), "record_key")
    bad("probe-sink-empty-paths", "ProbeSink.paths written as [] instead of omitted", "ClientView",
        enc(with_(v, {10: {2: 18080, 3: []}})), "non_canonical_record")
    bad("device-creds-token-length", "bundle_token of 23 bytes", "DeviceCreds",
        enc({1: 1, 2: DEVICE_ID, 3: [], 4: BUNDLE_TOKEN_RAW[:23]}), "bad_length")
    bad("node-slot-uid-length", "NodeSlot.uid of 15 bytes", "NetworkBundle",
        enc(bundle(kind=NODE, aud=NODE_ID, node_slots=node_slots(
            slots=[{1: UID_S1[:15], 2: 0, 3: 0, 6: 0}]))), "bad_length")
    bad("node-slot-awg-ipv4-length", "NodeAwgPeer.ipv4 of 16 bytes", "NetworkBundle",
        enc(bundle(kind=NODE, aud=NODE_ID, node_slots=node_slots(
            slots=[{1: UID_S1, 2: 0, 3: 0, 6: 0, 11: [{1: 0, 2: ip6(1)}]}]))), "bad_length")
    bad("node-slot-gen-overflow", "NodeSlot.slot_gen > 2^63-1", "NetworkBundle",
        enc(bundle(kind=NODE, aud=NODE_ID, node_slots=node_slots(
            slots=[{1: UID_S1, 2: 0, 3: 0, 6: 1 << 63}]))), "bad_value")
    bad("node-slot-empty-awg", "NodeSlot.awg written as [] instead of omitted", "NetworkBundle",
        enc(bundle(kind=NODE, aud=NODE_ID, node_slots=node_slots(
            slots=[{1: UID_S1, 2: 0, 3: 0, 6: 0, 11: []}]))), "non_canonical_record")
    bad("node-keys-empty", "NetworkBundle.node_keys written as [] instead of omitted", "NetworkBundle",
        enc(bundle(kind=NODE, aud=NODE_ID, post=lambda m: m.__setitem__(14, []))), "non_canonical_record")

    # ADR-0032 gateway fields: NetworkBundle field 16, LogicalNode fields 7-9.
    nbx = bundle(kind=NODE, aud=NODE_ID, ops=[placeholder_op(3)], node_ext_creds=ext_boxes())
    signed_case("bundle-node-ext-creds", "gateway node bundle with NodeExtCreds (field 16): two NodeExtCredBox "
                "sorted by (resource_id, seat_idx), each a node-ext-creds sealed box of a NodeExtOutbound",
                "NetworkBundle", nbx, "bundle")
    xpt = enc(ext_outbound(GW_RES_A, 0, GW_PROVIDER_A))
    xbox = ext_box(GW_RES_A, 0)[3]
    cases.append({"name": "node-ext-creds-box", "comment": "sealed box v2 with purpose node-ext-creds: "
                  "recipient_id = node_id, generation = bundle seq, plaintext = canonical NodeExtOutbound "
                  "(spec/extsub §4.4) of seat (resource a, 0); esk is a fixed test value",
                  "input": {"record": "node-ext-creds-box", "network_id": NETWORK_ID.hex(), "node_id": NODE_ID.hex(),
                            "seq": 7, "node_sk": NODE_SK.hex(), "box": xbox.hex()},
                  "expect": {"aad": SB.sealedbox_aad("node-ext-creds", NETWORK_ID, NODE_ID, 7).hex(),
                             "node_pk": NODE_PK.hex(), "plaintext": xpt.hex()}})
    gv = gateway_view()
    check_view(gv)
    plain_case("clientview-gateway-exit", "logical view of bucket-a plus the gateway logical exit of seat "
               "(resource a, 1) held by entry node s5 (README §4.2.3): LogicalNode with provider, standing 2 "
               "(reserve), exit_trust 80 and a socks overlay inbound; CandidatePath s5 -> ext_ref",
               "ClientView", gv)
    gi = [i for i, n in enumerate(gv[5]) if 7 in n][0]

    def gw_node(**over):
        n = dict(gv[5][gi])
        for k, val in over.items():
            n[int(k[1:])] = val
        nodes = list(gv[5])
        nodes[gi] = n
        return enc(with_(gv, {5: nodes}))
    bad("logical-node-provider-empty", "LogicalNode.provider written as h'' (an empty optional field)",
        "ClientView", gw_node(f7=b""), "non_canonical_record")
    bad("logical-node-provider-33", "LogicalNode.provider of 33 bytes", "ClientView",
        gw_node(f7=bytes(range(33))), "bad_length")
    bad("logical-node-standing-zero", "LogicalNode.standing 0 written explicitly (an empty optional field)",
        "ClientView", gw_node(f8=0), "non_canonical_record")
    bad("logical-node-standing-3", "LogicalNode.standing 3 (only 1 normal, 2 reserve)", "ClientView",
        gw_node(f8=3), "bad_value")
    bad("logical-node-exit-trust-101", "LogicalNode.exit_trust above 100", "ClientView",
        gw_node(f9=101), "bad_value")
    bad("logical-node-length-before-value", "provider of 33 bytes and standing 3: all length checks run "
        "before any value check (§6 step 1c before 1d)", "ClientView", gw_node(f7=bytes(33), f8=3), "bad_length")
    bad("logical-node-standing-u8", "LogicalNode.standing 256 is a type error (uint8)", "ClientView",
        gw_node(f8=256), "type")
    for n in (15, 17):
        bx = ext_boxes()
        bx[0] = with_(bx[0], {1: GW_RES_A[:n] if n < 16 else GW_RES_A + b"\x00"})
        bad("node-ext-cred-resource-id-%d" % n, "NodeExtCredBox.resource_id of %d bytes" % n, "NetworkBundle",
            enc(bundle(kind=NODE, aud=NODE_ID, node_ext_creds=bx)), "bad_length")
    bx = ext_boxes()
    bx[0] = with_(bx[0], {2: 65536})
    bad("node-ext-cred-seat-u16", "NodeExtCredBox.seat_idx 65536 is a type error (uint16)", "NetworkBundle",
        enc(bundle(kind=NODE, aud=NODE_ID, node_ext_creds=bx)), "type")
    bad("node-ext-creds-empty", "NetworkBundle.node_ext_creds written as [] instead of omitted", "NetworkBundle",
        enc(bundle(kind=NODE, aud=NODE_ID, post=lambda m: m.__setitem__(16, []))), "non_canonical_record")
    write("bundle/encoding",
          "Canonical encoding of the bundle records (spec/bundle/README.md §2-5). input.record names the "
          "schema, input.cbor is the encoding. For signed records expect.unsigned is the encoding without "
          "field 23, hash = BLAKE2b-256(unsigned), sig_msg = L(label) || hash with label bundle or "
          "edge-snapshot. expect.decoded is a named JSON view (bytes as hex, unknown fields as raw CBOR "
          "hex). record sealedbox: AAD and plaintext of a device-creds box (ADR-0020); records k-node-box and "
          "node-ext-creds-box: the same for purposes k-node (generation = g) and node-ext-creds (generation = "
          "bundle seq). expect.error: the "
          "first failing check of §6 step 1 (core/cbor codes, type, non_canonical_record, ...).", cases)


# ---- verify.json -------------------------------------------------------------------

def ctx_json(ctx):
    out = {"pinned_network_id": ctx["pinned"].hex(), "audience_kind": ctx["kind"], "audience_id": ctx["id"].hex(),
           "now": ctx["now"]}
    if ctx["kind"] == DEVICE:
        out["device_sk"] = ctx["device_sk"].hex()
    elif ctx.get("node_sk"):
        out["node_sk"] = ctx["node_sk"].hex()
    if ctx.get("local"):
        loc = ctx["local"]
        out["local"] = {"seq": loc["seq"], "bundle_hash": loc["bundle_hash"].hex(),
                        "chain": [h.hex() for h in loc["chain"]]}
    return out


def dctx(**kw):
    c = {"pinned": NETWORK_ID, "kind": DEVICE, "id": DEVICE_ID, "now": NOW, "device_sk": DEVICE_SK}
    c.update(kw)
    return c


def gen_verify():
    cases = []

    def case(name, comment, raw, ctx, want, detail=None):
        if isinstance(raw, dict):
            raw = enc(raw)
        got = verify(raw, ctx)
        assert got.get("error", got.get("result")) == want, (name, got)
        assert got.get("chain_error") == detail, (name, got)
        cases.append({"name": name, "comment": comment, "input": dict(ctx_json(ctx), bundle=raw.hex()),
                      "expect": got})

    path = [chash(a) for a in CHAIN]
    ok = bundle()
    case("valid-device", "device bundle, logical view (variant B), creds sealed for the device key", ok, dctx(), "ok")
    case("valid-device-opaque-paths", "same network, opaque-path view (paths variant)",
         bundle(view=project("paths", BUCKET_A, DEVICE_ID)), dctx(), "ok")
    case("valid-node", "node bundle with ops and a raw edge snapshot",
         bundle(kind=NODE, aud=NODE_ID, ops=sorted_ops([placeholder_op(1), placeholder_op(2)]),
                snapshots=[enc(snapshot())]), dctx(kind=NODE, id=NODE_ID), "ok")
    case("valid-node-keys", "node bundle with sealed K_N[0] opened by node_sk (purpose k-node)",
         bundle(kind=NODE, aud=NODE_ID, ops=[placeholder_op(1)],
                node_keys=[{1: 0, 2: seal_knode(K_NODE_0, 0)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "ok")
    case("valid-node-keys-grace", "node bundle with two generations K_N[0] and K_N[1] during g_grace",
         bundle(kind=NODE, aud=NODE_ID, ops=[placeholder_op(1)],
                node_keys=[{1: 0, 2: seal_knode(K_NODE_0, 0)}, {1: 1, 2: seal_knode(K_NODE_1, 1)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "ok")
    case("device-with-node-keys", "node keys never go to a device audience",
         bundle(node_keys=[{1: 0, 2: seal_knode(K_NODE_0, 0)}]), dctx(), "bad_fields")
    case("node-keys-unsorted", "node_keys not strictly ascending by generation",
         bundle(kind=NODE, aud=NODE_ID,
                node_keys=[{1: 1, 2: seal_knode(K_NODE_1, 1)}, {1: 0, 2: seal_knode(K_NODE_0, 0)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "bad_order")
    case("node-keys-duplicate-gen", "duplicate generation in node_keys",
         bundle(kind=NODE, aud=NODE_ID,
                node_keys=[{1: 1, 2: seal_knode(K_NODE_1, 1)}, {1: 1, 2: seal_knode(K_NODE_1, 1)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "bad_order")
    case("node-key-wrong-sk", "k-node box sealed for another node key",
         bundle(kind=NODE, aud=NODE_ID,
                node_keys=[{1: 0, 2: seal_knode(K_NODE_0, 0, pk=OTHER_NODE_PK)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "node_key_open_failed")
    case("node-key-wrong-gen-aad", "k-node box sealed with gen=0 placed under generation 1",
         bundle(kind=NODE, aud=NODE_ID,
                node_keys=[{1: 1, 2: seal_knode(K_NODE_0, 0)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "node_key_open_failed")
    case("node-key-wrong-network", "k-node box bound to another network_id",
         bundle(kind=NODE, aud=NODE_ID,
                node_keys=[{1: 0, 2: seal_knode(K_NODE_0, 0, network_id=blake(b"other-net"))}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "node_key_open_failed")
    case("node-key-bad-length", "opened k-node plaintext is 16 bytes instead of 32",
         bundle(kind=NODE, aud=NODE_ID,
                node_keys=[{1: 0, 2: seal_knode(K_NODE_0[:16], 0)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "bad_node_key")
    case("node-key-gen-overflow", "NodeKeyBox generation > 2^63-1",
         bundle(kind=NODE, aud=NODE_ID,
                node_keys=[{1: 1 << 63, 2: seal_knode(K_NODE_0, 0)}]),
         dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK), "bad_value")
    nk01 = [{1: 0, 2: seal_knode(K_NODE_0, 0)}, {1: 1, 2: seal_knode(K_NODE_1, 1)}]
    nctx = dctx(kind=NODE, id=NODE_ID, node_sk=NODE_SK)
    case("valid-node-slots", "node bundle with NodeKeys [0, 1] and NodeSlots (secret_gen 1 = largest "
         "NodeKeys generation)", bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots()),
         nctx, "ok")
    case("valid-node-slots-empty", "node bundle with NodeSlots and no slots (no users allowed here), "
         "g = 0 without NodeKeys", bundle(kind=NODE, aud=NODE_ID, node_slots=node_slots(0, slots=[])),
         nctx, "ok")
    case("device-with-node-slots", "NodeSlots never go to a device audience",
         bundle(node_slots=node_slots()), dctx(), "bad_fields")
    sl = node_slots()[4]
    case("node-slots-unsorted", "slots not strictly ascending by (uid, slot)",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(slots=[sl[1], sl[0], sl[2]])),
         nctx, "bad_order")
    case("node-slots-duplicate", "one (uid, slot) twice",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(slots=[sl[0], sl[0]])),
         nctx, "bad_order")
    s0 = {**sl[0], 11: list(reversed(sl[0][11]))}
    case("node-slots-awg-unsorted", "AWG peers of a slot not ascending by slot_gen",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(slots=[s0])),
         nctx, "bad_order")
    s0 = {**sl[0], 11: [{1: 2, 2: ip(10, 77, 1, 2)}]}
    case("node-slots-awg-future-gen", "AWG peer for slot_gen c_d + 1",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(slots=[s0])),
         nctx, "bad_node_slots")
    s2 = {**sl[2], 11: [{1: 0, 2: ip(10, 77, 1, 2)}, {1: 1, 2: ip(10, 77, 1, 3)}]}
    case("node-slots-awg-gen-too-old", "slot_gen 0 has no c_d - 1 peer: peer 1 is c_d + 1",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(slots=[s2])),
         nctx, "bad_node_slots")
    s0 = {**sl[0], 11: [{1: 1}]}
    case("node-slots-awg-no-address", "AWG peer with neither ipv4 nor ipv6",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(slots=[s0])),
         nctx, "bad_node_slots")
    case("node-slots-gen-mismatch", "NodeSlots.secret_gen 2 is not the largest NodeKeys generation (1)",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(2)),
         nctx, "bad_node_slots")
    case("valid-ops-and-mirrors", "device bundle with placeholder ops and mirrors",
         bundle(ops=sorted_ops([placeholder_op(i) for i in range(1, 4)]), mirrors=["https://mirror.example.net/a"]),
         dctx(), "ok")

    def unknown_post(m):
        m[30] = "future bundle field"
        v = dict(project("logical", BUCKET_A, DEVICE_ID))
        v[40] = {1: b"future view field"}
        e = dict(v[4][0])
        e[9] = 1
        v[4] = [e] + v[4][1:]
        m[17] = seal_view(enc(v), m[4])
    case("unknown-fields-preserved", "unknown fields 30 (bundle), 40 (view), 9 (entry) are kept and covered "
         "by the hash and signature", bundle(post=unknown_post), dctx(), "ok")
    case("extra-signatures", "an outsider's and a no-scope admin's signatures next to the issuer's are ignored",
         bundle(signers=("outsider", "noscope", "issuer")), dctx(), "ok")
    case("valid-at-not-after", "now = not_after is still fresh; all soft state in the view has expired", ok, dctx(now=ok[6]), "ok")
    exp = enc(ok)
    case("expired", "now is past not_after", exp, dctx(now=ok[6] + 1), "expired")

    sig = bundle()
    s = sig[23][0][1]
    sig[23] = [[sig[23][0][0], s[:5] + bytes([s[5] ^ 1]) + s[6:]]]
    case("bad-signature", "issuer's signature has one bit flipped", sig, dctx(), "bad_signature")
    m = bundle()
    m[4] = 8
    case("bad-signature-modified", "seq changed after signing", m, dctx(), "bad_signature")
    case("unauthorized-outsider", "signed by a key that is not in the chain", bundle(signers=("outsider",)),
         dctx(), "unauthorized_issuer")
    case("unauthorized-no-scope", "signed by an admin key without bundle:issue", bundle(signers=("noscope",)),
         dctx(), "unauthorized_issuer")
    case("unauthorized-root", "root holds chain:* but not bundle:issue", bundle(signers=("root",)),
         dctx(), "unauthorized_issuer")
    case("no-signatures", "field 23 is an empty array", bundle(signers=()), dctx(), "unauthorized_issuer")
    rv = CHAIN + [sign_aum(aum(CH.REMOVEKEY, path[-1], 3, key_id=KID["issuer"], revoke={1: CH.FORWARD}), "root")]
    case("issuer-revoked", "the chain revokes the issuer key (forward); its signature no longer counts",
         bundle(chain=rv), dctx(), "unauthorized_issuer")

    case("wrong-network", "pinned network differs", ok, dctx(pinned=blake(b"another network")), "wrong_network")
    case("wrong-audience-id", "bundle for another device", ok, dctx(id=OTHER_DEVICE), "wrong_audience")
    case("wrong-audience-kind", "a node receives a device bundle", ok, dctx(kind=NODE, id=DEVICE_ID),
         "wrong_audience")
    v = project("logical", BUCKET_A, OTHER_DEVICE)
    case("view-for-other-device", "view.device_id differs from the audience", bundle(view=v), dctx(),
         "wrong_audience")

    case("chain-empty", "no AUM", bundle(chain=[]), dctx(), "bad_chain", "empty")
    other = chain_fixture("other-root")

    def other_genesis(m):
        m[7] = raw_chain(other)
        m[8] = chash(other[-1])
    case("chain-genesis-mismatch", "chain of another network under this network_id", bundle(post=other_genesis),
         dctx(), "bad_chain", "genesis_mismatch")

    def skip(m):
        m[7] = [m[7][0], m[7][2]]
    case("chain-not-linear", "the AUM adding the issuer is missing", bundle(post=skip), dctx(), "bad_chain",
         "not_linear")
    broken = list(CHAIN)
    a = dict(broken[1])
    s = a[23][0][1]
    a[23] = [[a[23][0][0], s[:9] + bytes([s[9] ^ 4]) + s[10:]]]
    broken[1] = a
    case("chain-bad-aum-signature", "AddKey(issuer) carries a broken root signature",
         bundle(chain=broken), dctx(), "bad_chain", "bad_signature")

    def head_mismatch(m):
        m[8] = path[1]
    case("chain-head-mismatch", "chain_head names an earlier AUM", bundle(post=head_mismatch), dctx(),
         "bad_chain_head")

    def setf(f, val):
        def p(m):
            m[f] = val
        return p
    case("bad-version", "version 2", bundle(post=setf(1, 2)), dctx(), "bad_version")
    case("seq-zero", "seq must be >= 1", bundle(seq=0), dctx(), "bad_value")
    case("not-after-before-created", "not_after <= created", bundle(not_after=hlc(MS)), dctx(), "bad_value")
    case("network-id-short", "network_id of 31 bytes", bundle(post=setf(2, NETWORK_ID[:31])), dctx(), "bad_length")
    case("audience-kind-unknown", "audience kind 3", bundle(post=setf(3, {1: 3, 2: DEVICE_ID})), dctx(),
         "bad_value")
    case("device-with-snapshots", "raw edge snapshots never go to a device",
         bundle(snapshots=[enc(snapshot())]), dctx(), "bad_fields")

    def drop(f):
        def p(m):
            del m[f]
        return p
    case("device-without-view", "device audience requires field 17 (SealedView)", bundle(post=drop(17)), dctx(),
         "bad_fields")
    case("device-with-legacy-view", "plaintext field 11 is retired and never accepted (ADR-0036)",
         bundle(post=setf(11, project("logical", BUCKET_A, DEVICE_ID))), dctx(), "bad_fields")
    case("device-without-creds", "device audience requires field 12", bundle(post=drop(12)), dctx(), "bad_fields")
    vdev = project("logical", BUCKET_A, DEVICE_ID)
    case("view-wrong-device-key", "sealed view for another device key (open fails before any view check)",
         bundle(sealed_view=seal_view(enc(vdev), 7, pk=SB.x25519(OTHER_SK, SB.BASEPOINT))), dctx(),
         "view_open_failed")
    case("view-seq-moved", "view sealed with seq 6 placed in bundle seq 7 (generation binding)",
         bundle(sealed_view=seal_view(enc(vdev), 6)), dctx(), "view_open_failed")
    case("view-network-moved", "view sealed with another network_id (AAD binding)",
         bundle(sealed_view=seal_view(enc(vdev), 7, network_id=blake(b"x"))), dctx(), "view_open_failed")
    tv = bytearray(seal_view(enc(vdev), 7))
    tv[40] ^= 0x01
    case("view-tampered-ciphertext", "one bit flipped in the sealed view ciphertext",
         bundle(sealed_view=bytes(tv)), dctx(), "view_open_failed")
    case("view-plaintext-garbage", "sealed plaintext is not a ClientView record",
         bundle(sealed_view=seal_view(b"\x01\x02", 7)), dctx(), "bad_view")
    case("node-with-view", "node audience forbids a view",
         bundle(kind=NODE, aud=NODE_ID, post=setf(11, project("logical", BUCKET_A, NODE_ID))),
         dctx(kind=NODE, id=NODE_ID), "bad_fields")
    case("empty-mirrors", "mirrors written as an empty array", bundle(post=setf(13, [])), dctx(),
         "non_canonical_record")
    raw = enc(ok)
    case("trailing-bytes", "one byte after the bundle", raw + b"\x00", dctx(), "trailing_bytes")
    assert raw[1:3] == b"\x01\x01"
    case("non-minimal-version", "version written as 0x1801", bytes([raw[0], 0x01, 0x18, 0x01]) + raw[3:], dctx(),
         "non_minimal")

    ops = sorted_ops([placeholder_op(1), placeholder_op(2)])
    case("ops-order", "ops not sorted by op_hash", bundle(ops=list(reversed(ops))), dctx(), "ops_order")
    case("ops-duplicate", "one op twice", bundle(ops=[ops[0], ops[0]]), dctx(), "ops_order")
    case("op-not-record", "an op that is a CBOR array", bundle(ops=[enc([1, 2])]), dctx(), "bad_op")
    case("op-non-canonical", "an op with non-minimal integer", bundle(ops=[b"\xa1\x01\x18\x01"]), dctx(), "bad_op")
    case("snapshot-wrong-network", "edge snapshot of another network",
         bundle(kind=NODE, aud=NODE_ID, snapshots=[enc(snapshot(network_id=blake(b"x")))]),
         dctx(kind=NODE, id=NODE_ID), "bad_snapshot")

    v = project("logical", BUCKET_A, DEVICE_ID)
    e = dict(v[4][0])
    e[3] = BUCKET_B
    case("entry-not-in-bucket", "an EntryPoint issued to bucket-b inside a bucket-a view",
         bundle(view=with_(v, {4: [e] + v[4][1:]})), dctx(), "entry_not_in_bucket")
    e = dict(v[4][0])
    e[2] = b"s9"
    case("entry-unknown-node", "EntryPoint.node names no LogicalNode", bundle(view=with_(v, {4: [e] + v[4][1:]})),
         dctx(), "unknown_ref")
    case("view-entries-unsorted", "entries not sorted by ref",
         bundle(view=with_(v, {4: list(reversed(v[4]))})), dctx(), "bad_order")

    c = creds_for(v, DEVICE_ID)
    case("creds-wrong-key", "box sealed for another device key",
         bundle(sealed=seal(enc(c), 7, pk=SB.x25519(OTHER_SK, SB.BASEPOINT))), dctx(), "creds_open_failed")
    case("creds-from-older-bundle", "box of bundle seq 6 moved into bundle seq 7 (generation = seq)",
         bundle(sealed=seal(enc(c), 6)), dctx(), "creds_open_failed")
    case("creds-wrong-network", "box bound to another network_id", bundle(sealed=seal(enc(c), 7, network_id=blake(b"x"))),
         dctx(), "creds_open_failed")
    case("creds-other-device-id", "plaintext names another device",
         bundle(creds=creds_for(v, OTHER_DEVICE)), dctx(), "wrong_audience")
    cc = creds_for(v, DEVICE_ID)
    cc[3] = cc[3] + [{1: b"zz/unknown", 2: b"secret"}]
    case("creds-unknown-target", "a cred for an endpoint not in the view", bundle(creds=cc), dctx(), "unknown_ref")
    cc = creds_for(v, DEVICE_ID)
    cc[3] = list(reversed(cc[3]))
    case("creds-unsorted", "creds not sorted by target", bundle(creds=cc), dctx(), "bad_order")
    case("creds-garbage", "plaintext is not a DeviceCreds record", bundle(sealed=seal(b"\x01\x02", 7)), dctx(),
         "bad_creds")
    cc = creds_for(v, DEVICE_ID)
    cc[3][0] = with_(cc[3][0], {4: b"\x0a\x00\x00"})
    case("creds-bad-addr4", "AWG IPv4 of 3 bytes", bundle(creds=cc), dctx(), "bad_creds")

    h7 = bundle_hash(ok)
    longer = CHAIN + [sign_aum(aum(CH.NOOP, path[-1], 3), "root")]
    lpath = path + [chash(longer[-1])]
    case("newer-replaces", "local seq 6 at the same head; seq 7 replaces it", ok,
         dctx(local={"seq": 6, "bundle_hash": blake(b"old"), "chain": path}), "ok")
    case("newer-chain-replaces", "local head is an ancestor of the bundle head", bundle(seq=8, chain=longer),
         dctx(local={"seq": 7, "bundle_hash": h7, "chain": path}), "ok")
    case("duplicate", "the same bundle again", ok, dctx(local={"seq": 7, "bundle_hash": h7, "chain": path}),
         "duplicate")
    case("rollback", "older seq at the same head", bundle(seq=5),
         dctx(local={"seq": 7, "bundle_hash": h7, "chain": path}), "rollback")
    case("seq-conflict", "same seq, different content (issuer equivocation)", bundle(mirrors=["https://m.example"]),
         dctx(local={"seq": 7, "bundle_hash": h7, "chain": path}), "seq_conflict")
    case("stale-chain", "bundle with a higher seq but behind the local chain head (mirror serving an old chain)",
         bundle(seq=9), dctx(local={"seq": 8, "bundle_hash": blake(b"b8"), "chain": lpath}), "stale_chain")
    fork = CHAIN + [sign_aum(aum(CH.NOOP, path[-1], 4), "root")]
    case("chain-diverged", "bundle head on another branch than the local head", bundle(seq=9, chain=fork),
         dctx(local={"seq": 8, "bundle_hash": blake(b"b8"), "chain": lpath}), "chain_diverged")

    # ADR-0032 gateway credentials (§5.3, §6.5).
    xb = ext_boxes()
    case("valid-node-ext-creds", "gateway node bundle with NodeExtCreds opened by node_sk (purpose "
         "node-ext-creds, generation = seq 7): seats (resource a, 0) and (resource b, 65534)",
         bundle(kind=NODE, aud=NODE_ID, ops=[placeholder_op(1)], node_ext_creds=xb), nctx, "ok")
    case("valid-node-ext-creds-full", "gateway node bundle with NodeKeys [0, 1], NodeSlots and NodeExtCreds "
         "(checked in this order, §6 step 7c)",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(), node_ext_creds=xb), nctx, "ok")
    case("device-with-node-ext-creds", "gateway external credentials never go to a device audience",
         bundle(node_ext_creds=xb), dctx(), "bad_fields")
    case("node-ext-creds-unsorted", "NodeExtCreds not strictly ascending by (resource_id, seat_idx)",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=list(reversed(xb))), nctx, "bad_order")
    a1 = ext_box(GW_RES_A, 1)
    case("node-ext-creds-seat-order", "same resource, seat 1 before seat 0",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[a1, xb[0] if xb[0][1] == GW_RES_A else xb[1]]),
         nctx, "bad_order")
    case("node-ext-creds-duplicate", "one (resource_id, seat_idx) twice",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[a1, a1]), nctx, "bad_order")
    case("node-ext-creds-wrong-sk", "node-ext-creds box sealed for another node key",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, pk=OTHER_NODE_PK)]),
         nctx, "node_ext_creds_open_failed")
    case("node-ext-creds-from-older-bundle", "box sealed with seq 6 in the AAD moved into bundle seq 7",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, seq=6)]),
         nctx, "node_ext_creds_open_failed")
    case("node-ext-creds-wrong-network", "box bound to another network_id",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, network_id=blake(b"other-net"))]),
         nctx, "node_ext_creds_open_failed")
    case("node-ext-creds-other-node-id", "box bound to another node_id (recipient_id) for the same key",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, node_id=blake(b"other-node"))]),
         nctx, "node_ext_creds_open_failed")
    case("node-ext-creds-k-node-purpose", "box sealed with purpose k-node instead of node-ext-creds",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[{1: GW_RES_A, 2: 0, 3: seal_knode(
             enc(ext_outbound(GW_RES_A, 0, GW_PROVIDER_A)), 7)}]), nctx, "node_ext_creds_open_failed")
    case("node-ext-creds-resource-mismatch", "plaintext resource_id differs from the box entry",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_B, 0, GW_PROVIDER_B)))]), nctx, "bad_node_ext_creds")
    case("node-ext-creds-seat-mismatch", "plaintext seat_idx 1 under box seat_idx 0",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 1, GW_PROVIDER_A)))]), nctx, "bad_node_ext_creds")
    case("node-ext-creds-version-2", "plaintext NodeExtOutbound with version 2",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, f1=2)))]), nctx, "bad_node_ext_creds")
    xpt = enc(ext_outbound(GW_RES_A, 0, GW_PROVIDER_A))
    assert xpt[1:3] == b"\x01\x01"
    case("node-ext-creds-non-minimal", "plaintext with version written as 0x1801 (not canonical CBOR)",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=bytes(
             [xpt[0], 0x01, 0x18, 0x01]) + xpt[3:])]), nctx, "bad_node_ext_creds")
    case("node-ext-creds-empty-profile", "plaintext with an empty optional field (profile written as {})",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, f9={})))]), nctx, "bad_node_ext_creds")
    case("node-ext-creds-bad-tag", "plaintext outbound_tag with a space (spec/extsub §4.4 value rule)",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, f6="ext 00")))]), nctx, "bad_node_ext_creds")
    case("node-ext-creds-no-allowed-users", "plaintext missing required field 10 allowed_users",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, f10=None)))]), nctx, "bad_node_ext_creds")
    case("node-ext-creds-allowed-users-unsorted", "plaintext allowed_users not strictly ascending bytewise",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, allowed_users=[f"{UID_S1.hex()}:2", f"{UID_S1.hex()}:10"])))]),
         nctx, "bad_node_ext_creds")
    case("node-ext-creds-allowed-users-dup", "plaintext allowed_users with duplicate user key",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, allowed_users=[f"{UID_S1.hex()}:0", f"{UID_S1.hex()}:0"])))]),
         nctx, "bad_node_ext_creds")
    case("node-ext-creds-allowed-users-malformed", "plaintext allowed_users entry is not <uid hex>:<d>",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, allowed_users=["bad-user-key"])))]),
         nctx, "bad_node_ext_creds")
    case("node-ext-creds-allowed-users-leading-zero", "plaintext allowed_users entry with leading zero slot",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=enc(
             ext_outbound(GW_RES_A, 0, GW_PROVIDER_A, allowed_users=[f"{UID_S1.hex()}:01"])))]),
         nctx, "bad_node_ext_creds")
    case("node-ext-creds-garbage", "plaintext is not a NodeExtOutbound record",
         bundle(kind=NODE, aud=NODE_ID, node_ext_creds=[ext_box(GW_RES_A, 0, plaintext=b"\x01\x02")]),
         nctx, "bad_node_ext_creds")
    case("node-ext-creds-after-node-slots", "an invalid NodeSlots is reported before an unopenable "
         "NodeExtCreds box (§6 step 7c order)",
         bundle(kind=NODE, aud=NODE_ID, node_keys=nk01, node_slots=node_slots(2),
                node_ext_creds=[ext_box(GW_RES_A, 0, seq=6)]), nctx, "bad_node_slots")
    write("bundle/verify",
          "NetworkBundle verification (spec/bundle/README.md §6) from bytes. input.bundle is the encoded bundle; "
          "the recipient context is pinned_network_id, audience_kind (1 device, 2 node), audience_id, now (HLC), "
          "device_sk (X25519, device audience) and optional local state {seq, bundle_hash, chain = aum_hash path "
          "from genesis to the local head}. expect.error is the first failing check (with chain_error for "
          "bad_chain); otherwise expect.result is ok or duplicate, with bundle_hash, chain_head, issuer (key_id of "
          "the first authorized valid signature), for node bundles with field 14 node_keys [{generation, key}] "
          "and with field 16 node_ext_creds [{resource_id, seat_idx, plaintext (opened NodeExtOutbound), "
          "outbound (its named JSON form as in spec/vectors/extsub/encoding.json)}] (node_sk is the node's "
          "X25519 key), and for devices view (canonical CBOR of field 11), creds "
          "(opened DeviceCreds plaintext) and effective (§7 at now: entry refs, path ids with estimate kept or "
          "not, edges, cred targets; refs as hex).", cases)


# ---- clientview.json ----------------------------------------------------------------

def check_standalone(raw, rec, device_id, now):
    try:
        m, recs = decode(raw, rec)
        static_checks(recs, rec)
        v = m if rec == "ClientView" else m[2]
        if v[2] != device_id:
            raise Fail("wrong_audience")
        check_view(v)
        creds = None
        if rec == "ViewFixture":
            creds = m[3]
            check_creds(creds, v, device_id)
        return {"result": "ok", "effective": effective(v, now, creds)}
    except Fail as e:
        return {"error": e.code}


def gen_clientview():
    cases = []

    def case(name, comment, m, want, rec="ClientView", now=NOW, device_id=DEVICE_ID):
        raw = enc(m)
        got = check_standalone(raw, rec, device_id, now)
        assert got.get("error", got.get("result")) == want, (name, got)
        cases.append({"name": name, "comment": comment,
                      "input": {"record": rec, "cbor": raw.hex(), "device_id": device_id.hex(), "now": now},
                      "expect": got})

    vb = project("logical", BUCKET_A, DEVICE_ID)
    vp = project("paths", BUCKET_A, DEVICE_ID)
    case("logical", "variant B view; edge s5->s3 and path p4's estimate are stale at now", vb, "ok")
    case("paths", "opaque-path view; p4 single-hop path keeps no estimate", vp, "ok")
    case("logical-before-expiry", "same view earlier: nothing stale yet", vb, "ok", now=hlc(MS))
    v = dict(vb)
    v[4] = [with_(e, {7: STALE}) if e[2] == b"s5" else e for e in vb[4]]
    case("entry-expired-drops-paths", "both s5 endpoints expired: paths starting at s5 are dropped", v, "ok")
    v = dict(vb)
    v[6] = [with_(p, {7: STALE}) if p[1] == b"p2" else p for p in vb[6]]
    case("path-expired", "p2 has expired", v, "ok")
    case("fixture", "ViewFixture: view + plaintext creds", {1: 1, 2: vp, 3: creds_for(vp, DEVICE_ID)}, "ok",
         rec="ViewFixture")
    c = creds_for(vp, DEVICE_ID)
    c[3][0] = with_(c[3][0], {6: STALE})
    case("fixture-cred-expired", "an expired cred is dropped from the effective view", {1: 1, 2: vp, 3: c}, "ok",
         rec="ViewFixture")
    c = creds_for(vp, DEVICE_ID)
    c[3].append({1: b"zz", 2: b"k"})
    case("fixture-cred-unknown-target", "cred for no endpoint or inbound", {1: 1, 2: vp, 3: c}, "unknown_ref",
         rec="ViewFixture")

    case("wrong-device", "view for another device", vb, "wrong_audience", device_id=OTHER_DEVICE)
    case("bad-version", "view version 2", with_(vb, {1: 2}), "bad_version")
    case("nodes-unsorted", "nodes not sorted by ref", with_(vb, {5: list(reversed(vb[5]))}), "bad_order")
    case("nodes-duplicate", "one node twice", with_(vb, {5: [vb[5][0]] + vb[5]}), "bad_order")
    case("exit-classes-unsorted", "exit classes not sorted by name", with_(vb, {8: list(reversed(vb[8]))}),
         "bad_order")
    n = dict(vb[5][0])
    n[1] = vb[4][0][1]
    v = with_(vb, {5: sorted([n] + vb[5][1:], key=lambda x: x[1])})
    v[4] = vb[4]
    case("duplicate-ref", "a node ref equals an entry ref (one namespace)", v, "duplicate_ref")
    e = with_(vb[4][0], {3: BUCKET_B})
    case("entry-not-in-bucket", "entry of bucket-b", with_(vb, {4: [e] + vb[4][1:]}), "entry_not_in_bucket")
    case("edge-unknown-node", "edge to a node not in the view",
         with_(vb, {7: vb[7] + [{1: b"s7", 2: b"s9", 3: est(1, VALID_TO)}]}), "unknown_ref")
    case("exit-class-unknown-node", "exit class names a node not in the view",
         with_(vp, {8: [{1: "generic", 2: [b"s2", b"s9"]}]}), "unknown_ref")
    p1 = vb[6][0]
    case("path-hops-and-token", "a path cannot carry both variants",
         with_(vb, {6: [with_(p1, {5: b"pa1.mesh"})] + vb[6][1:]}), "bad_path")
    case("path-last-hop-not-exit", "hops end at s2 but exit is s3",
         with_(vb, {6: [with_(p1, {3: b"s3"})] + vb[6][1:]}), "bad_path")
    case("path-entry-in-hops", "entry repeated in hops",
         with_(vb, {6: [with_(p1, {4: [b"s5", b"s2"]})] + vb[6][1:]}), "bad_path")
    case("path-too-long", "4 nodes with max_hops 3",
         with_(vb, {6: [with_(p1, {4: [b"s7", b"s3", b"s2"]})] + vb[6][1:]}), "bad_path")
    case("path-entry-not-entry-node", "path starts at s2, which has no EntryPoint",
         with_(vb, {6: [with_(p1, {2: b"s2", 3: b"s3", 4: [b"s3"]})] + vb[6][1:]}),
         "bad_path")
    p4 = vp[6][-1]
    case("single-hop-exit-differs", "no hops and no token, exit != entry",
         with_(vp, {6: vp[6][:-1] + [with_(p4, {3: b"s2"})]}), "bad_path")
    e = with_(vb[4][0], {4: b"\xc6\x33\x64\x04\x00"})
    case("address-5-bytes", "entry address must be 4 or 16 bytes", with_(vb, {4: [e] + vb[4][1:]}), "bad_length")
    case("token-too-long", "token of 65 bytes",
         with_(vp, {6: [with_(vp[6][0], {5: b"t" * 65})] + vp[6][1:]}), "bad_length")
    case("bucket-empty", "bucket of 0 bytes", with_(vb, {3: b""}), "bad_length")
    e = with_(vb[4][0], {5: 0})
    case("port-zero", "port 0", with_(vb, {4: [e] + vb[4][1:]}), "bad_value")
    case("loss-over-million", "loss_ppm 1000001",
         with_(vb, {7: [with_(vb[7][0], {3: est(1, VALID_TO, loss=1000001)})] + vb[7][1:]}), "bad_value")
    case("exit-class-empty", "exit class without exits", with_(vb, {8: [{1: "generic", 2: []}]}), "bad_value")
    t = dict(vb[9])
    t[3] = with_(t[3], {5: 5})
    case("max-hops-5", "max_hops above 4", with_(vb, {9: t}), "bad_value")
    case("probe-sink-explicit", "ClientView with explicit ProbeSink (address, port, standard paths)",
         with_(vb, {10: PROBE_SINK_EXPLICIT}), "ok")
    case("probe-sink-overlay-default", "ClientView with ProbeSink omitting address and paths (exit overlay + defaults)",
         with_(vb, {10: PROBE_SINK_OVERLAY}), "ok")
    case("probe-sink-port-zero", "ProbeSink port 0", with_(vb, {10: {2: 0}}), "bad_value")
    case("probe-sink-bad-addr", "ProbeSink address of 3 bytes", with_(vb, {10: {1: b"\x7f\x00\x00", 2: 18480}}),
         "bad_length")
    case("probe-sink-bad-path", "ProbeSink path must start with / and have length >= 2",
         with_(vb, {10: {2: 18480, 3: ["ping"]}}), "bad_value")
    case("probe-sink-paths-unsorted", "ProbeSink paths not strictly ascending",
         with_(vb, {10: {2: 18480, 3: ["/ping", "/hold"]}}), "bad_order")
    write("bundle/clientview",
          "Standalone ClientView or ViewFixture checks (spec/bundle/README.md §4.5, §6.1, §7). input.record is "
          "ClientView or ViewFixture, input.cbor its encoding, device_id the recipient, now an HLC. Checks: "
          "§6 step 1 on the record, view.device_id = device_id (wrong_audience), §6.1, and for a fixture the "
          "creds checks of §6.2 steps 3-4 (version mismatch gives bad_version). expect.effective as in "
          "bundle/verify.", cases)


# ---- project.json -------------------------------------------------------------------

def model_json(bucket, nodes_src=None, probe_sink=None):
    src = MODEL_NODES if nodes_src is None else nodes_src

    def ep(p):
        return {"ref": p["ref"].hex(), "bucket": p["bucket"].hex() if p["bucket"] else None,
                "address": p["address"].hex(), "port": p["port"], "protocol": p["protocol"],
                "params": djs("params", p["params"])}
    nodes = [{"ref": n["ref"].hex(), "overlay": n["overlay"].hex(), "public": [ep(p) for p in n["public"]],
              "inbounds": [{"ref": i["ref"].hex(), "port": i["port"], "protocol": i["protocol"],
                            "params": djs("params", i["params"])} for i in n["inbounds"]],
              "region": n["region"], "caps": n["caps"], "tags": n["tags"]} for n in src]
    edges = [{"from": f.hex(), "to": t.hex(), "estimate": describe("Estimate", e), "link": lk}
             for f, t, e, lk in MODEL_EDGES]
    paths = [{"id": i.hex(), "entry": a.hex(), "exit": b.hex(), "hops": [h.hex() for h in hs],
              "token": tk.hex() if tk else None, "estimate": describe("Estimate", e) if e else None,
              "not_after": nd} for i, a, b, hs, tk, e, nd in MODEL_PATHS]
    out = {"nodes": nodes, "edges": edges, "paths": paths,
           "exit_classes": [{"name": n, "exits": [x.hex() for x in xs]} for n, xs in MODEL_CLASSES],
           "tactics": describe("Tactics", TACTICS)}
    if probe_sink is not None:
        out["probe_sink"] = describe("ProbeSink", probe_sink)
    return out


def gen_project():
    cases = []
    for variant in ("logical", "paths"):
        for bucket, dev in ((BUCKET_A, DEVICE_ID), (BUCKET_B, OTHER_DEVICE), (b"bucket-empty", b"device-new")):
            v = project(variant, bucket, dev)
            raw = enc(v)
            _, recs = decode(raw, "ClientView")
            static_checks(recs, "ClientView")
            check_view(v)
            leaks = leak_list(bucket)
            assert not any(x in raw for x in leaks), (variant, bucket)
            cases.append({
                "name": "%s-%s" % (variant, bucket.decode()),
                "comment": {"logical": "variant B (logical inner nodes)", "paths": "opaque path tokens"}[variant]
                + "; device in " + bucket.decode(),
                "input": {"variant": variant, "device_id": dev.hex(), "bucket": bucket.hex(), "model": model_json(bucket)},
                "expect": {"view": raw.hex(), "entries": [e[1].hex() for e in v[4]],
                           "nodes": [n[1].hex() for n in v[5]], "must_not_contain": [x.hex() for x in leaks]}})
    # MVP single-bucket propagation (ADR-0030 / plan v3 §9 p. 2): all entry endpoints share b"default",
    # unbucketed non-entry endpoints stay omitted, and ProbeSink propagates verbatim.
    mvp_nodes = [
        dict(n, public=[dict(p, bucket=BUCKET_DEFAULT if p["bucket"] is not None else None) for p in n["public"]])
        for n in MODEL_NODES
    ]
    vmvp = project("logical", BUCKET_DEFAULT, DEVICE_ID, nodes_src=mvp_nodes, probe_sink=PROBE_SINK_EXPLICIT)
    raw_mvp = enc(vmvp)
    _, recs = decode(raw_mvp, "ClientView")
    static_checks(recs, "ClientView")
    check_view(vmvp)
    leaks_mvp = leak_list(BUCKET_DEFAULT, nodes_src=mvp_nodes)
    assert not any(x in raw_mvp for x in leaks_mvp)
    cases.append({
        "name": "logical-mvp-single-bucket",
        "comment": "MVP single-bucket mode (ADR-0030): every bucketed Endpoint propagates Endpoint.Bucket=default "
                   "to EntryPoint.Bucket and ClientView.Bucket; unbucketed endpoints stay hidden; ProbeSink set",
        "input": {"variant": "logical", "device_id": DEVICE_ID.hex(), "bucket": BUCKET_DEFAULT.hex(),
                  "model": model_json(BUCKET_DEFAULT, nodes_src=mvp_nodes, probe_sink=PROBE_SINK_EXPLICIT)},
        "expect": {"view": raw_mvp.hex(), "entries": [e[1].hex() for e in vmvp[4]],
                   "nodes": [n[1].hex() for n in vmvp[5]], "must_not_contain": [x.hex() for x in leaks_mvp]},
    })
    write("bundle/project",
          "Issuer-side projection of a network model into a device's ClientView (spec/bundle/README.md §9) for "
          "both projection variants: logical (option B) and paths (opaque path tokens). input.model lists nodes with "
          "public endpoints (bucket null = issued to nobody), overlay identities, raw edges with their link "
          "transport, issued paths, exit classes and tactics. expect.view is the canonical ClientView; "
          "expect.must_not_contain lists byte strings (public addresses outside the bucket, link transports) "
          "that must not occur anywhere in the view bytes.", cases)


# ---- gateway.json --------------------------------------------------------------------

def gen_gateway():
    cases = []
    for name, rid, seat in (("seat-0", GW_RES_A, 0), ("seat-1", GW_RES_A, 1),
                            ("seat-65534", GW_RES_A, 65534), ("other-resource-seat-0", GW_RES_B, 0)):
        ext_ref, ext_in, ext_path, ext_addr = ext_ids(rid, seat)
        assert len(ext_addr) == 16 and ext_addr[0] == 0xFD
        cases.append({"name": "derive-" + name, "comment": "README §4.2.3 derivations of seat %d" % seat,
                      "input": {"kind": "derive", "resource_id": rid.hex(), "seat_idx": seat},
                      "expect": {"ext_ref": ext_ref.hex(), "ext_inbound": ext_in.hex(), "ext_path": ext_path.hex(),
                                 "ext_addr": ext_addr.hex(), "ext_port": EXT_PORT,
                                 "outbound_tag": outbound_tag(rid, seat)}})
    for name, comment, gw, rid, seat, prov, standing, trust in (
            ("records-reserve", "seat whose beneficiary is the device's user: standing 2, exit_trust 80",
             b"s5", GW_RES_A, 1, GW_PROVIDER_A, 2, 80),
            ("records-normal", "seat of another user: standing omitted, exit_trust unset (resource field 33 "
             "absent); provider_domain_id from the resource id (no provider label)",
             b"s4", GW_RES_B, 65534, GW_PROVIDER_B, 1, None)):
        node, path = gateway_records(gw, rid, seat, prov, standing, trust)
        for rec, m in (("LogicalNode", node), ("CandidatePath", path)):
            _, recs = decode(enc(m), rec)
            static_checks(recs, rec)
        inp = {"kind": "records", "gateway_ref": gw.hex(), "resource_id": rid.hex(), "seat_idx": seat,
               "provider_domain_id": prov.hex(), "standing": standing}
        if trust is not None:
            inp["exit_trust"] = trust
        cases.append({"name": name, "comment": "README §4.2.3 item 2: " + comment, "input": inp,
                      "expect": {"logical_node": enc(node).hex(), "candidate_path": enc(path).hex()}})
    write("bundle/gateway",
          "Gateway logical exits (spec/bundle/README.md §4.2.3, ADR-0032 §6). kind derive: from (resource_id, "
          "seat_idx) ext_ref, ext_inbound, ext_path = BLAKE2b-256(L(name) || lp(resource_id) || "
          "u64(seat_idx))[0:16] with names ext-exit, ext-exit-in, ext-exit-path; ext_addr = 0xfd || "
          "BLAKE2b-256(L(\"ext-exit-addr\") || ...)[0:15]; ext_port 1080; outbound_tag = \"ext-\" || "
          "hex(ext_ref) (NodeExtOutbound field 6). kind records: canonical CBOR of the LogicalNode and the "
          "CandidatePath a device gets for a delivered seat held by gateway_ref (standing 1 = field 8 omitted; "
          "exit_trust absent = field 9 omitted).", cases, spec=SPEC + ", ADR-0032")


# ---- project_errors.json -------------------------------------------------------------

def gen_project_errors():
    """Additive negative and gateway-isolation projection cases (spec/bundle/README.md §4.2.3, §9)."""
    cases = []

    def mj(nodes, probe_sink=None, paths=()):
        return {
            "nodes": nodes,
            "edges": [],
            "paths": list(paths),
            "exit_classes": [],
            "tactics": describe("Tactics", TACTICS),
            **({"probe_sink": describe("ProbeSink", probe_sink)} if probe_sink is not None else {}),
        }

    # 1. ProbeSink.Address leaking a foreign (other-bucket) public IP
    m_base = model_json(BUCKET_A)
    cases.append({
        "name": "probe-sink-leaks-other-bucket",
        "comment": "ProbeSink.Address equals s6's public IP in bucket-b (README §9 rule 6)",
        "input": {"kind": "reject", "variant": "logical", "device_id": DEVICE_ID.hex(),
                  "bucket": BUCKET_A.hex(),
                  "model": model_json(BUCKET_A, probe_sink={1: ip(198, 51, 100, 6), 2: 18480})},
        "expect": {"error": "probe_sink_leak"},
    })
    # 2. ProbeSink.Address leaking an unbucketed public IP
    cases.append({
        "name": "probe-sink-leaks-unbucketed",
        "comment": "ProbeSink.Address equals s2's unbucketed public IP (README §9 rule 1, 6)",
        "input": {"kind": "reject", "variant": "logical", "device_id": DEVICE_ID.hex(),
                  "bucket": BUCKET_A.hex(),
                  "model": model_json(BUCKET_A, probe_sink={1: ip(203, 0, 113, 2), 2: 18480})},
        "expect": {"error": "probe_sink_leak"},
    })
    # 3. Empty bucket
    cases.append({
        "name": "empty-bucket",
        "comment": "Project rejects an empty bucket (README §6.1, §9 rule 1)",
        "input": {"kind": "reject", "variant": "logical", "device_id": DEVICE_ID.hex(),
                  "bucket": "", "model": m_base},
        "expect": {"error": "empty_bucket"},
    })
    # 4. Unknown projection variant
    cases.append({
        "name": "unknown-variant",
        "comment": "Project rejects a variant outside logical/paths",
        "input": {"kind": "reject", "variant": "bogus", "device_id": DEVICE_ID.hex(),
                  "bucket": BUCKET_A.hex(), "model": m_base},
        "expect": {"error": "unknown_variant"},
    })
    # 5. Gateway exit whose Via node (s6) is only in bucket-b: must be omitted for bucket-a
    gw_ref, gw_in, gw_path, gw_addr = ext_ids(GW_RES_A, 1)
    gw_node_json = {
        "ref": gw_ref.hex(), "overlay": gw_addr.hex(), "public": [],
        "inbounds": [{"ref": gw_in.hex(), "port": EXT_PORT, "protocol": "socks", "params": {}}],
        "region": "", "caps": CAP_EXIT | CAP_UDP, "tags": [],
        "provider": GW_PROVIDER_A.hex(), "via": b"s6".hex(),
    }
    gw_path_json = {
        "id": gw_path.hex(), "entry": b"s6".hex(), "exit": gw_ref.hex(),
        "hops": [gw_ref.hex()], "token": None, "estimate": None, "not_after": 0,
    }
    m_with_s6_gw = model_json(BUCKET_A)
    m_with_s6_gw["nodes"].append(gw_node_json)
    m_with_s6_gw["paths"].append(gw_path_json)
    cases.append({
        "name": "gateway-via-other-bucket-hidden",
        "comment": "Gateway exit reached via s6 (bucket-b) must not appear in bucket-a view (README §4.2.3, §9 rule 8)",
        "input": {"kind": "gateway_isolation", "variant": "logical", "device_id": DEVICE_ID.hex(),
                  "bucket": BUCKET_A.hex(), "model": m_with_s6_gw},
        "expect": {"contains_node": False, "contains_path": False,
                   "must_not_contain": [gw_ref.hex(), gw_path.hex(), gw_addr.hex(), GW_PROVIDER_A.hex()]},
    })
    # 6. Same gateway exit in bucket-b (where s6 IS an entry node): must be included
    m_with_s6_gw_b = model_json(BUCKET_B)
    m_with_s6_gw_b["nodes"].append(gw_node_json)
    m_with_s6_gw_b["paths"].append(gw_path_json)
    cases.append({
        "name": "gateway-via-entry-included",
        "comment": "Gateway exit reached via s6 IS included in bucket-b view without leaking other-bucket IPs",
        "input": {"kind": "gateway_isolation", "variant": "logical", "device_id": OTHER_DEVICE.hex(),
                  "bucket": BUCKET_B.hex(), "model": m_with_s6_gw_b},
        "expect": {"contains_node": True, "contains_path": True,
                   "node_ref": gw_ref.hex(), "path_id": gw_path.hex(),
                   "must_not_contain": [ip(198, 51, 100, 4).hex(), ip(203, 0, 113, 2).hex()]},
    })

    write("bundle/project_errors",
          "Additive negative projection and gateway-isolation vectors (spec/bundle/README.md §4.2.3, §9). "
          "kind reject covers ProbeSink foreign-address leaks, empty bucket, and unknown variant; "
          "kind gateway_isolation checks that gateway exits via non-entry nodes never leak into a view.",
          cases, spec=SPEC + ", ADR-0032")


# ---- main -------------------------------------------------------------------------

# ---- authority_list.json (README §4.1, ADR-0042) -------------------------------------

def list_op_bytes():
    """A structurally valid AuthorityList op. Bundle verification treats it as opaque bytes;
    its acceptance is pinned by oplog/authority_list."""
    entry = {1: blake(b"authority a node id"), 2: PUB["node-s5"],
             3: [{1: "https://192.0.2.10:8443/AAAAAAAAAAAAAAAAAAAAAA"}]}
    m = {1: 1, 2: NETWORK_ID, 3: {1: KID["issuer"], 2: 0}, 4: 1, 6: chash(CHAIN[-1]), 7: hlc(MS),
         9: {1: {1: 12, 2: NETWORK_ID}, 2: 1, 3: {1: [entry]}}}
    h = blake(enc(m))
    m[23] = [[KID["issuer"], CH.sign(ED["issuer"], label("op") + h)]]
    return enc(m)


def gen_authority_list():
    cases = []
    lst = list_op_bytes()

    def case(name, comment, m, ctx, want_error=None, carried=None):
        raw = m if isinstance(m, bytes) else enc(m)
        got = verify(raw, ctx)
        assert got.get("error") == want_error, (name, got)
        if want_error:
            exp = got
        else:
            exp = {"result": got["result"], "bundle_hash": got["bundle_hash"]}
            if carried is not None:
                exp["authority_list"] = carried.hex()
        cases.append({"name": name, "comment": comment, "input": dict(ctx_json(ctx), bundle=raw.hex()),
                      "expect": exp})

    node_ctx = dctx(kind=NODE, id=NODE_ID)

    def view_with(value):
        return project("logical", BUCKET_A, DEVICE_ID) | {11: value}

    case("node-with-list", "node bundle carries the signed op in field 18",
         bundle(kind=NODE, aud=NODE_ID, extra={18: lst}), node_ctx, carried=lst)
    case("node-without-list", "absent field: the recipient keeps its stored list",
         bundle(kind=NODE, aud=NODE_ID), node_ctx)
    case("device-with-list", "device bundle carries it inside SealedView, ClientView field 11",
         bundle(view=view_with(lst)), dctx(), carried=lst)
    case("device-without-list", "absent field: the recipient keeps its stored list", bundle(), dctx())
    case("node-list-not-an-op", "a list that does not decode leaves the bundle valid",
         bundle(kind=NODE, aud=NODE_ID, extra={18: b"\x00"}), node_ctx, carried=b"\x00")
    case("device-list-not-an-op", "the same inside SealedView",
         bundle(view=view_with(b"\x00")), dctx(), carried=b"\x00")
    case("device-unsealed-list", "field 18 is forbidden for the device audience",
         bundle(extra={18: lst}), dctx(), "bad_fields")
    case("node-empty-list-field", "an empty optional field is never written",
         bundle(kind=NODE, aud=NODE_ID, extra={18: b""}), node_ctx, "non_canonical_record")
    case("node-list-wrong-type", "field 18 is a byte string",
         bundle(kind=NODE, aud=NODE_ID, extra={18: "list"}), node_ctx, "type")
    case("device-empty-list-field", "an empty ClientView field 11",
         bundle(view=view_with(b"")), dctx(), "bad_view")
    tampered = enc(bundle(kind=NODE, aud=NODE_ID, extra={18: lst}))
    at = tampered.index(lst) + len(lst) - 1
    case("node-list-altered", "field 18 is covered by the bundle signature",
         tampered[:at] + bytes([tampered[at] ^ 1]) + tampered[at + 1:], node_ctx, "bad_signature")

    write("bundle/authority_list",
          "NetworkBundle field 18 and ClientView field 11: audience rules and verification of bundles "
          "carrying an AuthorityList op.", cases,
          spec="spec/bundle/README.md §4, §6; spec/proto/authority/README.md §4.8; ADR-0042")


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit("usage: gen_reference.py [--check]")
    CH.self_test()
    SB.self_test()
    gen_encoding()
    gen_verify()
    gen_clientview()
    gen_project()
    gen_gateway()
    gen_project_errors()
    gen_authority_list()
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
                print("bundle/gen_reference: %s differs from generator output" % path)
                fail = True
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()

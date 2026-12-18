#!/usr/bin/env python3
"""Reference generator for external-subscription crypto and records (spec/extsub/README.md, v0-draft).

Writes (next to this script):
- secrets.json   extsub_secret[g] (§3.1)
- item.json      item key, AAD and XChaCha20-Poly1305 wire for kinds source/profile/snapshot (§3.2),
                 the snapshot envelope (§4.3), and open failures (bad_length, auth_failed, ...)
- provider.json  provider_domain_id (§3.3)
- hwid.json      default synthetic HWID with source_gen (§4.2)
- encoding.json  canonical CBOR of ExternalSourcePayload, DeviceProfile, ExternalSubSnapshotEnvelope,
                 ExternalSubSnapshot, NodeExtOutbound and the resource state records (§4); decode errors

Independent of any Go implementation (AGENTS.md section 4): Python standard library only.
Canonical CBOR and labels are reused from the cbor/chain generators, XChaCha20-Poly1305 from the
sealedbox generator (all self-tested on RFC vectors). read_reference.py re-verifies every case
from the bytes with separately written code.

Deterministic: fixed public seeds, fixed nonces, no randomness, no clock. All data is fake
(example.net, 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32).

Usage: python3 -I gen_reference.py           # rewrite the JSON files
       python3 -I gen_reference.py --check   # exit 1 if a file differs
"""

import hashlib
import hmac
import importlib.util
import json
import os
import re
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/extsub/gen_reference.py"
SPEC = "spec/extsub/README.md; ADR-0032, ADR-0033"


def _load(name, rel):
    sys.dont_write_bytecode = True  # no __pycache__ next to the sibling generators
    spec = importlib.util.spec_from_file_location(name, os.path.join(OUT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CB = _load("extsub_cbor_ref", "../cbor/gen_reference.py")
CH = _load("extsub_chain_ref", "../chain/gen_reference.py")
SB = _load("extsub_sealedbox_ref", "../sealedbox/gen_reference.py")

enc, dec, blake, label, lp, u64 = CH.enc, CH.dec, CH.blake, CH.label, CH.lp, CH.u64

MAX_INT = (1 << 63) - 1
NONCE_SIZE = 24
TAG_SIZE = 16
KINDS = ("source", "profile", "snapshot")


class Fail(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def seed(tag, n=32):
    return hashlib.sha256(b"meshvpn-extsub-vectors/" + tag.encode()).digest()[:n]


def chk_int(*ns):
    for n in ns:
        if not (isinstance(n, int) and 0 <= n <= MAX_INT):
            raise Fail("bad_integer")


def chk_len(size, *bs):
    for b in bs:
        if len(b) != size:
            raise Fail("bad_length")


# ---- §3.1 extsub_secret[g] ----------------------------------------------------------

def hkdf32(ikm, info):
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def secret_info(network_id, g):
    return label("extsub-secret") + lp(network_id) + u64(g)


def extsub_secret(master, network_id, g):
    chk_len(32, master, network_id)
    chk_int(g)
    return hkdf32(master, secret_info(network_id, g))


# ---- §3.2 item AEAD -------------------------------------------------------------------

def check_item_ctx(secret, network_id, resource_id, g, kind):
    if kind not in KINDS:
        raise Fail("bad_value")
    chk_len(32, secret, network_id)
    chk_len(16, resource_id)
    chk_int(g)


def item_info(network_id, resource_id, g, kind):
    return label("extsub-item/" + kind) + lp(network_id) + lp(resource_id) + u64(g)


def item_aad(network_id, resource_id, g, kind):
    return label("extsub-aad/" + kind) + lp(network_id) + lp(resource_id) + u64(g)


def item_key(secret, network_id, resource_id, g, kind):
    return hkdf32(secret, item_info(network_id, resource_id, g, kind))


def item_seal(secret, network_id, resource_id, g, kind, nonce, pt):
    check_item_ctx(secret, network_id, resource_id, g, kind)
    assert len(nonce) == NONCE_SIZE
    k = item_key(secret, network_id, resource_id, g, kind)
    return nonce + SB.xchacha20_poly1305_seal(k, nonce, pt, item_aad(network_id, resource_id, g, kind))


def item_open(secret, network_id, resource_id, g, kind, wire):
    check_item_ctx(secret, network_id, resource_id, g, kind)
    if len(wire) < NONCE_SIZE + TAG_SIZE:
        raise Fail("bad_length")
    k = item_key(secret, network_id, resource_id, g, kind)
    try:
        return SB.xchacha20_poly1305_open(k, wire[:NONCE_SIZE], wire[NONCE_SIZE:],
                                          item_aad(network_id, resource_id, g, kind))
    except SB.SpecError:
        raise Fail("auth_failed")


# ---- §3.3 provider_domain_id, §4.2 HWID --------------------------------------------------

def provider_key(provider, resource_id):
    chk_len(16, resource_id)
    return provider.encode("utf-8") if provider else resource_id


def provider_domain_id(provider, resource_id):
    return blake(label("ext-provider") + lp(provider_key(provider, resource_id)))[:16]


def hwid_msg(resource_id, source_gen, seat_idx, lease_epoch):
    return label("ext-hwid") + lp(resource_id) + u64(source_gen) + u64(seat_idx) + u64(lease_epoch)


def hwid(secret, resource_id, source_gen, seat_idx, lease_epoch):
    chk_len(32, secret)
    chk_len(16, resource_id)
    chk_int(source_gen, seat_idx, lease_epoch)
    if seat_idx > 65534:
        raise Fail("bad_value")
    return hmac.new(secret, hwid_msg(resource_id, source_gen, seat_idx, lease_epoch),
                    hashlib.sha256).digest()[:16].hex()


# ---- §4 record schemas ----------------------------------------------------------------
# field -> (name, type, required). Types: u8 u16 u32 u64 bool bytes text, "headers"
# (map text -> text), "scalars" (map text -> text|bytes|uint|bool), "blist" (list of bytes),
# a record name, or [type] for a list.

SCHEMAS = {
    "ExternalSourcePayload": {
        1: ("version", "u8", True), 2: ("url", "text", False), 3: ("inline_data", "bytes", False),
        4: ("user_agent", "text", False), 5: ("extra_header", "headers", False),
        6: ("file_name", "text", False)},
    "DeviceProfile": {
        1: ("version", "u8", True), 2: ("hwid", "text", True), 3: ("user_agent", "text", False),
        4: ("device_os", "text", False), 5: ("os_version", "text", False),
        6: ("device_model", "text", False)},
    "ExternalSubSnapshotEnvelope": {
        1: ("version", "u8", True), 2: ("secret_gen", "u64", True), 3: ("ciphertext", "bytes", True)},
    "ExternalSubSnapshot": {
        1: ("version", "u8", True), 2: ("resource_id", "bytes", True), 3: ("fetched_at", "u64", True),
        4: ("health", "u8", True), 5: ("etag", "text", False), 6: ("update_interval_s", "u32", False),
        7: ("quota_upload", "u64", False), 8: ("quota_download", "u64", False),
        9: ("quota_total", "u64", False), 10: ("expire_at", "u64", False),
        11: ("endpoints", ["ExternalEndpoint"], True), 12: ("skipped_invalid", "u32", False),
        13: ("source_gen", "u64", False), 14: ("observed_capacity", "u16", False),
        15: ("warnings", "u64", False), 16: ("unsupported", "u32", False)},
    "ExternalEndpoint": {
        1: ("ref", "bytes", True), 2: ("label", "text", False), 3: ("protocol", "text", True),
        4: ("host", "text", True), 5: ("resolved_ips", ["bytes"], False), 6: ("port", "u16", True),
        7: ("transport", "scalars", False), 8: ("creds", "scalars", True),
        9: ("region_hint", "text", False)},
    "NodeExtOutbound": {
        1: ("version", "u8", True), 2: ("resource_id", "bytes", True), 3: ("seat_idx", "u16", True),
        4: ("lease_epoch", "u64", True), 5: ("provider", "bytes", True), 6: ("outbound_tag", "text", True),
        7: ("endpoints", ["ExternalEndpoint"], True), 8: ("not_after", "u64", True),
        9: ("profile", "DeviceProfile", False), 10: ("allowed_users", ["text"], True)},
    "PaceState": {
        1: ("version", "u8", True), 2: ("resource_id", "bytes", True), 3: ("computed_at", "u64", True),
        4: ("mode", "u8", True), 5: ("used_bytes", "u64", True), 6: ("forecast", "u64", False),
        7: ("share_ppm", "u32", False), 8: ("allowances", ["Allowance"], False),
        9: ("period_end", "u64", True)},
    "Allowance": {1: ("consumer", "bytes", True), 2: ("rate_bps", "u64", True), 3: ("burst_b", "u64", True)},
    "SeatUsage": {
        1: ("version", "u8", True), 2: ("up", "u64", True), 3: ("down", "u64", True),
        4: ("probe", "u64", False), 5: ("consumers", ["ConsumerUse"], False),
        6: ("last_active", "u64", False)},
    "ConsumerUse": {1: ("consumer", "bytes", True), 2: ("bytes", "u64", True), 3: ("demand", "u64", False)},
    "MonState": {
        1: ("version", "u8", True), 2: ("tier", "u8", True), 3: ("profile", "u8", True),
        4: ("rtt_p50_ms", "u32", False), 5: ("rtt_p95_ms", "u32", False), 6: ("success", "u32", False),
        7: ("goodput", "u64", False), 8: ("probe_bph", "u64", False)},
    "SeatDrain": {
        1: ("version", "u8", True), 2: ("lease_epoch", "u64", True), 3: ("holder", "bytes", True),
        4: ("drained_at", "u64", True)},
}
LIMIT = {"u8": 255, "u16": 65535, "u32": 2**32 - 1, "u64": 2**64 - 1}
PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "awg")
VERSIONED = ("ExternalSourcePayload", "DeviceProfile", "ExternalSubSnapshotEnvelope", "ExternalSubSnapshot",
             "NodeExtOutbound", "PaceState", "SeatUsage", "MonState", "SeatDrain")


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
    elif t == "headers":
        if not (isinstance(v, dict) and all(isinstance(k, str) and isinstance(x, str) for k, x in v.items())):
            raise Fail("type")
    elif t == "scalars":
        if not (isinstance(v, dict) and all(isinstance(k, str) for k in v)):
            raise Fail("type")
        for x in v.values():
            if not (isinstance(x, (str, bytes, bool)) or (is_int(x) and x >= 0)):
                raise Fail("type")
    else:
        check_record(t, v, out)


def check_record(name, m, out):
    """Schema check; appends (name, map) of every record in the tree to out (pre-order)."""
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


HWID_RE = re.compile(r"^[0-9A-Fa-f-]{16,64}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
USER_KEY_RE = re.compile(r"^[0-9a-f]{32}:(0|[1-9][0-9]*)$")


def valid_user_key(s):
    return bool(USER_KEY_RE.match(s)) and int(s.split(":", 1)[1]) <= MAX_INT


def ascending(xs):
    return all(a < b for a, b in zip(xs, xs[1:]))


def check_values(name, m):
    """§4 value rules for one record (after the schema check of the whole tree)."""
    if name == "ExternalSourcePayload":
        if 2 in m and not (m[2].startswith("https://") or m[2].startswith("http://")):
            raise Fail("bad_value")
    elif name == "DeviceProfile":
        if not HWID_RE.match(m[2]):
            raise Fail("bad_value")
    elif name == "ExternalSubSnapshotEnvelope":
        if m[2] > MAX_INT:
            raise Fail("bad_value")
        if len(m[3]) < NONCE_SIZE + TAG_SIZE:
            raise Fail("bad_length")
    elif name == "ExternalSubSnapshot":
        chk_len(16, m[2])
        if not 1 <= m[4] <= 6:
            raise Fail("bad_value")
        if 6 in m and not 900 <= m[6] <= 86400:
            raise Fail("bad_value")
        if m.get(13, 0) > MAX_INT:
            raise Fail("bad_value")
        if len(m[11]) > 256:
            raise Fail("bad_value")
        if not ascending([e[1] for e in m[11]]):
            raise Fail("bad_order")
    elif name == "ExternalEndpoint":
        chk_len(16, m[1])
        if m[3] not in PROTOCOLS or m[4] == "" or m[6] == 0:
            raise Fail("bad_value")
        if 2 in m and len(m[2]) > 64:
            raise Fail("bad_value")
        for ip in m.get(5, []):
            if len(ip) not in (4, 16):
                raise Fail("bad_length")
    elif name == "NodeExtOutbound":
        chk_len(16, m[2], m[5])
        if m[3] > 65534 or m[4] > MAX_INT or not TAG_RE.match(m[6]):
            raise Fail("bad_value")
        if any(not valid_user_key(u) for u in m[10]):
            raise Fail("bad_value")
        if not ascending([e[1] for e in m[7]]):
            raise Fail("bad_order")
        if not ascending([u.encode() for u in m[10]]):
            raise Fail("bad_order")
    elif name == "PaceState":
        chk_len(16, m[2])
        if not 1 <= m[4] <= 4:
            raise Fail("bad_value")
        if not ascending([a[1] for a in m.get(8, [])]):
            raise Fail("bad_order")
    elif name == "SeatUsage":
        if not ascending([c[1] for c in m.get(5, [])]):
            raise Fail("bad_order")
    elif name in ("Allowance", "ConsumerUse"):
        if not 1 <= len(m[1]) <= 32:
            raise Fail("bad_length")
    elif name == "MonState":
        if not 1 <= m[2] <= 3 or not 1 <= m[3] <= 2:
            raise Fail("bad_value")
    elif name == "SeatDrain":
        if m[2] > MAX_INT:
            raise Fail("bad_value")
        if not 1 <= len(m[3]) <= 32:
            raise Fail("bad_length")


def decode(raw, name):
    """Strict decode: core/cbor codes, schema, bad_version, then value rules in pre-order."""
    try:
        CB.check(raw)
    except CB.Bad as e:
        raise Fail(e.code)
    m = dec(raw)
    recs = []
    check_record(name, m, recs)
    for n, r in recs:
        if n in VERSIONED and r[1] != 1:
            raise Fail("bad_version")
    for n, r in recs:
        check_values(n, r)
    return m


# ---- fixtures (fake) ----------------------------------------------------------------------

MASTER = seed("master")
NETWORK_ID = seed("network")
RESOURCE_ID = seed("resource", 16)
RESOURCE_ID_2 = seed("resource-2", 16)
NODE_ID = seed("node")
DEVICE_ID = seed("device", 16)
UID_A = seed("uid-a", 16)
UID_B = seed("uid-b", 16)
T0 = 1797724800  # 2026-12-20T00:00:00Z


def ref(tag):
    return seed("ref/" + tag, 16)


def endpoint(tag, over=None):
    e = {1: ref(tag), 2: "Edge " + tag.upper(), 3: "vless", 4: tag + ".example.net",
         5: [bytes([192, 0, 2, 10 + len(tag)])], 6: 443,
         7: {"type": "tcp", "security": "reality", "sni": "www.example.com", "pbk": seed("pbk/" + tag),
             "sid": bytes.fromhex("0123abcd"), "flow": "xtls-rprx-vision"},
         8: {"uuid": "00000000-0000-4000-8000-0000000000%02x" % len(tag)}}
    e.update(over or {})
    return {k: v for k, v in e.items() if v is not None}


def endpoints():
    eps = [endpoint("a"),
           endpoint("bb", {3: "trojan", 4: "198.51.100.7", 5: None, 6: 8443,
                            7: {"type": "ws", "path": "/ws", "sni": "cdn.example.net", "alpn_h2": True},
                            8: {"password": "example-password-bb"}}),
           endpoint("ccc", {3: "hysteria2", 2: None, 6: 30000, 7: {"obfs": "salamander", "up_mbps": 50},
                             8: {"password": "example-password-ccc"}, 9: "NL",
                             5: [bytes([198, 51, 100, 9]), bytes.fromhex("20010db8000000000000000000000009")]})]
    return sorted(eps, key=lambda e: e[1])


def source_payload():
    return {1: 1, 2: "https://sub.example.net:8443/sub/0123456789abcdef", 4: "v2rayN/7.12.7",
            5: {"Accept-Language": "en"}}


def device_profile(h):
    return {1: 1, 2: h, 3: "v2rayN/7.12.7", 4: "Linux", 5: "6.1", 6: "server-gw"}


def snapshot():
    return {1: 1, 2: RESOURCE_ID, 3: T0, 4: 1, 5: "\"5f3a-9c\"", 6: 3600, 7: 1_073_741_824,
            8: 21_474_836_480, 9: 107_374_182_400, 10: T0 + 30 * 86400, 11: endpoints(), 12: 2, 13: 1,
            15: 1, 16: 1}


def minimal_snapshot():
    return {1: 1, 2: RESOURCE_ID, 3: T0, 4: 5, 11: []}


# ---- output helpers -------------------------------------------------------------------------

OUTPUTS = {}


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
    if t in ("headers", "scalars"):
        return {k: (x.hex() if isinstance(x, bytes) else x) for k, x in sorted(v.items())}
    if isinstance(v, bytes):
        return v.hex()
    return v


def write(suite, description, cases):
    names = [c["name"] for c in cases]
    assert len(set(names)) == len(names), suite
    doc = {"suite": suite, "version": 1, "spec": SPEC, "generator": GEN, "description": description,
           "cases": cases}
    OUTPUTS[suite.split("/")[1] + ".json"] = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def err_case(name, comment, inp, fn):
    try:
        fn()
    except Fail as e:
        return {"name": name, "comment": comment, "input": inp, "expect": {"error": e.code}}
    raise AssertionError(name)


# ---- suites ---------------------------------------------------------------------------------

def gen_secrets():
    cases = []
    for name, g in (("g0", 0), ("g1", 1), ("g-max", MAX_INT)):
        cases.append({"name": name, "comment": "extsub_secret[%d]" % g,
                      "input": {"master_secret": MASTER.hex(), "network_id": NETWORK_ID.hex(), "g": g},
                      "expect": {"extsub_secret": extsub_secret(MASTER, NETWORK_ID, g).hex(),
                                 "info": secret_info(NETWORK_ID, g).hex()}})
    big = str(1 << 63)
    cases.append(err_case("g-overflow", "g = 2^63 (decimal string: above int64)",
                          {"master_secret": MASTER.hex(), "network_id": NETWORK_ID.hex(), "g": big},
                          lambda: extsub_secret(MASTER, NETWORK_ID, 1 << 63)))
    cases.append(err_case("network-id-short", "network_id of 31 bytes",
                          {"master_secret": MASTER.hex(), "network_id": NETWORK_ID[:31].hex(), "g": 0},
                          lambda: extsub_secret(MASTER, NETWORK_ID[:31], 0)))
    write("extsub/secrets", "extsub_secret[g] = HKDF-SHA256(ikm = master_secret, salt = 0x00^32, info = "
          "L(\"extsub-secret\") || lp(network_id) || u64(g), len = 32) (spec/extsub §3.1). expect.info is "
          "the HKDF info. Errors: bad_integer (g > 2^63-1), bad_length (master_secret or network_id not "
          "32 bytes).", cases)


def gen_item():
    s0 = extsub_secret(MASTER, NETWORK_ID, 0)
    s1 = extsub_secret(MASTER, NETWORK_ID, 1)
    h = hwid(s1, RESOURCE_ID, 1, 0, 0)
    cases = []
    good = {}

    def seal_case(name, comment, secret, g, kind, pt, rid=RESOURCE_ID):
        nonce = seed("nonce/" + name, NONCE_SIZE)
        wire = item_seal(secret, NETWORK_ID, rid, g, kind, nonce, pt)
        assert item_open(secret, NETWORK_ID, rid, g, kind, wire) == pt
        good[name] = (secret, g, kind, wire, rid)
        cases.append({"name": name, "comment": comment,
                      "input": {"extsub_secret": secret.hex(), "network_id": NETWORK_ID.hex(),
                                "resource_id": rid.hex(), "g": g, "kind": kind, "nonce": nonce.hex(),
                                "plaintext": pt.hex()},
                      "expect": {"item_key": item_key(secret, NETWORK_ID, rid, g, kind).hex(),
                                 "info": item_info(NETWORK_ID, rid, g, kind).hex(),
                                 "aad": item_aad(NETWORK_ID, rid, g, kind).hex(), "wire": wire.hex()}})

    seal_case("source", "Resource.source_sealed: ExternalSourcePayload (https URL, UA preset, header)",
              s0, 0, "source", enc(source_payload()))
    seal_case("source-inline", "inline source: InlineData with a file name, g = 1",
              s1, 1, "source", enc({1: 1, 3: b"# example inline payload\n", 6: "sub.txt"}))
    seal_case("profile", "SeatLease.profile_sealed: DeviceProfile with the default HWID (source_gen 1, "
              "seat 0, epoch 0)", s1, 1, "profile", enc(device_profile(h)))
    seal_case("snapshot", "res/<id>/snap: ExternalSubSnapshot", s1, 1, "snapshot", enc(snapshot()))
    seal_case("snapshot-empty-plaintext", "zero-length plaintext: wire is nonce || tag (40 bytes)",
              s1, 1, "snapshot", b"", rid=RESOURCE_ID_2)

    # Envelope for res/<id>/snap.
    secret, g, kind, wire, rid = good["snapshot"]
    env = {1: 1, 2: g, 3: wire}
    decode(enc(env), "ExternalSubSnapshotEnvelope")
    cases.append({"name": "snapshot-envelope", "comment": "StateRecord value of res/<id>/snap: envelope "
                  "carrying the snapshot case's wire; key = res/ || lowercase hex(resource_id) || /snap",
                  "input": {"extsub_secret": secret.hex(), "network_id": NETWORK_ID.hex(),
                            "resource_id": rid.hex(), "envelope": enc(env).hex()},
                  "expect": {"key": "res/%s/snap" % rid.hex(), "secret_gen": g, "plaintext": enc(snapshot()).hex()}})

    def open_err(name, comment, secret, rid, g, kind, w):
        inp = {"extsub_secret": secret.hex(), "network_id": NETWORK_ID.hex(), "resource_id": rid.hex(),
               "g": g if g <= MAX_INT else str(g), "kind": kind, "wire": w.hex()}
        cases.append(err_case(name, comment, inp, lambda: item_open(secret, NETWORK_ID, rid, g, kind, w)))

    secret, g, kind, wire, rid = good["profile"]
    open_err("open-wrong-kind", "profile wire opened as kind source (different key and AAD)",
             secret, rid, g, "source", wire)
    open_err("open-wrong-gen", "profile wire opened with g = 2 and the same secret", secret, rid, 2, kind, wire)
    open_err("open-wrong-resource", "profile wire opened under another resource_id",
             secret, RESOURCE_ID_2, g, kind, wire)
    open_err("open-wrong-secret", "profile wire opened with extsub_secret[0]", s0, rid, g, kind, wire)
    open_err("open-tampered", "last tag byte flipped", secret, rid, g, kind, wire[:-1] + bytes([wire[-1] ^ 1]))
    open_err("open-short", "39-byte wire (< nonce + tag)", secret, rid, g, kind, wire[:39])
    open_err("open-bad-kind", "kind outside source/profile/snapshot", secret, rid, g, "label", wire)
    open_err("open-resource-short", "resource_id of 15 bytes", secret, rid[:15], g, kind, wire)
    open_err("open-g-overflow", "g = 2^63", secret, rid, 1 << 63, kind, wire)
    write("extsub/item", "Item AEAD (spec/extsub §3.2). item_key = HKDF-SHA256(extsub_secret[g], salt "
          "0x00^32, info = L(\"extsub-item/\" || kind) || lp(network_id) || lp(resource_id) || u64(g)); "
          "aad = L(\"extsub-aad/\" || kind) || lp(network_id) || lp(resource_id) || u64(g); wire = nonce || "
          "XChaCha20-Poly1305.Seal(item_key, nonce, plaintext, aad). Seal cases fix the nonce; an "
          "implementation draws it at random. snapshot-envelope: ExternalSubSnapshotEnvelope (§4.3). Open "
          "errors: bad_length (wire < 40 bytes, resource_id != 16, secret or network_id != 32), "
          "auth_failed, bad_value (unknown kind), bad_integer.", cases)


def gen_provider():
    cases = []
    for name, comment, prov, rid in (
            ("label", "provider label set", "acme-vpn.example", RESOURCE_ID),
            ("label-shared", "same label on another resource: same failure domain", "acme-vpn.example",
             RESOURCE_ID_2),
            ("no-label", "field 2 absent: provider_key = resource_id", "", RESOURCE_ID),
            ("no-label-2", "field 2 absent on another resource: distinct domain", "", RESOURCE_ID_2)):
        pk = provider_key(prov, rid)
        inp = {"resource_id": rid.hex()}
        if prov:
            inp["provider"] = prov
        cases.append({"name": name, "comment": comment, "input": inp,
                      "expect": {"provider_key": pk.hex(), "msg": (label("ext-provider") + lp(pk)).hex(),
                                 "provider_domain_id": provider_domain_id(prov, rid).hex()}})
    assert cases[0]["expect"]["provider_domain_id"] == cases[1]["expect"]["provider_domain_id"]
    assert cases[2]["expect"]["provider_domain_id"] != cases[3]["expect"]["provider_domain_id"]
    cases.append(err_case("resource-short", "resource_id of 15 bytes", {"resource_id": RESOURCE_ID[:15].hex()},
                          lambda: provider_domain_id("", RESOURCE_ID[:15])))
    write("extsub/provider", "provider_domain_id = BLAKE2b-256(L(\"ext-provider\") || lp(provider_key))[0:16], "
          "provider_key = utf8(Resource.provider) if present and non-empty, else resource_id (spec/extsub "
          "§3.3). input.provider absent = field 2 absent.", cases)


def gen_hwid():
    s1 = extsub_secret(MASTER, NETWORK_ID, 1)
    cases = []
    seen = set()
    for name, comment, sg, seat, ep in (
            ("base", "source_gen 0, seat 0, epoch 0", 0, 0, 0),
            ("source-gen-1", "source replaced once: new HWID for the same seat and epoch", 1, 0, 0),
            ("seat-3", "seat 3", 1, 3, 0),
            ("epoch-7", "seat 3, lease epoch 7", 1, 3, 7),
            ("max", "largest values", MAX_INT, 65534, MAX_INT)):
        h = hwid(s1, RESOURCE_ID, sg, seat, ep)
        assert h not in seen
        seen.add(h)
        cases.append({"name": name, "comment": comment,
                      "input": {"extsub_secret": s1.hex(), "resource_id": RESOURCE_ID.hex(), "source_gen": sg,
                                "seat_idx": seat, "lease_epoch": ep},
                      "expect": {"msg": hwid_msg(RESOURCE_ID, sg, seat, ep).hex(), "hwid": h}})
    base = {"extsub_secret": s1.hex(), "resource_id": RESOURCE_ID.hex(), "source_gen": 0, "seat_idx": 0,
            "lease_epoch": 0}
    cases.append(err_case("source-gen-overflow", "source_gen = 2^63", dict(base, source_gen=str(1 << 63)),
                          lambda: hwid(s1, RESOURCE_ID, 1 << 63, 0, 0)))
    cases.append(err_case("seat-65535", "seat_idx above 65534", dict(base, seat_idx=65535),
                          lambda: hwid(s1, RESOURCE_ID, 0, 65535, 0)))
    cases.append(err_case("resource-short", "resource_id of 15 bytes", dict(base, resource_id=RESOURCE_ID[:15].hex()),
                          lambda: hwid(s1, RESOURCE_ID[:15], 0, 0, 0)))
    write("extsub/hwid", "Default DeviceProfile.HWID (spec/extsub §4.2): lowercase hex of HMAC-SHA256(key = "
          "extsub_secret[g], msg = L(\"ext-hwid\") || lp(resource_id) || u64(source_gen) || u64(seat_idx) || "
          "u64(lease_epoch))[0:16]. Errors: bad_integer (> 2^63-1), bad_value (seat_idx > 65534), "
          "bad_length.", cases)


def gen_encoding():
    cases = []
    s1 = extsub_secret(MASTER, NETWORK_ID, 1)
    h = hwid(s1, RESOURCE_ID, 1, 0, 0)

    def ok(name, comment, rec, m):
        raw = enc(m)
        decode(raw, rec)
        cases.append({"name": name, "comment": comment, "input": {"record": rec, "cbor": raw.hex()},
                      "expect": {"decoded": describe(rec, m)}})

    def bad(name, comment, rec, m, code, raw=None):
        raw = enc(m) if raw is None else raw
        try:
            decode(raw, rec)
        except Fail as e:
            assert e.code == code, (name, e.code)
        else:
            raise AssertionError(name)
        cases.append({"name": name, "comment": comment, "input": {"record": rec, "cbor": raw.hex()},
                      "expect": {"error": code}})

    def w(m, **kw):
        out = dict(m)
        for k, v in kw.items():
            f = int(k[1:])
            if v is None:
                out.pop(f, None)
            else:
                out[f] = v
        return out

    snap = snapshot()
    ep0 = snap[11][0]
    ok("source-url", "URL source with UA preset and one allowlisted header", "ExternalSourcePayload",
       source_payload())
    ok("source-inline", "inline payload with file name", "ExternalSourcePayload",
       {1: 1, 3: b"# example inline payload\n", 6: "sub.txt"})
    ok("profile", "synthetic device profile with the default HWID", "DeviceProfile", device_profile(h))
    ok("profile-uuid", "HWID in UUID form, no optional fields", "DeviceProfile",
       {1: 1, 2: "123e4567-e89b-42d3-a456-426614174000"})
    ok("snapshot", "active snapshot: userinfo quota and expiry, ETag, 3 endpoints sorted by ref",
       "ExternalSubSnapshot", snap)
    ok("snapshot-minimal", "banned_suspected, no endpoints (field 11 is required and written as [])",
       "ExternalSubSnapshot", minimal_snapshot())
    ok("snapshot-unknown-field", "unknown field 40 is kept (raw CBOR in decoded.unknown)",
       "ExternalSubSnapshot", w(minimal_snapshot(), f40=[1, "x"]))
    ok("envelope", "snapshot envelope", "ExternalSubSnapshotEnvelope",
       {1: 1, 2: 1, 3: seed("ct", 32) + seed("ct2", 16)})
    allowed_a = sorted([f"{UID_A.hex()}:0", f"{UID_A.hex()}:1"], key=str.encode)
    ok("node-ext-outbound", "gateway projection of seat 2 with the synthetic profile and allowed_users",
       "NodeExtOutbound",
       {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("acme-vpn.example", RESOURCE_ID),
        6: "ext-0123abcd.s2", 7: snap[11][:2], 8: 1797725000000 << 16, 9: device_profile(h),
        10: allowed_a})
    ok("node-ext-outbound-empty-users", "gateway projection of an unassigned pool seat (allowed_users is [])",
       "NodeExtOutbound",
       {1: 1, 2: RESOURCE_ID, 3: 0, 4: 1, 5: provider_domain_id("acme-vpn.example", RESOURCE_ID),
        6: "ext-0123abcd.s0", 7: [], 8: 1797725000000 << 16, 10: []})
    ok("pace-state", "paced mode with two consumers", "PaceState",
       {1: 1, 2: RESOURCE_ID, 3: T0, 4: 3, 5: 50_000_000_000, 6: 90_000_000_000, 8: sorted(
           [{1: UID_B, 2: 125_000, 3: 1_000_000}, {1: UID_A, 2: 250_000, 3: 2_000_000}], key=lambda a: a[1]),
        9: T0 + 30 * 86400})
    ok("pace-state-free", "free mode, no allowances", "PaceState",
       {1: 1, 2: RESOURCE_ID, 3: T0, 4: 1, 5: 0, 9: T0 + 30 * 86400})
    ok("seat-usage", "trusted gateway usage with two consumers", "SeatUsage",
       {1: 1, 2: 1_000_000, 3: 9_000_000, 4: 20_000, 5: sorted(
           [{1: UID_A, 2: 6_000_000, 3: 4096}, {1: UID_B, 2: 4_000_000}], key=lambda c: c[1]), 6: T0 - 60})
    ok("mon-state", "T1 standard monitoring", "MonState",
       {1: 1, 2: 2, 3: 1, 4: 42, 5: 97, 6: 998_000, 7: 1_250_000, 8: 600_000})
    ok("seat-drain", "drain confirmation by a device", "SeatDrain", {1: 1, 2: 4, 3: DEVICE_ID, 4: T0})

    bad("source-version-2", "version 2", "ExternalSourcePayload", w(source_payload(), f1=2), "bad_version")
    bad("source-ftp", "URL with a non-http scheme", "ExternalSourcePayload",
        w(source_payload(), f2="ftp://sub.example.net/x"), "bad_value")
    bad("source-empty-url", "url written as an empty string instead of omitted", "ExternalSourcePayload",
        w(source_payload(), f2=""), "non_canonical_record")
    bad("source-header-uint", "extra_header value is not text", "ExternalSourcePayload",
        w(source_payload(), f5={"Accept-Language": 1}), "type")
    bad("profile-hwid-short", "HWID of 15 characters", "DeviceProfile", {1: 1, 2: "0123456789abcde"}, "bad_value")
    bad("profile-hwid-chars", "HWID with a non-hex character", "DeviceProfile",
        {1: 1, 2: "0123456789abcdefg"}, "bad_value")
    bad("profile-no-hwid", "required HWID missing", "DeviceProfile", {1: 1}, "non_canonical_record")
    bad("envelope-short", "ciphertext of 39 bytes", "ExternalSubSnapshotEnvelope",
        {1: 1, 2: 1, 3: seed("ct", 32)[:39 - 32] + seed("ct", 32)}, "bad_length")
    bad("envelope-gen-overflow", "secret_gen = 2^63", "ExternalSubSnapshotEnvelope",
        {1: 1, 2: 1 << 63, 3: seed("ct", 32) + seed("ct2", 16)}, "bad_value")
    bad("snapshot-version-0", "version 0 (explicit zero is the empty value of a required field: kept, "
        "then rejected by the version rule)", "ExternalSubSnapshot", w(minimal_snapshot(), f1=0), "bad_version")
    bad("snapshot-health-7", "health outside 1..6", "ExternalSubSnapshot", w(minimal_snapshot(), f4=7), "bad_value")
    bad("snapshot-interval-600", "update_interval_s below 900", "ExternalSubSnapshot",
        w(minimal_snapshot(), f6=600), "bad_value")
    bad("snapshot-resource-short", "resource_id of 15 bytes", "ExternalSubSnapshot",
        w(minimal_snapshot(), f2=RESOURCE_ID[:15]), "bad_length")
    bad("snapshot-no-endpoints", "required endpoints field missing", "ExternalSubSnapshot",
        w(minimal_snapshot(), f11=None), "non_canonical_record")
    bad("snapshot-endpoints-unsorted", "endpoints not sorted by ref", "ExternalSubSnapshot",
        w(snap, f11=list(reversed(snap[11]))), "bad_order")
    bad("snapshot-endpoints-dup", "the same ref twice", "ExternalSubSnapshot",
        w(snap, f11=[ep0, ep0]), "bad_order")
    bad("snapshot-empty-etag", "etag written as an empty string", "ExternalSubSnapshot",
        w(minimal_snapshot(), f5=""), "non_canonical_record")
    bad("snapshot-zero-quota", "quota_total written as 0 instead of omitted", "ExternalSubSnapshot",
        w(minimal_snapshot(), f9=0), "non_canonical_record")
    bad("endpoint-protocol", "protocol outside the allowlist", "ExternalSubSnapshot",
        w(snap, f11=[w(ep0, f3="socks")] + snap[11][1:]), "bad_value")
    bad("endpoint-port-0", "port 0", "ExternalSubSnapshot",
        w(snap, f11=[w(ep0, f6=0)] + snap[11][1:]), "bad_value")
    bad("endpoint-port-u16", "port above 65535 is a type error", "ExternalSubSnapshot",
        w(snap, f11=[w(ep0, f6=70000)] + snap[11][1:]), "type")
    bad("endpoint-ip-5", "resolved IP of 5 bytes", "ExternalSubSnapshot",
        w(snap, f11=[w(ep0, f5=[b"\xc0\x00\x02\x01\x00"])] + snap[11][1:]), "bad_length")
    bad("endpoint-ref-short", "ref of 15 bytes", "ExternalSubSnapshot",
        w(minimal_snapshot(), f11=[w(ep0, f1=ep0[1][:15])]), "bad_length")
    bad("endpoint-no-creds", "required creds missing", "ExternalSubSnapshot",
        w(snap, f11=[w(ep0, f8=None)] + snap[11][1:]), "non_canonical_record")
    bad("endpoint-scalar-array", "transport value is an array", "ExternalSubSnapshot",
        w(snap, f11=[w(ep0, f7={"type": ["tcp"]})] + snap[11][1:]), "type")
    bad("endpoint-label-long", "label of 65 characters", "ExternalSubSnapshot",
        w(snap, f11=[w(ep0, f2="x" * 65)] + snap[11][1:]), "bad_value")
    bad("outbound-tag", "outbound_tag with a space", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext 1", 7: [],
         8: 1, 10: []}, "bad_value")
    bad("outbound-seat-65535", "seat_idx 65535", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 65535, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext-1", 7: [],
         8: 1, 10: []}, "bad_value")
    bad("outbound-no-allowed-users", "required allowed_users missing", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext-1", 7: [],
         8: 1}, "non_canonical_record")
    bad("outbound-allowed-user-bad-hex", "allowed_users entry with uppercase hex uid", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext-1", 7: [],
         8: 1, 10: [UID_A.hex().upper() + ":0"]}, "bad_value")
    bad("outbound-allowed-user-leading-zero", "allowed_users entry with leading zero slot", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext-1", 7: [],
         8: 1, 10: [UID_A.hex() + ":01"]}, "bad_value")
    bad("outbound-allowed-user-slot-overflow", "allowed_users entry with slot = 2^63", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext-1", 7: [],
         8: 1, 10: [f"{UID_A.hex()}:{1 << 63}"]}, "bad_value")
    bad("outbound-allowed-users-unsorted", "allowed_users not strictly ascending bytewise", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext-1", 7: [],
         8: 1, 10: [f"{UID_A.hex()}:2", f"{UID_A.hex()}:10"]}, "bad_order")
    bad("outbound-allowed-users-dup", "duplicate entry in allowed_users", "NodeExtOutbound",
        {1: 1, 2: RESOURCE_ID, 3: 2, 4: 5, 5: provider_domain_id("", RESOURCE_ID), 6: "ext-1", 7: [],
         8: 1, 10: [f"{UID_A.hex()}:0", f"{UID_A.hex()}:0"]}, "bad_order")
    bad("pace-mode-5", "mode outside 1..4", "PaceState",
        {1: 1, 2: RESOURCE_ID, 3: T0, 4: 5, 5: 0, 9: T0}, "bad_value")
    bad("pace-allowances-unsorted", "allowances not sorted by consumer", "PaceState",
        {1: 1, 2: RESOURCE_ID, 3: T0, 4: 3, 5: 0, 9: T0,
         8: sorted([{1: UID_A, 2: 1, 3: 1}, {1: UID_B, 2: 1, 3: 1}], key=lambda a: a[1], reverse=True)},
        "bad_order")
    bad("consumer-empty", "consumer of 0 bytes", "SeatUsage", {1: 1, 2: 0, 3: 0, 5: [{1: b"", 2: 1}]}, "bad_length")
    bad("mon-tier-4", "tier outside 1..3", "MonState", {1: 1, 2: 4, 3: 1}, "bad_value")
    bad("drain-holder-33", "holder of 33 bytes", "SeatDrain", {1: 1, 2: 1, 3: seed("h") + b"\x00", 4: T0},
        "bad_length")
    raw = enc(minimal_snapshot())
    bad("snapshot-trailing", "one extra byte", "ExternalSubSnapshot", None, "trailing_bytes", raw=raw + b"\x00")
    bad("snapshot-text-key", "record keys must be unsigned integers", "ExternalSubSnapshot",
        w(minimal_snapshot()) | {"x": 1}, "record_key")
    write("extsub/encoding", "Canonical encoding of the spec/extsub §4 records (ADR-0016). input.record "
          "names the schema, input.cbor is the encoding; expect.decoded is a named JSON view (bytes as hex, "
          "unknown fields as raw CBOR hex under \"unknown\"). Decoding re-encodes byte for byte. expect.error "
          "is the first failing check: core/cbor codes and type / non_canonical_record / record_key "
          "(schema), then bad_version, then value rules per record in pre-order (bad_length, bad_value, "
          "bad_order).", cases)


def self_test():
    CH.self_test()
    SB.self_test()
    # HKDF with an empty salt equals the all-zero salt (RFC 5869 §2.2).
    assert hkdf32(b"k", b"i") == hmac.new(hmac.new(b"\x00" * 32, b"k", hashlib.sha256).digest(),
                                          b"i\x01", hashlib.sha256).digest()


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        sys.exit("usage: gen_reference.py [--check]")
    self_test()
    gen_secrets()
    gen_item()
    gen_provider()
    gen_hwid()
    gen_encoding()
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
            print(f"vectors-check: {path} is stale (extsub)", file=sys.stderr)
            diff = True
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
    if check and diff:
        sys.exit(1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Independent reference implementation of MeshVPN credential derivation.

Specification: docs/CONTROL_PLANE.md §5.1a (byte layout).
Python 3 standard library only. HKDF (RFC 5869) and X25519 (RFC 7748) are
implemented by hand so this file does not share code with the Go
implementation under test.

Usage:
    python3 spec/vectors/creds/gen_reference.py           # (re)write *.json
    python3 spec/vectors/creds/gen_reference.py --check   # verify files are up to date

Output is fully deterministic: all inputs are fixed fake values.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import sys

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
SPEC = "docs/CONTROL_PLANE.md §5.1a"
GENERATOR = "spec/vectors/creds/gen_reference.py"

# ---------------------------------------------------------------------------
# Encoding primitives (§5.1a, field encoding)

U64_MAX_ALLOWED = (1 << 63) - 1  # values must fit int64 (JSON, Kotlin Long)

SIZES = {
    "master_secret": 32,
    "network_id": 32,
    "node_id": 32,
    "user_id": 16,
    "secret": 32,  # cred_secret, pseudo_secret, sub_secret, K_N
    "uid": 16,
    "cred": 32,
}


class SpecError(Exception):
    """Negative outcome; .code is the error code used in vectors."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def lp(b):
    """Length-prefixed byte string: u16be(len) || bytes."""
    if len(b) > 0xFFFF:
        raise SpecError("bad_length")
    return len(b).to_bytes(2, "big") + b


def u64(n):
    if isinstance(n, bool) or not isinstance(n, int) or n < 0 or n > U64_MAX_ALLOWED:
        raise SpecError("bad_integer")
    return n.to_bytes(8, "big")


def label(name):
    return lp(("meshvpn/v1/" + name).encode("ascii"))


def need(kind, b):
    if len(b) != SIZES[kind]:
        raise SpecError("bad_length")


# ---------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869), written out by hand.


def hkdf_extract(salt, ikm):
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def hkdf(ikm, info, length=32, salt=b""):
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def hmac256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# X25519 (RFC 7748), Montgomery ladder over GF(2^255 - 19).

P25519 = 2**255 - 19
A24 = 121665


def clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519(scalar, u_bytes):
    k = int.from_bytes(clamp(scalar), "little")
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % P25519
        aa = a * a % P25519
        b = (x2 - z2) % P25519
        bb = b * b % P25519
        e = (aa - bb) % P25519
        c = (x3 + z3) % P25519
        d = (x3 - z3) % P25519
        da = d * a % P25519
        cb = c * b % P25519
        x3 = (da + cb) ** 2 % P25519
        z3 = x1 * (da - cb) ** 2 % P25519
        x2 = aa * bb % P25519
        z2 = e * (aa + A24 * e) % P25519
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")


BASEPOINT = (9).to_bytes(32, "little")


def self_test():
    # RFC 5869 A.1
    prk = hkdf_extract(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22)
    okm = hkdf_expand(prk, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    ), "HKDF self-test"
    # RFC 7748 §6.1
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    assert x25519(a, BASEPOINT).hex() == (
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    ), "X25519 self-test"
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pub = x25519(b, BASEPOINT)
    assert bob_pub.hex() == (
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    ), "X25519 self-test (bob)"
    assert x25519(a, bob_pub).hex() == (
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    ), "X25519 self-test (shared)"


# ---------------------------------------------------------------------------
# Secret hierarchy (§4.8, §5.1a)


def info_cred_secret(network_id, g):
    return label("cred-secret") + lp(network_id) + u64(g)


def info_pseudo_secret(network_id):
    return label("pseudo-secret") + lp(network_id)


def info_sub_secret(network_id, g):
    return label("sub-secret") + lp(network_id) + u64(g)


def info_node_key(node_id):
    return label("node-key") + lp(node_id)


def cred_secret(master, network_id, g):
    need("master_secret", master)
    need("network_id", network_id)
    return hkdf(master, info_cred_secret(network_id, g))


def pseudo_secret(master, network_id):
    need("master_secret", master)
    need("network_id", network_id)
    return hkdf(master, info_pseudo_secret(network_id))


def sub_secret(master, network_id, g):
    need("master_secret", master)
    need("network_id", network_id)
    return hkdf(master, info_sub_secret(network_id, g))


def node_key(cred_sec, node_id):
    need("secret", cred_sec)
    need("node_id", node_id)
    return hkdf(cred_sec, info_node_key(node_id))


# ---------------------------------------------------------------------------
# uid_N and cred_N (§5.1, §5.1a)


def msg_uid(node_id, user_id):
    return label("uid") + lp(node_id) + lp(user_id)


def uid(pseudo, node_id, user_id):
    need("secret", pseudo)
    need("node_id", node_id)
    need("user_id", user_id)
    return hmac256(pseudo, msg_uid(node_id, user_id))[:16]


def msg_cred(uid_n, d, c, c_d, s):
    return label("cred") + lp(uid_n) + u64(d) + u64(c) + u64(c_d) + u64(s)


def cred(k_n, uid_n, d, c, c_d, s):
    need("secret", k_n)
    need("uid", uid_n)
    return hmac256(k_n, msg_cred(uid_n, d, c, c_d, s))


def engine_user_key(uid_n, d):
    need("uid", uid_n)
    u64(d)
    return "%s:%d" % (uid_n.hex(), d)


# ---------------------------------------------------------------------------
# Protocol mapping (§5.1a)

SS_METHODS = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
PASSWORD_PROTOCOLS = ("trojan", "hysteria2", "naive")
UUID_PROTOCOLS = ("vless", "vmess")


def proto_label(protocol, method=None):
    if protocol in UUID_PROTOCOLS or protocol in PASSWORD_PROTOCOLS or protocol == "awg":
        if method is not None:
            raise SpecError("unknown_method")
        return "proto/" + protocol
    if protocol == "ss2022":
        if method not in SS_METHODS:
            raise SpecError("unknown_method")
        return "proto/ss2022/" + method
    raise SpecError("unknown_protocol")


def proto_key(cred_n, protocol, method=None):
    need("cred", cred_n)
    return hmac256(cred_n, label(proto_label(protocol, method)))


def uuid_v4_string(b16):
    b = bytearray(b16)
    b[6] = (b[6] & 0x0F) | 0x40  # version 4
    b[8] = (b[8] & 0x3F) | 0x80  # RFC 9562 variant (10xx)
    h = bytes(b).hex()
    return "-".join((h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]))


def b64url_nopad(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64std(b):
    return base64.standard_b64encode(b).decode("ascii")


def protocol_outputs(cred_n, protocol, method=None):
    k = proto_key(cred_n, protocol, method)
    out = {"proto_key": k.hex()}
    if protocol in UUID_PROTOCOLS:
        out["uuid"] = uuid_v4_string(k[:16])
    elif protocol in PASSWORD_PROTOCOLS:
        out["password"] = b64url_nopad(k[:24])
    elif protocol == "ss2022":
        out["psk"] = b64std(k[: SS_METHODS[method]])
    elif protocol == "awg":
        priv = clamp(k)
        out["private_key"] = b64std(priv)
        out["public_key"] = b64std(x25519(priv, BASEPOINT))
    return out


# ---------------------------------------------------------------------------
# node_id and server-side keys (§5.1a, ADR-0019)

ED25519_PUB_LEN = 32
TAG_CHARS = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def node_id_from_pubkey(pub):
    """node_id = SHA-256(L("node-id") || lp(initial Ed25519 public key))."""
    if len(pub) != ED25519_PUB_LEN:
        raise SpecError("bad_length")
    return hashlib.sha256(label("node-id") + lp(pub)).digest()


def check_tag(tag):
    if not 1 <= len(tag) <= 64 or any(ch not in TAG_CHARS for ch in tag):
        raise SpecError("bad_tag")


def msg_ss2022_server(method, tag):
    if method not in SS_METHODS:
        raise SpecError("unknown_method")
    check_tag(tag)
    return label("ss2022-server/" + method) + lp(tag)


def ss2022_server_psk(k_n, method, tag):
    """Inbound-wide SS-2022 iPSK: HMAC(K_N[g], msg)[0:n], base64 standard."""
    need("secret", k_n)
    msg = msg_ss2022_server(method, tag)
    return msg, b64std(hmac256(k_n, msg)[: SS_METHODS[method]])


def awg_psk(cred_n):
    """Per-peer AWG preshared key: HMAC(proto_key(awg), L("awg-psk")), base64."""
    return b64std(hmac256(proto_key(cred_n, "awg"), label("awg-psk")))


# ---------------------------------------------------------------------------
# AWG tunnel addresses (§5.1a, ADR-0018: allocation by the author, pinned in the log)

V4_RESERVED = {0x0000, 0x0001, 0xFFFF}
V6_RESERVED = {0, 1}


def addr_hash(family, uid_n, d, c_d, k):
    return hashlib.sha256(
        label("awg-addr/" + family) + lp(uid_n) + u64(d) + u64(c_d) + u64(k)
    ).digest()


def v4_candidate(prefix, uid_n, d, c_d, k):
    host = int.from_bytes(addr_hash("ipv4", uid_n, d, c_d, k)[:2], "big")
    return host, ipaddress.IPv4Address(int(prefix.network_address) | host)


def v6_candidate(prefix, uid_n, d, c_d, k):
    iid = int.from_bytes(addr_hash("ipv6", uid_n, d, c_d, k)[:8], "big")
    return iid, ipaddress.IPv6Address(int(prefix.network_address) | iid)


V4_CAPACITY = 65536 - len(V4_RESERVED)


def pools(v4_prefix, v6_prefix):
    p4 = ipaddress.IPv4Network(v4_prefix)
    p6 = ipaddress.IPv6Network(v6_prefix)
    if p4.prefixlen != 16 or p6.prefixlen != 64:
        raise SpecError("bad_prefix")
    return p4, p6


def check_v4(p4, addr_str):
    """A pinned IPv4 must be inside the pool and not reserved."""
    a = ipaddress.IPv4Address(addr_str)
    if a not in p4 or (int(a) & 0xFFFF) in V4_RESERVED:
        raise SpecError("bad_addr")
    return a


def v6_address(p6, uid_n, d, c_d):
    """IPv6 stays computed: first k whose iid is not reserved; no collision check."""
    k = 0
    while True:
        iid, addr = v6_candidate(p6, uid_n, d, c_d, k)
        if iid not in V6_RESERVED:
            return str(addr), k
        k += 1


def allocate(v4_prefix, v6_prefix, taken, uid_n, d, c_d):
    """Candidate the author pins into AwgLease: first k whose IPv4 is neither
    reserved nor taken in the author's own view (§5.1a, ADR-0018, ADR-0030)."""
    p4, p6 = pools(v4_prefix, v6_prefix)
    need("uid", uid_n)
    u64(d)
    u64(c_d)
    used = {check_v4(p4, t) for t in taken}
    if len(used) >= V4_CAPACITY:
        raise SpecError("pool_exhausted")
    k = 0
    while True:
        host, addr = v4_candidate(p4, uid_n, d, c_d, k)
        if host not in V4_RESERVED and addr not in used:
            break
        k += 1
    v6, k6 = v6_address(p6, uid_n, d, c_d)
    return {"ipv4": str(addr), "ipv4_counter": k, "ipv6": v6, "ipv6_counter": k6}


def resolve(v4_prefix, v6_prefix, ops):
    """Node view of pinned leases. ops: dicts with op_hash, hlc, author (bytes/int),
    uid, d, c_d, ipv4 or tombstone, and optional anchored (bool).
    Per peer (uid, d, c_d): LWW by max (hlc, author, op_hash).
    Per address: the lease whose winning op has min (not anchored, hlc, op_hash, peer) keeps it."""
    p4, p6 = pools(v4_prefix, v6_prefix)
    best = {}
    for op in ops:
        need("uid", op["uid"])
        u64(op["d"])
        u64(op["c_d"])
        u64(op["hlc"])
        if len(op["op_hash"]) != 32 or len(op["author"]) != 32:
            raise SpecError("bad_length")
        if not op.get("tombstone"):
            check_v4(p4, op["ipv4"])
        peer = (op["uid"], op["d"], op["c_d"])
        key = (op["hlc"], op["author"], op["op_hash"])
        if peer not in best or key > best[peer][0]:
            best[peer] = (key, op)
    by_addr = {}
    for peer, (_, op) in best.items():
        if not op.get("tombstone"):
            by_addr.setdefault(op["ipv4"], []).append((not op.get("anchored", False), op["hlc"], op["op_hash"], peer))
    installed, conflicts = [], []
    for addr, holders in by_addr.items():
        holders.sort()
        win = holders[0][3]
        v6, _ = v6_address(p6, *win)
        installed.append({"uid": win[0].hex(), "d": win[1], "c_d": win[2], "ipv4": addr, "ipv6": v6})
        for _, _, _, peer in holders[1:]:
            conflicts.append({"uid": peer[0].hex(), "d": peer[1], "c_d": peer[2], "ipv4": addr,
                              "lost_to": {"uid": win[0].hex(), "d": win[1], "c_d": win[2]}})
    key = lambda e: (bytes.fromhex(e["uid"]), e["d"], e["c_d"])
    return sorted(installed, key=key), sorted(conflicts, key=key)


# ---------------------------------------------------------------------------
# Acceptance window (§5.2, §5.1a, ADR-0030)


def check_window_state(st):
    for k in ("now", "interval", "soft_expiry", "g_rotated_at", "g_grace",
              "c_changed_at", "c_grace", "c_d_changed_at", "c_d_grace", "g", "c", "c_d"):
        u64(st[k])


def accepts(st, g, c, c_d, s):
    """Return (accept, reason). Validates WindowState first, then checks in order:
    secret_gen, cred_gen, slot_gen, slot."""
    check_window_state(st)
    now = st["now"]
    ok_g = g == st["g"] or (
        st["g"] >= 1 and g == st["g"] - 1 and now < st["g_rotated_at"] + st["g_grace"]
    )
    if not ok_g:
        return False, "secret_gen"
    ok_c = c == st["c"] or (
        st["c"] >= 1 and c == st["c"] - 1 and now < st["c_changed_at"] + st["c_grace"]
    )
    if not ok_c:
        return False, "cred_gen"
    ok_cd = c_d == st["c_d"] or (
        st["c_d"] >= 1 and c_d == st["c_d"] - 1 and now < st["c_d_changed_at"] + st["c_d_grace"]
    )
    if not ok_cd:
        return False, "slot_gen"
    interval = st["interval"]
    if interval == 0:
        return (s == 0, "ok" if s == 0 else "slot")
    now_slot = now // interval
    w = max(2, -(-st["soft_expiry"] // interval))
    if max(0, now_slot - w) <= s <= now_slot + 1:
        return True, "ok"
    return False, "slot"


# ---------------------------------------------------------------------------
# Fake inputs (obviously not real secrets)


def seq(start, n):
    return bytes((start + i) & 0xFF for i in range(n))


MASTER = seq(0x00, 32)  # 00..1f
NETWORK_ID = seq(0x20, 32)  # 20..3f
NODE_A = seq(0x40, 32)  # 40..5f
NODE_B = seq(0x60, 32)  # 60..7f
USER_1 = seq(0x80, 16)  # 80..8f
USER_2 = seq(0x90, 16)  # 90..9f


def suite(name, description, cases):
    return {
        "suite": "creds/" + name,
        "version": 1,
        "spec": SPEC,
        "generator": GENERATOR,
        "description": description,
        "cases": cases,
    }


def err_case(name, comment, inp, fn):
    try:
        fn()
    except SpecError as e:
        return {"name": name, "comment": comment, "input": inp, "expect": {"error": e.code}}
    raise AssertionError("expected error in " + name)


def gen_secrets():
    cases = []
    for g in (0, 1, 7):
        cs = cred_secret(MASTER, NETWORK_ID, g)
        cases.append({
            "name": "hierarchy_g%d" % g,
            "input": {"master_secret": MASTER.hex(), "network_id": NETWORK_ID.hex(),
                      "g": g, "node_id": NODE_A.hex()},
            "expect": {
                "cred_secret_info": info_cred_secret(NETWORK_ID, g).hex(),
                "cred_secret": cs.hex(),
                "pseudo_secret_info": info_pseudo_secret(NETWORK_ID).hex(),
                "pseudo_secret": pseudo_secret(MASTER, NETWORK_ID).hex(),
                "sub_secret_info": info_sub_secret(NETWORK_ID, g).hex(),
                "sub_secret": sub_secret(MASTER, NETWORK_ID, g).hex(),
                "node_key_info": info_node_key(NODE_A).hex(),
                "node_key": node_key(cs, NODE_A).hex(),
            },
        })
    cs0 = cred_secret(MASTER, NETWORK_ID, 0)
    cases.append({
        "name": "node_key_other_node",
        "comment": "same cred_secret[0], different node_id -> unrelated K_N",
        "input": {"master_secret": MASTER.hex(), "network_id": NETWORK_ID.hex(),
                  "g": 0, "node_id": NODE_B.hex()},
        "expect": {"cred_secret": cs0.hex(), "node_key_info": info_node_key(NODE_B).hex(),
                   "node_key": node_key(cs0, NODE_B).hex()},
    })
    big = U64_MAX_ALLOWED
    cases.append({
        "name": "cred_secret_max_g",
        "comment": "largest allowed generation 2^63-1",
        "input": {"master_secret": MASTER.hex(), "network_id": NETWORK_ID.hex(), "g": big},
        "expect": {"cred_secret_info": info_cred_secret(NETWORK_ID, big).hex(),
                   "cred_secret": cred_secret(MASTER, NETWORK_ID, big).hex()},
    })
    cases.append(err_case(
        "master_secret_short", "master_secret must be exactly 32 bytes",
        {"master_secret": MASTER[:31].hex(), "network_id": NETWORK_ID.hex(), "g": 0},
        lambda: cred_secret(MASTER[:31], NETWORK_ID, 0)))
    cases.append(err_case(
        "network_id_long", "network_id must be exactly 32 bytes",
        {"master_secret": MASTER.hex(), "network_id": (NETWORK_ID + b"\x40").hex(), "g": 0},
        lambda: cred_secret(MASTER, NETWORK_ID + b"\x40", 0)))
    cases.append(err_case(
        "node_id_short", "node_id must be exactly 32 bytes",
        {"cred_secret": cs0.hex(), "node_id": NODE_A[:16].hex()},
        lambda: node_key(cs0, NODE_A[:16])))
    return suite("secrets", "Secret hierarchy: cred_secret[g], pseudo_secret, sub_secret[g] "
                 "via HKDF-SHA256 from master_secret; K_N[g] via HKDF-SHA256 from "
                 "cred_secret[g]. *_info fields are the exact HKDF info bytes.", cases)


PSEUDO = pseudo_secret(MASTER, NETWORK_ID)
KN_A0 = node_key(cred_secret(MASTER, NETWORK_ID, 0), NODE_A)


def gen_uid():
    cases = []
    for name, node, user in (("node_a_user_1", NODE_A, USER_1),
                             ("node_a_user_2", NODE_A, USER_2),
                             ("node_b_user_1", NODE_B, USER_1)):
        cases.append({
            "name": name,
            "input": {"pseudo_secret": PSEUDO.hex(), "node_id": node.hex(), "user_id": user.hex()},
            "expect": {"msg": msg_uid(node, user).hex(), "uid": uid(PSEUDO, node, user).hex()},
        })
    cases.append(err_case(
        "user_id_long", "user_id must be exactly 16 bytes",
        {"pseudo_secret": PSEUDO.hex(), "node_id": NODE_A.hex(), "user_id": (USER_1 + b"\x00").hex()},
        lambda: uid(PSEUDO, NODE_A, USER_1 + b"\x00")))
    cases.append(err_case(
        "node_id_short", "node_id must be exactly 32 bytes",
        {"pseudo_secret": PSEUDO.hex(), "node_id": NODE_A[:31].hex(), "user_id": USER_1.hex()},
        lambda: uid(PSEUDO, NODE_A[:31], USER_1)))
    return suite("uid", "Pseudonym uid_N = HMAC-SHA256(pseudo_secret, msg)[:16]. "
                 "msg is the exact HMAC input.", cases)


UID_A1 = uid(PSEUDO, NODE_A, USER_1)


def gen_cred():
    cases = []
    for name, d, c, c_d, s, comment in (
        ("c0_s0", 0, 0, 0, 0, "slot 0, event rotation only: timer slot is 0"),
        ("c1_s0", 0, 1, 0, 0, "global user cred_gen c=1 (revokes all devices in one op)"),
        ("c0_timer_slot", 0, 0, 0, 20433, "daily slot for 2025-12-11 (1765411200 // 86400)"),
        ("c_max", U64_MAX_ALLOWED, U64_MAX_ALLOWED, U64_MAX_ALLOWED, U64_MAX_ALLOWED,
         "largest allowed u64 integers (2^63-1)"),
        ("d1_c0_cd0_s0", 1, 0, 0, 0, "device slot 1 produces an unrelated cred from slot 0"),
        ("d0_c0_cd1_s0", 0, 0, 1, 0, "per-slot rotation counter c_d=1 rotates only slot 0"),
        ("d5_c2_cd3_timer_slot", 5, 2, 3, 20433, "non-zero d, c, c_d and timer slot s"),
    ):
        msg = msg_cred(UID_A1, d, c, c_d, s)
        assert len(msg) == 67
        cases.append({
            "name": name, "comment": comment,
            "input": {"node_key": KN_A0.hex(), "uid": UID_A1.hex(), "d": d, "c": c, "c_d": c_d, "s": s},
            "expect": {"msg": msg.hex(), "cred": cred(KN_A0, UID_A1, d, c, c_d, s).hex(),
                       "email": engine_user_key(UID_A1, d)},
        })
    cases.append(err_case(
        "uid_short", "uid must be exactly 16 bytes",
        {"node_key": KN_A0.hex(), "uid": UID_A1[:15].hex(), "d": 0, "c": 0, "c_d": 0, "s": 0},
        lambda: cred(KN_A0, UID_A1[:15], 0, 0, 0, 0)))
    cases.append(err_case(
        "d_overflow", "slot index d > 2^63-1 is rejected",
        {"node_key": KN_A0.hex(), "uid": UID_A1.hex(), "d": U64_MAX_ALLOWED + 1, "c": 0, "c_d": 0, "s": 0},
        lambda: cred(KN_A0, UID_A1, U64_MAX_ALLOWED + 1, 0, 0, 0)))
    cases.append(err_case(
        "cd_overflow", "slot rotation counter c_d > 2^63-1 is rejected",
        {"node_key": KN_A0.hex(), "uid": UID_A1.hex(), "d": 0, "c": 0, "c_d": U64_MAX_ALLOWED + 1, "s": 0},
        lambda: cred(KN_A0, UID_A1, 0, 0, U64_MAX_ALLOWED + 1, 0)))
    return suite("cred", "cred_N(u, d, g, c, c_d, s) = HMAC-SHA256(K_N[g], msg), full 32 bytes "
                 "(CONTROL_PLANE §5.1a, ADR-0030). msg = L(cred)||lp(uid_N)||u64(d)||u64(c)||"
                 "u64(c_d)||u64(s) (67 bytes). email is <uid_N hex>:<d decimal>.", cases)


CRED_A1 = cred(KN_A0, UID_A1, 0, 0, 0, 0)


def gen_protocols():
    cases = []
    combos = [(p, None) for p in UUID_PROTOCOLS + PASSWORD_PROTOCOLS]
    combos += [("ss2022", m) for m in SS_METHODS]
    combos += [("awg", None)]
    for p, m in combos:
        inp = {"cred": CRED_A1.hex(), "protocol": p}
        if m:
            inp["method"] = m
        exp = {"label": "meshvpn/v1/" + proto_label(p, m)}
        exp.update(protocol_outputs(CRED_A1, p, m))
        cases.append({"name": p if not m else "ss2022_" + m.split("-", 2)[2].replace("-", "_"),
                      "input": inp, "expect": exp})
    # A cred whose subkey needs clamping in both bytes is the common case;
    # also pin a fixed all-ones proto_key path through clamp for clarity.
    ones = b"\xff" * 32
    cases.append({
        "name": "awg_clamp_all_ones",
        "comment": "clamping and public key from a fixed 32-byte value (not derived)",
        "input": {"raw_private": ones.hex()},
        "expect": {"private_key": b64std(clamp(ones)),
                   "public_key": b64std(x25519(clamp(ones), BASEPOINT))},
    })
    cases.append(err_case("unknown_protocol", None,
                          {"cred": CRED_A1.hex(), "protocol": "wireguard"},
                          lambda: protocol_outputs(CRED_A1, "wireguard")))
    cases.append(err_case("ss2022_unknown_method", None,
                          {"cred": CRED_A1.hex(), "protocol": "ss2022", "method": "aes-256-gcm"},
                          lambda: protocol_outputs(CRED_A1, "ss2022", "aes-256-gcm")))
    for c in cases:
        if c.get("comment") is None:
            c.pop("comment", None)
    return suite("protocols", "Per-protocol subkey proto_key = HMAC-SHA256(cred, lp(label)) and "
                 "its encoding: UUIDv4 string, base64url password, base64 SS-2022 PSK, "
                 "clamped X25519 private key and public key (base64).", cases)


def gen_chain():
    cases = []
    for name, g, node, user, d, c, c_d, s, protos in (
        ("node_a_user_1_g0", 0, NODE_A, USER_1, 0, 0, 0, 0,
         [("vless", None), ("trojan", None), ("ss2022", "2022-blake3-aes-256-gcm"), ("awg", None)]),
        ("node_b_user_2_g1_timer", 1, NODE_B, USER_2, 0, 3, 0, 20433,
         [("vless", None), ("hysteria2", None), ("ss2022", "2022-blake3-aes-128-gcm")]),
        ("node_a_user_1_slot1_rotated", 0, NODE_A, USER_1, 1, 0, 2, 0,
         [("vless", None), ("hysteria2", None), ("ss2022", "2022-blake3-aes-256-gcm"), ("awg", None)]),
    ):
        cs = cred_secret(MASTER, NETWORK_ID, g)
        kn = node_key(cs, node)
        u = uid(PSEUDO, node, user)
        cr = cred(kn, u, d, c, c_d, s)
        outs = {}
        for p, m in protos:
            key = p if not m else p + "/" + m
            o = protocol_outputs(cr, p, m)
            o.pop("proto_key")
            outs[key] = o
        cases.append({
            "name": name,
            "input": {"master_secret": MASTER.hex(), "network_id": NETWORK_ID.hex(), "g": g,
                      "node_id": node.hex(), "user_id": user.hex(), "d": d, "c": c, "c_d": c_d, "s": s,
                      "protocols": [p if not m else p + "/" + m for p, m in protos]},
            "expect": {"node_key": kn.hex(), "uid": u.hex(), "email": engine_user_key(u, d),
                       "cred": cr.hex(), "protocols": outs},
        })
    return suite("chain", "End-to-end: master_secret -> K_N[g], uid_N -> cred_N(u, d, g, c, c_d, s) -> "
                 "protocol credentials and engine email (what an authority computes for a device).", cases)


# Public keys from RFC 8032 §7.1 TEST 1 and TEST 2 (published test values).
RFC8032_PUB_1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC8032_PUB_2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")


def gen_node():
    cases = []
    for name, pub in (("node_id_rfc8032_test1", RFC8032_PUB_1),
                      ("node_id_rfc8032_test2", RFC8032_PUB_2)):
        cases.append({
            "name": name,
            "input": {"ed25519_public_key": pub.hex()},
            "expect": {"msg": (label("node-id") + lp(pub)).hex(),
                       "node_id": node_id_from_pubkey(pub).hex()},
        })
    cases.append(err_case("node_id_key_short", "the enrollment key must be exactly 32 bytes",
                          {"ed25519_public_key": RFC8032_PUB_1[:31].hex()},
                          lambda: node_id_from_pubkey(RFC8032_PUB_1[:31])))
    # End-to-end: enrollment key -> node_id -> K_N[g] -> uid_N, inbound iPSK.
    nid = node_id_from_pubkey(RFC8032_PUB_1)
    for g in (0, 1):
        kn = node_key(cred_secret(MASTER, NETWORK_ID, g), nid)
        msg, psk = ss2022_server_psk(kn, "2022-blake3-aes-256-gcm", b"ss-main")
        cases.append({
            "name": "node_id_chain_g%d" % g,
            "comment": "node_id feeds K_N[g] and uid_N; the inbound iPSK changes with g",
            "input": {"master_secret": MASTER.hex(), "network_id": NETWORK_ID.hex(), "g": g,
                      "ed25519_public_key": RFC8032_PUB_1.hex(), "user_id": USER_1.hex(),
                      "method": "2022-blake3-aes-256-gcm", "inbound_tag": "ss-main"},
            "expect": {"node_id": nid.hex(), "node_key": kn.hex(),
                       "uid": uid(PSEUDO, nid, USER_1).hex(), "server_psk": psk},
        })
    for method in SS_METHODS:
        for tag in (b"ss-main", b"ss-2"):
            msg, psk = ss2022_server_psk(KN_A0, method, tag)
            cases.append({
                "name": "ss2022_server_%s_%s" % (method.split("-", 2)[2].replace("-", "_"),
                                                 tag.decode().replace("-", "_")),
                "input": {"node_key": KN_A0.hex(), "method": method, "inbound_tag": tag.decode()},
                "expect": {"msg": msg.hex(), "server_psk": psk},
            })
    for name, tag, comment in (("ss2022_server_tag_empty", b"", "tag must be 1..64 bytes"),
                               ("ss2022_server_tag_long", b"a" * 65, "tag must be 1..64 bytes"),
                               ("ss2022_server_tag_space", b"ss main",
                                "tag alphabet is [A-Za-z0-9._-]")):
        cases.append(err_case(name, comment,
                              {"node_key": KN_A0.hex(), "method": "2022-blake3-aes-128-gcm",
                               "inbound_tag": tag.decode()},
                              lambda tag=tag: ss2022_server_psk(KN_A0, "2022-blake3-aes-128-gcm",
                                                                tag)))
    cases.append(err_case("ss2022_server_unknown_method", None,
                          {"node_key": KN_A0.hex(), "method": "aes-256-gcm",
                           "inbound_tag": "ss-main"},
                          lambda: ss2022_server_psk(KN_A0, "aes-256-gcm", b"ss-main")))
    for name, d, c, c_d in (("awg_psk_c0", 0, 0, 0), ("awg_psk_c1", 0, 1, 0),
                            ("awg_psk_slot1_cd1", 1, 0, 1)):
        cr = cred(KN_A0, UID_A1, d, c, c_d, 0)
        cases.append({
            "name": name,
            "comment": "per-peer preshared key from the unclamped proto/awg subkey",
            "input": {"cred": cr.hex()},
            "expect": {"awg_proto_key": proto_key(cr, "awg").hex(),
                       "msg": label("awg-psk").hex(), "preshared_key": awg_psk(cr)},
        })
    for c in cases:
        if c.get("comment") is None:
            c.pop("comment", None)
    return suite("node", "node_id = SHA-256(L(node-id) || lp(initial Ed25519 public key)); "
                 "SS-2022 inbound iPSK = HMAC-SHA256(K_N[g], L(ss2022-server/<method>) || "
                 "lp(inbound_tag))[0:n] base64; AWG preshared key = HMAC-SHA256(proto_key(awg), "
                 "L(awg-psk)) base64 (ADR-0019). msg is the exact hash/HMAC input.", cases)


def fake_uid(i):
    return bytes([0xA0, 0xA1]) + i.to_bytes(14, "big")


V4P = "10.77.0.0/16"
V6P = "fd6d:6573:6876::/64"


def find_collisions():
    """Search fake uids (d=0, c_d=0) for: a k=0 IPv4 collision, a reserved host, a cascade,
    and two colliding slots of UID_A1."""
    p4 = ipaddress.IPv4Network(V4P)
    by_host, pair, reserved, cascade = {}, None, None, None
    for i in range(200000):
        u = fake_uid(i)
        h, _ = v4_candidate(p4, u, 0, 0, 0)
        if reserved is None and h in V4_RESERVED:
            reserved = u
        if pair is None and h in by_host:
            pair = (by_host[h], u)
        by_host.setdefault(h, u)
        if pair and reserved:
            break
    # cascade: A < B collide at k=0; B's k=1 host equals C's k=0 host, C > B.
    hosts0 = {}
    for i in range(40000):
        u = fake_uid(i)
        hosts0.setdefault(v4_candidate(p4, u, 0, 0, 0)[0], []).append(u)
    for h, us in sorted(hosts0.items()):
        if len(us) < 2 or h in V4_RESERVED:
            continue
        a, b = sorted(us)[:2]
        h1 = v4_candidate(p4, b, 0, 0, 1)[0]
        for cand in hosts0.get(h1, []):
            if cand > b and len(hosts0[h1]) == 1:
                cascade = (a, b, cand)
                break
        if cascade:
            break
    # same-user slot collision: two slots d1 < d2 of UID_A1 (c_d=0) colliding at k=0.
    slot_hosts, slot_pair = {}, None
    for d in range(20000):
        h, _ = v4_candidate(p4, UID_A1, d, 0, 0)
        if h in V4_RESERVED:
            continue
        if h in slot_hosts:
            slot_pair = (slot_hosts[h], d)
            break
        slot_hosts[h] = d
    return pair, reserved, cascade, slot_pair


def gen_awg_address():
    pair, reserved, cascade, slot_pair = find_collisions()
    assert pair and reserved and cascade and slot_pair
    lo, hi = sorted(pair)
    a, b, c3 = cascade
    d1, d2 = slot_pair

    def held(*peers):  # addresses already pinned, in allocation order
        taken = []
        for u, d, cd in peers:
            taken.append(allocate(V4P, V6P, taken, u, d, cd)["ipv4"])
        return taken

    sets = [
        ("single_peer", "empty pool: k = 0", [], (UID_A1, 0, 0)),
        ("grace_new_peer", "c_d+1 for the same (uid, d) while c_d still holds its address",
         held((UID_A1, 0, 0)), (UID_A1, 0, 1)),
        ("second_slot_same_user", "slot d=1 of the same uid while d=0 holds its address",
         held((UID_A1, 0, 0)), (UID_A1, 1, 0)),
        ("slot_collision_same_user", "two slots of the same uid collide at k=0; second takes k=1",
         held((UID_A1, d1, 0)), (UID_A1, d2, 0)),
        ("collision_late_smaller_uid", "both uids hash to the same IPv4 at k=0; the larger uid "
         "came first and keeps it, the smaller one takes the next free k (the pre-ADR-0018 "
         "rule displaced the earlier peer)", held((hi, 0, 0)), (lo, 0, 0)),
        ("collision_late_larger_uid", "same pair, the smaller uid came first",
         held((lo, 0, 0)), (hi, 0, 0)),
        ("reserved_host_v4", "k=0 lands on a reserved host (.0.0, .0.1 or .255.255), retry",
         [], (reserved, 0, 0)),
        ("no_cascade", "A and C hold their k=0 addresses; B's k=0 is A's and k=1 is C's, so B "
         "takes k=2; nobody else moves (the old rule cascaded C)",
         held((a, 0, 0), (c3, 0, 0)), (b, 0, 0)),
    ]
    cases = []
    for name, comment, taken, (u, d, cd) in sets:
        cases.append({
            "name": name, "comment": comment,
            "input": {"ipv4_prefix": V4P, "ipv6_prefix": V6P, "taken_ipv4": taken,
                      "peer": {"uid": u.hex(), "d": d, "c_d": cd}},
            "expect": allocate(V4P, V6P, taken, u, d, cd),
        })
    peer = {"uid": UID_A1.hex(), "d": 0, "c_d": 0}
    cases.append(err_case("ipv4_prefix_not_16", None,
                          {"ipv4_prefix": "10.77.0.0/24", "ipv6_prefix": V6P, "taken_ipv4": [],
                           "peer": peer},
                          lambda: allocate("10.77.0.0/24", V6P, [], UID_A1, 0, 0)))
    cases.append(err_case("taken_outside_pool", "taken addresses must lie in the pool",
                          {"ipv4_prefix": V4P, "ipv6_prefix": V6P, "taken_ipv4": ["10.78.0.5"],
                           "peer": peer},
                          lambda: allocate(V4P, V6P, ["10.78.0.5"], UID_A1, 0, 0)))
    cases.append(err_case("slot_overflow", "slot index d > 2^63-1 is rejected",
                          {"ipv4_prefix": V4P, "ipv6_prefix": V6P, "taken_ipv4": [],
                           "peer": {"uid": UID_A1.hex(), "d": U64_MAX_ALLOWED + 1, "c_d": 0}},
                          lambda: allocate(V4P, V6P, [], UID_A1, U64_MAX_ALLOWED + 1, 0)))
    for c in cases:
        if c.get("comment") is None:
            c.pop("comment", None)
    return suite("awg_address", "AWG address allocation by the author of a grant (ADR-0018, ADR-0030): "
                 "candidate k from SHA-256(lp(label)||lp(uid)||u64(d)||u64(c_d)||u64(k)); IPv4 takes "
                 "the first k that is neither reserved nor in taken_ipv4 (the author's own view), "
                 "and is then pinned in the log as AwgLease. IPv6 stays computed: first k with "
                 "a non-reserved iid, no collision check.", cases)


AUTHOR_1 = seq(0xC0, 32)
AUTHOR_2 = seq(0xE0, 32)
HLC0 = 1765411200000 << 16  # 2025-12-11T00:00:00Z, counter 0


def fake_op_hash(i):
    return hashlib.sha256(b"meshvpn-test/fake-op/" + str(i).encode()).digest()


def lease(i, hlc, author, uid_n, d, c_d, ipv4=None, anchored=None, op_hash=None):
    op = {"op_hash": fake_op_hash(i) if op_hash is None else op_hash,
          "hlc": hlc, "author": author, "uid": uid_n, "d": d, "c_d": c_d}
    if ipv4 is None:
        op["tombstone"] = True
    else:
        op["ipv4"] = ipv4
    if anchored is not None:
        op["anchored"] = anchored
    return op


def op_json(op):
    out = {"op_hash": op["op_hash"].hex(), "hlc": op["hlc"], "author": op["author"].hex(),
           "uid": op["uid"].hex(), "d": op["d"], "c_d": op["c_d"]}
    if op.get("tombstone"):
        out["tombstone"] = True
    else:
        out["ipv4"] = op["ipv4"]
    if "anchored" in op:
        out["anchored"] = op["anchored"]
    return out


def gen_awg_pinned():
    pair, reserved, cascade, _ = find_collisions()
    lo, hi = sorted(pair)
    a, b, c3 = cascade
    order = [(hi, 0, 0), (lo, 0, 0), (c3, 0, 0), (a, 0, 0), (b, 0, 0),
             (UID_A1, 0, 0), (UID_A1, 0, 1), (UID_A1, 1, 0)]
    base, taken = [], []
    for i, (u, d, cd) in enumerate(order):
        ip = allocate(V4P, V6P, taken, u, d, cd)["ipv4"]
        taken.append(ip)
        base.append(lease(i, HLC0 + (i << 16), AUTHOR_1, u, d, cd, ip))
    cases = []

    def add(name, comment, ops):
        inst, conf = resolve(V4P, V6P, ops)
        cases.append({
            "name": name, "comment": comment,
            "input": {"ipv4_prefix": V4P, "ipv6_prefix": V6P, "ops": [op_json(o) for o in ops]},
            "expect": {"installed": inst, "conflicts": conf},
        })
        return inst, conf

    base_inst, _ = add("base", "eight peers pinned one after another by one author, including "
                       "pairs that collide at k=0, the old cascade triple, and two slots of UID_A1", base)
    later = HLC0 + (100 << 16)
    for i, (u, d, cd) in enumerate(order):
        ops = base + [lease(100 + i, later, AUTHOR_1, u, d, cd)]
        inst, conf = add("remove_peer_%d" % i, "tombstone peer %d: every other peer keeps its "
                         "address (no recomputation)" % i, ops)
        assert not conf
        assert inst == [e for e in base_inst if (e["uid"], e["d"], e["c_d"]) != (u.hex(), d, cd)]
    x, y = fake_uid(900001), fake_uid(900002)
    free = allocate(V4P, V6P, taken, x, 0, 0)["ipv4"]
    t1 = HLC0 + (200 << 16)
    conflict = base + [lease(201, t1, AUTHOR_1, x, 0, 0, free),
                       lease(202, t1 + 5, AUTHOR_2, y, 0, 0, free)]
    add("concurrent_conflict", "two authorities pin the same free address to different peers "
        "concurrently: the smaller HLC keeps it, the other peer is not installed (alarm)",
        conflict)
    add("same_user_two_slots_conflict", "two slots of the same uid concurrently pinned to one IPv4: "
        "the smaller HLC keeps it and the other slot enters conflicts",
        base + [lease(211, t1, AUTHOR_1, x, 0, 0, free),
                lease(212, t1 + 5, AUTHOR_2, x, 1, 0, free)])
    tie = base + [lease(301, t1, AUTHOR_1, x, 0, 0, free), lease(302, t1, AUTHOR_2, y, 0, 0, free)]
    winner = x if fake_op_hash(301) < fake_op_hash(302) else y
    _, conf = add("equal_hlc_tiebreak_by_hash", "same HLC: the smaller op hash keeps the "
                  "address; the author does not take part in this rule", tie)
    assert conf[0]["lost_to"]["uid"] == winner.hex()
    readdr = allocate(V4P, V6P, taken + [free], y, 0, 0)["ipv4"]
    _, conf = add("readdress_loser", "conflict resolved only by a new op that pins another "
                  "address for the loser", conflict + [lease(203, t1 + (10 << 16), AUTHOR_2, y,
                                                             0, 0, readdr)])
    assert not conf
    move = allocate(V4P, V6P, taken + [free], x, 0, 1)["ipv4"]
    _, conf = add("winner_moves_away", "the winner is re-pinned elsewhere by a later op: the "
                  "address is free again and the waiting loser is installed on it",
                  conflict + [lease(204, t1 + (10 << 16), AUTHOR_1, x, 0, 0, move)])
    assert not conf
    add("same_peer_lww", "two leases for one peer: per-peer LWW, larger (HLC, author, op hash) "
        "wins; the losing address is not occupied",
        base + [lease(401, t1, AUTHOR_1, x, 0, 0, free), lease(402, t1 + 1, AUTHOR_1, x, 0, 0, move)])
    add("same_peer_equal_hlc_author", "same peer, same HLC: the larger author wins (§4.5 order)",
        base + [lease(501, t1, AUTHOR_2, x, 0, 0, free), lease(502, t1, AUTHOR_1, x, 0, 0, move)])
    # HLC lower bound (spec/oplog/README.md §5.1) and peer tie-break (spec/creds/README.md §3).
    _, conf = add("lower_bound_anchored_beats_low_hlc",
                  "unanchored lease with artificially low HLC loses to anchored lease with higher HLC",
                  base + [lease(701, 1, AUTHOR_1, x, 0, 0, free, anchored=False),
                          lease(702, t1, AUTHOR_2, y, 0, 0, free, anchored=True)])
    assert conf[0]["uid"] == x.hex() and conf[0]["lost_to"]["uid"] == y.hex()
    _, conf = add("lower_bound_both_anchored_smaller_hlc_wins",
                  "when both colliding leases are anchored, smaller HLC still wins",
                  base + [lease(703, t1, AUTHOR_1, x, 0, 0, free, anchored=True),
                          lease(704, t1 + 5, AUTHOR_2, y, 0, 0, free, anchored=True)])
    assert conf[0]["uid"] == y.hex() and conf[0]["lost_to"]["uid"] == x.hex()
    _, conf = add("lower_bound_same_peer_lww_unanchored_to_anchored",
                  "per-peer LWW advances x from unanchored free to anchored move; y keeps free",
                  base + [lease(705, t1, AUTHOR_1, x, 0, 0, free, anchored=False),
                          lease(706, t1 + 5, AUTHOR_2, y, 0, 0, free, anchored=True),
                          lease(707, t1 + 10, AUTHOR_1, x, 0, 0, move, anchored=True)])
    assert not conf
    _, conf = add("lower_bound_same_peer_lww_not_overridden_by_anchored",
                  "per-peer LWW uses (HLC, author, op_hash) without anchored: x's later unanchored "
                  "lease on move replaces x's earlier anchored lease on free, then loses the conflict "
                  "on move to y's anchored lease",
                  base + [lease(708, t1, AUTHOR_1, x, 0, 0, free, anchored=True),
                          lease(709, t1 + 5, AUTHOR_2, y, 0, 0, move, anchored=True),
                          lease(710, t1 + 10, AUTHOR_1, x, 0, 0, move, anchored=False)])
    assert conf[0]["uid"] == x.hex() and conf[0]["lost_to"]["uid"] == y.hex()
    _, conf = add("lower_bound_tombstone_removes_anchored",
                  "anchored Put tombstoned by a later op frees the IPv4 for a remaining unanchored Put",
                  base + [lease(711, t1, AUTHOR_1, x, 0, 0, free, anchored=True),
                          lease(712, t1 + 10, AUTHOR_1, x, 0, 0, ipv4=None),
                          lease(713, t1 + 20, AUTHOR_2, y, 0, 0, free, anchored=False)])
    assert not conf
    shared_hash = fake_op_hash(800)
    lo_xy, hi_xy = sorted([x, y])
    _, conf = add("equal_hlc_hash_tiebreak_by_peer",
                  "synthetic tie on (anchored, HLC, op_hash): smaller peer (uid, d, c_d) keeps the IPv4",
                  base + [lease(801, t1, AUTHOR_2, hi_xy, 0, 0, free, op_hash=shared_hash),
                          lease(802, t1, AUTHOR_1, lo_xy, 0, 0, free, op_hash=shared_hash)])
    assert conf[0]["uid"] == hi_xy.hex() and conf[0]["lost_to"]["uid"] == lo_xy.hex()
    _, conf = add("equal_hlc_hash_tiebreak_by_slot",
                  "with uid and preceding keys tied, smaller slot d keeps the IPv4",
                  base + [lease(803, t1, AUTHOR_2, x, 9, 2, free, op_hash=fake_op_hash(803)),
                          lease(804, t1, AUTHOR_1, x, 2, 2, free, op_hash=fake_op_hash(803))])
    assert conf[0]["d"] == 9 and conf[0]["lost_to"]["d"] == 2
    _, conf = add("equal_hlc_hash_tiebreak_by_slot_gen",
                  "with uid, slot and preceding keys tied, smaller slot generation keeps the IPv4",
                  base + [lease(805, t1, AUTHOR_2, x, 2, 9, free, op_hash=fake_op_hash(805)),
                          lease(806, t1, AUTHOR_1, x, 2, 2, free, op_hash=fake_op_hash(805))])
    assert conf[0]["c_d"] == 9 and conf[0]["lost_to"]["c_d"] == 2
    host1 = str(ipaddress.IPv4Network(V4P).network_address + 1)
    bad = [lease(601, t1, AUTHOR_1, x, 0, 0, host1)]
    cases.append(err_case("lease_reserved_addr", "awg_addr .0.1 is the node itself",
                          {"ipv4_prefix": V4P, "ipv6_prefix": V6P, "ops": [op_json(bad[0])]},
                          lambda: resolve(V4P, V6P, bad)))
    out = [lease(602, t1, AUTHOR_1, x, 0, 0, "10.78.0.5")]
    cases.append(err_case("lease_outside_pool", None,
                          {"ipv4_prefix": V4P, "ipv6_prefix": V6P, "ops": [op_json(out[0])]},
                          lambda: resolve(V4P, V6P, out)))
    for c in cases:
        if c.get("comment") is None:
            c.pop("comment", None)
    return suite("awg_pinned", "Node view of AWG addresses pinned in the log (ADR-0018, ADR-0030). Each "
                 "op pins ipv4 for one peer (uid, d, c_d) on this node, or tombstones the "
                 "lease. Per peer: LWW, larger (hlc, author, op_hash) wins. Per address: the "
                 "peer whose winning op has the smaller (not anchored, hlc, op_hash, peer) is installed, "
                 "so an anchored Put (HLC lower bound satisfied, spec/oplog §5.1) beats any unanchored "
                 "Put regardless of HLC; the others are listed in conflicts. hlc is the 64-bit HLC "
                 "(48-bit ms << 16 | counter); op_hash and author are fake 32-byte values. IPv6 is "
                 "computed. Sorted by (uid bytes, d, c_d).", cases)


DAY = 86400
HOUR = 3600


def gen_window():
    base = {"interval": 0, "soft_expiry": 72 * HOUR, "g": 1, "g_rotated_at": 0, "g_grace": 0,
            "c": 2, "c_changed_at": 0, "c_grace": 0,
            "c_d": 3, "c_d_changed_at": 0, "c_d_grace": 0}
    t0 = 1765411200  # 2025-12-11T00:00:00Z, slot 20433 for daily interval
    rows = []

    def add(name, comment, over, tuples):
        st = dict(base, **over)
        for tg, tc, tcd, ts in tuples:
            acc, reason = accepts(st, tg, tc, tcd, ts)
            rows.append({
                "name": "%s__g%d_c%d_cd%d_s%d" % (name, tg, tc, tcd, ts),
                "comment": comment,
                "input": {"state": st, "tuple": {"g": tg, "c": tc, "c_d": tcd, "s": ts}},
                "expect": {"accept": acc, "reason": reason},
            })

    ev = {"now": t0}
    add("event", "no timer: only s=0; current g, c and c_d", ev,
        [(1, 2, 3, 0), (1, 2, 3, 1), (0, 2, 3, 0), (2, 2, 3, 0),
         (1, 1, 3, 0), (1, 3, 3, 0), (1, 2, 2, 0), (1, 2, 4, 0)])
    cg = {"now": t0, "c_changed_at": t0 - 24 * HOUR + 1, "c_grace": 24 * HOUR}
    add("c_grace_open", "c-1 accepted while now < c_changed_at + c_grace", cg,
        [(1, 1, 3, 0), (1, 0, 3, 0)])
    cg2 = {"now": t0, "c_changed_at": t0 - 24 * HOUR, "c_grace": 24 * HOUR}
    add("c_grace_end", "upper bound is exclusive: now == c_changed_at + c_grace rejects c-1",
        cg2, [(1, 1, 3, 0), (1, 2, 3, 0)])
    add("c_grace_zero", "grace 0 (leak): c-1 rejected immediately",
        {"now": t0, "c_changed_at": t0, "c_grace": 0}, [(1, 1, 3, 0)])
    cdg = {"now": t0, "c_d_changed_at": t0 - 24 * HOUR + 1, "c_d_grace": 24 * HOUR}
    add("cd_grace_open", "c_d-1 accepted while now < c_d_changed_at + c_d_grace", cdg,
        [(1, 2, 2, 0), (1, 2, 1, 0)])
    cdg2 = {"now": t0, "c_d_changed_at": t0 - 24 * HOUR, "c_d_grace": 24 * HOUR}
    add("cd_grace_end", "exclusive upper bound for c_d-1", cdg2,
        [(1, 2, 2, 0), (1, 2, 3, 0)])
    add("cd_grace_zero", "c_d_grace 0 (slot revoke/leak): c_d-1 rejected immediately",
        {"now": t0, "c_d_changed_at": t0, "c_d_grace": 0}, [(1, 2, 2, 0)])
    gg = {"now": t0, "g_rotated_at": t0 - HOUR, "g_grace": HOUR + 1}
    add("g_grace_open", "g-1 accepted during grace, g-2 never", gg, [(0, 2, 3, 0)])
    add("g_grace_end", "exclusive upper bound for g-1",
        {"now": t0, "g_rotated_at": t0 - HOUR, "g_grace": HOUR}, [(0, 2, 3, 0)])
    add("triple_grace_overlap", "g-1, c-1 and c_d-1 together while all three graces are open",
        {"now": t0, "g_rotated_at": t0 - HOUR, "g_grace": DAY,
         "c_changed_at": t0 - HOUR, "c_grace": DAY,
         "c_d_changed_at": t0 - HOUR, "c_d_grace": DAY},
        [(0, 1, 2, 0), (0, 1, 1, 0)])
    # timer: daily, soft_expiry 72h -> W = 3; now_slot 20433 + 12h
    tm = {"now": t0 + 12 * HOUR, "interval": DAY}
    add("timer_daily_72h", "W = max(2, ceil(72h/24h)) = 3; accept [now_slot-3, now_slot+1]",
        tm, [(1, 2, 3, 20429), (1, 2, 3, 20430), (1, 2, 3, 20433),
             (1, 2, 3, 20434), (1, 2, 3, 20435), (1, 2, 3, 0)])
    add("timer_slot_edge", "now exactly at slot start: now_slot = now // interval",
        {"now": t0, "interval": DAY}, [(1, 2, 3, 20430), (1, 2, 3, 20434), (1, 2, 3, 20429)])
    add("timer_w_min_2", "soft_expiry smaller than interval: W = 2",
        {"now": t0, "interval": DAY, "soft_expiry": HOUR}, [(1, 2, 3, 20431), (1, 2, 3, 20430)])
    add("timer_w_ceil", "soft_expiry 73h, interval 24h: W = ceil(73/24) = 4",
        {"now": t0, "interval": DAY, "soft_expiry": 73 * HOUR}, [(1, 2, 3, 20429), (1, 2, 3, 20428)])
    add("timer_early_epoch", "lower bound clamps at slot 0",
        {"now": DAY + 5, "interval": DAY}, [(1, 2, 3, 0), (1, 2, 3, 2), (1, 2, 3, 3)])
    add("order_secret_first", "several mismatches: reason reports the first check (g, c, c_d, s)",
        {"now": t0, "interval": DAY}, [(5, 7, 9, 1)])
    add("order_cred_before_slot_gen", "c, c_d and s all wrong", {"now": t0, "interval": DAY},
        [(1, 7, 9, 1)])
    add("order_slot_gen_before_slot", "c_d and s both wrong", {"now": t0, "interval": DAY},
        [(1, 2, 9, 1)])
    rows.append(err_case("now_negative", "negative now is rejected before tuple checks",
                         {"state": dict(base, now=-1), "tuple": {"g": 1, "c": 2, "c_d": 3, "s": 0}},
                         lambda: accepts(dict(base, now=-1), 1, 2, 3, 0)))
    rows.append(err_case("interval_negative", "negative interval is rejected",
                         {"state": dict(base, now=t0, interval=-1),
                          "tuple": {"g": 1, "c": 2, "c_d": 3, "s": 0}},
                         lambda: accepts(dict(base, now=t0, interval=-1), 1, 2, 3, 0)))
    rows.append(err_case("g_overflow", "generation > 2^63-1 is rejected",
                         {"state": dict(base, now=t0, g=U64_MAX_ALLOWED + 1),
                          "tuple": {"g": U64_MAX_ALLOWED + 1, "c": 2, "c_d": 3, "s": 0}},
                         lambda: accepts(dict(base, now=t0, g=U64_MAX_ALLOWED + 1),
                                         U64_MAX_ALLOWED + 1, 2, 3, 0)))
    return suite("window", "Acceptance of a (g, c, c_d, s) tuple by a node for one device slot "
                 "(CONTROL_PLANE §5.1a, ADR-0030). Times and intervals are Unix seconds. reason "
                 "is one of ok, secret_gen, cred_gen, slot_gen, slot (first failing check in "
                 "that order).", rows)


WINDOW_PROTOCOLS = UUID_PROTOCOLS + PASSWORD_PROTOCOLS + ("ss2022", "awg")


def installed_set(st, protocol):
    """Sorted (g, c, c_d, s) tuples a node installs for one device slot and protocol, and the
    next moment the set changes without new ops (None if never)."""
    if protocol not in WINDOW_PROTOCOLS:
        raise SpecError("unknown_protocol")
    check_window_state(st)
    now = st["now"]
    changes = []
    # AWG: the tunnel address depends only on (uid_N, d, c_d), so
    # peers of g-1 or c-1 would collide with the current peer on one address. For awg only the
    # current g and c are installed; only c_d_grace gives a second peer (with its own lease).
    awg = protocol == "awg"
    gens = [st["g"]]
    if not awg and st["g"] >= 1 and now < st["g_rotated_at"] + st["g_grace"]:
        gens.append(st["g"] - 1)
        changes.append(st["g_rotated_at"] + st["g_grace"])
    creds = [st["c"]]
    if not awg and st["c"] >= 1 and now < st["c_changed_at"] + st["c_grace"]:
        creds.append(st["c"] - 1)
        changes.append(st["c_changed_at"] + st["c_grace"])
    slot_gens = [st["c_d"]]
    if st["c_d"] >= 1 and now < st["c_d_changed_at"] + st["c_d_grace"]:
        slot_gens.append(st["c_d"] - 1)
        changes.append(st["c_d_changed_at"] + st["c_d_grace"])
    interval = st["interval"]
    if interval == 0 or protocol == "awg":
        slots = [0]
    else:
        now_slot = now // interval
        w = max(2, -(-st["soft_expiry"] // interval))
        slots = list(range(max(0, now_slot - w), now_slot + 2))
        changes.append((now_slot + 1) * interval)
    tuples = sorted((g, c, cd, s) for g in gens for c in creds for cd in slot_gens for s in slots)
    if protocol != "awg":  # membership must agree with the window.json predicate
        for g in range(max(0, st["g"] - 2), st["g"] + 2):
            for c in range(max(0, st["c"] - 2), st["c"] + 2):
                for cd in range(max(0, st["c_d"] - 2), st["c_d"] + 2):
                    for s in set(slots) | {0, slots[0] - 1, slots[-1] + 1}:
                        if s >= 0:
                            assert accepts(st, g, c, cd, s)[0] == ((g, c, cd, s) in tuples)
    return tuples, (min(changes) if changes else None)


def gen_window_set():
    base = {"interval": 0, "soft_expiry": 72 * HOUR, "g": 1, "g_rotated_at": 0, "g_grace": 0,
            "c": 2, "c_changed_at": 0, "c_grace": 0,
            "c_d": 3, "c_d_changed_at": 0, "c_d_grace": 0}
    t0 = 1765411200  # 2025-12-11T00:00:00Z, daily slot 20433
    cases = []

    def add(name, comment, over, protocol):
        st = dict(base, **over)
        tuples, nxt = installed_set(st, protocol)
        cases.append({
            "name": name, "comment": comment,
            "input": {"state": st, "protocol": protocol},
            "expect": {"tuples": [list(t) for t in tuples], "count": len(tuples),
                       "next_change_at": nxt},
        })

    noon = t0 + 12 * HOUR
    add("event_vless", "no timer, no grace: one entry", {"now": t0}, "vless")
    add("timer_daily_vless", "W = 3: slots now_slot-3 .. now_slot+1 (W+2 = 5 entries); "
        "next change at the next slot boundary", {"now": noon, "interval": DAY}, "vless")
    add("timer_daily_ss2022", "same window for every Xray/meshbox protocol",
        {"now": noon, "interval": DAY}, "ss2022")
    add("timer_daily_awg", "timer tariff: AWG ignores the timer slot, s = 0 only, never changes "
        "on slot boundaries", {"now": noon, "interval": DAY}, "awg")
    add("timer_awg_cd_grace", "AWG with a timer tariff during c_d_grace: two peers (c_d-1, c_d), "
        "s = 0; next change when c_d_grace ends",
        {"now": noon, "interval": DAY, "c_d_changed_at": t0, "c_d_grace": 18 * HOUR}, "awg")
    add("cd_grace_vless", "per-slot grace without timer: two tuples (c_d-1, c_d)",
        {"now": noon, "c_d_changed_at": t0, "c_d_grace": 18 * HOUR}, "vless")
    both = {"now": noon, "interval": DAY, "g_rotated_at": t0, "g_grace": 2 * DAY,
            "c_changed_at": t0 + HOUR, "c_grace": 13 * HOUR}
    add("overlap_g_c_grace_vless", "g_grace and c_grace overlap with a daily timer: "
        "2 x 2 x 1 x (W+2) = 20 entries; next change when c_grace ends (before the slot boundary)",
        both, "vless")
    triple = dict(both, c_d_changed_at=t0 + 2 * HOUR, c_d_grace=11 * HOUR)
    add("overlap_triple_grace_vless", "g_grace, c_grace and c_d_grace all overlap with a daily "
        "timer: 2 x 2 x 2 x (W+2) = 40 entries; next change when c_d_grace ends",
        triple, "vless")
    add("overlap_triple_grace_awg", "same triple overlap for AWG: g_grace and c_grace are not "
        "honoured (G = {g}, C = {c}), only c_d_grace: 1 x 1 x 2 x 1 = 2 entries; next change "
        "when c_d_grace ends", triple, "awg")
    gg = {"now": noon, "g_rotated_at": t0, "g_grace": 2 * DAY}
    add("g_grace_vless", "g_grace without timer: two tuples (g-1, g); next change when "
        "g_grace ends", gg, "vless")
    add("g_grace_awg", "AWG during g_grace: only the current g is installed (the g-1 peer would "
        "share the tunnel address); the set never changes without new ops", gg, "awg")
    add("g_grace_awg_timer", "AWG during g_grace with a daily timer: still one entry (g, c, c_d, 0)",
        dict(gg, interval=DAY), "awg")
    add("c_grace_awg", "AWG during c_grace: only the current c is installed",
        {"now": noon, "c_changed_at": t0, "c_grace": DAY}, "awg")
    add("g_c_grace_awg_cd_grace", "AWG with g_grace, c_grace and c_d_grace open: two peers "
        "(c_d-1, c_d) of the current g and c; next change when c_d_grace ends",
        dict(both, c_d_changed_at=t0 + 2 * HOUR, c_d_grace=3 * DAY), "awg")
    add("overlap_g_c_grace_vless_later", "after c_grace ended: 2 x 1 x 1 x 5 entries; next change "
        "at the slot boundary", dict(both, now=noon + 2 * HOUR), "vless")
    add("g_grace_end_exclusive", "now == g_rotated_at + g_grace: g-1 is already removed",
        {"now": t0, "g_rotated_at": t0 - HOUR, "g_grace": HOUR}, "trojan")
    add("g_zero_no_previous", "g = 0 has no g-1 even with an open grace",
        {"now": t0, "g": 0, "g_rotated_at": t0, "g_grace": DAY}, "vless")
    add("cd_zero_no_previous", "c_d = 0 has no c_d-1 even with an open grace",
        {"now": t0, "c_d": 0, "c_d_changed_at": t0, "c_d_grace": DAY}, "vless")
    add("c_grace_zero_leak", "grace 0 (leak): c-1 never installed",
        {"now": t0, "c_changed_at": t0, "c_grace": 0}, "vless")
    add("timer_w_ceil", "soft_expiry 73h, interval 24h: W = 4, 6 entries",
        {"now": t0, "interval": DAY, "soft_expiry": 73 * HOUR}, "hysteria2")
    add("timer_w_min_2", "soft_expiry below interval: W = 2, 4 entries",
        {"now": t0, "interval": DAY, "soft_expiry": HOUR}, "naive")
    add("timer_early_epoch", "lower bound clamps at slot 0: slots 0..2",
        {"now": DAY + 5, "interval": DAY}, "vmess")
    cases.append(err_case("unknown_protocol", None,
                          {"state": dict(base, now=t0), "protocol": "wireguard"},
                          lambda: installed_set(dict(base, now=t0), "wireguard")))
    cases.append(err_case("now_negative", "negative now is rejected with bad_integer",
                          {"state": dict(base, now=-1), "protocol": "vless"},
                          lambda: installed_set(dict(base, now=-1), "vless")))
    cases.append(err_case("c_grace_negative", "negative grace duration is rejected with bad_integer",
                          {"state": dict(base, now=t0, c_grace=-1), "protocol": "vless"},
                          lambda: installed_set(dict(base, now=t0, c_grace=-1), "vless")))
    cases.append(err_case("unknown_protocol_before_negative_now",
                          "unknown_protocol is checked before WindowState range checks",
                          {"state": dict(base, now=-1), "protocol": "wireguard"},
                          lambda: installed_set(dict(base, now=-1), "wireguard")))
    for c in cases:
        if c.get("comment") is None:
            c.pop("comment", None)
    return suite("window_set", "installed_set(state, now, protocol): sorted (g, c, c_d, s) tuples "
                 "the node pre-installs into the engine for one device slot, and next_change_at, "
                 "the earliest time > now at which the set changes without new ops (null: never). "
                 "For awg the timer slot is not used (s = 0) and g_grace / c_grace are not "
                 "honoured (G = {g}, C = {c}): only c_d_grace adds a second peer, because the "
                 "AWG address depends on (uid_N, d, c_d) only. For other protocols membership "
                 "equals the window.json predicate.", cases)


SUITES = {
    "secrets.json": gen_secrets,
    "uid.json": gen_uid,
    "cred.json": gen_cred,
    "protocols.json": gen_protocols,
    "chain.json": gen_chain,
    "awg_address.json": gen_awg_address,
    "window.json": gen_window,
    "node.json": gen_node,
    "window_set.json": gen_window_set,
    "awg_pinned.json": gen_awg_pinned,
}


def render(obj):
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main(argv):
    self_test()
    check = "--check" in argv
    stale = []
    for fname, fn in SUITES.items():
        data = render(fn())
        names = [c["name"] for c in json.loads(data)["cases"]]
        assert len(names) == len(set(names)), "duplicate case names in " + fname
        path = os.path.join(OUT_DIR, fname)
        if check:
            try:
                with open(path, encoding="utf-8") as f:
                    if f.read() != data:
                        stale.append(fname)
            except FileNotFoundError:
                stale.append(fname)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(data)
    if stale:
        print("stale vectors: " + ", ".join(stale), file=sys.stderr)
        return 1
    print("ok" if check else "wrote %d suites" % len(SUITES))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Independent reader for extsub vectors (spec/extsub/README.md, v0-draft).

Reads every case of spec/vectors/extsub/*.json and recomputes the expected output from the inputs
alone. Shares no code with gen_reference.py or any sibling generator: the strict canonical CBOR
decoder, HKDF-SHA256, XChaCha20-Poly1305 (RFC 8439 + HChaCha20), the schema table and the value
rules are written separately from the spec text.

Usage: python3 -I read_reference.py      # exit 1 and list any mismatched cases
"""

import hashlib
import hmac
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = (1 << 63) - 1


class Err(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ---- primitives ------------------------------------------------------------------------------

def lpre(b):
    return struct.pack(">H", len(b)) + b


def lab(name):
    return lpre(b"meshvpn/v1/" + name.encode())


def be64(n):
    if isinstance(n, str):
        n = int(n)
    if n < 0 or n > TOP:
        raise Err("bad_integer")
    return struct.pack(">Q", n)


def as_int(v):
    return int(v) if isinstance(v, str) else v


def kdf(ikm, info):
    prk = hmac.digest(bytes(32), ikm, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")


M32 = 0xFFFFFFFF


def _qr(s, a, b, c, d):
    def rot(v, n):
        return ((v << n) | (v >> (32 - n))) & M32
    s[a] = (s[a] + s[b]) & M32; s[d] = rot(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rot(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rot(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rot(s[b] ^ s[c], 7)


def _rounds(s):
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)


SIGMA = list(struct.unpack("<4I", b"expand 32-byte k"))


def hchacha(key, n16):
    s = SIGMA + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", n16))
    _rounds(s)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def chacha_stream(key, nonce12, counter, n):
    out = b""
    while len(out) < n:
        init = SIGMA + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce12))
        s = list(init)
        _rounds(s)
        out += struct.pack("<16I", *((x + y) & M32 for x, y in zip(s, init)))
        counter += 1
    return out[:n]


def poly(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16] + b"\x01"
        acc = (acc + int.from_bytes(blk, "little")) * r % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def xopen(key, nonce24, body, aad):
    sub = hchacha(key, nonce24[:16])
    n12 = bytes(4) + nonce24[16:]
    ct, tag = body[:-16], body[-16:]
    otk = chacha_stream(sub, n12, 0, 32)

    def pad(b):
        return b + bytes(-len(b) % 16)
    mac = poly(otk, pad(aad) + pad(ct) + struct.pack("<QQ", len(aad), len(ct)))
    if not hmac.compare_digest(mac, tag):
        raise Err("auth_failed")
    return bytes(a ^ b for a, b in zip(ct, chacha_stream(sub, n12, 1, len(ct))))


def xseal(key, nonce24, pt, aad):
    sub = hchacha(key, nonce24[:16])
    n12 = bytes(4) + nonce24[16:]
    ct = bytes(a ^ b for a, b in zip(pt, chacha_stream(sub, n12, 1, len(pt))))
    otk = chacha_stream(sub, n12, 0, 32)

    def pad(b):
        return b + bytes(-len(b) % 16)
    return ct + poly(otk, pad(aad) + pad(ct) + struct.pack("<QQ", len(aad), len(ct)))


# ---- strict canonical CBOR (RFC 8949 §4.2 + ADR-0016) -------------------------------------------

class Dec:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise Err("truncated")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def arg(self, ai):
        if ai < 24:
            return ai
        if ai > 27:
            raise Err("indefinite_length" if ai == 31 else "malformed")
        n = int.from_bytes(self.take(1 << (ai - 24)), "big")
        if n < (24 if ai == 24 else 1 << (8 << (ai - 25))):
            raise Err("non_minimal")
        return n

    def item(self, depth=0):
        if depth > 16:
            raise Err("nesting")
        ib = self.take(1)[0]
        mt, ai = ib >> 5, ib & 31
        if mt == 7:
            if ai in (25, 26, 27):
                raise Err("float")
            return {20: False, 21: True, 22: None}.get(ai) if ai in (20, 21, 22) else self._bad_simple()
        if mt == 6:
            raise Err("tag")
        n = self.arg(ai)
        if mt == 0:
            return n
        if mt == 1:
            return -1 - n
        if mt == 2:
            return bytes(self.take(n))
        if mt == 3:
            try:
                return bytes(self.take(n)).decode("utf-8")
            except UnicodeDecodeError:
                raise Err("invalid_utf8")
        if mt == 4:
            return [self.item(depth + 1) for _ in range(n)]
        out, prev = {}, None
        for _ in range(n):
            st = self.i
            k = self.item(depth + 1)
            kb = self.b[st:self.i]
            if isinstance(k, (list, dict)):
                raise Err("key_type")
            if prev is not None:
                if kb == prev:
                    raise Err("duplicate_key")
                if kb < prev:
                    raise Err("key_order")
            prev = kb
            out[k] = self.item(depth + 1)
        return out

    def _bad_simple(self):
        raise Err("simple_value")


def cbor_decode(b):
    d = Dec(b)
    v = d.item()
    if d.i != len(b):
        raise Err("trailing_bytes")
    return v


def cbor_encode(v):
    def hd(mt, n):
        if n < 24:
            return bytes([mt << 5 | n])
        for ai, w in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * w):
                return bytes([mt << 5 | ai]) + n.to_bytes(w, "big")
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return hd(0, v) if v >= 0 else hd(1, -1 - v)
    if isinstance(v, bytes):
        return hd(2, len(v)) + v
    if isinstance(v, str):
        return hd(3, len(v.encode())) + v.encode()
    if isinstance(v, list):
        return hd(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    kv = sorted((cbor_encode(k), cbor_encode(x)) for k, x in v.items())
    return hd(5, len(kv)) + b"".join(a + b for a, b in kv)


# ---- schema and rules (spec/extsub §4) -----------------------------------------------------------
# record -> {field: (json name, kind, required)}

R = True
O = False
REC = {
    "ExternalSourcePayload": {1: ("version", "u8", R), 2: ("url", "str", O), 3: ("inline_data", "bin", O),
                              4: ("user_agent", "str", O), 5: ("extra_header", "hdr", O), 6: ("file_name", "str", O)},
    "DeviceProfile": {1: ("version", "u8", R), 2: ("hwid", "str", R), 3: ("user_agent", "str", O),
                      4: ("device_os", "str", O), 5: ("os_version", "str", O), 6: ("device_model", "str", O)},
    "ExternalSubSnapshotEnvelope": {1: ("version", "u8", R), 2: ("secret_gen", "u64", R), 3: ("ciphertext", "bin", R)},
    "ExternalSubSnapshot": {1: ("version", "u8", R), 2: ("resource_id", "bin", R), 3: ("fetched_at", "u64", R),
                            4: ("health", "u8", R), 5: ("etag", "str", O), 6: ("update_interval_s", "u32", O),
                            7: ("quota_upload", "u64", O), 8: ("quota_download", "u64", O),
                            9: ("quota_total", "u64", O), 10: ("expire_at", "u64", O),
                            11: ("endpoints", "*ExternalEndpoint", R), 12: ("skipped_invalid", "u32", O),
                            13: ("source_gen", "u64", O), 14: ("observed_capacity", "u16", O),
                            15: ("warnings", "u64", O), 16: ("unsupported", "u32", O)},
    "ExternalEndpoint": {1: ("ref", "bin", R), 2: ("label", "str", O), 3: ("protocol", "str", R),
                         4: ("host", "str", R), 5: ("resolved_ips", "*bin", O), 6: ("port", "u16", R),
                         7: ("transport", "sc", O), 8: ("creds", "sc", R), 9: ("region_hint", "str", O)},
    "NodeExtOutbound": {1: ("version", "u8", R), 2: ("resource_id", "bin", R), 3: ("seat_idx", "u16", R),
                        4: ("lease_epoch", "u64", R), 5: ("provider", "bin", R), 6: ("outbound_tag", "str", R),
                        7: ("endpoints", "*ExternalEndpoint", R), 8: ("not_after", "u64", R),
                        9: ("profile", "DeviceProfile", O), 10: ("allowed_users", "*str", R)},
    "PaceState": {1: ("version", "u8", R), 2: ("resource_id", "bin", R), 3: ("computed_at", "u64", R),
                  4: ("mode", "u8", R), 5: ("used_bytes", "u64", R), 6: ("forecast", "u64", O),
                  7: ("share_ppm", "u32", O), 8: ("allowances", "*Allowance", O), 9: ("period_end", "u64", R)},
    "Allowance": {1: ("consumer", "bin", R), 2: ("rate_bps", "u64", R), 3: ("burst_b", "u64", R)},
    "SeatUsage": {1: ("version", "u8", R), 2: ("up", "u64", R), 3: ("down", "u64", R), 4: ("probe", "u64", O),
                  5: ("consumers", "*ConsumerUse", O), 6: ("last_active", "u64", O)},
    "ConsumerUse": {1: ("consumer", "bin", R), 2: ("bytes", "u64", R), 3: ("demand", "u64", O)},
    "MonState": {1: ("version", "u8", R), 2: ("tier", "u8", R), 3: ("profile", "u8", R),
                 4: ("rtt_p50_ms", "u32", O), 5: ("rtt_p95_ms", "u32", O), 6: ("success", "u32", O),
                 7: ("goodput", "u64", O), 8: ("probe_bph", "u64", O)},
    "SeatDrain": {1: ("version", "u8", R), 2: ("lease_epoch", "u64", R), 3: ("holder", "bin", R),
                  4: ("drained_at", "u64", R)},
}
BITS = {"u8": 8, "u16": 16, "u32": 32, "u64": 64}
NOVERSION = ("ExternalEndpoint", "Allowance", "ConsumerUse")


def isuint(v):
    return type(v) is int and v >= 0


def is_empty(v):
    return v is False or v == 0 and type(v) is int or v in (b"", "") or v == [] or v == {}


def walk(name, m, seen):
    if type(m) is not dict:
        raise Err("type")
    for k in m:
        if not isuint(k):
            raise Err("record_key")
    seen.append((name, m))
    for f in sorted(REC[name]):
        _, kind, req = REC[name][f]
        if f not in m:
            if req:
                raise Err("non_canonical_record")
            continue
        v = m[f]
        if v is None or (not req and is_empty(v)):
            raise Err("non_canonical_record")
        typed(kind, v, seen)


def typed(kind, v, seen):
    if kind.startswith("*"):
        if type(v) is not list:
            raise Err("type")
        for x in v:
            if x is None:
                raise Err("non_canonical_record")
            typed(kind[1:], x, seen)
    elif kind in BITS:
        if not (isuint(v) and v < 1 << BITS[kind]):
            raise Err("type")
    elif kind == "bin":
        if type(v) is not bytes:
            raise Err("type")
    elif kind == "str":
        if type(v) is not str:
            raise Err("type")
    elif kind == "hdr":
        if type(v) is not dict or any(type(k) is not str or type(x) is not str for k, x in v.items()):
            raise Err("type")
    elif kind == "sc":
        if type(v) is not dict or any(type(k) is not str for k in v):
            raise Err("type")
        for x in v.values():
            if not (type(x) in (str, bytes, bool) or isuint(x)):
                raise Err("type")
    else:
        walk(kind, v, seen)


def strictly_up(keys):
    return all(keys[i] < keys[i + 1] for i in range(len(keys) - 1))


def need_len(b, *ok):
    if len(b) not in ok:
        raise Err("bad_length")


def rules(name, m):
    if name == "ExternalSourcePayload":
        if 2 in m and not re.match(r"^https?://", m[2]):
            raise Err("bad_value")
    elif name == "DeviceProfile":
        if not re.fullmatch(r"[0-9a-fA-F-]{16,64}", m[2]):
            raise Err("bad_value")
    elif name == "ExternalSubSnapshotEnvelope":
        if m[2] > TOP:
            raise Err("bad_value")
        if len(m[3]) < 40:
            raise Err("bad_length")
    elif name == "ExternalSubSnapshot":
        need_len(m[2], 16)
        if m[4] not in range(1, 7) or (6 in m and m[6] not in range(900, 86401)) or m.get(13, 0) > TOP:
            raise Err("bad_value")
        if len(m[11]) > 256:
            raise Err("bad_value")
        if not strictly_up([e[1] for e in m[11]]):
            raise Err("bad_order")
    elif name == "ExternalEndpoint":
        need_len(m[1], 16)
        if m[3] not in {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "awg"}:
            raise Err("bad_value")
        if not m[4] or not m[6] or len(m.get(2, "")) > 64:
            raise Err("bad_value")
        for a in m.get(5, []):
            need_len(a, 4, 16)
    elif name == "NodeExtOutbound":
        need_len(m[2], 16)
        need_len(m[5], 16)
        if m[3] > 65534 or m[4] > TOP or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", m[6]):
            raise Err("bad_value")
        for u in m[10]:
            if not re.fullmatch(r"[0-9a-f]{32}:(0|[1-9][0-9]*)", u) or int(u.split(":", 1)[1]) > TOP:
                raise Err("bad_value")
        if not strictly_up([e[1] for e in m[7]]):
            raise Err("bad_order")
        if not strictly_up([u.encode() for u in m[10]]):
            raise Err("bad_order")
    elif name == "PaceState":
        need_len(m[2], 16)
        if m[4] not in range(1, 5):
            raise Err("bad_value")
        if not strictly_up([a[1] for a in m.get(8, [])]):
            raise Err("bad_order")
    elif name == "SeatUsage":
        if not strictly_up([c[1] for c in m.get(5, [])]):
            raise Err("bad_order")
    elif name in ("Allowance", "ConsumerUse"):
        need_len(m[1], *range(1, 33))
    elif name == "MonState":
        if m[2] not in (1, 2, 3) or m[3] not in (1, 2):
            raise Err("bad_value")
    elif name == "SeatDrain":
        if m[2] > TOP:
            raise Err("bad_value")
        need_len(m[3], *range(1, 33))


def parse_record(raw, name):
    m = cbor_decode(raw)
    seen = []
    walk(name, m, seen)
    for n, r in seen:
        if n not in NOVERSION and r[1] != 1:
            raise Err("bad_version")
    for n, r in seen:
        rules(n, r)
    if cbor_encode(m) != raw:
        raise AssertionError("re-encoding differs")
    return m


def named(name, m):
    out, extra = {}, {}
    for f in sorted(m):
        if f not in REC[name]:
            extra[str(f)] = cbor_encode(m[f]).hex()
            continue
        key, kind, _ = REC[name][f]
        out[key] = jval(kind, m[f])
    if extra:
        out["unknown"] = extra
    return out


def jval(kind, v):
    if kind.startswith("*"):
        return [jval(kind[1:], x) for x in v]
    if kind in REC:
        return named(kind, v)
    if kind in ("hdr", "sc"):
        return {k: (x.hex() if type(x) is bytes else x) for k, x in sorted(v.items())}
    return v.hex() if type(v) is bytes else v


# ---- per-suite recomputation ------------------------------------------------------------------------

def H(s):
    return bytes.fromhex(s)


def lens(b, n):
    if len(b) != n:
        raise Err("bad_length")


def r_secrets(i):
    m, n = H(i["master_secret"]), H(i["network_id"])
    lens(m, 32)
    lens(n, 32)
    info = lab("extsub-secret") + lpre(n) + be64(i["g"])
    return {"extsub_secret": kdf(m, info).hex(), "info": info.hex()}


KINDSET = ("source", "profile", "snapshot")


def ctx(i):
    if i["kind"] not in KINDSET:
        raise Err("bad_value")
    s, n, r = H(i["extsub_secret"]), H(i["network_id"]), H(i["resource_id"])
    lens(s, 32)
    lens(n, 32)
    lens(r, 16)
    tail = lpre(n) + lpre(r) + be64(i["g"])
    info = lab("extsub-item/" + i["kind"]) + tail
    aad = lab("extsub-aad/" + i["kind"]) + tail
    return kdf(s, info), info, aad


def r_item(i):
    if "envelope" in i:
        env = parse_record(H(i["envelope"]), "ExternalSubSnapshotEnvelope")
        k, _, aad = ctx(dict(i, kind="snapshot", g=env[2]))
        w = env[3]
        return {"key": "res/%s/snap" % i["resource_id"], "secret_gen": env[2],
                "plaintext": xopen(k, w[:24], w[24:], aad).hex()}
    k, info, aad = ctx(i)
    if "wire" in i:
        w = H(i["wire"])
        if len(w) < 40:
            raise Err("bad_length")
        return {"plaintext": xopen(k, w[:24], w[24:], aad).hex()}
    nonce = H(i["nonce"])
    wire = nonce + xseal(k, nonce, H(i["plaintext"]), aad)
    assert xopen(k, nonce, wire[24:], aad) == H(i["plaintext"])
    return {"item_key": k.hex(), "info": info.hex(), "aad": aad.hex(), "wire": wire.hex()}


def r_provider(i):
    r = H(i["resource_id"])
    lens(r, 16)
    pk = i["provider"].encode() if i.get("provider") else r
    msg = lab("ext-provider") + lpre(pk)
    return {"provider_key": pk.hex(), "msg": msg.hex(),
            "provider_domain_id": hashlib.blake2b(msg, digest_size=32).digest()[:16].hex()}


def r_hwid(i):
    s, r = H(i["extsub_secret"]), H(i["resource_id"])
    lens(s, 32)
    lens(r, 16)
    msg = lab("ext-hwid") + lpre(r) + be64(i["source_gen"]) + be64(i["seat_idx"]) + be64(i["lease_epoch"])
    if as_int(i["seat_idx"]) > 65534:
        raise Err("bad_value")
    return {"msg": msg.hex(), "hwid": hmac.digest(s, msg, "sha256")[:16].hex()}


def r_encoding(i):
    return {"decoded": named(i["record"], parse_record(H(i["cbor"]), i["record"]))}


SUITES = {"secrets": r_secrets, "item": r_item, "provider": r_provider, "hwid": r_hwid, "encoding": r_encoding}


def main():
    bad = 0
    total = 0
    for suite, fn in SUITES.items():
        with open(os.path.join(HERE, suite + ".json"), encoding="utf-8") as f:
            doc = json.load(f)
        assert doc["suite"] == "extsub/" + suite
        for c in doc["cases"]:
            total += 1
            try:
                got = fn(c["input"])
            except Err as e:
                got = {"error": e.code}
            if got != c["expect"]:
                bad += 1
                print("mismatch extsub/%s %s:\n got  %s\n want %s" % (suite, c["name"], got, c["expect"]),
                      file=sys.stderr)
    if bad:
        sys.exit(1)
    print("extsub: %d cases re-verified" % total)


if __name__ == "__main__":
    main()

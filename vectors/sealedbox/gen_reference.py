#!/usr/bin/env python3
"""Independent reference generator for MeshVPN sealed box v2 test vectors."""

import hashlib
import hmac
import json
import os
import sys

U64_MAX_ALLOWED = (1 << 63) - 1

BOX_KEY_SIZE = 32
POLY1305_TAG_SIZE = 16
BOX_OVERHEAD = BOX_KEY_SIZE + POLY1305_TAG_SIZE
SEALEDBOX_INFO = b"meshvpn/sealedbox/v2"
NONCE_ZERO = b"\x00" * 24

P25519 = 2**255 - 19
A24 = 121665
BASEPOINT = (9).to_bytes(32, "little")

CHACHA_CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
POLY1305_P = (1 << 130) - 5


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


# ---------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869), written out by hand.


def hkdf_extract(salt, ikm):
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    if length < 0 or length > 255 * 32:
        raise ValueError("HKDF output length out of range")
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def hkdf(ikm, info, length=32, salt=b""):
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


# ---------------------------------------------------------------------------
# X25519 (RFC 7748), Montgomery ladder over GF(2^255 - 19).


def clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519(scalar, u_bytes):
    if len(scalar) != 32 or len(u_bytes) != 32:
        raise SpecError("bad_length")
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


def _sqrt_mod_p25519(a):
    a %= P25519
    x = pow(a, (P25519 + 3) // 8, P25519)
    if (x * x - a) % P25519 != 0:
        x = (x * pow(2, (P25519 - 1) // 4, P25519)) % P25519
    assert (x * x - a) % P25519 == 0
    return x


def curve25519_order8_points():
    """Return the two Curve25519 u-coordinates of exact order 8 (32-byte LE, sorted)."""
    # Doubling (x, 1) on Curve25519 gives u = 1 iff (t - 2)^2 = 4(A + 2) mod p,
    # where t = x + 1/x mod p and A = 486662.
    a_mont = 486662
    d = _sqrt_mod_p25519(4 * (a_mont + 2))
    inv2 = (P25519 + 1) // 2
    roots = []
    for t in ((2 + d) % P25519, (2 - d) % P25519):
        disc = (t * t - 4) % P25519
        if pow(disc, (P25519 - 1) // 2, P25519) == 1:
            s = _sqrt_mod_p25519(disc)
            roots.append((((t + s) * inv2) % P25519).to_bytes(32, "little"))
            roots.append((((t - s) * inv2) % P25519).to_bytes(32, "little"))
    assert len(roots) == 2
    return sorted(roots)


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439), HChaCha20 & XChaCha20 (draft-irtf-cfrg-xchacha).


def rotl32(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rotl32(x[b] ^ x[c], 7)


def _words_le(b):
    return [int.from_bytes(b[i : i + 4], "little") for i in range(0, len(b), 4)]


def chacha20_permute(state):
    for _ in range(10):
        quarter_round(state, 0, 4, 8, 12)
        quarter_round(state, 1, 5, 9, 13)
        quarter_round(state, 2, 6, 10, 14)
        quarter_round(state, 3, 7, 11, 15)
        quarter_round(state, 0, 5, 10, 15)
        quarter_round(state, 1, 6, 11, 12)
        quarter_round(state, 2, 7, 8, 13)
        quarter_round(state, 3, 4, 9, 14)


def chacha20_block(key, counter, nonce12):
    if len(key) != 32 or len(nonce12) != 12:
        raise ValueError("invalid ChaCha20 key or nonce length")
    if counter < 0 or counter > 0xFFFFFFFF:
        raise ValueError("ChaCha20 counter out of range")
    initial = list(CHACHA_CONSTANTS) + _words_le(key) + [counter] + _words_le(nonce12)
    working = list(initial)
    chacha20_permute(working)
    return b"".join(
        ((working[i] + initial[i]) & 0xFFFFFFFF).to_bytes(4, "little")
        for i in range(16)
    )


def chacha20_encrypt(key, counter, nonce12, data):
    out = bytearray()
    for offset in range(0, len(data), 64):
        block_idx = offset // 64
        if counter + block_idx > 0xFFFFFFFF:
            raise ValueError("ChaCha20 counter overflow")
        keystream = chacha20_block(key, counter + block_idx, nonce12)
        chunk = data[offset : offset + 64]
        out.extend(a ^ b for a, b in zip(chunk, keystream))
    return bytes(out)


def hchacha20(key, nonce16):
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("invalid HChaCha20 key or nonce length")
    state = list(CHACHA_CONSTANTS) + _words_le(key) + _words_le(nonce16)
    chacha20_permute(state)
    return b"".join(
        state[i].to_bytes(4, "little") for i in (0, 1, 2, 3, 12, 13, 14, 15)
    )


def xchacha20_subkey_and_nonce(key, nonce24):
    if len(key) != 32 or len(nonce24) != 24:
        raise ValueError("invalid XChaCha20 key or nonce length")
    subkey = hchacha20(key, nonce24[:16])
    chacha_nonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    return subkey, chacha_nonce


def xchacha20_encrypt(key, counter, nonce24, data):
    subkey, chacha_nonce = xchacha20_subkey_and_nonce(key, nonce24)
    return chacha20_encrypt(subkey, counter, chacha_nonce, data)


# ---------------------------------------------------------------------------
# Poly1305 & AEAD (RFC 8439 §2.5, §2.8; draft-irtf-cfrg-xchacha §2.3).


def poly1305_mac(key, msg):
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r_bytes = bytearray(key[:16])
    r_bytes[3] &= 15
    r_bytes[7] &= 15
    r_bytes[11] &= 15
    r_bytes[15] &= 15
    r_bytes[4] &= 252
    r_bytes[8] &= 252
    r_bytes[12] &= 252
    r = int.from_bytes(r_bytes, "little")
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i : i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % POLY1305_P
    acc = (acc + s) % (1 << 128)
    return acc.to_bytes(16, "little")


def _pad16(b):
    return b"\x00" * ((-len(b)) % 16)


def _aead_mac_data(aad, ct):
    return (
        aad
        + _pad16(aad)
        + ct
        + _pad16(ct)
        + len(aad).to_bytes(8, "little")
        + len(ct).to_bytes(8, "little")
    )


def chacha20_poly1305_seal(key, nonce12, plaintext, aad=b""):
    otk = chacha20_block(key, 0, nonce12)[:32]
    ct = chacha20_encrypt(key, 1, nonce12, plaintext)
    tag = poly1305_mac(otk, _aead_mac_data(aad, ct))
    return ct + tag


def chacha20_poly1305_open(key, nonce12, ct_and_tag, aad=b""):
    if len(ct_and_tag) < POLY1305_TAG_SIZE:
        raise SpecError("auth_failed")
    ct = ct_and_tag[:-POLY1305_TAG_SIZE]
    tag = ct_and_tag[-POLY1305_TAG_SIZE:]
    otk = chacha20_block(key, 0, nonce12)[:32]
    expected_tag = poly1305_mac(otk, _aead_mac_data(aad, ct))
    if not hmac.compare_digest(tag, expected_tag):
        raise SpecError("auth_failed")
    return chacha20_encrypt(key, 1, nonce12, ct)


def xchacha20_poly1305_seal(key, nonce24, plaintext, aad=b""):
    subkey, chacha_nonce = xchacha20_subkey_and_nonce(key, nonce24)
    return chacha20_poly1305_seal(subkey, chacha_nonce, plaintext, aad)


def xchacha20_poly1305_open(key, nonce24, ct_and_tag, aad=b""):
    subkey, chacha_nonce = xchacha20_subkey_and_nonce(key, nonce24)
    return chacha20_poly1305_open(subkey, chacha_nonce, ct_and_tag, aad)


# ---------------------------------------------------------------------------
# MeshVPN sealed box v2 (ADR-0020).


def sealedbox_aad(purpose, network_id, recipient_id, generation):
    return (
        label("sealedbox/" + purpose)
        + lp(network_id)
        + lp(recipient_id)
        + u64(generation)
    )


def sealedbox_derive_key(shared, epk, recipient_pk):
    return hkdf(shared, SEALEDBOX_INFO, length=BOX_KEY_SIZE, salt=epk + recipient_pk)


def sealedbox_seal(esk, recipient_pk, purpose, network_id, recipient_id, generation, plaintext):
    if len(esk) != BOX_KEY_SIZE or len(recipient_pk) != BOX_KEY_SIZE:
        raise SpecError("bad_length")
    epk = x25519(esk, BASEPOINT)
    shared = x25519(esk, recipient_pk)
    if shared == b"\x00" * BOX_KEY_SIZE:
        raise SpecError("low_order_epk")
    aad = sealedbox_aad(purpose, network_id, recipient_id, generation)
    key = sealedbox_derive_key(shared, epk, recipient_pk)
    ct_and_tag = xchacha20_poly1305_seal(key, NONCE_ZERO, plaintext, aad)
    return epk, aad, key, epk + ct_and_tag


def sealedbox_open(recipient_sk, sealed, purpose, network_id, recipient_id, generation):
    if len(recipient_sk) != BOX_KEY_SIZE or len(sealed) < BOX_OVERHEAD:
        raise SpecError("bad_length")
    epk = sealed[:BOX_KEY_SIZE]
    ct_and_tag = sealed[BOX_KEY_SIZE:]
    shared = x25519(recipient_sk, epk)
    if shared == b"\x00" * BOX_KEY_SIZE:
        raise SpecError("low_order_epk")
    recipient_pk = x25519(recipient_sk, BASEPOINT)
    aad = sealedbox_aad(purpose, network_id, recipient_id, generation)
    key = sealedbox_derive_key(shared, epk, recipient_pk)
    return xchacha20_poly1305_open(key, NONCE_ZERO, ct_and_tag, aad)


# ---------------------------------------------------------------------------
# Self-tests.


def self_test():
    # RFC 5869 A.1 (HKDF-SHA256)
    prk = hkdf_extract(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22)
    okm = hkdf_expand(prk, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    ), "HKDF self-test"

    # RFC 7748 §6.1 (X25519)
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    assert x25519(a, BASEPOINT).hex() == (
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    ), "X25519 alice pub"
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pub = x25519(b, BASEPOINT)
    assert bob_pub.hex() == (
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    ), "X25519 bob pub"
    assert x25519(a, bob_pub).hex() == (
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    ), "X25519 shared"

    # Low-order Curve25519 points (order 1/2, 4, 8, and non-canonical encodings)
    ord8_a, ord8_b = curve25519_order8_points()
    for pt in (
        b"\x00" * 32,
        (1).to_bytes(32, "little"),
        ord8_a,
        ord8_b,
        (P25519 - 1).to_bytes(32, "little"),
        P25519.to_bytes(32, "little"),
        (P25519 + 1).to_bytes(32, "little"),
        b"\x00" * 31 + b"\x80",
    ):
        assert x25519(a, pt) == b"\x00" * 32, "low-order point must yield zero"
        assert x25519(b, pt) == b"\x00" * 32, "low-order point must yield zero"

    # Confirm ord8_a and ord8_b double to u = 1 on Curve25519 (exact order 8)
    for ord8_pt in (ord8_a, ord8_b):
        x = int.from_bytes(ord8_pt, "little")
        num = pow((x * x - 1) % P25519, 2, P25519)
        den = (4 * x * (x * x + 486662 * x + 1)) % P25519
        assert den != 0 and (num * pow(den, P25519 - 2, P25519)) % P25519 == 1

    # RFC 8439 §2.1.1 (ChaCha20 quarter round)
    qr = [0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567]
    quarter_round(qr, 0, 1, 2, 3)
    assert qr == [0xEA2A92F4, 0xCB1CF8CE, 0x4581472E, 0x5881C4BB], "ChaCha20 quarter round"

    # Poly1305 hand-verified KATs: empty, clamping + mod (2^130-5), mod 2^128 wraparound
    s_only = bytes(range(16, 32))
    assert poly1305_mac(b"\xaa" * 16 + s_only, b"") == s_only, "Poly1305 empty msg"

    clamp_key = bytes.fromhex(
        "000000f0030000f0030000f0030000f4" + "00" * 15 + "01"
    )
    assert poly1305_mac(clamp_key, b"\x00" * 17).hex() == (
        "05" + "00" * 13 + "1901"
    ), "Poly1305 clamping & reduction"

    wrap_key = (b"\x03" + b"\x00" * 15) + (b"\xff" * 16)
    assert poly1305_mac(wrap_key, b"\x01").hex() == (
        "0203" + "00" * 14
    ), "Poly1305 r[0] unclamped & s wrap"

    # XChaCha20-Poly1305 structural & round-trip checks across block boundaries
    k = bytes(range(32))
    n24 = bytes(range(100, 124))
    assert xchacha20_encrypt(k, 1, n24, b"") == b""
    for length in (0, 1, 15, 16, 17, 63, 64, 65, 1000):
        pt = bytes((i * 29 + 7) & 0xFF for i in range(length))
        aad = b"aad-" + pt[: min(length, 19)]
        subkey, n12 = xchacha20_subkey_and_nonce(k, n24)
        assert xchacha20_encrypt(k, 1, n24, pt) == chacha20_encrypt(subkey, 1, n12, pt)
        ct_tag = xchacha20_poly1305_seal(k, n24, pt, aad)
        assert len(ct_tag) == length + POLY1305_TAG_SIZE
        assert xchacha20_poly1305_open(k, n24, ct_tag, aad) == pt
        try:
            xchacha20_poly1305_open(k, n24, ct_tag, aad + b"\x00")
            raise AssertionError("expected auth_failed on wrong AAD")
        except SpecError as err:
            assert err.code == "auth_failed"


# ---------------------------------------------------------------------------
# Vector suite construction.


def _seed(tag):
    return hashlib.sha256(("meshvpn/sealedbox/v2/vector/" + tag).encode("ascii")).digest()


def _expect_open_error(recipient_sk, sealed, purpose, network_id, recipient_id, generation, code):
    try:
        sealedbox_open(recipient_sk, sealed, purpose, network_id, recipient_id, generation)
    except SpecError as err:
        assert err.code == code, f"expected {code}, got {err.code}"
        return
    raise AssertionError(f"expected error {code}, but open succeeded")


def _make_low_order_case(name, comment, epk, recipient_sk, recipient_pk, purpose, network_id, recipient_id, generation):
    # Seal a valid Poly1305 tag under the all-zero shared secret so that an
    # implementation only passes if it explicitly rejects low-order shared secrets.
    assert x25519(recipient_sk, epk) == b"\x00" * BOX_KEY_SIZE
    aad = sealedbox_aad(purpose, network_id, recipient_id, generation)
    key = sealedbox_derive_key(b"\x00" * BOX_KEY_SIZE, epk, recipient_pk)
    sealed = epk + xchacha20_poly1305_seal(key, NONCE_ZERO, b"low-order", aad)
    _expect_open_error(
        recipient_sk, sealed, purpose, network_id, recipient_id, generation, "low_order_epk"
    )
    return {
        "name": name,
        "comment": comment,
        "input": {
            "recipient_sk": recipient_sk.hex(),
            "recipient_pk": recipient_pk.hex(),
            "purpose": purpose,
            "network_id": network_id.hex(),
            "recipient_id": recipient_id.hex(),
            "generation": generation,
            "sealed": sealed.hex(),
        },
        "expect": {"error": "low_order_epk"},
    }


def build_suite():
    net_a = _seed("network-a")
    net_b = _seed("network-b")
    node_id_1 = _seed("node-1")
    node_id_2 = _seed("node-2")
    auth_id_1 = _seed("authority-1")[:16]
    auth_id_2 = _seed("authority-2")

    r_sk_1 = _seed("recipient-sk-1")
    r_pk_1 = x25519(r_sk_1, BASEPOINT)
    r_sk_2 = _seed("recipient-sk-2")
    r_pk_2 = x25519(r_sk_2, BASEPOINT)

    positive_specs = [
        {
            "name": "k_node_empty",
            "comment": "k-node purpose with empty plaintext and generation 0",
            "esk": _seed("esk-1"),
            "recipient_sk": r_sk_1,
            "recipient_pk": r_pk_1,
            "purpose": "k-node",
            "network_id": net_a,
            "recipient_id": node_id_1,
            "generation": 0,
            "plaintext": b"",
        },
        {
            "name": "k_node_1byte",
            "comment": "k-node purpose with 1-byte plaintext",
            "esk": _seed("esk-2"),
            "recipient_sk": r_sk_1,
            "recipient_pk": r_pk_1,
            "purpose": "k-node",
            "network_id": net_a,
            "recipient_id": node_id_1,
            "generation": 1,
            "plaintext": b"\x42",
        },
        {
            "name": "k_node_64bytes",
            "comment": "k-node purpose with 64-byte plaintext (exact ChaCha20 block boundary)",
            "esk": _seed("esk-3"),
            "recipient_sk": r_sk_1,
            "recipient_pk": r_pk_1,
            "purpose": "k-node",
            "network_id": net_a,
            "recipient_id": node_id_2,
            "generation": 7,
            "plaintext": bytes(range(64)),
        },
        {
            "name": "authority_secrets_32bytes",
            "comment": "authority-secrets purpose with 32-byte secret and 16-byte authority ID",
            "esk": _seed("esk-4"),
            "recipient_sk": r_sk_2,
            "recipient_pk": r_pk_2,
            "purpose": "authority-secrets",
            "network_id": net_b,
            "recipient_id": auth_id_1,
            "generation": 1,
            "plaintext": bytes((0xA0 + i) & 0xFF for i in range(32)),
        },
        {
            "name": "authority_secrets_1000bytes",
            "comment": "authority-secrets purpose with 1000-byte multi-block payload and >32-bit generation",
            "esk": _seed("esk-5"),
            "recipient_sk": r_sk_2,
            "recipient_pk": r_pk_2,
            "purpose": "authority-secrets",
            "network_id": net_b,
            "recipient_id": auth_id_2,
            "generation": 4294967297,
            "plaintext": bytes((i * 17 + 3) & 0xFF for i in range(1000)),
        },
    ]

    cases = []
    sealed_by_name = {}
    for spec in positive_specs:
        epk, aad, key, sealed = sealedbox_seal(
            spec["esk"],
            spec["recipient_pk"],
            spec["purpose"],
            spec["network_id"],
            spec["recipient_id"],
            spec["generation"],
            spec["plaintext"],
        )
        opened = sealedbox_open(
            spec["recipient_sk"],
            sealed,
            spec["purpose"],
            spec["network_id"],
            spec["recipient_id"],
            spec["generation"],
        )
        assert opened == spec["plaintext"], f"round-trip failed for {spec['name']}"
        assert len(sealed) == BOX_OVERHEAD + len(spec["plaintext"])
        sealed_by_name[spec["name"]] = (spec, sealed)
        cases.append(
            {
                "name": spec["name"],
                "comment": spec["comment"],
                "input": {
                    "esk": spec["esk"].hex(),
                    "recipient_sk": spec["recipient_sk"].hex(),
                    "recipient_pk": spec["recipient_pk"].hex(),
                    "purpose": spec["purpose"],
                    "network_id": spec["network_id"].hex(),
                    "recipient_id": spec["recipient_id"].hex(),
                    "generation": spec["generation"],
                    "plaintext": spec["plaintext"].hex(),
                },
                "expect": {
                    "epk": epk.hex(),
                    "aad": aad.hex(),
                    "key": key.hex(),
                    "sealed": sealed.hex(),
                },
            }
        )

    base_spec, base_sealed = sealed_by_name["k_node_64bytes"]
    empty_spec, empty_sealed = sealed_by_name["k_node_empty"]

    # Negative: bad_length
    for name, trunc, comment in (
        ("open_bad_length_31", base_sealed[:31], "31-byte truncated box (incomplete epk)"),
        ("open_bad_length_47", empty_sealed[:47], "47-byte truncated box (1 byte short of 48-byte overhead)"),
    ):
        _expect_open_error(
            base_spec["recipient_sk"],
            trunc,
            base_spec["purpose"],
            base_spec["network_id"],
            base_spec["recipient_id"],
            base_spec["generation"],
            "bad_length",
        )
        cases.append(
            {
                "name": name,
                "comment": comment,
                "input": {
                    "recipient_sk": base_spec["recipient_sk"].hex(),
                    "recipient_pk": base_spec["recipient_pk"].hex(),
                    "purpose": base_spec["purpose"],
                    "network_id": base_spec["network_id"].hex(),
                    "recipient_id": base_spec["recipient_id"].hex(),
                    "generation": base_spec["generation"],
                    "sealed": trunc.hex(),
                },
                "expect": {"error": "bad_length"},
            }
        )

    # Negative: low_order_epk
    ord8_a, ord8_b = curve25519_order8_points()
    low_order_points = [
        ("open_low_order_epk_zero", b"\x00" * 32, "epk is all-zero point"),
        ("open_low_order_epk_one", (1).to_bytes(32, "little"), "epk is u=1 (order 4)"),
        ("open_low_order_epk_order8_a", ord8_a, "epk is first order-8 Curve25519 point"),
        ("open_low_order_epk_order8_b", ord8_b, "epk is second order-8 Curve25519 point"),
        ("open_low_order_epk_p_minus_1", (P25519 - 1).to_bytes(32, "little"), "epk is u=p-1 (order 4 on twist)"),
        ("open_low_order_epk_p", P25519.to_bytes(32, "little"), "epk is non-canonical u=p (0 mod p)"),
        ("open_low_order_epk_p_plus_1", (P25519 + 1).to_bytes(32, "little"), "epk is non-canonical u=p+1 (1 mod p)"),
        ("open_low_order_epk_zero_msb", b"\x00" * 31 + b"\x80", "epk is zero with ignored high bit set"),
    ]
    for name, epk_pt, comment in low_order_points:
        cases.append(
            _make_low_order_case(
                name,
                comment,
                epk_pt,
                base_spec["recipient_sk"],
                base_spec["recipient_pk"],
                base_spec["purpose"],
                base_spec["network_id"],
                base_spec["recipient_id"],
                base_spec["generation"],
            )
        )

    # Negative: auth_failed
    flip_last = base_sealed[:-1] + bytes([base_sealed[-1] ^ 0x01])
    flip_epk = bytes([base_sealed[0] ^ 0x01]) + base_sealed[1:]
    flip_ct = base_sealed[:32] + bytes([base_sealed[32] ^ 0x01]) + base_sealed[33:]
    for name, bad_box, comment in (
        ("open_auth_failed_flip_last_byte", flip_last, "flipped last byte (Poly1305 tag)"),
        ("open_auth_failed_flip_epk_byte", flip_epk, "flipped first byte of epk"),
        ("open_auth_failed_flip_ct_byte", flip_ct, "flipped first byte of ciphertext"),
    ):
        _expect_open_error(
            base_spec["recipient_sk"],
            bad_box,
            base_spec["purpose"],
            base_spec["network_id"],
            base_spec["recipient_id"],
            base_spec["generation"],
            "auth_failed",
        )
        cases.append(
            {
                "name": name,
                "comment": comment,
                "input": {
                    "recipient_sk": base_spec["recipient_sk"].hex(),
                    "recipient_pk": base_spec["recipient_pk"].hex(),
                    "purpose": base_spec["purpose"],
                    "network_id": base_spec["network_id"].hex(),
                    "recipient_id": base_spec["recipient_id"].hex(),
                    "generation": base_spec["generation"],
                    "sealed": bad_box.hex(),
                },
                "expect": {"error": "auth_failed"},
            }
        )

    # Negative: wrong_aad (mismatched purpose, generation, recipient_id, network_id)
    wrong_aad_variants = [
        (
            "open_wrong_aad_purpose",
            "open k-node box with purpose authority-secrets",
            "authority-secrets",
            base_spec["network_id"],
            base_spec["recipient_id"],
            base_spec["generation"],
        ),
        (
            "open_wrong_aad_generation",
            "open k-node box with generation 8 instead of 7",
            base_spec["purpose"],
            base_spec["network_id"],
            base_spec["recipient_id"],
            base_spec["generation"] + 1,
        ),
        (
            "open_wrong_aad_recipient_id",
            "open k-node box with different recipient_id",
            base_spec["purpose"],
            base_spec["network_id"],
            base_spec["recipient_id"][:-1] + bytes([base_spec["recipient_id"][-1] ^ 0x01]),
            base_spec["generation"],
        ),
        (
            "open_wrong_aad_network_id",
            "open k-node box with different network_id",
            base_spec["purpose"],
            base_spec["network_id"][:-1] + bytes([base_spec["network_id"][-1] ^ 0x01]),
            base_spec["recipient_id"],
            base_spec["generation"],
        ),
    ]
    for name, comment, w_purpose, w_net, w_rec, w_gen in wrong_aad_variants:
        _expect_open_error(
            base_spec["recipient_sk"],
            base_sealed,
            w_purpose,
            w_net,
            w_rec,
            w_gen,
            "auth_failed",
        )
        cases.append(
            {
                "name": name,
                "comment": comment,
                "input": {
                    "recipient_sk": base_spec["recipient_sk"].hex(),
                    "recipient_pk": base_spec["recipient_pk"].hex(),
                    "purpose": w_purpose,
                    "network_id": w_net.hex(),
                    "recipient_id": w_rec.hex(),
                    "generation": w_gen,
                    "sealed": base_sealed.hex(),
                },
                "expect": {"error": "wrong_aad"},
            }
        )

    names = [c["name"] for c in cases]
    assert len(names) == len(set(names)), "duplicate case name"

    return {
        "suite": "sealedbox/sealedbox",
        "version": 1,
        "spec": "docs/adr/0020-sealed-box-format.md",
        "generator": "spec/vectors/sealedbox/gen_reference.py",
        "description": "Anonymous X25519 + HKDF-SHA256 + XChaCha20-Poly1305 sealed box v2 with context-bound AAD.",
        "cases": cases,
    }


def main():
    self_test()
    doc = build_suite()
    rendered = json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=False) + "\n"

    if len(sys.argv) == 1:
        sys.stdout.write(rendered)
        return

    if len(sys.argv) == 2 and sys.argv[1] == "--check":
        target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sealedbox.json")
        try:
            with open(target, "r", encoding="utf-8") as f:
                existing = f.read()
        except FileNotFoundError:
            sys.stderr.write("stale vectors\n")
            sys.exit(1)
        if existing != rendered:
            sys.stderr.write("stale vectors\n")
            sys.exit(1)
        return

    sys.stderr.write("usage: gen_reference.py [--check]\n")
    sys.exit(2)


if __name__ == "__main__":
    main()

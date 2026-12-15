#!/usr/bin/env python3
"""Reference generator for Ed25519 key admission and signature-free identity.

Writes (next to this script):
- key_admission.json       ADR-0017 section 1, CONTROL_PLANE section 3.5 rule 6
- signature_identity.json  ADR-0017 section 2, CONTROL_PLANE section 3.5 rule 7

Independent of the Go implementation under test (AGENTS.md section 4): plain
stdlib Python, edwards25519 arithmetic written from RFC 8032 section 5.1
(affine twisted Edwards addition, which is complete because d is not a
square). Self-checks: RFC 8032 section 7.1 public keys and signatures are
recomputed from their secret keys; every signature put into the identity
suite is checked with a ZIP 215 verifier written here (cofactored equation,
lax point decoding, S < L).

Deterministic: fixed inputs (RFC 8032 test secrets, which are public), no
randomness, no clock.

Usage: python3 -I gen_key_admission.py           # rewrite the JSON files
       python3 -I gen_key_admission.py --check   # exit 1 if a file differs
"""

import hashlib
import json
import os
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/crypto/gen_key_admission.py"

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1)


def inv(x):
    return pow(x, P - 2, P)


def add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * inv(1 + t) % P
    y3 = (y1 * y2 + x1 * x2) * inv(1 - t) % P
    return (x3, y3)


def neg(p1):
    return ((-p1[0]) % P, p1[1])


def mul(k, p1):
    r = IDENTITY
    while k:
        if k & 1:
            r = add(r, p1)
        p1 = add(p1, p1)
        k >>= 1
    return r


def sqrt_ratio(u, v):
    """Return x with x^2 * v == u (x even), or None if u/v is not a square."""
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    vx2 = v * x * x % P
    if vx2 == u % P:
        pass
    elif vx2 == (-u) % P:
        x = x * SQRT_M1 % P
    else:
        return None
    if x & 1:
        x = P - x
    return x % P


def decode_lax(b):
    """ZIP 215 / filippo.io/edwards25519 SetBytes decoding.

    Accepts y >= p (reduced mod p) and x = 0 with the sign bit set. Returns
    None if the bytes do not name a curve point.
    """
    assert len(b) == 32
    n = int.from_bytes(b, "little")
    sign = n >> 255
    y = (n & ((1 << 255) - 1)) % P
    x = sqrt_ratio((y * y - 1) % P, (D * y * y + 1) % P)
    if x is None:
        return None
    if sign:
        x = (-x) % P
    return (x, y)


def encode(p1):
    x, y = p1
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


GY = 4 * inv(5) % P
B = decode_lax(GY.to_bytes(32, "little"))
assert B is not None and mul(L, B) == IDENTITY


def admission(b):
    """ADR-0017 section 1, checks in order; returns error code or None."""
    if len(b) != 32:
        return "bad_length"
    pt = decode_lax(b)
    if pt is None:
        return "not_on_curve"
    if encode(pt) != b:
        return "non_canonical"
    if mul(8, pt) == IDENTITY:
        return "small_order"
    return None


# ---- RFC 8032 signing and ZIP 215 verification ---------------------------

def sha512_int(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_of(seed):
    a, _ = expand(seed)
    return encode(mul(a, B))


def sign_rfc8032(seed, msg):
    a, prefix = expand(seed)
    pub = encode(mul(a, B))
    r = sha512_int(prefix, msg) % L
    rb = encode(mul(r, B))
    k = sha512_int(rb, pub, msg) % L
    return rb + ((r + k * a) % L).to_bytes(32, "little")


def sign_with_r(seed, msg, r_bytes, r_scalar):
    """Signature with a chosen R encoding; R must decode to [r_scalar]B + T
    for some small-order T (cofactored verification ignores T)."""
    a, _ = expand(seed)
    pub = encode(mul(a, B))
    k = sha512_int(r_bytes, pub, msg) % L
    return r_bytes + ((r_scalar + k * a) % L).to_bytes(32, "little")


def verify_zip215(pub, msg, sig):
    A = decode_lax(pub)
    R = decode_lax(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= L:
        return False
    k = sha512_int(sig[:32], pub, msg) % L
    lhs = mul(8, mul(s, B))
    rhs = mul(8, add(R, mul(k, A)))
    return lhs == rhs


RFC8032 = [  # (name, secret key, public key, message, signature) from RFC 8032 section 7.1
    ("rfc8032-test1",
     "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("rfc8032-test2",
     "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("rfc8032-test3",
     "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def self_test():
    for name, sk, pk, msg, sig in RFC8032:
        sk, pk, msg, sig = (bytes.fromhex(v) for v in (sk, pk, msg, sig))
        assert public_of(sk) == pk, name
        assert sign_rfc8032(sk, msg) == sig, name
        assert verify_zip215(pk, msg, sig), name
        bad = bytearray(sig)
        bad[0] ^= 1
        assert not verify_zip215(pk, msg, bytes(bad)), name


# ---- torsion subgroup -----------------------------------------------------

def torsion_points():
    """All 8 small-order points as [j]T8, j = 0..7, T8 of order 8."""
    y = 2
    while True:
        q = decode_lax(y.to_bytes(32, "little"))
        if q is not None:
            t = mul(L, q)
            if mul(4, t) != IDENTITY:
                break
        y += 1
    pts = [mul(j, t) for j in range(8)]
    assert len(set(pts)) == 8 and all(mul(8, x) == IDENTITY for x in pts)
    return pts, t


def order(pt):
    for n in (1, 2, 4, 8):
        if mul(n, pt) == IDENTITY:
            return n
    raise AssertionError("not small order")


# ---- key_admission.json ---------------------------------------------------

def le(n):
    return n.to_bytes(32, "little")


def gen_key_admission():
    pts, t8 = torsion_points()
    cases = []

    def case(name, key, comment, expect_err):
        got = admission(key)
        assert got == expect_err, (name, got, expect_err)
        exp = {"error": expect_err} if expect_err else {"admissible": True}
        cases.append({"name": name, "comment": comment,
                      "input": {"public_key": key.hex()}, "expect": exp})

    # 1. small-order points, canonical encodings, sorted by encoding
    small = sorted((encode(p1), order(p1)) for p1 in pts)
    for i, (enc, n) in enumerate(small):
        case("small-order-%d" % i, enc,
             "canonical encoding of a point of order %d" % n, "small_order")

    # 2. non-canonical encodings
    case("non-canonical-y-eq-p", le(P),
         "y = p, i.e. y = 0 unreduced (point of order 4)", "non_canonical")
    case("non-canonical-y-eq-p-plus-1", le(P + 1),
         "y = p + 1, i.e. the identity with unreduced y", "non_canonical")
    case("non-canonical-identity-neg-zero", le(1 | (1 << 255)),
         "identity (x = 0, y = 1) with the sign bit set (\"-0\")", "non_canonical")
    case("non-canonical-order2-neg-zero", le((P - 1) | (1 << 255)),
         "(0, -1) with the sign bit set (\"-0\")", "non_canonical")
    found = 0
    for yy in range(2, 19):  # p + yy < 2^255 for yy <= 18
        q = decode_lax(le(P + yy))
        if q is None or mul(8, q) == IDENTITY:
            continue
        for sign in (0, 1):
            case("non-canonical-y-eq-p-plus-%d%s" % (yy, "-sign" if sign else ""),
                 le((P + yy) | (sign << 255)),
                 "y = p + %d unreduced; the point is not of small order, "
                 "so only canonicality rejects it" % yy, "non_canonical")
        found += 1
        if found == 2:
            break
    assert found == 2

    # 3. not on the curve
    found = 0
    for yy in range(2, 100):
        if decode_lax(le(yy)) is None:
            case("not-on-curve-y-%d" % yy, le(yy),
                 "(y^2 - 1) / (d y^2 + 1) is not a square mod p", "not_on_curve")
            found += 1
            if found == 2:
                break
    yy = P - 2
    while decode_lax(le(yy)) is not None:
        yy -= 1
    case("not-on-curve-y-near-p", le(yy | (1 << 255)),
         "y = p - %d with sign bit; not on the curve" % (P - yy), "not_on_curve")

    # 4. admissible keys
    for name, _sk, pk, _m, _s in RFC8032:
        case(name, bytes.fromhex(pk), "RFC 8032 section 7.1 public key", None)
    case("basepoint", encode(B), "the RFC 8032 base point B", None)
    case("mixed-order", encode(add(B, t8)),
         "B + T8 (T8 of order 8): mixed order, [8]P != identity, admitted "
         "(ADR-0017: only small order is rejected)", None)
    case("rfc8032-test1-plus-torsion",
         encode(add(decode_lax(bytes.fromhex(RFC8032[0][2])), pts[4])),
         "RFC 8032 test 1 key plus the order-2 point (0, -1): mixed order, admitted",
         None)

    # 5. length
    case("too-short", bytes(31), "31 bytes", "bad_length")

    write("key_admission.json", {
        "suite": "crypto/key_admission",
        "version": 1,
        "spec": "docs/CONTROL_PLANE.md §3.5 rule 6; ADR-0017",
        "generator": GEN,
        "description": "Admission of a declared Ed25519 public key (AddKey, node "
                       "certificate, any certified role). Checks in order: length "
                       "(bad_length), decodes to a curve point with lax ZIP 215 "
                       "decoding (not_on_curve), re-encoding equals input "
                       "(non_canonical), [8]P != identity (small_order). The first "
                       "failing check gives the error code.",
        "cases": cases,
    })


# ---- signature_identity.json ---------------------------------------------

def cbor_head(major, n):
    assert n < 2**16
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    return bytes([major << 5 | 25]) + n.to_bytes(2, "big")


def cbor_bytes(b):
    return cbor_head(2, len(b)) + b


def blake2b_256(b):
    return hashlib.blake2b(b, digest_size=32).digest()


UNSIGNED_FIELDS = [  # illustrative AUM-like record: {1: version, 2: kind, 3: prev}
    (1, cbor_head(0, 1)),
    (2, cbor_head(0, 7)),
    (3, cbor_bytes(bytes([0x11]) * 32)),
]


def record(sig_entries):
    fields = list(UNSIGNED_FIELDS)
    if sig_entries is not None:
        arr = cbor_head(4, len(sig_entries))
        for kid, sig in sig_entries:
            arr += cbor_head(4, 2) + cbor_bytes(kid) + cbor_bytes(sig)
        fields.append((23, arr))
    out = cbor_head(5, len(fields))
    for k, v in fields:  # keys are < 24, so numeric order is bytewise order
        out += cbor_head(0, k) + v
    return out


def normalise(entries, msg):
    best = {}
    for kid, sig in entries:
        if not verify_zip215(kid, msg, sig):
            continue
        if kid not in best or sig < best[kid]:
            best[kid] = sig
    return [(k, best[k]) for k in sorted(best)]


def gen_signature_identity():
    seed_a = bytes.fromhex(RFC8032[0][1])
    seed_b = bytes.fromhex(RFC8032[1][1])
    pub_a = public_of(seed_a)
    pub_b = public_of(seed_b)
    unsigned = record(None)
    ident = blake2b_256(unsigned)
    msg = ident  # CONTROL_PLANE section 2: the signed message is hash(record without signatures)

    a_scalar, prefix = expand(seed_a)
    pts, _t8 = torsion_points()
    t4 = next(p1 for p1 in pts if order(p1) == 4)

    sig_std = sign_rfc8032(seed_a, msg)
    r_ident_neg0 = le(1 | (1 << 255))  # identity, "-0"
    r_ident_p1 = le(P + 1)            # identity, y = p + 1
    r_ident = encode(IDENTITY)          # identity, canonical
    sig_neg0 = sign_with_r(seed_a, msg, r_ident_neg0, 0)
    sig_p1 = sign_with_r(seed_a, msg, r_ident_p1, 0)
    sig_ident = sign_with_r(seed_a, msg, r_ident, 0)
    r_std = sha512_int(prefix, msg) % L
    sig_mixed = sign_with_r(seed_a, msg, encode(add(mul(r_std, B), t4)), r_std)
    sig_b = sign_rfc8032(seed_b, msg)
    sig_bad = bytearray(sig_std)
    sig_bad[40] ^= 0x01
    sig_bad = bytes(sig_bad)

    variants = [sig_std, sig_neg0, sig_p1, sig_ident, sig_mixed]
    assert len(set(variants)) == len(variants)
    assert len({s[:32] for s in variants}) == len(variants)
    for s in variants + [sig_b]:
        assert len(s) == 64
    assert verify_zip215(pub_b, msg, sig_b)
    assert not verify_zip215(pub_a, msg, sig_bad)
    # the three identity-R signatures name the same point R with different bytes
    assert decode_lax(r_ident_neg0) == decode_lax(r_ident_p1) == decode_lax(r_ident) == IDENTITY

    cases = []

    def case(name, comment, entries):
        valid = [verify_zip215(k, msg, s) for k, s in entries]
        norm = normalise(entries, msg)
        signed = record(entries)
        assert signed != unsigned
        cases.append({
            "name": name,
            "comment": comment,
            "input": {"record": signed.hex()},
            "expect": {
                "unsigned_record": unsigned.hex(),
                "identity_hash": ident.hex(),
                "signatures_valid": valid,
                "normalized_signatures": [
                    {"key_id": k.hex(), "signature": s.hex()} for k, s in norm],
            },
        })

    case("rfc8032-signature", "deterministic RFC 8032 signature by key A",
         [(pub_a, sig_std)])
    case("r-identity-neg-zero",
         "R = identity encoded as x = 0 with sign bit (\"-0\"), non-canonical; "
         "S = k*a mod L; ZIP 215 valid", [(pub_a, sig_neg0)])
    case("r-identity-y-above-p",
         "R = identity encoded with y = p + 1, non-canonical; same point R as "
         "r-identity-neg-zero, different bytes; ZIP 215 valid", [(pub_a, sig_p1)])
    case("r-identity-canonical",
         "R = identity, canonical encoding (small-order R); ZIP 215 valid",
         [(pub_a, sig_ident)])
    case("r-mixed-order",
         "R = rB + T4 (order-4 torsion added to the RFC 8032 nonce point), "
         "S recomputed; ZIP 215 valid", [(pub_a, sig_mixed)])
    case("unnormalized-set",
         "multi-signed: duplicate and extra signatures by A, one by B, unsorted; "
         "normalised to one signature per key_id (smallest bytes), sorted",
         [(pub_b, sig_b), (pub_a, sig_p1), (pub_a, sig_std), (pub_a, sig_std),
          (pub_a, sig_mixed)])
    case("invalid-signature-dropped",
         "an invalid signature (bit flip in S) is dropped by normalisation; "
         "identity is unchanged", [(pub_a, sig_bad), (pub_a, sig_neg0)])

    write("signature_identity.json", {
        "suite": "crypto/signature_identity",
        "version": 1,
        "spec": "docs/CONTROL_PLANE.md §2, §3.5 rule 7; ADR-0017",
        "generator": GEN,
        "description": "Record identity never depends on signature bytes. 'record' is "
                       "canonical CBOR of an illustrative AUM-like map whose field 23 "
                       "is an array of [key_id, signature] (key_id = public key here; "
                       "the normative Signature layout belongs to the chain spec). "
                       "unsigned_record = record without field 23; "
                       "identity_hash = BLAKE2b-256(unsigned_record), which is also "
                       "the signed message. Signatures are ZIP 215; several use a "
                       "non-canonical or small-order R. Normalisation: drop invalid, "
                       "keep the smallest valid signature per key_id, sort by key_id.",
        "cases": cases,
    })


# ---- output ---------------------------------------------------------------

OUTPUTS = {}


def write(name, doc):
    OUTPUTS[name] = json.dumps(doc, indent=2) + "\n"


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit("usage: gen_key_admission.py [--check]")
    self_test()
    gen_key_admission()
    gen_signature_identity()
    fail = False
    for name, text in OUTPUTS.items():
        path = os.path.join(OUT, name)
        if check:
            try:
                with open(path) as f:
                    same = f.read() == text
            except FileNotFoundError:
                same = False
            if not same:
                print("gen_key_admission: %s differs from generator output" % path)
                fail = True
        else:
            with open(path, "w") as f:
                f.write(text)
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()

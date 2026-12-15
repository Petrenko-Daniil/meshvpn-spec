#!/usr/bin/env python3
"""Reference generator for spec/vectors/crypto/*.json.

Independent of the Go implementation under test (AGENTS.md section 4).

Sources:
- ed25519_rfc8032.json: RFC 8032 section 7.1 values, transcribed below. If the
  third-party `cryptography` package (OpenSSL) is importable, every case is
  cross-checked: public key derived from the secret, deterministic signature
  recomputed and compared. Negative cases (bit flips, S + L) are derived with
  plain integer arithmetic.
- ed25519_zip215.json: the 196 small-order / non-canonical cases from
  ZIP 215 (https://zips.z.cash/zip-0215), as published in the zcash
  ed25519-zebra test suite and copied into
  github.com/hdevalence/ed25519consensus@v0.2.0/zip215_test.go. They are read
  from that file (path given on the command line). Message is b"Zcash"; all
  must be ACCEPTED under ZIP 215. Many are rejected by RFC 8032 strict
  verifiers (OpenSSL); when `cryptography` is available that strict result is
  recorded in each case comment for information only.
- blake2b_256.json: hashlib.blake2b(digest_size=32) (stdlib).
- hkdf_sha256.json: RFC 5869 appendix A test cases 1-3, recomputed with
  stdlib hmac and asserted equal to the published OKM.

Usage: python3 -I gen_reference.py <path/to/ed25519consensus/zip215_test.go>
Writes JSON next to this script.
"""

import hashlib
import hmac
import json
import os
import re
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
L = 2**252 + 27742317777372353535851937790883648493

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519 as c_ed
    from cryptography.exceptions import InvalidSignature
except ImportError:  # cross-check is optional
    c_ed = None


def write(name, suite, spec, description, cases):
    doc = {
        "suite": suite,
        "version": 1,
        "spec": spec,
        "generator": "spec/vectors/crypto/gen_reference.py",
        "description": description,
        "cases": cases,
    }
    with open(os.path.join(OUT, name), "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")


# ---- RFC 8032 section 7.1 ------------------------------------------------

RFC8032 = [
    ("rfc8032-test1",
     "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("rfc8032-test2",
     "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("rfc8032-test3",
     "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("rfc8032-test1024",
     "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
     "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
     "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03"),
    ("rfc8032-test-sha-abc",
     "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]


def cross_check_rfc(seed, pub, msg, sig):
    if c_ed is None:
        return
    sk = c_ed.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
    got_pub = sk.public_key().public_bytes_raw().hex()
    assert got_pub == pub, ("public key mismatch", seed)
    got_sig = sk.sign(bytes.fromhex(msg)).hex()
    assert got_sig == sig, ("signature mismatch", seed)


def strict_verify(pub, msg, sig):
    """RFC 8032 / OpenSSL verdict, or None if unavailable."""
    if c_ed is None:
        return None
    try:
        pk = c_ed.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub))
        pk.verify(bytes.fromhex(sig), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def gen_rfc8032():
    cases = []
    for name, seed, pub, msg, sig in RFC8032:
        assert len(seed) == 64 and len(pub) == 64 and len(sig) == 128
        assert len(msg) % 2 == 0
        cross_check_rfc(seed, pub, msg, sig)
        cases.append({
            "name": name,
            "input": {"seed": seed, "public_key": pub, "message": msg},
            "expect": {"signature": sig, "valid": True},
        })
    assert len(RFC8032[3][3]) == 2046  # TEST 1024 message is 1023 bytes

    # Negative cases derived from TEST 2.
    _, seed, pub, msg, sig = RFC8032[1]
    raw = bytearray(bytes.fromhex(sig))
    raw[0] ^= 0x01
    cases.append({
        "name": "neg-test2-flip-r-bit",
        "comment": "TEST 2 signature with bit 0 of R flipped.",
        "input": {"public_key": pub, "message": msg, "signature": raw.hex()},
        "expect": {"valid": False},
    })
    raw = bytearray(bytes.fromhex(sig))
    raw[40] ^= 0x01
    cases.append({
        "name": "neg-test2-flip-s-bit",
        "comment": "TEST 2 signature with one bit of S flipped.",
        "input": {"public_key": pub, "message": msg, "signature": raw.hex()},
        "expect": {"valid": False},
    })
    cases.append({
        "name": "neg-test2-wrong-message",
        "comment": "TEST 2 signature over message 0x73 instead of 0x72.",
        "input": {"public_key": pub, "message": "73", "signature": sig},
        "expect": {"valid": False},
    })
    s = int.from_bytes(bytes.fromhex(sig)[32:], "little")
    s_plus_l = s + L
    assert s_plus_l < 2**256
    noncanon = bytes.fromhex(sig)[:32] + s_plus_l.to_bytes(32, "little")
    cases.append({
        "name": "neg-test2-s-plus-l",
        "comment": "TEST 2 with S replaced by S+L (non-canonical scalar). "
                   "Both RFC 8032 and ZIP 215 require S < L.",
        "input": {"public_key": pub, "message": msg, "signature": noncanon.hex()},
        "expect": {"valid": False},
    })
    write("ed25519_rfc8032.json", "crypto/ed25519-rfc8032",
          "docs/CONTROL_PLANE.md §2; RFC 8032 §7.1",
          "Ed25519 sign/verify. Positive cases are RFC 8032 section 7.1 "
          "TEST 1, 2, 3, 1024, SHA(abc); input.seed is the RFC 'SECRET KEY'. "
          "Negative cases are derived from TEST 2.",
          cases)


def gen_zip215(path):
    src = open(path).read()
    pairs = re.findall(r'\{\s*"([0-9a-f]{64})",\s*"([0-9a-f]{128})",\s*\}', src)
    assert len(pairs) == 196, len(pairs)
    cases = []
    msg = b"Zcash"
    for i, (vk, sig) in enumerate(pairs):
        strict = strict_verify(vk, msg, sig)
        comment = "ed25519-zebra ZIP 215 small-order case %d" % i
        if strict is not None:
            comment += "; RFC 8032 strict (OpenSSL) verdict: %s" % (
                "accept" if strict else "reject")
        cases.append({
            "name": "zip215-%03d" % i,
            "comment": comment,
            "input": {"public_key": vk, "message": msg.hex(), "signature": sig},
            "expect": {"valid": True},
        })
    write("ed25519_zip215.json", "crypto/ed25519-zip215",
          "docs/CONTROL_PLANE.md §2; ZIP 215",
          "Small-order and non-canonical point encodings that ZIP 215 "
          "verification must accept (all nodes must agree). Source: zcash "
          "ed25519-zebra test vectors as copied in "
          "github.com/hdevalence/ed25519consensus@v0.2.0/zip215_test.go.",
          cases)


def gen_blake2b():
    inputs = [
        ("empty", b""),
        ("abc", b"abc"),
        ("fox", b"The quick brown fox jumps over the lazy dog"),
        ("byte-00", b"\x00"),
        ("seq-0-255", bytes(range(256))),
        ("block-128-zeros", bytes(128)),
        ("block-129-ff", b"\xff" * 129),
    ]
    cases = []
    for name, data in inputs:
        cases.append({
            "name": name,
            "input": {"data": data.hex()},
            "expect": {"hash": hashlib.blake2b(data, digest_size=32).hexdigest()},
        })
    # Well-known published value, guards against a broken stdlib.
    assert cases[0]["expect"]["hash"] == (
        "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
    write("blake2b_256.json", "crypto/blake2b-256",
          "docs/CONTROL_PLANE.md §2",
          "Unkeyed BLAKE2b with 32-byte digest (RFC 7693, digest_size=32 in "
          "the parameter block; NOT a truncated BLAKE2b-512).",
          cases)


def hkdf_sha256(ikm, salt, info, n):
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return prk, out[:n]


def gen_hkdf():
    tcs = [
        ("rfc5869-tc1", bytes([0x0b] * 22), bytes(range(0x00, 0x0d)),
         bytes(range(0xf0, 0xfa)), 42,
         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
         "34007208d5b887185865"),
        ("rfc5869-tc2", bytes(range(0x00, 0x50)), bytes(range(0x60, 0xb0)),
         bytes(range(0xb0, 0x100)), 82,
         "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
         "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
         "cc30c58179ec3e87c14c01d5c1f3434f1d87"),
        ("rfc5869-tc3", bytes([0x0b] * 22), b"", b"", 42,
         "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
         "9d201395faa4b61a96c8"),
    ]
    cases = []
    for name, ikm, salt, info, n, okm in tcs:
        _, got = hkdf_sha256(ikm, salt, info, n)
        assert got.hex() == okm, name
        cases.append({
            "name": name,
            "input": {"ikm": ikm.hex(), "salt": salt.hex(), "info": info.hex(),
                      "length": n},
            "expect": {"okm": okm},
        })
    write("hkdf_sha256.json", "crypto/hkdf-sha256",
          "docs/CONTROL_PLANE.md §4.8; RFC 5869 appendix A",
          "HKDF-SHA256 extract+expand, RFC 5869 test cases 1-3 "
          "(published OKM, recomputed with stdlib hmac).",
          cases)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    gen_rfc8032()
    gen_zip215(sys.argv[1])
    gen_blake2b()
    gen_hkdf()
    print("cryptography cross-check:", "yes" if c_ed else "no (not installed)")


if __name__ == "__main__":
    main()

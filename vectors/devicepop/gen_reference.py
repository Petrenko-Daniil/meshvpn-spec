#!/usr/bin/env python3
"""Independent reference generator for the sealed device view and the GetBundle PoP.

Specification: spec/bundle/README.md §5.4 (device-view), spec/proto/authority/README.md
§4.4, §4.4a, §5.4.1 (pop-challenge, BundlePop), ADR-0036, ADR-0020 (sealed box v2).

Suites written next to this file:
- view.json  sealed device view (`device-view`): seal/open of canonical ClientView bytes
- pop.json   GetBundle PoP: `pop-challenge` box, request_hash/proof derivation, and the
             authority-side verification of a challenge response against the pending store

Primitives (X25519, HKDF, XChaCha20-Poly1305, sealed box v2 AAD) are reused from the independent
reference in spec/vectors/sealedbox/gen_reference.py, loaded by file path. BLAKE2b-256 and
HMAC-SHA256 come from hashlib/hmac. Nothing here calls the Go code.

Python 3 standard library only.

Usage:
    python3 -I spec/vectors/devicepop/gen_reference.py            # print both suites
    python3 -I spec/vectors/devicepop/gen_reference.py --write    # rewrite view.json and pop.json
    python3 -I spec/vectors/devicepop/gen_reference.py --check    # exit 1 if any file is stale
"""

import hashlib
import hmac
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.dirname(HERE)
GEN = "spec/vectors/devicepop/gen_reference.py"
SPEC_VIEW = "spec/bundle/README.md §5.4, §6.1"
SPEC_POP = "spec/proto/authority/README.md §4.4, §4.4a, §5.4.1"

U64_MAX_ALLOWED = (1 << 63) - 1


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SB = _load("sealedbox_ref", os.path.join(VECTORS, "sealedbox", "gen_reference.py"))
SpecError = SB.SpecError
BASEPOINT = SB.BASEPOINT
x25519 = SB.x25519
lp = SB.lp
label = SB.label


def u64(n):
    if isinstance(n, bool) or not isinstance(n, int) or n < 0 or n > U64_MAX_ALLOWED:
        raise SpecError("bad_value")
    return n.to_bytes(8, "big")


def seed(tag):
    return hashlib.sha256(("meshvpn/devicepop/v1/vector/" + tag).encode("ascii")).digest()


def pub(sk):
    return x25519(sk, BASEPOINT)


# ---------------------------------------------------------------------------
# device-view (spec/bundle/README.md §5.4)


def view_aad(network_id, device_id, seq):
    return SB.sealedbox_aad("device-view", network_id, device_id, seq)


def view_seal(esk, device_pk, network_id, device_id, seq, view_cbor):
    _, _, _, boxed = SB.sealedbox_seal(esk, device_pk, "device-view", network_id, device_id, seq, view_cbor)
    return boxed


def view_open(device_sk, sealed, network_id, device_id, seq, purpose="device-view"):
    return SB.sealedbox_open(device_sk, sealed, purpose, network_id, device_id, seq)


# ---------------------------------------------------------------------------
# pop-challenge (spec/proto/authority/README.md §4.4a, §5.4.1)


def challenge_aad(network_id, device_id, expires_at):
    return SB.sealedbox_aad("pop-challenge", network_id, device_id, expires_at)


def challenge_seal(esk, device_pk, network_id, device_id, expires_at, nonce):
    if len(nonce) != 32:
        raise SpecError("bad_length")
    _, _, _, boxed = SB.sealedbox_seal(esk, device_pk, "pop-challenge", network_id, device_id, expires_at, nonce)
    return boxed


def challenge_open(device_sk, sealed, network_id, device_id, expires_at, purpose="pop-challenge"):
    return SB.sealedbox_open(device_sk, sealed, purpose, network_id, device_id, expires_at)


def request_hash(network_id, audience_kind, audience_id, known_seq, known_bundle_hash,
                 known_chain_head, known_ops_digest, known_op_count):
    msg = (
        label("bundle-pop-req")
        + lp(network_id)
        + u64(audience_kind)
        + lp(audience_id)
        + u64(known_seq)
        + lp(known_bundle_hash)
        + lp(known_chain_head)
        + lp(known_ops_digest)
        + u64(known_op_count)
    )
    return hashlib.blake2b(msg, digest_size=32).digest()


def pop_proof(nonce, challenge_id, expires_at, req_hash):
    if len(nonce) != 32 or len(challenge_id) != 16 or len(req_hash) != 32:
        raise SpecError("bad_length")
    msg = label("bundle-pop") + lp(challenge_id) + u64(expires_at) + req_hash
    return hmac.new(nonce, msg, hashlib.sha256).digest()


def verify_pop(store, now, audience_id, pop_challenge_id, pop_proof_bytes, req_hash, store_key=None):
    """Authority-side check of §4.4 step 2..6 for one Pop.

    `store` is the pending entry for `pop_challenge_id` (dict with device_id, nonce, expires_at) or
    None when the id is unknown or already consumed. The lookup itself deletes the entry (single use),
    which the vector cannot show; the caller passes the state as it was at lookup time.
    Returns "ok" or the error code.
    """
    if store is None:
        return "pop_invalid"
    if now > store["expires_at"]:
        return "pop_expired"
    if store["device_id"] != audience_id:
        return "pop_invalid"
    want = pop_proof(store["nonce"], pop_challenge_id, store["expires_at"], req_hash)
    if not hmac.compare_digest(want, pop_proof_bytes):
        return "pop_invalid"
    return "ok"


# ---------------------------------------------------------------------------
# Fixtures


NETWORK_A = seed("network-a")[:32]
NETWORK_B = seed("network-b")[:32]
DEVICE_1 = seed("device-1")[:16]
DEVICE_2 = seed("device-2")[:16]
BUNDLE_HASH = seed("bundle-hash")
CHAIN_HEAD = seed("chain-head")
OPS_DIGEST = seed("ops-digest")
EXPIRES_AT = 1800000060
SEQ = 7


def clientview_cbor():
    """Canonical ClientView bytes from the existing standalone view vectors (case 'logical')."""
    with open(os.path.join(VECTORS, "bundle", "clientview.json"), "r", encoding="utf-8") as f:
        doc = json.load(f)
    for c in doc["cases"]:
        if c["name"] == "logical":
            return bytes.fromhex(c["input"]["cbor"])
    raise AssertionError("bundle/clientview.json has no case 'logical'")


def hx(b):
    return b.hex()


def case(name, comment, inp, expect):
    return {"name": name, "comment": comment, "input": inp, "expect": expect}


# ---------------------------------------------------------------------------
# view.json


def build_view():
    view = clientview_cbor()
    dev_sk = seed("device-sk-1")
    dev_pk = pub(dev_sk)
    other_sk = seed("device-sk-2")
    other_pk = pub(other_sk)
    esk = seed("esk-view-1")
    sealed = view_seal(esk, dev_pk, NETWORK_A, DEVICE_1, SEQ, view)
    # sanity: the reference opens its own box
    assert view_open(dev_sk, sealed, NETWORK_A, DEVICE_1, SEQ) == view

    base_in = {
        "device_sk": hx(dev_sk),
        "device_pk": hx(dev_pk),
        "network_id": hx(NETWORK_A),
        "device_id": hx(DEVICE_1),
        "seq": SEQ,
        "sealed": hx(sealed),
    }

    cases = []
    cases.append(case(
        "seal_open_clientview",
        "ClientView sealed to Device.box_key with purpose device-view, generation = Seq; open returns the canonical view bytes",
        {"esk": hx(esk), "device_pk": hx(dev_pk), "network_id": hx(NETWORK_A), "device_id": hx(DEVICE_1),
         "seq": SEQ, "view_cbor": hx(view)},
        {"ok": True, "aad": hx(view_aad(NETWORK_A, DEVICE_1, SEQ)), "sealed": hx(sealed),
         "view_cbor": hx(view)},
    ))
    cases.append(case(
        "open_clientview",
        "open the sealed view with the device's private key (the recipient side)",
        dict(base_in), {"ok": True, "view_cbor": hx(view)},
    ))

    def neg(name, comment, inp, code):
        cases.append(case(name, comment, inp, {"error": code}))

    neg("open_wrong_device_key", "another device's X25519 key cannot open the view",
        {**base_in, "device_sk": hx(other_sk)}, "auth_failed")
    tampered = bytearray(sealed)
    tampered[40] ^= 0x01
    neg("open_tampered_ciphertext", "one bit flipped in the ciphertext (inside the view body)",
        {**base_in, "sealed": hx(bytes(tampered))}, "auth_failed")
    tampered_tag = bytearray(sealed)
    tampered_tag[-1] ^= 0x80
    neg("open_tampered_tag", "one bit flipped in the Poly1305 tag",
        {**base_in, "sealed": hx(bytes(tampered_tag))}, "auth_failed")
    tampered_epk = bytearray(sealed)
    tampered_epk[0] ^= 0x01
    neg("open_tampered_epk", "one bit flipped in the ephemeral public key",
        {**base_in, "sealed": hx(bytes(tampered_epk))}, "auth_failed")
    neg("open_wrong_purpose_device_creds", "view box opened with purpose device-creds (purpose confusion)",
        {**base_in, "purpose": "device-creds"}, "wrong_aad")
    neg("open_wrong_purpose_pop_challenge", "view box opened with purpose pop-challenge",
        {**base_in, "purpose": "pop-challenge"}, "wrong_aad")
    neg("open_wrong_seq", "bundle Seq 8 instead of the sealed 7 (view moved to another bundle)",
        {**base_in, "seq": SEQ + 1}, "wrong_aad")
    neg("open_wrong_device_id", "view of device 1 presented as device 2 (wrong recipient id)",
        {**base_in, "device_id": hx(DEVICE_2)}, "wrong_aad")
    neg("open_wrong_network", "view moved to another network",
        {**base_in, "network_id": hx(NETWORK_B)}, "wrong_aad")
    neg("open_truncated", "box shorter than the 48-byte overhead",
        {**base_in, "sealed": hx(sealed[:47])}, "bad_length")
    neg("open_low_order_epk", "all-zero ephemeral key (low-order point) is rejected before AEAD",
        {**base_in, "sealed": hx(bytes(32) + sealed[32:])}, "low_order_epk")
    neg("seal_bad_device_pk_length", "device box_key of 31 bytes cannot seal",
        {"esk": hx(esk), "device_pk": hx(dev_pk[:31]), "network_id": hx(NETWORK_A),
         "device_id": hx(DEVICE_1), "seq": SEQ, "view_cbor": hx(view)}, "bad_length")

    return {
        "suite": "devicepop/view",
        "version": 1,
        "spec": SPEC_VIEW,
        "generator": GEN,
        "description": "Sealed device view (purpose device-view, sealed box v2, ADR-0020): seal of canonical "
                       "ClientView bytes to Device.box_key and the negative cases of open (wrong key, tampering, "
                       "purpose/seq/device/network confusion, truncation). The plaintext is the canonical "
                       "ClientView of bundle/clientview.json case 'logical'. Expect fields: ok/view_cbor for "
                       "success, error for failure.",
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# pop.json


def build_pop():
    nonce = seed("pop-nonce-1")
    challenge_id = seed("pop-challenge-id-1")[:16]
    dev_sk = seed("device-sk-1")
    dev_pk = pub(dev_sk)
    other_sk = seed("device-sk-2")
    other_pk = pub(other_sk)
    other_nonce = seed("pop-nonce-2")

    esk = seed("esk-pop-1")
    box = challenge_seal(esk, dev_pk, NETWORK_A, DEVICE_1, EXPIRES_AT, nonce)
    assert len(box) == 80
    assert challenge_open(dev_sk, box, NETWORK_A, DEVICE_1, EXPIRES_AT) == nonce

    # Request fields of a typical GetBundle: known state of a device with a previous bundle.
    req = dict(
        network_id=NETWORK_A, audience_kind=1, audience_id=DEVICE_1, known_seq=SEQ,
        known_bundle_hash=BUNDLE_HASH, known_chain_head=CHAIN_HEAD, known_ops_digest=OPS_DIGEST,
        known_op_count=12,
    )
    rh = request_hash(**req)
    proof = pop_proof(nonce, challenge_id, EXPIRES_AT, rh)

    def req_json(r):
        return {
            "network_id": hx(r["network_id"]), "audience_kind": r["audience_kind"],
            "audience_id": hx(r["audience_id"]), "known_seq": r["known_seq"],
            "known_bundle_hash": hx(r["known_bundle_hash"]), "known_chain_head": hx(r["known_chain_head"]),
            "known_ops_digest": hx(r["known_ops_digest"]), "known_op_count": r["known_op_count"],
        }

    cases = []

    # --- challenge box -------------------------------------------------------------
    cases.append(case(
        "challenge_seal_open",
        "authority seals the 32-byte nonce to Device.box_key (purpose pop-challenge, generation = ExpiresAt); 80-byte box",
        {"esk": hx(esk), "device_pk": hx(dev_pk), "network_id": hx(NETWORK_A), "device_id": hx(DEVICE_1),
         "expires_at": EXPIRES_AT, "nonce": hx(nonce)},
        {"ok": True, "box": hx(box), "box_length": 80, "aad": hx(challenge_aad(NETWORK_A, DEVICE_1, EXPIRES_AT))},
    ))
    base_c = {"device_sk": hx(dev_sk), "network_id": hx(NETWORK_A), "device_id": hx(DEVICE_1),
              "expires_at": EXPIRES_AT, "box": hx(box)}
    cases.append(case("challenge_open", "device opens the box with its key and purpose pop-challenge",
                      dict(base_c), {"ok": True, "nonce": hx(nonce)}))

    def neg_c(name, comment, inp, code):
        cases.append(case(name, comment, inp, {"error": code}))

    neg_c("challenge_open_wrong_device_key", "challenge for device 1 opened with device 2's key",
          {**base_c, "device_sk": hx(other_sk)}, "auth_failed")
    tb = bytearray(box)
    tb[60] ^= 0x04
    neg_c("challenge_tampered", "one bit flipped in the boxed nonce", {**base_c, "box": hx(bytes(tb))}, "auth_failed")
    neg_c("challenge_wrong_purpose_device_view", "pop-challenge box opened with purpose device-view",
          {**base_c, "purpose": "device-view"}, "wrong_aad")
    neg_c("challenge_wrong_expires_at", "box replayed with a different ExpiresAt (generation)",
          {**base_c, "expires_at": EXPIRES_AT + 60}, "wrong_aad")
    neg_c("challenge_for_other_device", "challenge issued to device 1 presented as device 2 (recipient_id)",
          {**base_c, "device_id": hx(DEVICE_2)}, "wrong_aad")
    neg_c("challenge_wrong_network", "challenge moved to another network",
          {**base_c, "network_id": hx(NETWORK_B)}, "wrong_aad")

    # --- request_hash and proof ----------------------------------------------------
    cases.append(case(
        "proof_full_request",
        "request_hash and proof for a GetBundle with all known_* fields present",
        {"nonce": hx(nonce), "challenge_id": hx(challenge_id), "expires_at": EXPIRES_AT, **req_json(req)},
        {"request_hash": hx(rh), "proof": hx(proof)},
    ))
    empty_req = dict(req, known_seq=0, known_bundle_hash=b"", known_chain_head=b"", known_ops_digest=b"",
                     known_op_count=0)
    cases.append(case(
        "proof_omitted_known_fields",
        "omitted KnownSeq/KnownOpCount encode as 0 and omitted hashes as empty byte strings",
        {"nonce": hx(nonce), "challenge_id": hx(challenge_id), "expires_at": EXPIRES_AT, **req_json(empty_req)},
        {"request_hash": hx(request_hash(**empty_req)),
         "proof": hx(pop_proof(nonce, challenge_id, EXPIRES_AT, request_hash(**empty_req)))},
    ))

    def neg_p(name, comment, inp, code):
        cases.append(case(name, comment, inp, {"error": code}))

    base_p = {"nonce": hx(nonce), "challenge_id": hx(challenge_id), "expires_at": EXPIRES_AT, **req_json(req)}
    neg_p("proof_out_of_range_known_seq", "KnownSeq = 2^63 is outside 0..2^63-1 (bad_value before hashing)",
          {**base_p, "known_seq": 1 << 63}, "bad_value")
    neg_p("proof_out_of_range_expires_at", "ExpiresAt = 2^63 is outside 0..2^63-1",
          {**base_p, "expires_at": 1 << 63}, "bad_value")

    # Proof checks: recompute with the tampered input and compare with the proof of the valid request.
    def tamper(desc, **chg):
        r = dict(req, **chg)
        h = request_hash(**r)
        return h, pop_proof(nonce, challenge_id, EXPIRES_AT, h)

    # The device sent `proof`, computed over the ORIGINAL request; the request fields below are as
    # received by the authority (altered in flight). The authority recomputes over what it received.
    variants = [
        ("proof_wrong_nonce", "proof computed with another device's nonce", dict(nonce=other_nonce)),
        ("proof_request_known_seq_altered", "KnownSeq changed in flight (TLS proxy rewrite)", dict(known_seq=SEQ - 1)),
        ("proof_request_audience_altered", "Audience.ID changed to device 2 in flight", dict(audience_id=DEVICE_2)),
        ("proof_request_chain_head_altered", "KnownChainHead changed in flight", dict(known_chain_head=OPS_DIGEST)),
        ("proof_request_op_count_altered", "KnownOpCount changed in flight", dict(known_op_count=13)),
    ]
    for name, comment, chg in variants:
        if "nonce" in chg:
            # the authority's nonce differs from the one the device used
            cases.append(case(name, comment,
                              {"authority_nonce": hx(other_nonce), "challenge_id": hx(challenge_id),
                               "expires_at": EXPIRES_AT, **req_json(req), "proof": hx(proof)},
                              {"verify": "pop_invalid"}))
            assert pop_proof(other_nonce, challenge_id, EXPIRES_AT, rh) != proof
            continue
        r = dict(req, **chg)
        assert pop_proof(nonce, challenge_id, EXPIRES_AT, request_hash(**r)) != proof, name
        cases.append(case(name, comment,
                          {"authority_nonce": hx(nonce), "challenge_id": hx(challenge_id),
                           "expires_at": EXPIRES_AT, **req_json(r), "proof": hx(proof)},
                          {"verify": "pop_invalid"}))

    # --- authority verification state machine (§4.4 steps 2..6) ---------------------
    def verify_case(name, comment, store, now, aud_id, pop_id, pop_proof_b, expect, req_r=req):
        rh_v = request_hash(**req_r)
        inp = {
            "store": None if store is None else {
                "device_id": hx(store["device_id"]), "nonce": hx(store["nonce"]),
                "expires_at": store["expires_at"]},
            "now": now,
            "audience_id": hx(aud_id),
            "challenge_id": hx(pop_id),
            "proof": hx(pop_proof_b),
            **{k: (hx(v) if isinstance(v, bytes) else v) for k, v in req_json(req_r).items() if k not in ("audience_id",)},
            "request_hash_check": hx(rh_v),
        }
        got = verify_pop(store, now, aud_id, pop_id, pop_proof_b, rh_v)
        assert got == expect["verify"], (name, got)
        cases.append(case(name, comment, inp, expect))

    entry = {"device_id": DEVICE_1, "nonce": nonce, "expires_at": EXPIRES_AT}
    good_proof = proof
    verify_case("verify_ok", "valid response inside the TTL", entry, EXPIRES_AT - 30, DEVICE_1,
                 challenge_id, good_proof, {"verify": "ok"})
    verify_case("verify_ok_at_expiry", "now == ExpiresAt is still valid (now <= ExpiresAt)", entry,
                EXPIRES_AT, DEVICE_1, challenge_id, good_proof, {"verify": "ok"})
    verify_case("verify_replayed", "the same response after the challenge was consumed (entry deleted at first lookup)",
                None, EXPIRES_AT - 30, DEVICE_1, challenge_id, good_proof, {"verify": "pop_invalid"})
    verify_case("verify_unknown_challenge", "ChallengeID never issued by this authority", None,
                EXPIRES_AT - 30, DEVICE_1, seed("unknown-challenge")[:16], good_proof, {"verify": "pop_invalid"})
    verify_case("verify_expired", "response one second after ExpiresAt", entry, EXPIRES_AT + 1, DEVICE_1,
                challenge_id, good_proof, {"verify": "pop_expired"})
    verify_case("verify_challenge_for_other_device",
                "challenge issued to device 2 (store entry) answered for device 1 request",
                {"device_id": DEVICE_2, "nonce": nonce, "expires_at": EXPIRES_AT}, EXPIRES_AT - 30, DEVICE_1,
                challenge_id, good_proof, {"verify": "pop_invalid"})
    verify_case("verify_wrong_device_key", "response computed from a nonce sealed to another device key",
                {"device_id": DEVICE_1, "nonce": other_nonce, "expires_at": EXPIRES_AT}, EXPIRES_AT - 30, DEVICE_1,
                challenge_id, good_proof, {"verify": "pop_invalid"})
    verify_case("verify_flipped_proof_bit", "proof with one flipped bit",
                entry, EXPIRES_AT - 30, DEVICE_1, challenge_id,
                bytes([good_proof[0] ^ 0x01]) + good_proof[1:], {"verify": "pop_invalid"})
    verify_case("verify_wrong_request", "valid proof presented with a request that changed KnownOpCount",
                entry, EXPIRES_AT - 30, DEVICE_1, challenge_id, good_proof, {"verify": "pop_invalid"},
                req_r=dict(req, known_op_count=13))

    return {
        "suite": "devicepop/pop",
        "version": 1,
        "spec": SPEC_POP,
        "generator": GEN,
        "description": "GetBundle proof of possession (ADR-0036): pop-challenge sealed box (80 bytes), "
                       "request_hash = BLAKE2b-256 over bundle-pop-req fields, proof = HMAC-SHA256(nonce, "
                       "bundle-pop ‖ challenge_id ‖ expires_at ‖ request_hash), and the authority verification "
                       "order (unknown or consumed -> pop_invalid, now > expires_at -> pop_expired, device "
                       "mismatch -> pop_invalid, proof mismatch -> pop_invalid). Inputs with store=null model a "
                       "consumed or unknown challenge.",
        "cases": cases,
    }


def render(doc):
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def suites():
    return {"view.json": render(build_view()), "pop.json": render(build_pop())}


def main():
    out = suites()
    args = sys.argv[1:]
    if not args:
        for name, text in out.items():
            sys.stdout.write("# " + name + "\n" + text)
        return
    if args == ["--write"]:
        for name, text in out.items():
            with open(os.path.join(HERE, name), "w", encoding="utf-8") as f:
                f.write(text)
        return
    if args == ["--check"]:
        bad = False
        for name, text in out.items():
            try:
                with open(os.path.join(HERE, name), "r", encoding="utf-8") as f:
                    existing = f.read()
            except FileNotFoundError:
                existing = None
            if existing != text:
                sys.stderr.write("stale vectors: " + name + "\n")
                bad = True
        sys.exit(1 if bad else 0)
    sys.stderr.write("usage: gen_reference.py [--write | --check]\n")
    sys.exit(2)


if __name__ == "__main__":
    main()

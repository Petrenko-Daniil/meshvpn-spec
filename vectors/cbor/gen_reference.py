#!/usr/bin/env python3
"""Independent reference generator for spec/vectors/cbor/canonical.json.

Standard library only. CBOR is encoded by hand here (no CBOR library and no
Go code), so the vectors check the Go implementation against a second,
independent reading of RFC 8949 section 4.2 (Core Deterministic Encoding) and
of the MeshVPN record profile (docs/CONTROL_PLANE.md section 2):

  * every head uses the shortest form (integers, lengths);
  * definite lengths only;
  * map keys sorted by bytewise lexicographic order of their encodings,
    no duplicates;
  * no floating-point values, no tags, simple values only false/true/null;
  * text strings are valid UTF-8;
  * map keys are integers, byte strings or text strings only;
  * negative integers fit in a signed 64-bit integer (>= -2^63), so every
    integer maps to a uint64 or int64 in Go, Kotlin and the like;
  * exactly one data item, no trailing bytes.

Negative cases are hand-written byte strings; the small checker below
assigns them their error codes, and the script asserts that the code
matches the one the case was written for.

Record schema canonicality (ADR-0016 amendment of 2026-12-11) is a
separate suite, spec/vectors/cbor/records.json: a record is accepted only in
the one form its encoder produces, so a missing required field, an explicit
empty optional field or a null in a known field are rejected with
non_canonical_record. The schema checker below states these rules directly,
without encoding anything back.

Run:  python3 spec/vectors/cbor/gen_reference.py > spec/vectors/cbor/canonical.json
      python3 spec/vectors/cbor/gen_reference.py --records > spec/vectors/cbor/records.json
"""

import json
import struct
import sys

# ---------------------------------------------------------------- encoder


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 1 << 8:
        return bytes([major << 5 | 24, n])
    if n < 1 << 16:
        return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 1 << 32:
        return bytes([major << 5 | 26]) + struct.pack(">I", n)
    if n < 1 << 64:
        return bytes([major << 5 | 27]) + struct.pack(">Q", n)
    raise ValueError("integer out of range")


def enc(v):
    """Encode a typed value (see value notation in the suite description)."""
    (kind, x), = v.items()
    if kind == "uint":
        return head(0, int(x))
    if kind == "nint":
        n = int(x)
        assert n < 0
        return head(1, -1 - n)
    if kind == "bytes":
        b = bytes.fromhex(x)
        return head(2, len(b)) + b
    if kind == "text":
        b = x.encode("utf-8")
        return head(3, len(b)) + b
    if kind == "array":
        return head(4, len(x)) + b"".join(enc(e) for e in x)
    if kind == "map":
        items = sorted((enc(k), enc(val)) for k, val in x)
        keys = [k for k, _ in items]
        assert len(set(keys)) == len(keys), "duplicate key in value"
        return head(5, len(items)) + b"".join(k + val for k, val in items)
    if kind == "bool":
        return b"\xf5" if x else b"\xf4"
    if kind == "null":
        return b"\xf6"
    raise ValueError(kind)


# ---------------------------------------------------------------- checker


class Bad(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(b):
    pos = item(b, 0)
    if pos != len(b):
        raise Bad("trailing_bytes")


def need(b, pos, n):
    if pos + n > len(b):
        raise Bad("truncated")


def arg(b, pos):
    """Return (major, ai, value, new_pos) for the head at pos."""
    need(b, pos, 1)
    ib = b[pos]
    major, ai = ib >> 5, ib & 31
    pos += 1
    if ai < 24:
        return major, ai, ai, pos
    if ai == 31:
        if major in (2, 3, 4, 5):
            raise Bad("indefinite_length")
        raise Bad("malformed")  # 0x1f/0x3f/0xdf: invalid; 0xff: stray break
    if ai > 27:
        raise Bad("malformed")
    size = 1 << (ai - 24)
    need(b, pos, size)
    val = int.from_bytes(b[pos:pos + size], "big")
    pos += size
    if major == 7:
        return major, ai, val, pos
    if val < (24 if size == 1 else 1 << (4 * size)):
        raise Bad("non_minimal")
    return major, ai, val, pos


def item(b, pos):
    major, ai, val, pos = arg(b, pos)
    if major == 0:
        return pos
    if major == 1:
        if val >= 1 << 63:
            raise Bad("int_range")
        return pos
    if major in (2, 3):
        need(b, pos, val)
        if major == 3:
            try:
                b[pos:pos + val].decode("utf-8")
            except UnicodeDecodeError:
                raise Bad("invalid_utf8")
        return pos + val
    if major == 4:
        for _ in range(val):
            pos = item(b, pos)
        return pos
    if major == 5:
        prev = None
        for _ in range(val):
            start = pos
            if pos < len(b) and b[pos] >> 5 not in (0, 1, 2, 3):
                raise Bad("key_type")
            pos = item(b, pos)
            key = b[start:pos]
            if prev is not None:
                if key == prev:
                    raise Bad("duplicate_key")
                if key < prev:
                    raise Bad("key_order")
            prev = key
            pos = item(b, pos)
        return pos
    if major == 6:
        raise Bad("tag")
    # major 7
    if ai in (25, 26, 27):
        raise Bad("float")
    if ai == 24:
        if val < 32:
            raise Bad("malformed")  # simple value in the wrong form
        raise Bad("simple_value")
    if val in (20, 21, 22):
        return pos
    raise Bad("simple_value")


# ---------------------------------------------------------------- cases

U = lambda n: {"uint": n if n < 1 << 63 else str(n)}  # noqa: E731
N = lambda n: {"nint": n}  # noqa: E731
T = lambda s: {"text": s}  # noqa: E731
B = lambda h: {"bytes": h}  # noqa: E731


def M(*pairs):
    return {"map": [list(p) for p in pairs]}


def A(*xs):
    return {"array": list(xs)}


VALUE_CASES = [
    # integer sizes: every boundary of the head encoding
    ("uint_0", U(0), ""),
    ("uint_23", U(23), "largest immediate value"),
    ("uint_24", U(24), "smallest one-byte argument"),
    ("uint_255", U(255), ""),
    ("uint_256", U(256), "smallest two-byte argument"),
    ("uint_65535", U(65535), ""),
    ("uint_65536", U(65536), "smallest four-byte argument"),
    ("uint_4294967295", U(4294967295), ""),
    ("uint_4294967296", U(4294967296), "smallest eight-byte argument"),
    ("uint_max", U((1 << 64) - 1), "2^64-1, written as a decimal string in JSON"),
    ("nint_1", N(-1), ""),
    ("nint_24", N(-24), ""),
    ("nint_25", N(-25), ""),
    ("nint_256", N(-256), ""),
    ("nint_257", N(-257), ""),
    ("nint_65537", N(-65537), ""),
    ("nint_int64_min", N(-(1 << 63)), "-2^63"),
    # strings
    ("bytes_empty", B(""), ""),
    ("bytes_23", B("ab" * 23), ""),
    ("bytes_24", B("ab" * 24), "length moves to a one-byte argument"),
    ("bytes_256", B("00" * 256), "length moves to a two-byte argument"),
    ("text_empty", T(""), ""),
    ("text_ascii", T("meshvpn"), ""),
    ("text_utf8", T("привет ☃"), "multi-byte UTF-8, length counts bytes"),
    ("text_24", T("x" * 24), ""),
    # simple values
    ("false", {"bool": False}, ""),
    ("true", {"bool": True}, ""),
    ("null", {"null": True}, ""),
    # arrays
    ("array_empty", A(), ""),
    ("array_mixed", A(U(1), T("a"), B("ff"), A(N(-1)), {"null": True}), ""),
    ("array_25", A(*[U(i) for i in range(25)]), "length uses a one-byte argument"),
    # maps and key ordering
    ("map_empty", M(), ""),
    ("map_int_keys_sorted",
     M((U(3), U(0)), (U(1), U(0)), (U(2), U(0))),
     "JSON lists keys unsorted on purpose; encoding sorts them"),
    ("map_key_order_bytewise",
     M((U(100), T("100")), (T("aa"), U(0)), (N(-1), T("-1")), (U(10), T("10")),
       (T("z"), U(1)), (B(""), U(2))),
     "RFC 8949 4.2.1 bytewise order: 0a < 1864 < 20 < 40 < 617a < 626161; "
     "the older length-first rule (RFC 7049 3.9) would put -1 before 100"),
    ("map_key_order_24",
     M((U(24), U(0)), (U(23), U(0)), (U(0), U(0))),
     "key 24 (1818) sorts after 23 (17)"),
    ("map_key_order_text_prefix",
     M((T("ab"), U(0)), (T("a"), U(0)), (T("b"), U(0))),
     "shorter text sorts first because its length byte is smaller"),
    ("map_nested",
     M((U(2), M((U(2), U(1)), (U(1), M((U(9), A()), (U(0), B("00")))))),
       (U(1), A(M((U(1), T("x")), (U(0), T("y")))))),
     "nested maps are each sorted"),
    ("map_24_entries", M(*[(U(i), U(i)) for i in range(23, -1, -1)]),
     "map length uses a one-byte argument"),
]

NEGATIVE_CASES = [
    # name, hex, expected code, comment
    ("float16", "f93c00", "float", "1.0 as half precision"),
    ("float32", "fa3f800000", "float", "1.0 as single precision"),
    ("float64", "fb3ff0000000000000", "float", "1.0 as double precision"),
    ("float_in_map", "a2010102f90000", "float", "{1: 1, 2: 0.0}"),
    ("float_nan", "f97e00", "float", "NaN"),
    ("indefinite_bytes", "5f4101ff", "indefinite_length", ""),
    ("indefinite_text", "7f6161ff", "indefinite_length", ""),
    ("indefinite_array", "9f01ff", "indefinite_length", ""),
    ("indefinite_map", "bf0101ff", "indefinite_length", ""),
    ("duplicate_key", "a201010102", "duplicate_key", "{1: 1, 1: 2}"),
    ("duplicate_key_nested", "a101a2020102 02".replace(" ", ""), "duplicate_key", "{1: {2: 1, 2: 2}}"),
    ("duplicate_text_key", "a2616101616102", "duplicate_key", '{"a": 1, "a": 2}'),
    ("key_order", "a202010101", "key_order", "{2: 1, 1: 1}"),
    ("key_order_length_first", "a220001864 00".replace(" ", ""), "key_order",
     "{-1: 0, 100: 0} is length-first (RFC 7049) order, not bytewise"),
    ("non_minimal_uint8", "1817", "non_minimal", "23 with a one-byte argument"),
    ("non_minimal_uint16", "1900ff", "non_minimal", "255 with a two-byte argument"),
    ("non_minimal_uint32", "1a0000ffff", "non_minimal", ""),
    ("non_minimal_uint64", "1b00000000ffffffff", "non_minimal", ""),
    ("non_minimal_nint", "3800", "non_minimal", "-1 with a one-byte argument"),
    ("non_minimal_length", "580100", "non_minimal", "byte string length 1 with a one-byte argument"),
    ("non_minimal_map_len", "b8010101", "non_minimal", "map length 1 with a one-byte argument"),
    ("non_minimal_key", "a1180100", "non_minimal", "map key 1 with a one-byte argument"),
    ("key_type_array", "a18000", "key_type", "{[]: 0}: keys must be integers or strings"),
    ("key_type_map", "a1a000", "key_type", "{{}: 0}"),
    ("key_type_bool", "a1f500", "key_type", "{true: 0}"),
    ("key_type_null", "a1f600", "key_type", "{null: 0}"),
    ("nint_below_int64", "3b8000000000000000", "int_range", "-2^63-1"),
    ("nint_min_cbor", "3bffffffffffffffff", "int_range", "-2^64, the smallest CBOR integer"),
    ("tag", "c11a00000000", "tag", "tag 1 (epoch time): tags are not used in records"),
    ("undefined", "f7", "simple_value", ""),
    ("simple_32", "f820", "simple_value", ""),
    ("invalid_utf8", "61ff", "invalid_utf8", ""),
    ("trailing_bytes", "0000", "trailing_bytes", "two items"),
    ("truncated_head", "1a0000", "truncated", ""),
    ("truncated_string", "6361", "truncated", ""),
    ("truncated_map", "a201", "truncated", ""),
    ("empty_input", "", "truncated", ""),
    ("reserved_ai", "1c", "malformed", "additional information 28 is reserved"),
    ("stray_break", "ff", "malformed", ""),
]

# Records: the test schema "testrecord" (see suite description).
RECORD_CASES = [
    ("record_known_only", M((U(1), U(5)), (U(2), T("hi"))), [],
     {"a": 5, "b": "hi"}, "no unknown fields"),
    ("record_unknown_after", M((U(1), U(5)), (U(2), T("hi")), (U(7), B("ff")), (U(99), A(U(1), U(2)))),
     [7, 99], {"a": 5, "b": "hi"}, "a newer version added fields 7 and 99"),
    ("record_unknown_between", M((U(1), U(5)), (U(2), T("hi")), (U(5), T("x")), (U(3), B("00")), (U(24), M((U(1), {"bool": True})))),
     [5, 24], {"a": 5, "b": "hi", "c": "00"}, "unknown 5 sits between known 3 and 4; 24 has a two-byte key"),
    ("record_nested_unknown",
     M((U(1), U(1)), (U(2), T("")), (U(4), M((U(1), U(2)), (U(2), T("c")), (U(50), {"bool": True})))),
     [], {"a": 1, "b": ""},
     "the child record carries unknown field 50, which must survive too"),
    ("record_only_unknown", M((U(1), U(0)), (U(2), T("")), (U(1000), {"null": True})),
     [1000], {"a": 0, "b": ""}, ""),
]

RECORD_NEGATIVE = [
    ("record_negative_key", M((U(1), U(0)), (U(2), T("")), (N(-1), U(0))), "record_key",
     "record maps have unsigned integer keys only, also for unknown fields"),
    ("record_text_key", M((U(1), U(0)), (U(2), T("")), (T("x"), U(0))), "record_key", ""),
    ("record_type_mismatch", M((U(1), T("five")), (U(2), T(""))), "type",
     "field 1 must be an unsigned integer"),
    ("record_not_a_map", A(U(1)), "type", ""),
]


# ---------------------------------------------------------------- record schema
#
# A minimal decoder (input is already known to be canonical CBOR) and a
# checker for the "testrecord" schema:
#
#   {1: a uint (required), 2: b text (required),
#    3: c bytes (optional, omitted when empty),
#    4: child testrecord (optional, omitted when absent)}
#
# Rules, checked in two passes like a decoder would meet them:
#   1. type pass: the record is a map ("type"), keys are unsigned integers
#      ("record_key"), every known field that is not null has its schema
#      type ("type"); a child record is checked completely, recursively;
#   2. form pass ("non_canonical_record"): a known field is never null,
#      required fields are present, optional fields are absent rather than
#      empty. Unknown fields may hold any value, null included.


def dec(b, pos):
    """Decode the canonical item at pos into (kind, value), new_pos."""
    major, ai, val, pos = arg(b, pos)
    if major == 0:
        return ("uint", val), pos
    if major == 1:
        return ("nint", -1 - val), pos
    if major == 2:
        return ("bytes", b[pos:pos + val]), pos + val
    if major == 3:
        return ("text", b[pos:pos + val].decode("utf-8")), pos + val
    if major == 4:
        xs = []
        for _ in range(val):
            x, pos = dec(b, pos)
            xs.append(x)
        return ("array", xs), pos
    if major == 5:
        pairs = []
        for _ in range(val):
            k, pos = dec(b, pos)
            v, pos = dec(b, pos)
            pairs.append((k, v))
        return ("map", pairs), pos
    return ({20: "false", 21: "true", 22: "null"}[val], None), pos


TESTRECORD = {
    # key: (field kind, required)
    1: ("uint", True),
    2: ("text", True),
    3: ("bytes", False),
    4: ("record", False),
}


def record_types(x):
    kind, val = x
    if kind != "map":
        raise Bad("type")
    fields = {}
    for (kk, kv), v in val:
        if kk != "uint":
            raise Bad("record_key")
        fields[kv] = v
    for key, v in fields.items():
        if key not in TESTRECORD or v[0] == "null":
            continue
        want = TESTRECORD[key][0]
        if want == "record":
            check_record_value(v)
        elif v[0] != want:
            raise Bad("type")
    return fields


def check_record_value(x):
    fields = record_types(x)
    for key, (want, required) in TESTRECORD.items():
        if key not in fields:
            if required:
                raise Bad("non_canonical_record")
            continue
        kind, val = fields[key]
        if kind == "null":
            raise Bad("non_canonical_record")
        if not required and want == "bytes" and len(val) == 0:
            raise Bad("non_canonical_record")


def check_record(b):
    check(b)
    x, _ = dec(b, 0)
    check_record_value(x)


SCHEMA_CASES = [
    # name, value, expected error or None, unknown keys, known, comment
    ("record_required_zero_values", M((U(1), U(0)), (U(2), T(""))), None, [],
     {"a": 0, "b": ""}, "required fields are always present, even when zero"),
    ("record_nonempty_optional", M((U(1), U(0)), (U(2), T("")), (U(3), B("00"))), None, [],
     {"a": 0, "b": "", "c": "00"}, ""),
    ("record_unknown_null", M((U(1), U(0)), (U(2), T("")), (U(5), {"null": True})), None, [5],
     {"a": 0, "b": ""}, "null is fine in an unknown field: it is kept as raw bytes"),
    ("record_child_zero_values",
     M((U(1), U(1)), (U(2), T("")), (U(4), M((U(1), U(0)), (U(2), T(""))))), None, [],
     {"a": 1, "b": ""}, "a present child with zero values is not empty"),
    ("record_missing_required_b", M((U(1), U(1))), "non_canonical_record", None, None,
     "{1: 1}: field 2 is required; the encoder would add 2: \"\""),
    ("record_missing_required_a", M((U(2), T(""))), "non_canonical_record", None, None,
     "{2: \"\"}: field 1 is required"),
    ("record_empty_map", M(), "non_canonical_record", None, None, "{}"),
    ("record_only_unknown_fields", M((U(5), U(0))), "non_canonical_record", None, None,
     "unknown fields do not stand in for missing required ones"),
    ("record_empty_optional_bytes", M((U(1), U(1)), (U(2), T("")), (U(3), B(""))),
     "non_canonical_record", None, None,
     "{1: 1, 2: \"\", 3: h''}: an empty optional field must be omitted"),
    ("record_null_child", M((U(1), U(1)), (U(2), T("")), (U(4), {"null": True})),
     "non_canonical_record", None, None, "{..., 4: null}: an absent child is omitted, not null"),
    ("record_null_text", M((U(1), U(0)), (U(2), {"null": True})),
     "non_canonical_record", None, None, "{1: 0, 2: null}: null is not a text"),
    ("record_null_uint", M((U(1), {"null": True}), (U(2), T(""))),
     "non_canonical_record", None, None, "{1: null, 2: \"\"}"),
    ("record_null_bytes", M((U(1), U(0)), (U(2), T("")), (U(3), {"null": True})),
     "non_canonical_record", None, None, "{..., 3: null}"),
    ("record_nested_missing_required",
     M((U(1), U(1)), (U(2), T("")), (U(4), M((U(1), U(2))))),
     "non_canonical_record", None, None, "the child record lacks required field 2"),
    ("record_nested_empty_optional",
     M((U(1), U(1)), (U(2), T("")), (U(4), M((U(1), U(2)), (U(2), T("c")), (U(3), B(""))))),
     "non_canonical_record", None, None, "the child record has an explicit empty field 3"),
    ("record_nested_unknown_missing_required",
     M((U(1), U(1)), (U(2), T("")), (U(4), M((U(1), U(2)), (U(50), {"bool": True})))),
     "non_canonical_record", None, None,
     "the child keeps unknown field 50 but lacks required field 2"),
    ("record_nested_type_mismatch",
     M((U(1), U(1)), (U(2), T("")), (U(4), M((U(1), U(2)), (U(2), U(3))))),
     "type", None, None, "the child's field 2 must be a text"),
]


def records_suite():
    cases = []
    for name, v, code, unknown, known, comment in SCHEMA_CASES:
        b = enc(v)
        got = None
        try:
            check_record(b)
        except Bad as e:
            got = e.code
        assert got == code, (name, got, code)
        c = {"name": name}
        if comment:
            c["comment"] = comment
        c["input"] = {"schema": "testrecord", "cbor": b.hex()}
        if code:
            c["expect"] = {"error": code}
        else:
            c["expect"] = {"cbor": b.hex(), "known": known, "unknown_keys": unknown}
        cases.append(c)
    names = [c["name"] for c in cases]
    assert len(set(names)) == len(names)
    return {
        "suite": "cbor/records",
        "version": 1,
        "spec": "docs/adr/0016-canonical-cbor-rules.md (amendment 2026-12-11); docs/CONTROL_PLANE.md §2",
        "generator": "spec/vectors/cbor/gen_reference.py --records",
        "description": (
            "Schema canonicality of records: every input is canonical CBOR, but a record is "
            "accepted only in the one form its encoder produces, so decoding and re-encoding "
            "gives the input byte for byte. Schema testrecord as in cbor/canonical: "
            "{1: a uint (required), 2: b text (required), 3: c bytes (optional, omitted when "
            "empty), 4: child testrecord (optional, omitted when absent)}. A missing required "
            "field, an explicit empty optional field or null in a known field (also inside a "
            "child) is rejected with non_canonical_record; unknown fields may hold null. "
            "Accepted cases use the expect fields of cbor/canonical record cases "
            "(cbor = input.cbor, known, unknown_keys); rejected cases give expect.error."
        ),
        "cases": cases,
    }


def main():
    if sys.argv[1:] == ["--records"]:
        json.dump(records_suite(), sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
        return
    if sys.argv[1:]:
        sys.exit("usage: gen_reference.py [--records]")
    cases = []
    for name, v, comment in VALUE_CASES:
        b = enc(v)
        check(b)
        c = {"name": name}
        if comment:
            c["comment"] = comment
        c["input"] = {"value": v}
        c["expect"] = {"cbor": b.hex()}
        cases.append(c)
    for name, h, code, comment in NEGATIVE_CASES:
        b = bytes.fromhex(h)
        try:
            check(b)
        except Bad as e:
            assert e.code == code, (name, e.code, code)
        else:
            raise AssertionError(name + " unexpectedly valid")
        c = {"name": name}
        if comment:
            c["comment"] = comment
        c["input"] = {"cbor": h}
        c["expect"] = {"error": code}
        cases.append(c)
    for name, v, unknown, known, comment in RECORD_CASES:
        b = enc(v)
        check(b)
        c = {"name": name}
        if comment:
            c["comment"] = comment
        c["input"] = {"schema": "testrecord", "cbor": b.hex()}
        c["expect"] = {"cbor": b.hex(), "known": known, "unknown_keys": unknown}
        cases.append(c)
    for name, v, code, comment in RECORD_NEGATIVE:
        b = enc(v)
        check(b)  # canonical CBOR; the error comes from the record layer
        c = {"name": name}
        if comment:
            c["comment"] = comment
        c["input"] = {"schema": "testrecord", "cbor": b.hex()}
        c["expect"] = {"error": code}
        cases.append(c)

    names = [c["name"] for c in cases]
    assert len(set(names)) == len(names)

    suite = {
        "suite": "cbor/canonical",
        "version": 1,
        "spec": "docs/CONTROL_PLANE.md §2; RFC 8949 §4.2",
        "generator": "spec/vectors/cbor/gen_reference.py",
        "description": (
            "Canonical CBOR profile for signed records. "
            "Value cases: input.value is a typed value, expect.cbor its only valid encoding; "
            "decoding expect.cbor must give input.value back. Typed value notation: "
            '{"uint": n|"decimal"}, {"nint": n}, {"bytes": hex}, {"text": s}, {"bool": b}, '
            '{"null": true}, {"array": [v...]}, {"map": [[k, v]...]} (map entries are listed '
            "in arbitrary order). "
            "Negative cases: input.cbor must be rejected by the decoder with expect.error. "
            "Error codes: float, indefinite_length, duplicate_key, key_order, key_type, int_range, non_minimal, tag, "
            "simple_value, invalid_utf8, trailing_bytes, truncated, malformed, record_key, type. "
            "Record cases (input.schema = testrecord): a map with unsigned integer keys "
            "{1: a uint, 2: b text, 3: c bytes (optional), 4: child testrecord (optional)}; "
            "keys not in the schema are unknown fields and must be preserved, so re-encoding "
            "the decoded record gives expect.cbor (= input.cbor) byte for byte; "
            "expect.unknown_keys lists the unknown keys at top level, expect.known the known "
            "scalar fields (c as hex)."
        ),
        "cases": cases,
    }
    json.dump(suite, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

"""Generate signed .hpack and JWT fixtures with independent crypto libraries."""
import base64
import ctypes
import hashlib
import json
from pathlib import Path
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
TESTER = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


PUBLIC = public(KEY)
# RFC 7515 Appendix A.2 fixture key.
RSA_N = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
RSA_D = "X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqijwp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBznbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFzme1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q"
XXH3 = ctypes.CDLL("libxxhash.so.0").XXH3_64bits
XXH3.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
XXH3.restype = ctypes.c_uint64


def digest(body):
    return hashlib.sha256(body).digest()


def u64(n):
    return struct.pack("<Q", n)


def framed(domain, *parts):
    return digest(b"".join(u64(len(part)) + part for part in (domain, *parts)))


def checksum(body):
    return u64(XXH3(body, len(body)))


ED25519, ML_DSA_87 = 2, 3
V2 = b"hirsel.pack.v2\0"


def u32(n):
    return struct.pack("<I", n)


def padded(body):
    return body + bytes(-len(body) % 8)


def index_rows(rows, bad_offset=False):
    payload = bytearray()
    index, hashes = bytearray(), bytearray()
    bits = min(16, max(0, len(rows).bit_length() - 3))
    fan = [0] * (1 << bits)
    for name, kind, data in sorted(rows):
        offset = 2**64 - 8 if bad_offset else 24 + len(payload)
        payload += padded(data)
        index += struct.pack("<BBHI32sQII", kind, 0, 0, 0, name, offset, len(data), len(data))
        index += checksum(data)
        hashes += digest(data)
        fan[int.from_bytes(name[:2], "big") >> (16 - bits)] += 1
    count = 0
    for n in fan:
        count += n
        index += u32(count)
    index += bytes(32) + hashes
    fields = struct.pack("<QIIII", 24 + len(payload), len(rows), 1, bits, 0)
    return bytes(payload), bytes(index), fields


def auth_section(entries):
    auth = u32(len(entries)) + bytes(4)
    for algorithm, key_id, signature in entries:
        auth += bytes([algorithm]) + bytes(7) + key_id + u32(len(signature)) + bytes(4)
        auth += padded(signature)
    return auth


def corrupt_padding(entries, offset):
    encoded = bytearray(auth_section(entries))
    encoded[offset] = 1
    return bytes(encoded)


def pack(rows, *, signer=KEY, bad_signature=False, bad_offset=False, authenticators=None,
         message=V2, encode_auth=auth_section):
    """A FORMAT 2 signed pack: HEAD payload* ROWS FANO ORIG HASH AUTH TAIL."""
    head = b"HIRSELPK" + struct.pack("<IIII", 2, 0, 5, 0)
    payload, index, fields = index_rows(rows, bad_offset)
    root = digest(head + index + fields)
    signature = signer.sign(message + root)
    if bad_signature:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    entries = [(ED25519, public(signer), signature)]
    if authenticators is not None:
        entries = authenticators(root, entries)
    auth = encode_auth(entries)
    sealed = index + auth + fields + root
    return head + payload + sealed + checksum(head + sealed) + b"HPACKEND", 24 + len(payload)


def legacy_pack(rows, *, signer=KEY):
    """The retired FORMAT 1 layout, with its fixed Ed25519 seal in the tail."""
    head = b"HIRSELPK" + struct.pack("<IIII", 1, 0, 4, 0)
    payload, index, fields = index_rows(rows)
    root = digest(head + index + fields)
    signature = signer.sign(b"hirsel.pack.v1\0" + root)
    tail = fields + root + bytes([2]) + bytes(7) + signature
    return head + payload + index + tail + checksum(head + index + tail) + b"HPACKEND"


def base64url(body):
    return base64.urlsafe_b64encode(body).rstrip(b"=").decode()


def rsa_fixture():
    def integer(text):
        return int.from_bytes(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)), "big")

    n, d, e = integer(RSA_N), integer(RSA_D), 65537
    p, q = rsa.rsa_recover_prime_factors(n, e, d)
    return rsa.RSAPrivateNumbers(
        p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q),
        rsa.rsa_crt_iqmp(p, q), rsa.RSAPublicNumbers(e, n)
    ).private_key()


def jwt(*, alg="EdDSA", kid="fixture", signer=KEY, **overrides):
    claims = dict(
        iss="https://issuer.example",
        aud="cache-test",
        sub="workload-fixture",
        iat=1700000000,
        exp=4102444800,
        repository_id="17",
        workflow_ref="owner/repo/.github/workflows/build.yml@refs/heads/main",
        ref="refs/heads/main",
        event_name="push",
    )
    claims.update(overrides)
    claims = {key: value for key, value in claims.items() if value is not None}
    header = json.dumps(dict(alg=alg, kid=kid), separators=(",", ":")).encode()
    msg = base64url(header) + "." + base64url(
        json.dumps(claims, separators=(",", ":")).encode()
    )
    if signer is None:
        signature = b""
    elif isinstance(signer, rsa.RSAPrivateKey):
        signature = signer.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256())
    else:
        signature = signer.sign(msg.encode())
    return (msg + "." + base64url(signature)).encode()


def pull_request(number):
    ref = f"refs/pull/{number}/merge"
    return jwt(ref=ref, event_name="pull_request",
               workflow_ref=f"owner/repo/.github/workflows/build.yml@{ref}")


def binary(name, data):
    return f'const {name}: String = "{base64url(data)}"\n'


def text(body):
    return u64(len(body)) + body


# The compiler's schema 3 verdict record in its fixed encoding: enum variants
# are u32 indexes, strings and collections u64-counted, options a u8 tag.
SENTINEL, EPHEMERAL = 2, 1


def verdict_record(key, tier, evidence, *, builder, tester, tool=False, builders=None, outcome=None):
    if tool:
        domain = u32(1) + text(b"tlc") + u32(1)
        default = u32(1) + u64(12) + u64(30) + u32(4) + u64(1) + text(b"deadlock") + u64(0)
    else:
        domain = u32(0) + text(b"x86_64-unknown-linux-gnu") + bytes(range(32))
        default = u32(0)
    outcome = default if outcome is None else outcome
    builders = [builder] if builders is None else builders
    basis = u64(len(builders)) + b"".join(builders) + u64(1) + digest(b"checker") + u64(1) + tester
    blob = digest(evidence) + u64(len(evidence))
    return (u32(3) + key + digest(b"config") + domain + u32(tier) + u64(0) + basis + outcome
            + u64(1234) + blob * 4)


def main():
    domain = b"hirsel.builder-key.v1"
    builder = framed(domain, PUBLIC)
    tester = framed(domain, public(TESTER))
    # Catalog scopes are opaque to the Depot; these follow the compiler's v2 form.
    host = b"host:x86_64-unknown-linux-gnu:" + bytes(range(32)).hex().encode()
    build_scope = framed(b"hirsel.depot-scope.v2", u32(3), host, b"m/")
    verdict_scope = framed(b"hirsel.depot-verdict-scope.v2", u32(3), host, b"m/")
    payload = b"depot-pack-test-0123456789"
    rows = [(digest(payload), 5, payload)]
    valid, index = pack(rows)
    catalog, _ = pack([(digest(valid), 6, u64(len(valid)) + u64(index))])
    wrong_listing, _ = pack([(digest(valid), 6, u64(len(valid)) + u64(index + 8))])
    empty, _ = pack([])
    bad_signature, _ = pack(rows, bad_signature=True)
    bad_offset, _ = pack(rows, bad_offset=True)
    bad_kind, _ = pack([(digest(payload), 4, payload)])
    wide, _ = pack([(digest(bytes([i])), 5, bytes([i])) for i in range(32)])
    orphan, _ = pack([(digest(b"orphan"), 5, b"orphan")])
    third, _ = pack([(digest(b"third"), 5, b"third")])
    # FORMAT 2 AUTH: only the exact required Ed25519 signer is accepted.
    ml_dsa = bytes(range(256)) * 18 + bytes(range(19))
    ml_dsa_only, _ = pack(rows, authenticators=lambda root, _: [
        (ML_DSA_87, digest(b"ml-dsa-87 public key"), ml_dsa)])
    cosigned, _ = pack(rows, authenticators=lambda root, entries: [
        *entries, (ML_DSA_87, digest(b"ml-dsa-87 public key"), ml_dsa)])
    unknown_alg, _ = pack(rows, authenticators=lambda root, entries: [
        (9, key_id, signature) for _, key_id, signature in entries])
    wrong_domain, _ = pack(rows, message=b"hirsel.pack.v1\0")
    legacy = legacy_pack(rows)
    # TestVerdict is a logical Kind carried in a physical RECORD row, with
    # evidence addressed by the raw SHA-256 of a physical BLOB row.
    evidence = b"fixture verdict evidence"
    evidence_address = digest(evidence)
    verdict_key = framed(b"hirsel.test-pass.v4", bytes(32), b"")
    verdict_payload = verdict_record(verdict_key, SENTINEL, evidence, builder=builder,
                                     tester=tester)
    def tester_record(**changes):
        args = dict(builder=builder, tester=tester)
        args.update(changes)
        record = verdict_record(verdict_key, SENTINEL, evidence, **args)
        return pack([(verdict_key, 1, record)], signer=TESTER)[0]

    verdict_rows = [(verdict_key, 1, verdict_payload), (evidence_address, 5, evidence)]
    verdict, verdict_index = pack(verdict_rows, signer=TESTER)
    ephemeral_rows = [
        (verdict_key, 1, verdict_record(verdict_key, EPHEMERAL, evidence, builder=builder,
                                        tester=tester, tool=True)),
        (evidence_address, 5, evidence),
    ]
    ephemeral_verdict, _ = pack(ephemeral_rows, signer=TESTER)
    builder_verdict, _ = pack(verdict_rows)
    build_row = (digest(b"build record key"), 1, b"artifact record")
    builder_mixed, _ = pack([build_row, *verdict_rows])
    builder_build, _ = pack([build_row])
    tester_build, _ = pack([build_row], signer=TESTER)
    verdict_catalog, _ = pack([(digest(verdict), 6, u64(len(verdict)) + u64(verdict_index))],
                              signer=TESTER)
    cross_listing, _ = pack([(digest(valid), 6, u64(len(valid)) + u64(index))],
                             signer=TESTER)
    source = "// Generated by tests/write-fixtures.py.\n"
    source += f'const BUILDER: String = "{builder.hex()}"\n'
    source += f'const TESTER_ID: String = "{tester.hex()}"\n'
    source += f'const BUILD_SCOPE: String = "{build_scope.hex()}"\n'
    source += f'const VERDICT_SCOPE: String = "{verdict_scope.hex()}"\n'
    source += f"const PACK_SIZE: u64 = {len(valid)}\n"
    jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
                      "kid": "fixture", "x": base64url(PUBLIC)}]}
    source += "const JWKS: String = " + json.dumps(json.dumps(jwks)) + "\n"
    rotated_jwks = {"keys": [
        {"kty": "RSA", "alg": "RS256", "kid": "rotation-rsa", "n": RSA_N, "e": "AQAB"},
        {"kty": "OKP", "crv": "Ed25519", "kid": "rotation-ed", "x": base64url(public(TESTER))},
    ]}
    source += "const ROTATED_JWKS: String = " + json.dumps(json.dumps(rotated_jwks)) + "\n"
    both_keys = {"keys": jwks["keys"] + rotated_jwks["keys"][:1]}
    source += "const TWO_KEY_JWKS: String = " + json.dumps(json.dumps(both_keys)) + "\n"
    at = 24
    for _name, kind, row in sorted(verdict_rows):
        label = "VERDICT" if kind == 1 else "EVIDENCE"
        source += f'const {label}_RANGE: FrozenBytes = b"bytes={at}-{at + len(row) - 1}"\n'
        at += len(row) + (-len(row) % 8)

    for name, data in dict(
        PUBLIC_KEY=PUBLIC, TESTER_KEY=public(TESTER), PACK=valid, CATALOG=catalog,
        WRONG_LISTING=wrong_listing, VERDICT_PACK=verdict,
        VERDICT_CATALOG=verdict_catalog, VERDICT_PAYLOAD=verdict_payload,
        BUILDER_VERDICT=builder_verdict, BUILDER_MIXED=builder_mixed,
        BUILDER_BUILD=builder_build, TESTER_BUILD=tester_build, CROSS_ROLE_LISTING=cross_listing,
        EMPTY_CATALOG=empty, BAD_SIGNATURE=bad_signature, BAD_BODY=valid[:24]+b"!"+valid[25:],
        BAD_OFFSET=bad_offset, BAD_KIND=bad_kind, BAD_ML_DSA=ml_dsa_only, BAD_COSIGNED=cosigned,
        BAD_ALGORITHM=unknown_alg, BAD_DOMAIN=wrong_domain, BAD_LEGACY=legacy,
        BAD_UNLISTED=pack(rows, signer=Ed25519PrivateKey.from_private_bytes(bytes([42]) * 32))[0],
        BAD_COUNT_PAD=pack(rows, encode_auth=lambda entries: corrupt_padding(entries, 4))[0],
        BAD_ALG_PAD=pack(rows, encode_auth=lambda entries: corrupt_padding(entries, 9))[0],
        BAD_LEN_PAD=pack(rows, encode_auth=lambda entries: corrupt_padding(entries, 52))[0],
        BAD_EMPTY_AUTH=pack(rows, encode_auth=lambda _: auth_section([]))[0],
        BAD_REPEAT_AUTH=pack(rows, encode_auth=lambda entries: auth_section(entries * 2))[0],
        BAD_SHORT_AUTH=pack(rows, encode_auth=lambda entries: auth_section(entries)[:-1])[0],
        BAD_EXTRA_AUTH=pack(rows, encode_auth=lambda entries: auth_section(entries) + bytes(1))[0],
        EPHEMERAL_VERDICT=ephemeral_verdict,
        BAD_VERDICT_BASIS=tester_record(builders=[builder, builder]),
        BAD_VERDICT_AXIOMS=tester_record(outcome=u32(2) + u64(2) + text(b"b") + text(b"a")),
        BAD_VERDICT_SEALER=tester_record(tester=builder),
        WIDE_PACK=wide, ORPHAN=orphan, THIRD_PACK=third,
        WRITE_JWT=jwt(), READ_JWT=pull_request(42), OTHER_PR_JWT=pull_request(43),
        BAD_PR_JWT=pull_request("4x2"), ZERO_PR_JWT=pull_request(0), PADDED_PR_JWT=pull_request("042"),
        NO_IAT_JWT=jwt(iat=None), NO_SUB_JWT=jwt(sub=None), NO_EXP_JWT=jwt(exp=None),
        PR_MAIN_JWT=jwt(event_name="pull_request"), WRONG_AUD_JWT=jwt(aud="wrong"),
        WRONG_REPO_JWT=jwt(repository_id="18"), EXPIRED_JWT=jwt(exp=1),
        SKEW_JWT=jwt(nbf=1700000015, iat=1700000015),
        FUTURE_NBF_JWT=jwt(nbf=1700000016, iat=1700000015),
        FUTURE_IAT_JWT=jwt(nbf=1700000015, iat=1700000016),
        JUST_EXPIRED_JWT=jwt(exp=1700000000),
        RSA_JWT=jwt(alg="RS256", kid="rotation-rsa", signer=rsa_fixture()),
        ROTATED_ED_JWT=jwt(kid="rotation-ed", signer=TESTER),
        WRONG_ALG_JWT=jwt(alg="HS256"), NONE_ALG_JWT=jwt(alg="none", signer=None),
    ).items():
        source += binary(name, data)
        if name in {
            "PACK", "WIDE_PACK", "ORPHAN", "THIRD_PACK", "VERDICT_PACK", "BUILDER_VERDICT",
            "BUILDER_MIXED", "BUILDER_BUILD", "TESTER_BUILD", "EPHEMERAL_VERDICT",
        } or name.startswith("BAD_"):
            source += f'const {name}_NAME: String = "{digest(data).hex()}"\n'
    Path(__file__).with_name("fixtures.hirsel").write_text(source)


if __name__ == "__main__":
    main()

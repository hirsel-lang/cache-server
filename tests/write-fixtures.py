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


def pack(rows, *, signer=KEY, bad_signature=False, bad_offset=False):
    head = b"HIRSELPK" + struct.pack("<IIII", 1, 0, 4, 0)
    payload = bytearray()
    index, hashes = bytearray(), bytearray()
    bits = min(16, max(0, len(rows).bit_length() - 3))
    fan = [0] * (1 << bits)
    for name, kind, data in sorted(rows):
        offset = 2**64 - 8 if bad_offset else 24 + len(payload)
        payload += data + bytes(-len(data) % 8)
        index += struct.pack("<BBHI32sQII", kind, 0, 0, 0, name, offset, len(data), len(data))
        index += checksum(data)
        hashes += digest(data)
        fan[int.from_bytes(name[:2], "big") >> (16 - bits)] += 1
    count = 0
    for n in fan:
        count += n
        index += struct.pack("<I", count)
    index += bytes(32) + hashes
    start = 24 + len(payload)
    fields = struct.pack("<QIIII", start, len(rows), 1, bits, 0)
    root = digest(head + index + fields)
    signature = signer.sign(b"hirsel.pack.v1\0" + root)
    if bad_signature:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    tail = fields + root + bytes([2]) + bytes(7) + signature
    return head + payload + index + tail + checksum(head + index + tail) + b"HPACKEND", start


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
        exp=4102444800,
        repository_id="17",
        workflow_ref="owner/repo/.github/workflows/build.yml@refs/heads/main",
        ref="refs/heads/main",
        event_name="push",
    )
    claims.update(overrides)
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


def binary(name, data):
    return f'const {name}: String = "{base64url(data)}"\n'


def main():
    domain = b"hirsel.builder-key.v1"
    builder = framed(domain, PUBLIC)
    tester = framed(domain, public(TESTER))
    scope_inputs = (struct.pack("<I", 50), bytes(range(32)), b"x86_64-unknown-linux-gnu")
    build_scope = framed(b"hirsel.depot-scope.v1", *scope_inputs)
    verdict_scope = framed(b"hirsel.depot-verdict-scope.v1", *scope_inputs)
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
    # TestVerdict is a logical Kind carried in a physical RECORD row, with
    # evidence addressed by the raw SHA-256 of a physical BLOB row.
    evidence = b"fixture verdict evidence"
    evidence_address = digest(evidence)
    verdict_key = framed(b"hirsel.test-pass.v3", bytes(32), b"")
    # Compiler S1 fixed encoding: schema, lookup key, builder and checker sets,
    # then stdout, stderr, laws and coverage blob references.
    provenance = u64(1) + builder + u64(1) + digest(b"checker")
    blob = evidence_address + u64(len(evidence))
    verdict_payload = struct.pack("<I", 1) + verdict_key + provenance + blob * 4
    verdict_rows = [(verdict_key, 1, verdict_payload), (evidence_address, 5, evidence)]
    verdict, verdict_index = pack(verdict_rows, signer=TESTER)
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
        BAD_OFFSET=bad_offset, BAD_KIND=bad_kind, WIDE_PACK=wide, ORPHAN=orphan, THIRD_PACK=third,
        WRITE_JWT=jwt(), READ_JWT=jwt(ref="refs/pull/42/merge", event_name="pull_request",
            workflow_ref="owner/repo/.github/workflows/build.yml@refs/pull/42/merge"),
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
            "BUILDER_MIXED", "BUILDER_BUILD", "TESTER_BUILD",
        } or name.startswith("BAD_"):
            source += f'const {name}_NAME: String = "{digest(data).hex()}"\n'
    Path(__file__).with_name("fixtures.hirsel").write_text(source)


if __name__ == "__main__":
    main()

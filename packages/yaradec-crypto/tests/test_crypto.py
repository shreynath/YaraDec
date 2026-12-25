"""Benign generated controls plus published AES-GCM and RFC8439 known-answer vectors."""

import base64
import datetime
import gzip
import json
import os
import subprocess
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rp
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.x509.oid import NameOID
from yaradec_crypto import decrypt, inspect_artifact, transform
from yaradec_crypto.analysis import analyze_code
from yaradec_crypto.assistant import public_request, validate_proposal
from yaradec_crypto.cli import read_local, write_private
from yaradec_crypto.core import MAX_INPUT, SCHEMA, CryptoError


def b64(data):
    return base64.b64encode(data).decode()


def envelope(alg, ct, **kwargs):
    return json.dumps(
        {
            "schema": SCHEMA,
            "alg": alg,
            "ciphertext": b64(ct),
            **{k: b64(v) if isinstance(v, bytes) else v for k, v in kwargs.items()},
        }
    ).encode()


def aead_envelope(alg, key, plain=b"benign fixture", nonce=b"\0" * 12, aad=b"public metadata"):
    cipher = ChaCha20Poly1305(key) if alg == "C20P" else AESGCM(key)
    ct = cipher.encrypt(nonce, plain, aad)
    return envelope(alg, ct[:-16], nonce=nonce, tag=ct[-16:], aad=aad)


@pytest.mark.parametrize("alg,size", [("A128GCM", 16), ("A256GCM", 32), ("C20P", 32)])
def test_aead_roundtrip(alg, size):
    key = os.urandom(size)
    data = aead_envelope(alg, key)
    result = decrypt(data, key=key, authorized=True)
    assert result.authenticated and result.plaintext == b"benign fixture"
    assert "benign fixture" not in repr(result)
    assert decrypt(data, key=key).status == "AUTHORIZATION_REQUIRED"
    assert decrypt(data, authorized=True).status == "KEY_REQUIRED"


@pytest.mark.parametrize("field", ["ciphertext", "tag", "nonce", "aad"])
@pytest.mark.parametrize("alg,size", [("A128GCM", 16), ("A256GCM", 32), ("C20P", 32)])
def test_tampering(alg, size, field):
    key = os.urandom(size)
    data = json.loads(aead_envelope(alg, key))
    value = base64.b64decode(data[field])
    data[field] = b64(bytes([value[0] ^ 1]) + value[1:])
    result = decrypt(json.dumps(data).encode(), key=key, authorized=True)
    assert result.status == "DECRYPTION_FAILED" and result.plaintext is None


@pytest.mark.parametrize("alg,size", [("A128GCM", 16), ("A256GCM", 32), ("C20P", 32)])
def test_wrong_symmetric_key(alg, size):
    result = decrypt(aead_envelope(alg, bytes(size)), key=b"1" * size, authorized=True)
    assert result.status == "DECRYPTION_FAILED" and result.plaintext is None


@pytest.mark.parametrize(
    "alg,key,ct,tag,plain",
    [
        (
            "A128GCM",
            bytes(16),
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf",
            bytes(16),
        ),
        ("A128GCM", bytes(16), "", "58e2fccefa7e3061367f1d57a4e7455a", b""),
        ("A256GCM", bytes(32), "", "530f8afbc74536b9a963b4f1c4cb738b", b""),
    ],
)
def test_nist_gcm_vectors(alg, key, ct, tag, plain):
    data = envelope(alg, bytes.fromhex(ct), nonce=bytes(12), tag=bytes.fromhex(tag), aad=b"")
    assert decrypt(data, key=key, authorized=True).plaintext == plain


def test_rfc8439_section_2_8_2():
    ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692"
        "ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4"
        "def08e4b7a9de576d26586cec64b6116"
    )
    data = envelope(
        "C20P",
        ct,
        nonce=bytes.fromhex("070000004041424344454647"),
        tag=bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691"),
        aad=bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
    )
    result = decrypt(data, key=bytes(range(128, 160)), authorized=True)
    assert result.authenticated
    assert result.plaintext == (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only "
        b"one tip for the future, sunscreen would be it."
    )


@pytest.fixture(scope="module", params=[2048, 3072, 4096])
def private(request):
    return rsa.generate_private_key(public_exponent=65537, key_size=request.param)


def pem(private, password=None):
    enc = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def oaep(algorithm=hashes.SHA256(), mgf=hashes.SHA256(), label=b""):
    return rp.OAEP(mgf=rp.MGF1(mgf), algorithm=algorithm, label=label)


@pytest.mark.parametrize(
    "name,hash_cls",
    [("SHA256", hashes.SHA256), ("SHA384", hashes.SHA384), ("SHA512", hashes.SHA512)],
)
def test_rsa_supplied_key(private, name, hash_cls):
    ct = private.public_key().encrypt(b"authorized benign RSA vector", oaep(hash_cls(), hash_cls()))
    data = envelope("RSA-OAEP", ct, oaep_hash=name, mgf_hash=name, label=b"")
    assert decrypt(data, key=pem(private), authorized=True).plaintext is None
    result = decrypt(data, key=pem(private), authorized=True, allow_unauthenticated=True)
    assert result.plaintext == b"authorized benign RSA vector"
    assert not result.authenticated and result.status == "OAEP_PADDING_VALID_UNAUTHENTICATED"


@pytest.mark.parametrize(
    "mutation",
    ["wrong_key", "wrong_hash", "wrong_mgf", "wrong_label", "tamper", "truncate", "password"],
)
def test_rsa_rejects(private, mutation):
    ct = private.public_key().encrypt(b"benign", oaep())
    fields = {"oaep_hash": "SHA256", "mgf_hash": "SHA256", "label": b""}
    key = pem(private)
    if mutation == "wrong_key":
        key = pem(rsa.generate_private_key(public_exponent=65537, key_size=private.key_size))
    elif mutation == "wrong_hash":
        fields["oaep_hash"] = "SHA384"
    elif mutation == "wrong_mgf":
        fields["mgf_hash"] = "SHA384"
    elif mutation == "wrong_label":
        fields["label"] = b"other"
    elif mutation == "tamper":
        ct = bytes([ct[0] ^ 1]) + ct[1:]
    elif mutation == "truncate":
        ct = ct[:-1]
    elif mutation == "password":
        key = pem(private, b"test-only-password")
    result = decrypt(
        envelope("RSA-OAEP", ct, **fields), key=key, authorized=True, allow_unauthenticated=True
    )
    assert result.plaintext is None and not result.authenticated


def test_hybrid(private):
    cek = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"fixture"
    ct = AESGCM(cek).encrypt(nonce, b"hybrid authenticated fixture", aad)
    wrapped = private.public_key().encrypt(cek, oaep())
    data = envelope(
        "RSA-OAEP+A256GCM",
        ct[:-16],
        tag=ct[-16:],
        nonce=nonce,
        aad=aad,
        wrapped_key=wrapped,
        oaep_hash="SHA256",
        mgf_hash="SHA256",
        label=b"",
    )
    result = decrypt(data, key=pem(private, b"fixture"), password=b"fixture", authorized=True)
    assert result.authenticated and result.plaintext == b"hybrid authenticated fixture"
    obj = json.loads(data)
    obj["tag"] = b64(bytes(16))
    assert decrypt(json.dumps(obj).encode(), key=pem(private), authorized=True).plaintext is None


def test_jwe(private):
    def enc(d):
        return base64.urlsafe_b64encode(d).rstrip(b"=")

    for management in ("dir", "RSA-OAEP-256"):
        cek = bytes(32)
        header = enc(json.dumps({"alg": management, "enc": "A256GCM"}).encode())
        wrapped = b"" if management == "dir" else private.public_key().encrypt(cek, oaep())
        nonce = bytes(12)
        ct = AESGCM(cek).encrypt(nonce, b"JWE fixture", header)
        data = b".".join([header, enc(wrapped), enc(nonce), enc(ct[:-16]), enc(ct[-16:])])
        result = decrypt(data, key=cek if management == "dir" else pem(private), authorized=True)
        assert result.authenticated and result.plaintext == b"JWE fixture"
        changed = enc(json.dumps({"alg": management, "enc": "A256GCM", "zip": "DEF"}).encode())
        assert (
            decrypt(changed + b"." + data.split(b".", 1)[1], key=cek, authorized=True).plaintext
            is None
        )


def test_legacy_cbc_integrity_label():
    key = bytes(32)
    iv = bytes(16)
    p = padding.PKCS7(128).padder()
    padded = p.update(b"legacy") + p.finalize()
    c = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = c.update(padded) + c.finalize()
    data = envelope("A256CBC-PKCS7", ct, iv=iv)
    assert decrypt(data, key=key, authorized=True).plaintext is None
    result = decrypt(data, key=key, authorized=True, allow_unauthenticated=True)
    assert (
        result.status == "UNAUTHENTICATED_PLAINTEXT"
        and result.plaintext == b"legacy"
        and not result.authenticated
    )


def test_containers(private):
    assert inspect_artifact(pem(private))["key_bits"] == private.key_size
    assert inspect_artifact(pem(private, b"fixture"))["status"] == "PASSWORD_REQUIRED"
    for encoding in (serialization.Encoding.PEM, serialization.Encoding.DER):
        public = private.public_key().public_bytes(
            encoding, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        assert inspect_artifact(public)["algorithm"] == "RSA"
        raw = private.private_bytes(
            encoding, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        assert inspect_artifact(raw)["key_kind"] == "private"
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "benign.invalid")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(private, hashes.SHA256())
    )
    report = inspect_artifact(cert.public_bytes(serialization.Encoding.DER))
    assert report["format"] == "X.509" and report["status"] == "PARSED_NOT_TRUST_VALIDATED"
    assert "benign.invalid" not in json.dumps(report)


@pytest.mark.parametrize("data", [b"\xff" * 256, bytes(256), b"raw random-looking ciphertext"])
def test_no_entropy_algorithm(data):
    assert inspect_artifact(data).get("algorithm") == "UNKNOWN"


def test_encoding_and_compression():
    assert transform(b"YWJj", "base64") == b"abc"
    assert transform(b"616263", "hex") == b"abc"
    assert transform(gzip.compress(b"abc"), "gzip") == b"abc"
    for data, encoding in [
        (b"YR==", "base64"),
        (b"0", "hex"),
        (gzip.compress(b"a") + b"trailing", "gzip"),
        (gzip.compress(b"a" * (MAX_INPUT + 1)), "gzip"),
    ]:
        with pytest.raises(CryptoError):
            transform(data, encoding)
    assert inspect_artifact(b"0" * 64)["status"] == "AMBIGUOUS"
    assert inspect_artifact(gzip.compress(b"a"))["category"] == "compression"


@pytest.mark.parametrize(
    "mutation", ["unknown", "duplicate", "extra", "short_nonce", "short_tag", "noncanonical"]
)
def test_closed_envelope(mutation):
    data = json.loads(aead_envelope("A128GCM", bytes(16)))
    if mutation == "unknown":
        data["alg"] = "AES-magic"
    elif mutation == "extra":
        data["private_key"] = "DO NOT ECHO"
    elif mutation == "short_nonce":
        data["nonce"] = b64(bytes(8))
    elif mutation == "short_tag":
        data["tag"] = b64(bytes(8))
    elif mutation == "noncanonical":
        data["aad"] = "YR=="
    raw = json.dumps(data).encode()
    if mutation == "duplicate":
        raw = raw[:-1] + b',"alg":"A128GCM"}'
    assert decrypt(raw, key=bytes(16), authorized=True).plaintext is None


def test_pgp_framing_only():
    report = inspect_artifact(bytes([0xC0 | 11, 3]) + b"abc")
    assert report["status"] == "FRAMING_ONLY" and report["decryption"] == "UNSUPPORTED"
    assert inspect_artifact(b"-----BEGIN PGP MESSAGE-----\n")["status"] == "RECOGNIZED_HEADER_ONLY"


def test_source_analysis_and_secret_boundary():
    source = (
        b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        b'a = AESGCM(b"0123456789012345")\n'
        b'a.encrypt(b"012345678901", b"PRIVATE-PLAINTEXT", None)\n'
    )
    result = analyze_code(source)
    assert any(
        f.get("concern") == "LITERAL_NONCE_REQUIRES_REUSE_REVIEW" for f in result["findings"]
    )
    assert result["vulnerabilities"] == []
    assert "PRIVATE-PLAINTEXT" not in json.dumps(result) and "012345" not in json.dumps(result)
    assert analyze_code(b"AESGCM", language="yara")["status"] == "NO_EXECUTION_CLAIM"
    with pytest.raises(CryptoError):
        public_request(
            "A", [{"id": "E1", "kind": "opaque", "algorithm": "UNKNOWN", "private_key": "SECRET"}]
        )
    req = public_request("A", [{"id": "E1", "kind": "opaque", "algorithm": "UNKNOWN"}])
    result = validate_proposal(
        req,
        '{"algorithm":"RSA-OAEP","workflow":"UNAUTHENTICATED","action":"KEY_REQUIRED","finding":"NO_INTEGRITY","evidence":["E1"]}',
    )
    assert not result["accepted"]


def test_file_permissions_and_no_overwrite(tmp_path):
    p = tmp_path / "output"
    write_private(p, b"private")
    assert p.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        write_private(p, b"other")
    key = tmp_path / "key"
    key.write_bytes(bytes(16))
    key.chmod(0o644)
    with pytest.raises(CryptoError):
        read_local(key, 65536, secret=True)
    key.chmod(0o600)
    assert read_local(key, 65536, secret=True) == bytes(16)
    link = tmp_path / "link"
    link.symlink_to(key)
    with pytest.raises(OSError):
        read_local(link, 65536, secret=True)


def test_cli_auth_and_failure_never_write(tmp_path):
    key = tmp_path / "key"
    key.write_bytes(bytes(16))
    key.chmod(0o600)
    data = tmp_path / "data"
    data.write_bytes(aead_envelope("A128GCM", bytes(16)))
    output = tmp_path / "plain"
    cmd = [
        sys.executable,
        "-m",
        "yaradec_crypto.cli",
        "decrypt",
        str(data),
        "--key-file",
        str(key),
        "--output",
        str(output),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 2 and not output.exists()
    key.write_bytes(b"1" * 16)
    result = subprocess.run(cmd + ["--authorize"], capture_output=True, text=True)
    assert result.returncode == 2 and not output.exists() and "benign fixture" not in result.stdout
    key.write_bytes(bytes(16))
    result = subprocess.run(cmd + ["--authorize"], capture_output=True, text=True)
    assert result.returncode == 0 and output.read_bytes() == b"benign fixture"
    assert "benign fixture" not in result.stdout and not result.stderr


def test_der_with_four_dots_is_not_jwe():
    # Random signature/key bytes can contain periods; only an ASCII compact envelope is JWE.
    raw = b"0\x06....xx"
    assert inspect_artifact(raw)["format"] == "DER-SEQUENCE"


def test_jwe_protected_header_is_authenticated():
    def enc(d):
        return base64.urlsafe_b64encode(d).rstrip(b"=")

    key = bytes(16)
    head = enc(b'{"alg":"dir","enc":"A128GCM"}')
    ct = AESGCM(key).encrypt(bytes(12), b"benign", head)
    data = b".".join([head, b"", enc(bytes(12)), enc(ct[:-16]), enc(ct[-16:])])
    assert decrypt(data, key=key, authorized=True).authenticated
    # Same semantic parameters, different authenticated header bytes.
    changed = enc(b'{"alg": "dir", "enc": "A128GCM"}')
    result = decrypt(changed + b"." + data.split(b".", 1)[1], key=key, authorized=True)
    assert result.plaintext is None and result.status == "DECRYPTION_FAILED"


def test_bounded_malformed_inputs():
    import random

    rng = random.Random(2401)
    for length in range(0, 512):
        raw = rng.randbytes(length)
        assert isinstance(inspect_artifact(raw), dict)
        assert decrypt(raw, key=bytes(16), authorized=True).plaintext is None
    assert inspect_artifact(bytes(MAX_INPUT + 1))["status"] == "INPUT_LIMIT"
    for field in ("alg", "nonce", "tag", "aad", "ciphertext"):
        for value in (None, [], {}, True, 2.5):
            obj = json.loads(aead_envelope("A128GCM", bytes(16)))
            obj[field] = value
            assert (
                decrypt(json.dumps(obj).encode(), key=bytes(16), authorized=True).plaintext is None
            )


def test_public_model_facts_reject_nonpublic_and_bad_types():
    for bad in (None, [], "PRIVATE", 123):
        with pytest.raises(CryptoError):
            public_request("A", [bad])
    for field in ("kind", "algorithm"):
        for bad in (None, [], {}, 123):
            record = {"id": "E1", "kind": "opaque", "algorithm": "UNKNOWN", field: bad}
            with pytest.raises(CryptoError):
                public_request("A", [record])
    from yaradec_crypto.assistant import messages

    for bad in ({}, {"task": "A"}, {"task": "A", "evidence": [], "secret": "PRIVATE"}):
        with pytest.raises(CryptoError):
            messages(bad)


def test_static_key_length_and_tag_are_metadata_only():
    result = analyze_code(
        b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        b'cipher = AESGCM(b"0123456789012345")\n'
    )
    assert result["findings"][0]["key_bits"] == 128
    assert result["findings"][0]["tag_bytes"] == 16
    assert "0123456789012345" not in json.dumps(result)


@pytest.mark.parametrize(
    "ciphertext,tag,plaintext",
    [
        ("", "3247184b3c4f69a44dbcd22887bbb418", ""),
        (
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e23"
            "29aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac97"
            "3d58e091473f5985",
            "4d5c2af327cd64a62cf35abd2ba6fab4",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d"
            "8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657"
            "ba637b391aafd255",
        ),
    ],
)
def test_nist_published_gcm_examples_1_and_2(ciphertext, tag, plaintext):
    # NIST AES_GCM.pdf, GCM-AES128 Examples 1 and 2, pages 1-4.
    data = envelope(
        "A128GCM",
        bytes.fromhex(ciphertext),
        nonce=bytes.fromhex("cafebabefacedbaddecaf888"),
        tag=bytes.fromhex(tag),
        aad=b"",
    )
    result = decrypt(data, key=bytes.fromhex("feffe9928665731c6d6a8f9467308308"), authorized=True)
    assert result.authenticated and result.plaintext == bytes.fromhex(plaintext)


def test_rsa_pkcs1_containers(private):
    for encoding in (serialization.Encoding.PEM, serialization.Encoding.DER):
        raw = private.private_bytes(
            encoding, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
        assert inspect_artifact(raw)["key_kind"] == "private"
        public = private.public_key().public_bytes(encoding, serialization.PublicFormat.PKCS1)
        assert inspect_artifact(public)["key_kind"] == "public"


def test_invalid_yara_input_is_safe_cli_error(tmp_path):
    data = tmp_path / "invalid.yarc"
    data.write_bytes(b"INVALID-PRIVATE-INPUT")
    result = subprocess.run(
        [sys.executable, "-m", "yaradec_crypto.cli", "yara", str(data)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert result.stderr == ""
    assert "INVALID-PRIVATE-INPUT" not in result.stdout

"""Bounded explicit envelopes and local supplied-key decryption. No inference or network."""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

MAX_INPUT = 16 * 1024 * 1024
MAX_KEY = 64 * 1024
SCHEMA = "yaradec.crypto/v1"
AEAD = {"A128GCM": 16, "A256GCM": 32, "C20P": 32}
HASHES: dict[str, Callable[[], hashes.HashAlgorithm]] = {
    "SHA256": hashes.SHA256,
    "SHA384": hashes.SHA384,
    "SHA512": hashes.SHA512,
}


class CryptoError(ValueError):
    """Only stable public codes, never library messages containing user data."""


def bounded(data: bytes, limit: int = MAX_INPUT) -> bytes:
    if not isinstance(data, bytes) or len(data) > limit:
        raise CryptoError("INPUT_LIMIT")
    return data


def strict_json(data: bytes) -> dict[str, Any]:
    bounded(data)

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CryptoError("DUPLICATE_FIELD")
            result[key] = value
        return result

    try:
        value = json.loads(data, object_pairs_hook=pairs)
    except (ValueError, UnicodeError, RecursionError):
        raise CryptoError("INVALID_JSON") from None
    if not isinstance(value, dict):
        raise CryptoError("INVALID_SCHEMA")
    return value


def unb64(value: Any, *, url: bool = False) -> bytes:
    if not isinstance(value, str) or len(value) > MAX_INPUT:
        raise CryptoError("INVALID_BASE64")
    try:
        raw = value.encode("ascii")
        if url:
            if not re.fullmatch(rb"[A-Za-z0-9_-]*", raw):
                raise ValueError
            result = base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)
            canonical = base64.urlsafe_b64encode(result).rstrip(b"=")
        else:
            result = base64.b64decode(raw, validate=True)
            canonical = base64.b64encode(result)
        if canonical != raw:
            raise ValueError
        return result
    except (ValueError, UnicodeError, binascii.Error):
        raise CryptoError("INVALID_BASE64") from None


@dataclass(frozen=True)
class Envelope:
    algorithm: str
    format: str
    ciphertext: bytes = field(repr=False)
    nonce: bytes = field(default=b"", repr=False)
    tag: bytes = field(default=b"", repr=False)
    aad: bytes = field(default=b"", repr=False)
    wrapped_key: bytes = field(default=b"", repr=False)
    oaep_hash: str = ""
    mgf_hash: str = ""
    label: bytes = field(default=b"", repr=False)
    key_management: str = "direct"

    def metadata(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "algorithm": self.algorithm,
            "key_management": self.key_management,
            "ciphertext_bytes": len(self.ciphertext),
            "nonce_bytes": len(self.nonce),
            "tag_bytes": len(self.tag),
            "aad_bytes": len(self.aad),
            "oaep_hash": self.oaep_hash or None,
            "mgf_hash": self.mgf_hash or None,
            "label_bytes": len(self.label),
            "status": "KEY_REQUIRED",
            "integrity": "NOT_VERIFIED",
        }


def parse_envelope(data: bytes) -> Envelope:
    bounded(data)
    if data.lstrip().startswith(b"{"):
        obj = strict_json(data)
        if obj.get("schema") != SCHEMA:
            raise CryptoError("UNSUPPORTED_FORMAT")
        alg = obj.get("alg")
        if not isinstance(alg, str):
            raise CryptoError("INVALID_SCHEMA")
        common = {"schema", "alg", "ciphertext"}
        if alg in AEAD:
            fields = common | {"nonce", "tag", "aad"}
        elif alg == "RSA-OAEP":
            fields = common | {"oaep_hash", "mgf_hash", "label"}
        elif alg == "RSA-OAEP+A256GCM":
            fields = common | {
                "nonce",
                "tag",
                "aad",
                "wrapped_key",
                "oaep_hash",
                "mgf_hash",
                "label",
            }
        elif alg == "A256CBC-PKCS7":
            fields = common | {"iv"}
        else:
            raise CryptoError("UNSUPPORTED_ALGORITHM")
        if set(obj) != fields:
            raise CryptoError("INVALID_SCHEMA")
        oh, mh = obj.get("oaep_hash", ""), obj.get("mgf_hash", "")
        if "oaep_hash" in fields and (
            not isinstance(oh, str)
            or not isinstance(mh, str)
            or oh not in HASHES
            or mh not in HASHES
        ):
            raise CryptoError("UNSUPPORTED_OAEP_PARAMETERS")
        envelope = Envelope(
            alg,
            SCHEMA,
            unb64(obj["ciphertext"]),
            nonce=unb64(obj.get("nonce", obj.get("iv", ""))),
            tag=unb64(obj.get("tag", "")),
            aad=unb64(obj.get("aad", "")),
            wrapped_key=unb64(obj.get("wrapped_key", "")),
            oaep_hash=oh,
            mgf_hash=mh,
            label=unb64(obj.get("label", "")),
            key_management="RSA-OAEP" if alg.startswith("RSA-OAEP") else "direct",
        )
    else:
        parts = data.split(b".")
        if len(parts) != 5:
            raise CryptoError("UNSUPPORTED_FORMAT")
        try:
            header = strict_json(unb64(parts[0].decode("ascii"), url=True))
            # No unimplemented critical headers, compression, URLs, or automatic key selection.
            if set(header) != {"alg", "enc"}:
                raise CryptoError("UNSUPPORTED_JWE_HEADER")
            if header["alg"] not in ("dir", "RSA-OAEP-256") or header["enc"] not in (
                "A128GCM",
                "A256GCM",
            ):
                raise CryptoError("UNSUPPORTED_ALGORITHM")
            ek, iv, ct, tag = [unb64(p.decode("ascii"), url=True) for p in parts[1:]]
        except (UnicodeError, TypeError):
            raise CryptoError("INVALID_JWE") from None
        if (header["alg"] == "dir") != (ek == b""):
            raise CryptoError("INVALID_WRAPPED_KEY")
        envelope = Envelope(
            header["enc"],
            "JWE-compact",
            ct,
            iv,
            tag,
            parts[0],
            ek,
            "SHA256" if ek else "",
            "SHA256" if ek else "",
            b"",
            "RSA-OAEP" if ek else "direct",
        )
    if envelope.algorithm in AEAD or envelope.algorithm == "RSA-OAEP+A256GCM":
        if len(envelope.nonce) != 12 or len(envelope.tag) != 16:
            raise CryptoError("INVALID_AEAD_PARAMETERS")
    if envelope.algorithm == "A256CBC-PKCS7":
        if len(envelope.nonce) != 16 or not envelope.ciphertext or len(envelope.ciphertext) % 16:
            raise CryptoError("INVALID_CBC_PARAMETERS")
    if envelope.key_management == "RSA-OAEP":
        block = envelope.ciphertext if envelope.algorithm == "RSA-OAEP" else envelope.wrapped_key
        if len(block) not in (256, 384, 512):
            raise CryptoError("INVALID_RSA_CIPHERTEXT_LENGTH")
    return envelope


@dataclass(frozen=True)
class DecryptionResult:
    status: str
    authenticated: bool = False
    plaintext: bytes | None = field(default=None, repr=False)


def _rsa_decrypt(data: bytes, key: bytes, password: bytes | None, env: Envelope) -> bytes:
    loader = (
        serialization.load_pem_private_key
        if key.startswith(b"-----BEGIN ")
        else serialization.load_der_private_key
    )
    private = loader(key, password=password)
    if not isinstance(private, rsa.RSAPrivateKey) or private.key_size not in (2048, 3072, 4096):
        raise CryptoError("UNSUPPORTED_KEY")
    if len(data) != private.key_size // 8:
        raise CryptoError("INVALID_RSA_CIPHERTEXT_LENGTH")
    return private.decrypt(
        data,
        rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(HASHES[env.mgf_hash]()),
            algorithm=HASHES[env.oaep_hash](),
            label=env.label,
        ),
    )


def decrypt(
    data: bytes,
    *,
    key: bytes | None = None,
    authorized: bool = False,
    password: bytes | None = None,
    allow_unauthenticated: bool = False,
) -> DecryptionResult:
    """An explicit per-call authorization is required; no key search or logging occurs.

    AUTHENTICATED means AEAD verified, not proof of the sender's identity. RSA OAEP
    alone validates padding, not integrity or sender identity; legacy CBC has neither.
    Such bytes are withheld unless explicitly opted into and never labeled verified.
    """
    if authorized is not True:
        return DecryptionResult("AUTHORIZATION_REQUIRED")
    try:
        env = parse_envelope(data)
        if key is None:
            return DecryptionResult("KEY_REQUIRED")
        bounded(key, MAX_KEY)
        if password is not None:
            bounded(password, MAX_KEY)
        if env.algorithm in ("RSA-OAEP", "A256CBC-PKCS7") and allow_unauthenticated is not True:
            return DecryptionResult("UNAUTHENTICATED_OUTPUT_OPT_IN_REQUIRED")
        material = key
        if env.key_management == "RSA-OAEP":
            material = _rsa_decrypt(
                env.ciphertext if env.algorithm == "RSA-OAEP" else env.wrapped_key,
                key,
                password,
                env,
            )
            if env.algorithm == "RSA-OAEP":
                return DecryptionResult("OAEP_PADDING_VALID_UNAUTHENTICATED", plaintext=material)
        alg = "A256GCM" if env.algorithm == "RSA-OAEP+A256GCM" else env.algorithm
        if alg in AEAD:
            if len(material) != AEAD[alg]:
                raise CryptoError("INVALID_KEY_LENGTH")
            cipher = ChaCha20Poly1305(material) if alg == "C20P" else AESGCM(material)
            plain = cipher.decrypt(env.nonce, env.ciphertext + env.tag, env.aad)
            return DecryptionResult("AUTHENTICATED", True, plain)
        if alg == "A256CBC-PKCS7":
            if len(material) != 32:
                raise CryptoError("INVALID_KEY_LENGTH")
            dec = Cipher(algorithms.AES(material), modes.CBC(env.nonce)).decryptor()
            padded = dec.update(env.ciphertext) + dec.finalize()
            unpad = padding.PKCS7(128).unpadder()
            plain = unpad.update(padded) + unpad.finalize()
            return DecryptionResult("UNAUTHENTICATED_PLAINTEXT", plaintext=plain)
        return DecryptionResult("UNSUPPORTED_ALGORITHM")
    except CryptoError as exc:
        return DecryptionResult(str(exc))
    except (ValueError, TypeError, InvalidTag, UnsupportedAlgorithm):
        return DecryptionResult("DECRYPTION_FAILED")

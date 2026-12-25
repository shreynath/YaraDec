"""Metadata-only inspection. Recognition is never successful decryption."""

from __future__ import annotations

import re
import zlib
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .core import MAX_INPUT, MAX_KEY, CryptoError, bounded, parse_envelope, unb64


def _der_whole(data: bytes) -> bool:
    if len(data) < 2 or data[0] != 0x30:
        return False
    count = data[1] & 0x7F
    if data[1] < 128:
        return len(data) == 2 + count
    if not 1 <= count <= 4 or len(data) < 2 + count or data[2] == 0:
        return False
    length = int.from_bytes(data[2 : 2 + count], "big")
    return length >= 128 and len(data) == 2 + count + length


def _pgp_packets(data: bytes) -> list[dict[str, int]]:
    rows: list[dict[str, int]] = []
    offset = 0
    while offset < len(data):
        if len(rows) >= 128 or not data[offset] & 0x80:
            raise CryptoError("UNSUPPORTED_PGP_PACKET")
        start = offset
        header = data[offset]
        offset += 1
        if header & 0x40:
            tag = header & 63
            if offset >= len(data):
                raise CryptoError("TRUNCATED_PGP")
            first = data[offset]
            offset += 1
            if first < 192:
                length = first
            elif first < 224:
                if offset >= len(data):
                    raise CryptoError("TRUNCATED_PGP")
                length = ((first - 192) << 8) + data[offset] + 192
                offset += 1
            elif first == 255 and offset + 4 <= len(data):
                length = int.from_bytes(data[offset : offset + 4], "big")
                offset += 4
            else:
                raise CryptoError("UNSUPPORTED_PGP_PARTIAL_LENGTH")
        else:
            tag = (header >> 2) & 15
            kind = header & 3
            if kind == 3:
                raise CryptoError("UNSUPPORTED_PGP_INDETERMINATE_LENGTH")
            size = 1 << kind
            if offset + size > len(data):
                raise CryptoError("TRUNCATED_PGP")
            length = int.from_bytes(data[offset : offset + size], "big")
            offset += size
        if tag not in {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 17, 18, 19, 20, 21}:
            raise CryptoError("UNSUPPORTED_PGP_PACKET")
        if offset + length > len(data):
            raise CryptoError("TRUNCATED_PGP")
        rows.append({"offset": start, "tag": tag, "body_bytes": length})
        offset += length
    if not rows:
        raise CryptoError("EMPTY_PGP")
    return rows


def inspect_artifact(data: bytes) -> dict[str, Any]:
    """No subject names, key bytes, ciphertext, or arbitrary input strings in output."""
    try:
        bounded(data)
        if data.lstrip().startswith(b"{") or re.fullmatch(
            rb"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+",
            data,
        ):
            return parse_envelope(data).metadata()
        if data.startswith(b"\x1f\x8b"):
            return {"format": "gzip", "category": "compression", "status": "HEADER_ONLY"}
        if data.startswith(b"Salted__"):
            return {
                "format": "OpenSSL-salted",
                "category": "encryption_container",
                "algorithm": "UNKNOWN",
                "status": "PARAMETERS_AND_KEY_REQUIRED",
            }
        if data.startswith(b"-----BEGIN PGP "):
            return {
                "format": "OpenPGP-armor",
                "status": "RECOGNIZED_HEADER_ONLY",
                "algorithm": "UNKNOWN",
                "decryption": "UNSUPPORTED",
            }
        payload = data
        label = "DER"
        if data.startswith(b"-----BEGIN "):
            match = re.fullmatch(
                rb"-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY|PRIVATE KEY|RSA PRIVATE KEY|"
                rb"ENCRYPTED PRIVATE KEY|CERTIFICATE)-----\r?\n"
                rb"([A-Za-z0-9+/=\r\n]+)-----END \1-----\s*",
                data,
            )
            if not match:
                raise CryptoError("INVALID_OR_UNSUPPORTED_PEM")
            payload = unb64(re.sub(rb"\s", b"", match[2]).decode("ascii"))
            label = "PEM:" + match[1].decode("ascii")
        if _der_whole(payload):
            bounded(payload, MAX_KEY)
            try:
                cert = x509.load_der_x509_certificate(payload)
                public = cert.public_key()
                return {
                    "format": "X.509",
                    "container": label,
                    "algorithm": "RSA" if isinstance(public, rsa.RSAPublicKey) else "NON_RSA",
                    "key_bits": getattr(public, "key_size", None),
                    "signature_oid": cert.signature_algorithm_oid.dotted_string,
                    "status": "PARSED_NOT_TRUST_VALIDATED",
                }
            except ValueError:
                pass
            for kind in ("public", "private"):
                try:
                    key = (
                        serialization.load_der_public_key(payload)
                        if kind == "public"
                        else serialization.load_der_private_key(payload, password=None)
                    )
                    return {
                        "format": label,
                        "key_kind": kind,
                        "algorithm": "RSA"
                        if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey))
                        else "NON_RSA",
                        "key_bits": getattr(key, "key_size", None),
                        "status": "PARSED",
                    }
                except TypeError:
                    # The maintained parser recognized encryption; no password was supplied.
                    if kind == "private":
                        return {
                            "format": label,
                            "key_kind": "encrypted_private",
                            "algorithm": "UNKNOWN",
                            "status": "PASSWORD_REQUIRED",
                        }
                except ValueError:
                    pass
            return {"format": "DER-SEQUENCE", "status": "UNSUPPORTED_STRUCTURE"}
        if data and data[0] & 128:
            try:
                packets = _pgp_packets(data)
                return {
                    "format": "OpenPGP-packet-candidate",
                    "packets": packets,
                    "status": "FRAMING_ONLY",
                    "algorithm": "UNKNOWN",
                    "decryption": "UNSUPPORTED",
                }
            except CryptoError:
                pass
        if re.fullmatch(rb"[0-9a-fA-F]{16,}", data) and len(data) % 2 == 0:
            return {
                "format": "hex-candidate",
                "category": "encoding_or_digest_or_other",
                "algorithm": "UNKNOWN",
                "status": "AMBIGUOUS",
            }
        try:
            if len(data) >= 8:
                unb64(data.decode("ascii"))
                return {
                    "format": "base64-candidate",
                    "category": "encoding",
                    "algorithm": "UNKNOWN",
                    "status": "AMBIGUOUS",
                }
        except (UnicodeError, CryptoError):
            pass
        return {"format": "UNKNOWN", "algorithm": "UNKNOWN", "status": "INSUFFICIENT_METADATA"}
    except CryptoError as exc:
        return {"status": str(exc)}
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return {"status": "INVALID_OR_UNSUPPORTED_STRUCTURE"}


def transform(data: bytes, encoding: str) -> bytes:
    """Explicit deterministic transforms; no auto-recursive decoding or algorithm guesses."""
    bounded(data)
    if encoding == "base64":
        try:
            return unb64(data.decode("ascii"))
        except UnicodeError:
            raise CryptoError("INVALID_BASE64") from None
    if encoding == "hex":
        if not re.fullmatch(rb"(?:[0-9a-fA-F]{2})*", data):
            raise CryptoError("INVALID_HEX")
        return bytes.fromhex(data.decode("ascii"))
    if encoding == "gzip":
        try:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            result = dec.decompress(data, MAX_INPUT + 1)
            if len(result) > MAX_INPUT or not dec.eof or dec.unused_data or dec.unconsumed_tail:
                raise CryptoError("DECOMPRESSION_LIMIT_OR_TRAILING_DATA")
            return result
        except zlib.error:
            raise CryptoError("INVALID_GZIP") from None
    raise CryptoError("UNSUPPORTED_TRANSFORM")

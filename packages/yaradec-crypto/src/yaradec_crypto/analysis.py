"""Bounded static indicators; does not execute code or infer algorithms from entropy."""

from __future__ import annotations

import ast
import hashlib
import re
from typing import Any

from .core import CryptoError, bounded

APIS = {
    "cryptography.hazmat.primitives.ciphers.aead.AESGCM": ("AES-GCM", "authenticated_cipher"),
    "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305": (
        "ChaCha20-Poly1305",
        "authenticated_cipher",
    ),
    "cryptography.hazmat.primitives.asymmetric.padding.OAEP": ("RSA-OAEP", "padding_configuration"),
    "cryptography.hazmat.primitives.ciphers.modes.CBC": ("CBC", "unauthenticated_mode"),
    "cryptography.hazmat.primitives.ciphers.algorithms.AES": ("AES", "cipher_configuration"),
    "cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC": ("PBKDF2", "key_derivation"),
    "base64.b64decode": ("Base64", "encoding"),
    "hashlib.sha256": ("SHA256", "hashing"),
}


def analyze_code(data: bytes, *, language: str = "python") -> dict[str, Any]:
    bounded(data, 256 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    if language != "python":
        # YARA/API strings are detection indicators, not proof the program calls an API.
        names = sorted(
            {
                n
                for n in (
                    "AESGCM",
                    "ChaCha20Poly1305",
                    "RSA",
                    "BCryptEncrypt",
                    "EVP_EncryptInit_ex",
                )
                if re.search(rb"\b" + n.encode() + rb"\b", data)
            }
        )
        return {
            "scope": "TEXT_INDICATORS_ONLY",
            "source_sha256": digest,
            "indicators": names,
            "vulnerabilities": [],
            "status": "NO_EXECUTION_CLAIM",
        }
    try:
        tree = ast.parse(data)
    except (SyntaxError, UnicodeError, RecursionError, ValueError):
        raise CryptoError("INVALID_OR_TOO_COMPLEX_CODE") from None
    nodes = list(ast.walk(tree))
    if len(nodes) > 20000:
        raise CryptoError("CODE_COMPLEXITY_LIMIT")
    aliases: dict[str, str] = {}
    # Only straight-line module statements. Local scopes/branches require a richer analysis.
    for n in tree.body:
        if isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                aliases[a.asname or a.name] = n.module + "." + a.name
        elif isinstance(n, ast.Import):
            for a in n.names:
                aliases[a.asname or a.name.split(".")[0]] = (
                    a.name if a.asname else a.name.split(".")[0]
                )

    def full(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return aliases.get(node.id, "")
        if isinstance(node, ast.Attribute):
            prefix = full(node.value)
            return prefix + "." + node.attr if prefix else ""
        return ""

    findings: list[dict[str, Any]] = []
    objects: dict[str, str] = {}
    for statement in tree.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            continue
        if not isinstance(statement, (ast.Assign, ast.Expr)):
            continue
        for call in ast.walk(statement):
            if not isinstance(call, ast.Call):
                continue
            name = full(call.func)
            if name in APIS:
                algorithm, category = APIS[name]
                fact: dict[str, Any] = {
                    "id": "E" + str(len(findings) + 1),
                    "line": call.lineno,
                    "api": name,
                    "algorithm": algorithm,
                    "category": category,
                    "certainty": "STATIC_CALL_REFERENCE",
                    "security_conclusion": "NOT_ESTABLISHED",
                }
                if (
                    call.args
                    and isinstance(call.args[0], ast.Constant)
                    and isinstance(call.args[0].value, bytes)
                ):
                    fact["literal_argument_bytes"] = len(call.args[0].value)
                    if algorithm in {"AES-GCM", "ChaCha20-Poly1305", "AES"}:
                        fact["key_bits"] = 8 * len(call.args[0].value)
                if category == "authenticated_cipher":
                    fact["tag_bytes"] = 16
                findings.append(fact)
            if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
                obj = call.func.value.id
                if obj in objects and call.func.attr in ("encrypt", "decrypt"):
                    nonce = call.args[0] if call.args else None
                    fact = {
                        "id": "E" + str(len(findings) + 1),
                        "line": call.lineno,
                        "algorithm": objects[obj],
                        "operation": call.func.attr,
                        "category": "authenticated_operation_reference",
                        "authentication": "LIBRARY_TAG_CHECK"
                        if call.func.attr == "decrypt"
                        else "TAG_APPENDED",
                        "security_conclusion": "NOT_ESTABLISHED",
                    }
                    if isinstance(nonce, ast.Constant) and isinstance(nonce.value, bytes):
                        fact["nonce_bytes"] = len(nonce.value)
                        fact["concern"] = "LITERAL_NONCE_REQUIRES_REUSE_REVIEW"
                    findings.append(fact)
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    objects.pop(target.id, None)
                    aliases.pop(target.id, None)
                    if isinstance(statement.value, ast.Call):
                        qualified = full(statement.value.func)
                        if qualified in APIS and APIS[qualified][1] == "authenticated_cipher":
                            objects[target.id] = APIS[qualified][0]
    return {
        "scope": "PYTHON_STRAIGHT_LINE_STATIC_REFERENCES",
        "source_sha256": digest,
        "findings": findings,
        "vulnerabilities": [],
        "limitations": [
            "No execution or general dataflow proof",
            "No confirmed nonce reuse",
            "No exception-path or authentication-bypass proof",
            "Imports may be shadowed at runtime",
        ],
    }


def analyze_yara(data: bytes) -> dict[str, Any]:
    """Optional integration: the existing decoder owns YARA and XOR/Base64 pattern semantics."""
    bounded(data)
    from yaradec.errors import YaraDecError
    from yaradec.pipeline import recover_bytes

    try:
        recovery = recover_bytes(data, retain_pattern_evidence=False)
        source = recovery.source().encode()
    except YaraDecError:
        raise CryptoError("INVALID_OR_UNSUPPORTED_YARA") from None
    result = analyze_code(source, language="yara")
    result["yara_recovery_complete"] = recovery.complete
    result["rule_count"] = len(recovery.outcomes)
    result["scope"] = "RECOVERED_YARA_DETECTION_INDICATORS_ONLY"
    return result

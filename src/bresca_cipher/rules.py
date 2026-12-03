"""Recognize narrow, documented constructs without evaluating source."""
import ast
from dataclasses import dataclass
import io
from pathlib import PurePosixPath
import re
import tokenize


@dataclass(frozen=True)
class Match:
    rule_id: str
    category: str
    algorithm: str
    confidence: str
    line: int
    evidence: str
    recommendation: str
    verification: str
    reference: str


JWT_DOC = "https://pyjwt.readthedocs.io/en/stable/api.html"
HASH_DOC = "https://docs.python.org/3/library/hashlib.html"
WRAP_DOC = "https://cryptography.io/en/latest/hazmat/primitives/keywrap/"
TLS_DOC = "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols"
JWT_ASYMMETRIC = frozenset(
    f"{family}{bits}" for family in ("RS", "PS", "ES") for bits in (256, 384, 512)
) | {"EdDSA", "ES256K"}
JWT_HMAC = {"HS256", "HS384", "HS512"}
WRAP_PREFIX = "cryptography.hazmat.primitives.keywrap."
WRAP = {
    "aes_key_wrap": "AES-KW", "aes_key_unwrap": "AES-KW",
    "aes_key_wrap_with_padding": "AES-KWP", "aes_key_unwrap_with_padding": "AES-KWP",
}
PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
TLS_DIRECTIVE = re.compile(r"^[ \t]*ssl_protocols[ \t]+([^;#\n]+?)[ \t]*;[ \t]*(?:#.*)?$")
GENERATED = re.compile(r"^\s*#\s*(?:code generated\b|(?:this file (?:is|was) )?(?:auto[- ]?)?generated\b|@generated\b)", re.I)


def file_context(path, content):
    parts = PurePosixPath(path.lower()).parts
    if "generated" in parts or any(GENERATED.search(s) for s in content.splitlines()[:5]):
        return "generated"
    if any(p in {"fixtures", "fixture", "tests", "test", "testdata"} for p in parts):
        return "test"
    if parts[-1].startswith("test_") or parts[-1].endswith("_test.py"):
        return "test"
    return "source"


def imports_in(tree):
    """Use unique module-level bindings; discard any visibly rebound names."""
    bindings = {}
    conflicts = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            pairs = [(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0])
                     for a in stmt.names]
        elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module:
            pairs = [(a.asname or a.name, f"{stmt.module}.{a.name}") for a in stmt.names]
        else:
            continue
        for local, target in pairs:
            if local in bindings and bindings[local] != target:
                conflicts.add(local)
            bindings[local] = target
    top_level = set(tree.body)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            conflicts.add(node.id)
        elif isinstance(node, ast.arg):
            conflicts.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            conflicts.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and node not in top_level:
            conflicts.update(a.asname or a.name.split(".")[0] for a in node.names)
    return {k: v for k, v in bindings.items() if k not in conflicts}


def qualified(node, bindings):
    attrs = []
    while isinstance(node, ast.Attribute):
        attrs.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id in bindings:
        return ".".join([bindings[node.id], *reversed(attrs)])
    return ""


def argument(call, key, index):
    return next((kw.value for kw in call.keywords if kw.arg == key),
                call.args[index] if len(call.args) > index else None)


def literal(node):
    if isinstance(node, ast.Constant):
        return node.value
    return None


def jwt_match(call):
    name = literal(argument(call, "algorithm", 2))
    headers = argument(call, "headers", 3)
    if isinstance(headers, ast.Dict):
        for key, value in zip(headers.keys, headers.values):
            if not isinstance(literal(key), str):
                name = None
            elif literal(key) == "alg":
                name = literal(value)
    elif headers is not None and not (isinstance(headers, ast.Constant) and headers.value is None):
        name = None
    if any(kw.arg is None for kw in call.keywords) or any(isinstance(a, ast.Starred) for a in call.args):
        name = None
    known = isinstance(name, str) and name in JWT_ASYMMETRIC | JWT_HMAC
    guidance = "Record the issuer, key custody and verifier allowlists. Rehearse a key rotation in staging before retiring an old verification key."
    if known and name in JWT_ASYMMETRIC:
        guidance += " Confirm issuer and verifier support before selecting any new signature scheme."
    if known and name in JWT_HMAC:
        guidance += " Map every holder of the shared secret before changing it."
    return Match("PY-JWT-ENCODE", "signing", name if known else "unresolved", "high" if known else "medium",
                 call.lineno, "Imported jwt.encode call with a recognized literal signing algorithm." if known else
                 "Imported jwt.encode call. The effective algorithm needs inspection.", guidance,
                 "Using synthetic claims, verify current and rotated keys during overlap. Require rejection of an unexpected algorithm, a modified token and an expired token.", JWT_DOC)


def hash_match(call, name):
    if name == "hashlib.new":
        algo = literal(argument(call, "name", 0))
        algo = algo.lower() if isinstance(algo, str) else None
    else:
        algo = name.removeprefix("hashlib.")
    if algo not in {"md5", "sha1"}:
        return None
    non_security = any(k.arg == "usedforsecurity" and literal(k.value) is False for k in call.keywords)
    evidence = "Imported hashlib call explicitly selects a legacy digest."
    if non_security:
        evidence += " The caller declares usedforsecurity=False."
    return Match("PY-LEGACY-DIGEST", "legacy-digest", {"md5": "MD5", "sha1": "SHA-1"}[algo], "high",
                 call.lineno, evidence,
                 "Trace how the digest is consumed. For collision resistance, version the format and dual-read while introducing SHA-256. For authenticity, use a supported MAC or signature. Coordinate external format requirements first.",
                 "Compare old and new results on golden records. Test compatibility with old manifests and check the security control independently of any checksum.", HASH_DOC)


def python_matches(content):
    # Bound expression complexity before handing a source file to CPython's parser.
    tokens_in_statement = 0
    run_length = 0
    for token in tokenize.generate_tokens(io.StringIO(content).readline):
        if token.type == tokenize.NEWLINE:
            tokens_in_statement = 0
        tokens_in_statement += 1
        if token.type == tokenize.INDENT:
            run_length += 1
        elif token.type == tokenize.DEDENT:
            run_length -= 1
        if tokens_in_statement > 600 or run_length > 60:
            raise ValueError("parser limit")
    tree = ast.parse(content)
    bindings = imports_in(tree)
    matches = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        name = qualified(call.func, bindings)
        match = None
        if name == "jwt.encode":
            match = jwt_match(call)
        elif name in {"hashlib.md5", "hashlib.sha1", "hashlib.new"}:
            match = hash_match(call, name)
        elif name.startswith(WRAP_PREFIX) and name[len(WRAP_PREFIX):] in WRAP:
            operation = name[len(WRAP_PREFIX):]
            match = Match("PY-AES-KEYWRAP", "wrapping", WRAP[operation], "high", call.lineno,
                          "Imported symmetric key wrapping API: " + operation + ".",
                          "Document wrapping-key custody, version identifiers and access to previous keys. Preserve the existing wrapping format during rotation unless every consumer supports a replacement.",
                          "Wrap and unwrap a synthetic key with the configured provider. In staging, recover an older version and verify that an incorrect wrapping key fails.", WRAP_DOC)
        if match:
            matches.append(match)
    return matches


def config_matches(content):
    matches = []
    for line, text in enumerate(content.splitlines(), 1):
        m = TLS_DIRECTIVE.fullmatch(text)
        if not m:
            continue
        versions = set(m[1].split())
        if not versions or not versions.issubset(PROTOCOLS):
            continue
        legacy = bool(versions.intersection(PROTOCOLS[:4]))
        matches.append(Match("NGINX-TLS-POLICY", "transport", " / ".join(v for v in PROTOCOLS if v in versions),
                             "medium", line, "Single-line NGINX ssl_protocols directive with explicit protocol versions.",
                             "Check client compatibility in staging before removing legacy protocol versions." if legacy else
                             "Record the listener owner, termination point and negotiated key exchange. Protocol versions alone do not identify a post-quantum group.",
                             "Validate the NGINX configuration. In staging, test the supported client matrix and record the negotiated protocol and group at the actual termination point.", TLS_DOC))
    return matches

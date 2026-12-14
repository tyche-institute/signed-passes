"""Signed Passes, witness tool 0.2: a station owner signs a record of one SatNOGS observation.

Commands
--------
keygen   make a key pair; the private key file is readable by its owner only
make     build a witness record (DRAFT 0.1 schema) from SatNOGS observation metadata,
         the artifact files and the owner's statements, then sign it
verify   check a record: schema, signature, and (if the files are given) every digest
         and the fields that come from the observation metadata

The record format is fixed by ../docs/witness-record.schema.json (DRAFT 0.1).
The signature covers the JCS (RFC 8785, JSON Canonicalization Scheme) form of the record
without its "signature" member. JCS is implemented below (`jcs`).

Ed25519 keys work with the system's own cryptography package, even an old one.
ML-DSA-65 keys need a cryptography package that has ML-DSA (requirements.txt).

No network access. Nothing is uploaded. Tyche Institute holds no key.
"""
from __future__ import annotations

import argparse
import base64
import calendar
import hashlib
import json
import math
import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone

try:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
except ImportError:  # no cryptography package, or one too old to have Ed25519
    print("error: witness tool needs the Python package cryptography; on Debian, Ubuntu and Raspberry Pi OS "
          "install it with: sudo apt install python3-cryptography (see README.md)")
    sys.exit(2)

try:  # ML-DSA is in newer cryptography packages only (the tool is tested with 51.0.0); Ed25519 does not need it
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None

try:
    import jsonschema  # used only for validation, and only if it is installed
    if not hasattr(jsonschema, "Draft202012Validator"):  # jsonschema < 4.0 cannot read a 2020-12 schema
        jsonschema = None
except ImportError:  # pragma: no cover - depends on the machine
    jsonschema = None

VERSION = "0.2"  # the tool
FORMAT = "0.1"  # the record format (DRAFT 0.1 schema) and the key files; unchanged since tool 0.1
HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PATH = os.path.join(HERE, "..", "docs", "witness-record.schema.json")
# The tool is written for exactly this schema file. A changed schema needs a changed tool.
SCHEMA_SHA256 = "291d2438121afda1a689e6cbbf776afc1ba5368dfac88d6d8f06a3ef9bda1238"

EXIT_VALID, EXIT_SIGNATURE, EXIT_USAGE, EXIT_SCHEMA, EXIT_DIGEST = 0, 1, 2, 3, 4

MAX_JSON_BYTES = 1 << 24  # 16 MiB; key files, records and 1 observation's metadata are far smaller
MAX_SHOWN = 300  # characters of an input value shown in a message


class WitnessError(Exception):
    """An input the tool refuses. The message is shown to the user."""


def one_line(text: str, limit: int = MAX_SHOWN) -> str:
    """Text for the terminal: invisible and control characters escaped, at most `limit` characters kept."""
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)
    return text if len(text) <= limit else text[:limit] + "..."


# =========================================================================== RFC 8785 (JCS)

class JcsError(WitnessError):
    pass


MAX_EXACT_INT = 2 ** 53  # every integer up to this size is exact as an IEEE 754 double


def _jcs_number(x: float) -> str:
    """ECMAScript Number.prototype.toString for a finite double (RFC 8785 section 3.2.2.3)."""
    if math.isnan(x) or math.isinf(x):
        raise JcsError("NaN and Infinity are not allowed in JSON")
    if x == 0:
        return "0"  # also -0
    sign = "-" if x < 0 else ""
    # repr() gives the shortest digit string that reads back to the same double
    # (closest one if there are several); ECMAScript asks for the same digits.
    mant, _, exp = repr(abs(x)).partition("e")
    whole, _, frac = mant.partition(".")
    digits = whole + frac
    n = len(whole) + (int(exp) if exp else 0)  # value = 0.<digits> * 10**n
    stripped = digits.lstrip("0")
    n -= len(digits) - len(stripped)
    digits = stripped.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


_SHORT_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def _jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        c = ord(ch)
        if 0xD800 <= c <= 0xDFFF:
            raise JcsError("lone surrogate in string (not I-JSON, RFC 7493)")
        if c in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[c])
        elif c < 0x20:
            out.append("\\u%04x" % c)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs(v) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) > MAX_EXACT_INT:
            shown = str(v) if v.bit_length() <= 256 else "with 78 or more digits"
            raise JcsError(f"integer {shown} is larger than 2^53 in absolute value; "
                           "RFC 8785 reads numbers as IEEE 754 doubles, refused")
        return str(v)
    if isinstance(v, float):
        return _jcs_number(v)
    if isinstance(v, str):
        return _jcs_string(v)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        names = {}
        for key in v:
            if not isinstance(key, str):
                raise JcsError("object member names must be strings")
            names[key] = _jcs_string(key)  # refuses a lone surrogate before the sort below meets it
        keys = sorted(v, key=lambda key: key.encode("utf-16-be"))  # order of UTF-16 code units
        return "{" + ",".join(names[key] + ":" + _jcs(v[key]) for key in keys) + "}"
    raise JcsError(f"type {type(v).__name__} is not a JSON value")


def jcs(value) -> bytes:
    """RFC 8785 canonical form, as UTF-8 bytes."""
    return _jcs(value).encode("utf-8")


def _no_duplicates(pairs):
    obj = {}
    for key, val in pairs:
        if key in obj:
            raise JcsError(f"duplicate member name {key!r}")
        obj[key] = val
    return obj


def _no_constant(name):
    raise JcsError(f"{name} is not allowed in JSON")


MAX_INT_DIGITS = 4300  # Python's own limit since 3.9.14, 3.10.7 and 3.11; applied here on every Python


def _int_of_sane_length(text: str) -> int:
    # Before the conversion: on a Python without the limit, a very long integer takes quadratic time.
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise JcsError(f"not accepted: an integer of more than {MAX_INT_DIGITS} digits")
    return int(text)


def parse_json(data: bytes):
    """Strict JSON reader: UTF-8 only, no duplicate names, no NaN/Infinity."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise JcsError(f"not UTF-8: {e}") from None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant,
                          parse_int=_int_of_sane_length)
    except RecursionError:
        raise JcsError("not JSON: nested too deeply") from None
    except json.JSONDecodeError as e:
        raise JcsError(f"not JSON: {e}") from None
    except ValueError as e:  # Python's own limit on integer length, should _int_of_sane_length ever miss a case
        raise JcsError(f"not accepted: {str(e).split(';')[0]}") from None


# =========================================================================== reading files

def _read_at_most(f, path: str) -> bytes:
    data = f.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise WitnessError(f"{path} is larger than {MAX_JSON_BYTES} bytes; refused")
    return data


def read_json_file(path: str):
    """A key, record or metadata file: at most MAX_JSON_BYTES bytes of strict JSON."""
    with open(path, "rb") as f:
        return parse_json(_read_at_most(f, path))


# =========================================================================== keys and signatures

ALGS = ("ed25519", "ml-dsa-65", "hybrid-ed25519-ml-dsa-65")
ED_PUB, ED_SIG, ML_PUB, ML_SIG = 32, 64, 1952, 3309

NO_ML_DSA = ("ML-DSA-65 cannot be used or checked here: this Python's cryptography package has no ML-DSA. "
             "Install requirements.txt in a virtual environment (see README.md). Ed25519 works without it.")


def _need_ml_dsa() -> None:
    if mldsa is None:
        raise WitnessError(NO_ML_DSA)


def _ed_public_raw(key) -> bytes:
    # The long spelling: public_bytes_raw() exists only since cryptography 40.
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _ed_private_raw(key) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def unb64u(s: str) -> bytes:
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise WitnessError("not base64url without padding")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(raw) != s:  # refuse non-canonical encodings (stray low bits)
        raise WitnessError("non-canonical base64url")
    return raw


class PrivateKey:
    def __init__(self, alg: str, ed_seed: bytes | None = None, ml_seed: bytes | None = None):
        if alg not in ALGS:
            raise WitnessError(f"unknown algorithm {alg!r}")
        self.alg = alg
        need_ed, need_ml = alg != "ml-dsa-65", alg != "ed25519"
        if (ed_seed is not None) != need_ed or (ml_seed is not None) != need_ml:
            raise WitnessError(f"key material does not match algorithm {alg}")
        if need_ml:
            _need_ml_dsa()
        self.ed = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed) if need_ed else None
        self.ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(ml_seed) if need_ml else None

    @staticmethod
    def generate(alg: str) -> "PrivateKey":
        if alg not in ALGS:
            raise WitnessError(f"unknown algorithm {alg!r}")
        return PrivateKey(alg,
                          os.urandom(32) if alg != "ml-dsa-65" else None,
                          os.urandom(32) if alg != "ed25519" else None)

    def public_bytes(self) -> bytes:
        out = b""
        if self.ed is not None:
            out += _ed_public_raw(self.ed.public_key())
        if self.ml is not None:
            out += self.ml.public_key().public_bytes_raw()
        return out

    def sign(self, msg: bytes) -> bytes:
        out = b""
        if self.ed is not None:
            out += self.ed.sign(msg)
        if self.ml is not None:
            out += self.ml.sign(msg)  # FIPS 204 ML-DSA, empty context, randomised (hedged)
        return out

    def to_json(self) -> dict:
        d = {"witness_private_key": FORMAT, "alg": self.alg}
        if self.ed is not None:
            d["ed25519_seed"] = b64u(_ed_private_raw(self.ed))
        if self.ml is not None:
            d["ml_dsa_65_seed"] = b64u(self.ml.private_bytes_raw())
        return d


# Ed25519 public keys of small order: every encoding, sign bit cleared (the 7 values of libsodium's
# blocklist). Under such a key anyone can make a signature that verifies for every message.
_ED25519_SMALL_ORDER = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
))


def weak_public_key(alg: str, public_key: bytes) -> str | None:
    """Why anyone could sign under this public key, or None.
    Only the Ed25519 part is checked: FIPS 204 defines no check of an ML-DSA public key except its length."""
    if alg != "ml-dsa-65":
        ed = public_key[:ED_PUB]
        if len(ed) == ED_PUB and ed[:31] + bytes([ed[31] & 0x7F]) in _ED25519_SMALL_ORDER:
            return "Ed25519 public key of small order"
    return None


def key_id(public_key: bytes) -> str:
    """Schema: "SHA-256 of the owner's public key". Here: of the raw public key bytes
    (hybrid: Ed25519 raw key followed by ML-DSA-65 raw key)."""
    return hashlib.sha256(public_key).hexdigest()


def _pub_len(alg: str) -> int:
    return {"ed25519": ED_PUB, "ml-dsa-65": ML_PUB, "hybrid-ed25519-ml-dsa-65": ED_PUB + ML_PUB}[alg]


def verify_signature(alg: str, public_key: bytes, msg: bytes, sig: bytes) -> bool:
    """False: the signature is not valid.
    A signature that this Python cannot check is never reported as invalid, and never as valid: the call raises
    WitnessError where the cryptography package has no ML-DSA module, and UnsupportedAlgorithm where the module
    is there but its OpenSSL has no ML-DSA."""
    try:
        if len(public_key) != _pub_len(alg) or weak_public_key(alg, public_key):
            return False
        if alg == "ed25519":
            if len(sig) != ED_SIG:
                return False
            ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(sig, msg)
            return True
        if alg == "ml-dsa-65":
            if len(sig) != ML_SIG:
                return False
            _need_ml_dsa()
            mldsa.MLDSA65PublicKey.from_public_bytes(public_key).verify(sig, msg)
            return True
        if alg == "hybrid-ed25519-ml-dsa-65":  # both halves must verify
            if len(sig) != ED_SIG + ML_SIG:
                return False
            ed25519.Ed25519PublicKey.from_public_bytes(public_key[:ED_PUB]).verify(sig[:ED_SIG], msg)
            _need_ml_dsa()  # after the Ed25519 half: a bad Ed25519 half is invalid whatever the ML-DSA half is
            mldsa.MLDSA65PublicKey.from_public_bytes(public_key[ED_PUB:]).verify(sig[ED_SIG:], msg)
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


def write_private_key(path: str, key: PrivateKey) -> None:
    """New file only (never overwrites), mode 0600 from the moment it exists. On any failure the file is removed."""
    data = (json.dumps(key.to_json(), indent=2) + "\n").encode("ascii")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:  # os.write may write only part of the data
            view = view[os.write(fd, view):]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        os.unlink(path)  # leave no empty or partial key file behind
        raise
    os.close(fd)


def read_private_key(path: str) -> PrivateKey:
    with open(path, "rb") as f:
        st = os.fstat(f.fileno())  # the mode of the file actually read
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise WitnessError(f"private key file {path} can be read by others "
                               f"(mode {stat.S_IMODE(st.st_mode):o}); run: chmod 600 {path}")
        d = parse_json(_read_at_most(f, path))
    if not isinstance(d, dict) or d.get("witness_private_key") != FORMAT:
        raise WitnessError(f"{path} is not a witness tool private key file (format {FORMAT})")
    ed = unb64u(d["ed25519_seed"]) if "ed25519_seed" in d else None
    ml = unb64u(d["ml_dsa_65_seed"]) if "ml_dsa_65_seed" in d else None
    return PrivateKey(d.get("alg"), ed, ml)


def public_key_json(key: PrivateKey) -> dict:
    pub = key.public_bytes()
    return {"witness_public_key": FORMAT, "alg": key.alg, "key_id": key_id(pub), "public_key": b64u(pub)}


def read_public_key(path: str) -> tuple[str, bytes]:
    d = read_json_file(path)
    if not isinstance(d, dict) or d.get("witness_public_key") != FORMAT or d.get("alg") not in ALGS:
        raise WitnessError(f"{path} is not a witness tool public key file (format {FORMAT})")
    pub = unb64u(d.get("public_key", ""))
    if len(pub) != _pub_len(d["alg"]):
        raise WitnessError(f"{path}: wrong public key length for {d['alg']}")
    if d.get("key_id") != key_id(pub):
        raise WitnessError(f"{path}: key_id does not match the public key in the file")
    weak = weak_public_key(d["alg"], pub)
    if weak:
        raise WitnessError(f"{path}: {weak}; anyone could make a signature that verifies under it")
    return d["alg"], pub


# =========================================================================== schema

def load_schema(path: str = SCHEMA_PATH) -> dict:
    with open(path, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != SCHEMA_SHA256:
        raise WitnessError(f"schema file {path} is not the DRAFT 0.1 schema this tool was written for")
    return parse_json(raw)


# ASCII digits only (re.ASCII): in a str pattern, \d would also match other scripts' digits.
_RFC3339 = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|([+-])(\d{2}):(\d{2}))",
                      re.ASCII)


def parse_rfc3339(s) -> datetime | None:
    """RFC 3339 date-time, or None. A leap second (:60) is accepted and read as :59.
    Years 0001 to 9999 only (the range of Python's datetime)."""
    m = _RFC3339.fullmatch(s) if isinstance(s, str) else None
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(m.group(i)) for i in range(1, 7))
    if not (1 <= mo <= 12 and 1 <= d <= calendar.monthrange(y, mo)[1] and h <= 23 and mi <= 59 and sec <= 60):
        return None
    if m.group(9) and (int(m.group(10)) > 23 or int(m.group(11)) > 59):
        return None
    micro = int((m.group(7)[1:] + "000000")[:6]) if m.group(7) else 0
    tz = timezone.utc
    if m.group(9):
        off = timedelta(hours=int(m.group(10)), minutes=int(m.group(11)))
        tz = timezone(off if m.group(9) == "+" else -off)
    try:
        return datetime(y, mo, d, h, mi, min(sec, 59), micro, tzinfo=tz)
    except ValueError:  # year 0000: outside Python's datetime range
        return None


_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, float) and v.is_integer()),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
}
_ANNOTATIONS = {"$schema", "$id", "title", "description", "format"}


def _builtin_errors(v, s: dict, path: str, out: list) -> None:
    """Validator for exactly the JSON Schema keywords the DRAFT 0.1 schema uses."""
    unknown = set(s) - _ANNOTATIONS - {"type", "additionalProperties", "required", "properties",
                                         "const", "enum", "pattern", "minimum", "maximum"}
    if unknown:
        raise WitnessError(f"built-in validator does not know schema keyword(s) {sorted(unknown)}")
    if "type" in s and not _TYPES[s["type"]](v):
        out.append(f"{path}: is not of type {s['type']}")
        return
    if "const" in s and not (v == s["const"] and type(v) is type(s["const"])):
        out.append(f"{path}: must be {s['const']!r}")
    if "enum" in s and not any(v == e and type(v) is type(e) for e in s["enum"]):
        out.append(f"{path}: {v!r} is not one of {s['enum']}")
    if isinstance(v, str) and "pattern" in s and not re.search(s["pattern"], v):
        out.append(f"{path}: {v!r} does not match {s['pattern']!r}")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        if "minimum" in s and v < s["minimum"]:
            out.append(f"{path}: {v} is less than {s['minimum']}")
        if "maximum" in s and v > s["maximum"]:
            out.append(f"{path}: {v} is greater than {s['maximum']}")
    if isinstance(v, dict):
        for r in s.get("required", []):
            if r not in v:
                out.append(f"{path}: required member {r!r} is missing")
        props = s.get("properties", {})
        for k, val in v.items():
            if k in props:
                _builtin_errors(val, props[k], f"{path}.{k}", out)
            elif s.get("additionalProperties") is False:
                out.append(f"{path}: member {k!r} is not allowed")


def _extra_errors(v, s: dict, path: str, out: list) -> None:
    """Two checks a Python JSON Schema validator does not make by itself:
    1. "format": "date-time" is only an annotation in JSON Schema 2020-12; we assert RFC 3339.
    2. Patterns are ECMA-262 regular expressions, where "$" matches only at the very end.
       Python's re lets "$" match before a final newline, so "abc\\n" would pass "^[a-z]+$"."""
    if isinstance(v, str):
        if s.get("format") == "date-time" and parse_rfc3339(v) is None:
            out.append(f"{path}: {v!r} is not an RFC 3339 date-time")
        if s.get("pattern", "").endswith("$") and v.endswith("\n"):
            out.append(f"{path}: ends with a newline")
    if isinstance(v, dict):
        for k, val in v.items():
            if k in s.get("properties", {}):
                _extra_errors(val, s["properties"][k], f"{path}.{k}", out)


def schema_errors(record, schema: dict, *, use_jsonschema: bool = True) -> list[str]:
    out: list[str] = []
    if use_jsonschema and jsonschema is not None:
        validator = jsonschema.Draft202012Validator(schema)
        for e in sorted(validator.iter_errors(record), key=lambda e: list(e.absolute_path)):
            out.append("$" + "".join(f".{p}" for p in e.absolute_path) + ": " + e.message)
    else:
        _builtin_errors(record, schema, "$", out)
    _extra_errors(record, schema, "$", out)
    return out


# =========================================================================== digests and record

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_frames(path: str) -> list[str]:
    """Decoded frames: a text file, 1 frame per line, as hexadecimal (either case)."""
    with open(path, "rb") as f:
        raw = f.read()
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise WitnessError(f"{path}: frames file must be ASCII hex, 1 frame per line") from None
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    frames = []
    for i, line in enumerate(lines, 1):
        line = line.strip()
        # A character class, not a repeated group: the regular expression then needs no memory per character.
        if not line or len(line) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", line):
            raise WitnessError(f"{path} line {i}: not a non-empty, even-length hex frame")
        frames.append(line.lower())
    return frames


def frames_list_sha256(frames: list[str]) -> str:
    """Schema: SHA-256 of the decoded frames, one lower-case hex frame per line, LF-terminated."""
    return hashlib.sha256("".join(f.lower() + "\n" for f in frames).encode("ascii")).hexdigest()


def tle_sha256(tle1: str, tle2: str) -> str:
    """Schema: SHA-256 of the two TLE lines the station used. Here: line 1 + LF + line 2 + LF,
    ASCII, exactly as given (no name line "0 ...", no trimming)."""
    if not (isinstance(tle1, str) and isinstance(tle2, str) and tle1.isascii() and tle2.isascii()):
        raise WitnessError("metadata: tle1 and tle2 must be ASCII text")
    return hashlib.sha256((tle1 + "\n" + tle2 + "\n").encode("ascii")).hexdigest()


# Fields read from the SatNOGS network API observation object
META_FIELDS = ("id", "ground_station", "norad_cat_id", "tle1", "tle2", "start", "end",
               "center_frequency", "observation_frequency", "transmitter_mode", "transmitter_baud")


def _need(meta: dict, name: str):
    if name not in meta or meta[name] is None:
        raise WitnessError(f"metadata: field {name!r} is missing or null")
    return meta[name]


def _wrong_type(name: str, value, want: str) -> WitnessError:
    # An array or object is named, not shown: one nested deeply enough has no repr.
    if isinstance(value, (list, dict)):
        kind = "array" if isinstance(value, list) else "object"
        return WitnessError(f"metadata: {name} is a JSON {kind}, not {want}")
    shown = json.dumps(value, ensure_ascii=False) if isinstance(value, (str, int, float, bool)) or value is None else repr(value)
    return WitnessError(f"metadata: {name} {shown} is not {want}")


def _need_integer(meta: dict, name: str) -> int:
    """A metadata number that must be an integer. 58023.0 is the same JSON number as 58023."""
    value = _need(meta, name)
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if not isinstance(value, int) or isinstance(value, bool):
        raise _wrong_type(name, value, "an integer")
    return value


def _need_id_text(meta: dict, name: str) -> str:
    """An id as record text. SatNOGS writes ids as integers; text is taken as it is."""
    value = _need(meta, name)
    if isinstance(value, str):
        return value
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if not isinstance(value, int) or isinstance(value, bool):
        raise _wrong_type(name, value, "an integer or text")
    return str(value)


def metadata_values(meta) -> dict:
    """The record fields that come from the SatNOGS metadata of 1 observation, by record path.
    `make` writes them; `verify --metadata` compares them with the record. `radio.mode` is not here:
    `make --mode` may set it by hand. A value of the wrong type is refused (exit code 2), not compared."""
    if not isinstance(meta, dict):
        raise WitnessError("metadata must be 1 JSON object (1 observation)")
    start, end = _need(meta, "start"), _need(meta, "end")
    t0, t1 = parse_rfc3339(start), parse_rfc3339(end)
    if t0 is None or t1 is None:
        raise WitnessError("metadata: start/end are not RFC 3339 date-times")
    if t1 < t0:
        raise WitnessError("metadata: end is before start")
    freq = meta.get("center_frequency")
    if freq is None:
        freq = _need(meta, "observation_frequency")
    if isinstance(freq, float) and freq.is_integer() and abs(freq) <= 2 ** 53:
        freq = int(freq)  # the same JSON number as the integer, as for the ids above
    if not isinstance(freq, int) or isinstance(freq, bool):
        raise _wrong_type("frequency", freq, "an integer number of Hz")
    return {
        "observation.id": _need_id_text(meta, "id"),
        "station.id": _need_id_text(meta, "ground_station"),
        "satellite.norad": _need_integer(meta, "norad_cat_id"),
        "satellite.tle_sha256": tle_sha256(_need(meta, "tle1"), _need(meta, "tle2")),
        "pass.start_utc": start,
        "pass.end_utc": end,
        "radio.center_hz": freq,
    }


def unsigned_record(meta: dict, *, waterfall: str, audio: str | None, iq: str | None,
                    frames: list[str], crc_ok: int, station_id: str, grid: str, callsign: str | None,
                    clock_source: str, mode: str | None = None, doppler_fit: str = "not_done",
                    doppler_rms_hz: float | None = None, doppler_points: int | None = None) -> dict:
    m = metadata_values(meta)
    if m["station.id"] != station_id:
        raise WitnessError(f"metadata says ground_station {meta['ground_station']!r}, "
                           f"but the owner states station {station_id!r}")
    if mode is None:
        mode = _need(meta, "transmitter_mode")
        if not isinstance(mode, str):  # never written as str(True) or str(5)
            raise _wrong_type("transmitter_mode", mode, "text")
        baud = meta.get("transmitter_baud")
        if isinstance(baud, float) and baud.is_integer():
            baud = int(baud)
        if isinstance(baud, int) and not isinstance(baud, bool) and baud > 0:
            mode = f"{mode} {baud}"
    if not 0 <= crc_ok <= len(frames):
        raise WitnessError(f"crc_ok ({crc_ok}) must be between 0 and the number of frames ({len(frames)})")
    station = {"id": station_id, "grid": grid}
    if callsign is not None:
        station["callsign"] = callsign
    artifacts = {"waterfall_sha256": sha256_file(waterfall)}
    if audio is not None:
        artifacts["audio_sha256"] = sha256_file(audio)
    if iq is not None:
        artifacts["iq_sha256"] = sha256_file(iq)
    doppler: dict = {"fit": doppler_fit}
    if doppler_rms_hz is not None:
        doppler["rms_hz"] = float(doppler_rms_hz)
    if doppler_points is not None:
        doppler["points"] = doppler_points
    return {
        "v": FORMAT,
        "observation": {"network": "satnogs", "id": m["observation.id"]},
        "station": station,
        "satellite": {"norad": m["satellite.norad"], "tle_sha256": m["satellite.tle_sha256"]},
        "pass": {"start_utc": m["pass.start_utc"], "end_utc": m["pass.end_utc"], "clock_source": clock_source},
        "radio": {"center_hz": m["radio.center_hz"], "mode": mode},
        "artifacts": artifacts,
        "frames": {"count": len(frames), "crc_ok": crc_ok, "list_sha256": frames_list_sha256(frames)},
        "doppler": doppler,
    }


def signed_bytes(record: dict) -> bytes:
    """What is signed: the JCS form of the record without its "signature" member."""
    return jcs({k: v for k, v in record.items() if k != "signature"})


def sign_record(unsigned: dict, key: PrivateKey, schema: dict) -> dict:
    if "signature" in unsigned:
        raise WitnessError("record already has a signature member")
    pub = key.public_bytes()
    sig = key.sign(signed_bytes(unsigned))
    record = dict(unsigned)
    record["signature"] = {"alg": key.alg, "key_id": key_id(pub), "value": b64u(sig)}
    errs = schema_errors(record, schema)
    if errs:
        raise WitnessError("refusing to sign a record that is not schema-valid: " + one_line(errs[0]))
    return record


def verify_record(record_bytes: bytes, alg: str, public_key: bytes, schema: dict, *,
                  waterfall: str | None = None, audio: str | None = None, iq: str | None = None,
                  frames: str | None = None, metadata: str | None = None) -> tuple[int, str]:
    """Returns (exit code, one-line message).
    Raises WitnessError or UnsupportedAlgorithm when the signature needs ML-DSA and this Python has none
    (see verify_signature); main turns both into exit code 2."""
    try:
        record = parse_json(record_bytes)
    except JcsError as e:
        return EXIT_SCHEMA, f"schema invalid: {one_line(str(e))}"
    try:
        errs = schema_errors(record, schema)
    except RecursionError:  # jsonschema writes the value into its message; repr can run out of stack
        return EXIT_SCHEMA, "schema invalid: nested too deeply"
    if errs:
        more = f" (and {len(errs) - 1} more)" if len(errs) > 1 else ""
        return EXIT_SCHEMA, f"schema invalid: {one_line(errs[0])}{more}"
    sig = record["signature"]
    kid = key_id(public_key)
    if sig["key_id"] != kid:
        return EXIT_SIGNATURE, f"signature invalid: record names key {sig['key_id'][:16]}..., the given key is {kid[:16]}..."
    if sig["alg"] != alg:
        return EXIT_SIGNATURE, f"signature invalid: record says {sig['alg']}, the given key is {alg}"
    try:
        msg = signed_bytes(record)
        value = unb64u(sig["value"])
    except WitnessError as e:
        return EXIT_SCHEMA, f"schema invalid: {one_line(str(e))}"
    if not verify_signature(alg, public_key, msg, value):
        return EXIT_SIGNATURE, "signature invalid"
    checked: dict[str, list] = {"digest": [], "metadata": []}
    bad: dict[str, list] = {"digest": [], "metadata": []}

    def compare(kind: str, name: str, have, want) -> None:
        checked[kind].append(name)
        if jcs(have) != jcs(want):  # compared as RFC 8785 writes them: 2 and 2.0 are equal, true and 1 are not
            bad[kind].append(name)

    art = record["artifacts"]
    for name, path in (("waterfall_sha256", waterfall), ("audio_sha256", audio), ("iq_sha256", iq)):
        if path is not None:
            compare("digest", name, art.get(name), sha256_file(path))  # absent in record -> mismatch
    if frames is not None:
        fl = read_frames(frames)
        compare("digest", "frames.list_sha256", record["frames"]["list_sha256"], frames_list_sha256(fl))
        compare("digest", "frames.count", record["frames"]["count"], len(fl))
    if metadata is not None:
        for name, want in metadata_values(read_json_file(metadata)).items():
            part, member = name.split(".")
            compare("digest" if name.endswith("_sha256") else "metadata", name, record[part][member], want)
    if bad["digest"] or bad["metadata"]:
        return EXIT_DIGEST, "; ".join(f"{kind} mismatch: " + ", ".join(bad[kind])
                                      for kind in ("digest", "metadata") if bad[kind])
    line = (f"valid: {alg} signature by key {kid[:16]}...; digests checked: "
            + (", ".join(checked["digest"]) if checked["digest"] else "none (no files given)"))
    if checked["metadata"]:
        line += "; metadata checked: " + ", ".join(checked["metadata"])
    return EXIT_VALID, line


# =========================================================================== command line

def _need_posix() -> None:
    # On Windows, Python shows every file as readable by others: the private key check cannot work there.
    if os.name == "nt":
        raise WitnessError("keygen and make need Linux, macOS or another POSIX system; verify also works on Windows")


def _cmd_keygen(a) -> int:
    _need_posix()
    for path in (a.private, a.public):
        if os.path.lexists(path):
            raise WitnessError(f"{path} exists; keygen never overwrites a key file")
    if os.path.realpath(a.private) == os.path.realpath(a.public):
        raise WitnessError("--private and --public must name 2 different files")
    key = PrivateKey.generate(a.alg)
    pub = public_key_json(key)
    f = open(a.public, "x", encoding="ascii")  # fails before any private key exists
    try:
        with f:
            f.write(json.dumps(pub, indent=2) + "\n")
        write_private_key(a.private, key)
    except BaseException:
        os.unlink(a.public)  # never leave an empty public key, or one without its private key
        raise
    print(f"key id {pub['key_id']}")
    return EXIT_VALID


def _cmd_make(a) -> int:
    _need_posix()
    if os.path.lexists(a.out):  # early, clear refusal; open(..., "x") below stays the race-free guard
        raise WitnessError(f"{a.out} exists; make never overwrites a file")
    schema = load_schema(a.schema)
    key = read_private_key(a.key)
    meta = read_json_file(a.metadata)
    frames = read_frames(a.frames) if a.frames is not None else []  # --frames "" is a missing file, not 0 frames
    if a.crc_ok is None and frames:
        raise WitnessError("--crc-ok is required with --frames: how many of the frames passed their CRC check")
    unsigned = unsigned_record(
        meta, waterfall=a.waterfall, audio=a.audio, iq=a.iq, frames=frames, crc_ok=a.crc_ok or 0,
        station_id=a.station_id, grid=a.grid, callsign=a.callsign, clock_source=a.clock_source,
        mode=a.mode, doppler_fit=a.doppler_fit, doppler_rms_hz=a.doppler_rms_hz, doppler_points=a.doppler_points)
    record = sign_record(unsigned, key, schema)
    text = json.dumps(record, indent=2) + "\n"
    f = open(a.out, "x", encoding="ascii")
    try:
        with f:
            f.write(text)
    except BaseException:
        os.unlink(a.out)  # never leave an empty or partial record behind
        raise
    print(f"wrote {a.out}; signed with key {record['signature']['key_id']}")
    return EXIT_VALID


def _cmd_verify(a) -> int:
    schema = load_schema(a.schema)
    alg, pub = read_public_key(a.public_key)
    with open(a.record, "rb") as f:
        data = _read_at_most(f, a.record)
    code, msg = verify_record(data, alg, pub, schema, waterfall=a.waterfall, audio=a.audio, iq=a.iq,
                              frames=a.frames, metadata=a.metadata)
    print(msg)
    return code


def can_sign() -> dict:
    """What this Python can sign and check: {"ed25519": "yes" or "no (why)", "ml-dsa-65": ...}.
    Found by trying to make a key of each kind that the cryptography package offers. Never raises."""
    out = {}
    try:
        ed25519.Ed25519PrivateKey.from_private_bytes(bytes(32))
        out["ed25519"] = "yes"
    except UnsupportedAlgorithm:
        out["ed25519"] = "no (the OpenSSL of this cryptography package has no Ed25519)"
    except Exception as e:  # --version must answer, and must never end with exit code 1 ("signature invalid")
        out["ed25519"] = f"no ({type(e).__name__})"
    if mldsa is None:
        out["ml-dsa-65"] = "no (this cryptography package has no ML-DSA; see README.md)"
    else:
        try:
            mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))
            out["ml-dsa-65"] = "yes"
        except UnsupportedAlgorithm:
            out["ml-dsa-65"] = "no (the OpenSSL of this cryptography package has no ML-DSA; see README.md)"
        except Exception as e:
            out["ml-dsa-65"] = f"no ({type(e).__name__})"
    return out


class _PrintVersion(argparse.Action):
    """1 line, never wrapped (argparse's own version action folds long lines)."""

    def __call__(self, parser, namespace, values, option_string=None):
        can = can_sign()
        print(f"witness tool {VERSION}; record format DRAFT {FORMAT}; "
              f"Ed25519: {can['ed25519']}; ML-DSA-65: {can['ml-dsa-65']}")
        parser.exit()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="witness.py", description=f"Signed Passes witness tool {VERSION}")
    p.add_argument("--version", action=_PrintVersion, nargs=0, help="show the version and what this Python can sign")
    p.add_argument("--schema", default=SCHEMA_PATH, help="path of the DRAFT 0.1 schema file")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="make a key pair")
    k.add_argument("--alg", choices=ALGS, default="ed25519")
    k.add_argument("--private", required=True, help="new private key file (mode 0600, never overwritten)")
    k.add_argument("--public", required=True, help="new public key file")
    k.set_defaults(func=_cmd_keygen)

    m = sub.add_parser("make", help="build and sign a record of 1 observation")
    m.add_argument("--key", required=True, help="private key file")
    m.add_argument("--metadata", required=True, help="SatNOGS network API JSON of 1 observation")
    m.add_argument("--waterfall", required=True, help="waterfall image file")
    m.add_argument("--audio", help="audio file, if any")
    m.add_argument("--iq", help="IQ file, if any")
    fr = m.add_mutually_exclusive_group(required=True)
    fr.add_argument("--frames", help="decoded frames: text file, 1 hex frame per line")
    fr.add_argument("--no-frames", action="store_true", help="state that there are no decoded frames")
    m.add_argument("--crc-ok", type=int, help="how many of the frames passed their CRC check")
    m.add_argument("--station-id", required=True, help="SatNOGS station id (must match the metadata)")
    m.add_argument("--grid", required=True, help="Maidenhead locator, 4 or 6 characters")
    m.add_argument("--callsign", help="call sign, optional")
    m.add_argument("--clock-source", required=True, choices=("gnss_pps", "ntp", "unknown"))
    m.add_argument("--mode", help="radio mode text; default: transmitter_mode and transmitter_baud")
    m.add_argument("--doppler-fit", choices=("ok", "poor", "not_done"), default="not_done")
    m.add_argument("--doppler-rms-hz", type=float)
    m.add_argument("--doppler-points", type=int)
    m.add_argument("--out", required=True, help="new record file (never overwritten)")
    m.set_defaults(func=_cmd_make)

    v = sub.add_parser("verify", help="check a record")
    v.add_argument("record")
    v.add_argument("--public-key", required=True, help="the owner's public key file")
    v.add_argument("--waterfall", help="waterfall image file: compare its SHA-256")
    v.add_argument("--audio", help="audio file: compare its SHA-256")
    v.add_argument("--iq", help="IQ file: compare its SHA-256")
    v.add_argument("--frames", help="decoded frames file: compare the frames digest and count")
    v.add_argument("--metadata", help="SatNOGS network API JSON of 1 observation: compare the TLE digest, "
                                      "observation id, station id, satellite number, pass times and frequency")
    v.set_defaults(func=_cmd_verify)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except (WitnessError, OSError, ValueError, UnsupportedAlgorithm) as e:  # e.g. an OpenSSL without ML-DSA
        print(one_line(f"error: {e}", 1000))
        return EXIT_USAGE
    except Exception as e:  # a crash must never exit with 1, which means "signature invalid"
        print(one_line(f"error: input not understood ({type(e).__name__}: {e})", 1000))
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())

"""Signed Passes, prototype 0: signatures over a satellite pass of AX.25 frames.

DESK PROTOTYPE. No radio, no network, no key registry, no verification service,
no time stamps. Every key here is a demo key made in memory by the
caller; the station owner or the satellite team signs with its own key.

What it does
------------
A pass is a sequence of ordinary AX.25 UI frames (plain text, nothing hidden). After the
data frames the signer sends a few extra AX.25 UI frames ("auth frames") that carry:

* mode "chain":    one signature over a SHA-256 hash chain of all data frames.
                   Smallest overhead; the verifier must have received EVERY frame.
* mode "manifest": a list of 16-byte frame digests in transmit order, plus one signature
                   over that list. Tolerates the loss of data frames (not of auth frames):
                   each received frame is checked on its own, missing frames are reported, and the frames of several ground
                   stations ("witnesses") can be merged before checking.

Signature algorithms: Ed25519 (RFC 8032), ML-DSA-44/65 (FIPS 204; via `cryptography`),
LMS SHA-256/192 (RFC 8554 + RFC 9858; pure Python, in lms_m24.py), and the
hybrid Ed25519 + LMS (both must verify).

Related work: M17 signs voice streams with ECDSA secp256r1; axsh (github.com/ThomasHabets/axsh)
runs SSH with a hybrid ML-DSA/Ed25519 key over amateur packet links.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.hazmat.primitives import serialization

import lms_m24 as L

# --------------------------------------------------------------------------- AX.25

def crc16_x25(data: bytes) -> int:
    """CRC-16/X.25 (the AX.25 / HDLC FCS): reflected poly 0x1021, init 0xFFFF, xorout 0xFFFF."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def encode_address(call: str, ssid: int, *, last: bool, c_bit: bool) -> bytes:
    call = call.upper()
    if not (1 <= len(call) <= 6) or not call.isalnum() or not (0 <= ssid <= 15):
        raise ValueError("callsign must be 1-6 letters/digits and SSID 0-15")
    out = bytes((ord(ch) << 1) for ch in call.ljust(6))
    return out + bytes([(0x80 if c_bit else 0) | 0x60 | (ssid << 1) | (1 if last else 0)])


def decode_address(raw: bytes) -> tuple[str, int, bool]:
    call = bytes(b >> 1 for b in raw[:6]).decode("ascii").rstrip()
    return call, (raw[6] >> 1) & 0x0F, bool(raw[6] & 1)


def ui_frame(dest: str, src: str, info: bytes, dest_ssid: int = 0, src_ssid: int = 0) -> bytes:
    """AX.25 v2 UI frame without flags and without FCS (what KISS carries). Control 0x03, PID 0xF0."""
    if len(info) > 256:
        raise ValueError("info field longer than the AX.25 default N1 of 256 bytes")
    return (encode_address(dest, dest_ssid, last=False, c_bit=True)
            + encode_address(src, src_ssid, last=True, c_bit=False)
            + b"\x03\xf0" + info)


def with_fcs(frame: bytes) -> bytes:
    return frame + struct.pack("<H", crc16_x25(frame))


def check_fcs(frame_with_fcs: bytes) -> bytes | None:
    body, fcs = frame_with_fcs[:-2], frame_with_fcs[-2:]
    return body if struct.pack("<H", crc16_x25(body)) == fcs else None


def info_of(frame: bytes) -> bytes:
    i = 0
    while True:  # walk the address field to the byte with the extension bit set
        if i + 7 > len(frame):
            raise ValueError("truncated address field")
        if frame[i + 6] & 1:
            break
        i += 7
    return frame[i + 7 + 2:]


# --------------------------------------------------------------------------- signature algorithms

ALG_ED25519, ALG_MLDSA44, ALG_MLDSA65, ALG_LMS, ALG_HYBRID = 1, 2, 3, 4, 5
ALG_NAMES = {ALG_ED25519: "ed25519", ALG_MLDSA44: "ml-dsa-44", ALG_MLDSA65: "ml-dsa-65",
             ALG_LMS: "lms-sha256-m24", ALG_HYBRID: "hybrid-ed25519-lms"}


class KeyBoundStateGuard:
    """LMS one-time-key state record bound to ONE key.

    A guard that treats a missing state file as "nothing used yet" would let a deleted or lost
    file make the signer start again at one-time key 0. This guard:

    * creates the record once, at key generation, with O_EXCL (an existing file is never
      silently reused) and names the key in it (SHA-256 of the LMS public key);
    * refuses to sign when the record is missing or names another key;
    * syncs the file AND its directory after every update, before the signature exists
      (see RFC 8554 section 9.2 on state updates).

    Still NOT detected (documented limits): a copied key with its own fresh record, and a
    record restored from an older backup. RFC 8554 section 9.2 suggests a two-level key
    whose lower level lives only in RAM; that is planned work, not part of prototype 0.
    """

    def __init__(self, path: str, leaves: int, key_fp: str, *, create: bool) -> None:
        self.path, self.leaves, self.key_fp = path, leaves, key_fp
        if create:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"key": key_fp, "leaves": leaves, "used": []}, f)
                f.flush()
                os.fsync(f.fileno())
            self._sync_dir()
        else:
            self._load()

    def _sync_dir(self) -> None:
        d = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)

    def _load(self) -> list[int]:
        if not os.path.exists(self.path):
            raise RuntimeError("LMS state record missing: refusing to sign (a lost record would reuse one-time keys)")
        with open(self.path, encoding="utf-8") as f:
            rec = json.load(f)
        if not isinstance(rec, dict) or rec.get("key") != self.key_fp or rec.get("leaves") != self.leaves:
            raise RuntimeError("LMS state record belongs to another key: refusing to sign")
        return list(rec["used"])

    def used(self) -> list[int]:
        return self._load()

    def reserve(self) -> int:
        used = self._load()
        free = [q for q in range(self.leaves) if q not in used]
        if not free:
            raise RuntimeError("all one-time keys used; this LMS key is exhausted")
        q = free[0]
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"key": self.key_fp, "leaves": self.leaves, "used": sorted(used + [q])}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        self._sync_dir()
        return q


@dataclass
class Signer:
    """Holds a DEMO private key in memory. `state_path` is required for LMS (one-time leaves)."""
    alg: int
    ed: ed25519.Ed25519PrivateKey | None = None
    ml: object | None = None
    lms: L.LmsPrivateKey | None = None
    guard: KeyBoundStateGuard | None = None

    @staticmethod
    def new(alg: int, *, lms_type: int = 0x0000000B, ots_type: int = 0x00000007,
            state_path: str | None = None, lms_seed: bytes | None = None, lms_I: bytes | None = None) -> "Signer":
        s = Signer(alg)
        if alg in (ALG_ED25519, ALG_HYBRID):
            s.ed = ed25519.Ed25519PrivateKey.generate()
        if alg == ALG_MLDSA44:
            s.ml = mldsa.MLDSA44PrivateKey.generate()
        if alg == ALG_MLDSA65:
            s.ml = mldsa.MLDSA65PrivateKey.generate()
        if alg in (ALG_LMS, ALG_HYBRID):
            if state_path is None:
                raise ValueError("LMS needs a state file: a leaf must never be used twice")
            s.lms = L.keygen(lms_type, ots_type, I=lms_I, seed=lms_seed)
            fp = hashlib.sha256(s.lms.public_key()).hexdigest()
            # a NEW key gets a NEW record; an existing file at that path is refused (O_EXCL)
            s.guard = KeyBoundStateGuard(state_path, 2 ** s.lms.lms.h, fp, create=True)
        return s

    def public_key(self) -> bytes:
        parts = []
        if self.ed is not None:
            parts.append(self.ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        if self.ml is not None:
            parts.append(self.ml.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        if self.lms is not None:
            parts.append(self.lms.public_key())
        return bytes([self.alg]) + b"".join(parts)

    def sign(self, msg: bytes) -> bytes:
        out = b""
        if self.ed is not None:
            out += self.ed.sign(msg)
        if self.ml is not None:
            out += self.ml.sign(msg)
        if self.lms is not None:
            q = self.guard.reserve()  # state written and synced BEFORE the signature exists
            out += L.sign(self.lms, q, msg)
        return out


def key_id(public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()[:8]


ML_PUB = {ALG_MLDSA44: (mldsa.MLDSA44PublicKey, 1312), ALG_MLDSA65: (mldsa.MLDSA65PublicKey, 1952)}


def verify_signature(public_key: bytes, msg: bytes, sig: bytes, counter: L.HashCounter | None = None) -> bool:
    if not public_key:
        return False
    alg, pk = public_key[0], public_key[1:]
    try:
        if alg == ALG_ED25519:
            if len(sig) != 64 or len(pk) != 32:
                return False
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        if alg in ML_PUB:
            cls, _ = ML_PUB[alg]
            cls.from_public_bytes(pk).verify(sig, msg)
            return True
        if alg == ALG_LMS:
            return L.verify(pk, msg, sig, counter)
        if alg == ALG_HYBRID:
            if len(sig) < 64 or len(pk) < 32:
                return False
            ed25519.Ed25519PublicKey.from_public_bytes(pk[:32]).verify(sig[:64], msg)
            return L.verify(pk[32:], msg, sig[64:], counter)
    except (InvalidSignature, ValueError):
        return False
    return False


# --------------------------------------------------------------------------- pass hashing

MODE_CHAIN, MODE_MANIFEST = 1, 2
DIGEST_LEN = 16          # manifest entry: SHA-256 truncated to 128 bits
MAGIC = b"SP1"
AUTH_HDR = struct.Struct(">3sBIBB")  # magic, type, pass_id, fragment index, fragment count
T_SIG, T_MAN = ord("S"), ord("M")
MAX_INFO = 256


def frame_digest(pass_id: int, frame: bytes) -> bytes:
    return hashlib.sha256(b"SP1-FRAME" + struct.pack(">I", pass_id) + frame).digest()


def chain_head(pass_id: int, frames: list[bytes]) -> bytes:
    h = hashlib.sha256(b"SP1-CHAIN" + struct.pack(">I", pass_id)).digest()
    for f in frames:
        h = hashlib.sha256(h + frame_digest(pass_id, f)).digest()
    return h


def signed_message(mode: int, pass_id: int, count: int, value: bytes, kid: bytes) -> bytes:
    return b"SP1-SIG" + struct.pack(">BIH", mode, pass_id, count) + kid + value


def _fragments(kind: int, pass_id: int, payload: bytes) -> list[bytes]:
    room = MAX_INFO - AUTH_HDR.size
    chunks = [payload[i:i + room] for i in range(0, len(payload), room)] or [b""]
    if len(chunks) > 255:
        raise ValueError("payload too large for 255 fragments")
    return [AUTH_HDR.pack(MAGIC, kind, pass_id, i, len(chunks)) + c for i, c in enumerate(chunks)]


def sign_pass(signer: Signer, sat_call: str, pass_id: int, data_frames: list[bytes], mode: int) -> list[bytes]:
    """Returns the auth frames (AX.25 UI frames without FCS) to send after the data frames."""
    pub = signer.public_key()
    kid = key_id(pub)
    n = len(data_frames)
    if mode == MODE_CHAIN:
        value = chain_head(pass_id, data_frames)
        man_payload = b""
    elif mode == MODE_MANIFEST:
        man_payload = b"".join(frame_digest(pass_id, f)[:DIGEST_LEN] for f in data_frames)
        value = hashlib.sha256(man_payload).digest()
    else:
        raise ValueError("unknown mode")
    sig = signer.sign(signed_message(mode, pass_id, n, value, kid))
    sig_payload = struct.pack(">BBH", signer.alg, mode, n) + kid + sig
    infos = _fragments(T_SIG, pass_id, sig_payload)
    if man_payload:
        infos += _fragments(T_MAN, pass_id, man_payload)
    return [ui_frame("SPAUTH", sat_call, i) for i in infos]


# --------------------------------------------------------------------------- verification (ground side)

@dataclass
class Report:
    status: str                      # verified | verified_partial | bad_signature | incomplete_auth | no_auth | mismatch | unknown_key
    mode: str = ""
    alg: str = ""
    count: int = 0                   # frames the signer says were in the pass
    verified_frames: list[int] = field(default_factory=list)   # manifest positions confirmed
    missing: list[int] = field(default_factory=list)           # manifest positions not received
    foreign_frames: int = 0          # received non-auth frames that match no manifest entry
    sha256_blocks: int = 0           # LMS verification cost (machine independent)


def _reassemble(frames: list[bytes], kind: int, pass_id: int) -> bytes | None:
    got: dict[int, bytes] = {}
    total = None
    for f in frames:
        info = info_of(f)
        if len(info) < AUTH_HDR.size:
            continue
        magic, t, pid, idx, cnt = AUTH_HDR.unpack(info[:AUTH_HDR.size])
        if magic != MAGIC or t != kind or pid != pass_id:
            continue
        if total is not None and cnt != total:
            return None
        total = cnt
        got[idx] = info[AUTH_HDR.size:]
    if total is None or set(got) != set(range(total)):
        return None
    return b"".join(got[i] for i in range(total))


def is_auth(frame: bytes) -> bool:
    try:
        return info_of(frame)[:3] == MAGIC
    except ValueError:
        return False


def verify_pass(received: list[bytes], pass_id: int, public_keys: dict[bytes, bytes]) -> Report:
    """`received`: frames without FCS (FCS already checked), in reception order, possibly with gaps,
    duplicates, or frames of several witnesses merged. `public_keys`: key id -> public key, supplied by
    the verifier's owner (e.g. published by the satellite team). Tyche keeps no key list."""
    auth = [f for f in received if is_auth(f)]
    data = [f for f in received if not is_auth(f)]
    sp = _reassemble(auth, T_SIG, pass_id)
    if not auth:
        return Report("no_auth")
    if sp is None or len(sp) < 12:
        return Report("incomplete_auth")
    alg, mode, n = struct.unpack(">BBH", sp[:4])
    kid, sig = sp[4:12], sp[12:]
    rep = Report("bad_signature", mode={1: "chain", 2: "manifest"}.get(mode, "?"), alg=ALG_NAMES.get(alg, "?"), count=n)
    pub = public_keys.get(kid)
    if not pub or pub[0] != alg:
        rep.status = "unknown_key"
        return rep
    counter = L.HashCounter()
    if mode == MODE_CHAIN:
        # duplicates from merged witnesses are dropped, order of first reception is kept
        seen, uniq = set(), []
        for f in data:
            if f not in seen:
                seen.add(f)
                uniq.append(f)
        value = chain_head(pass_id, uniq)
        ok = verify_signature(pub, signed_message(mode, pass_id, n, value, kid), sig, counter)
        rep.sha256_blocks = counter.blocks
        if ok and len(uniq) == n:
            rep.status, rep.verified_frames = "verified", list(range(n))
        else:
            # chain mode cannot say WHICH frame is missing or altered: all-or-nothing by design
            rep.status = "mismatch" if len(uniq) != n else "bad_signature"
        return rep
    if mode == MODE_MANIFEST:
        man = _reassemble(auth, T_MAN, pass_id)
        if man is None or len(man) != n * DIGEST_LEN:
            rep.status = "incomplete_auth"
            return rep
        value = hashlib.sha256(man).digest()
        if not verify_signature(pub, signed_message(mode, pass_id, n, value, kid), sig, counter):
            rep.sha256_blocks = counter.blocks
            return rep
        rep.sha256_blocks = counter.blocks
        entries = [man[i * DIGEST_LEN:(i + 1) * DIGEST_LEN] for i in range(n)]
        index: dict[bytes, list[int]] = {}
        for i, e in enumerate(entries):
            index.setdefault(e, []).append(i)
        confirmed: set[int] = set()
        for f in data:
            d = frame_digest(pass_id, f)[:DIGEST_LEN]
            if d in index:
                confirmed.update(index[d])
            else:
                rep.foreign_frames += 1
        rep.verified_frames = sorted(confirmed)
        rep.missing = [i for i in range(n) if i not in confirmed]
        rep.status = "verified" if not rep.missing else "verified_partial"
        return rep
    rep.status = "bad_signature"
    return rep


def merge_witnesses(*station_frames: list[bytes]) -> list[bytes]:
    """Union of the frames that several ground stations received (first occurrence kept)."""
    seen, out = set(), []
    for frames in station_frames:
        for f in frames:
            if f not in seen:
                seen.add(f)
                out.append(f)
    return out


def sample_pass(sat_call: str = "TYSAT1", n: int = 60, info_len: int = 128, seed: bytes = b"signed-passes-sample") -> list[bytes]:
    """Deterministic SAMPLE telemetry: n UI frames with info_len-byte info fields (not real data)."""
    frames = []
    for i in range(n):
        body = b"TLM" + struct.pack(">H", i)
        pad = hashlib.sha256(seed + struct.pack(">H", i)).digest()
        while len(body) < info_len:
            body += pad
            pad = hashlib.sha256(pad).digest()
        frames.append(ui_frame("CQ", sat_call, body[:info_len]))
    return frames

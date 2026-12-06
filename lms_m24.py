"""LMS / LM-OTS hash-based signatures (RFC 8554 + RFC 9858), pure Python, hashlib only.

Scope: the SHA-256/192 parameter sets of RFC 9858 (n = m = 24) and, for
cross-checking, the SHA-256 sets of RFC 8554 (n = m = 32).  Single-level
HSS (L = 1) wrappers are included because the published test vectors and
common tools use the HSS encoding.

Not a product and not a service.  It was written for research and tests;
it is not reviewed for production use and runs no signature service.
LMS is stateful: a leaf index q must never be used twice with one key.
`sign()` takes q explicitly; the caller must never reuse q (signed_passes.KeyBoundStateGuard keeps the record).

Every value used below is defined in RFC 8554 sections 4-5 and RFC 9858
sections 2-4; known-answer tests from RFC 9858 Appendix A are in kat_rfc9858.json.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"
D_LEAF = b"\x82\x82"
D_INTR = b"\x83\x83"


def u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def u16(x: int) -> bytes:
    return x.to_bytes(2, "big")


def u8(x: int) -> bytes:
    return x.to_bytes(1, "big")


class HashCounter:
    """Counts SHA-256 compression-function calls (64-byte blocks), a machine-independent cost measure."""

    def __init__(self) -> None:
        self.blocks = 0
        self.calls = 0

    def add(self, nbytes: int) -> None:
        # SHA-256 padding: message + 0x80 + 8-byte length, rounded up to 64.
        self.blocks += (nbytes + 9 + 63) // 64
        self.calls += 1


@dataclass(frozen=True)
class OtsParams:
    name: str
    typecode: int
    n: int
    w: int
    p: int
    ls: int


@dataclass(frozen=True)
class LmsParams:
    name: str
    typecode: int
    m: int
    h: int


OTS = {
    # RFC 8554 Table 1 (SHA-256, n = 32)
    0x00000001: OtsParams("LMOTS_SHA256_N32_W1", 0x00000001, 32, 1, 265, 7),
    0x00000002: OtsParams("LMOTS_SHA256_N32_W2", 0x00000002, 32, 2, 133, 6),
    0x00000003: OtsParams("LMOTS_SHA256_N32_W4", 0x00000003, 32, 4, 67, 4),
    0x00000004: OtsParams("LMOTS_SHA256_N32_W8", 0x00000004, 32, 8, 34, 0),
    # RFC 9858 Table 1 (SHA-256/192, n = 24)
    0x00000005: OtsParams("LMOTS_SHA256_N24_W1", 0x00000005, 24, 1, 200, 8),
    0x00000006: OtsParams("LMOTS_SHA256_N24_W2", 0x00000006, 24, 2, 101, 6),
    0x00000007: OtsParams("LMOTS_SHA256_N24_W4", 0x00000007, 24, 4, 51, 4),
    0x00000008: OtsParams("LMOTS_SHA256_N24_W8", 0x00000008, 24, 8, 26, 0),
}

LMS = {
    # RFC 8554 section 5.1 (SHA-256, m = 32)
    0x00000005: LmsParams("LMS_SHA256_M32_H5", 0x00000005, 32, 5),
    0x00000006: LmsParams("LMS_SHA256_M32_H10", 0x00000006, 32, 10),
    # RFC 9858 Table 2 (SHA-256/192, m = 24)
    0x0000000A: LmsParams("LMS_SHA256_M24_H5", 0x0000000A, 24, 5),
    0x0000000B: LmsParams("LMS_SHA256_M24_H10", 0x0000000B, 24, 10),
    0x0000000C: LmsParams("LMS_SHA256_M24_H15", 0x0000000C, 24, 15),
    0x0000000D: LmsParams("LMS_SHA256_M24_H20", 0x0000000D, 24, 20),
    0x0000000E: LmsParams("LMS_SHA256_M24_H25", 0x0000000E, 24, 25),
}

LMS_SHA256_M24_H5 = 0x0000000A
LMOTS_SHA256_N24_W4 = 0x00000007
LMOTS_SHA256_N24_W8 = 0x00000008


def H(data: bytes, outlen: int, counter: HashCounter | None = None) -> bytes:
    """SHA-256 truncated to outlen bytes (SHA-256/192 when outlen = 24, RFC 9858 section 2.1)."""
    if counter is not None:
        counter.add(len(data))
    return hashlib.sha256(data).digest()[:outlen]


def coef(S: bytes, i: int, w: int) -> int:
    """RFC 8554 section 3.1.3."""
    return (2 ** w - 1) & (S[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def cksm(S: bytes, ots: OtsParams) -> int:
    """RFC 8554 Algorithm 2 (checksum), with the left shift ls of the parameter set."""
    total = 0
    for i in range((ots.n * 8) // ots.w):
        total += (2 ** ots.w - 1) - coef(S, i, ots.w)
    return (total << ots.ls) & 0xFFFF


def ots_digits(Q: bytes, ots: OtsParams) -> list[int]:
    QC = Q + u16(cksm(Q, ots))
    return [coef(QC, i, ots.w) for i in range(ots.p)]


def _chain(I: bytes, q: int, i: int, start: int, steps: int, tmp: bytes, n: int,
           counter: HashCounter | None) -> bytes:
    for j in range(start, start + steps):
        tmp = H(I + u32(q) + u16(i) + u8(j) + tmp, n, counter)
    return tmp


def ots_private(I: bytes, q: int, seed: bytes, ots: OtsParams) -> list[bytes]:
    """RFC 8554 Appendix A: x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)."""
    return [H(I + u32(q) + u16(i) + b"\xff" + seed, ots.n) for i in range(ots.p)]


def ots_public_K(I: bytes, q: int, x: list[bytes], ots: OtsParams) -> bytes:
    """RFC 8554 Algorithm 1, the K value only."""
    top = 2 ** ots.w - 1
    ys = [_chain(I, q, i, 0, top, x[i], ots.n, None) for i in range(ots.p)]
    return H(I + u32(q) + D_PBLC + b"".join(ys), ots.n)


def ots_sign(I: bytes, q: int, x: list[bytes], msg: bytes, C: bytes, ots: OtsParams) -> bytes:
    """RFC 8554 Algorithm 3.  C is the n-byte randomizer, chosen by the caller."""
    if len(C) != ots.n:
        raise ValueError("C must be n bytes")
    Q = H(I + u32(q) + D_MESG + C + msg, ots.n)
    a = ots_digits(Q, ots)
    ys = [_chain(I, q, i, 0, a[i], x[i], ots.n, None) for i in range(ots.p)]
    return u32(ots.typecode) + C + b"".join(ys)


def ots_candidate_K(I: bytes, q: int, sig: bytes, msg: bytes, otstype_expected: int,
                    counter: HashCounter | None = None) -> bytes:
    """RFC 8554 Algorithm 4b: candidate public key from an LM-OTS signature."""
    if len(sig) < 4:
        raise ValueError("short LM-OTS signature")
    otstype = int.from_bytes(sig[:4], "big")
    if otstype != otstype_expected or otstype not in OTS:
        raise ValueError("LM-OTS type mismatch")
    ots = OTS[otstype]
    if len(sig) != 4 + ots.n * (ots.p + 1):
        raise ValueError("bad LM-OTS signature length")
    C = sig[4:4 + ots.n]
    y = [sig[4 + ots.n * (i + 1): 4 + ots.n * (i + 2)] for i in range(ots.p)]
    Q = H(I + u32(q) + D_MESG + C + msg, ots.n, counter)
    a = ots_digits(Q, ots)
    top = 2 ** ots.w - 1
    z = [_chain(I, q, i, a[i], top - a[i], y[i], ots.n, counter) for i in range(ots.p)]
    return H(I + u32(q) + D_PBLC + b"".join(z), ots.n, counter)


@dataclass
class LmsPrivateKey:
    lms: LmsParams
    ots: OtsParams
    I: bytes
    seed: bytes
    tree: list[bytes]  # tree[r] for r in 1 .. 2^(h+1)-1 (index 0 unused)

    def public_key(self) -> bytes:
        return u32(self.lms.typecode) + u32(self.ots.typecode) + self.I + self.tree[1]


def keygen(lmstype: int, otstype: int, I: bytes | None = None, seed: bytes | None = None) -> LmsPrivateKey:
    """RFC 8554 Algorithm 5 with the Appendix A pseudorandom private keys."""
    lms, ots = LMS[lmstype], OTS[otstype]
    if lms.m != ots.n:
        raise ValueError("LMS m and LM-OTS n must match")
    if lms.h > 10:
        raise ValueError("pure-Python keygen is limited to h <= 10")
    I = I if I is not None else os.urandom(16)
    seed = seed if seed is not None else os.urandom(lms.m)
    if len(I) != 16 or len(seed) != lms.m:
        raise ValueError("I must be 16 bytes and SEED m bytes")
    leaves = 2 ** lms.h
    tree: list[bytes] = [b""] * (2 * leaves)
    for q in range(leaves):
        K = ots_public_K(I, q, ots_private(I, q, seed, ots), ots)
        r = leaves + q
        tree[r] = H(I + u32(r) + D_LEAF + K, lms.m)
    for r in range(leaves - 1, 0, -1):
        tree[r] = H(I + u32(r) + D_INTR + tree[2 * r] + tree[2 * r + 1], lms.m)
    return LmsPrivateKey(lms, ots, I, seed, tree)


def sign(sk: LmsPrivateKey, q: int, msg: bytes, C: bytes | None = None) -> bytes:
    """RFC 8554 section 5.4.1.  The caller is responsible for never reusing q (see signed_passes.KeyBoundStateGuard)."""
    leaves = 2 ** sk.lms.h
    if not 0 <= q < leaves:
        raise ValueError("q out of range")
    C = C if C is not None else os.urandom(sk.ots.n)
    x = ots_private(sk.I, q, sk.seed, sk.ots)
    ots_sig = ots_sign(sk.I, q, x, msg, C, sk.ots)
    path = []
    r = leaves + q
    for _ in range(sk.lms.h):
        path.append(sk.tree[r ^ 1])
        r //= 2
    return u32(q) + ots_sig + u32(sk.lms.typecode) + b"".join(path)


def verify(pub: bytes, msg: bytes, sig: bytes, counter: HashCounter | None = None) -> bool:
    """RFC 8554 Algorithms 6 and 6a.  Returns False on any malformed input."""
    try:
        if len(pub) < 8:
            return False
        pubtype = int.from_bytes(pub[:4], "big")
        otstype = int.from_bytes(pub[4:8], "big")
        if pubtype not in LMS or otstype not in OTS:
            return False
        lms, ots = LMS[pubtype], OTS[otstype]
        if len(pub) != 24 + lms.m:
            return False
        I, T1 = pub[8:24], pub[24:]
        if len(sig) < 8:
            return False
        q = int.from_bytes(sig[:4], "big")
        if int.from_bytes(sig[4:8], "big") != otstype:
            return False
        ots_len = 4 + ots.n * (ots.p + 1)
        if len(sig) < 4 + ots_len + 4:
            return False
        ots_sig = sig[4:4 + ots_len]
        if int.from_bytes(sig[4 + ots_len:8 + ots_len], "big") != pubtype:
            return False
        if len(sig) != 12 + ots.n * (ots.p + 1) + lms.m * lms.h:
            return False
        leaves = 2 ** lms.h
        if q >= leaves:
            return False
        path = [sig[8 + ots_len + i * lms.m: 8 + ots_len + (i + 1) * lms.m] for i in range(lms.h)]
        Kc = ots_candidate_K(I, q, ots_sig, msg, otstype, counter)
        node_num = leaves + q
        tmp = H(I + u32(node_num) + D_LEAF + Kc, lms.m, counter)
        i = 0
        while node_num > 1:
            if node_num % 2 == 1:
                tmp = H(I + u32(node_num // 2) + D_INTR + path[i] + tmp, lms.m, counter)
            else:
                tmp = H(I + u32(node_num // 2) + D_INTR + tmp + path[i], lms.m, counter)
            node_num //= 2
            i += 1
        return hmac.compare_digest(tmp, T1)
    except (ValueError, IndexError):
        return False


# ---- single-level HSS encoding (RFC 8554 section 6), as used by the test vectors ----

def hss_public_key(lms_pub: bytes) -> bytes:
    return u32(1) + lms_pub


def hss_signature(lms_sig: bytes) -> bytes:
    return u32(0) + lms_sig


def hss_verify_L1(hss_pub: bytes, msg: bytes, hss_sig: bytes, counter: HashCounter | None = None) -> bool:
    if len(hss_pub) < 4 or int.from_bytes(hss_pub[:4], "big") != 1:
        return False
    if len(hss_sig) < 4 or int.from_bytes(hss_sig[:4], "big") != 0:
        return False
    return verify(hss_pub[4:], msg, hss_sig[4:], counter)


def sizes(lmstype: int, otstype: int) -> dict:
    lms, ots = LMS[lmstype], OTS[otstype]
    sig = 12 + ots.n * (ots.p + 1) + lms.m * lms.h
    return {"lms_public_key": 24 + lms.m, "lms_signature": sig,
            "hss_public_key": 28 + lms.m, "hss_signature": sig + 4}

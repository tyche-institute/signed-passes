"""Sizes and timings for the Signed Passes prototype. No radio.

Run from this folder:  python3 -I -B bench.py  > bench-out.json   (also writes bench-table.md)

Air-time model (computed, not measured on air): every AX.25 UI frame costs its bytes
(address 14 + control 1 + PID 1 + info) + FCS 2 + 2 flags; bit stuffing, preamble/TXDELAY,
scrambler and FEC are ignored, so real air time is somewhat longer. Rates: 1200 bit/s AFSK and
9600 bit/s G3RUH, the two common amateur packet rates.
"""
import hashlib
import json
import os
import platform
import statistics
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lms_m24 as L  # noqa: E402
import signed_passes as S  # noqa: E402

N_FRAMES, INFO_LEN, PASS_ID = 60, 128, 1
FRAME_OVERHEAD = 2 + 2  # FCS + 2 flags around each frame


def air_bytes(frames):
    return sum(len(f) + FRAME_OVERHEAD for f in frames)


def med(fn, reps):
    ts = []
    for _ in range(reps):
        t0 = time.perf_counter(); fn(); ts.append(time.perf_counter() - t0)
    return statistics.median(ts)


def main():
    frames = S.sample_pass(n=N_FRAMES, info_len=INFO_LEN)
    data_air = air_bytes(frames)
    tmp = tempfile.mkdtemp(prefix="spbench-")
    cases = [
        ("ed25519", S.ALG_ED25519, {}),
        ("ml-dsa-44", S.ALG_MLDSA44, {}),
        ("ml-dsa-65", S.ALG_MLDSA65, {}),
        ("lms-m24-h10-w4", S.ALG_LMS, {"lms_type": 0x0000000B, "ots_type": 0x00000007}),
        ("lms-m24-h10-w8", S.ALG_LMS, {"lms_type": 0x0000000B, "ots_type": 0x00000008}),
        ("hybrid ed25519+lms-m24-h10-w4", S.ALG_HYBRID, {"lms_type": 0x0000000B, "ots_type": 0x00000007}),
    ]
    rows = []
    for name, alg, kw in cases:
        t0 = time.perf_counter()
        signer = S.Signer.new(alg, state_path=os.path.join(tmp, name.replace(" ", "_") + ".json"), **kw)
        keygen_s = time.perf_counter() - t0
        pub = signer.public_key()
        keys = {S.key_id(pub): pub}
        for mode, mname in ((S.MODE_CHAIN, "chain"), (S.MODE_MANIFEST, "manifest")):
            reps = 5 if alg in (S.ALG_LMS, S.ALG_HYBRID) else 20
            pid = [100 if mode == S.MODE_CHAIN else 200]

            def do_sign():
                pid[0] += 1
                return S.sign_pass(signer, "TYSAT1", pid[0], frames, mode)

            sign_s = med(do_sign, reps)
            auth = S.sign_pass(signer, "TYSAT1", PASS_ID + mode * 1000, frames, mode)
            rx = frames + auth
            verify_s = med(lambda: S.verify_pass(rx, PASS_ID + mode * 1000, keys), reps)
            rep = S.verify_pass(rx, PASS_ID + mode * 1000, keys)
            assert rep.status == "verified", (name, mname, rep)
            sp = S._reassemble(auth, S.T_SIG, PASS_ID + mode * 1000)
            sig_len = len(sp) - 12
            a_air = air_bytes(auth)
            rows.append({
                "alg": name, "mode": mname, "public_key_bytes": len(pub) - 1, "signature_bytes": sig_len,
                "auth_frames": len(auth), "auth_air_bytes": a_air,
                "overhead_pct_of_pass": round(100 * a_air / data_air, 1),
                "auth_airtime_s_1200": round(a_air * 8 / 1200, 2), "auth_airtime_s_9600": round(a_air * 8 / 9600, 3),
                "keygen_s_host": round(keygen_s, 4), "sign_pass_ms_host": round(sign_s * 1000, 2),
                "verify_pass_ms_host": round(verify_s * 1000, 2), "lms_verify_sha256_blocks": rep.sha256_blocks,
            })
    # pure hashing cost of the pass itself (both modes do ~2 SHA-256 per frame)
    hash_s = med(lambda: S.chain_head(PASS_ID, frames), 50)
    out = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {"cpu": _cpu(), "python": sys.version.split()[0], "platform": platform.platform(),
                 "openssl": _openssl()},
        "pass": {"frames": N_FRAMES, "info_bytes": INFO_LEN, "data_air_bytes": data_air,
                 "data_airtime_s_1200": round(data_air * 8 / 1200, 1), "data_airtime_s_9600": round(data_air * 8 / 9600, 2),
                 "chain_hash_ms_host": round(hash_s * 1000, 3)},
        "rows": rows,
        "lms_sizes_rfc9858": {n: L.sizes(t, o) for n, t, o in (
            ("M24_H5_W4", 0x0A, 0x07), ("M24_H10_W4", 0x0B, 0x07), ("M24_H15_W4", 0x0C, 0x07),
            ("M24_H20_W4", 0x0D, 0x07), ("M24_H10_W8", 0x0B, 0x08), ("M32_H10_W4", 0x06, 0x03))},
    }
    print(json.dumps(out, indent=1))
    with open(os.path.join(HERE, "bench-table.md"), "w", encoding="utf-8") as f:
        f.write(table(out))


def _cpu():
    try:
        for line in open("/proc/cpuinfo", encoding="utf-8"):
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def _openssl():
    from cryptography.hazmat.backends.openssl import backend
    return backend.openssl_version_text()


def table(o):
    p = o["pass"]
    lines = [
        "# Signed Passes prototype 0 — sizes and timings (generated by bench.py)",
        "",
        f"Generated {o['generated_utc']} on {o['host']['cpu']}, Python {o['host']['python']}, {o['host']['openssl']}.",
        f"Sample pass: {p['frames']} AX.25 UI frames × {p['info_bytes']}-byte info = {p['data_air_bytes']} bytes on air "
        f"({p['data_airtime_s_1200']} s at 1200 bit/s, {p['data_airtime_s_9600']} s at 9600 bit/s). "
        f"Hashing the pass: {p['chain_hash_ms_host']} ms on the host.",
        "",
        "Times are medians on the x86 host (measured). LMS is pure Python (one file, lms_m24.py); Ed25519 and ML-DSA run in "
        "OpenSSL through `cryptography`. Air time is computed from frame sizes, not measured on air.",
        "",
        "| Algorithm | Mode | Public key, B | Signature, B | Auth frames | Auth bytes on air | Overhead vs pass | Auth air time 1200 / 9600 bit/s | Sign pass, ms | Verify pass, ms | LMS verify SHA-256 blocks |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in o["rows"]:
        lines.append(f"| {r['alg']} | {r['mode']} | {r['public_key_bytes']} | {r['signature_bytes']} | {r['auth_frames']} | "
                     f"{r['auth_air_bytes']} | {r['overhead_pct_of_pass']} % | {r['auth_airtime_s_1200']} s / {r['auth_airtime_s_9600']} s | "
                     f"{r['sign_pass_ms_host']} | {r['verify_pass_ms_host']} | {r['lms_verify_sha256_blocks'] or '—'} |")
    lines += ["", "LMS sizes by parameter set (RFC 8554 / RFC 9858, computed):", "",
              "| Set | LMS public key, B | LMS signature, B | One-time leaves |", "|---|---|---|---|"]
    for n, s in o["lms_sizes_rfc9858"].items():
        h = int(n.split("_H")[1].split("_")[0])
        lines.append(f"| {n} | {s['lms_public_key']} | {s['lms_signature']} | {2 ** h} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()

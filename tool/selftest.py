#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cldlenc 自測: 構造一個 seed 來源的 CLDLENC2 檔案並解密，驗證格式與 seed 路徑。"""
import hashlib
import os
import random
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cldlenc as C

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def make_clss(payload: bytes) -> bytes:
    ts = 1797075025132
    body = b"CLSS" + b"\x01" + ts.to_bytes(8, "big") + len(payload).to_bytes(4, "big") + payload
    return body + hashlib.sha256(body).digest()


def build_media(plain: bytes, master: bytes) -> bytes:
    file_key = bytes(range(32))
    salt = bytes(range(16, 32))
    hdr = bytearray(88)
    hdr[0:8] = b"CLDLENC2"
    hdr[8] = 2
    hdr[9] = 0x10
    hdr[12:28] = salt
    nonce = bytes(range(12))
    hdr[28:40] = nonce
    aad0 = bytes(hdr[0:28])
    ct = AESGCM(master).encrypt(nonce, file_key, aad0)
    hdr[40:88] = ct                       # 32B ct + 16B tag
    out = bytearray(hdr)
    idx = 0
    pos = 0
    while pos < len(plain):
        pt = plain[pos:pos + C.CHUNK]
        n = hashlib.sha256(struct.pack(">Q", idx) + salt).digest()[:12]
        aad = salt + struct.pack(">Q", idx) + b"\x00"
        out += n + AESGCM(file_key).encrypt(n, pt, aad)
        pos += len(pt)
        idx += 1
    fn = hashlib.sha256(struct.pack(">Q", idx) + salt).digest()[:12]
    faad = salt + struct.pack(">Q", idx) + b"\x01"
    out += fn + AESGCM(file_key).encrypt(fn, struct.pack(">Q", len(plain)), faad)
    return bytes(out)


def pkcs7(data: bytes) -> bytes:
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def build_hls_set(root: str, master: bytes, seed: bytes):
    """構造一套本機 HLS: episodes/sample.media + manifests/sample.m3u8 + keys/sample-key-0.bin"""
    key = bytes(range(100, 116))
    segs = []
    inner = bytearray()
    off = 0
    for i in range(5):
        # 10 個 188 位元組 TS 包，sync=0x47
        raw = bytearray()
        for p in range(10):
            pkt = bytearray(188)
            pkt[0] = 0x47
            pkt[1:4] = bytes([0x40, 0x00, 0x10 + (p & 0xF)])
            pkt[4:188] = bytes([(i * 37 + p * 11 + j) & 0xFF for j in range(184)])
            raw += pkt
        pt = bytes(raw)
        enc = Cipher(algorithms.AES(key), modes.CBC(i.to_bytes(16, "big"))).encryptor()
        ct = enc.update(pkcs7(pt)) + enc.finalize()
        segs.append((len(ct), off))
        inner += ct
        off += len(ct)

    dl = os.path.join(root, "downloads")
    for d in ("episodes", "manifests", "keys"):
        os.makedirs(os.path.join(dl, d), exist_ok=True)
    open(os.path.join(dl, "episodes", "sample.media"), "wb").write(build_media(bytes(inner), master))
    open(os.path.join(dl, "keys", "sample-key-0.bin"), "wb").write(build_media(key, master))
    lines = ["#EXTM3U", "#EXT-X-VERSION:3", "#EXT-X-TARGETDURATION:13",
             "#EXT-X-MEDIA-SEQUENCE:0", "#EXT-X-PLAYLIST-TYPE:VOD",
             '#EXT-X-KEY:METHOD=AES-128,URI="app://private-file/contentlabs-offline/keys/sample-key-0.bin"']
    for ln, o in segs:
        lines += ["#EXTINF:1.0,", f"#EXT-X-BYTERANGE:{ln}@{o}",
                  "app://private-file/contentlabs-offline/episodes/sample.media"]
    open(os.path.join(dl, "manifests", "sample.m3u8"), "wb").write(
        build_media("\n".join(lines).encode() + b"\n", master))
    return expected_hls_plain()


def expected_hls_plain():
    out = bytearray()
    for i in range(5):
        for p in range(10):
            pkt = bytearray(188)
            pkt[0] = 0x47
            pkt[1:4] = bytes([0x40, 0x00, 0x10 + (p & 0xF)])
            pkt[4:188] = bytes([(i * 37 + p * 11 + j) & 0xFF for j in range(184)])
            out += pkt
    return bytes(out)


def main():
    rnd = random.Random(1234)
    plain = b"\x00\x00\x00\x20ftypisom" + bytes(rnd.getrandbits(8) for _ in range(200000)) + b"TAIL"
    seed = bytes(rnd.getrandbits(8) for _ in range(32))
    master = C.master_from_seed(seed)
    media = build_media(plain, master)

    with tempfile.TemporaryDirectory() as td:
        st = os.path.join(td, "state", "secure-session-fallback")
        os.makedirs(st)
        open(os.path.join(st, "offline-media-source.vault"), "wb").write(make_clss(b"seed"))
        open(os.path.join(st, "offline-media-seed.vault"), "wb").write(make_clss(b"\x01" + seed))
        src = os.path.join(td, "sample.media")
        open(src, "wb").write(media)
        out = os.path.join(td, "out")
        exe = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "cldlenc.py")]
        r = subprocess.run(exe + ["decrypt", src, "--state-dir", os.path.join(td, "state"),
                                  "-o", out], capture_output=True, text=True)
        print(r.stdout, r.stderr)
        if r.returncode != 0:
            print("FAIL: decrypt failed"); return 1
        dst = os.path.join(out, "sample.mp4")
        got = open(dst, "rb").read()
        if got != plain:
            print("FAIL: plaintext mismatch"); return 1
        print(f"PASS: seed 路徑 {len(plain):,} B -> {os.path.basename(dst)}, 內容一致")

        # HLS 管線
        expected = build_hls_set(td, master, seed)
        hls_src = os.path.join(td, "downloads", "episodes", "sample.media")
        hls_out = os.path.join(td, "hls_out")
        r = subprocess.run(exe + ["decrypt", hls_src, "--state-dir", os.path.join(td, "state"),
                                  "-o", hls_out], capture_output=True, text=True)
        print(r.stdout, r.stderr)
        got_hls = open(os.path.join(hls_out, "sample.ts"), "rb").read() if r.returncode == 0 else b""
        if r.returncode != 0 or got_hls != expected:
            print("FAIL: HLS 路徑"); return 1
        print(f"PASS: HLS 路徑 ({len(expected):,} B, 5 分段)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

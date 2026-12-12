#!/usr/bin/env python3
"""驗證本機 HLS 分段的 AES-128-CBC IV 約定。

對每個 EXT-X-BYTERANGE 分段用 IV = 媒體序號解密，檢查:
  * 分段長度是 16 的倍數
  * PKCS#7 填充合法
  * 首個 TS 包內 PSI 段的 MPEG-2 CRC32 正確

用法:
  python hls_probe.py --inner <外層解密後的資料> --manifest <解密後的 m3u8> --key <32 hex>
"""
import argparse
import re

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def mpeg_crc32(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--inner', required=True, help='CLDLENC2 外層解密後的資料')
    ap.add_argument('--manifest', required=True, help='解密後的本機 m3u8')
    ap.add_argument('--key', required=True, help='16 位元組 AES-128 金鑰 (hex)')
    args = ap.parse_args()

    key = bytes.fromhex(args.key)
    inner = open(args.inner, 'rb').read()
    text = open(args.manifest, 'rb').read().decode('utf-8', 'replace')
    seq0 = 0
    m = re.search(r'#EXT-X-MEDIA-SEQUENCE:(\d+)', text)
    if m:
        seq0 = int(m.group(1))
    segs = re.findall(r'#EXT-X-BYTERANGE:(\d+)@(\d+)', text)
    print(f'segments={len(segs)} media_sequence={seq0}')

    bad = 0
    for i, (ln, off) in enumerate(segs):
        ln, off = int(ln), int(off)
        ct = inner[off:off + ln]
        iv = (seq0 + i).to_bytes(16, 'big')
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        pt = dec.update(ct) + dec.finalize()
        pad = pt[-1]
        pk = 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad
        if not pk:
            print(f'segment {i}: bad padding')
            bad += 1
            continue
        pt = pt[:-pad]
        ptr = pt[4]
        s = 5 + ptr
        if s + 3 > len(pt):
            bad += 1
            continue
        slen = ((pt[s + 1] & 0x0F) << 8) | pt[s + 2]
        if s + 3 + slen > len(pt):
            continue
        sec = pt[s:s + 3 + slen]
        if mpeg_crc32(sec[:-4]) != int.from_bytes(sec[-4:], 'big'):
            print(f'segment {i}: bad PSI CRC')
            bad += 1
    print(f'bad={bad}')


if __name__ == '__main__':
    main()

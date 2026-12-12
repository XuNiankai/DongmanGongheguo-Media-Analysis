#!/usr/bin/env python3
"""解析 ContentLabs CLSS v1 保險庫記錄。

格式: [CLSS][1][be64 時間戳記ms][be32 酬載長度][酬載][sha256(前段)]

用法: python parse_clss.py <file.vault>
"""
import hashlib
import struct
import sys


def parse_clss(data: bytes):
    if len(data) < 49 or data[:4] != b'CLSS' or data[4] != 1:
        raise ValueError('not a CLSS v1 record')
    ts = int.from_bytes(data[5:13], 'big')
    ln = int.from_bytes(data[13:17], 'big')
    end = 17 + ln
    if end + 32 != len(data):
        raise ValueError(f'length mismatch: payload={ln} total={len(data)}')
    if hashlib.sha256(data[:end]).digest() != data[end:end + 32]:
        raise ValueError('checksum mismatch')
    return ts, data[17:end]


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    data = open(sys.argv[1], 'rb').read()
    ts, payload = parse_clss(data)
    print(f'timestamp_ms : {ts}')
    print(f'payload_len  : {len(payload)}')
    print(f'payload_hex  : {payload.hex()}')
    try:
        print(f'payload_text : {payload.decode("utf-8")}')
    except UnicodeDecodeError:
        pass

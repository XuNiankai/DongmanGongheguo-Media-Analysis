#!/usr/bin/env python3
"""檢查 MPEG-TS 同步位元組。

用法: python verify_ts.py <file.ts> [--packet 188]
"""
import argparse


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('file')
    ap.add_argument('--packet', type=int, default=188)
    args = ap.parse_args()
    size = __import__('os').path.getsize(args.file)
    bad = 0
    with open(args.file, 'rb') as f:
        pos = 0
        while pos + args.packet <= size:
            f.seek(pos)
            if f.read(1) != b'\x47':
                bad += 1
            pos += args.packet
    print(f'size={size:,} mod={size % args.packet} '
          f'packets={size // args.packet:,} bad_sync={bad}')


if __name__ == '__main__':
    main()

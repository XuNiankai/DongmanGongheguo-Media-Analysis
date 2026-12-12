#!/usr/bin/env python3
"""簡版 MP4 探測：box 結構、時長、H.264 SPS 解析度。

用法: python mp4_probe.py <file.mp4>
"""
import struct
import sys


class BitReader:
    def __init__(self, data):
        self.d = data
        self.p = 0

    def bit(self):
        v = (self.d[self.p >> 3] >> (7 - (self.p & 7))) & 1
        self.p += 1
        return v

    def bits(self, n):
        v = 0
        for _ in range(n):
            v = (v << 1) | self.bit()
        return v

    def ue(self):
        z = 0
        while self.bit() == 0:
            z += 1
        return (1 << z) - 1 + (self.bits(z) if z else 0)

    def se(self):
        k = self.ue()
        return (k + 1) // 2 if k & 1 else -(k // 2)


def sps_info(sps):
    br = BitReader(sps[1:])
    profile = br.bits(8)
    br.bits(8)
    level = br.bits(8)
    br.ue()
    if profile in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134):
        chroma = br.ue()
        if chroma == 3:
            br.bit()
        br.ue()
        br.ue()
        br.bit()
        if br.bit():
            for i in range(8 if chroma != 3 else 12):
                if br.bit():
                    last = nxt = 8
                    for _ in range(16 if i < 6 else 64):
                        if nxt:
                            nxt = (last + br.se() + 256) % 256
                        last = nxt or last
    br.ue()
    poc = br.ue()
    if poc == 0:
        br.ue()
    elif poc == 1:
        br.bit()
        br.se()
        br.se()
        for _ in range(br.ue()):
            br.se()
    br.ue()
    br.bit()
    w = br.ue()
    h = br.ue()
    frame_mbs_only = br.bit()
    if not frame_mbs_only:
        br.bit()
    br.bit()
    crop = [0, 0, 0, 0]
    if br.bit():
        crop = [br.ue(), br.ue(), br.ue(), br.ue()]
    width = (w + 1) * 16 - (crop[0] + crop[1]) * 2
    height = (2 - frame_mbs_only) * (h + 1) * 16 - (crop[2] + crop[3]) * 2
    return profile, level, width, height


def boxes(d, start, end, depth=0):
    p = start
    while p + 8 <= end:
        size = struct.unpack_from('>I', d, p)[0]
        typ = d[p + 4:p + 8]
        hdr = 8
        if size == 1:
            size = struct.unpack_from('>Q', d, p + 8)[0]
            hdr = 16
        elif size == 0:
            size = end - p
        if size < hdr or p + size > end:
            print('  ' * depth + f'BAD {typ} size={size}')
            return
        print('  ' * depth + f'{typ.decode("latin1")} size={size}')
        if typ in (b'moov', b'trak', b'mdia', b'minf', b'stbl', b'edts', b'udta'):
            boxes(d, p + hdr, p + size, depth + 1)
        elif typ == b'mvhd':
            ver = d[p + hdr]
            off = p + hdr + (12 if ver == 0 else 20)
            timescale = struct.unpack_from('>I', d, off)[0]
            dur = struct.unpack_from('>I' if ver == 0 else '>Q', d, off + 4)[0]
            print('  ' * (depth + 1) + f'timescale={timescale} duration={dur / timescale:.2f}s')
        p += size


def main(path):
    d = open(path, 'rb').read()
    boxes(d, 0, len(d))
    i = d.find(b'avcC')
    if i < 0:
        return
    cfg = d[i + 4:]
    off = 6
    for _ in range(cfg[5] & 0x1F):
        ln = struct.unpack_from('>H', cfg, off)[0]
        off += 2
        sps = cfg[off:off + ln]
        off += ln
        profile, level, w, h = sps_info(sps)
        print(f'H.264 profile={profile} level={level} {w}x{h}')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])

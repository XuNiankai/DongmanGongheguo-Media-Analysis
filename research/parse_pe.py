#!/usr/bin/env python3
"""列印 PE 檔案的區段表。用法: python parse_pe.py <exe/dll>"""
import struct
import sys


def main(path):
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3C)[0]
    if d[pe:pe + 4] != b'PE\0\0':
        sys.exit('not a PE file')
    machine, numsec, _, _, _, optsize, _ = struct.unpack_from('<HHIIIHH', d, pe + 4)
    print(f'machine={machine:#x} sections={numsec} optsize={optsize}')
    off = pe + 24 + optsize
    for i in range(numsec):
        o = off + i * 40
        name = d[o:o + 8].rstrip(b'\0').decode('latin1')
        vs, va, rs, ra = struct.unpack_from('<IIII', d, o + 8)
        ch = struct.unpack_from('<I', d, o + 36)[0]
        print(f'{name:10} VA={va:08x} VS={vs:08x} RA={ra:08x} RS={rs:08x} ch={ch:08x}')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])

#!/usr/bin/env python3
"""提取可列印 ASCII 字串。

用法: python strings.py <file> [最小長度=4] [關鍵詞...]
"""
import re
import sys


def main(path, minlen=4, terms=()):
    d = open(path, 'rb').read()
    pat = re.compile(rb'[\x20-\x7e]{%d,}' % minlen)
    for m in pat.finditer(d):
        s = m.group().decode('latin1')
        if not terms or any(t.lower() in s.lower() for t in terms):
            print(f'{m.start():#010x}  {s}')


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    rest = sys.argv[2:]
    if rest and rest[0].isdigit():
        minlen, terms = int(rest[0]), rest[1:]
    else:
        minlen, terms = 4, rest
    main(sys.argv[1], minlen, terms)

#!/usr/bin/env python3
"""從 MachineGuid 重新計算 ContentLabs 離線媒體主金鑰。

master = HKDF-SHA256(
    salt = "contentlabs.pc offline media v3\\0",
    ikm  = SHA-256(ascii_lower(MachineGuid)),
    info = "contentlabs-offline-media-master-v3",
    L    = 32)

用法: python derive_key.py <MachineGuid>
"""
import hashlib
import hmac
import sys

SALT = b'contentlabs.pc offline media v3\x00'
INFO = b'contentlabs-offline-media-master-v3'


def ascii_lower(b: bytes) -> bytes:
    return bytes(c + 32 if 0x41 <= c <= 0x5A else c for c in b)


def derive(machine_guid: str) -> bytes:
    ikm = hashlib.sha256(ascii_lower(machine_guid.encode('utf-8'))).digest()
    prk = hmac.new(SALT, ikm, hashlib.sha256).digest()
    return hmac.new(prk, INFO + b'\x01', hashlib.sha256).digest()


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(derive(sys.argv[1]).hex())

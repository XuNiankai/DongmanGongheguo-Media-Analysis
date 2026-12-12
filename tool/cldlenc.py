#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cldlenc - ContentLabs 離線媒體 (CLDLENC2) 本機解密工具

僅限個人學習、研究及備份本人合法獲取的離線內容；禁止商業用途、再散佈或公開傳播。
完整聲明見專案根目錄 DISCLAIMER.md。

設計範圍: 只保證**同一臺電腦下載、同一臺電腦解密**。
  * 自動讀取本機 secure-session-fallback 的 seed（若有）
  * 自動使用本機 MachineGuid（platform 來源）
  * 支援 direct（MP4）與 HLS（AES-128 分段 → TS）
  * 批次 / 遞迴 / 串流解密，自動識別輸出格式
  * info / verify

用法示例:
  cldlenc.py                         # 掃描預設下載目錄
  cldlenc.py info  video.media
  cldlenc.py decrypt video.media -o out
  cldlenc.py decrypt D:\\downloads -r -o out

依賴: pip install cryptography
"""

import argparse
import hashlib
import hmac
import io
import mmap
import os
import struct
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidTag

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    sys.stderr.write("缺少依賴: pip install cryptography\n")
    sys.exit(2)

MAGIC = b"CLDLENC2"
HEADER_LEN = 88
FOOTER_LEN = 36
CHUNK = 65536
CHUNK_OVERHEAD = 28                 # 12B nonce + 16B tag
CHUNK_TOTAL = CHUNK + CHUNK_OVERHEAD
SALT = b"contentlabs.pc offline media v3\x00"
INFO = b"contentlabs-offline-media-master-v3"


# --------------------------------------------------------------------------
# 金鑰推導
# --------------------------------------------------------------------------
def _ascii_lower(b: bytes) -> bytes:
    return bytes((c + 32 if 0x41 <= c <= 0x5A else c) for c in b)


def master_from_ikm(ikm: bytes) -> bytes:
    """HKDF-SHA256(salt=SALT, IKM=ikm, info=INFO, L=32)."""
    prk = hmac.new(SALT, ikm, hashlib.sha256).digest()
    return hmac.new(prk, INFO + b"\x01", hashlib.sha256).digest()


def master_from_platform(text: str) -> bytes:
    """platform 來源: IKM = SHA256(ascii-lower(utf8(text)))."""
    raw = _ascii_lower(text.encode("utf-8"))
    return master_from_ikm(hashlib.sha256(raw).digest())


def master_from_seed(seed: bytes) -> bytes:
    """seed 來源: IKM = 32 位元組隨機種子本身."""
    if len(seed) != 32:
        raise ValueError("seed 必須是 32 位元組")
    return master_from_ikm(seed)


def get_machine_guid() -> str | None:
    if os.name != "nt":
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Cryptography") as k:
            value, _ = winreg.QueryValueEx(k, "MachineGuid")
            return str(value)
    except Exception:
        return None


# --------------------------------------------------------------------------
# 狀態目錄 / CLSS 保險庫
# --------------------------------------------------------------------------
def default_app_root() -> str | None:
    if os.name != "nt":
        return None
    root = os.environ.get("LOCALAPPDATA")
    if not root:
        return None
    return os.path.join(root, "DongmanGongheguo")


def default_state_dir(app_root: str | None = None) -> str | None:
    ar = app_root or default_app_root()
    if not ar:
        return None
    p = os.path.join(ar, "state")
    return p if os.path.isdir(p) else None


def default_episodes_dir(app_root: str | None = None) -> str | None:
    ar = app_root or default_app_root()
    if not ar:
        return None
    p = os.path.join(ar, "cache", "contentlabs", "downloads", "episodes")
    return p if os.path.isdir(p) else None


def project_root() -> str:
    """專案根目錄：往上找同時含 tool/ 與 README.md 的目錄。"""
    base = os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)
    d = os.path.dirname(base)
    while True:
        if os.path.isdir(os.path.join(d, "tool")) and os.path.isfile(os.path.join(d, "README.md")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return os.getcwd()


def default_output_dir() -> str:
    return os.path.join(project_root(), "decrypted")


def vault_dir(state_dir: str) -> str:
    cand = os.path.join(state_dir, "secure-session-fallback")
    return cand if os.path.isdir(cand) else state_dir


def parse_clss(data: bytes) -> bytes:
    """解析 CLSS v1 記錄: [CLSS][1][be64 ts][be32 len][payload][sha256]."""
    if len(data) < 49 or data[:4] != b"CLSS" or data[4] != 1:
        raise ValueError("不是 CLSS v1 記錄")
    ln = int.from_bytes(data[13:17], "big")
    end = 17 + ln
    if end + 32 != len(data):
        raise ValueError("CLSS 長度不一致")
    if hashlib.sha256(data[:end]).digest() != data[end:end + 32]:
        raise ValueError("CLSS 檢查碼錯誤")
    return data[17:end]


def read_vault(path: str) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return parse_clss(f.read())
    except FileNotFoundError:
        return None
    except Exception as e:
        sys.stderr.write(f"警告: 無法解析 {path}: {e}\n")
        return None


def seed_from_payload(payload: bytes) -> bytes | None:
    if len(payload) == 33 and payload[0] == 1:
        return payload[1:]
    if len(payload) == 32:
        return payload
    return None


# --------------------------------------------------------------------------
# 候選主金鑰
# --------------------------------------------------------------------------
class Candidate:
    __slots__ = ("label", "key")

    def __init__(self, label: str, key: bytes):
        self.label = label
        self.key = key


def build_candidates(args) -> list[Candidate]:
    """本機主金鑰候選：seed vault（若有）+ 本機 MachineGuid。"""
    out: list[Candidate] = []

    def add(label, key):
        if key and len(key) == 32:
            out.append(Candidate(label, key))

    # 1) 本機 secure-session-fallback 中的 seed（若存在）
    state = args.state_dir or default_state_dir(getattr(args, "app_root", None))
    if state:
        seed_rec = read_vault(os.path.join(vault_dir(state), "offline-media-seed.vault"))
        if seed_rec is not None:
            seed = seed_from_payload(seed_rec)
            if seed:
                add("seed:vault", master_from_seed(seed))

    # 2) 本機 MachineGuid（platform 來源）
    guid = get_machine_guid()
    if guid:
        for g in guid_variants(guid):
            add("platform:" + g[:12], master_from_platform(g))

    # 去重
    seen = set()
    uniq = []
    for c in out:
        if c.key not in seen:
            seen.add(c.key)
            uniq.append(c)
    return uniq


def guid_variants(guid: str) -> list[str]:
    g = guid.strip()
    vals = [g, g.lower(), g.upper()]
    if g.startswith("{") and g.endswith("}"):
        vals += [g[1:-1], g[1:-1].lower(), g[1:-1].upper()]
    else:
        vals += ["{" + g + "}", "{" + g + "}".lower(), "{" + g + "}".upper()]
    out = []
    for v in vals:
        if v not in out:
            out.append(v)
    return out


# --------------------------------------------------------------------------
# 媒體格式
# --------------------------------------------------------------------------
def read_exact(f, n: int) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise ValueError("檔案被截斷")
    return data


def parse_header(f) -> tuple[bytes, dict]:
    f.seek(0, os.SEEK_END)
    size = f.tell()
    f.seek(0)
    if size < HEADER_LEN + FOOTER_LEN + CHUNK_OVERHEAD:
        raise ValueError("檔案過短")
    hdr = read_exact(f, HEADER_LEN)
    if hdr[:8] != MAGIC:
        raise ValueError("魔術數字不是 CLDLENC2")
    if hdr[8] != 2 or hdr[9] != 0x10 or hdr[10:12] != b"\x00\x00":
        raise ValueError(f"不支援的版本/旗標: {hdr[8:12].hex()}")
    chunks_total = size - HEADER_LEN - FOOTER_LEN
    if chunks_total < CHUNK_OVERHEAD:
        raise ValueError("沒有資料區塊")
    n = (chunks_total - CHUNK_OVERHEAD + CHUNK_TOTAL - 1) // CHUNK_TOTAL
    last_ct = chunks_total - (n - 1) * CHUNK_TOTAL - CHUNK_OVERHEAD
    payload_len = (n - 1) * CHUNK + last_ct
    info = {
        "size": size,
        "version": hdr[8],
        "flags": hdr[9],
        "salt": hdr[12:28],
        "nonce": hdr[28:40],
        "chunks": n,
        "last_chunk": last_ct,
        "payload_len": payload_len,
    }
    return hdr, info


def try_unwrap(hdr: bytes, master: bytes) -> bytes | None:
    try:
        return AESGCM(master).decrypt(hdr[28:40], hdr[40:88], hdr[0:28])
    except Exception:
        return None


def detect_ext(head: bytes, stem: str = "") -> str:
    if head.startswith(b"#EXTM3U"):
        return ".m3u8"
    if len(head) >= 8 and head[4:8] in (b"ftyp", b"styp", b"moof", b"sidx"):
        return ".mp4"
    if head[:4] == b"\x1aE\xdf\xa3":
        return ".mkv"
    if len(head) == 16 and "-key-" in stem.lower():
        return ".key"
    if head[:1] == b"\x47" and (len(head) < 189 or head[188:189] == b"\x47"):
        return ".ts"
    if head[:2] == b"PK":
        return ".zip"
    if head[:2] == b"\x1f\x8b":
        return ".gz"
    if head[:3] == b"ID3" or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0):
        return ".mp3"
    if head[:4] == b"RIFF":
        if head[8:12] == b"WAVE":
            return ".wav"
        if head[8:12] == b"AVI ":
            return ".avi"
        return ".riff"
    if head[:5] == b"OggS\x00":
        return ".ogg"
    if head[:3] == b"FLV":
        return ".flv"
    if head[:4] == b"\x00\x00\x01\xba":
        return ".mpg"
    if head[:4] == b"\x00\x00\x01\xb3":
        return ".mpg"
    if head[:4] == b"fLaC":
        return ".flac"
    return ".bin"


def decrypt_stream(fin, fout, hdr, file_key: bytes, progress=None) -> tuple[int, int]:
    """傳回 (明文長度, 區塊數). 驗證所有 GCM tag 與尾端長度."""
    gcm = AESGCM(file_key)
    salt = hdr[12:28]
    fin.seek(0, os.SEEK_END)
    end = fin.tell() - FOOTER_LEN
    fin.seek(HEADER_LEN)
    pos = HEADER_LEN
    idx = 0
    total = 0
    while pos < end:
        remain = end - pos
        ctlen = CHUNK if remain > CHUNK_TOTAL else remain - CHUNK_OVERHEAD
        if ctlen < 0 or ctlen > CHUNK:
            raise ValueError("區塊長度非法")
        nonce = read_exact(fin, 12)
        ct = read_exact(fin, ctlen)
        tag = read_exact(fin, 16)
        aad = salt + struct.pack(">Q", idx) + b"\x00"
        try:
            pt = gcm.decrypt(nonce, ct + tag, aad)
        except InvalidTag:
            raise ValueError("GCM 認證失敗（檔案可能未下載完成，或金鑰不匹配）")
        if fout is not None:
            fout.write(pt)
        total += len(pt)
        pos += CHUNK_OVERHEAD + ctlen
        idx += 1
        if progress:
            progress(idx, total)
    foot = read_exact(fin, FOOTER_LEN)
    try:
        fpt = gcm.decrypt(foot[:12], foot[12:20] + foot[20:36],
                          salt + struct.pack(">Q", idx) + b"\x01")
    except InvalidTag:
        raise ValueError("尾端驗證失敗（檔案可能未下載完成）")
    if fpt != struct.pack(">Q", total):
        raise ValueError("尾端長度驗證失敗")
    return total, idx


class Progress:
    def __init__(self, total_chunks, enabled=True):
        self.total = total_chunks
        self.enabled = enabled
        self.start = time.time()
        self.last = 0.0

    def __call__(self, idx, total_bytes):
        if not self.enabled:
            return
        now = time.time()
        if idx == self.total or now - self.last >= 0.5:
            self.last = now
            pct = idx * 100.0 / self.total if self.total else 100.0
            sys.stderr.write(f"\r  {pct:6.2f}%  {idx}/{self.total} chunks  "
                             f"{total_bytes/1048576:.1f} MiB")
            sys.stderr.flush()
            if idx == self.total:
                sys.stderr.write("\n")


# --------------------------------------------------------------------------
# HLS 支援 (本機 m3u8 + AES-128-CBC 分段)
# --------------------------------------------------------------------------
def decrypt_cldlenc_bytes(data: bytes, master: bytes) -> bytes:
    fin = io.BytesIO(data)
    hdr, _ = parse_header(fin)
    fk = try_unwrap(hdr, master)
    if fk is None:
        raise ValueError("金鑰不匹配")
    out = io.BytesIO()
    decrypt_stream(fin, out, hdr, fk)
    return out.getvalue()


def _downloads_dirs(media_path: str, app_root: str | None):
    parent = os.path.dirname(os.path.abspath(media_path))
    dirs = []
    if os.path.basename(parent).lower() == "episodes":
        dirs.append(os.path.dirname(parent))
    dirs.append(parent)
    if app_root:
        dirs.append(os.path.join(app_root, "cache", "contentlabs", "downloads"))
    out = []
    for d in dirs:
        if d not in out:
            out.append(d)
    return out


def find_hls(media_path: str, args):
    stem = os.path.splitext(os.path.basename(media_path))[0]
    for downloads in _downloads_dirs(media_path, getattr(args, "app_root", None)):
        man = os.path.join(args.manifests_dir or os.path.join(downloads, "manifests"),
                           stem + ".m3u8")
        if os.path.isfile(man):
            keys = args.keys_dir or os.path.join(downloads, "keys")
            return man, keys
    return None


def _parse_attrs(text: str) -> dict:
    attrs = {}
    cur = []
    quote = False
    parts = []
    for ch in text:
        if ch == '"':
            quote = not quote
            cur.append(ch)
        elif ch == "," and not quote:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            attrs[k.strip().upper()] = v.strip().strip('"')
    return attrs


def parse_m3u8(text: str) -> list[dict]:
    media_seq = 0
    cur_key = None
    pending = None
    last_end = 0
    seq_idx = 0
    segs = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
            try:
                media_seq = int(line.split(":", 1)[1].strip())
            except ValueError:
                media_seq = 0
        elif line.startswith("#EXT-X-KEY:"):
            attrs = _parse_attrs(line.split(":", 1)[1])
            method = attrs.get("METHOD", "NONE").upper()
            if method == "NONE":
                cur_key = None
            else:
                iv = attrs.get("IV")
                ivb = None
                if iv:
                    s = iv[2:] if iv.lower().startswith("0x") else iv
                    try:
                        ivb = bytes.fromhex(s)
                    except ValueError:
                        ivb = None
                cur_key = {"method": method, "uri": attrs.get("URI", ""), "iv": ivb}
        elif line.startswith("#EXT-X-BYTERANGE:"):
            v = line.split(":", 1)[1].strip()
            if "@" in v:
                ln, off = v.split("@", 1)
                pending = (int(ln), int(off))
            else:
                pending = (int(v), last_end)
        elif not line.startswith("#"):
            if pending is None:
                seq_idx += 1          # 即使無法定位也要推進媒體序號
                continue
            ln, off = pending
            segs.append({
                "len": ln,
                "off": off,
                "key": cur_key,
                "seq": media_seq + seq_idx,
            })
            last_end = off + ln
            seq_idx += 1
            pending = None
    return segs


def _local_key_name(uri: str) -> str:
    path = uri.split("?", 1)[0].split("#", 1)[0]
    return os.path.basename(path.replace("\\", "/"))


def load_hls_key(master: bytes, key_dir: str, uri: str, cache: dict) -> bytes:
    name = _local_key_name(uri)
    if not name:
        raise ValueError("EXT-X-KEY 沒有可用的 URI")
    if name in cache:
        return cache[name]
    path = os.path.join(key_dir, name)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"找不到 HLS 金鑰檔案: {path}")
    pt = decrypt_cldlenc_bytes(open(path, "rb").read(), master)
    if len(pt) < 16:
        raise ValueError(f"HLS 金鑰長度異常: {len(pt)}")
    key = pt[:16]
    cache[name] = key
    return key


def process_hls(media_path, fin, hdr, file_key, master, ctx, dst_base, args):
    man_path, key_dir = ctx
    tmpname = None
    out = None
    part = None
    try:
        tmp = tempfile.NamedTemporaryFile(prefix="cldlenc_", suffix=".payload", delete=False)
        tmpname = tmp.name
        tmp.close()
        with open(tmpname, "wb") as tf:
            decrypt_stream(fin, tf, hdr, file_key)

        manifest = decrypt_cldlenc_bytes(open(man_path, "rb").read(), master)
        text = manifest.decode("utf-8", "replace")
        segs = parse_m3u8(text)
        if not segs:
            raise ValueError("m3u8 中沒有 EXT-X-BYTERANGE 分段")

        key_cache = {}
        prog = Progress(len(segs), enabled=not args.quiet and sys.stderr.isatty())
        dst = None
        written = 0
        with open(tmpname, "rb") as pf:
            mm = mmap.mmap(pf.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                for i, s in enumerate(segs):
                    off, ln = s["off"], s["len"]
                    if off < 0 or ln < 0 or off + ln > len(mm):
                        raise ValueError(f"分段越界: #{i} off={off} len={ln}")
                    ct = mm[off:off + ln]
                    if s["key"] is None:
                        pt = ct
                    else:
                        key = load_hls_key(master, key_dir, s["key"]["uri"], key_cache)
                        iv = s["key"]["iv"]
                        if args.hls_iv == "zero":
                            iv = bytes(16)
                        elif iv is None:
                            iv = s["seq"].to_bytes(16, "big")
                        if len(ct) % 16:
                            raise ValueError(f"分段 #{i} 長度不是 16 的倍數")
                        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                        pt = dec.update(ct) + dec.finalize()
                        if pt:
                            pad = pt[-1]
                            if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
                                pt = pt[:-pad]
                    if out is None and not args.verify_only:
                        dst = dst_base + detect_ext(pt)
                        if os.path.exists(dst) and not args.overwrite:
                            raise FileExistsError(f"已存在: {dst}")
                        part = dst + ".part"
                        out = open(part, "wb")
                    if out is not None:
                        out.write(pt)
                    written += len(pt)
                    if prog.enabled:
                        prog(i + 1, written)
            finally:
                mm.close()
        if args.verify_only:
            return None, written, len(segs)
        out.close()
        out = None
        os.replace(part, dst)
        part = None
        return dst, written, len(segs)
    finally:
        if out is not None:
            try:
                out.close()
            except OSError:
                pass
        if part and os.path.exists(part):
            try:
                os.remove(part)
            except OSError:
                pass
        if tmpname and os.path.exists(tmpname):
            try:
                os.remove(tmpname)
            except OSError:
                pass


# --------------------------------------------------------------------------
# 命令
# --------------------------------------------------------------------------
def resolve_key(hdr: bytes, candidates: list[Candidate]) -> tuple[bytes, Candidate] | None:
    for c in candidates:
        fk = try_unwrap(hdr, c.key)
        if fk is not None:
            return fk, c
    return None


def cmd_info(files, args, candidates):
    for path in files:
        print(f"== {path}")
        with open(path, "rb") as f:
            hdr, info = parse_header(f)
            print(f"   容器      : CLDLENC2 v{info['version']} flags=0x{info['flags']:02x}")
            print(f"   檔案大小  : {info['size']:,} bytes")
            print(f"   salt/ID     : {info['salt'].hex()}")
            print(f"   區塊數      : {info['chunks']:,} (最後一個區塊 {info['last_chunk']:,} B)")
            print(f"   明文長度  : {info['payload_len']:,} bytes")
            r = resolve_key(hdr, candidates)
            if r:
                fk, cand = r
                print(f"   金鑰      : 已驗證 ({cand.label})")
                print(f"   file_key  : {fk.hex()}")
                # 預覽第一塊
                f.seek(HEADER_LEN)
                nonce = read_exact(f, 12)
                ct = read_exact(f, min(CHUNK, info['payload_len']))
                tag = read_exact(f, 16)
                aad = info['salt'] + struct.pack(">Q", 0) + b"\x00"
                try:
                    pt = AESGCM(fk).decrypt(nonce, ct + tag, aad)
                    print(f"   內容型別  : {detect_ext(pt)} (前 16 位元組 {pt[:16].hex()})")
                except Exception:
                    pass
                hls = find_hls(path, args)
                if hls:
                    print(f"   HLS 清單  : {hls[0]}")
                    print("   輸出      : .ts (本機 HLS 分段，AES-128-CBC)")
            else:
                print("   金鑰      : 未找到可用主金鑰")
                print("               提示: 請確認該檔案是在這臺電腦上下載的")


def cmd_decrypt(files, args, candidates):
    if not candidates:
        sys.stderr.write("錯誤: 本機沒有可用的主金鑰來源。\n"
                         "請確認這些檔案是在這臺電腦上下載的，並確保 app 狀態目錄可讀。\n")
        return 2
    out_dir = args.out_dir or default_output_dir()
    os.makedirs(out_dir, exist_ok=True)
    rc = 0
    for path in files:
        try:
            with open(path, "rb") as f:
                hdr, info = parse_header(f)
                r = resolve_key(hdr, candidates)
                if not r:
                    sys.stderr.write(f"略過 {os.path.basename(path)}: 沒有候選金鑰能解開檔案標頭"
                                     "（可能不是本機下載的檔案）\n")
                    rc = 1
                    continue
                fk, cand = r
                if not args.no_hls:
                    ctx = find_hls(path, args)
                    if ctx:
                        stem = os.path.splitext(os.path.basename(path))[0]
                        base = os.path.join(out_dir, stem)
                        dst, nbytes, nseg = process_hls(path, f, hdr, fk, cand.key, ctx, base, args)
                        if args.verify_only:
                            print(f"OK  {path}  HLS 驗證透過: {nseg} 分段, {nbytes:,} bytes (key={cand.label})")
                        else:
                            print(f"OK  {os.path.basename(path)} -> {dst}  "
                                  f"({nbytes:,} bytes, {nseg} HLS segments, key={cand.label})")
                        continue
                if args.verify_only:
                    nbytes, nchunks = decrypt_stream(f, None, hdr, fk)
                    print(f"OK  {path}  驗證透過: {nchunks} 塊, {nbytes:,} bytes (key={cand.label})")
                    continue
                # 先解第一塊以確定副檔名
                f.seek(HEADER_LEN)
                nonce = read_exact(f, 12)
                ctlen = min(CHUNK, info['payload_len'])
                ct = read_exact(f, ctlen)
                tag = read_exact(f, 16)
                aad = info['salt'] + struct.pack(">Q", 0) + b"\x00"
                first = AESGCM(fk).decrypt(nonce, ct + tag, aad)
                stem = os.path.splitext(os.path.basename(path))[0]
                ext = detect_ext(first, stem)
                dst = os.path.join(out_dir, stem + ext)
                if os.path.exists(dst) and not args.overwrite:
                    print(f"略過已存在: {dst} (用 --overwrite 覆寫)")
                    continue
                tmp = dst + ".part"
                try:
                    with open(tmp, "wb") as out:
                        out.write(first)
                        fin = open(path, "rb")
                        try:
                            total, nchunks = _decrypt_rest(fin, out, hdr, fk, info, args, len(first))
                        finally:
                            fin.close()
                    os.replace(tmp, dst)
                except Exception:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    raise
                print(f"OK  {os.path.basename(path)} -> {dst}  "
                      f"({total:,} bytes, {nchunks} chunks, key={cand.label})")
        except Exception as e:
            sys.stderr.write(f"失敗 {path}: {e}\n")
            rc = 1
    return rc


def _decrypt_rest(fin, out, hdr, fk, info, args, already):
    """從第 1 塊開始繼續串流解密 (第 0 塊已寫)."""
    gcm = AESGCM(fk)
    salt = hdr[12:28]
    fin.seek(0, os.SEEK_END)
    size = fin.tell()
    end = size - FOOTER_LEN
    fin.seek(HEADER_LEN + CHUNK_OVERHEAD + min(CHUNK, info['payload_len']))
    pos = HEADER_LEN + CHUNK_OVERHEAD + min(CHUNK, info['payload_len'])
    idx = 1
    total = already
    prog = Progress(info['chunks'], enabled=not args.quiet and sys.stderr.isatty())
    if prog.enabled:
        prog(0, 0)
    while pos < end:
        remain = end - pos
        ctlen = CHUNK if remain > CHUNK_TOTAL else remain - CHUNK_OVERHEAD
        nonce = read_exact(fin, 12)
        ct = read_exact(fin, ctlen)
        tag = read_exact(fin, 16)
        aad = salt + struct.pack(">Q", idx) + b"\x00"
        try:
            pt = gcm.decrypt(nonce, ct + tag, aad)
        except InvalidTag:
            raise ValueError("GCM 認證失敗（檔案可能未下載完成，或金鑰不匹配）")
        out.write(pt)
        total += len(pt)
        pos += CHUNK_OVERHEAD + ctlen
        idx += 1
        if prog.enabled:
            prog(idx, total)
    foot = read_exact(fin, FOOTER_LEN)
    try:
        fpt = gcm.decrypt(foot[:12], foot[12:20] + foot[20:36],
                          salt + struct.pack(">Q", idx) + b"\x01")
    except InvalidTag:
        raise ValueError("尾端驗證失敗（檔案可能未下載完成）")
    if fpt != struct.pack(">Q", total):
        raise ValueError("尾端長度驗證失敗")
    return total, idx


# --------------------------------------------------------------------------
# 入口
# --------------------------------------------------------------------------
def collect_files(paths, recursive):
    out = []
    for p in paths:
        if os.path.isdir(p):
            if recursive:
                for root, _, names in os.walk(p):
                    for n in names:
                        if n.lower().endswith(".media"):
                            out.append(os.path.join(root, n))
            else:
                for n in sorted(os.listdir(p)):
                    fp = os.path.join(p, n)
                    if os.path.isfile(fp) and n.lower().endswith(".media"):
                        out.append(fp)
        elif os.path.isfile(p):
            out.append(p)
        else:
            sys.stderr.write(f"警告: 找不到 {p}\n")
    return out


def build_parser():
    ap = argparse.ArgumentParser(
        prog="cldlenc",
        description="ContentLabs 離線媒體 (.media / CLDLENC2) 本機解密工具")
    ap.add_argument("paths", nargs="*", help=".media 檔案或目錄")
    ap.add_argument("-r", "--recursive", action="store_true", help="遞迴目錄")
    ap.add_argument("-o", "--out-dir", help="輸出目錄")
    ap.add_argument("--overwrite", action="store_true", help="覆寫既有輸出")
    ap.add_argument("--info", action="store_true", help="只顯示資訊")
    ap.add_argument("--verify-only", action="store_true", help="只驗證，不寫檔案")
    ap.add_argument("--quiet", action="store_true", help="安靜模式")
    ap.add_argument("--state-dir", metavar="DIR",
                    help="本機 state 目錄 (預設自動發現)")
    ap.add_argument("--app-root", metavar="DIR",
                    help="app 資料根目錄 (預設 %%LOCALAPPDATA%%\\DongmanGongheguo)")
    ap.add_argument("--manifests-dir", metavar="DIR", help="本機 m3u8 目錄 (預設 downloads\\manifests)")
    ap.add_argument("--keys-dir", metavar="DIR", help="本機 HLS 金鑰目錄 (預設 downloads\\keys)")
    ap.add_argument("--no-hls", action="store_true", help="禁用 HLS 處理，直接輸出內層資料")
    ap.add_argument("--hls-iv", choices=("sequence", "zero"), default="sequence",
                    help="無 IV 屬性時的 HLS IV 約定 (預設 sequence)")
    return ap


def main():
    # 相容 `cldlenc decrypt ...` / `cldlenc info ...`
    argv = sys.argv[1:]
    if argv:
        if argv[0] in ("decrypt", "extract", "d"):
            argv = argv[1:]
        elif argv[0] in ("info", "i"):
            argv = ["--info"] + argv[1:]
        sys.argv = [sys.argv[0]] + argv
    ap = build_parser()
    args = ap.parse_args()

    if not args.out_dir:
        args.out_dir = default_output_dir()

    # 零參數模式: 預設掃描 app 的下載目錄
    if not args.paths:
        episodes = default_episodes_dir(args.app_root)
        if not episodes:
            sys.stderr.write(
                "沒有指定輸入檔案，且找不到預設下載目錄。\n"
                "預設路徑: %LOCALAPPDATA%\\DongmanGongheguo\\cache\\contentlabs\\downloads\\episodes\n")
            return 2
        args.paths = [episodes]
        if not args.quiet:
            print(f"預設下載目錄: {episodes}")
            print(f"輸出目錄: {args.out_dir}")

    files = collect_files(args.paths, args.recursive)
    if not files:
        sys.stderr.write("沒有找到輸入檔案\n")
        return 2
    candidates = build_candidates(args)

    if args.info:
        if not files:
            sys.stderr.write("沒有找到輸入檔案\n")
            return 2
        cmd_info(files, args, candidates)
        return 0
    return cmd_decrypt(files, args, candidates)


if __name__ == "__main__":
    sys.exit(main())

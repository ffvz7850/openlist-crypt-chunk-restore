# -*- coding: utf-8 -*-
"""
OpenList 的 Crypt 和分块文件名还原工具 v4.2
（OpenList：Crypt 驱动 + 分块 Chunk 驱动）

作用：把「明文文件名 + 明文内容」重新生成成 OpenList 上那个 Crypt+分块 挂载能直接读的密文。

真实分层顺序（用你自己的样本反推验证过）：
  用户看到的名字 → 分块(Chunk)先改名 → Crypt 再把这些名字整体混淆、内容加密 → 落到云盘
  也就是说「分块在上、Crypt 在下」：先按分块命名，再整体加密名字。

  ① 分块(Chunk) 驱动：
       - 一个被分块的文件在云盘上是一个「文件夹」，文件夹名 = 分块前缀 + 文件名
       - 文件夹里是 0 / 1 / 2 … 的块文件；设了自定义扩展名就是 0.jpg4 / 1.jpg4 …
       - 可选 hash_md5_xxx / hash_sha1_xxx / hash_sha256_xxx（每个 1 字节内容）
       - 「仅对大文件分块」打开时，小于等于分块大小的文件不分块
  ② Crypt 驱动（对上面所有名字 + 内容再加密）：
       - 文件名：obfuscate 混淆（带 "数字." 前缀的乱码）/ standard 标准(EME) / off
       - 文件夹名也加密（directory_name_encryption = true）
       - 内容："RCLONE\\0\\0" + 24B nonce + 64KiB 块，每块 XSalsa20-Poly1305
       - 所以云盘上那个分块文件夹整个名字是混淆后的，例如
         [openlist_chunk]fc2848093mp41.mp4 → 90.[IJyHFCMN_wBOHE]zw5171326GJ74.GJ7
         块 0.jpg4 → 211.7.zFw1，哈希文件同理

用法：
  图形界面：python crypt_restore_tool.py
  CLI     ：python crypt_restore_tool.py name    "电影/xx.mkv" -p 密码 -s 盐值 --mode obfuscate
            python crypt_restore_tool.py encrypt "D:\\明文" "D:\\输出" -p 密码 -s 盐值 \\
                     --mode obfuscate --part-size 209715200 --chunk-prefix "[openlist_chunk]" --custom-ext .jpg4
            python crypt_restore_tool.py decrypt "D:\\密文" "D:\\输出" -p 密码 -s 盐值 --mode obfuscate
            python crypt_restore_tool.py selftest
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import queue
import re
import sys
import threading
import traceback

try:
    from Crypto.Cipher import AES
    from nacl.bindings import crypto_secretbox, crypto_secretbox_open
    from nacl.exceptions import CryptoError
except ImportError as _missing:
    _hint = ("缺少依赖库：%s\n\n请先在本机命令行执行一次：\n\n"
             "    python -m pip install pynacl pycryptodome\n\n然后再打开本工具。" % _missing)
    try:
        import tkinter as _tk
        from tkinter import messagebox as _mb
        _r = _tk.Tk()
        _r.withdraw()
        _mb.showerror("缺少依赖", _hint)
        _r.destroy()
    except Exception:
        print(_hint)
    raise SystemExit(1)

# ---------------------------------------------------------------- 常量
MAGIC = b"RCLONE\x00\x00"
FILE_MAGIC_SIZE = len(MAGIC)
FILE_NONCE_SIZE = 24
FILE_HEADER_SIZE = FILE_MAGIC_SIZE + FILE_NONCE_SIZE
BLOCK_HEADER_SIZE = 16
DEFAULT_BLOCK_DATA_SIZE = 64 * 1024
AES_BLOCK = 16
OBFUSCATE_QUOTE = "!"

DEFAULT_SALT = bytes([0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08,
                      0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1])

MODE_STANDARD = "standard"
MODE_OFF = "off"
MODE_OBFUSCATE = "obfuscate"

DEFAULT_CHUNK_PREFIX = "[openlist_chunk]"
DEFAULT_PART_SIZE = 209715200        # 200 MiB，用户云盘实际在用的分块大小


# ---------------------------------------------------------------- 小工具
def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _gf_mul2(buf: bytes) -> bytes:
    tmp = bytearray(16)
    tmp[0] = (2 * buf[0]) & 0xFF
    if buf[15] >= 0x80:
        tmp[0] ^= 135
    for j in range(1, 16):
        tmp[j] = (2 * buf[j] + (buf[j - 1] >> 7)) & 0xFF
    return bytes(tmp)


def _eme_transform(aes, tweak: bytes, data: bytes, encrypt: bool = True) -> bytes:
    if len(tweak) != 16:
        raise ValueError("EME tweak 必须是 16 字节")
    if len(data) % AES_BLOCK:
        raise ValueError("EME 数据长度必须是 16 的整数倍")
    m = len(data) // AES_BLOCK
    if m == 0 or m > 128:
        raise ValueError("文件名过长（EME 最多 2048 字节）")

    lsb = aes.encrypt(b"\x00" * 16)
    l_table = []
    for _ in range(m):
        lsb = _gf_mul2(lsb)
        l_table.append(lsb)

    op = aes.encrypt if encrypt else aes.decrypt
    c = bytearray(len(data))
    for j in range(m):
        c[j * 16:(j + 1) * 16] = op(_xor(data[j * 16:(j + 1) * 16], l_table[j]))

    mp = _xor(bytes(c[0:16]), tweak)
    for j in range(1, m):
        mp = _xor(mp, bytes(c[j * 16:(j + 1) * 16]))
    mc = op(mp)
    mm = _xor(mp, mc)

    for j in range(1, m):
        mm = _gf_mul2(mm)
        c[j * 16:(j + 1) * 16] = _xor(bytes(c[j * 16:(j + 1) * 16]), mm)

    ccc1 = _xor(mc, tweak)
    for j in range(1, m):
        ccc1 = _xor(ccc1, bytes(c[j * 16:(j + 1) * 16]))
    c[0:16] = ccc1

    for j in range(m):
        c[j * 16:(j + 1) * 16] = _xor(op(bytes(c[j * 16:(j + 1) * 16])), l_table[j])
    return bytes(c)


def _pkcs7_pad(data: bytes, block: int = AES_BLOCK) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def _pkcs7_unpad(data: bytes, block: int = AES_BLOCK) -> bytes:
    if not data or len(data) % block:
        raise ValueError("长度不是分组的整数倍")
    n = data[-1]
    if n < 1 or n > block or data[-n:] != bytes([n]) * n:
        raise ValueError("填充校验失败（密码/盐值/参数不匹配）")
    return data[:-n]


def _nonce_add(nonce: bytes, x: int) -> bytes:
    n = bytearray(nonce)
    carry = 0
    for i in range(8):
        carry += n[i] + (x & 0xFF)
        n[i] = carry & 0xFF
        carry >>= 8
        x >>= 8
    i = 8
    while carry and i < len(n):
        carry += n[i]
        n[i] = carry & 0xFF
        carry >>= 8
        i += 1
    return bytes(n)


def _read_full(f, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = f.read(size - len(buf))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def _valid_rune(cp: int) -> bool:
    return 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF)


def parse_size(text: str) -> int:
    """'1M' / '64k' / '1048576' -> 字节数（k/m/g/t 均按 1024 进制，与 rclone 一致）"""
    s = str(text).strip().replace(" ", "").replace("B", "").replace("b", "")
    if not s:
        return 0
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)([KMGTkmgt]?)", s)
    if not m:
        raise ValueError("看不懂的大小：%s（可写 1048576 或 1M / 512M / 2G）" % text)
    num = float(m.group(1))
    unit = m.group(2).upper()
    mul = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}[unit]
    return int(num * mul)


# ---------------------------------------------------------------- 本地配置（记住密码/参数）
CONFIG_PATH = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"),
                           "云盘乱码还原工具", "config.json")


def _cfg_b64(text: str) -> str:
    import base64 as _b64
    return _b64.b64encode((text or "").encode("utf-8")).decode("ascii")


def _cfg_unb64(text: str) -> str:
    import base64 as _b64
    try:
        return _b64.b64decode((text or "").encode("ascii")).decode("utf-8")
    except Exception:
        return ""


def load_config() -> dict:
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_config(data: dict) -> None:
    folder = os.path.dirname(CONFIG_PATH)
    if folder:
        os.makedirs(folder, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


def apply_default_ext(path: str, ext: str, is_dir: bool = False):
    """名字没写扩展名时补一个默认的，返回 (补全后的名字, 补上的后缀或 "")"""
    path = (path or "").strip().replace("\\", "/").strip("/")
    ext = (ext or "").strip()
    if is_dir or not path or not ext:
        return path, ""
    if not ext.startswith("."):
        ext = "." + ext
    base = path.rsplit("/", 1)[-1]
    if not base or "." in base:
        return path, ""
    return path + ext, ext


# ---------------------------------------------------------------- 分块配置
class OpenListChunk:
    """OpenList「分块」驱动的命名与切分规则（对应 drivers/chunk/driver.go）

    - 分块文件夹名 = 分块前缀 + 文件名
    - 块文件名     = 序号 + 自定义扩展名（0、1、2 … 从 0 开始）
    - 哈希文件     = hash_<md5|sha1|sha256>_<值> + 自定义扩展名，内容 1 字节
    """

    def __init__(self, enabled: bool = False, part_size: int = DEFAULT_PART_SIZE,
                 prefix: str = DEFAULT_CHUNK_PREFIX, custom_ext: str = "",
                 large_only: bool = False, store_hash: bool = False):
        self.enabled = bool(enabled)
        self.part_size = int(part_size or 0)
        self.prefix = prefix if prefix else DEFAULT_CHUNK_PREFIX
        self.custom_ext = (custom_ext or "").strip()
        if self.custom_ext and not self.custom_ext.startswith("."):
            self.custom_ext = "." + self.custom_ext
        self.large_only = bool(large_only)
        self.store_hash = bool(store_hash)
        if self.enabled:
            if self.part_size <= 0:
                raise ValueError("分块大小必须大于 0")
            if not self.prefix:
                raise ValueError("分块前缀不能为空（OpenList 靠它认出分块文件夹）")

    # ---- 命名 ----
    def folder_name(self, base: str) -> str:
        return self.prefix + base

    def part_name(self, index: int) -> str:
        return "%d%s" % (index, self.custom_ext)

    def hash_name(self, hash_type: str, value: str) -> str:
        return "hash_%s_%s%s" % (hash_type, value, self.custom_ext)

    def part_index(self, name: str):
        """从块文件名认出序号；不是块文件就返回 None（hash_ 文件、怪名字都跳过）"""
        if name.startswith("hash_"):
            return None
        if self.custom_ext:
            if not name.endswith(self.custom_ext):
                return None
            name = name[: -len(self.custom_ext)]
        if not name.isdigit():
            return None
        return int(name)

    def is_chunk_folder(self, name: str) -> bool:
        """认出「被分块的文件」那个文件夹：只看前缀（与分块大小无关）"""
        return bool(self.prefix) and name.startswith(self.prefix)

    def should_chunk(self, enc_size: int) -> bool:
        if not self.enabled:
            return False
        return not (self.large_only and enc_size <= self.part_size)

    def describe(self) -> str:
        if not self.enabled:
            return "不分块"
        bits = ["分块 %s（%d B）" % (_human(self.part_size), self.part_size),
                "前缀 %s" % self.prefix,
                "块名 0%s / 1%s …" % (self.custom_ext, self.custom_ext)]
        if self.large_only:
            bits.append("仅分大文件")
        if self.store_hash:
            bits.append("写哈希文件")
        return "，".join(bits)


def _human(n: int) -> str:
    for unit, mul in (("G", 1024 ** 3), ("M", 1024 ** 2), ("K", 1024)):
        if n >= mul and n % mul == 0:
            return "%d%s" % (n // mul, unit)
    return str(n)


# ---------------------------------------------------------------- 样本反查
def _obf_sig(s: str):
    """把混淆名拆成 [(类别, 序号)]：d=数字(0-9)  l=字母(0-51)  o=其它字符(原样)"""
    out = []
    for ch in s:
        if "0" <= ch <= "9":
            out.append(("d", ord(ch) - ord("0")))
        elif "A" <= ch <= "Z":
            out.append(("l", ord(ch) - ord("A")))
        elif "a" <= ch <= "z":
            out.append(("l", ord(ch) - ord("A") - 6))
        else:
            out.append(("o", ch))
    return out


def _split_inserted(name: str):
    """把名字里的 [xxx] 段找出来（混淆只旋转字母/数字，方括号原样保留）
    → 方括号里那一截往往就是「分块前缀」被一起混淆后的样子"""
    return re.sub(r"\[[^\]]*\]", "", name), re.findall(r"\[[^\]]*\]", name)


def _shape_check(candidate: str, body: str):
    """逐字符比对「候选明文」与「云端乱码主体」：对不上返回 None，
    对得上返回 (数字位移集合, 字母位移集合)"""
    a, b = _obf_sig(candidate), _obf_sig(body)
    if len(a) != len(b) or [x[0] for x in a] != [x[0] for x in b]:
        return None
    ds, ls = set(), set()
    for (ka, va), (_kb, vb) in zip(a, b):
        if ka == "d":
            ds.add((vb - va) % 10)
        elif ka == "l":
            ls.add((vb - va) % 52)
        elif va != vb:
            return None
    return ds, ls


def _pair_candidates(plain_base: str, prefix: str):
    """两种分层顺序各算一个候选明文"""
    out = [("只混淆文件名（Crypt 在分块之上）", plain_base)]
    if prefix:
        out.append(("连分块前缀一起混淆（分块在上、Crypt 在下）", prefix + plain_base))
    return out


def analyze_pair(plain: str, stored: str, prefix: str = DEFAULT_CHUNK_PREFIX):
    """不需要密码：判断「明文名 → 云端乱码名」这对样本能不能用 obfuscate 解释

    返回 (形状是否自洽, 报告行)
    """
    lines = []
    plain_base = plain.replace("\\", "/").strip("/").rsplit("/", 1)[-1]
    stored_base = stored.replace("\\", "/").strip("/").rsplit("/", 1)[-1]
    _cleaned, inserted = _split_inserted(stored_base)

    m = re.match(r"^(\d+)\.(.*)$", stored_base)
    if not m:
        lines.append("云端名不是「数字.」开头 → 不像 obfuscate 混淆名"
                     "（standard 模式会是一长串 base64 / base32）")
        return False, lines
    num, body = int(m.group(1)), m.group(2)

    if inserted:
        lines.append("云端名里有 %s —— 方括号原样保留、里面字母被旋转过，"
                     "这正是「分块前缀」被一起混淆的样子" % "、".join(inserted))

    best = None
    for label, cand in _pair_candidates(plain_base, prefix):
        s0 = sum(ord(c) for c in cand) % 256
        shape = _shape_check(cand, body)
        if shape is None:
            lines.append("· %s：字数 / 字符种类对不上" % label)
            continue
        ds, ls = shape
        uniform = len(ds) <= 1 and len(ls) <= 1
        lines.append("· %s：编号 %d，字符码之和 %% 256 = %d（%s），数字位移 %s、字母位移 %s%s"
                     % (label, num, s0,
                        "一致" if num == s0 else "差 %d" % ((s0 - num) % 256),
                        sorted(ds) or "—", sorted(ls) or "—",
                        "" if uniform else "　❌ 位移不统一"))
        if num == s0 and uniform and best is None:
            best = label

    if best:
        lines.insert(0, "✅ 形状自洽的那条：%s" % best)
        return True, lines

    lines.insert(0, "❌ 两种分层顺序都不自洽")
    lines.append("→ 编号对不上多半是：明文名抄错一个字符，或这对名字不是同一把钥匙/同一个文件")
    return False, lines


def verify_sample(cipher: "CryptCipher", plain: str, stored: str):
    """有密码时：两种分层顺序都算一遍，跟云端比。返回 (是否一致, 报告行)"""
    plain_base = plain.replace("\\", "/").strip("/").rsplit("/", 1)[-1]
    stored_base = stored.replace("\\", "/").strip("/").rsplit("/", 1)[-1]
    cfg = getattr(cipher, "chunk", None)
    prefix = cfg.prefix if cfg is not None else DEFAULT_CHUNK_PREFIX

    got_chunk = cipher.encrypt_dir_name(prefix + plain_base)
    got_flat = cipher.encrypt_name(plain_base)
    cands = [("分块文件夹（前缀+文件名，整体混淆）", got_chunk),
             ("不分块 / 只混淆文件名", got_flat)]

    lines = ["本工具算出来（两种分层顺序）："]
    hit = None
    for label, got in cands:
        same = got == stored_base
        lines.append("  %s %s：%s" % ("✅" if same else "·", label, got))
        if same and hit is None:
            hit = label
    lines.append("云端上看到的：%s" % stored_base)
    if hit:
        lines.insert(0, "✅ 对上的是「%s」——密码、盐值、模式、分层顺序全对" % hit)
        return True, lines

    lines.insert(0, "❌ 两种都对不上 → 密码 / 盐值 / 文件名加密模式，至少一项不对")

    # 逐字符找差异，帮忙定位是「钥匙错」还是「名字错」
    for label, got in cands:
        ga, gb = _obf_sig(got), _obf_sig(stored_base)
        if [x[0] for x in ga] != [x[0] for x in gb]:
            continue
        bad = [(i, x, y) for i, (x, y) in enumerate(zip(ga, gb)) if x != y]
        if not bad:
            continue
        lines.append("   %s：共 %d 个字符不同，前几个在第 %s 位"
                     % (label, len(bad), "、".join(str(i + 1) for i, _x, _y in bad[:6])))
        shifts = {((y[1] - x[1]) % (10 if x[0] == "d" else 52))
                  for _i, x, y in bad if x[0] != "o"}
        if len(shifts) == 1 and bad[0][1][0] != "o":
            lines.append("   差异是同一个位移（%d）→ 典型的「密码 / 盐值不对」" % shifts.pop())
        return False, lines
    return False, lines


class CryptCipher:
    def __init__(self, password: str, salt: str = "", mode: str = MODE_STANDARD,
                 encoding: str = "base64", dir_name_encrypt: bool = True,
                 suffix: str = ".bin", block_data_size: int = DEFAULT_BLOCK_DATA_SIZE,
                 chunk: OpenListChunk | None = None):
        self.password = password or ""
        self.salt = salt or ""
        self.mode = (mode or MODE_STANDARD).strip().lower()
        if self.mode.startswith("混淆"):
            self.mode = MODE_OBFUSCATE
        if self.mode.startswith("标准"):
            self.mode = MODE_STANDARD
        if self.mode not in (MODE_STANDARD, MODE_OFF, MODE_OBFUSCATE):
            raise ValueError("文件名加密模式只支持 standard / obfuscate / off")
        self.encoding = (encoding or "base64").strip().lower()
        if self.encoding.startswith("base32"):
            self.encoding = "base32"
        elif self.encoding.startswith("base64"):
            self.encoding = "base64"
        if self.encoding not in ("base64", "base32"):
            raise ValueError("文件名编码只支持 base64 / base32")
        self.dir_name_encrypt = bool(dir_name_encrypt)
        self.suffix = suffix if suffix else ".bin"
        if not self.suffix.startswith("."):
            self.suffix = "." + self.suffix
        self.block_data_size = int(block_data_size or DEFAULT_BLOCK_DATA_SIZE)
        if self.block_data_size <= 0:
            raise ValueError("内容块大小必须大于 0")
        self.chunk = chunk or OpenListChunk()

        key = self._derive_key()
        self.data_key = key[:32]
        self.name_key = key[32:64]
        self.name_tweak = key[64:80]
        self._aes = AES.new(self.name_key, AES.MODE_ECB)

    # ---------- 密钥 ----------
    def _derive_key(self) -> bytes:
        if self.password == "":
            return b"\x00" * 80
        salt_bytes = self.salt.encode("utf-8") if self.salt else DEFAULT_SALT
        return hashlib.scrypt(self.password.encode("utf-8"), salt=salt_bytes,
                              n=16384, r=8, p=1, dklen=80, maxmem=256 * 1024 * 1024)

    @property
    def fingerprint(self) -> str:
        return self.data_key[:4].hex() + self.name_key[:4].hex()

    # ---------- 名字：standard ----------
    def _encrypt_segment(self, segment: str) -> str:
        if segment == "":
            return ""
        raw = _eme_transform(self._aes, self.name_tweak,
                             _pkcs7_pad(segment.encode("utf-8")), encrypt=True)
        return self._encode(raw)

    def _decrypt_segment(self, segment: str) -> str:
        if segment == "":
            return ""
        raw = self._decode(segment)
        if len(raw) % AES_BLOCK:
            raise ValueError("密文长度不是 16 的整数倍")
        if len(raw) > 2048:
            raise ValueError("密文过长")
        return _pkcs7_unpad(_eme_transform(self._aes, self.name_tweak, raw, False)).decode("utf-8")

    def _encode(self, raw: bytes) -> str:
        if self.encoding == "base32":
            return base64.b32hexencode(raw).rstrip(b"=").decode("ascii").lower()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def _decode(self, text: str) -> bytes:
        if self.encoding == "base32":
            s = text.upper()
            s += "=" * ((8 - len(s) % 8) % 8)
            return base64.b32hexdecode(s)
        s = text + "=" * ((4 - len(text) % 4) % 4)
        return base64.urlsafe_b64decode(s)

    # ---------- 名字：obfuscate ----------
    def _obfuscate_segment(self, plaintext: str) -> str:
        if plaintext == "":
            return ""
        d = 0
        for ch in plaintext:
            d += ord(ch)
        d %= 256
        out = [str(d), "."]
        for b in self.name_key:
            d += b
        for ch in plaintext:
            cp = ord(ch)
            if ch == OBFUSCATE_QUOTE:
                out.append(OBFUSCATE_QUOTE * 2)
            elif "0" <= ch <= "9":
                thisdir = d % 9 + 1
                out.append(chr(ord("0") + (cp - ord("0") + thisdir) % 10))
            elif ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
                thisdir = d % 25 + 1
                pos = cp - ord("A")
                if pos >= 26:
                    pos -= 6
                pos = (pos + thisdir) % 52
                if pos >= 26:
                    pos += 6
                out.append(chr(ord("A") + pos))
            elif 0xA0 <= cp <= 0xFF:
                thisdir = d % 95 + 1
                out.append(chr(0xA0 + (cp - 0xA0 + thisdir) % 96))
            elif cp >= 0x100:
                thisdir = d % 127 + 1
                base = cp - cp % 256
                new_cp = base + (cp - base + thisdir) % 256
                if _valid_rune(new_cp):
                    out.append(chr(new_cp))
                else:
                    out.append(OBFUSCATE_QUOTE + ch)
            else:
                out.append(ch)
        return "".join(out)

    def _deobfuscate_segment(self, ciphertext: str) -> str:
        if ciphertext == "":
            return ""
        if "." not in ciphertext:
            raise ValueError("不是混淆名（缺少序号前缀）")
        num, after = ciphertext.split(".", 1)
        if num == OBFUSCATE_QUOTE:
            return after
        try:
            d = int(num)
        except ValueError:
            raise ValueError("不是混淆名（前缀不是数字）")
        for b in self.name_key:
            d += b
        out = []
        in_quote = False
        for ch in after:
            cp = ord(ch)
            if in_quote:
                out.append(ch)
                in_quote = False
            elif ch == OBFUSCATE_QUOTE:
                in_quote = True
            elif "0" <= ch <= "9":
                thisdir = d % 9 + 1
                v = cp - ord("0") - thisdir
                if v < 0:
                    v += 10
                out.append(chr(ord("0") + v))
            elif ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
                thisdir = d % 25 + 1
                pos = cp - ord("A")
                if pos >= 26:
                    pos -= 6
                pos -= thisdir
                if pos < 0:
                    pos += 52
                if pos >= 26:
                    pos += 6
                out.append(chr(ord("A") + pos))
            elif 0xA0 <= cp <= 0xFF:
                thisdir = d % 95 + 1
                v = cp - 0xA0 - thisdir
                if v < 0:
                    v += 96
                out.append(chr(0xA0 + v))
            elif cp >= 0x100:
                thisdir = d % 127 + 1
                base = cp - cp % 256
                v = base + (cp - base - thisdir)
                if v < base:
                    v += 256
                out.append(chr(v))
            else:
                out.append(ch)
        return "".join(out)

    def _enc_seg(self, seg: str) -> str:
        if self.mode == MODE_OBFUSCATE:
            return self._obfuscate_segment(seg)
        return self._encrypt_segment(seg)

    def _dec_seg(self, seg: str) -> str:
        if self.mode == MODE_OBFUSCATE:
            return self._deobfuscate_segment(seg)
        return self._decrypt_segment(seg)

    # ---------- 路径 ----------
    def _map_path(self, path: str, dir_mode: bool, encrypt: bool) -> str:
        segs = path.split("/")
        last = len(segs) - 1
        for i, seg in enumerate(segs):
            if not dir_mode and not self.dir_name_encrypt and i != last:
                continue
            segs[i] = self._enc_seg(seg) if encrypt else self._dec_seg(seg)
        return "/".join(segs)

    def encrypt_name(self, path: str) -> str:
        path = path.replace("\\", "/").strip("/")
        if self.mode == MODE_OFF:
            return path + self.suffix
        return self._map_path(path, False, True)

    def encrypt_dir_name(self, path: str) -> str:
        path = path.replace("\\", "/").strip("/")
        if self.mode == MODE_OFF or not self.dir_name_encrypt:
            return path
        return self._map_path(path, True, True)

    def decrypt_name(self, path: str, as_dir: bool = False) -> str:
        path = path.replace("\\", "/").strip("/")
        if self.mode == MODE_OFF:
            if not path.endswith(self.suffix):
                raise ValueError("不是加密文件（缺少后缀 %s）" % self.suffix)
            return path[: -len(self.suffix)]
        return self._map_path(path, as_dir, False)

    # ---------- 云盘上真正长什么样（分块先改名 → Crypt 再整体混淆）----------
    def store_folder_name(self, plain_base: str) -> str:
        """被分块的明文文件 → 云盘上那个「分块文件夹」的名字（整体混淆后）"""
        return self.encrypt_dir_name(self.chunk.folder_name(plain_base))

    def store_part_name(self, index: int) -> str:
        """第 index 个块在云盘上的名字（0.jpg4 → 211.7.zFw1 这种）"""
        return self.encrypt_name(self.chunk.part_name(index))

    def store_hash_name(self, hash_type: str, value: str) -> str:
        return self.encrypt_name(self.chunk.hash_name(hash_type, value))

    def store_plain_file_name(self, plain_base: str) -> str:
        """不分块的文件在云盘上的名字"""
        return self.encrypt_name(plain_base)

    def store_rel_dir(self, plain_rel_dir: str) -> str:
        """明文相对目录 → 云盘上的相对目录（逐段混淆）"""
        plain_rel_dir = (plain_rel_dir or "").replace("\\", "/").strip("/")
        return self.encrypt_dir_name(plain_rel_dir) if plain_rel_dir else ""

    # ---------- 内容 ----------
    def iter_encrypted(self, fin, nonce: bytes | None = None):
        """逐段产出密文（头 + 每块），不整体进内存"""
        nonce = os.urandom(FILE_NONCE_SIZE) if nonce is None else nonce
        if len(nonce) != FILE_NONCE_SIZE:
            raise ValueError("nonce 必须是 24 字节")
        yield MAGIC + nonce
        cur = nonce
        while True:
            chunk = _read_full(fin, self.block_data_size)
            if not chunk:
                break
            yield crypto_secretbox(chunk, cur, self.data_key)
            cur = _nonce_add(cur, 1)

    def encrypt_stream(self, fin, fout, nonce: bytes | None = None) -> int:
        total = 0
        for blob in self.iter_encrypted(fin, nonce):
            fout.write(blob)
            total += len(blob)
        return total

    def decrypt_stream(self, fin, fout) -> int:
        header = _read_full(fin, FILE_HEADER_SIZE)
        if len(header) < FILE_HEADER_SIZE:
            raise ValueError("文件太短，不是有效的 Crypt 加密文件（或分块没拼全）")
        if header[:FILE_MAGIC_SIZE] != MAGIC:
            raise ValueError("文件头魔数不匹配：不是 Crypt 密文（可能是别的格式/没拼块）")
        cur = header[FILE_MAGIC_SIZE:]
        total = 0
        while True:
            block = _read_full(fin, BLOCK_HEADER_SIZE + self.block_data_size)
            if not block:
                break
            if len(block) < BLOCK_HEADER_SIZE:
                raise ValueError("块头被截断")
            try:
                plain = crypto_secretbox_open(block, cur, self.data_key)
            except CryptoError:
                raise ValueError("解密失败：密码/盐值不对，或分块大小不是 %d" % self.block_data_size)
            fout.write(plain)
            total += len(plain)
            cur = _nonce_add(cur, 1)
        return total

    # ---------- 单文件 ----------
    def encrypt_file(self, src: str, dst: str) -> int:
        os.makedirs(os.path.dirname(os.path.abspath(dst)) or ".", exist_ok=True)
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            return self.encrypt_stream(fi, fo)

    def decrypt_file(self, src: str, dst: str) -> int:
        os.makedirs(os.path.dirname(os.path.abspath(dst)) or ".", exist_ok=True)
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            return self.decrypt_stream(fi, fo)

    # ---------- 写进「云盘」：先按分块改名，再整体混淆 ----------
    def write_store_file(self, src: str, dst_root: str, plain_rel: str, log=None):
        """把一个明文文件写成云盘上的样子（必要时做成「分块文件夹」）

        plain_rel 是明文相对路径；名字的混淆在内部做（先分块命名，再整体 Crypt 混淆）。
        返回生成出来的相对路径列表，第一个是主体：分块时是「以 / 结尾的文件夹名」
        """
        plain_rel = plain_rel.replace("\\", "/").strip("/")
        parent, base = plain_rel.rsplit("/", 1) if "/" in plain_rel else ("", plain_rel)
        enc_parent = self.store_rel_dir(parent)
        out_dir = os.path.join(dst_root, *enc_parent.split("/")) if enc_parent else dst_root
        os.makedirs(out_dir, exist_ok=True)
        pre = (enc_parent + "/") if enc_parent else ""

        plain_size = os.path.getsize(src)
        enc_size = encrypted_size(plain_size, self.block_data_size)
        cfg = self.chunk

        # —— 不分块：云盘上就是一个密文文件
        if not cfg.should_chunk(enc_size):
            name = self.store_plain_file_name(base)
            self.encrypt_file(src, os.path.join(out_dir, name))
            return [pre + name]

        # —— 分块：文件夹名 = 前缀 + 文件名，然后整个名字一起混淆；里面是混淆后的 0.jpg4 / 1.jpg4 …
        folder = self.store_folder_name(base)
        folder_abs = os.path.join(out_dir, folder)
        os.makedirs(folder_abs, exist_ok=True)
        rel_folder = pre + folder

        digests = {"md5": hashlib.md5(), "sha1": hashlib.sha1(),
                   "sha256": hashlib.sha256()} if cfg.store_hash else {}

        parts = []
        n_parts = 0
        handle = None
        written = 0

        def open_part():
            nonlocal handle, written, n_parts
            name = self.store_part_name(n_parts)
            handle = open(os.path.join(folder_abs, name), "wb")
            parts.append(rel_folder + "/" + name)
            written = 0
            n_parts += 1

        try:
            with open(src, "rb") as fi:
                for blob in self.iter_encrypted(fi):
                    for d in digests.values():
                        d.update(blob)
                    pos = 0
                    while pos < len(blob):
                        if handle is None:
                            open_part()
                        take = min(cfg.part_size - written, len(blob) - pos)
                        handle.write(blob[pos:pos + take])
                        pos += take
                        written += take
                        if written >= cfg.part_size:
                            handle.close()
                            handle = None
            if handle is None and n_parts == 0:      # 空文件也留一个 0 号块
                open_part()
        finally:
            if handle:
                handle.close()

        if digests:
            for ht, d in digests.items():
                name = self.store_hash_name(ht, d.hexdigest())
                with open(os.path.join(folder_abs, name), "wb") as f:
                    f.write(b"\x00")
                parts.append(rel_folder + "/" + name)

        if log:
            log("    分块：%s/ 里有 %d 个块，密文共 %d B%s"
                % (rel_folder, n_parts, enc_size,
                   "，另加 %d 个哈希文件" % len(digests) if digests else ""))
        return [rel_folder + "/"] + parts


def encrypted_size(plain_size: int, block_data_size: int = DEFAULT_BLOCK_DATA_SIZE) -> int:
    if plain_size <= 0:
        return FILE_HEADER_SIZE
    full, rest = divmod(plain_size, block_data_size)
    return FILE_HEADER_SIZE + full * (BLOCK_HEADER_SIZE + block_data_size) + (
        BLOCK_HEADER_SIZE + rest if rest else 0)


# ---------------------------------------------------------------- 批量
class ConcatReader:
    """把多个分块文件当成一个流来读"""

    def __init__(self, paths):
        self.paths = list(paths)
        self.i = 0
        self.fh = None

    def read(self, n=-1):
        while True:
            if self.fh is None:
                if self.i >= len(self.paths):
                    return b""
                self.fh = open(self.paths[self.i], "rb")
                self.i += 1
            data = self.fh.read(n if n and n > 0 else -1)
            if data:
                return data
            self.fh.close()
            self.fh = None

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None


def _collect_plain(src: str):
    """明文树 -> (要建的目录相对路径列表, [(相对路径, 绝对路径)])"""
    if os.path.isfile(src):
        return [], [(os.path.basename(src), src)]
    dirs, files = [], []
    for root, _ds, fs in os.walk(src):
        rel_root = os.path.relpath(root, src).replace("\\", "/")
        if rel_root == ".":
            rel_root = ""
        elif rel_root:
            dirs.append(rel_root)
        for name in fs:
            full = os.path.join(root, name)
            files.append(((rel_root + "/" + name) if rel_root else name, full))
    return dirs, files


def _collect_store(cipher: "CryptCipher", src: str):
    """云盘存储树 -> (普通目录明文相对路径列表, [('file', 明文相对, 绝对) |
    ('chunk', 明文相对, [块…])], 解不开的名字列表)

    云盘上的名字是「先分块命名、再整体混淆」的产物，所以要先解密名字，
    才认得出哪个是分块文件夹（前缀）、哪个是块文件（序号 + 自定义扩展名）。
    """
    cfg = cipher.chunk
    dirs, tasks, failed = [], [], []

    def dec(name, as_dir):
        try:
            return cipher.decrypt_name(name, as_dir=as_dir)
        except Exception:
            failed.append(name)
            return name

    def join(a, b):
        return (a + "/" + b) if a else b

    def walk(abs_dir, out_rel, enc_rel):
        for e in sorted(os.scandir(abs_dir), key=lambda x: x.name):
            if e.is_dir(follow_symlinks=False):
                dname = dec(e.name, True)
                if cfg.is_chunk_folder(dname):
                    parts = []
                    for sub in os.scandir(e.path):
                        if not sub.is_file():
                            continue
                        idx = cfg.part_index(dec(sub.name, False))
                        if idx is None:
                            continue
                        parts.append((idx, sub.path))
                    if parts:
                        parts.sort()
                        tasks.append(("chunk",
                                      join(out_rel, dname[len(cfg.prefix):]),
                                      [p for _i, p in parts]))
                        continue
                out = join(out_rel, dname)
                dirs.append((out, join(enc_rel, e.name)))
                walk(e.path, out, join(enc_rel, e.name))
            else:
                oname = dec(e.name, False)
                if cfg.enabled and oname.startswith("hash_"):
                    continue
                tasks.append(("file", join(out_rel, oname), e.path))

    walk(src, "", "")
    return dirs, tasks, failed


def process_tree(cipher: CryptCipher, src: str, dst: str, decrypt: bool = False,
                 log=print, progress=None):
    """明文树 -> 云盘存储树（加密 + 按 OpenList 分块落盘）；或反过来"""
    mapping = []
    src = os.path.abspath(src)
    dst = os.path.abspath(dst)
    cfg = cipher.chunk

    if decrypt:
        dirs, tasks, failed = _collect_store(cipher, src)
        for d, enc_d in dirs:
            os.makedirs(os.path.join(dst, *d.split("/")), exist_ok=True)
            mapping.append((d, enc_d, 0, "dir"))
        n_chunk = sum(1 for k, _r, _p in tasks if k == "chunk")
        log("扫到 %d 个条目，其中 %d 个是被分块的文件（按 0、1、2… 顺序拼回再解密）"
            % (len(tasks), n_chunk))
        if failed:
            log("注意：%d 个名字解不开（不是混淆名，或钥匙不对），按原样处理，例如 %s"
                % (len(failed), failed[0]))
    else:
        dirs, files = _collect_plain(src)
        for d in dirs:
            enc_d = cipher.store_rel_dir(d)      # 文件夹：逐级混淆，不套分块前缀
            os.makedirs(os.path.join(dst, *enc_d.split("/")), exist_ok=True)
            mapping.append((d, enc_d, 0, "dir"))
        tasks = [("file", rel, full) for rel, full in files]

    total = len(tasks)
    for idx, (kind, rel, payload) in enumerate(tasks, 1):
        try:
            if decrypt:
                out_rel = rel                       # 名字在扫描时已经解过
                out_path = os.path.join(dst, *out_rel.split("/"))
                os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
                if kind == "chunk":
                    reader = ConcatReader(payload)
                    try:
                        with open(out_path, "wb") as fo:
                            size = cipher.decrypt_stream(reader, fo)
                    finally:
                        reader.close()
                else:
                    size = cipher.decrypt_file(payload, out_path)
                mapping.append((out_rel, rel, size, "file"))
                log("[%d/%d] %s%s  ->  %s"
                    % (idx, total, rel,
                       "（%d 块）" % len(payload) if kind == "chunk" else "", out_rel))
            else:
                outs = cipher.write_store_file(payload, dst, rel, log=log)
                raw = outs[0]                      # 分块时以 / 结尾（内部标记，不是名字的一部分）
                shown = ("%s（文件夹，%d 个文件）" % (raw.rstrip("/"), len(outs) - 1)
                         if raw.endswith("/") else raw)
                mapping.append((rel, raw, os.path.getsize(payload), "file"))
                log("[%d/%d] %s  ->  %s" % (idx, total, rel, shown))
        except Exception as exc:
            log("[%d/%d] 失败 %s : %s" % (idx, total, rel, exc))
            mapping.append((rel, "", -1, "file"))
        if progress:
            progress(idx, total)
    return mapping


def mapping_csv_path(dst: str) -> str:
    """对照表放在输出目录**旁边**，免得跟着密文一起被传上云盘"""
    dst = os.path.abspath(dst).rstrip("\\/")
    parent = os.path.dirname(dst) or dst
    return os.path.join(parent, "%s_文件名对照表.csv" % os.path.basename(dst))


def write_mapping_csv(mapping, path: str):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["原文件名", "云盘上的名字（不含末尾 /）", "云盘上是", "原文件字节数"])
        for item in mapping:
            rel, out_rel, size = item[0], item[1], item[2]
            kind = item[3] if len(item) > 3 else "file"
            if kind == "dir":
                w.writerow([rel, out_rel, "文件夹", "—"])
            else:
                is_dir = out_rel.endswith("/")
                w.writerow([rel, out_rel.rstrip("/"), "文件夹" if is_dir else "文件", size])


# ---------------------------------------------------------------- 自检
def selftest() -> bool:
    ok = True
    print("=" * 66)
    print("自检 1：standard 文件名黄金向量（password=testpass salt=testsalt base32）")
    c = CryptCipher("testpass", "testsalt", MODE_STANDARD, "base32", True)
    for name, expect, is_dir in (("hello.txt", "9ph489uqiu6hppkcbp0g4328c4", False),
                                 ("photos", "ghd9crjufd2a4sartqaskk87rc", True)):
        got = c.encrypt_dir_name(name) if is_dir else c.encrypt_name(name)
        back = c.decrypt_name(got, as_dir=is_dir)
        good = got == expect and back == name
        ok &= good
        print("  [%s] %-9s -> %s  (期望 %s)  反向=%s"
              % ("OK " if good else "FAIL", name, got, expect, back))

    print("=" * 66)
    print("自检 2：obfuscate 混淆名向量（rclone v1.76.1 实测值）")
    c2 = CryptCipher("testpass", "testsalt", MODE_OBFUSCATE, "base64", True)
    vectors = [("hello.txt", "162.vszzC.HLH"),
               ("中文测试.mkv", "80.丿料浝诧.trC"),
               ("报告 2026 final.docx", "223.拇呬 6460 EHMzK.CNBW"),
               ("a_b-c(1).txt", "194.v_w-x(3).OSO")]
    for name, expect in vectors:
        got = c2.encrypt_name(name)
        back = c2.decrypt_name(got)
        good = got == expect and back == name
        ok &= good
        print("  [%s] %-20s -> %-22s 期望 %-22s 反向=%s"
              % ("OK " if good else "FAIL", name, got, expect, back))

    print("=" * 66)
    print("自检 3：内容加解密往返（0 / 跨块 / 整块边界）")
    import io
    blob = b""
    for size in (0, 1, 100, DEFAULT_BLOCK_DATA_SIZE - 1,
                 DEFAULT_BLOCK_DATA_SIZE, DEFAULT_BLOCK_DATA_SIZE + 1, 300000):
        payload = os.urandom(size)
        cc = CryptCipher("testpass", "testsalt", MODE_STANDARD, "base64", True)
        enc = io.BytesIO()
        cc.encrypt_stream(io.BytesIO(payload), enc)
        blob = enc.getvalue()
        dec = io.BytesIO()
        cc.decrypt_stream(io.BytesIO(blob), dec)
        good = dec.getvalue() == payload and len(blob) == encrypted_size(size)
        ok &= good
        print("  [%s] 明文 %7d B -> 密文 %7d B" % ("OK " if good else "FAIL", size, len(blob)))

    print("=" * 66)
    print("自检 4：OpenList 分块布局（100 B 一块 / 前缀 [openlist_chunk] / 扩展名 .jpg4）")
    import shutil
    import tempfile
    cfg = OpenListChunk(True, 100, "[openlist_chunk]", ".jpg4", False, True)
    cc = CryptCipher("testpass", "testsalt", MODE_OBFUSCATE, "base64", True,
                     ".bin", DEFAULT_BLOCK_DATA_SIZE, cfg)
    tmp = tempfile.mkdtemp(prefix="olchunk_")
    try:
        plain_root = os.path.join(tmp, "明文")
        os.makedirs(os.path.join(plain_root, "电影"))
        payload = os.urandom(250)
        with open(os.path.join(plain_root, "电影", "片段1.mp4"), "wb") as f:
            f.write(payload)
        store_root = os.path.join(tmp, "云盘")
        os.makedirs(store_root)
        quiet = (lambda *_a, **_k: None)
        process_tree(cc, plain_root, store_root, decrypt=False, log=quiet)

        enc_dir = cc.encrypt_dir_name("电影")
        folder_name = cc.store_folder_name("片段1.mp4")
        folder = os.path.join(store_root, enc_dir, folder_name)
        layout_ok = os.path.isdir(folder)
        ok &= layout_ok
        files = sorted(os.listdir(folder)) if layout_ok else []
        print("  [%s] 分块文件夹（前缀+文件名整体混淆）：%s"
              % ("OK " if layout_ok else "FAIL",
                 ("%s/%s" % (enc_dir, folder_name)) if layout_ok else "没生成"))

        sizes = ()
        if layout_ok:
            got = []
            for n in files:
                idx = cfg.part_index(cc.decrypt_name(n))
                if idx is not None:
                    got.append((idx, os.path.getsize(os.path.join(folder, n))))
            got.sort()
            sizes = tuple(s for _i, s in got)
        good = sizes == (100, 100, 98)
        ok &= good
        print("  [%s] 块（名字已混淆）%s 大小 %s（期望 100/100/98，密文共 %d B）"
              % ("OK " if good else "FAIL",
                 "%d 个" % len(files), sizes, encrypted_size(250)))

        plain_names = [cc.decrypt_name(n) for n in files]
        hok = any(x.startswith("hash_md5_") for x in plain_names) and \
              any(x.startswith("hash_sha256_") for x in plain_names)
        ok &= hok
        print("  [%s] 哈希文件：%d 个（约 %s…）"
              % ("OK " if hok else "FAIL", len([x for x in plain_names if x.startswith("hash_")]),
                 (files[3][:26] if len(files) > 3 else "-")))

        dir_store = cc.store_rel_dir("电影/花絮")
        dir_ok = ("[" not in dir_store) and dir_store.count("/") == 1 and \
                 cc.decrypt_name(dir_store, as_dir=True) == "电影/花絮"
        ok &= dir_ok
        print("  [%s] 文件夹只混淆名字、不套分块前缀：电影/花絮 -> %s"
              % ("OK " if dir_ok else "FAIL", dir_store))

        out_root = os.path.join(tmp, "解回来")
        process_tree(cc, store_root, out_root, decrypt=True, log=quiet)
        back_path = os.path.join(out_root, "电影", "片段1.mp4")
        back = b""
        if os.path.exists(back_path):
            with open(back_path, "rb") as f:
                back = f.read()
        good2 = back == payload
        ok &= good2
        print("  [%s] 分块拼回去再解密：%d B，和原文%s"
              % ("OK " if good2 else "FAIL", len(back), "完全一致" if good2 else "不一致"))

        cfg2 = OpenListChunk(True, 1024, "[openlist_chunk]", ".jpg4", True, False)
        cc2 = CryptCipher("testpass", "testsalt", MODE_OBFUSCATE, "base64", True,
                          ".bin", DEFAULT_BLOCK_DATA_SIZE, cfg2)
        store2 = os.path.join(tmp, "云盘2")
        os.makedirs(store2)
        process_tree(cc2, os.path.join(plain_root, "电影", "片段1.mp4"), store2,
                     decrypt=False, log=quiet)
        flat = [n for n in os.listdir(store2)]
        good3 = len(flat) == 1 and os.path.isfile(os.path.join(store2, flat[0]))
        ok &= good3
        print("  [%s] 仅对大文件分块 + 小文件：云盘上就是 1 个普通密文文件（%s）"
              % ("OK " if good3 else "FAIL", flat[0] if flat else "空"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("=" * 66)
    print("=" * 66)
    print("自检 5：完整链路（混淆 + 分块前缀，用演示密码跑一遍）")
    c5 = CryptCipher("demo-pass", "demo-salt", MODE_OBFUSCATE, "base64", True,
                     ".bin", DEFAULT_BLOCK_DATA_SIZE,
                     OpenListChunk(True, DEFAULT_PART_SIZE, DEFAULT_CHUNK_PREFIX, ".jpg4"))
    exp = "248.[MNCLJGQR_AFSLI]BCKM_TGBCM.KN2"
    got = c5.store_folder_name("demo_video.mp4")
    good = got == exp
    ok &= good
    print("  [%s] [openlist_chunk]demo_video.mp4" % ("OK " if good else "FAIL"))
    print("        本工具 -> %s" % got)
    print("        期望   -> %s" % exp)
    back = c5.decrypt_name(exp, as_dir=True)
    want = "[openlist_chunk]demo_video.mp4"
    good2 = back == want
    ok &= good2
    print("  [%s] 反向：%s -> %s" % ("OK " if good2 else "FAIL", exp[:3] + "…", back))
    part = c5.store_part_name(0)
    good3 = part == "211.7.vBs1"
    ok &= good3
    print("  [%s] 首块 0.jpg4 -> %s" % ("OK " if good3 else "FAIL", part))

    print("总体结果：", "全部通过 ✅" if ok else "存在失败 ❌")
    return ok


# ---------------------------------------------------------------- GUI
def run_gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    root = tk.Tk()
    root.title("OpenList 的 Crypt 和分块文件名还原工具 v4.2")
    root.geometry("1010x900")
    root.minsize(940, 780)
    gui_test = os.environ.get("CRYPT_RESTORE_GUI_TEST") == "1"

    state = {"cipher": None, "logq": queue.Queue(), "busy": False}
    pad = {"padx": 4, "pady": 3}

    saved = load_config()

    # ============ ① Crypt 参数 ============
    #  优先级：环境变量 > 上次保存的配置（勾了「记住」）
    v_pw = tk.StringVar(value=os.environ.get("CRYPT_RESTORE_PW")
                        or _cfg_unb64(saved.get("password_b64", "")))
    v_salt = tk.StringVar(value=os.environ.get("CRYPT_RESTORE_SALT")
                          or _cfg_unb64(saved.get("salt_b64", "")))
    v_mode = tk.StringVar(value=saved.get("mode") or "obfuscate 混淆")
    v_enc = tk.StringVar(value=saved.get("encoding") or "base64（OpenList 默认）")
    v_dir = tk.BooleanVar(value=bool(saved.get("dir_encrypt", True)))
    v_suffix = tk.StringVar(value=saved.get("suffix") or ".bin")
    v_showpw = tk.BooleanVar(value=False)
    v_remember = tk.BooleanVar(value=bool(saved.get("remember", True)))

    f1 = ttk.LabelFrame(root, text=" ① Crypt 参数（与 OpenList 那个 Crypt 挂载完全一致） ")
    f1.pack(fill="x", padx=10, pady=(10, 4))

    ttk.Label(f1, text="密码").grid(row=0, column=0, sticky="e", **pad)
    e_pw = ttk.Entry(f1, textvariable=v_pw, width=24, show="*")
    e_pw.grid(row=0, column=1, sticky="w", **pad)
    ttk.Label(f1, text="盐值").grid(row=0, column=2, sticky="e", **pad)
    ttk.Entry(f1, textvariable=v_salt, width=24).grid(row=0, column=3, sticky="w", **pad)

    def toggle_pw():
        e_pw.configure(show="" if v_showpw.get() else "*")
    ttk.Checkbutton(f1, text="显示", variable=v_showpw, command=toggle_pw).grid(
        row=0, column=4, sticky="w", **pad)

    ttk.Label(f1, text="文件名加密").grid(row=1, column=0, sticky="e", **pad)
    ttk.Combobox(f1, textvariable=v_mode, width=21, state="readonly",
                 values=["standard 标准", "obfuscate 混淆", "off 关闭"]).grid(
        row=1, column=1, sticky="w", **pad)
    ttk.Label(f1, text="文件名编码").grid(row=1, column=2, sticky="e", **pad)
    ttk.Combobox(f1, textvariable=v_enc, width=21, state="readonly",
                 values=["base64（OpenList 默认）", "base32（rclone 默认）"]).grid(
        row=1, column=3, sticky="w", **pad)
    ttk.Checkbutton(f1, text="文件夹名也加密", variable=v_dir).grid(
        row=1, column=4, sticky="w", **pad)

    ttk.Label(f1, text="加密后缀").grid(row=2, column=0, sticky="e", **pad)
    ttk.Entry(f1, textvariable=v_suffix, width=10).grid(row=2, column=1, sticky="w", **pad)
    ttk.Label(f1, text="只有「文件名加密 = off」才用得上；Crypt 本身没有内容分块参数",
              foreground="#666666").grid(row=2, column=2, columnspan=2, sticky="w", **pad)
    ttk.Checkbutton(f1, text="记住密码 / 盐值（下次自动填）", variable=v_remember).grid(
        row=2, column=4, columnspan=2, sticky="w", **pad)

    # ============ ② 分块（OpenList「分块」驱动）============
    v_chunk_on = tk.BooleanVar(value=bool(saved.get("chunk_on", True)))
    v_part_size = tk.StringVar(value=str(saved.get("part_size") or DEFAULT_PART_SIZE))
    v_prefix = tk.StringVar(value=saved.get("prefix") or DEFAULT_CHUNK_PREFIX)
    v_ext = tk.StringVar(value=saved.get("custom_ext") or ".jpg4")
    v_large_only = tk.BooleanVar(value=bool(saved.get("large_only", False)))
    v_hash = tk.BooleanVar(value=bool(saved.get("store_hash", False)))

    f2 = ttk.LabelFrame(
        root, text=" ② 分块（OpenList 的「分块」驱动：先按分块改名，Crypt 再把这些名字整体混淆） ")
    f2.pack(fill="x", padx=10, pady=4)

    ttk.Checkbutton(f2, text="启用分块", variable=v_chunk_on).grid(row=0, column=0, sticky="w", **pad)
    ttk.Label(f2, text="分块大小(字节)").grid(row=0, column=1, sticky="e", **pad)
    ttk.Entry(f2, textvariable=v_part_size, width=13).grid(row=0, column=2, sticky="w", **pad)
    ttk.Label(f2, text="分块前缀").grid(row=0, column=3, sticky="e", **pad)
    ttk.Entry(f2, textvariable=v_prefix, width=18).grid(row=0, column=4, sticky="w", **pad)

    ttk.Label(f2, text="自定义扩展名").grid(row=1, column=1, sticky="e", **pad)
    ttk.Entry(f2, textvariable=v_ext, width=13).grid(row=1, column=2, sticky="w", **pad)
    ttk.Checkbutton(f2, text="仅对大文件分块", variable=v_large_only).grid(
        row=1, column=3, sticky="w", **pad)
    ttk.Checkbutton(f2, text="写哈希文件 hash_md5_…", variable=v_hash).grid(
        row=1, column=4, sticky="w", **pad)

    ttk.Label(f2, text="云盘上： 90.[IJyHFCMN_wBOHE]zw…GJ7（这是个文件夹，名字不带 /）里面 ├ 211.7.zFw1"
                       "  └ 212.9.AGx2 …（名字的字母数字都被混淆；块数 = 密文 ÷ 分块大小，向上取整）",
              foreground="#0f766e").grid(row=2, column=0, columnspan=6, sticky="w", **pad)

    bar = ttk.Frame(root)
    bar.pack(fill="x", padx=10)
    v_state = tk.StringVar(value="参数未就绪")

    def build_cipher(silent=False):
        mode = {"standard 标准": MODE_STANDARD,
                "obfuscate 混淆": MODE_OBFUSCATE,
                "off 关闭": MODE_OFF}.get(v_mode.get(), MODE_STANDARD)
        enc = "base32" if v_enc.get().startswith("base32") else "base64"
        try:
            chunk = OpenListChunk(v_chunk_on.get(), parse_size(v_part_size.get()),
                                  v_prefix.get().strip() or DEFAULT_CHUNK_PREFIX,
                                  v_ext.get().strip(), v_large_only.get(), v_hash.get())
            c = CryptCipher(v_pw.get(), v_salt.get(), mode, enc, v_dir.get(),
                            v_suffix.get().strip() or ".bin", DEFAULT_BLOCK_DATA_SIZE, chunk)
        except Exception as exc:
            state["cipher"] = None
            v_state.set("参数错误：%s" % exc)
            if not silent:
                messagebox.showerror("参数错误", str(exc))
            return None
        state["cipher"] = c
        v_state.set("%s ｜ 指纹 data/name = %s ｜ %s"
                    % ({"standard 标准": "标准加密", "obfuscate 混淆": "混淆",
                        "off 关闭": "不加密名字"}[v_mode.get()],
                       c.fingerprint, c.chunk.describe()))
        return c

    def collect_config():
        return {
            "mode": v_mode.get(), "encoding": v_enc.get(),
            "dir_encrypt": bool(v_dir.get()), "suffix": v_suffix.get().strip() or ".bin",
            "chunk_on": bool(v_chunk_on.get()), "part_size": v_part_size.get(),
            "prefix": v_prefix.get().strip() or DEFAULT_CHUNK_PREFIX,
            "custom_ext": v_ext.get().strip(),
            "large_only": bool(v_large_only.get()), "store_hash": bool(v_hash.get()),
            "remember": bool(v_remember.get()),
            "default_ext": v_defext.get().strip(),
            "clear_after": bool(v_clear.get()),
            "password_b64": _cfg_b64(v_pw.get()) if v_remember.get() else "",
            "salt_b64": _cfg_b64(v_salt.get()) if v_remember.get() else "",
        }

    save_job = {"id": None}

    def do_save():
        save_job["id"] = None
        try:
            save_config(collect_config())
        except Exception:
            pass

    def schedule_save(*_a):
        if save_job["id"]:
            try:
                root.after_cancel(save_job["id"])
            except Exception:
                pass
        save_job["id"] = root.after(600, do_save)

    def on_close():
        do_save()
        root.destroy()

    def on_apply():
        build_cipher()
        do_save()
        v_state.set(v_state.get() + "　｜ 参数已记住")

    ttk.Button(bar, text="应用参数", command=on_apply).pack(side="left")
    ttk.Label(bar, textvariable=v_state, foreground="#0f766e").pack(side="left", padx=8)

    # ============ Notebook ============
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=False, padx=10, pady=6)

    tab1 = ttk.Frame(nb)
    nb.add(tab1, text=" ③ 文件名还原成乱码 ")
    ttk.Label(tab1, text="输入明文名（可带父目录，如  电影/流浪地球2.mkv）").pack(
        anchor="w", padx=8, pady=(8, 2))

    v_kind = tk.StringVar(value="file")          # file / dir —— 文件夹不套分块前缀
    krow = ttk.Frame(tab1)
    krow.pack(fill="x", padx=8, pady=(0, 4))
    ttk.Label(krow, text="这个名字是：").pack(side="left")
    ttk.Radiobutton(krow, text="文件（会做成 [前缀]+名字 的分块文件夹）", value="file",
                    variable=v_kind).pack(side="left")
    ttk.Radiobutton(krow, text="文件夹（只混淆名字，不套分块前缀）", value="dir",
                    variable=v_kind).pack(side="left", padx=10)

    v_defext = tk.StringVar(value=saved.get("default_ext", ".mp4"))
    v_clear = tk.BooleanVar(value=bool(saved.get("clear_after", True)))
    krow2 = ttk.Frame(tab1)
    krow2.pack(fill="x", padx=8, pady=(0, 4))
    ttk.Label(krow2, text="默认后缀名").pack(side="left")
    ttk.Entry(krow2, textvariable=v_defext, width=9).pack(side="left", padx=4)
    ttk.Label(krow2, text="名字没写扩展名时自动补（只输 fc2848093mp41 会自动补成 .mp4；留空 = 不补）",
              foreground="#666666").pack(side="left")
    ttk.Checkbutton(krow2, text="复制后清空输入", variable=v_clear).pack(side="left", padx=8)

    v_name = tk.StringVar()
    e_name = ttk.Entry(tab1, textvariable=v_name, font=("Consolas", 12))
    e_name.pack(fill="x", padx=8)

    box = ttk.Frame(tab1)
    box.pack(fill="x", padx=8, pady=8)
    ttk.Label(box, text="云盘上叫：").grid(row=0, column=0, sticky="ne")
    v_out = tk.Text(box, height=2, wrap="char", font=("Consolas", 11))
    v_out.grid(row=0, column=1, sticky="ew")
    box.columnconfigure(1, weight=1)
    ttk.Label(box, text="里面块名：").grid(row=1, column=0, sticky="ne", pady=(6, 0))
    lbl_chunks = ttk.Label(box, text="—", foreground="#666666", wraplength=790)
    lbl_chunks.grid(row=1, column=1, sticky="w", pady=(6, 0))
    ttk.Label(box, text="反向校验：").grid(row=2, column=0, sticky="ne", pady=(6, 0))
    lbl_back = ttk.Label(box, text="—", foreground="#666666", wraplength=790)
    lbl_back.grid(row=2, column=1, sticky="w", pady=(6, 0))

    def refresh_preview(*_):
        c = state["cipher"]
        typed = v_name.get().strip().replace("\\", "/").strip("/")
        is_dir = v_kind.get() == "dir"
        name, added = apply_default_ext(typed, v_defext.get(), is_dir)
        v_out.delete("1.0", "end")
        lbl_back.configure(text="—")
        lbl_chunks.configure(text="—")
        if not name:
            return
        if not c:
            v_out.insert("1.0", "（请先填好参数）")
            return
        tip = ("名字自动补了 %s；" % added) if added else ""
        try:
            parent = name.rsplit("/", 1)[0] if "/" in name else ""
            base = name.rsplit("/", 1)[-1]
            if v_kind.get() == "dir":
                # 文件夹：每一级都做混淆，绝不套分块前缀
                out = c.encrypt_dir_name(name)
                v_out.insert("1.0", out)
                back = c.decrypt_name(out, as_dir=True)
                lbl_back.configure(text=("✔ 与输入一致：" + back) if back == name
                                   else ("⚠ 不一致：" + back))
                lbl_chunks.configure(text=tip + "文件夹只混淆名字（每级都混淆），里面照常放子文件夹和文件")
                return
            enc_parent = c.store_rel_dir(parent)
            pre = (enc_parent + "/") if enc_parent else ""
            if c.chunk.enabled:
                cfg = c.chunk
                folder = c.store_folder_name(base)
                v_out.insert("1.0", pre + folder)      # 只是名字，末尾不带 /，可直接拿去建文件夹
                back = c.decrypt_name(folder, as_dir=True)
                if back.startswith(cfg.prefix):
                    back = back[len(cfg.prefix):]
                lbl_back.configure(text=("✔ 与输入一致：" + back) if back == base
                                   else ("⚠ 不一致：" + back))
                txt = tip + "%s、%s、%s …（它在云盘上是个文件夹，名字不带 /；每块最多 %s）" % (
                    c.store_part_name(0), c.store_part_name(1), c.store_part_name(2),
                    _human(cfg.part_size))
                if cfg.large_only:
                    txt += "；体积 ≤ %s 的文件不分块，云盘上就是一个文件" % _human(cfg.part_size)
                lbl_chunks.configure(text=txt)
            else:
                out = c.store_plain_file_name(base)
                v_out.insert("1.0", pre + out)
                back = c.decrypt_name(out)
                lbl_back.configure(text=("✔ 与输入一致：" + back) if back == base
                                   else ("⚠ 不一致：" + back))
                lbl_chunks.configure(text=tip + "（未启用分块：云盘上就是一个密文文件）")
        except Exception as exc:
            v_out.insert("1.0", "出错：%s" % exc)

    def copy_out():
        txt = v_out.get("1.0", "end").strip().rstrip("/")   # 末尾 / 只是提示，不是名字的一部分
        if not txt:
            return
        root.clipboard_clear()
        root.clipboard_append(txt)
        if v_clear.get():
            v_name.set("")                                  # 清空输入，直接输下一个
            v_state.set("已复制 ✅ 输入已清空，接着输下一个")
        else:
            v_out.tag_add("sel", "1.0", "end")               # 顺手全选，Ctrl+C 不用框选
            v_state.set("已复制 ✅（末尾不带 /）")
        e_name.focus_set()

    def open_batch_names():
        c = state["cipher"] or build_cipher()
        if not c:
            return
        win = tk.Toplevel(root)
        win.title("批量：一行一个明文名 → 乱码")
        win.geometry("920x560")

        v_kind2 = tk.StringVar(value="file")
        krow2 = ttk.Frame(win)
        krow2.pack(fill="x", padx=8, pady=(8, 0))
        ttk.Label(krow2, text="这些名字是：").pack(side="left")
        ttk.Radiobutton(krow2, text="文件（做成 [前缀]+名字 的分块文件夹）", value="file",
                        variable=v_kind2).pack(side="left")
        ttk.Radiobutton(krow2, text="文件夹（只混淆名字）", value="dir",
                        variable=v_kind2).pack(side="left", padx=10)

        ttk.Label(win, text="① 每行一个明文名（可带子目录，如 电影/花絮）").pack(
            anchor="w", padx=8, pady=(6, 2))
        txt_in = tk.Text(win, height=8, font=("Consolas", 10))
        txt_in.pack(fill="both", expand=True, padx=8)
        ttk.Label(win, text="② 结果（顺序对应，可直接复制去建/改名；末尾不带 /）").pack(
            anchor="w", padx=8, pady=(8, 2))
        txt_out = tk.Text(win, height=8, font=("Consolas", 10))
        txt_out.pack(fill="both", expand=True, padx=8)

        def do_convert():
            txt_out.delete("1.0", "end")
            cfg = c.chunk
            is_dir = v_kind2.get() == "dir"
            for line in txt_in.get("1.0", "end").splitlines():
                line = line.strip().replace("\\", "/").strip("/")
                if not line:
                    continue
                line, _added = apply_default_ext(line, v_defext.get(), is_dir)
                try:
                    if is_dir:
                        txt_out.insert("end", c.encrypt_dir_name(line) + "\n")
                        continue
                    parent = line.rsplit("/", 1)[0] if "/" in line else ""
                    base = line.rsplit("/", 1)[-1]
                    pre = c.store_rel_dir(parent)
                    pre = (pre + "/") if pre else ""
                    if cfg.enabled:
                        # 只输出名字，末尾不加 /（文件夹名里不能带斜杠）
                        txt_out.insert("end", pre + c.store_folder_name(base) + "\n")
                    else:
                        txt_out.insert("end", pre + c.store_plain_file_name(base) + "\n")
                except Exception as exc:
                    txt_out.insert("end", "!! 失败 %s : %s\n" % (line, exc))

        def do_copy():
            data = txt_out.get("1.0", "end").strip()
            if not data:
                return
            root.clipboard_clear()
            root.clipboard_append(data)
            n = len(data.splitlines())
            if v_clear.get():
                txt_in.delete("1.0", "end")
                txt_out.delete("1.0", "end")
                txt_in.focus_set()
                v_state.set("已复制 %d 行 ✅ 已清空，可以粘下一批" % n)
            else:
                v_state.set("已复制 %d 行 ✅" % n)

        bb = ttk.Frame(win)
        bb.pack(fill="x", padx=8, pady=8)
        ttk.Button(bb, text="转换 ▼", command=do_convert).pack(side="left")
        ttk.Button(bb, text="复制结果", command=do_copy).pack(side="left", padx=6)
        txt_in.focus_set()

    act = ttk.Frame(tab1)
    act.pack(fill="x", padx=8, pady=(0, 10))
    ttk.Button(act, text="复制结果", command=copy_out).pack(side="left")
    ttk.Button(act, text="批量（每行一个）…", command=open_batch_names).pack(side="left", padx=6)
    ttk.Button(act, text="清空", command=lambda: v_name.set("")).pack(side="left")

    v_name.trace_add("write", refresh_preview)
    v_kind.trace_add("write", refresh_preview)
    for var in (v_pw, v_salt, v_mode, v_enc, v_suffix, v_part_size, v_prefix, v_ext):
        var.trace_add("write", lambda *_: (build_cipher(silent=True), refresh_preview()))
    for var in (v_dir, v_chunk_on, v_large_only, v_hash):
        var.trace_add("write", lambda *_: (build_cipher(silent=True), refresh_preview()))
    for var in (v_pw, v_salt, v_remember, v_mode, v_enc, v_suffix, v_dir,
                v_chunk_on, v_part_size, v_prefix, v_ext, v_large_only, v_hash,
                v_defext, v_clear):
        var.trace_add("write", schedule_save)
    v_defext.trace_add("write", refresh_preview)
    v_clear.trace_add("write", refresh_preview)
    root.protocol("WM_DELETE_WINDOW", on_close)

    # ---- Tab2 批量加密 ----
    tab2 = ttk.Frame(nb)
    nb.add(tab2, text=" ④ 整批还原成乱码 ")
    v_src, v_dst = tk.StringVar(), tk.StringVar()
    v_csv = tk.BooleanVar(value=True)

    ttk.Label(tab2, text="源（明文文件或文件夹）").pack(anchor="w", padx=8, pady=(8, 2))
    r1 = ttk.Frame(tab2)
    r1.pack(fill="x", padx=8)
    ttk.Entry(r1, textvariable=v_src).pack(side="left", fill="x", expand=True)
    ttk.Button(r1, text="选文件夹", command=lambda: v_src.set(
        filedialog.askdirectory(title="选择明文文件夹") or v_src.get())).pack(side="left", padx=4)
    ttk.Button(r1, text="选文件", command=lambda: v_src.set(
        filedialog.askopenfilename(title="选择明文文件") or v_src.get())).pack(side="left")

    ttk.Label(tab2, text="输出目录（生成云盘上的样子，不动源文件）").pack(anchor="w", padx=8, pady=(8, 2))
    r2 = ttk.Frame(tab2)
    r2.pack(fill="x", padx=8)
    ttk.Entry(r2, textvariable=v_dst).pack(side="left", fill="x", expand=True)
    ttk.Button(r2, text="选择", command=lambda: v_dst.set(
        filedialog.askdirectory(title="选择输出目录") or v_dst.get())).pack(side="left", padx=4)

    r3 = ttk.Frame(tab2)
    r3.pack(fill="x", padx=8, pady=6)
    ttk.Checkbutton(r3, text="导出「原名→乱码名」对照表 CSV", variable=v_csv).pack(side="left")
    pb = ttk.Progressbar(r3, mode="determinate")
    pb.pack(side="left", fill="x", expand=True, padx=8)
    v_prog = tk.StringVar(value="0 / 0")
    ttk.Label(r3, textvariable=v_prog).pack(side="left")

    # ---- Tab3 反向解密 ----
    tab3 = ttk.Frame(nb)
    nb.add(tab3, text=" ⑤ 反向：乱码还原成明文（自检用） ")
    v_src2, v_dst2 = tk.StringVar(), tk.StringVar()
    ttk.Label(tab3, text="源（云盘上那堆乱码文件/文件夹，分块会自动拼）").pack(
        anchor="w", padx=8, pady=(8, 2))
    r4 = ttk.Frame(tab3)
    r4.pack(fill="x", padx=8)
    ttk.Entry(r4, textvariable=v_src2).pack(side="left", fill="x", expand=True)
    ttk.Button(r4, text="选择", command=lambda: v_src2.set(
        filedialog.askdirectory(title="选择密文文件夹") or v_src2.get())).pack(side="left", padx=4)
    ttk.Label(tab3, text="输出目录").pack(anchor="w", padx=8, pady=(8, 2))
    r5 = ttk.Frame(tab3)
    r5.pack(fill="x", padx=8)
    ttk.Entry(r5, textvariable=v_dst2).pack(side="left", fill="x", expand=True)
    ttk.Button(r5, text="选择", command=lambda: v_dst2.set(
        filedialog.askdirectory(title="选择输出目录") or v_dst2.get())).pack(side="left", padx=4)

    # ---- 日志 ----
    logf = ttk.LabelFrame(root, text=" 运行日志 ")
    logf.pack(fill="both", expand=True, padx=10, pady=6)
    logtxt = tk.Text(logf, height=10, wrap="none", font=("Consolas", 9))
    logtxt.pack(side="left", fill="both", expand=True)
    sb = ttk.Scrollbar(logf, command=logtxt.yview)
    sb.pack(side="right", fill="y")
    logtxt.configure(yscrollcommand=sb.set)

    def log(msg):
        state["logq"].put(msg)

    def run_batch(decrypt=False):
        if state["busy"]:
            messagebox.showinfo("请稍候", "还在处理上一批")
            return
        c = state["cipher"] or build_cipher()
        if not c:
            return
        src = (v_src2.get() if decrypt else v_src.get()).strip()
        dst = (v_dst2.get() if decrypt else v_dst.get()).strip()
        if not src or not os.path.exists(src):
            messagebox.showerror("路径不对", "源路径不存在")
            return
        if not dst:
            messagebox.showerror("路径不对", "请先选输出目录")
            return
        state["busy"] = True
        pb["value"] = 0
        v_prog.set("0 / 0")
        log("=" * 60)
        log("%s：%s" % ("开始【解密】" if decrypt else "开始【加密】", src))
        log("参数：%s ｜ 指纹 %s ｜ %s" % (c.mode, c.fingerprint, c.chunk.describe()))

        def progress(i, total):
            state["logq"].put(("__progress__", i, total))

        def worker():
            try:
                mapping = process_tree(c, src, dst, decrypt=decrypt, log=log, progress=progress)
                done = sum(1 for m in mapping if m[3] == "dir" or m[2] >= 0)
                n_dir = sum(1 for m in mapping if m[3] == "dir")
                log("完成：成功 %d / 共 %d（其中文件夹 %d）"
                    % (done, len(mapping), n_dir))
                if v_csv.get():
                    p = mapping_csv_path(dst)
                    write_mapping_csv(mapping, p)
                    log("对照表：" + p)
            except Exception:
                log(traceback.format_exc())
            finally:
                state["logq"].put("__done__")

        threading.Thread(target=worker, daemon=True).start()

    def pump():
        try:
            while True:
                msg = state["logq"].get_nowait()
                if isinstance(msg, tuple) and msg and msg[0] == "__progress__":
                    pb["maximum"] = msg[2]
                    pb["value"] = msg[1]
                    v_prog.set("%d / %d" % (msg[1], msg[2]))
                elif msg == "__done__":
                    state["busy"] = False
                else:
                    logtxt.insert("end", msg + "\n")
                    logtxt.see("end")
        except queue.Empty:
            pass
        root.after(120, pump)

    rr = ttk.Frame(tab2)
    rr.pack(fill="x", padx=8, pady=8)
    ttk.Button(rr, text="开始批量加密 ▶", command=lambda: run_batch(False)).pack(side="left")
    ttk.Button(tab3, text="开始批量解密 ▶", command=lambda: run_batch(True)).pack(
        anchor="w", padx=8, pady=8)

    # ---- Tab4 样本对照 ----
    tab4 = ttk.Frame(nb)
    nb.add(tab4, text=" ⑥ 样本对照（一对样本验参数） ")
    v_plain, v_store = tk.StringVar(), tk.StringVar()
    ttk.Label(tab4, text="① 明文文件名").pack(anchor="w", padx=8, pady=(8, 2))
    ttk.Entry(tab4, textvariable=v_plain, font=("Consolas", 11)).pack(fill="x", padx=8)
    ttk.Label(tab4, text="② 云盘上看到的乱码名（整段照抄，包括方括号那一截）").pack(
        anchor="w", padx=8, pady=(8, 2))
    ttk.Entry(tab4, textvariable=v_store, font=("Consolas", 11)).pack(fill="x", padx=8)
    out4 = tk.Text(tab4, height=9, wrap="char", font=("Consolas", 10))
    out4.pack(fill="both", expand=True, padx=8, pady=(8, 4))

    def do_verify():
        out4.delete("1.0", "end")
        p, s = v_plain.get().strip(), v_store.get().strip()
        if not p or not s:
            out4.insert("1.0", "两个都填上再验")
            return
        ok, lines = analyze_pair(p, s)
        out4.insert("end", "— 形状反查（不需要密码）—\n")
        for line in lines:
            out4.insert("end", "  " + line + "\n")
        c = state["cipher"] or build_cipher()
        if c and (v_pw.get() or v_salt.get()):
            ok2, lines2 = verify_sample(c, p, s)
            out4.insert("end", "\n— 用当前密码算 —\n")
            for line in lines2:
                out4.insert("end", "  " + line + "\n")
            ok = ok2
        out4.insert("end", "\n结论：" + ("对得上 ✅" if ok else "对不上 ❌"))

    ttk.Button(tab4, text="校验 ▶", command=do_verify).pack(anchor="w", padx=8, pady=(0, 8))

    foot = ttk.Frame(root)
    foot.pack(fill="x", padx=10, pady=(0, 8))
    ttk.Button(foot, text="运行自检", command=lambda: threading.Thread(
        target=lambda: [log(x) for x in _selftest_lines()], daemon=True).start()).pack(side="left")
    ttk.Label(foot, text="密码/盐值默认记在本机（可取消勾选）；只存这一个配置文件",
              foreground="#666666").pack(side="left", padx=10)

    pump()
    build_cipher(silent=True)
    _prefill = os.environ.get("CRYPT_RESTORE_SAMPLE")   # 仅供截图/演示时预填一个名字
    if _prefill:
        v_name.set(_prefill)
    e_name.focus_set()
    if gui_test:            # 冒烟测试：自动走一遍「默认补后缀 → 复制 → 清空 → 存配置 → 关窗」
        def _smoke():
            try:
                print("配置文件位置：", CONFIG_PATH)
                print("启动时密码已回填：", v_pw.get() or "（空）")
                v_name.set("fc2848093mp41")
                root.update()
                got = v_out.get("1.0", "end").strip().rstrip("/")
                print("输入 fc2848093mp41 → 云盘名：", got)
                print("期望：90.[IJyHFCMN_wBOHE]zw5171326GJ74.GJ7")
                print("一致：", got == "90.[IJyHFCMN_wBOHE]zw5171326GJ74.GJ7")
                copy_out()
                print("复制后输入框：", repr(v_name.get()))
                print("剪贴板：", root.clipboard_get())
                v_kind.set("dir")
                v_name.set("电影/花絮")
                root.update()
                print("文件夹 电影/花絮 →", v_out.get("1.0", "end").strip())
                v_kind.set("file")
                v_name.set("fc2848093mp41.mp4")
                root.update()
            except Exception as exc:
                print("冒烟出错：", exc)
            on_close()
        root.after(600, _smoke)
    root.mainloop()
    if gui_test:
        print("GUI 构建与渲染正常，无异常")


def _selftest_lines():
    import io
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        selftest()
    finally:
        sys.stdout = old
    return buf.getvalue().rstrip().splitlines()


# ---------------------------------------------------------------- CLI
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv

    # 打包成无控制台的 exe 时 stdout 是空的；想留证据就设 CRYPT_RESTORE_LOG=<文件>
    _log = os.environ.get("CRYPT_RESTORE_LOG")
    if _log:
        try:
            _f = open(_log, "w", encoding="utf-8", buffering=1)
            sys.stdout = sys.stderr = _f
        except Exception:
            pass

    if not argv:
        run_gui()
        return 0

    p = argparse.ArgumentParser(
        prog="openlist-crypt-chunk-name",
        description="OpenList 的 Crypt 和分块文件名还原工具 v4.2（Crypt 驱动 + 分块 Chunk 驱动）")
    sub = p.add_subparsers(dest="cmd")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-p", "--password", default="", help="Crypt 密码")
    common.add_argument("-s", "--salt", default="", help="Crypt 盐值（rclone 的 password2）")
    common.add_argument("--mode", default=None,
                        choices=["standard", "obfuscate", "off"])
    common.add_argument("--encoding", default="base64", choices=["base64", "base32"])
    common.add_argument("--no-dir-encrypt", action="store_true")
    common.add_argument("--suffix", default=".bin")
    common.add_argument("--block", type=int, default=DEFAULT_BLOCK_DATA_SIZE,
                        help="Crypt 内容块字节，固定 65536，别改")
    common.add_argument("--part-size", default=None,
                        help="OpenList 分块大小（字节），默认 209715200；写 0 = 不分块")
    common.add_argument("--chunk-prefix", default=None)
    common.add_argument("--custom-ext", default=None, help="分块文件后缀，如 .jpg4")
    common.add_argument("--large-only", action="store_true",
                        help="与 OpenList 的『仅对大文件分块』一致")
    common.add_argument("--store-hash", action="store_true",
                        help="同时写 hash_md5_… / hash_sha1_… 小文件")

    sp = sub.add_parser("name", parents=[common], help="文件名 / 文件夹名 -> 乱码名")
    sp.add_argument("filename", nargs="+")
    sp.add_argument("--dir", action="store_true",
                    help="当成文件夹名：只做名字混淆，不套分块前缀")
    sp = sub.add_parser("dename", parents=[common], help="乱码名 -> 明文（校验）")
    sp.add_argument("filename", nargs="+")
    sp = sub.add_parser("encrypt", parents=[common], help="批量加密")
    sp.add_argument("src")
    sp.add_argument("dst")
    sp = sub.add_parser("decrypt", parents=[common], help="批量解密（分块会自动拼）")
    sp.add_argument("src")
    sp.add_argument("dst")
    sp = sub.add_parser("verify", parents=[common],
                        help="校验一对样本：明文名 + 云盘上看到的乱码名")
    sp.add_argument("plain")
    sp.add_argument("stored")
    sub.add_parser("selftest")
    sub.add_parser("gui")

    args = p.parse_args(argv)
    if args.cmd in (None, "gui"):
        run_gui()
        return 0
    if args.cmd == "selftest":
        return 0 if selftest() else 1

    # 命令行没写的参数，从环境变量 / 记住的配置里取（优先级 命令行 > 环境变量 > 配置）
    saved = load_config()
    if not args.password:
        args.password = (os.environ.get("CRYPT_RESTORE_PW")
                         or _cfg_unb64(saved.get("password_b64", "")))
    if not args.salt:
        args.salt = (os.environ.get("CRYPT_RESTORE_SALT")
                     or _cfg_unb64(saved.get("salt_b64", "")))
    if not args.mode:
        _m = (saved.get("mode") or "").split(" ")[0].strip()
        args.mode = _m if _m in ("standard", "obfuscate", "off") else "standard"
    if args.part_size is None:
        args.part_size = str(saved.get("part_size") or DEFAULT_PART_SIZE)
    if args.chunk_prefix is None:
        args.chunk_prefix = saved.get("prefix") or DEFAULT_CHUNK_PREFIX
    if args.custom_ext is None:
        args.custom_ext = saved.get("custom_ext") or ""

    psize = parse_size(args.part_size) if str(args.part_size).strip() not in ("", "0") else 0
    chunk = OpenListChunk(bool(psize), psize, args.chunk_prefix, args.custom_ext,
                          args.large_only, args.store_hash)
    c = CryptCipher(args.password, args.salt, args.mode, args.encoding,
                    not args.no_dir_encrypt, args.suffix, args.block, chunk)

    if args.cmd == "verify":
        op_ok, report = analyze_pair(args.plain, args.stored)
        print("— 形状反查（不需要密码）—")
        for line in report:
            print("  " + line)
        if args.password or args.salt:
            ck, report2 = verify_sample(c, args.plain, args.stored)
            print("— 用当前密码算 —")
            for line in report2:
                print("  " + line)
            op_ok = ck
        print("结论：", "对得上 ✅" if op_ok else "对不上 ❌")
        return 0 if op_ok else 3

    if args.cmd == "name":
        for n in args.filename:
            n = n.replace("\\", "/").strip("/")
            print("明文　　　：%s" % n)
            if getattr(args, "dir", False):          # 当成文件夹名：只混淆，不套分块前缀
                print("云盘文件夹名：%s   （文件夹，名字里没有 /）" % c.encrypt_dir_name(n))
                continue
            parent = n.rsplit("/", 1)[0] if "/" in n else ""
            base = n.rsplit("/", 1)[-1]
            pre = c.store_rel_dir(parent)
            pre = (pre + "/") if pre else ""
            if chunk.enabled:
                print("云盘文件夹名：%s%s   （文件→会做成这个分块文件夹，名字里没有 /）"
                      % (pre, c.store_folder_name(base)))
                print("  里面块名：%s、%s、%s …" % (c.store_part_name(0),
                                                 c.store_part_name(1),
                                                 c.store_part_name(2)))
                if chunk.large_only:
                    print("（仅对大文件分块：≤ %s 的文件在云盘上是一个普通密文文件：%s%s）"
                          % (_human(chunk.part_size), pre, c.store_plain_file_name(base)))
            else:
                print("云盘文件名：%s%s" % (pre, c.store_plain_file_name(base)))
    elif args.cmd == "dename":
        for n in args.filename:
            nb = n.replace("\\", "/").strip("/")
            dec = c.decrypt_name(nb, as_dir=True)
            if chunk.enabled and dec.startswith(chunk.prefix):
                print(dec[len(chunk.prefix):] + "    ← 分块文件夹（里面的块已按名字认过）")
            else:
                print(dec)
    elif args.cmd in ("encrypt", "decrypt"):
        mapping = process_tree(c, args.src, args.dst, decrypt=(args.cmd == "decrypt"))
        write_mapping_csv(mapping, mapping_csv_path(args.dst))
        bad = [m for m in mapping if m[3] == "file" and m[2] < 0]
        print("完成：%d 项（文件夹 %d），失败 %d 项"
              % (len(mapping), sum(1 for m in mapping if m[3] == "dir"), len(bad)))
        return 0 if not bad else 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_firmware_gaps.py —— 验证已补齐的 2010-01-06 四机型 64 GB 升级固件缺口。

背景：
  - Nikon 没有公布各机型 1.00 出厂固件（不在下载中心/历史升级页），因此无法作为
    before 样本归档；本仓库能拿到的最早公开版本是各机型 1.01/2.01 升级包。
  - 2010-01-06 的 64 GB（FAT32）支持更新为：
      D700 v1.02 / D3 v2.02 / D3X v1.01 / D300S v1.01
    此前仓库只有 D700 的 2010 前后直接样本；D3 v2.02、D3X v1.01、D300S v1.01
    已从用户提供的官方升级包中补齐到 firmware/ 并纳入本脚本校验。

校验项：
  A. 新增样本文件大小 / SHA-256 / 版本串；
  B. 2010 年 B 固件含修复特征（b750a6c03f60c36d0105c58d3f750004）且不含旧漏洞
     36 字节特征；
  C. 2010 年 B 固件的 Func A（0x84A B）与 Func B（0x96E B）字节级等同于各自
     2013 终态样本（D3 v2.02≡v2.03、D3X v1.01≡v1.02、D300S v1.01≡v1.02）；
  D. A 固件（0x80002 B）不含 FAT 特征字节（无 36 B 漏洞 / 无 16 B 修复）；
  E. D300S 加密容器解包后的 2 个模块 CRC-16/CCITT-FALSE 通过。

用法：
    python3 verify_firmware_gaps.py
退出码 0 = 全部通过。
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FW = ROOT / "firmware"
OLD36 = bytes.fromhex(
    "c48d0001c40d00028b18a6288b89ac198b91b0513ff1c36dc1f1010b8219b45bc58d0004"
)
FIX16 = bytes.fromhex("b750a6c03f60c36d0105c58d3f750004")
FA_SIZE = 0x84A
FB_SIZE = 0x96E

EXPECT = {
    "AD3_0202.bin": "76527ae49a040f1b5c9ab4c81b31deb920952f1e63dd90cb0267461aaac89f3b",
    "BD3_0202.bin": "09115ec28c2297735c0e20061d79161601f12ea8b5b687a0c2e2e8d9465fb917",
    "BD3X0101.bin": "a1cec0ec7e97e0237cbcf5e62a46ef173025433c58e162e23c7701ed40efdf12",
    "D300S101.bin": "7ae807b9b77e68db946eda2128dc50d153b8203c332e25263e7451d1cf57d093",
    "a810_010101.bin": "70740f534d59668b3d757e511a58901241318286cd105e4455333354769a169f",
    "b810101b.bin": "e0ebb73fe066f68f29473d8aeb1f407c2f51bbaad558fdae5e0f11634e3877c2",
}

PASS = []


def check(name, cond, detail=""):
    print("%s  %-68s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""))
    if not cond:
        raise AssertionError("%s: %s" % (name, detail))
    PASS.append(name)


def crc16(data):
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def func_offsets(d):
    hits = []
    i = 0
    while True:
        j = d.find(FIX16, i)
        if j < 0:
            break
        hits.append(j)
        i = j + 1
    assert len(hits) == 2, "FIX16 count=%d" % len(hits)
    return hits[0] - 0x14, hits[1] - 0x14


def main():
    # A. 文件存在 / 大小 / SHA-256
    for name, sha in EXPECT.items():
        p = FW / name
        check("A 存在 " + name, p.is_file())
        d = p.read_bytes()
        check("A SHA-256 " + name, hashlib.sha256(d).hexdigest() == sha)
    check("A 大小 AD3_0202/BD3_0202/BD3X0101/D300S101",
          (FW / "AD3_0202.bin").stat().st_size == 0x80002
          and (FW / "BD3_0202.bin").stat().st_size == 0x700000
          and (FW / "BD3X0101.bin").stat().st_size == 0x700000
          and (FW / "D300S101.bin").stat().st_size == 0x780082)
    for name, ver in (("BD3_0202.bin", b"Ver.2.02f D3   2009/12/25"),
                      ("BD3X0101.bin", b"Ver.1.01c D3X  2009/11/25"),
                      ("b810101b.bin", b"Ver.1.01b D300S 2009/11/25")):
        check("A 版本串 " + name, ver in (FW / name).read_bytes(), ver.decode())

    # B. 2010 B 固件修复特征
    for name in ("BD3_0202.bin", "BD3X0101.bin", "b810101b.bin",
                 "BD3_0203.bin", "BD3X0102.bin", "b810_102_.bin"):
        d = (FW / name).read_bytes()
        check("B %s 含修复特征 x2 且无旧漏洞特征" % name,
              d.count(FIX16) == 2 and d.count(OLD36) == 0,
              "fix=%d old=%d" % (d.count(FIX16), d.count(OLD36)))

    # C. 2010 vs 2013 终态 Func A/B 字节级一致
    for old, new, tag in (
        ("BD3_0202.bin", "BD3_0203.bin", "D3 v2.02≡v2.03"),
        ("BD3X0101.bin", "BD3X0102.bin", "D3X v1.01≡v1.02"),
        ("b810101b.bin", "b810_102_.bin", "D300S v1.01≡v1.02"),
    ):
        a = (FW / old).read_bytes()
        b = (FW / new).read_bytes()
        oa, ob = func_offsets(a)
        na, nb = func_offsets(b)
        fa_old = a[oa:oa + FA_SIZE]
        fa_new = b[na:na + FA_SIZE]
        fb_old = a[ob:ob + FB_SIZE]
        fb_new = b[nb:nb + FB_SIZE]
        check("C %s Func A 0x84A=%d B 完全一致" % (tag, FA_SIZE), fa_old == fa_new)
        check("C %s Func B 0x96E=%d B 完全一致" % (tag, FB_SIZE), fb_old == fb_new)
        print("       %s: FuncA foff %#x/%#x, FuncB foff %#x/%#x"
              % (tag, oa, na, ob, nb))

    # D. A 固件无 FAT 特征
    for name in ("AD3_0202.bin", "a810_010101.bin", "AD3_0201.bin", "AD3_0203.bin",
                 "AD3X0101.bin", "a810_010200.bin"):
        d = (FW / name).read_bytes()
        check("D %s 无 FAT 漏洞/修复特征" % name,
              d.count(OLD36) == 0 and d.count(FIX16) == 0)

    # E. D300S101 容器包 CRC（原始容器 + 解包模块）
    raw = (FW / "D300S101.bin").read_bytes()
    for name, size in (("a810_010101.bin", 0x80002), ("b810101b.bin", 0x700000)):
        d = (FW / name).read_bytes()
        check("E %s 大小/CRC-16" % name,
              len(d) == size and struct.unpack(">H", d[-2:])[0] == crc16(d[:-2]))
    check("E D300S101 容器大小 0x780082", len(raw) == 0x780082)

    print("\nPASS：固件归档缺口校验全部成立（%d 项）" % len(PASS))
    print("说明：1.00 出厂固件从未由 Nikon 公布，无法归档；2010-01-06 升级的前后版本链已闭合。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

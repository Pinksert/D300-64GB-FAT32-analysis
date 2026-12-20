#!/usr/bin/env python3
"""Minimal D300 v1.11 64GB+ FAT32 fix:
  1) Func A (FAT16, 0x001B0712) & Func B (FAT32, 0x001B0F4A):
     Use ceil(total_fat_entries / eps) instead of padded BPB_FATSz for reverse free-cluster scan.
  2) Free-space 16-byte counter (0x00153C94 -> g_free_16b @ 0x9F5905CC):
     Clamp 64-bit product (cluster_bytes >> 4) * free_clusters to 0x3FFFFFFF (16 GiB - 16 B)
     so signed int32 comparisons at 0x0015E1BC/E4AA/EA22/EF48/1A91C0/1A995A never treat
     >32 GiB cards as negative ("FULL").
"""
import binascii
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EMU_DIR = os.path.join(HERE, "D300-emulator-analysis", "emu")
sys.path.insert(0, EMU_DIR)

import fr_dis  # noqa: E402
from fr_emu import TABLE, Fr, Mem  # noqa: E402

SRC_FW = os.path.join(HERE, "D300-firmware-analysis", "B3000111.bin")
DST_FW = os.path.join(HERE, "B3000111_fat64.bin")

BASE = 0x00040000
UDIV32_VA = 0x001B66C4
FREE16B_ADDR = 0x9F5905CC

SIG_D700_101 = bytes.fromhex(
    "c48d0001c40d00028b18a6288b89ac198b91b0513ff1c36dc1f1010b8219b45bc58d0004"
)
SIG_FREE16B = bytes.fromhex("2fd02fe1b040ab019f8c9f5905ccb75014c0")

FAT_SITES = [
    ("Func A (FAT16)", 0x170712, 0x170736, 0x550000),
    ("Func B (FAT32)", 0x170F4A, 0x170F6E, 0x550040),
]

FREE16B_HOOK_OFF = 0x00153C94 - BASE   # 0x113C94
FREE16B_REJOIN_OFF = 0x00153CA6 - BASE # 0x113CA6
FREE16B_CAVE_OFF = 0x550080            # va 0x00590080


def u32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def make_hook(stub_va, total_len):
    code = b"\x9f\x8c" + u32(stub_va) + b"\x97\x0c"
    assert len(code) <= total_len
    assert (total_len - len(code)) % 2 == 0
    return code + b"\x9f\xa0" * ((total_len - len(code)) // 2)


def make_fat_stub(rejoin_va):
    return b"".join([
        b"\xc3\x6d",                  # ldi:8  #0x36, r13
        b"\x01\x0b",                  # lduh   @(r13, r0), r11   (eps)
        b"\xc5\x8d",                  # ldi:8  #0x58, r13
        b"\x00\x04",                  # ld     @(r13, r0), r4    (total_fat_entries)
        b"\x8b\x48",                  # mov    r4, r8            (save total_fat_entries)
        b"\xa6\xb4",                  # add    r11, r4
        b"\xa5\xf4",                  # add2   #-1, r4
        b"\x9f\x8c" + u32(UDIV32_VA), # ldi:32 #__udiv32, r12
        b"\x9f\x1c",                  # call:d @r12
        b"\x8b\xb5",                  # mov    r11, r5           (delay slot: divisor=eps)
        b"\x8b\x42",                  # mov    r4, r2            (r2 = n_secs)
        b"\x8b\x84",                  # mov    r8, r4            (r4 = total_fat_entries)
        b"\xc4\x8d",                  # ldi:8  #0x48, r13
        b"\x00\x01",                  # ld     @(r13, r0), r1    (fat_start_sector)
        b"\x8b\x18",                  # mov    r1, r8
        b"\xa6\x28",                  # add    r2, r8            (r8 = fat_start + n_secs)
        b"\x8b\x29",                  # mov    r2, r9
        b"\x8b\x21",                  # mov    r2, r1
        b"\xb0\x51",                  # lsr    #5, r1
        b"\x3f\xf1",                  # st     r1, @(-4, r14)    (local[-4] = n_secs >> 5)
        b"\xc1\xf1",                  # ldi:8  #0x1F, r1
        b"\x82\x19",                  # and    r1, r9            (r9 = n_secs & 0x1F)
        b"\xb4\x5b",                  # lsl    #5, r11           (r11 = eps << 5)
        b"\x9f\x8c" + u32(rejoin_va), # ldi:32 #rejoin_va, r12
        b"\x97\x0c",                  # jmp    @r12
    ])


def make_free16b_stub(rejoin_va):
    """
    Replaces 0x00153C94..0x00153CA6:
      r0 = cluster_bytes (local[-12]), r1 = free_clusters (local[-8])
      mdh:mdl = (r0 >> 4) * r1  (64-bit unsigned product, 16-byte units)
      if mdh != 0 or mdl > 0x3FFFFFFF: r0 = 0x3FFFFFFF (16 GiB - 16 B)
      else: r0 = mdl
      *(uint32_t *)0x9F5905CC = r0
      jmp rejoin_va
    """
    return b"".join([
        b"\x2f\xd0",                     # +0x00: ld     #-12, r0
        b"\x2f\xe1",                     # +0x02: ld     #-8, r1
        b"\xb0\x40",                     # +0x04: lsr    #0x4, r0
        b"\xab\x01",                     # +0x06: mulu   r0, r1
        b"\xb7\x40",                     # +0x08: mov    dr4 (mdh), r0
        b"\xa8\x00",                     # +0x0A: cmp    #0x0, r0
        b"\xe3\x04",                     # +0x0C: bne    +8  -> clamp (+0x16)
        b"\xb7\x50",                     # +0x0E: mov    dr5 (mdl), r0
        b"\xa8\x00",                     # +0x10: cmp    #0x0, r0
        b"\xeb\x04",                     # +0x12: bge    +8  -> store (+0x1C)
        b"\x9f\x80\x7f\xff\xff\xff",     # +0x14? WAIT check exact offsets below!
    ])


def make_free16b_stub_exact(rejoin_va):
    # Carefully compute branch displacements (target = pc + 2 + disp*2)
    # +0x00: 2f d0          ld #-12, r0
    # +0x02: 2f e1          ld #-8, r1
    # +0x04: b0 40          lsr #0x4, r0
    # +0x06: ab 01          mulu r0, r1
    # +0x08: b7 40          mov dr4, r0          (mdh)
    # +0x0A: a8 00          cmp #0, r0
    # +0x0C: e3 04          bne -> +0x16 (clamp)  [0x0C + 2 + 4*2 = 0x16]
    # +0x0E: b7 50          mov dr5, r0          (mdl)
    # +0x10: a8 00          cmp #0, r0
    # +0x12: eb 03          bge -> +0x1A? Wait: 0x12+2+3*2=0x18? No, +0x14 is bra!
    # +0x12: eb 04          bge -> +0x1C (store)  [0x12 + 2 + 4*2 = 0x1C]
    # +0x14: e0 00  NO! Put clamp right at +0x14 and bge -> +0x1A:
    # Let's check:
    # +0x0C: e3 03  bne -> +0x14 (clamp)  [0x0C + 2 + 3*2 = 0x14]
    # +0x0E: b7 50  mov dr5, r0
    # +0x10: a8 00  cmp #0, r0
    # +0x12: eb 04  bge -> +0x1C? Wait:
    #   +0x14..+0x19 (6B): ldi:32 #0x3FFFFFFF, r0   (clamp)
    #   +0x1A..+0x1F (6B): ldi:32 #0x9F5905CC, r12  (store)
    #   +0x20..+0x21 (2B): st r0, @r12
    #   +0x22..+0x27 (6B): ldi:32 #rejoin_va, r12
    #   +0x28..+0x29 (2B): jmp @r12
    # Check targets:
    #   +0x0C: bne -> +0x14: disp = (0x14 - 0x0E) // 2 = 3  -> e3 03
    #   +0x12: bge -> +0x1A: disp = (0x1A - 0x14) // 2 = 3  -> eb 03
    code = b"".join([
        b"\x2f\xd0",                         # +0x00 ld @(r14,-12), r0
        b"\x2f\xe1",                         # +0x02 ld @(r14,-8), r1
        b"\xb0\x40",                         # +0x04 lsr #4, r0
        b"\xab\x01",                         # +0x06 mulu r0, r1
        b"\x9f\x81" + u32(0x3FFFFFFF),       # +0x08 ldi:32 #0x3FFFFFFF, r1
        b"\xb7\x40",                         # +0x0E mov mdh, r0
        b"\xa8\x00",                         # +0x10 cmp #0, r0
        b"\xe3\x03",                         # +0x12 bne +0x1A (clamp)
        b"\xb7\x50",                         # +0x14 mov mdl, r0
        b"\xaa\x10",                         # +0x16 cmp r1, r0 (unsigned)
        b"\xee\x01",                         # +0x18 bls +0x1C (store)
        b"\x8b\x10",                         # +0x1A mov r1, r0 (clamp)
        b"\x9f\x8c" + u32(FREE16B_ADDR),     # +0x1C ldi:32 #0x9F5905CC, r12
        b"\x14\xc0",                         # +0x22 st r0, @r12
        b"\x9f\x8c" + u32(rejoin_va),        # +0x24 ldi:32 #rejoin_va, r12
        b"\x97\x0c",                         # +0x2A jmp @r12
    ])
    assert len(code) == 0x2C
    return code


def build_patched():
    fw = bytearray(open(SRC_FW, "rb").read())
    assert len(fw) == 0x700000
    orig_crc = struct.unpack(">H", fw[-2:])[0]
    assert binascii.crc_hqx(bytes(fw[:-2]), 0) == orig_crc
    print(f"Loaded B3000111.bin: size=0x{len(fw):X}, orig CRC-16=0x{orig_crc:04X} (OK)")

    for name, hook_off, rejoin_off, cave_off in FAT_SITES:
        assert bytes(fw[hook_off:rejoin_off]) == SIG_D700_101, f"Sig mismatch at {name}"
        rejoin_va = rejoin_off + BASE
        cave_va = cave_off + BASE
        stub = make_fat_stub(rejoin_va)
        assert len(stub) <= 0x40
        assert all(b == 0xFF for b in fw[cave_off:cave_off + 0x40])
        fw[hook_off:rejoin_off] = make_hook(cave_va, rejoin_off - hook_off)
        fw[cave_off:cave_off + len(stub)] = stub
        print(f"\n=== {name}: 0x{hook_off+BASE:08X} -> 0x{cave_va:08X} ({len(stub)} B) -> 0x{rejoin_va:08X} ===")

    # Free-space 16B overflow clamp
    assert bytes(fw[FREE16B_HOOK_OFF:FREE16B_REJOIN_OFF]) == SIG_FREE16B, "g_free_16b sig mismatch"
    assert all(b == 0xFF for b in fw[FREE16B_CAVE_OFF:FREE16B_CAVE_OFF + 0x40])
    rejoin_va = FREE16B_REJOIN_OFF + BASE
    cave_va = FREE16B_CAVE_OFF + BASE
    stub = make_free16b_stub_exact(rejoin_va)
    fw[FREE16B_HOOK_OFF:FREE16B_REJOIN_OFF] = make_hook(cave_va, FREE16B_REJOIN_OFF - FREE16B_HOOK_OFF)
    fw[FREE16B_CAVE_OFF:FREE16B_CAVE_OFF + len(stub)] = stub

    print(f"\n=== g_free_16b clamp: 0x{FREE16B_HOOK_OFF+BASE:08X} -> 0x{cave_va:08X} ({len(stub)} B) -> 0x{rejoin_va:08X} ===")
    for ln in fr_dis.disasm(bytes(fw), FREE16B_CAVE_OFF, FREE16B_CAVE_OFF + len(stub), BASE):
        print(" ", ln)

    new_crc = binascii.crc_hqx(bytes(fw[:-2]), 0)
    fw[-2:] = struct.pack(">H", new_crc)
    assert binascii.crc_hqx(bytes(fw[:-2]), 0) == new_crc
    with open(DST_FW, "wb") as f:
        f.write(fw)
    sha = hashlib.sha256(fw).hexdigest()
    orig_fw = open(SRC_FW, "rb").read()
    changed = sum(1 for a, b in zip(orig_fw, fw) if a != b)
    print(f"\nWrote B3000111_fat64.bin: changed={changed} B, new CRC-16=0x{new_crc:04X}, SHA-256={sha}")
    return bytes(fw)


def verify_fat_scan(orig_fw, patched_fw):
    def run_case(fw_bytes, start_va, stop_va, vf):
        mem = Mem()
        mem.load_rom(BASE, fw_bytes)
        vol_addr, fp, sp = 0x9F5AF21C, 0x9F700000, 0x9F6FFFD0
        def wr32(a, v):
            for i, b in enumerate(struct.pack(">I", v & 0xFFFFFFFF)): mem.ram[a + i] = b
        def wr16(a, v):
            for i, b in enumerate(struct.pack(">H", v & 0xFFFF)): mem.ram[a + i] = b
        def rd32(a):
            return struct.unpack(">I", bytes(mem.ram.get(a + i, 0) for i in range(4)))[0]
        wr16(vol_addr + 0x36, vf["eps"])
        wr32(vol_addr + 0x40, vf["fat_sectors"])
        wr32(vol_addr + 0x48, vf["fat_start"])
        wr32(vol_addr + 0x58, vf["total_entries"])
        cpu = Fr(mem, TABLE)
        cpu.r[0], cpu.r[14], cpu.r[15], cpu.pc = vol_addr, fp, sp, start_va
        steps = 0
        while cpu.pc != stop_va and steps < 500:
            cpu.step(); steps += 1
        assert cpu.pc == stop_va
        return dict(r0=cpu.r[0], r4=cpu.r[4], r8=cpu.r[8], r9=cpu.r[9], r11=cpu.r[11], m4=rd32(fp - 4))

    cases = [
        ("FAT16 正常", 0x170712, 0x170736, dict(eps=256, fat_start=32, fat_sectors=256, total_entries=65525)),
        ("FAT16 填充", 0x170712, 0x170736, dict(eps=256, fat_start=32, fat_sectors=260, total_entries=65000)),
        ("FAT32 32GB", 0x170F4A, 0x170F6E, dict(eps=128, fat_start=32, fat_sectors=7680, total_entries=983040)),
        ("FAT32 64GB 填充", 0x170F4A, 0x170F6E, dict(eps=128, fat_start=2048, fat_sectors=16384, total_entries=1953125)),
    ]
    print("\n=== Func A / Func B 验证 ===")
    for label, s_off, e_off, vf in cases:
        pat = run_case(patched_fw, s_off + BASE, e_off + BASE, vf)
        exp_n = (vf["total_entries"] + vf["eps"] - 1) // vf["eps"]
        assert pat["r8"] == vf["fat_start"] + exp_n
        assert pat["m4"] == (exp_n >> 5)
        assert pat["r9"] == (exp_n & 0x1F)
        assert pat["r11"] == (vf["eps"] << 5)
        assert pat["r4"] == vf["total_entries"]
        print(f"  [PASS] {label}: r8={pat['r8']}, m4={pat['m4']}, r9={pat['r9']}")


def verify_free16b(orig_fw, patched_fw):
    def run_free(fw_bytes, cluster_bytes, free_clusters):
        mem = Mem()
        mem.load_rom(BASE, fw_bytes)
        fp = 0x9F700000
        def wr32(a, v):
            for i, b in enumerate(struct.pack(">I", v & 0xFFFFFFFF)): mem.ram[a + i] = b
        def rd32(a):
            return struct.unpack(">I", bytes(mem.ram.get(a + i, 0) for i in range(4)))[0]
        wr32(fp - 12, cluster_bytes)
        wr32(fp - 8, free_clusters)
        wr32(FREE16B_ADDR, 0xDEADBEEF)
        cpu = Fr(mem, TABLE)
        cpu.r[14], cpu.r[15], cpu.pc = fp, fp - 0x40, 0x00153C94
        steps = 0
        while cpu.pc != 0x00153CA6 and steps < 100:
            cpu.step(); steps += 1
        assert cpu.pc == 0x00153CA6
        return rd32(FREE16B_ADDR)

    print("\n=== g_free_16b (0x9F5905CC) 溢出钳位验证 ===")
    tests = [
        ("满卡 (0 B)",              32768, 0),
        ("剩 1 张 (16 MB)",         32768, 512),
        ("16 GB 空卡",              32768, 488281),
        ("32 GB 空卡 (29.8 GiB)",   32768, 976562),
        ("精确 32 GiB - 32 KB",     32768, 1048575),
        ("64 GB 实测卡 (截图参数)",  32768, 1953536),
        ("精确 64 GiB (mdh=1!)",    32768, 2097152),
        ("128 GB 空卡 (mdh=1)",     32768, 3906250),
        ("256 GB 空卡 (mdh=3)",     32768, 7812500),
    ]
    for label, cb, fc in tests:
        orig_val = run_free(orig_fw, cb, fc)
        pat_val = run_free(patched_fw, cb, fc)
        exp_64 = (cb >> 4) * fc
        exp_clamped = min(exp_64, 0x3FFFFFFF)
        assert pat_val == exp_clamped, f"{label}: got 0x{pat_val:08X}, exp 0x{exp_clamped:08X}"
        orig_signed = struct.unpack(">i", struct.pack(">I", orig_val))[0]
        pat_signed = struct.unpack(">i", struct.pack(">I", pat_val))[0]
        flag = "FULL->FIXED" if (fc > 0 and orig_signed <= 0x30CD and pat_signed > 0x30CD) else "OK"
        print(f"  [{flag:<11s}] {label:<24s}: orig=0x{orig_val:08X} (signed={orig_signed:>12d}) | pat=0x{pat_val:08X} (signed={pat_signed:>11d})")


if __name__ == "__main__":
    orig_fw = open(SRC_FW, "rb").read()
    patched_fw = build_patched()
    verify_fat_scan(orig_fw, patched_fw)
    verify_free16b(orig_fw, patched_fw)

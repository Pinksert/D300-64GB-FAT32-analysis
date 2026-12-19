#!/usr/bin/env python3
"""Minimal D700 v1.02 -> D300 v1.11 FAT free-cluster reverse scan fix & fr_emu verifier."""
import binascii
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
UMOD32_VA = 0x001B67A8

SIG_D700_101 = bytes.fromhex(
    "c48d0001c40d00028b18a6288b89ac198b91b0513ff1c36dc1f1010b8219b45bc58d0004"
)

SITES = [
    ("Func A (FAT16)", 0x170712, 0x170736, 0x550000),
    ("Func B (FAT32)", 0x170F4A, 0x170F6E, 0x550040),
]


def u32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def make_hook(stub_va, total_len):
    # ldi:32 #stub_va, r12; jmp @r12; pad with nop (9fa0)
    code = b"\x9f\x8c" + u32(stub_va) + b"\x97\x0c"
    assert len(code) <= total_len
    assert (total_len - len(code)) % 2 == 0
    return code + b"\x9f\xa0" * ((total_len - len(code)) // 2)


def make_stub(rejoin_va):
    """
    Input:  r0 = &g_volumes[idx], r14 = fp
    Output: r0 = &g_volumes[idx] (preserved)
            r4 = vol->total_fat_entries
            r8 = vol->fat_start_sector + n_secs
            r9 = n_secs & 0x1F
            r11 = eps << 5
            @(r14, -4) = n_secs >> 5
    where n_secs = (total_fat_entries + eps - 1) // eps
    """
    code = b"".join([
        b"\xc3\x6d",                  # ldi:8  #0x36, r13
        b"\x01\x0b",                  # lduh   @(r13, r0), r11   (eps)
        b"\xc5\x8d",                  # ldi:8  #0x58, r13
        b"\x00\x04",                  # ld     @(r13, r0), r4    (total_fat_entries)
        b"\x8b\x48",                  # mov    r4, r8            (save total_fat_entries)
        b"\xa6\xb4",                  # add    r11, r4           (total + eps)
        b"\xa5\xf4",                  # add2   #-1, r4           (total + eps - 1)
        b"\x9f\x8c" + u32(UDIV32_VA), # ldi:32 #__udiv32, r12
        b"\x9f\x1c",                  # call:d @r12
        b"\x8b\xb5",                  # mov    r11, r5           (delay slot: divisor=eps)
        b"\x8b\x42",                  # mov    r4, r2            (r2 = n_secs)
        b"\x8b\x84",                  # mov    r8, r4            (r4 = total_fat_entries)
        b"\xc4\x8d",                  # ldi:8  #0x48, r13
        b"\x00\x01",                  # ld     @(r13, r0), r1    (fat_start_sector)
        b"\x8b\x18",                  # mov    r1, r8
        b"\xa6\x28",                  # add    r2, r8            (r8 = fat_start + n_secs)
        b"\x8b\x29",                  # mov    r2, r9            (r9 = n_secs)
        b"\x8b\x21",                  # mov    r2, r1            (r1 = n_secs)
        b"\xb0\x51",                  # lsr    #5, r1
        b"\x3f\xf1",                  # st     r1, @(-4, r14)    (local[-4] = n_secs >> 5)
        b"\xc1\xf1",                  # ldi:8  #0x1F, r1
        b"\x82\x19",                  # and    r1, r9            (r9 = n_secs & 0x1F)
        b"\xb4\x5b",                  # lsl    #5, r11           (r11 = eps << 5)
        b"\x9f\x8c" + u32(rejoin_va), # ldi:32 #rejoin_va, r12
        b"\x97\x0c",                  # jmp    @r12
    ])
    return code


def build_patched():
    fw = bytearray(open(SRC_FW, "rb").read())
    assert len(fw) == 0x700000
    orig_crc = struct.unpack(">H", fw[-2:])[0]
    assert binascii.crc_hqx(bytes(fw[:-2]), 0) == orig_crc
    print(f"Loaded B3000111.bin: size=0x{len(fw):X}, orig CRC-16=0x{orig_crc:04X} (OK)")

    for name, hook_off, rejoin_off, cave_off in SITES:
        sig = bytes(fw[hook_off:rejoin_off])
        assert sig == SIG_D700_101, f"Signature mismatch at {name}"
        rejoin_va = rejoin_off + BASE
        cave_va = cave_off + BASE
        stub = make_stub(rejoin_va)
        assert len(stub) <= 0x40, f"Stub too large: {len(stub)}"
        assert all(b == 0xFF for b in fw[cave_off:cave_off + 0x40]), "Cave not pure 0xFF"

        fw[hook_off:rejoin_off] = make_hook(cave_va, rejoin_off - hook_off)
        fw[cave_off:cave_off + len(stub)] = stub

        print(f"\n=== {name}: hook 0x{hook_off + BASE:08X} -> cave 0x{cave_va:08X} ({len(stub)} B) -> rejoin 0x{rejoin_va:08X} ===")
        print("-- Hook --")
        for ln in fr_dis.disasm(bytes(fw), hook_off, hook_off + 10, BASE):
            print(" ", ln)
        print("-- Stub --")
        for ln in fr_dis.disasm(bytes(fw), cave_off, cave_off + len(stub), BASE):
            print(" ", ln)

    new_crc = binascii.crc_hqx(bytes(fw[:-2]), 0)
    fw[-2:] = struct.pack(">H", new_crc)
    assert binascii.crc_hqx(bytes(fw[:-2]), 0) == new_crc
    with open(DST_FW, "wb") as f:
        f.write(fw)
    print(f"\nWrote B3000111_fat64.bin: new CRC-16=0x{new_crc:04X} (OK)")
    return bytes(fw)


def run_case(fw_bytes, start_va, stop_va, vol_fields, max_steps=500):
    mem = Mem()
    mem.load_rom(BASE, fw_bytes)

    vol_addr = 0x9F5AF21C
    fp = 0x9F700000
    sp = 0x9F6FFFD0

    def wr32(addr, val):
        for i, b in enumerate(struct.pack(">I", val & 0xFFFFFFFF)):
            mem.ram[addr + i] = b

    def wr16(addr, val):
        for i, b in enumerate(struct.pack(">H", val & 0xFFFF)):
            mem.ram[addr + i] = b

    def rd32(addr):
        return struct.unpack(">I", bytes(mem.ram.get(addr + i, 0) for i in range(4)))[0]

    # Populate g_volumes[0]
    wr16(vol_addr + 0x36, vol_fields["eps"])
    wr32(vol_addr + 0x40, vol_fields["fat_sectors"])
    wr32(vol_addr + 0x48, vol_fields["fat_start"])
    wr32(vol_addr + 0x58, vol_fields["total_entries"])
    wr32(fp - 4, 0xDEADBEEF)

    cpu = Fr(mem, TABLE)
    cpu.r[0] = vol_addr
    cpu.r[14] = fp
    cpu.r[15] = sp
    cpu.pc = start_va

    steps = 0
    while cpu.pc != stop_va and steps < max_steps:
        cpu.step()
        steps += 1
    assert cpu.pc == stop_va, f"Did not reach stop_va 0x{stop_va:08X} (stopped at 0x{cpu.pc:08X}, steps={steps})"
    return {
        "steps": steps,
        "r0": cpu.r[0],
        "r4": cpu.r[4],
        "r8": cpu.r[8],
        "r9": cpu.r[9],
        "r11": cpu.r[11],
        "local_m4": rd32(fp - 4),
    }


def verify_all(orig_fw, patched_fw):
    cases = [
        ("FAT16 正常 (无填充)",     0x170712, 0x170736, dict(eps=256, fat_start=32,   fat_sectors=256,   total_entries=65525)),
        ("FAT16 带填充",             0x170712, 0x170736, dict(eps=256, fat_start=32,   fat_sectors=260,   total_entries=65000)),
        ("FAT32 16GB 正常 (无填充)", 0x170F4A, 0x170F6E, dict(eps=128, fat_start=32,   fat_sectors=3907,  total_entries=500000)),
        ("FAT32 32GB 整除",          0x170F4A, 0x170F6E, dict(eps=128, fat_start=32,   fat_sectors=7680,  total_entries=983040)),
        ("FAT32 64GB 对齐填充",      0x170F4A, 0x170F6E, dict(eps=128, fat_start=2048, fat_sectors=16384, total_entries=1953125)),
        ("FAT32 边界余数=1",         0x170F4A, 0x170F6E, dict(eps=128, fat_start=128,  fat_sectors=16000, total_entries=128 * 15000 + 1)),
    ]

    print("\n=== fr_emu 逐用例验证 ===")
    for label, hook_off, rejoin_off, vf in cases:
        start_va = hook_off + BASE
        stop_va = rejoin_off + BASE
        orig = run_case(orig_fw, start_va, stop_va, vf)
        pat = run_case(patched_fw, start_va, stop_va, vf)

        exp_n = (vf["total_entries"] + vf["eps"] - 1) // vf["eps"]
        exp_r8 = vf["fat_start"] + exp_n
        exp_r9 = exp_n & 0x1F
        exp_m4 = exp_n >> 5
        exp_r11 = vf["eps"] << 5

        assert pat["r0"] == 0x9F5AF21C
        assert pat["r4"] == vf["total_entries"]
        assert pat["r8"] == exp_r8
        assert pat["r9"] == exp_r9
        assert pat["local_m4"] == exp_m4
        assert pat["r11"] == exp_r11

        diff_flag = "BUG->FIXED" if (orig["r8"] != pat["r8"] or orig["r9"] != pat["r9"] or orig["local_m4"] != pat["local_m4"]) else "IDENTICAL"
        print(
            f"[{diff_flag:<10s}] {label}: "
            f"orig(r8={orig['r8']}, m4={orig['local_m4']}, r9={orig['r9']}, steps={orig['steps']}) | "
            f"pat(r8={pat['r8']}, m4={pat['local_m4']}, r9={pat['r9']}, steps={pat['steps']}) | "
            f"exp_n={exp_n}, r11={pat['r11']}, r4={pat['r4']}"
        )

    # Also run through __umod32 (stop at rejoin + 10 = after call:d r12 returns)
    vf64 = dict(eps=128, fat_start=2048, fat_sectors=16384, total_entries=1953125)
    after_umod_va = 0x170F6E + BASE + 10  # 0x001B0F78
    orig_u = run_case(orig_fw, 0x170F4A + BASE, after_umod_va, vf64)
    pat_u = run_case(patched_fw, 0x170F4A + BASE, after_umod_va, vf64)
    exp_mod = vf64["total_entries"] % (vf64["eps"] << 5)
    assert pat_u["r4"] == exp_mod
    print(f"\n=== 穿透 __umod32 验证 (64GB CF) ===")
    print(f"orig: r8={orig_u['r8']} (n_secs={orig_u['r8']-2048}), r4(rem_ents)={orig_u['r4']}, local[-4]={orig_u['local_m4']}, r9={orig_u['r9']}, steps={orig_u['steps']}")
    print(f"pat : r8={pat_u['r8']} (n_secs={pat_u['r8']-2048}), r4(rem_ents)={pat_u['r4']}, local[-4]={pat_u['local_m4']}, r9={pat_u['r9']}, steps={pat_u['steps']}")
    print(f"PASS: pat r4 == {vf64['total_entries']} % {vf64['eps']<<5} == {exp_mod}")


if __name__ == "__main__":
    orig_fw = open(SRC_FW, "rb").read()
    patched_fw = build_patched()
    verify_all(orig_fw, patched_fw)

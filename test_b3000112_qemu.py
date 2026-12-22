#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_b3000112_qemu.py —— B3000112.bin（D300 Ver.1.12）在 QEMU fr-softmmu 下的回归测试。

在 WSL Debian 中运行（需要 $HOME/qemu/build-fr/qemu-system-fr）：
    python3 test_b3000112_qemu.py               # 静态 + 自然启动 + parity + 空间检查 + VNC UI
    python3 test_b3000112_qemu.py --skip-ui     # 跳过 VNC UI（约省数秒）
    python3 test_b3000112_qemu.py --skip-parity # 跳过 parity（约省数秒）

覆盖：
  A. 静态核对 B3000112 相对 B3000111 的 244 字节差异范围、CRC-16、版本串、读侧站点未改动；
  B. 自然启动 10M 步（probe_natural_boot_18.sh，-bios B3000112.bin）：RealOS 18/29 任务等；
  C. parity_run.sh（A/B 黄金快照 35/35）+ B3000112 自身到 0x407d8 的 35/35；
  D. 空间检查路径：用 call-on-pc 在空闲点 0x407DC 调用 B3000112 的 g_free_16b 钳位存根
     （0x590080）及 B3000111 原版内联段（0x153C94 对照），验证 0x9F5905CC 的输出（v3 16 GiB 钳位）
     （64GB 典型 / 32GB / 16GiB 边界 / 边界下 0x3FFFF800 / 小容量 / MDH 非零 / 0）；
  E. 菜单 UI：probe_vram_vnc.sh -bios B3000112 抓 VNC 帧，验证默认 playlist 与 display_opts
     两个画面指纹与 B3000111 基线一致。
"""
import argparse
import binascii
import hashlib
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
QEMU = Path(os.environ.get("D300_QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr")))
# 原版 B3000111.bin 在固件子模块里已迁至 firmware-archive/v1.11/；兼容旧路径。
_FW111_CANDIDATES = [
    Path(os.environ["D300_FW111"]),
] if os.environ.get("D300_FW111") else [
    HERE / "D300-firmware-analysis" / "firmware-archive" / "v1.11" / "B3000111.bin",
    HERE / "D300-firmware-analysis" / "B3000111.bin",
]
FW111 = next((p for p in _FW111_CANDIDATES if p.exists()), _FW111_CANDIDATES[0])
# B3000112.bin 不再入库（太大），从 GitHub Release 下载后放到仓库根目录，
# 或用 D300_FW112 指定路径；否则回退到 ~/d300work/B3000112.bin。
FW112_CANDIDATES = [
    Path(os.environ["D300_FW112"]),
] if os.environ.get("D300_FW112") else [
    HERE / "B3000112.bin",
    Path.home() / "d300work" / "B3000112.bin",
]
FW112 = next((p for p in FW112_CANDIDATES if p.exists()), FW112_CANDIDATES[0])
QFR = HERE / "D300-emulator-analysis" / "qemu-fr"
WORK = Path(os.environ.get("D300_WORK", str(Path.home() / "d300work"))) / "qtest_b3000112"
WORK.mkdir(parents=True, exist_ok=True)

SP = 0x9F7F0000
LOC_CLUSTER = SP - 0x10   # r14-0xC (r14 = sp-4)
LOC_FREE = SP - 0x0C      # r14-8
FREE_VAR = 0x9F5905CC
STOP_PC_B = 0x407D8
STOP_PC_A = 0xFE50C

RESULTS = []


def log(s):
    print(s, flush=True)


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    log("%s %-42s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


def static_checks():
    log("== A. 静态核对 ==")
    a = FW111.read_bytes()
    b = FW112.read_bytes()
    ok = check("B3000112 大小 0x700000", len(b) == 0x700000, "len=0x%x" % len(b))
    crc_a = binascii.crc_hqx(a[:-2], 0)
    crc_b = binascii.crc_hqx(b[:-2], 0)
    ok &= check("A B3000111 CRC-16", crc_a == struct.unpack(">H", a[-2:])[0],
                "0x%04X" % crc_a)
    ok &= check("B3000112 CRC-16 0xA4A1 且尾部吻合", crc_b == 0xA4A1 and
                struct.unpack(">H", b[-2:])[0] == 0xA4A1, "0x%04X" % crc_b)
    sha = hashlib.sha256(b).hexdigest()
    ok &= check("B3000112 SHA-256", sha ==
                "5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61", sha[:16] + "...")
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    ok &= check("差异字节数 == 246", len(diffs) == 246, str(len(diffs)))
    ranges = []
    s = p = diffs[0]
    for i in diffs[1:]:
        if i - p > 4:
            ranges.append((s, p))
            s = i
        p = i
    ranges.append((s, p))
    expect = [(0x113C94, 0x113CA5), (0x170712, 0x170735), (0x170F4A, 0x170F6D),
              (0x182C57, 0x182C57), (0x550000, 0x550039), (0x550040, 0x550079),
              (0x550080, 0x5500AB), (0x6FFFFE, 0x6FFFFF)]
    ok &= check("差异范围仅 8 处（钩子/版本/三代码洞/CRC）", ranges == expect,
                ",".join("%x" % x[0] for x in ranges))
    ok &= check("版本串 Ver.1.11 -> Ver.1.12",
                a[0x182C50:0x182C58] == b"Ver.1.11" and b[0x182C50:0x182C58] == b"Ver.1.12")
    same = True
    for va in (0x15E1BC, 0x15E4AA, 0x15EA22, 0x15EF48, 0x1A91C0, 0x1A995A, 0x21D802, 0x21DA10):
        off = va - 0x40000
        same &= a[off - 8:off + 20] == b[off - 8:off + 20]
    ok &= check("8 处读侧站点字节完全未改动", same)
    return ok


def run_natural():
    log("\n== B. 自然启动 10M 步（-bios B3000112.bin） ==")
    script = QFR / "tools" / "probe_natural_boot_18.sh"
    env = dict(os.environ)
    env["BIOS"] = str(FW112)
    try:
        p = subprocess.run(["bash", str(script)], env=env, capture_output=True,
                           text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return check("自然启动 probe_natural_boot_18", False, "TIMEOUT")
    line = (p.stdout.strip().splitlines() or [""])[-1]
    log("  " + line)
    ok = p.returncode == 0 and line.startswith("PASS:")
    if ok:
        ok = "alive=18/29" in line and "waiting=17" in line
    return check("自然启动 18/29 RealOS 任务", ok, line[:80])


def qemu_dump(fw, stop_pc, out_json, log_path):
    if out_json.exists():
        out_json.unlink()
    args = [str(QEMU), "-M", "d300-b", "-bios", str(fw),
            "-global", "fr-cpu.dump-at=0x%x" % stop_pc,
            "-global", "fr-cpu.dump-file=%s" % out_json,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(log_path)]
    try:
        subprocess.run(args, timeout=60, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pass
    return out_json.exists()


def run_parity():
    log("\n== C. parity_run.sh + B3000112 黄金快照 ==")
    try:
        p = subprocess.run(["bash", "tools/parity_run.sh"], cwd=str(QFR),
                           capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return check("parity_run.sh 全部一致", False, "TIMEOUT")
    out = p.stdout + p.stderr
    ok = p.returncode == 0 and "全部用例 35/35 一致" in out
    m = re.findall(r"(\d+)/35 字段一致", out)
    check("parity_run.sh（A/B 黄金快照 35/35）", ok, "一致数=%s" % ",".join(m))

    golden = QFR / "tests" / "golden" / "d300-b.000407d8.json"
    out_json = WORK / "parity_112.json"
    qemu_dump(FW112, STOP_PC_B, out_json, WORK / "parity_112.log")
    ok2 = out_json.exists()
    detail = ""
    if ok2:
        p2 = subprocess.run([sys.executable, str(QFR / "tools" / "parity_diff.py"),
                             str(golden), str(out_json), "--quiet"],
                            capture_output=True, text=True, timeout=30)
        ok2 = p2.returncode == 0
        detail = (p2.stdout + p2.stderr).strip().splitlines()[-1][:80] if (p2.stdout + p2.stderr).strip() else ""
    elif (WORK / "parity_112.log").exists():
        detail = "未写出快照"
    check("B3000112 @0x407d8 35/35", ok2, detail)
    return ok and ok2


def poke_entries(addr, val):
    out = []
    hi = (val >> 16) & 0xFFFF
    lo = val & 0xFFFF
    if hi:
        out.append("%08X:%04X" % (addr, hi))
    if lo:
        out.append("%08X:%04X" % (addr + 2, lo))
    return out


def expected_free(cluster_bytes, free_clusters, clamp):
    prod = (cluster_bytes >> 4) * free_clusters
    if clamp and prod > 0x3FFFFFFF:
        return 0x3FFFFFFF
    return prod & 0xFFFFFFFF


def space_case(name, fw, target, cluster_bytes, free_clusters, clamp):
    entries = []
    entries += poke_entries(LOC_CLUSTER, cluster_bytes)
    entries += poke_entries(LOC_FREE, free_clusters)
    entries += poke_entries(SP, 0x000407DC)  # epilogue LD @R15+,RP 的返回地址
    if len(entries) > 8:
        return check(name, False, "poke 超过 8 组")
    js = WORK / (name + ".json")
    logp = WORK / (name + ".log")
    for p in (js, logp):
        if p.exists():
            p.unlink()
    args = [str(QEMU), "-M", "d300-b", "-bios", str(fw),
            "-global", "fr-cpu.call-on-pc=0x407DC",
            "-global", "fr-cpu.call-target=0x%x" % target,
            "-global", "fr-cpu.call-ret=0x407DC",
            "-global", "fr-cpu.call-max=1",
            "-global", "fr-cpu.call-sp=0x%x" % SP,
            "-global", "fr-cpu.call-frame=0x10",
            "-global", "fr-cpu.call-noint=1",
            "-global", "fr-cpu.poke-on-pc=0x407DC",
            "-global", "fr-cpu.poke-set=" + ",".join(entries),
            "-global", "fr-cpu.poke-max=8",
            "-global", "fr-cpu.logw-on-pc=0x407DC",
            "-global", "fr-cpu.logw-addr=0x%x" % FREE_VAR,
            "-global", "fr-cpu.dumpmem-on-pc=0x153CA6",
            "-global", "fr-cpu.dumpmem-addr=0x%x" % FREE_VAR,
            "-global", "fr-cpu.dumpmem-len=4",
            "-global", "fr-cpu.dump-at-step=192000",
            "-global", "fr-cpu.dump-file=%s" % js,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logp)]
    try:
        subprocess.run(args, timeout=30, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pass
    txt = logp.read_text(encoding="utf-8", errors="replace") if logp.exists() else ""
    dm = re.search(r"FR: 转储 0x9f5905cc \+4.*?\n\s*\+000((?: [0-9a-fA-F]{2}){4})", txt)
    got = int(dm.group(1).replace(" ", ""), 16) if dm else None
    called = ("劫持" in txt) and ("call 0x%08x" % target in txt)
    steps = None
    try:
        import json as _json
        steps = _json.loads(js.read_text()).get("steps")
    except Exception:
        pass
    want = expected_free(cluster_bytes, free_clusters, clamp)
    ok = called and steps == 192000 and got == want
    return check(name, ok, "in=(cb=0x%x free=%d) got=%s want=0x%08x" % (
        cluster_bytes, free_clusters, ("0x%08x" % got) if got is not None else None, want))


def run_space():
    log("\n== D. 空间检查路径（g_free_16b @0x153C94 / 钳位存根 0x590080） ==")
    ok = True
    # B3000112 补丁版（v3 16 GiB 钳位 0x3FFFFFFF）
    ok &= space_case("112_64GB_typ", FW112, 0x590080, 0x8000, 1953125, True)
    ok &= space_case("112_32GB_typ", FW112, 0x590080, 0x8000, 976562, True)
    ok &= space_case("112_16GiB_edge", FW112, 0x590080, 0x8000, 0x00080000, True)
    ok &= space_case("112_below_16GiB_3ffff800", FW112, 0x590080, 0x8000, 0x0007FFFF, True)
    ok &= space_case("112_small_00010000", FW112, 0x590080, 0x1000, 0x100, True)
    ok &= space_case("112_mdh_nonzero", FW112, 0x590080, 0x00100000, 0x00020000, True)
    ok &= space_case("112_zero", FW112, 0x590080, 0x8000, 0, True)
    # B3000111 原版内联段 对照
    ok &= space_case("111_64GB_typ_orig", FW111, 0x153C94, 0x8000, 1953125, False)
    ok &= space_case("111_edge_80000000", FW111, 0x153C94, 0x8000, 0x00100000, False)
    ok &= space_case("111_below_7ffff800", FW111, 0x153C94, 0x8000, 0x000FFFFF, False)
    return ok


def run_ui():
    log("\n== E. 菜单 UI VNC 抓帧（-bios B3000112.bin） ==")
    script = QFR / "tools" / "probe_vram_vnc.sh"
    env = dict(os.environ)
    env["FW"] = str(FW112)
    try:
        p = subprocess.run(["bash", str(script)], cwd=str(QFR), env=env,
                           capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return check("VNC UI 两个画面断言", False, "TIMEOUT")
    out = p.stdout + p.stderr
    for l in out.splitlines():
        if "PASS" in l or "FAIL" in l or "VNC 抓帧" in l:
            log("  " + l.strip())
    ok = p.returncode == 0 and out.count("VNC 真实画面端到端断言通过") >= 2
    return check("VNC UI：playlist(136361) + display_opts(191972)", ok)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-ui", action="store_true")
    ap.add_argument("--skip-parity", action="store_true")
    args = ap.parse_args()
    if not QEMU.exists():
        log("找不到 qemu-system-fr: %s" % QEMU)
        return 2
    if not FW111.exists() or not FW112.exists():
        log("找不到固件: %s / %s（B3000112.bin 请从 GitHub Release 下载，或用 D300_FW112 指定）" % (FW111, FW112))
        return 2
    ok = static_checks()
    ok &= run_natural()
    if not args.skip_parity:
        ok &= run_parity()
    ok &= run_space()
    if not args.skip_ui:
        ok &= run_ui()
    fails = [n for n, r in RESULTS if not r]
    log("\n== 汇总：%d/%d PASS ==" % (len(RESULTS) - len(fails), len(RESULTS)))
    if fails:
        log("FAIL: " + ", ".join(fails))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

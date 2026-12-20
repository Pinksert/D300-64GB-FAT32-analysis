#!/usr/bin/env python3
"""只读检测 MBR/FAT32 CF 卡是否符合 Nikon D300 v1.11（原版）挂载与 Func B 条件，
并计算零填充 BPB_FATSz32 推荐参数。

用法示例:
  1) 检测镜像或磁盘（只读）:
     python3 check_d300_fat32.py card.img
     python3 check_d300_fat32.py /dev/sdb          # Linux/WSL 可能需要 sudo
     python3 check_d300_fat32.py \\\\.\\PhysicalDrive2  # Windows 管理员终端

  2) 仅检测导出的 512 字节 FAT32 VBR/PBR 扇区:
     python3 check_d300_fat32.py --vbr-only pbr.bin

  3) 仅按分区总扇区数计算零填充推荐参数:
     python3 check_d300_fat32.py --calc 125040640
"""
import argparse
import struct
import sys


def ceil_div(a: int, b: int) -> int:
    return (a + b - 1) // b


def solve_zero_pad(tot_sec: int, spc: int = 64, bps: int = 512, num_fats: int = 2,
                   part_start: int = 2048, align: int = 64):
    """寻找满足 BPB_FATSz32 == ceil((total_clusters + 1) / eps) 的零填充参数。
    先尝试让 (part_start + rsvd + num_fats * fat_sz) 按 align 扇区对齐；
    若范围内无解，则退回不强求对齐的最接近解。
    """
    eps = bps // 4
    # 从最小保留扇区 32 开始扫描
    first_any = None
    for rsvd in range(32, 32 + 4096):
        # 迭代不动点求 fat_sz
        data_sec = tot_sec - rsvd
        if data_sec <= 0:
            break
        fat_sz = max(1, ceil_div(data_sec // spc + 1, eps))
        for _ in range(8):
            data_start = rsvd + num_fats * fat_sz
            if data_start >= tot_sec:
                fat_sz = -1
                break
            total_clusters = (tot_sec - data_start) // spc
            new_fat_sz = ceil_div(total_clusters + 1, eps)
            if new_fat_sz == fat_sz:
                break
            fat_sz = new_fat_sz
        if fat_sz <= 0:
            continue
        data_start = rsvd + num_fats * fat_sz
        total_clusters = (tot_sec - data_start) // spc
        if ceil_div(total_clusters + 1, eps) != fat_sz:
            continue
        if first_any is None:
            first_any = (rsvd, fat_sz, total_clusters, data_start)
        if (part_start + data_start) % align == 0:
            return (rsvd, fat_sz, total_clusters, data_start, True)
    if first_any is not None:
        return (*first_any, False)
    return None


def inspect_bpb(vbr: bytes, part_start: int = 0):
    if len(vbr) < 512:
        raise ValueError(f"VBR 长度不足 512 字节: {len(vbr)}")
    sig = struct.unpack_from("<H", vbr, 510)[0]
    bps = struct.unpack_from("<H", vbr, 11)[0]
    spc = vbr[13]
    rsvd = struct.unpack_from("<H", vbr, 14)[0]
    num_fats = vbr[16]
    tot16 = struct.unpack_from("<H", vbr, 19)[0]
    tot32 = struct.unpack_from("<I", vbr, 32)[0]
    fat_sz16 = struct.unpack_from("<H", vbr, 22)[0]
    fat_sz32 = struct.unpack_from("<I", vbr, 36)[0]
    root_clus = struct.unpack_from("<I", vbr, 44)[0]
    fsinfo = struct.unpack_from("<H", vbr, 48)[0]
    fs_type_str = vbr[82:90].decode("ascii", errors="replace").strip()

    tot_sec = tot32 if tot32 != 0 else tot16
    fat_sz = fat_sz32 if fat_sz16 == 0 else fat_sz16

    print("=== FAT32 BPB 参数 ===")
    print(f"  引导签名        : 0x{sig:04X} ({'OK' if sig == 0xAA55 else '异常，应为 0xAA55'})")
    print(f"  文件系统标识    : '{fs_type_str}'")
    print(f"  逻辑扇区 (BPS)  : {bps} B")
    print(f"  每簇扇区 (SPC)  : {spc} ({spc * bps // 1024 if bps else 0} KB/簇)")
    print(f"  保留扇区 (Rsvd) : {rsvd}")
    print(f"  FAT 份数        : {num_fats}")
    print(f"  总扇区 (TotSec) : {tot_sec} ({tot_sec * bps / (1024**3):.2f} GiB)")
    print(f"  BPB_FATSz32     : {fat_sz}")
    print(f"  RootClus/FSInfo : {root_clus} / {fsinfo}")

    issues = []
    if sig != 0xAA55:
        issues.append("VBR 结尾签名不是 0x55AA")
    if bps != 512:
        issues.append(f"逻辑扇区不是 512 B（当前 {bps} B）")
    if spc == 0:
        issues.append("每簇扇区数为 0")
        return issues
    if tot_sec > 0x04000000 and spc != 64:
        issues.append(f"容量 >32 GiB 但簇大小不是 32 KB（当前 {spc} 扇区/簇，建议 64）")
    if num_fats == 0:
        issues.append("FAT 份数为 0")
        return issues
    if fat_sz16 != 0:
        issues.append("BPB_FATSz16 非零（不是标准 FAT32）")

    # D300 v1.11 挂载与 Func B 公式 (0x001B28A2..0x001B28DE)
    data_start = rsvd + num_fats * fat_sz
    data_sectors = tot_sec - data_start
    total_clusters = data_sectors // spc
    total_fat_entries = total_clusters + 1
    eps = bps // 4
    real_fat_secs = ceil_div(total_fat_entries, eps)
    padding = fat_sz - real_fat_secs

    print("\n=== D300 v1.11 兼容性核对 ===")
    print(f"  data_start      : {data_start} (相对分区起点)")
    print(f"  total_clusters  : {total_clusters}")
    print(f"  total_fat_ent   : {total_fat_entries} (D300 阈值 >= 0xFFF5={0xFFF5})")
    print(f"  有效 FAT 扇区数 : {real_fat_secs} (= ceil({total_fat_entries} / {eps}))")
    print(f"  BPB_FATSz32     : {fat_sz}")
    print(f"  尾部填充扇区数  : {padding}")

    data_bytes = data_sectors * bps
    if data_bytes >= (32 * 1024**3):
        issues.append(
            f"数据区容量达 {data_bytes / (1024**3):.2f} GiB (>= 32 GiB)：零填充只解决 Func B 误计，"
            "原版 D300 v1.11 仍会因 g_free_16b (0x9F5905CC) 有符号溢出持续显示 FULL；"
            "不刷固件须缩至 < 32 GiB（实测 <= 31 GB），或刷入 v3 补丁。"
        )
    if total_fat_entries < 0xFFF5:
        issues.append(f"簇数过少 ({total_fat_entries} < 65525)，D300 FAT32 挂载将返回 0x80001006")
    if padding > 0:
        issues.append(
            f"检测到 {padding} 个 FAT 尾部填充扇区！原版 D300 Func B 将越界读入填充区"
        )
    elif padding < 0:
        issues.append(f"BPB_FATSz32 ({fat_sz}) 小于所需有效扇区数 ({real_fat_secs})，BPB 损坏")

    if not issues:
        print("\n结论: [PASS] 符合原版 D300 v1.11 的 MBR/FAT32 挂载与 Func B 零填充条件。")
    else:
        print("\n结论: [WARN] 发现以下潜在不兼容项:")
        for i, msg in enumerate(issues, 1):
            print(f"  {i}. {msg}")
        if padding != 0 or spc != 64:
            print_recommendation(tot_sec, spc=64, bps=512, num_fats=2, part_start=part_start or 2048)
    return issues


def print_recommendation(tot_sec: int, spc: int = 64, bps: int = 512,
                         num_fats: int = 2, part_start: int = 2048):
    res = solve_zero_pad(tot_sec, spc=spc, bps=bps, num_fats=num_fats, part_start=part_start)
    if res is None:
        print("\n未能找到满足零填充的保留扇区组合，可尝试微调分区总扇区数。")
        return
    rsvd, fat_sz, clusters, data_start, aligned = res
    align_note = "已按 64 扇区(32KB)对齐" if aligned else "未强制 64 扇区对齐"
    print(f"\n=== 零填充推荐参数（{align_note}） ===")
    print(f"  part_start      : {part_start}")
    print(f"  TotSec32        : {tot_sec} ({tot_sec * bps / (1024**3):.2f} GiB)")
    print(f"  BPS / SPC       : {bps} B / {spc} ({spc * bps // 1024} KB/簇)")
    print(f"  RsvdSecCnt      : {rsvd}")
    print(f"  BPB_FATSz32     : {fat_sz} (== ceil(({clusters}+1)/{bps//4}), 零填充)")
    print(f"  data_start      : {data_start} (LBA {part_start + data_start})")
    print(f"  参考命令 (Linux/WSL, 注意替换设备名并先备份数据):")
    print(f"    mkfs.vfat -F 32 -s {spc} -S {bps} -R {rsvd} /dev/sdX1")
    if (clusters * spc * bps) >= (32 * 1024**3):
        print("  [WARN] 数据区 >= 32 GiB：零填充仅解决 Func B 误计，原版 D300 v1.11 仍会触发 FULL；")
        print("         不刷固件须缩至 < 32 GiB（实测 <= 31 GB），或刷入 v3 补丁。")
    print(f"  提示: 格式化后请再跑一次本脚本确认尾部填充扇区数为 0。")


def main():
    ap = argparse.ArgumentParser(description="只读检测 FAT32 CF 卡是否符合原版 D300 v1.11 要求")
    ap.add_argument("target", nargs="?", help="镜像文件、设备路径或 VBR 文件")
    ap.add_argument("--vbr-only", action="store_true", help="将输入文件直接当作 512 字节 FAT32 VBR/PBR")
    ap.add_argument("--calc", type=int, metavar="TOTAL_SECTORS", help="仅按分区总扇区数计算零填充参数")
    ap.add_argument("--part-start", type=int, default=2048, help="计算模式下的分区起始 LBA（默认 2048）")
    args = ap.parse_args()

    if args.calc is not None:
        print_recommendation(args.calc, part_start=args.part_start)
        return 0

    if not args.target:
        ap.print_help()
        return 1

    with open(args.target, "rb") as f:
        sec0 = f.read(512)
        if args.vbr_only:
            inspect_bpb(sec0, part_start=args.part_start)
            return 0

        sig = struct.unpack_from("<H", sec0, 510)[0]
        print(f"=== MBR 分区表检测 ({args.target}) ===")
        print(f"  MBR 签名: 0x{sig:04X} ({'OK' if sig == 0xAA55 else '异常'})")
        if sig != 0xAA55:
            print("  错误: 非有效 MBR/VBR 签名。")
            return 2

        parts = []
        for idx in range(4):
            ent = sec0[446 + idx * 16 : 446 + (idx + 1) * 16]
            ptype = ent[4]
            lba_start = struct.unpack_from("<I", ent, 8)[0]
            lba_count = struct.unpack_from("<I", ent, 12)[0]
            if ptype != 0:
                parts.append((idx + 1, ptype, lba_start, lba_count))

        if not parts:
            print("  未检测到 MBR 分区项，尝试按无分区(superfloppy) FAT32 VBR 解析...")
            inspect_bpb(sec0, part_start=0)
            return 0

        for idx, ptype, lba_start, lba_count in parts:
            print(f"  分区 {idx}: type=0x{ptype:02X}, start={lba_start}, sectors={lba_count} "
                  f"({lba_count * 512 / (1024**3):.2f} GiB)")

        if any(p[1] == 0xEE for p in parts):
            print("\n结论: [WARN] 检测到 GPT 分区表（保护性 MBR 类型 0xEE）！D300 只支持 MBR，请改为 MBR + FAT32。")
            return 2
        if len(parts) > 1:
            print("  提示: 存在多个分区，以下仅检测第 1 个分区。")

        _, ptype, lba_start, _ = parts[0]
        if ptype not in (0x0B, 0x0C):
            print(f"  提示: 分区类型 0x{ptype:02X} 非典型 FAT32（常见为 0x0C LBA 或 0x0B）。")

        f.seek(lba_start * 512)
        vbr = f.read(512)
        print("")
        inspect_bpb(vbr, part_start=lba_start)
    return 0


if __name__ == "__main__":
    sys.exit(main())

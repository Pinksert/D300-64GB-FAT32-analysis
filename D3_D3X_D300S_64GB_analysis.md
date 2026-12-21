# D3 / D3X / D300S 的 64 GB CF 卡（FAT32）支持代码分析

> 分析日期：2026-12-19
> 状态：静态反汇编与跨机型指令级比对完成；D3X / D300S 的 2010 年旧版包与 D3 v2.02 均未取得，2010-01-06 同步引入修复属于与官方发布记录相符的推断而非样本直接证实（详见 §5 / §7 / §9）。

---

## 1. 结论摘要

1. **64 GB 支持全部位于 B 固件（`BD3_*` / `BD3X*` / `b810_*`）的 FAT 模块**，A 固件中没有 FAT/卡文件系统代码，也没有该特征字节。
2. 四款机型（D700、D3、D3X、D300S）修复后的 `Func A`（FAT16 反向空闲簇扫描）与 `Func B`（FAT32 反向空闲簇扫描）是**同一份源码的同一份机器码**：
   - 把基址、函数地址等绝对地址归一化后，D700 v1.02、D3 v2.03、D3X B v1.02、D300S B v1.02 的 `Func A`（`0x84A` 字节，914 条指令）**逐指令完全一致（0 差异）**。
   - `Func B` 同样一致（全函数比对 `0x96E` 字节、1041 条指令 0 差异；旧版 `0x95C` 字节、1034 条指令在漏洞组间亦 0 差异）。
3. 修复内容与 D700 v1.02 完全同源：**重写反向空闲簇扫描函数，用 `total_fat_entries` 反推真实 FAT 表扇区数**，替代原先直接取 `BPB_FATSz32`（含对齐填充）的错误做法：
   - 旧：`n_secs = vol->fat_sectors (+0x40)`
   - 新：`n_secs = (total_fat_entries + eps - 1) / eps`（`__udiv32`），`eps = *(uint16_t *)(vol + 0x36)`
   - `rem_ents = total_fat_entries % (eps * 32)` 保留，改用 `__umod32`
4. 两个扫描函数各自增加 **`0x12` = 18 字节**（合计 +36 字节）：`Func A`（FAT16）由旧版 **`0x838` 字节（907 条指令）变为 `0x84A` 字节（914 条指令）**；`Func B`（FAT32）由旧版 **`0x95C` 字节（1034 条指令）变为 `0x96E` 字节（1041 条指令）**。这与 D700 分析中“两处各 +18 B”的结论一致。
5. 修复前代码（D3 v2.01 B 已实测）与 D700 v1.01、D300 v1.11 的旧函数**逐指令完全一致**，均含同一个 36 字节漏洞特征：
   `c48d0001c40d00028b18a6288b89ac198b91b0513ff1c36dc1f1010b8219b45bc58d0004`
6. 修复后函数入口统一具有 16 字节固定序言：
   `b750a6c03f60c36d0105c58d3f750004`

---

## 2. 固件与地址映射

### 2.1 已取得的固件模块

| 机型/版本 | 模块 | 大小 | SHA-256 | 说明 |
|---|---|---:|---|---|
| D3 v2.01 | `AD3_0201.bin` | `0x80002` | `dd9366a85d503957bc7519f3c954897befcf5e73d3e64180ef1840e66974f648` | 升级前 A 固件，无 FAT 代码 |
| D3 v2.01 | `BD3_0201.bin` | `0x700000` | `006eb032850b54415927634cdfc80d473a4f5e398ee120b63fc1920b0e4bd97e` | **升级前 B 固件：含漏洞函数** |
| D3 v2.03 | `AD3_0203.bin` | `0x80002` | `afc28972c292e42652aa47e49b18e37631c9cbc2de20c1e242fad1cadb920e52` | A 固件 |
| D3 v2.03 | `BD3_0203.bin` | `0x700000` | `982bee9e27582fed9cdbf80234e9190a0b39b47b37cc623433266ed33c9c3575` | **已含 64 GB 修复的 B 固件** |
| D3X 包 V1.02（A1.01/B1.02，2013-04 发布） | `AD3X0101.bin` | `0x80002` | `7d7bac66b18cfde4b3b023ad82a3726c49a61324d4d4139a4fe92469ee513a9f` | 2013 V1.02 包内 A1.01 模块（A1.01 版本号沿用自 2010-01-06 D3X v1.01 更新；本次未取得 2010 原包） |
| D3X 包 V1.02（A1.01/B1.02，2013-04 发布） | `BD3X0102.bin` | `0x700000` | `fa5c97d2787668211612ed590f2c433460e25e670fb00615f89f070f19a74297` | 2013 V1.02 包内 B1.02 模块（`Ver.1.02a D3X 2013/03/13`，800mm 更新；含 64 GB 修复，非 2010 更新包原件） |
| D300S v1.02（解密容器） | `a810_010200.bin` | `0x80002` | `5497cc40cec05194eb55ab7805de07d4188a916120851b0b1edc65d4c995af9c` | A 固件，无 FAT 代码 |
| D300S v1.02（解密容器） | `b810_102_.bin` | `0x700000` | `8f39624bcc8f8a852b24e531c85c308b1d9996adddae0f7ef402cd7b32566694` | **已含 64 GB 修复的 B 固件** |

> D300S 官方 `D300S102.bin`（`0x780082` 字节）不是明文镜像，而是 Nikon XOR 容器；用 `Nikon-DSLR-AF-P-Fujitsu-FR/tools/nikon_fw.py` 解密后得到上表 A/B 两个模块，CRC-16 校验均通过。
>
> 版本串实测：`BD3_0201` = `Ver.2.01A D3 2008/12/05`；`BD3_0203` = `Ver.2.03a D3 2013/03/13`；`BD3X0102` = `Ver.1.02a D3X 2013/03/13`；`b810_102_` = `Ver.1.02 D300S 2013/04/11`。官方发布记录：2010-01-06 的 64 GB 更新为 D3 v2.02、D3X v1.01、D300S v1.01、D700 v1.02；2013 年的 800mm 更新为 D3 v2.03、D3X v1.02（A1.01/B1.02）、D300S v1.02（A1.02/B1.02）。

### 2.2 地址映射

- D3 / D3X / D300S 的独立 B 镜像（`0x700000` 字节）：
  `vaddr = file_off + 0x40000`（`file_off` 为独立 B 模块内偏移；下文同时给 `foff` 与 `vaddr`）。
- D700 单文件 `D700_xxxx.bin`（`0x780002` 字节）= `A(0x80002 字节) + B(0x700000 字节)`，B 模块从文件偏移 `0x80002` 开始，因此：
  `vaddr = (file_off - 0x80002) + 0x40000 = file_off - 0x40002`。

---

## 3. 升级前旧版 B 固件（D3 v2.01 实测）

### 3.1 位置

| 项目 | 值 |
|---|---|
| 文件 | `BD3_0201.bin` |
| `g_volumes[]` 基址 | `0x871D3364`（`0x60` 字节/卷） |
| Func A（FAT16） | `foff 0x17AC62` / `vaddr 0x1BAC62`，大小 `0x838` |
| Func A 漏洞特征位置 | `foff 0x17AC7A` / `vaddr 0x1BAC7A` |
| Func B（FAT32） | `foff 0x17B49A` / `vaddr 0x1BB49A` |
| Func B 漏洞特征位置 | `foff 0x17B4B2` / `vaddr 0x1BB4B2` |
| 旧版取模辅助函数 `__umod32` | `vaddr 0x1C0D10` / `foff 0x180D10` |
| A 固件 | `AD3_0201.bin` 中无 FAT 代码 / 无特征字节 |

### 3.2 关键反汇编（旧版，漏斗代码）

```text
0017ac6a  LD      @(R14, 0x18), R0      ; R0 = volume index
0017ac6c  LDI     #0x60, R1
0017ac6e  MUL     R1, R0
0017ac70  LDI     #0x871D3364, R12      ; g_volumes
0017ac76  MOV     MDL, R0
0017ac78  ADD     R12, R0               ; R0 = &g_volumes[idx]
0017ac7a  LDI     #0x48, R13            ; +0x48 fat_start_sector
0017ac7c  LD      @(R13, R0), R1
0017ac7e  LDI     #0x40, R13            ; +0x40 fat_sectors (BPB_FATSz32)
0017ac80  LD      @(R13, R0), R2
0017ac82  MOV     R1, R8
0017ac84  ADD     R2, R8                ; R8 = fat_start + fat_sectors
0017ac86  MOV     R8, R9
0017ac88  SUB     R1, R9                ; R9 = fat_sectors  ← 含对齐填充
0017ac8a  MOV     R9, R1
0017ac8c  LSR     #5, R1
0017ac8e  ST      R1, @(R14, -4)        ; n_secs >> 5
0017ac90  LDI     #0x36, R13            ; +0x36 entries_per_sector (eps)
0017ac92  LDI     #0x1F, R1
0017ac94  LDUH    @(R13, R0), R11       ; R11 = eps
0017ac96  AND     R1, R9                ; n_secs & 31
0017ac98  LSL     #5, R11               ; R11 = eps * 32
0017ac9a  LDI     #0x58, R13            ; +0x58 total_fat_entries
0017ac9c  LD      @(R13, R0), R4
0017ac9e  LDI     #0x001C0D10, R12      ; __umod32
0017aca4  CALL:D  @R12
0017aca6  MOV     R11, R5               ; delay slot: divisor = eps*32
...
0017acae  ST      R4, @(R14, -0x10)     ; rem_ents = total_fat_entries % (eps*32)
```

**错误点**：`R9 = vol->fat_sectors`（`+0x40`）。当格式化工具把 `BPB_FATSz32` 向上对齐放大时，该长度包含全零填充扇区；而 `rem_ents = total_fat_entries % (eps*32)` 是按真实有效表项算的，两者不匹配，导致反向扫描越过真实 FAT 末尾、把全零填充区当成空闲簇统计。

---

## 4. 修复后的 B 固件（跨机型同一份代码）

### 4.1 各机型定位汇总

| 机型版本 | B 镜像 | `g_volumes` 基址 | Func A (`vaddr` / `foff`) | Func B (`vaddr` / `foff`) | `__udiv32` (`vaddr` / `foff`) | `__umod32` (`vaddr` / `foff`) |
|---|---|---:|---|---|---|
| D3 v2.03 | `BD3_0203.bin` | `0x871D368C` | `0x1BCE5A` / `0x17CE5A` | `0x1BD6A4` / `0x17D6A4` | `0x1C0F74` / `0x180F74` | `0x1C1058` / `0x181058` |
| D3X B1.02 | `BD3X0102.bin` | `0xBF340BF4` | `0x1BFEAA` / `0x17FEAA` | `0x1C06F4` / `0x1806F4` | `0x1C3FA8` / `0x183FA8` | `0x1C408C` / `0x18408C` |
| D300S B1.02 | `b810_102_.bin` | `0x9F92DA54` | `0x1E3882` / `0x1A3882` | `0x1E40CC` / `0x1A40CC` | `0x1E7980` / `0x1A7980` | `0x1E7A64` / `0x1A7A64` |
| （参照）D700 v1.02 | `D700_0102.bin` | `0x9F048E50` | `0x1B56BE` / `0x1F56C0` | `0x1B5F08` / `0x1F5F0A` | `0x1B822A` / `0x1F822C` | `0x1B830E` / `0x1F8310` |

> D700 的 `file_off` 为单文件内偏移；其 B 模块内偏移 = `file_off - 0x80002`。

### 4.2 修复函数序言（D3 v2.03 B 实测）

```text
0017ce5a  STM0    (R6, R5, R4)
0017ce5c  STM1    (R11, R10, R9, R8)
0017ce5e  ST      RP, @-R15
0017ce60  ENTER   #0x2C
0017ce62  LD      @(R14, 0x18), R0      ; volume index
0017ce64  LDI     #0x60, R1
0017ce66  MUL     R1, R0
0017ce68  LDI     #0x871D368C, R12      ; g_volumes
0017ce6e  MOV     MDL, R0               ; (prologue 特征起点)
0017ce70  ADD     R12, R0
0017ce72  ST      R0, @(R14, -0x28)
0017ce74  LDI     #0x36, R13            ; eps
0017ce76  LDUH    @(R13, R0), R5
0017ce78  LDI     #0x58, R13            ; total_fat_entries
0017ce7a  ST      R5, @(R14, -0x24)
0017ce7c  LD      @(R13, R0), R4
0017ce7e  MOV     R5, R0                ; R0 = eps
0017ce80  ST      R4, @(R14, -0x20)
0017ce82  ADD     #0xF, R0              ; 4-bit 有符号立即数 = -1 → R0 = eps - 1
0017ce84  LDI     #0x001C0F74, R12      ; __udiv32
0017ce8a  CALL:D  @R12
0017ce8c  ADD     R0, R4                ; delay slot: R4 = total + eps - 1
0017ce8e  LD      @(R14, -0x28), R0     ; R0 = &g_volumes[idx]
0017ce90  LDI     #0x48, R13            ; fat_start_sector
0017ce92  LD      @(R13, R0), R8
0017ce94  MOV     R4, R0                ; R4 = n_secs = ceil(total / eps)
0017ce96  ADD     R4, R8                ; R8 = fat_start + n_secs
0017ce98  LSR     #5, R0
0017ce9a  ST      R0, @(R14, -4)        ; n_secs >> 5
0017ce9c  LDI     #0x1F, R0
0017ce9e  MOV     R4, R9
0017cea0  LD      @(R14, -0x24), R11    ; eps
0017cea2  AND     R0, R9                ; n_secs & 31
0017cea4  LSL     #5, R11               ; eps * 32
0017cea6  LD      @(R14, -0x20), R4     ; total_fat_entries
0017cea8  LDI     #0x001C1058, R12      ; __umod32
0017ceae  CALL:D  @R12
0017ceb0  MOV     R11, R5               ; delay slot: divisor = eps*32
...
```

> 反汇编输出中 `ADD #0xF, R0` 的 `0xF` 是 4 位有符号立即数 `-1`（FR 编译器 `ADD2 #-1, Rn`；与 D700 补丁 stub 中的 `a5 f4` 为同一类指令）。等效公式见下。

### 4.3 修复算法（可读伪代码）

```c
typedef struct Volume {
    /* ... */
    uint16_t entries_per_sector;  /* +0x36  eps */
    uint32_t fat_sectors;         /* +0x40  BPB_FATSz32（可能含对齐填充） */
    uint32_t total_fat_entries;   /* +0x58  total_clusters + 1 */
    /* ... */
} Volume;

/* 修复后：用于反向扫描的 FAT 有效长度 */
uint32_t eps      = vol->entries_per_sector;           /* 512B 扇区 FAT32 时为 128 */
uint32_t total    = vol->total_fat_entries;
uint32_t n_secs   = __udiv32(total + eps - 1, eps);    /* ceil(total / eps) */
uint32_t fat_base = vol->fat_start_sector;             /* +0x48 */
uint32_t scan_end = fat_base + n_secs;                 /* fat_start + n_secs */
uint32_t n_hi     = n_secs >> 5;                       /* local[-4] */
uint32_t n_lo     = n_secs & 0x1F;                     /* R9 */
uint32_t eps32    = eps << 5;                          /* eps * 32 */
uint32_t rem_ents = __umod32(total, eps32);            /* total % (eps*32) */
```

与旧版唯一实质差别：
- 旧：`n_secs = vol->fat_sectors`（`+0x40`）
- 新：`n_secs = ceil(vol->total_fat_entries / eps)`（`__udiv32`）

---

## 5. 跨机型/跨版本指令级比对结果

将绝对地址、立即数地址归一化后，用 MAME 的 Fujitsu FR 反汇编码器逐条比对：

| 比对组 | 函数 | 字节数 | 指令数 | 归一化差异 |
|---|---|---:|---:|---:|
| 漏洞组：D700 v1.01 / D300 v1.11 / D3 v2.01 B | Func A | `0x838` | 907 | **0** |
| 漏洞组：D700 v1.01 / D300 v1.11 / D3 v2.01 B | Func B | `0x95C` | 1034 | **0** |
| 修复组：D700 v1.02 / D3 v2.03 B / D3X B1.02 / D300S B1.02 | Func A | `0x84A` | 914 | **0** |
| 修复组：D700 v1.02 / D3 v2.03 B / D3X B1.02 / D300S B1.02 | Func B | `0x96E` | 1041 | **0** |

结论（分证据层级）：
- **可直接证实**：修复后的终态 FAT 函数在 D700 v1.02 / D3 v2.03 / D3X B1.02 / D300S B1.02 间逐指令一致，说明它们来自**同一份 FAT 模块源码**（同源代码谱系）。
- **可直接证实（2010 前后）**：仅 D700 v1.01 → v1.02（2008/11/14 → 2009/12/25，2010-01-06 发布）显示 `n_secs` 由 `fat_sectors` 改为 `ceil(total_fat_entries / eps)` 及对应重写。
- **只能推断**：D3 样本为 v2.01（2008/12/05）与 v2.03（2013/03/13），缺 2010 年 v2.02；D3X / D300S 仅有 2013 年终态（分别为 2013/03/13、2013/04/11 构建的 800mm 更新包），缺 2010 年 v1.01 包。因此“2010-01-06 的 64 GB 更新把这份共享模块统一升级”是与官方发布记录相符的推断，不能由本仓库样本单独证实。
- 版本对应应更正为：D700 v1.01→v1.02（2010）；D3 v2.01（旧）→v2.02（2010 64 GB 更新，未取得）→v2.03（2013 800mm，已实测含修复）；D3X v1.00/B1.00（旧）→v1.01（2010 64 GB 更新，未取得）→v1.02（2013 800mm，A1.01/B1.02，已实测含修复）；D300S v1.00（旧）→v1.01（2010 64 GB 更新，未取得）→v1.02（2013 800mm，A1.02/B1.02，已实测含修复）。

---

## 6. 特征字节与快速定位

```text
# 旧版（漏洞）36 字节特征，出现在 Func A / Func B 内部
c48d0001c40d00028b18a6288b89ac198b91b0513ff1c36dc1f1010b8219b45bc58d0004

# 修复版 16 字节序言特征（函数入口 +0x14 处），每个修复文件出现 2 次
b750a6c03f60c36d0105c58d3f750004
```

各文件命中位置（`file_off`）：

| 文件 | 漏洞特征 | 修复序言特征 |
|---|---|---|
| `D700_0101.bin` | `0x1F362E`, `0x1F3E66` | — |
| `D700_0102.bin` | — | `0x1F56D4`, `0x1F5F1E` |
| `B3000111.bin` | `0x170712`, `0x170F4A` | — |
| `BD3_0201.bin` | `0x17AC7A`, `0x17B4B2` | — |
| `BD3_0203.bin` | — | `0x17CE6E`, `0x17D6B8` |
| `BD3X0102.bin` | — | `0x17FEBE`, `0x180708` |
| `a810_010200.bin`（D300S A） | — | — |
| `b810_102_.bin`（D300S B） | — | `0x1A3896`, `0x1A40E0` |

---

## 7. 限制与未决项

1. **D3X 2010 年 v1.01 包（A1.01/B1.01）及更早 v1.00 未取得**：仓库只有 2013 V1.02 包（A1.01/B1.02，B 构建于 2013/03/13）。因此不能对 D3X 做 2010 前后的直接 before/after 二进制 diff；只能确认 2013 终态 B1.02 含修复，且其 FAT 函数与 D3 v2.03 B 逐指令一致。“2010 v1.01 引入修复”仅由官方发布记录（2010-01-06 D3X v1.01 增加 64 GB 支持）与同源代码推断，**不能把 2013 B1.02 当 64 GB 修复版**。
2. **D300S 2010 年 v1.01 包未取得**：仓库只有 2013 年 v1.02 包（B 构建于 2013/04/11），同样未做直接 before/after；已实测 v1.02 B 含修复且与 D3/D3X/D700 修复代码逐指令一致，但无法由样本定位修复引入版本。
3. **D3 v2.02 未单独取得**：官方 2010-01-06 64 GB 更新版本为 v2.02，本次比对使用 2008 年 v2.01 旧版与 2013 年 v2.03（800mm 更新版）；v2.03 保留了该修复且函数体与同期的 D3X B1.02 一致，因此推测修复在 v2.02 引入，但无法排除 2013 年 v2.03 才引入的可能。
4. 未做真机/仿真运行验证（D3/D3X/D300S 无对应仿真工程）；结论基于静态反汇编与指令归一化比对。

---

## 8. 复现命令

```bash
# 反汇编某段 FR 代码（frtool/frdis.exe 可用 w64devkit 编译 frdasm.cpp）
./frtool/frdis.exe xD3_203/D3Update/BD3_0203.bin 17ce5a 17d6ba

# 搜索漏洞与修复特征（Python）
python - <<'PY'
bug = bytes.fromhex("c48d0001c40d00028b18a6288b89ac198b91b0513ff1c36dc1f1010b8219b45bc58d0004")
fix = bytes.fromhex("b750a6c03f60c36d0105c58d3f750004")
for f in ["D700_0102.bin", "xTmp/BD3_0203.bin", "xTmp/BD3X0102.bin", "xTmp/b810_102_.bin"]:
    d = open(f, "rb").read()
    print(f, [hex(i) for i in range(len(d)) if d.startswith(fix, i)])
PY
```


---

## 9. 重大补充：跨机型 `g_free_16b`（`lsr #0x4` → `lsr #0x6`）与全引用核验

在前述 `Func A` / `Func B`（`BPB_FATSz` 尾扇区填充）之外，本次对仓库 `firmware/` 中 4 份固件镜像做交叉核验，确认**这些样本均含第二处修复**（避免剩余空间 > 32 GiB 时有符号 `int32_t` 溢出触发 `0x2779` `FULL`）。注意：直接 before/after 证据仅 D700 v1.01→v1.02 与 D3 v2.01→v2.03（跨 2008→2013）；D3X B1.02、D300S B1.02 是 2013 年终态样本，只能证明含该修复（详见 §5/§7）：

| 机型 / 固件 | 剩余空间右移（单位） | 有符号上限 | `0x30CD` 命中 | `0x0C33` 命中 | 关键地址（`vaddr`） |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **D3 v2.01** (`BD3_0201.bin`) | `lsr #0x4`（16 B）×4 | 32 GiB | **3** | 0 | 写入：`0x153E5C`, `0x153E8E`, `0x153EF2`, `0x153F24`；阈值：`0x1631F6`, `0x163212`, `0x163C8C` |
| **D3 v2.03** (`BD3_0203.bin`) | **`lsr #0x6`**（64 B）×4 | **128 GiB** | 0 | **3** | 写入：`0x153EF0`, `0x153F22`, `0x153F86`, `0x153FB8`；阈值：`0x1632A0`, `0x1632BC`, `0x163D36` |
| **D3X B1.02**（2013 终态，`BD3X0102.bin`） | **`lsr #0x6`**（64 B）×4 | **128 GiB** | 0 | **3** | 写入：`0x1563F6`, `0x156428`, `0x15648C`, `0x1564BE`；阈值：`0x165922`, `0x16593E`, `0x1663B8` |
| **D300S B1.02**（2013 终态，`b810_102_.bin`） | **`lsr #0x6`**（64 B）×4 | **128 GiB** | 0 | **3** | 写入：`0x162D7A`, `0x162DAC`, `0x162E10`, `0x162E42`；阈值：`0x173B90`, `0x173BB2`, `0x174694` |

- 4 份固件中 `ldi:20 #0x2779, rN` 命中数均为 **11 处**；所有 `0x30CD`（v2.01）与 `0x0C33`（修复版）均紧接 `cmp r1, r0; bgt +3; ldi:20 #0x2779, r4`，满足 `0x30CD >> 2 = 0x0C33`（右移截断，`0x0C33 × 4 = 0x30CC`，较 `0x30CD` 少 1 个旧 16 B 单位，非精确整除）。

### 9.1 D3 v2.01 → v2.03 全局数组 `0x871B3DEC` 对照（4 处写入指令 + 7 处字面量/阈值引用，统一取指令起始地址）

| 位置（v2.01 → v2.03） | v2.01 指令（16 B 单位） | v2.03 指令（64 B 单位） | 变化说明 |
| :--- | :--- | :--- | :--- |
| 写入 4 处（`0x153E5C..` → `0x153EF0..`） | `lsr #0x4, r0` | `lsr #0x6, r0` | ÷4，上限 32 GiB → 128 GiB |
| `0x157CF2` → `0x157D88` | `ldi:20 #0x8000, r1`（512 KB） | `ldi:20 #0x2000, r1`（512 KB） | **÷4 精确** |
| `0x16352C/34` → `0x1635D6/DE` | `add2 #-6, r1` / `add2 #-6, r0` | `add2 #-1, r1` / `add2 #-1, r0` | **÷4 取整** |
| `0x163C8C` → `0x163D36` | `ldi:20 #0x30CD, r1`（~195 KB） | `ldi:20 #0x0C33, r1`（~195 KB） | **`>> 2` 取整/截断（非整除）**（`FULL` 阈值，`0x0C33×4=0x30CC`） |
| `0x2413E6` → `0x240C3A` | `lsr #0x4, r0` | `lsr #0x6, r0` | **÷4 精确**（无符号 `bhi`） |
| `0x241626` → `0x240E7C` | `lsr #0x4, r1` | `lsr #0x6, r1` | **÷4 精确**（无符号 `bhi`） |
| `0x1575DC` → `0x157670` | 拷贝到 `0x871B2E5C` | 拷贝到 `0x871B2E5C` | 纯搬运，无需改常量 |
| `0x1AEF88` → `0x1AF286` | 与变量对比 `bc` | 与变量对比 `bc` | 动态比较，无需改立即数 |

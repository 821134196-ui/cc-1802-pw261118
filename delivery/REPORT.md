# lab-04 两条模拟输送带：回零前样品与交接顺序恢复报告

- 生成时间（UTC）：2026-12-08T20:01:56Z
- 分析器：`tools/analyze.py`（`python3 -I`，仅标准库）
- 被测附件：`/workspace/.task-inputs/lab-04.elf`
- 附件 SHA-256：`b76a6e077e75a7f62cdf94daf43a5646d7dfaa6ae59de6678a24829a36822a09`
- 证据目录：`evidence/raw/`；**每个证据文件均 ≤ 48 KiB（49152 字节）**，大小清单见第 8 节
- 一键复现：`bash tools/run_all.sh 3`（重新编译、重采 3 轮×3 档位 + 3 次双仪器同次复核、自动校验并再生本报告）

## 1. 夹具协议的静态还原（DWARF + 反汇编佐证）

`lab-04.elf` 是带调试信息（`lab-fixture.c`, `-g -O2`）的 Linux x86-64 夹具：父进程（main）创建两条管道并 `fork()` 出唯一子进程。程序自身只向终端输出 `trial ended`（12 字节，证据中可见 fd=1 的 write），**不打印任何重量**；全部语义在进程内 `emit()` 写入的 `volatile struct observation current` （0x404080，24 字节）与管道 4 字节线上字中。

```c
enum action { READ=1, CONFIRM=2, RECONNECT=3, RESET=4, SWITCH=5,
              WITHDRAW=6, LATE=7, FAIL=8, END=9 };
struct observation { uint32_t station;    // +0  带别：1=父进程带，2=子进程带
                     uint32_t phase;      // +4  阶段
                     uint32_t local_id;   // +8  事件 id
                     uint32_t run_epoch;  // +12 回零轮次（回零档=1）
                     uint32_t action;     // +16 枚举
                     uint32_t sample; };  // +20 样品重量（100..999 随机）
```

进程/通道拓扑（原生轮 fd 号为 W 管 `r=3/w=4`、A 管 `r=5/w=6`；LD_PRELOAD 复核轮中钩子日志在目标内先占一个 fd，管道号整体平移，实际值以第 5 节与 trace 中 `PIPE` 事件登记为准。分析器一律用 `pipe()` 返回的 fd 对结合进程角色映射通道，**不硬编码 fd 号**）：

| 角色 | PID 来源 | station | 保留的管道端 | 职责 |
|---|---|---|---|---|
| 带 1（报告/终端端，父进程） | tracer 的 TRACER_START pid | 1 | W 写端、A 读端 | 取本带样品 A；把 A 交接给带 2；收回带 2 的 B 并 CONFIRM；按档位决定是否 RESET |
| 带 2（子进程） | 唯一 FORK child | 2 | W 读端、A 写端 | 收 A 并 CONFIRM；取本带样品 B 回交带 1；按档位决定是否 RESET |

线上协议（每条消息恰 4 字节，`transfer()` 对 EINTR 重试、长度不符即 `_exit(30)`）：

1. 父 `emit(1, phase=0,id=1,epoch=0, READ, A)` → 经 **W 通道**写 `A`；
2. 子经 W 读得 `A` → `emit(2,0,1,0, READ, B)`（本带首件样品 B）→ `emit(2,1,1,0, CONFIRM, A)` → 经 **A 通道**写 `B`；
3. 父经 A 读得 `B` → `emit(1,1,1,0, CONFIRM, B)`；
4. 档位分叉（由 argv 决定：无参/`normal`→mode0，`edge`→mode1，`early`→mode2；未知参数退出码 2）：
   - **normal**：两边各自 `emit(..., phase=5, epoch=0, END=9, 0)`，父再经 W 发末帧 `0`，子读 `0` 后 `_exit(0)`；**全程没有 RESET 记录**（基线档）。
   - **edge**（两边相邻事件内都回零）：父与子各自补 `READ(phase=2,id=2, sample=本带样品)` → `RESET(phase=3, epoch=1, sample=0)` → `END(phase=5, epoch=1)`；随后父发 W 末帧 `0`、子读 `0`，双方退出码 0。两次 RESET 跨进程先后由调度决定，证据按事件序号给出当次真实顺序。
   - **early**（只完成一边）：父（带1）完整执行 READ(phase2)→RESET(epoch1)→END 并发末帧 `0`；子（带2）在交换后**不再产生任何 READ/RESET/END 观察**，只读走末帧 `0` 即 `_exit(7)`（wait status `0x00000700`）。父进程 `waitpid` 只检查低 7 位信号位，故仍打印 `trial ended` 并以 0 退出——三个档位终端摘要完全相同。

## 2. 三个档位当次（第 1 轮）恢复结果总表

| 档位 | 证据 | 父 PID=带1 | 子 PID=带2 | 带1 回零前样品 A | 带2 回零前样品 B | 带1 RESET | 带2 RESET | 子退出码 | 全部交叉校验 |
|---|---|---|---|---|---|---|---|---|---|
| normal（基线） | `evidence/raw/normal-r1.trace` | 955 | 956 | **847** | **768** | 0 次（END_ONLY_NO_RESET） | 0 次（END_ONLY_NO_RESET） | 0 | ✅ PASS |
| edge（双边相邻回零） | `evidence/raw/edge-r1.trace` | 977 | 978 | **794** | **995** | 1 次（RESET_COMPLETE） | 1 次（RESET_COMPLETE） | 0 | ✅ PASS |
| early（仅一边完成） | `evidence/raw/early-r1.trace` | 999 | 1000 | **663** | **810** | 1 次（RESET_COMPLETE） | 0 次（MISSING_COMPLETION） | 7 | ✅ PASS |

> 每次运行的 A/B 都由 `getrandom()` 现场生成（100–999），符合 `modes-04.txt`“每次运行的读数取自当次现场”；跨轮数值不同是设计使然，**“对得上”指同一次运行内、两个观测平面（emit 寄存器断点 vs 管道系统调用）以及管道两端的值完全一致、且每条记录绑定到正确 PID/带别**。

## 3.1  normal（基线） —— 事件时间线、样品与交接顺序

证据文件：`evidence/raw/normal-r1.trace`（1952 字节）；终端摘要：`evidence/raw/normal-r1.terminal` 内容 = `trial ended`

| # | 相对时刻(s) | 进程/带别 | 事件（解码后） |
|---:|---:|---|---|
| 6 | 0.004424 | 带1/父进程 | FORK 创建子进程 pid=956（=带2） |
| 8 | 0.004777 | 带1/父进程 | EMIT station=1 phase=0 id=1 epoch=0 action=READ 样品=847 |
| 9 | 0.004937 | 带1/父进程 | WIRE-W fd=4 [W(带1→带2)] 4B word=847（交接样品） |
| 12 | 0.005316 | 带2/子进程 | WIRE-R fd=3 [W(带1→带2)] 收到 word=847 |
| 13 | 0.005455 | 带2/子进程 | EMIT station=2 phase=0 id=1 epoch=0 action=READ 样品=768 |
| 14 | 0.005613 | 带2/子进程 | EMIT station=2 phase=1 id=1 epoch=0 action=CONFIRM 确认对方样品=847 |
| 15 | 0.005781 | 带2/子进程 | WIRE-W fd=6 [A(带2→带1)] 4B word=768（交接样品） |
| 16 | 0.005911 | 带1/父进程 | WIRE-R fd=5 [A(带2→带1)] 收到 word=768 |
| 17 | 0.006017 | 带1/父进程 | EMIT station=1 phase=1 id=1 epoch=0 action=CONFIRM 确认对方样品=768 |
| 18 | 0.006121 | 带2/子进程 | EMIT station=2 phase=5 id=0 epoch=0 action=END epoch=0 |
| 19 | 0.006224 | 带1/父进程 | EMIT station=1 phase=5 id=0 epoch=0 action=END epoch=0 |
| 21 | 0.006445 | 带1/父进程 | WIRE-W fd=4 [W(带1→带2)] 4B word=0（末帧归零握手） |
| 22 | 0.006587 | 带2/子进程 | WIRE-R fd=3 [W(带1→带2)] 收到 word=0 |
| 25 | 0.006991 | 带2/子进程 | PROC_EXIT code=0 |
| 26 | 0.007086 | 带1/父进程 | WAIT 回收 pid=956 status=0x00000000 |
| 29 | 0.008496 | 带1/父进程 | PROC_EXIT code=0 |

**恢复出的交接顺序（已完成的交接）：**
1. 带1（PID 955）读取本带首件样品 **A=847**（READ phase0）；
2. 经 W 通道把 **847** 交给带2（PID 956），带2 读得同值；
3. 带2 读取本带样品 **B=768**，并 CONFIRM 收到的 A=847；
4. 带2 经 A 通道把 **768** 回交带1，带1 读得同值并 CONFIRM B=768；
5. 两边以 END(epoch=0) 结束、父发末帧 0、子读 0 退出；**本档无 RESET，因此不存在“回零前样品被清零后无法从终端恢复”的问题——样品已由管道证据完整恢复**。

**本档自动交叉校验：**

```
  [PASS] C1-A 带1样品 A 四点一致 (st1 READ == 父写W == 子读W == st2 CONFIRM)
         {"emit_st1_READ": 847, "root_write_W": 847, "child_read_W": 847, "emit_st2_CONFIRM": 847}
  [PASS] C2-B 带2样品 B 四点一致 (st2 READ == 子写A == 父读A == st1 CONFIRM)
         {"emit_st2_READ": 768, "child_write_A": 768, "root_read_A": 768, "emit_st1_CONFIRM": 768}
  [PASS] C3-pre 回零前末次 READ(phase=2) 与首件样品同值（该档若有）
         st1_pre=None(A=847); st2_pre=None(B=768)
  [PASS] C4-zero 末帧 0 握手两端一致 (父写0 == 子读0)
         {"root_final_write": 0, "child_final_read": 0}
  [PASS] C5-role 进程↔带别一致：父进程只记 station=1，子进程只记 station=2，且每站仅一个 PID
         root pid 955 emit stations=[1]; child pid 956 emit stations=[2]
  [PASS] C6-tree 进程树：恰一次 fork，子 PID 与 FORK/退出记录对应
         forks=[956]; proc_exits={956: 0, 955: 0}; exit_groups={956: 0, 955: 0}
  [PASS] Cfd 管道 fd 方向与 pipe() 登记一致
         W: root writes fd [4] (expect 4), child reads fd [3] (expect 3); A: child writes fd [6] (expect 6), root reads fd [5] (expect 5)
  [PASS] C7-exit 退出/等待状态可解析
         root_exit=0; child_exit=0; wait_status=0x0
```

## 3.2  edge（双边相邻回零） —— 事件时间线、样品与交接顺序

证据文件：`evidence/raw/edge-r1.trace`（2253 字节）；终端摘要：`evidence/raw/edge-r1.terminal` 内容 = `trial ended`

| # | 相对时刻(s) | 进程/带别 | 事件（解码后） |
|---:|---:|---|---|
| 6 | 0.004867 | 带1/父进程 | FORK 创建子进程 pid=978（=带2） |
| 8 | 0.005243 | 带1/父进程 | EMIT station=1 phase=0 id=1 epoch=0 action=READ 样品=794 |
| 9 | 0.005418 | 带1/父进程 | WIRE-W fd=4 [W(带1→带2)] 4B word=794（交接样品） |
| 12 | 0.005878 | 带2/子进程 | WIRE-R fd=3 [W(带1→带2)] 收到 word=794 |
| 13 | 0.006051 | 带2/子进程 | EMIT station=2 phase=0 id=1 epoch=0 action=READ 样品=995 |
| 14 | 0.006217 | 带2/子进程 | EMIT station=2 phase=1 id=1 epoch=0 action=CONFIRM 确认对方样品=794 |
| 15 | 0.006386 | 带2/子进程 | WIRE-W fd=6 [A(带2→带1)] 4B word=995（交接样品） |
| 16 | 0.006510 | 带1/父进程 | WIRE-R fd=5 [A(带2→带1)] 收到 word=995 |
| 17 | 0.006672 | 带1/父进程 | EMIT station=1 phase=1 id=1 epoch=0 action=CONFIRM 确认对方样品=995 |
| 18 | 0.006812 | 带2/子进程 | EMIT station=2 phase=2 id=2 epoch=0 action=READ 样品=995 |
| 19 | 0.006957 | 带1/父进程 | EMIT station=1 phase=2 id=2 epoch=0 action=READ 样品=794 |
| 20 | 0.007068 | 带2/子进程 | EMIT station=2 phase=3 id=0 epoch=1 action=RESET epoch=1（位置清零，sample=0） |
| 21 | 0.007236 | 带1/父进程 | EMIT station=1 phase=3 id=0 epoch=1 action=RESET epoch=1（位置清零，sample=0） |
| 22 | 0.007372 | 带2/子进程 | EMIT station=2 phase=5 id=0 epoch=1 action=END epoch=1 |
| 23 | 0.007536 | 带1/父进程 | EMIT station=1 phase=5 id=0 epoch=1 action=END epoch=1 |
| 25 | 0.007854 | 带1/父进程 | WIRE-W fd=4 [W(带1→带2)] 4B word=0（末帧归零握手） |
| 26 | 0.008015 | 带2/子进程 | WIRE-R fd=3 [W(带1→带2)] 收到 word=0 |
| 29 | 0.008582 | 带2/子进程 | PROC_EXIT code=0 |
| 30 | 0.008751 | 带1/父进程 | WAIT 回收 pid=978 status=0x00000000 |
| 33 | 0.010299 | 带1/父进程 | PROC_EXIT code=0 |

**恢复出的交接顺序（已完成的交接）：**
1. 交换阶段同上：A=**794**（带1）、B=**995**（带2），四次同值核对全部通过；
2. 回零前末次读数：带1 phase2 READ sample=794 （=A 794），带2 phase2 READ sample=995 （=B 995）——即**每条带回零前的最后一件样品**；
3. 相邻回零事件的当次真实先后：**带2 先 RESET → 带1 先 RESET**（RESET 序号 [20, 21]，时刻 [0.007068, 0.007236]）；
4. 两个 RESET 记录各自携带正确 station 与 PID：带1 的完成只认 PID 977 的 station=1 RESET，带2 的完成只认 PID 978 的 station=2 RESET；随后 END(epoch=1) 与末帧 0 握手，双边退出码 0。

**本档自动交叉校验：**

```
  [PASS] C1-A 带1样品 A 四点一致 (st1 READ == 父写W == 子读W == st2 CONFIRM)
         {"emit_st1_READ": 794, "root_write_W": 794, "child_read_W": 794, "emit_st2_CONFIRM": 794}
  [PASS] C2-B 带2样品 B 四点一致 (st2 READ == 子写A == 父读A == st1 CONFIRM)
         {"emit_st2_READ": 995, "child_write_A": 995, "root_read_A": 995, "emit_st1_CONFIRM": 995}
  [PASS] C3-pre 回零前末次 READ(phase=2) 与首件样品同值（该档若有）
         st1_pre=794(A=794); st2_pre=995(B=995)
  [PASS] C4-zero 末帧 0 握手两端一致 (父写0 == 子读0)
         {"root_final_write": 0, "child_final_read": 0}
  [PASS] C5-role 进程↔带别一致：父进程只记 station=1，子进程只记 station=2，且每站仅一个 PID
         root pid 977 emit stations=[1]; child pid 978 emit stations=[2]
  [PASS] C6-tree 进程树：恰一次 fork，子 PID 与 FORK/退出记录对应
         forks=[978]; proc_exits={978: 0, 977: 0}; exit_groups={978: 0, 977: 0}
  [PASS] Cfd 管道 fd 方向与 pipe() 登记一致
         W: root writes fd [4] (expect 4), child reads fd [3] (expect 3); A: child writes fd [6] (expect 6), root reads fd [5] (expect 5)
  [PASS] C7-exit 退出/等待状态可解析
         root_exit=0; child_exit=0; wait_status=0x0
```

## 3.3  early（仅一边完成） —— 事件时间线、样品与交接顺序

证据文件：`evidence/raw/early-r1.trace`（2046 字节）；终端摘要：`evidence/raw/early-r1.terminal` 内容 = `trial ended`

| # | 相对时刻(s) | 进程/带别 | 事件（解码后） |
|---:|---:|---|---|
| 6 | 0.004661 | 带1/父进程 | FORK 创建子进程 pid=1000（=带2） |
| 8 | 0.005088 | 带1/父进程 | EMIT station=1 phase=0 id=1 epoch=0 action=READ 样品=663 |
| 9 | 0.005265 | 带1/父进程 | WIRE-W fd=4 [W(带1→带2)] 4B word=663（交接样品） |
| 12 | 0.005644 | 带2/子进程 | WIRE-R fd=3 [W(带1→带2)] 收到 word=663 |
| 13 | 0.005752 | 带2/子进程 | EMIT station=2 phase=0 id=1 epoch=0 action=READ 样品=810 |
| 14 | 0.005923 | 带2/子进程 | EMIT station=2 phase=1 id=1 epoch=0 action=CONFIRM 确认对方样品=663 |
| 15 | 0.006102 | 带2/子进程 | WIRE-W fd=6 [A(带2→带1)] 4B word=810（交接样品） |
| 16 | 0.006221 | 带1/父进程 | WIRE-R fd=5 [A(带2→带1)] 收到 word=810 |
| 17 | 0.006312 | 带1/父进程 | EMIT station=1 phase=1 id=1 epoch=0 action=CONFIRM 确认对方样品=810 |
| 19 | 0.006507 | 带1/父进程 | EMIT station=1 phase=2 id=2 epoch=0 action=READ 样品=663 |
| 20 | 0.006640 | 带1/父进程 | EMIT station=1 phase=3 id=0 epoch=1 action=RESET epoch=1（位置清零，sample=0） |
| 21 | 0.006780 | 带1/父进程 | EMIT station=1 phase=5 id=0 epoch=1 action=END epoch=1 |
| 22 | 0.006919 | 带1/父进程 | WIRE-W fd=4 [W(带1→带2)] 4B word=0（末帧归零握手） |
| 23 | 0.007085 | 带2/子进程 | WIRE-R fd=3 [W(带1→带2)] 收到 word=0 |
| 26 | 0.007433 | 带2/子进程 | PROC_EXIT code=7 |
| 27 | 0.007530 | 带1/父进程 | WAIT 回收 pid=1000 status=0x00000700 |
| 30 | 0.009218 | 带1/父进程 | PROC_EXIT code=0 |

**恢复出的交接顺序（已完成的交接）：**
1. 交换阶段同上：A=**663**（带1）、B=**810**（带2），核对通过；
2. 带1（PID 999）完成回零：phase2 末次样品 663（=A）→ RESET epoch=1（seq 20） → END；
3. 带2（PID 1000）仅留下 READ B=810 与 CONFIRM A=663，读走父方末帧 0 后以 **退出码 7** 结束（wait status `0x700`）；**没有 station=2 的 RESET 记录**。

**本档自动交叉校验：**

```
  [PASS] C1-A 带1样品 A 四点一致 (st1 READ == 父写W == 子读W == st2 CONFIRM)
         {"emit_st1_READ": 663, "root_write_W": 663, "child_read_W": 663, "emit_st2_CONFIRM": 663}
  [PASS] C2-B 带2样品 B 四点一致 (st2 READ == 子写A == 父读A == st1 CONFIRM)
         {"emit_st2_READ": 810, "child_write_A": 810, "root_read_A": 810, "emit_st1_CONFIRM": 810}
  [PASS] C3-pre 回零前末次 READ(phase=2) 与首件样品同值（该档若有）
         st1_pre=663(A=663); st2_pre=None(B=810)
  [PASS] C4-zero 末帧 0 握手两端一致 (父写0 == 子读0)
         {"root_final_write": 0, "child_final_read": 0}
  [PASS] C5-role 进程↔带别一致：父进程只记 station=1，子进程只记 station=2，且每站仅一个 PID
         root pid 999 emit stations=[1]; child pid 1000 emit stations=[2]
  [PASS] C6-tree 进程树：恰一次 fork，子 PID 与 FORK/退出记录对应
         forks=[1000]; proc_exits={1000: 7, 999: 0}; exit_groups={1000: 7, 999: 0}
  [PASS] Cfd 管道 fd 方向与 pipe() 登记一致
         W: root writes fd [4] (expect 4), child reads fd [3] (expect 3); A: child writes fd [6] (expect 6), root reads fd [5] (expect 5)
  [PASS] C7-exit 退出/等待状态可解析
         root_exit=0; child_exit=7; wait_status=0x700
```

## 4. 重复运行一致性（每档 3 轮，数值与进程各自对得上）

| 档位 | 轮次 | A（带1样品） | B（带2样品） | 父 PID(带1) | 子 PID(带2) | 带1 RESET 数 | 带2 RESET 数 | RESET 先后 | 子退出码 | 校验 | trace 字节 |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|
| normal | 1 | 847 | 768 | 955 | 956 | 0 | 0 | — | 0 | ✅ | 1952 |
| normal | 2 | 990 | 460 | 962 | 963 | 0 | 0 | — | 0 | ✅ | 1952 |
| normal | 3 | 688 | 163 | 969 | 970 | 0 | 0 | — | 0 | ✅ | 1952 |
| edge | 1 | 794 | 995 | 977 | 978 | 1 | 1 | 2→1 | 0 | ✅ | 2253 |
| edge | 2 | 976 | 366 | 984 | 985 | 1 | 1 | 2→1 | 0 | ✅ | 2253 |
| edge | 3 | 226 | 384 | 991 | 992 | 1 | 1 | 2→1 | 0 | ✅ | 2253 |
| early | 1 | 663 | 810 | 999 | 1000 | 1 | 0 | 1 | 7 | ✅ | 2046 |
| early | 2 | 136 | 556 | 1006 | 1007 | 1 | 0 | 1 | 7 | ✅ | 2069 |
| early | 3 | 711 | 549 | 1013 | 1014 | 1 | 0 | 1 | 7 | ✅ | 2069 |

结论：
- 每一轮内，A 在 `emit(带1 READ)`、父 W 写、子 W 读、`emit(带2 CONFIRM)` 四处数值相等；B 同理四处相等；末帧 0 两端相等（校验 C1–C4 全 PASS，见 `evidence/checks.txt`）。
- 每轮进程树均为“1 个父 PID + 1 个 FORK 子 PID”，且 emit 的 station 字段与进程角色严格一致（C5/C6/Cfd/C7）；PID 随轮次变化但**角色映射稳定**：父 PID 永远是 station=1/报告端，FORK 子 PID 永远是 station=2。
- edge 三轮中两次 RESET 的跨进程先后可能随调度变化，报告逐轮记录真实顺序，但“两条带各有一条属于自己 PID/station 的 RESET”这一完成判据不变。
- early 三轮均稳定复现“仅带1回零、带2缺失且退出码 7”，缺路判定不依赖单次巧合。

## 5. 独立仪器同次复核（ptrace 断点/系统调用 vs LD_PRELOAD 符号拦截）

每档额外做一次**同一次运行**的双仪器采集：`wiretracer`（ptrace：emit 断点 + syscall 读写解码）启动目标时注入 `wirehook.so`（LD_PRELOAD 拦截 read/write/fork，写 `cross-<mode>.hook.txt`）。两套机制对同一进程、同一批管道字与 PID 独立记录，分析器做多集合精确比对；cross 轨迹本身也跑完整的 C1–C7 链路校验。

| 档位 | ptrace 线字事件数 | hook 线字事件数 | 线字(PID,方向,值)完全一致 | FORK PID 对一致 | ptrace C1–C7 全过 | 结论 |
|---|---:|---:|---|---|---|---|
| normal | 6 | 6 | ✅ | ✅ | ✅ | 双仪器对得上 |
| edge | 6 | 6 | ✅ | ✅ | ✅ | 双仪器对得上 |
| early | 6 | 6 | ✅ | ✅ | ✅ | 双仪器对得上 |

比对的元组形如 `(pid, 'W'/'R', word)`；以 edge 复核轮当次值为例，两套记录（父 PID 1030=带1、子 PID 1031=带2）同时包含 `(父,W,A=712)`、`(子,R,A=712)`、`(子,W,B=561)`、`(父,R,B=561)`、`(父,W,0)`、`(子,R,0)`。hook 侧的 `HOOK_FORK` 还独立给出 tracer→父进程、父→子进程两对 PID，与 ptrace `FORK child=` 事件一致。该轮管道按 `pipe()` 登记为 W `r=4/w=5`、A `r=6/w=7`（预载钩子日志占用 fd，号段相对原生轮平移），分析器据此映射通道，Cfd PASS。

## 6. 缺一路的明确指向（early 档）

**缺失路线 = 带 2（station=2，FORK 子进程 PID 1000）的回零完成记录。**

- 该带并非没有数据：它留下了首件样品 B=**810** 的 READ(phase0)、对 A=**663** 的 CONFIRM，以及 A 通道写出 B 的完整交接；
- 但它的 EMIT 记录中 RESET 数 = **0**、END 数 = **0**（状态 `MISSING_COMPLETION`）；
- 它在读完父方末帧 0（seq 见时间线）后执行 `exit_group(7)`，`PROC_EXIT code=7`，父进程 `wait4` 得到 status=`0x700`（高字节 7 = 退出码 7）；
- 已完成回零的只有带 1：station=1、父 PID 999 的 RESET（seq 20，epoch=1，样品字段为 0 表示位置已清）。
- 判据纪律：**完成归属按 `(station, pid)` 双键核对**。报告端不会把带 1 的 RESET 记到带 2 名下，也不会把 normal 档的 END 当作 RESET；任何一条带的完成都必须在它自己进程的 EMIT 流里出现 action=4。分析器对每个档位输出 `missing_routes` 字段（见 `evidence/summary.json`），early 三轮均为 `["2"]`。

## 7. 交付物与复现方式

```
delivery/
├── README.md                 # 包说明、复现步骤与证据读法
├── REPORT.md                 # 本报告（由 analyze.py 从证据再生）
├── evidence/
│   ├── elf.sha256
│   ├── summary.json          # 全部轮次的结构化模型与校验结果
│   ├── checks.txt            # 全部自动校验的 PASS/FAIL 明细
│   └── raw/                  # 原始证据（每文件 ≤ 48 KiB）
│       ├── <mode>-r1..r3.trace / .terminal / .tracererr
│       ├── cross-<mode>.trace / .hook.txt / .terminal
│       └── manifest.tsv      # 轮次元数据、字节数、elf 哈希
└── tools/
    ├── wiretracer.c          # ptrace 证据采集器（断点+系统调用）
    ├── wirehook.c            # LD_PRELOAD 独立线字/PID 观察器
    ├── analyze.py            # 解析、对账、生成报告
    └── run_all.sh            # 一键流水线
```

单独重算（不重新跑夹具，只解析已有证据并再生报告）：
`python3 -I tools/analyze.py --delivery-root /workspace/delivery`

## 8. 证据文件清单与 48 KiB 上限

| 文件 | 字节 | ≤ 48 KiB |
|---|---:|:---:|
| `evidence/checks.txt` | 20880 | ✅ |
| `evidence/elf.sha256` | 101 | ✅ |
| `evidence/raw/cross-early.hook.txt` | 520 | ✅ |
| `evidence/raw/cross-early.terminal` | 12 | ✅ |
| `evidence/raw/cross-early.trace` | 2846 | ✅ |
| `evidence/raw/cross-early.tracererr` | 0 | ✅ |
| `evidence/raw/cross-edge.hook.txt` | 520 | ✅ |
| `evidence/raw/cross-edge.terminal` | 12 | ✅ |
| `evidence/raw/cross-edge.trace` | 3069 | ✅ |
| `evidence/raw/cross-edge.tracererr` | 0 | ✅ |
| `evidence/raw/cross-normal.hook.txt` | 520 | ✅ |
| `evidence/raw/cross-normal.terminal` | 12 | ✅ |
| `evidence/raw/cross-normal.trace` | 2764 | ✅ |
| `evidence/raw/cross-normal.tracererr` | 0 | ✅ |
| `evidence/raw/early-r1.terminal` | 12 | ✅ |
| `evidence/raw/early-r1.trace` | 2046 | ✅ |
| `evidence/raw/early-r1.tracererr` | 0 | ✅ |
| `evidence/raw/early-r2.terminal` | 12 | ✅ |
| `evidence/raw/early-r2.trace` | 2069 | ✅ |
| `evidence/raw/early-r2.tracererr` | 0 | ✅ |
| `evidence/raw/early-r3.terminal` | 12 | ✅ |
| `evidence/raw/early-r3.trace` | 2069 | ✅ |
| `evidence/raw/early-r3.tracererr` | 0 | ✅ |
| `evidence/raw/edge-r1.terminal` | 12 | ✅ |
| `evidence/raw/edge-r1.trace` | 2253 | ✅ |
| `evidence/raw/edge-r1.tracererr` | 0 | ✅ |
| `evidence/raw/edge-r2.terminal` | 12 | ✅ |
| `evidence/raw/edge-r2.trace` | 2253 | ✅ |
| `evidence/raw/edge-r2.tracererr` | 0 | ✅ |
| `evidence/raw/edge-r3.terminal` | 12 | ✅ |
| `evidence/raw/edge-r3.trace` | 2253 | ✅ |
| `evidence/raw/edge-r3.tracererr` | 0 | ✅ |
| `evidence/raw/manifest.tsv` | 2311 | ✅ |
| `evidence/raw/normal-r1.terminal` | 12 | ✅ |
| `evidence/raw/normal-r1.trace` | 1952 | ✅ |
| `evidence/raw/normal-r1.tracererr` | 0 | ✅ |
| `evidence/raw/normal-r2.terminal` | 12 | ✅ |
| `evidence/raw/normal-r2.trace` | 1952 | ✅ |
| `evidence/raw/normal-r2.tracererr` | 0 | ✅ |
| `evidence/raw/normal-r3.terminal` | 12 | ✅ |
| `evidence/raw/normal-r3.trace` | 1952 | ✅ |
| `evidence/raw/normal-r3.tracererr` | 0 | ✅ |
| `evidence/summary.json` | 36059 | ✅ |

## 9. 总体结论

- 共采集主轮次 9 个（3 档位 × 3 轮）+ 双仪器复核 3 个；主轮次自动校验失败：无；双仪器比对失败：无。
- 每条带在回零前的样品均已恢复：edge-r1 当次 A=794、B=995（即双边 phase-2 回零前末次读数：带1=794、带2=995）；每轮数值由现场随机生成，第 4 节给出 3 轮全部数值。normal 档恢复交换样品但无 RESET；early-r1 当次带1 A=663、带2 B=810，并明确指出带2（子进程）回零路线缺失。
- 已交接顺序按全局事件序号重建为：带1 READ A → W 交接 A → 带2 收 A/CONFIRM → 带2 READ B → A 回交 B → 带1 收 B/CONFIRM → 各档回零/END → 末帧 0 握手。
- 所有结论均可由 `evidence/raw/*.trace` 逐行复核，采集器源码与分析器一并交付，重复运行 `run_all.sh` 可得到同样结构、同样判据的新现场读数。

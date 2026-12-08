# lab-04 双输送带回零证据包（pointwise-delivery）

针对附件 `/workspace/.task-inputs/lab-04.elf`（Linux x86-64，带 DWARF 调试信息的
`lab-fixture.c` 夹具）的可复现取证与报告。任务要求：恢复两条模拟输送带**回零前的样品**
与**已交接顺序**；每条带的回零完成只能归因于它自己的进程/记录，不得用另一条带的归零
记录顶替；每个证据文件 ≤ 48 KiB；重复运行时数值与进程身份各自对得上；缺的一路要能
明确指出。

**完整中文报告：[`REPORT.md`](./REPORT.md)**（由 `tools/analyze.py` 从证据自动再生，
含每个档位的逐事件时间线、全部校验明细与证据清单）。
机器可读结构化结果：[`evidence/summary.json`](./evidence/summary.json)；
逐条校验明细：[`evidence/checks.txt`](./evidence/checks.txt)。

> 本包交付时的 canonical 一轮（`run_all.sh 3`，2026-12-08T19:57Z UTC）读数：
> normal-r1 带1 A=**847**/带2 B=**768**（无 RESET，END 基线）；
> edge-r1 A=**794**/B=**995**，双边各一次 RESET，当次顺序为**带2(PID 978) 先、
> 带1(PID 977) 后**；
> early-r1 带1 A=**663** 已 RESET（PID 999），带2 B=**810**（PID 1000）**无任何
> RESET/END 记录、退出码 7** —— 即缺失路线为 **station 2 / belt 2 / 子进程**。
> 每次运行的样品由 `getrandom()` 现场生成，重跑 `run_all.sh` 会得到新数值，
> 这正是 `modes-04.txt` 所说“每次运行的读数取自当次现场”；对账是**同一次运行内**
> 跨观测平面、跨管道端点、跨进程身份的一致性，而非跨轮数值相同。

## 结论速览

| 档位（参数） | 进程拓扑 | 回零前样品 | 回零完成归属 | 终态 |
|---|---|---|---|---|
| `normal`（无参等同） | 父=station1 + 唯一 fork 子=station2 | A（带1）、B（带2）经双管道四点对账 | 两边均无 RESET，只有 END(epoch=0) | 父子均退出 0，终端 `trial ended` |
| `edge` | 同上 | A=带1 phase2 末次 READ；B=带2 phase2 末次 READ | **两条带各自**一条 `action=RESET, epoch=1`，`(station,pid)` 双键归属 | 父子均退出 0；两次 RESET 在相邻事件内，顺序逐轮记录 |
| `early` | 同上 | 带1 A、带2 B 均完整恢复 | **仅 station1/父进程有 RESET**；station2/子进程 RESET 数=0、END 数=0 | 子 `_exit(7)`（wait status `0x00000700`），父仍打印 `trial ended` 并退出 0 |

三个档位的终端摘要逐字节相同（12 字节 `trial ended\n`，证据中同时有重定向文件与
ptrace 捕获的 fd=1 write 十六进制 `747269616c20656e6465640a`），所以**终端本身不携带
任何重量/回零信息**，结论全部来自进程内 `emit()` 观察记录与管道线上字。

## 目录结构

```
delivery/
├── README.md                 # 本说明
├── REPORT.md                 # 中文分析报告（analyze.py 生成）
├── evidence/
│   ├── elf.sha256            # 被测 ELF 的 SHA-256（b76a6e07…22a09）
│   ├── summary.json          # 9 主轮 + 3 双仪器轮的结构化模型/校验结论（<48 KiB）
│   ├── checks.txt            # C1–C7 全部校验的 PASS/FAIL 与数值明细
│   └── raw/
│       ├── manifest.tsv      # 12 次采集的元数据（run_id/模式/字节数/elf 哈希/UTC）
│       ├── <mode>-r{1,2,3}.trace       # ptrace 逐事件证据（EV 行，约 2–2.3 KB）
│       ├── <mode>-r{1,2,3}.terminal   # 被测进程 stdout（= trial ended）
│       ├── <mode>-r{1,2,3}.tracererr  # 采集器 stderr（空）
│       ├── cross-<mode>.trace          # 双仪器同次轮的 ptrace 证据
│       ├── cross-<mode>.hook.txt       # 同轮 LD_PRELOAD 钩子的独立记录
│       └── cross-<mode>.terminal / .tracererr
└── tools/
    ├── wiretracer.c          # ptrace 采集器：emit@0x401610 断点解参 + syscall 解码
    ├── wirehook.c            # LD_PRELOAD 观察器：interpose read/write/fork
    ├── analyze.py            # 解析/对账/校验/生成 REPORT（仅 Python 标准库）
    ├── run_all.sh            # 一键流水线（构建→采集→48KiB 门禁→分析→出报告）
    ├── wiretracer            # 已构建二进制（run_all.sh 会重新编译）
    └── wirehook.so           # 已构建钩子（run_all.sh 会重新编译）
```

## 复现

要求：Linux x86-64、`gcc`、`python3`（≥3.8，仅标准库）、`sha256sum`/`stat`/`bash`；
ptrace 可用（本环境 `kernel.yama.ptrace_scope=1`，父跟踪自己 fork 的子进程即可；
无需 root，无需 strace/ltrace）。被测文件保持在 `/workspace/.task-inputs/lab-04.elf`。

```bash
# 完整重跑：重新编译两个仪器 → 3 档位 × 3 轮主采集 + 3 次双仪器同次复核
#          → 每个证据文件 48 KiB 门禁 → analyze.py 对账并再生 REPORT.md
bash /workspace/delivery/tools/run_all.sh 3

# 只解析已有证据、重新生成 REPORT.md / summary.json / checks.txt（不跑夹具）
python3 -I /workspace/delivery/tools/analyze.py --delivery-root /workspace/delivery
```

`run_all.sh` 任一采集失败或 analyze 发现校验失败都会以非零码退出。
脚本以 `python3 -I`（隔离模式）运行分析器；所有自写脚本与任务输入分目录存放。

## 证据怎么读

`*.trace` 是行式日志，首行 `#` 为头（目标、argv、断点地址与原始字节、tracer PID），
其余每行一条 `EV <seq> <monotonic_sec> <pid> <KIND> <k=v...>`，立即 flush：

- `TRACER_START pid=<父PID>`：被测根进程（= 带1/报告端）PID；
- `FORK <父pid> child=<子PID>`：唯一 fork（= 带2）；子进程继承断点页，记 `BP op=inherited`；
- `EMIT ... station=1|2 phase=.. id=.. epoch=.. action=<枚举> sample=<u32>`：
  在 `emit()` 入口 `0x401610` 下软件断点，按 SysV 调用约定读 rdi..r9 六个 u32 参数；
  action 枚举：`1 READ / 2 CONFIRM / 4 RESET / 9 END`（另有 3/5/6/7/8 未在三档出现）；
- `PIPE nr=293 rfd=.. wfd=..`：两条 `pipe2` 的 fd 对（先 W 管 父写→子读，后 A 管 子写→父读）；
- `WRITE ... len=4 word=<u32> hex=..` / `READ_OUT ... ret=4 word=<u32>`：管道 4 字节
  线上字的写端/读端（系统调用入口/出口两处解码）；`len=12` 的 fd=1 写即终端摘要；
- `EXIT_GROUP code=` / `PROC_EXIT code=` / `WAIT_OUT ... status=0x........`：
  退出码与父进程 wait4 状态（early 子为 `0x00000700`）。

关键实现注意：syscall 进入/退出停止必须用 `PTRACE_SYSCALL` 续跑；断点命中文中的
“恢复原字节→回退 rip→置 TF 单步→重新下断”用 `PTRACE_CONT`。这一点在 `wiretracer.c`
与开发期最小复现中均已验证。

## 对账与判据（analyze.py 自动执行，结果见 checks.txt）

- **C1-A**：带1样品 A 在 `emit(st1,READ,phase0)` → 父 W 写 → 子 W 读 →
  `emit(st2,CONFIRM,phase1)` 四处相等；
- **C2-B**：带2样品 B 在 `emit(st2,READ)` → 子 A 写 → 父 A 读 →
  `emit(st1,CONFIRM)` 四处相等；
- **C3-pre**：edge/early 中 phase=2 的回零前末次 READ 样品等于本带首件 A/B；
- **C4-zero**：末帧 `0` 父写/子读一致（归零握手）；
- **C5-role**：父 PID 的 EMIT 只出现 station=1 且 station1 仅该 PID；子 PID 只出现
  station=2 且 station2 仅该 PID —— 完成归属按 `(station,pid)` 双键；
- **C6-tree**：恰一次 FORK，子 PID 与 PROC_EXIT/EXIT_GROUP 对应；
- **Cfd**：每条 4 字节 wire 的实际 fd 与 `PIPE` 登记方向一致（兼容预载轮 fd 平移）；
- **C7-exit**：父退出 0；normal/edge 子退出 0，early 子退出 7 且 wait status 高字节为 7；
- **双仪器比对**：`cross-<mode>.hook.txt`（LD_PRELOAD）与同轮 ptrace 轨迹的
  `(pid, W/R, word)` 多重集合精确相等、FORK PID 对一致，且 cross 轨迹同样通过 C1–C7。

缺路判定：对每个 station 检查其**自己 PID 的 EMIT 流**中是否存在 `action=4`
（其次 `action=9` END）。early 三轮 station2 均为 `MISSING_COMPLETION`，
`summary.json` 中 `runs.*.missing_routes` 恒为 `["2"]`；edge 三轮为 `[]` 且
`route_ledger` 中两站均 `RESET_COMPLETE`；normal 两站均 `END_ONLY_NO_RESET`。

## 48 KiB 合规

流水线在采集后对 `evidence/` 全树执行 `stat` 字节门禁（`LIMIT=49152`），
analyze.py 结束时再次扫描并在超限时返回非零。本交付最大的证据/派生文件为
`evidence/summary.json`（约 36 KiB）与 `evidence/checks.txt`（约 21 KiB），
最大原始采集 `evidence/raw/cross-edge.trace` 约 3 KiB；全部文件 ≤ 48 KiB
（REPORT.md 第 8 节有逐文件字节表）。

## 备注

- 被测附件 `/workspace/.task-inputs/lab-04.elf` 全程只读、未修改；其 SHA-256 记录于
  `evidence/elf.sha256` 与 `manifest.tsv`。
- 本目录为自包含证据包：源码、二进制、原始日志、分析器、报告齐备；不依赖 `/tmp`
  下的开发期诊断文件（那些 smoke/dbg 轨迹已在正式采集前移除）。
- 未执行任何 git commit；是否提交由使用者决定。

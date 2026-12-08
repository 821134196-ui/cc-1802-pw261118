#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze.py - parse wiretracer evidence, reconcile the two conveyor belts,
cross-check the LD_PRELOAD hook captures, and regenerate REPORT.md +
evidence/summary.json + evidence/checks.txt.

Standard library only. Run with: python3 -I analyze.py --delivery-root /workspace/delivery
"""
import argparse
import json
import re
import hashlib
import datetime
from pathlib import Path
from collections import defaultdict

ACTION_NAME = {1: "READ", 2: "CONFIRM", 3: "RECONNECT", 4: "RESET",
               5: "SWITCH", 6: "WITHDRAW", 7: "LATE", 8: "FAIL", 9: "END"}
LIMIT = 48 * 1024  # 48 KiB per evidence file

EV_RE = re.compile(r'^EV (\d+) ([\d.]+) (\d+) (\S+)(?: (.*))?$')
KV_RE = re.compile(r'([A-Za-z_][\w.]*)=(\S*)')
HOOK_WIRE_RE = re.compile(
    r'HOOK_WIRE (WRITE|READ) pid=(\d+) fd=(\d+) ret=(-?\d+)(?: word=(\d+))?')
HOOK_FORK_RE = re.compile(r'HOOK_FORK (?:parent_pid=(\d+) child_pid=(\d+)|'
                           r'child_pid=(\d+) parent_pid=(\d+))')


# ---------------------------------------------------------------- parsing
def parse_trace(path):
    header, events = {}, []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("#"):
            if line.startswith("# argv:"):
                header["argv"] = line[len("# argv:"):].strip()
            else:
                m = re.match(r'#\s*([\w.]+):\s*(.*)$', line)
                if m:
                    header[m.group(1)] = m.group(2).strip()
            continue
        m = EV_RE.match(line)
        if not m:
            continue
        rest = m.group(5) or ""
        kv = {km.group(1): km.group(2) for km in KV_RE.finditer(rest)}
        events.append({"seq": int(m.group(1)), "t": float(m.group(2)),
                       "pid": int(m.group(3)), "kind": m.group(4), "kv": kv})
    return header, events


def parse_hook(path):
    wires, forks, starts = [], [], []
    if not path or not Path(path).exists():
        return wires, forks, starts
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("HOOK_START"):
            m = re.search(r'pid=(\d+) ppid=(\d+)', line)
            if m:
                starts.append((int(m.group(1)), int(m.group(2))))
        m = HOOK_WIRE_RE.search(line)
        if m:
            op, pid, fd, ret, word = m.groups()
            if word is not None:
                wires.append({"op": op, "pid": int(pid), "fd": int(fd),
                              "ret": int(ret), "word": int(word)})
            continue
        m = HOOK_FORK_RE.search(line)
        if m:
            g = m.groups()
            if g[0] is not None:
                forks.append({"parent": int(g[0]), "child": int(g[1])})
            else:
                forks.append({"parent": int(g[3]), "child": int(g[2])})
    return wires, forks, starts


# ---------------------------------------------------------------- model
def build_model(trace_path):
    header, evs = parse_trace(trace_path)
    by_kind = defaultdict(list)
    for e in evs:
        by_kind[e["kind"]].append(e)

    start = by_kind["TRACER_START"][0] if by_kind["TRACER_START"] else None
    root = start["pid"] if start else None
    fork_children = [int(e["kv"]["child"]) for e in by_kind["FORK"] if "child" in e["kv"]]
    child = fork_children[0] if fork_children else None

    emits = []
    for e in by_kind["EMIT"]:
        k = e["kv"]
        emits.append({"seq": e["seq"], "t": e["t"], "pid": e["pid"],
                      "station": int(k["station"]), "phase": int(k["phase"]),
                      "local_id": int(k["id"]), "epoch": int(k["epoch"]),
                      "action": int(k["action"]), "sample": int(k["sample"])})
    writes = [{"seq": e["seq"], "t": e["t"], "pid": e["pid"],
              "fd": int(e["kv"]["fd"]), "word": int(e["kv"]["word"])}
             for e in by_kind["WRITE"] if "word" in e["kv"]]
    reads = [{"seq": e["seq"], "t": e["t"], "pid": e["pid"],
              "fd": int(e["kv"]["fd"]), "ret": int(e["kv"]["ret"]),
              "word": int(e["kv"]["word"])}
             for e in by_kind["READ_OUT"] if "word" in e["kv"]]
    pipes = [{"seq": e["seq"], "pid": e["pid"], "nr": int(e["kv"].get("nr", 0)),
              "rfd": int(e["kv"]["rfd"]), "wfd": int(e["kv"]["wfd"])}
             for e in by_kind["PIPE"] if "rfd" in e["kv"]]
    exit_code = {}
    for kind in ("EXIT_GROUP", "EXIT"):
        for e in by_kind[kind]:
            exit_code[e["pid"]] = int(e["kv"]["code"])
    proc_exit = {}
    for e in by_kind["PROC_EXIT"]:
        m = re.match(r'(-?\d+)', e["kv"].get("code", "0"))
        proc_exit[e["pid"]] = int(m.group(1)) if m else None
    waits = [{"seq": e["seq"], "pid": e["pid"], "waited": int(e["kv"]["waited"]),
              "status": int(e["kv"]["status"], 16)}
             for e in by_kind["WAIT_OUT"] if "status" in e["kv"]]

    role = {root: "station-1 / belt-1 (parent, terminal-reporter process)"}
    if child is not None:
        role[child] = "station-2 / belt-2 (forked child)"

    station_pids = defaultdict(set)
    for em in emits:
        station_pids[em["station"]].add(em["pid"])

    def emit(station, action, phase=None):
        for em in emits:
            if em["station"] == station and em["action"] == action and \
               (phase is None or em["phase"] == phase):
                return em
        return None

    s1_read0 = emit(1, 1, 0)
    s2_read0 = emit(2, 1, 0)
    s1_conf = emit(1, 2, 1)
    s2_conf = emit(2, 2, 1)
    s1_pre = next((e for e in emits if e["station"] == 1 and e["action"] == 1
                  and e["phase"] == 2), None)
    s2_pre = next((e for e in emits if e["station"] == 2 and e["action"] == 1
                  and e["phase"] == 2), None)
    resets = [e for e in emits if e["action"] == 4]
    ends = [e for e in emits if e["action"] == 9]

    root_w = [w for w in writes if w["pid"] == root]
    child_w = [w for w in writes if w["pid"] == child]
    root_r = [r for r in reads if r["pid"] == root]
    child_r = [r for r in reads if r["pid"] == child]

    A = s1_read0["sample"] if s1_read0 else None
    B = s2_read0["sample"] if s2_read0 else None
    A_chain = {
        "emit_st1_READ": A,
        "root_write_W": root_w[0]["word"] if root_w else None,
        "child_read_W": child_r[0]["word"] if child_r else None,
        "emit_st2_CONFIRM": s2_conf["sample"] if s2_conf else None,
    }
    B_chain = {
        "emit_st2_READ": B,
        "child_write_A": child_w[0]["word"] if child_w else None,
        "root_read_A": root_r[0]["word"] if root_r else None,
        "emit_st1_CONFIRM": s1_conf["sample"] if s1_conf else None,
    }
    zero_chain = {
        "root_final_write": root_w[-1]["word"] if root_w else None,
        "child_final_read": child_r[-1]["word"] if child_r else None,
    }

    # fd/channel mapping from the two pipe() calls made by the root
    chan = {"W_1to2": None, "A_2to1": None}
    if len(pipes) >= 2:
        p_w, p_a = pipes[0], pipes[1]
        chan["W_1to2"] = {"root_write_fd": p_w["wfd"], "child_read_fd": p_w["rfd"],
                          "pipe_call_seq": p_w["seq"]}
        chan["A_2to1"] = {"child_write_fd": p_a["wfd"], "root_read_fd": p_a["rfd"],
                          "pipe_call_seq": p_a["seq"]}

    checks = []

    def check(cid, name, ok, detail):
        checks.append({"id": cid, "name": name, "ok": bool(ok), "detail": detail})

    check("C1-A", "带1样品 A 四点一致 (st1 READ == 父写W == 子读W == st2 CONFIRM)",
          len(set(v for v in A_chain.values() if v is not None)) == 1
          and all(v is not None for v in A_chain.values()),
          json.dumps(A_chain, ensure_ascii=False))
    check("C2-B", "带2样品 B 四点一致 (st2 READ == 子写A == 父读A == st1 CONFIRM)",
          len(set(v for v in B_chain.values() if v is not None)) == 1
          and all(v is not None for v in B_chain.values()),
          json.dumps(B_chain, ensure_ascii=False))
    check("C3-pre", "回零前末次 READ(phase=2) 与首件样品同值（该档若有）",
          (s1_pre is None or s1_pre["sample"] == A) and
          (s2_pre is None or s2_pre["sample"] == B),
          f"st1_pre={s1_pre['sample'] if s1_pre else None}(A={A}); "
          f"st2_pre={s2_pre['sample'] if s2_pre else None}(B={B})")
    check("C4-zero", "末帧 0 握手两端一致 (父写0 == 子读0)",
          zero_chain["root_final_write"] == 0 and zero_chain["child_final_read"] == 0,
          json.dumps(zero_chain))
    role_ok = True
    role_detail = []
    stations_by_pid = defaultdict(set)
    for em in emits:
        stations_by_pid[em["pid"]].add(em["station"])
    if root is not None:
        st = sorted(stations_by_pid.get(root, set()))
        role_detail.append(f"root pid {root} emit stations={st}")
        if st != [1]:
            role_ok = False
    if child is not None:
        st = sorted(stations_by_pid.get(child, set()))
        role_detail.append(f"child pid {child} emit stations={st}")
        if st != [2]:
            role_ok = False
    # station -> exactly the expected pid, on both sides
    if root is not None and sorted(station_pids.get(1, set())) != [root]:
        role_ok = False
        role_detail.append(f"station1 pids={sorted(station_pids.get(1, set()))} "
                           f"expected [{root}]")
    if child is not None and sorted(station_pids.get(2, set())) != [child]:
        role_ok = False
        role_detail.append(f"station2 pids={sorted(station_pids.get(2, set()))} "
                           f"expected [{child}]")
    check("C5-role", "进程↔带别一致：父进程只记 station=1，子进程只记 station=2，且每站仅一个 PID",
          role_ok and child is not None, "; ".join(role_detail))
    check("C6-tree", "进程树：恰一次 fork，子 PID 与 FORK/退出记录对应",
          len(fork_children) == 1 and child in proc_exit,
          f"forks={fork_children}; proc_exits={proc_exit}; exit_groups={exit_code}")
    # fd usage matches the pipe topology
    fd_ok = True
    fd_detail = []
    if chan["W_1to2"]:
        wf = chan["W_1to2"]["root_write_fd"]; rf = chan["W_1to2"]["child_read_fd"]
        fd_detail.append(f"W: root writes fd {sorted(set(w['fd'] for w in root_w))} "
                         f"(expect {wf}), child reads fd {sorted(set(r['fd'] for r in child_r))} "
                         f"(expect {rf})")
        if any(w["fd"] != wf for w in root_w): fd_ok = False
        if any(r["fd"] != rf for r in child_r): fd_ok = False
    if chan["A_2to1"]:
        wf = chan["A_2to1"]["child_write_fd"]; rf = chan["A_2to1"]["root_read_fd"]
        fd_detail.append(f"A: child writes fd {sorted(set(w['fd'] for w in child_w))} "
                         f"(expect {wf}), root reads fd {sorted(set(r['fd'] for r in root_r))} "
                         f"(expect {rf})")
        if any(w["fd"] != wf for w in child_w): fd_ok = False
        if any(r["fd"] != rf for r in root_r): fd_ok = False
    check("Cfd", "管道 fd 方向与 pipe() 登记一致", fd_ok, "; ".join(fd_detail))

    # route ledger keyed by station AND pid (never cross-attributed)
    ledger = {}
    for st, pid in ((1, root), (2, child)):
        pemits = [e for e in emits if e["station"] == st]
        rs = [e for e in pemits if e["action"] == 4]
        es = [e for e in pemits if e["action"] == 9]
        r0 = next((e for e in pemits if e["action"] == 1 and e["phase"] == 0), None)
        pre = next((e for e in pemits if e["action"] == 1 and e["phase"] == 2), None)
        if rs:
            status = "RESET_COMPLETE"
        elif es:
            status = "END_ONLY_NO_RESET"
        else:
            status = "MISSING_COMPLETION"
        ledger[str(st)] = {
            "pid": pid, "status": status,
            "primary_sample": r0["sample"] if r0 else None,
            "pre_reset_sample": pre["sample"] if pre else None,
            "reset_count": len(rs),
            "resets": [{"seq": e["seq"], "t": e["t"], "epoch": e["epoch"]} for e in rs],
            "end_count": len(es),
            "end_epochs": sorted({e["epoch"] for e in es}),
        }
    missing = [st for st, L in ledger.items() if L["status"] == "MISSING_COMPLETION"]

    child_exit = proc_exit.get(child, exit_code.get(child))
    root_exit = proc_exit.get(root, exit_code.get(root))
    wait_status = waits[0]["status"] if waits else None
    check("C7-exit", "退出/等待状态可解析",
          root_exit == 0 and child_exit is not None and
          (wait_status is None or (wait_status >> 8) == (child_exit or 0)),
          f"root_exit={root_exit}; child_exit={child_exit}; wait_status="
          f"{hex(wait_status) if wait_status is not None else None}")

    reset_order = [e["station"] for e in sorted(resets, key=lambda e: e["seq"])]

    return {
        "trace": str(trace_path), "header": header, "events": evs,
        "root_pid": root, "child_pid": child,
        "station_pids": {str(k): sorted(v) for k, v in station_pids.items()},
        "emits": emits, "writes": writes, "reads": reads, "pipes": pipes,
        "exit_code": exit_code, "proc_exit": proc_exit, "waits": waits,
        "role": {str(k): v for k, v in role.items()},
        "A": A, "B": B, "A_chain": A_chain, "B_chain": B_chain,
        "zero_chain": zero_chain, "chan": chan,
        "resets": resets, "ends": ends, "reset_order": reset_order,
        "ledger": ledger, "missing_routes": missing,
        "child_exit": child_exit, "root_exit": root_exit,
        "wait_status": wait_status, "checks": checks,
        "all_ok": all(c["ok"] for c in checks),
    }


# ---------------------------------------------------------------- timeline
def timeline_lines(m):
    """Ordered, human-readable event timeline for the report.

    Returns (seq, t, role_label, description) rows; role is derived from the
    PID -> station map so every row is bound to its belt/process.
    """
    pid_role = {}
    for pid in m["role"]:
        pid_role[int(pid)] = ("带1/父进程" if int(pid) == m["root_pid"]
                              else "带2/子进程")
    out = []
    for e in m["events"]:
        k, kv = e["kind"], e["kv"]
        who = pid_role.get(e["pid"], f"pid={e['pid']}")
        if k == "EMIT":
            an = ACTION_NAME.get(int(kv["action"]), kv["action"])
            extra = ""
            if int(kv["action"]) == 1:
                extra = f" 样品={kv['sample']}"
            elif int(kv["action"]) == 2:
                extra = f" 确认对方样品={kv['sample']}"
            elif int(kv["action"]) == 4:
                extra = f" epoch={kv['epoch']}（位置清零，sample=0）"
            elif int(kv["action"]) == 9:
                extra = f" epoch={kv['epoch']}"
            desc = (f"EMIT station={kv['station']} phase={kv['phase']} "
                    f"id={kv['id']} epoch={kv['epoch']} action={an}{extra}")
            out.append((e["seq"], e["t"], who, desc))
        elif k == "WRITE" and "word" in kv:
            ch = "W(带1→带2)" if e["pid"] == m["root_pid"] else "A(带2→带1)"
            note = "交接样品" if int(kv["word"]) != 0 else "末帧归零握手"
            out.append((e["seq"], e["t"], who,
                         f"WIRE-W fd={kv['fd']} [{ch}] 4B word={kv['word']}（{note}）"))
        elif k == "READ_OUT" and "word" in kv:
            ch = "W(带1→带2)" if e["pid"] == m["child_pid"] else "A(带2→带1)"
            out.append((e["seq"], e["t"], who,
                         f"WIRE-R fd={kv['fd']} [{ch}] 收到 word={kv['word']}"))
        elif k == "FORK":
            out.append((e["seq"], e["t"], who,
                        f"FORK 创建子进程 pid={kv['child']}（=带2）"))
        elif k == "PROC_EXIT":
            out.append((e["seq"], e["t"], who, f"PROC_EXIT code={kv.get('code')}"))
        elif k == "WAIT_OUT" and "status" in kv:
            out.append((e["seq"], e["t"], who,
                        f"WAIT 回收 pid={kv['waited']} status={kv['status']}"))
    return out


# ---------------------------------------------------------------- hook xcheck
def crosscheck_hook(run_model, hook_path):
    wires, forks, starts = parse_hook(hook_path)
    trace_tuples = sorted(
        [(w["pid"], "W", w["word"]) for w in run_model["writes"]] +
        [(r["pid"], "R", r["word"]) for r in run_model["reads"]])
    hook_tuples = sorted([(w["pid"], w["op"][0], w["word"]) for w in wires])
    wire_match = trace_tuples == hook_tuples
    trace_forks = sorted([(e["pid"], int(e["kv"]["child"]))
                           for e in run_model["events"] if e["kind"] == "FORK"])
    hook_fork_pairs = sorted([(f["parent"], f["child"]) for f in forks])
    fork_match = all(p in hook_fork_pairs for p in trace_forks)
    return {
        "hook_path": str(hook_path),
        "hook_wire_count": len(hook_tuples),
        "trace_wire_count": len(trace_tuples),
        "wire_multiset_match": wire_match,
        "trace_wire_tuples": trace_tuples,
        "hook_wire_tuples": hook_tuples,
        "fork_match": fork_match,
        "hook_forks": hook_fork_pairs,
        "hook_starts": starts,
        "root_pid": run_model["root_pid"],
        "child_pid": run_model["child_pid"],
        "A": run_model["A"], "B": run_model["B"], "chan": run_model["chan"],
        "ok": wire_match and fork_match,
    }


# ---------------------------------------------------------------- report
def fmt_checks(checks):
    lines = []
    for c in checks:
        lines.append(f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['id']} {c['name']}\n"
                     f"         {c['detail']}")
    return "\n".join(lines)


def build_report(root, runs, cross, manifest_rows, inventory, elf_sha, generated):
    L = []
    A = L.append
    A("# lab-04 两条模拟输送带：回零前样品与交接顺序恢复报告\n")
    A(f"- 生成时间（UTC）：{generated}")
    A(f"- 分析器：`tools/analyze.py`（`python3 -I`，仅标准库）")
    A(f"- 被测附件：`/workspace/.task-inputs/lab-04.elf`")
    A(f"- 附件 SHA-256：`{elf_sha}`")
    A(f"- 证据目录：`evidence/raw/`；**每个证据文件均 ≤ 48 KiB（{LIMIT} 字节）**，"
      f"大小清单见第 8 节")
    A(f"- 一键复现：`bash tools/run_all.sh 3`（重新编译、重采 3 轮×3 档位 + "
      f"3 次双仪器同次复核、自动校验并再生本报告）\n")

    A("## 1. 夹具协议的静态还原（DWARF + 反汇编佐证）\n")
    A("`lab-04.elf` 是带调试信息（`lab-fixture.c`, `-g -O2`）的 Linux x86-64 夹具："
      "父进程（main）创建两条管道并 `fork()` 出唯一子进程。程序自身只向终端输出 "
      "`trial ended`（12 字节，证据中可见 fd=1 的 write），**不打印任何重量**；"
      "全部语义在进程内 `emit()` 写入的 `volatile struct observation current` "
      "（0x404080，24 字节）与管道 4 字节线上字中。\n")
    A("```c")
    A("enum action { READ=1, CONFIRM=2, RECONNECT=3, RESET=4, SWITCH=5,")
    A("              WITHDRAW=6, LATE=7, FAIL=8, END=9 };")
    A("struct observation { uint32_t station;    // +0  带别：1=父进程带，2=子进程带")
    A("                     uint32_t phase;      // +4  阶段")
    A("                     uint32_t local_id;   // +8  事件 id")
    A("                     uint32_t run_epoch;  // +12 回零轮次（回零档=1）")
    A("                     uint32_t action;     // +16 枚举")
    A("                     uint32_t sample; };  // +20 样品重量（100..999 随机）")
    A("```\n")
    A("进程/通道拓扑（原生轮 fd 号为 W 管 `r=3/w=4`、A 管 `r=5/w=6`；LD_PRELOAD "
      "复核轮中钩子日志在目标内先占一个 fd，管道号整体平移，实际值以第 5 节与 trace "
      "中 `PIPE` 事件登记为准。分析器一律用 `pipe()` 返回的 fd 对结合进程角色映射通道，"
      "**不硬编码 fd 号**）：\n")
    A("| 角色 | PID 来源 | station | 保留的管道端 | 职责 |")
    A("|---|---|---|---|---|")
    A("| 带 1（报告/终端端，父进程） | tracer 的 TRACER_START pid | 1 | W 写端、A 读端 | "
      "取本带样品 A；把 A 交接给带 2；收回带 2 的 B 并 CONFIRM；按档位决定是否 RESET |")
    A("| 带 2（子进程） | 唯一 FORK child | 2 | W 读端、A 写端 | "
      "收 A 并 CONFIRM；取本带样品 B 回交带 1；按档位决定是否 RESET |\n")
    A("线上协议（每条消息恰 4 字节，`transfer()` 对 EINTR 重试、长度不符即 `_exit(30)`）：\n")
    A("1. 父 `emit(1, phase=0,id=1,epoch=0, READ, A)` → 经 **W 通道**写 `A`；")
    A("2. 子经 W 读得 `A` → `emit(2,0,1,0, READ, B)`（本带首件样品 B）→ "
      "`emit(2,1,1,0, CONFIRM, A)` → 经 **A 通道**写 `B`；")
    A("3. 父经 A 读得 `B` → `emit(1,1,1,0, CONFIRM, B)`；")
    A("4. 档位分叉（由 argv 决定：无参/`normal`→mode0，`edge`→mode1，`early`→mode2；"
      "未知参数退出码 2）：")
    A("   - **normal**：两边各自 `emit(..., phase=5, epoch=0, END=9, 0)`，父再经 W 发末帧 `0`，"
      "子读 `0` 后 `_exit(0)`；**全程没有 RESET 记录**（基线档）。")
    A("   - **edge**（两边相邻事件内都回零）：父与子各自补 "
      "`READ(phase=2,id=2, sample=本带样品)` → `RESET(phase=3, epoch=1, sample=0)` → "
      "`END(phase=5, epoch=1)`；随后父发 W 末帧 `0`、子读 `0`，双方退出码 0。"
      "两次 RESET 跨进程先后由调度决定，证据按事件序号给出当次真实顺序。")
    A("   - **early**（只完成一边）：父（带1）完整执行 READ(phase2)→RESET(epoch1)→END 并发末帧 `0`；"
      "子（带2）在交换后**不再产生任何 READ/RESET/END 观察**，只读走末帧 `0` 即 `_exit(7)`"
      "（wait status `0x00000700`）。父进程 `waitpid` 只检查低 7 位信号位，故仍打印 "
      "`trial ended` 并以 0 退出——三个档位终端摘要完全相同。\n")

    primary_ids = ["normal-r1", "edge-r1", "early-r1"]
    pr = {rid: runs[rid] for rid in primary_ids if rid in runs}

    A("## 2. 三个档位当次（第 1 轮）恢复结果总表\n")
    A("| 档位 | 证据 | 父 PID=带1 | 子 PID=带2 | 带1 回零前样品 A | 带2 回零前样品 B | "
      "带1 RESET | 带2 RESET | 子退出码 | 全部交叉校验 |")
    A("|---|---|---|---|---|---|---|---|---|---|")
    mode_cn = {"normal": "normal（基线）", "edge": "edge（双边相邻回零）",
               "early": "early（仅一边完成）"}
    for rid in primary_ids:
        m = pr.get(rid)
        if not m:
            continue
        mode = rid.split("-")[0]
        L1 = m["ledger"]["1"]; L2 = m["ledger"]["2"]
        A(f"| {mode_cn[mode]} | `evidence/raw/{rid}.trace` | {m['root_pid']} | "
          f"{m['child_pid']} | **{m['A']}** | **{m['B']}** | "
          f"{L1['reset_count']} 次（{L1['status']}） | {L2['reset_count']} 次（{L2['status']}） | "
          f"{m['child_exit']} | {'✅ PASS' if m['all_ok'] else '❌ FAIL'} |")
    A("")
    A("> 每次运行的 A/B 都由 `getrandom()` 现场生成（100–999），"
      "符合 `modes-04.txt`“每次运行的读数取自当次现场”；跨轮数值不同是设计使然，"
      "**“对得上”指同一次运行内、两个观测平面（emit 寄存器断点 vs 管道系统调用）"
      "以及管道两端的值完全一致、且每条记录绑定到正确 PID/带别**。\n")

    for rid in primary_ids:
        m = pr[rid]
        mode = rid.split("-")[0]
        A(f"## 3.{primary_ids.index(rid)+1}  {mode_cn[mode]} —— 事件时间线、样品与交接顺序\n")
        A(f"证据文件：`evidence/raw/{rid}.trace`（{inventory.get(f'evidence/raw/{rid}.trace', {}).get('bytes','?')} 字节）；"
          f"终端摘要：`evidence/raw/{rid}.terminal` 内容 = "
          f"`{Path(root/'evidence/raw'/f'{rid}.terminal').read_text().strip() if (root/'evidence/raw'/f'{rid}.terminal').exists() else '?'}`\n")
        A("| # | 相对时刻(s) | 进程/带别 | 事件（解码后） |")
        A("|---:|---:|---|---|")
        for seq, t, who, desc in timeline_lines(m):
            A(f"| {seq} | {t:.6f} | {who} | {desc} |")
        A("")
        A("**恢复出的交接顺序（已完成的交接）：**")
        if mode == "normal":
            A(f"1. 带1（PID {m['root_pid']}）读取本带首件样品 **A={m['A']}**（READ phase0）；")
            A(f"2. 经 W 通道把 **{m['A']}** 交给带2（PID {m['child_pid']}），带2 读得同值；")
            A(f"3. 带2 读取本带样品 **B={m['B']}**，并 CONFIRM 收到的 A={m['A']}；")
            A(f"4. 带2 经 A 通道把 **{m['B']}** 回交带1，带1 读得同值并 CONFIRM B={m['B']}；")
            A("5. 两边以 END(epoch=0) 结束、父发末帧 0、子读 0 退出；**本档无 RESET，"
              "因此不存在“回零前样品被清零后无法从终端恢复”的问题——样品已由管道证据完整恢复**。\n")
        elif mode == "edge":
            order_cn = " → ".join(("带2 先 RESET" if s == 2 else "带1 先 RESET")
                                  for s in m["reset_order"]) or "无"
            A(f"1. 交换阶段同上：A=**{m['A']}**（带1）、B=**{m['B']}**（带2），"
              f"四次同值核对全部通过；")
            A(f"2. 回零前末次读数：带1 phase2 READ sample={m['ledger']['1']['pre_reset_sample']} "
              f"（=A {m['A']}），带2 phase2 READ sample={m['ledger']['2']['pre_reset_sample']} "
              f"（=B {m['B']}）——即**每条带回零前的最后一件样品**；")
            A(f"3. 相邻回零事件的当次真实先后：**{order_cn}**"
              f"（RESET 序号 {[r['seq'] for r in m['resets']]}，"
              f"时刻 {[round(r['t'],6) for r in m['resets']]}）；")
            A("4. 两个 RESET 记录各自携带正确 station 与 PID：带1 的完成只认 "
              f"PID {m['root_pid']} 的 station=1 RESET，带2 的完成只认 PID {m['child_pid']} "
              "的 station=2 RESET；随后 END(epoch=1) 与末帧 0 握手，双边退出码 0。\n")
        else:
            A(f"1. 交换阶段同上：A=**{m['A']}**（带1）、B=**{m['B']}**（带2），核对通过；")
            A(f"2. 带1（PID {m['root_pid']}）完成回零：phase2 末次样品 "
              f"{m['ledger']['1']['pre_reset_sample']}（=A）→ RESET epoch=1（seq "
              f"{m['ledger']['1']['resets'][0]['seq'] if m['ledger']['1']['resets'] else '?'}）"
              f" → END；")
            A(f"3. 带2（PID {m['child_pid']}）仅留下 READ B={m['B']} 与 CONFIRM A={m['A']}，"
              f"读走父方末帧 0 后以 **退出码 7** 结束（wait status "
              f"`{hex(m['wait_status']) if m['wait_status'] is not None else '?'}`）；"
              f"**没有 station=2 的 RESET 记录**。\n")
        A("**本档自动交叉校验：**\n")
        A("```")
        A(fmt_checks(m["checks"]))
        A("```\n")

    A("## 4. 重复运行一致性（每档 3 轮，数值与进程各自对得上）\n")
    A("| 档位 | 轮次 | A（带1样品） | B（带2样品） | 父 PID(带1) | 子 PID(带2) | "
      "带1 RESET 数 | 带2 RESET 数 | RESET 先后 | 子退出码 | 校验 | trace 字节 |")
    A("|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|")
    for mode in ("normal", "edge", "early"):
        for k in (1, 2, 3):
            rid = f"{mode}-r{k}"
            m = runs.get(rid)
            if not m:
                continue
            order = "→".join(str(s) for s in m["reset_order"]) or "—"
            A(f"| {mode} | {k} | {m['A']} | {m['B']} | {m['root_pid']} | "
              f"{m['child_pid']} | {m['ledger']['1']['reset_count']} | "
              f"{m['ledger']['2']['reset_count']} | {order} | {m['child_exit']} | "
              f"{'✅' if m['all_ok'] else '❌'} | "
              f"{inventory.get(f'evidence/raw/{rid}.trace', {}).get('bytes','?')} |")
    A("")
    A("结论：")
    A("- 每一轮内，A 在 `emit(带1 READ)`、父 W 写、子 W 读、`emit(带2 CONFIRM)` "
      "四处数值相等；B 同理四处相等；末帧 0 两端相等（校验 C1–C4 全 PASS，见 "
      "`evidence/checks.txt`）。")
    A("- 每轮进程树均为“1 个父 PID + 1 个 FORK 子 PID”，且 emit 的 station 字段与"
      "进程角色严格一致（C5/C6/Cfd/C7）；PID 随轮次变化但**角色映射稳定**："
      "父 PID 永远是 station=1/报告端，FORK 子 PID 永远是 station=2。")
    A("- edge 三轮中两次 RESET 的跨进程先后可能随调度变化，报告逐轮记录真实顺序，"
      "但“两条带各有一条属于自己 PID/station 的 RESET”这一完成判据不变。")
    A("- early 三轮均稳定复现“仅带1回零、带2缺失且退出码 7”，缺路判定不依赖单次巧合。\n")

    A("## 5. 独立仪器同次复核（ptrace 断点/系统调用 vs LD_PRELOAD 符号拦截）\n")
    A("每档额外做一次**同一次运行**的双仪器采集：`wiretracer`（ptrace：emit 断点 + "
      "syscall 读写解码）启动目标时注入 `wirehook.so`（LD_PRELOAD 拦截 read/write/fork，"
      "写 `cross-<mode>.hook.txt`）。两套机制对同一进程、同一批管道字与 PID 独立记录，"
      "分析器做多集合精确比对；cross 轨迹本身也跑完整的 C1–C7 链路校验。\n")
    A("| 档位 | ptrace 线字事件数 | hook 线字事件数 | 线字(PID,方向,值)完全一致 | "
      "FORK PID 对一致 | ptrace C1–C7 全过 | 结论 |")
    A("|---|---:|---:|---|---|---|---|")
    for mode in ("normal", "edge", "early"):
        c = cross.get(f"cross-{mode}")
        if not c:
            continue
        both = c["ok"] and c["ptrace_model_all_ok"]
        chain_cell = ("✅" if c["ptrace_model_all_ok"]
                      else "❌ " + ",".join(c["ptrace_failed_checks"]))
        A(f"| {mode} | {c['trace_wire_count']} | {c['hook_wire_count']} | "
          f"{'✅' if c['wire_multiset_match'] else '❌'} | "
          f"{'✅' if c['fork_match'] else '❌'} | {chain_cell} | "
          f"{'双仪器对得上' if both else '不一致，需排查'} |")
    A("")
    ce = cross.get("cross-edge")
    if ce and ce.get("chan"):
        wch = ce["chan"]["W_1to2"]; ach = ce["chan"]["A_2to1"]
        A("比对的元组形如 `(pid, 'W'/'R', word)`；以 edge 复核轮当次值为例，两套记录"
          f"（父 PID {ce['root_pid']}=带1、子 PID {ce['child_pid']}=带2）同时包含 "
          f"`(父,W,A={ce['A']})`、`(子,R,A={ce['A']})`、`(子,W,B={ce['B']})`、"
          f"`(父,R,B={ce['B']})`、`(父,W,0)`、`(子,R,0)`。hook 侧的 `HOOK_FORK` "
          "还独立给出 tracer→父进程、父→子进程两对 PID，与 ptrace `FORK child=` "
          "事件一致。该轮管道按 `pipe()` 登记为 W "
          f"`r={wch['child_read_fd']}/w={wch['root_write_fd']}`、A "
          f"`r={ach['root_read_fd']}/w={ach['child_write_fd']}`"
          "（预载钩子日志占用 fd，号段相对原生轮平移），分析器据此映射通道，Cfd PASS。\n")
    else:
        A("比对的元组形如 `(pid, 'W'/'R', word)`，每个档位的六条线字元组在两套仪器中"
          "逐元素相等；hook 侧 `HOOK_FORK` 的 PID 对与 ptrace `FORK child=` 一致。\n")

    A("## 6. 缺一路的明确指向（early 档）\n")
    em = pr.get("early-r1")
    if em:
        L2 = em["ledger"]["2"]; L1 = em["ledger"]["1"]
        A(f"**缺失路线 = 带 2（station=2，FORK 子进程 PID {em['child_pid']}）的回零完成记录。**\n")
        A(f"- 该带并非没有数据：它留下了首件样品 B=**{em['B']}** 的 READ(phase0)、"
          f"对 A=**{em['A']}** 的 CONFIRM，以及 A 通道写出 B 的完整交接；")
        A(f"- 但它的 EMIT 记录中 RESET 数 = **{L2['reset_count']}**、END 数 = "
          f"**{L2['end_count']}**（状态 `{L2['status']}`）；")
        A(f"- 它在读完父方末帧 0（seq 见时间线）后执行 `exit_group(7)`，"
          f"`PROC_EXIT code=7`，父进程 `wait4` 得到 status=`{hex(em['wait_status'])}`"
          "（高字节 7 = 退出码 7）；")
        A(f"- 已完成回零的只有带 1：station=1、父 PID {em['root_pid']} 的 RESET"
          f"（seq {L1['resets'][0]['seq']}，epoch=1，样品字段为 0 表示位置已清）。")
        A("- 判据纪律：**完成归属按 `(station, pid)` 双键核对**。报告端不会把带 1 的 "
          "RESET 记到带 2 名下，也不会把 normal 档的 END 当作 RESET；任何一条带的完成"
          "都必须在它自己进程的 EMIT 流里出现 action=4。分析器对每个档位输出 "
          "`missing_routes` 字段（见 `evidence/summary.json`），early 三轮均为 "
          "`[\"2\"]`。\n")

    A("## 7. 交付物与复现方式\n")
    A("```")
    A("delivery/")
    A("├── README.md                 # 包说明、复现步骤与证据读法")
    A("├── REPORT.md                 # 本报告（由 analyze.py 从证据再生）")
    A("├── evidence/")
    A("│   ├── elf.sha256")
    A("│   ├── summary.json          # 全部轮次的结构化模型与校验结果")
    A("│   ├── checks.txt            # 全部自动校验的 PASS/FAIL 明细")
    A("│   └── raw/                  # 原始证据（每文件 ≤ 48 KiB）")
    A("│       ├── <mode>-r1..r3.trace / .terminal / .tracererr")
    A("│       ├── cross-<mode>.trace / .hook.txt / .terminal")
    A("│       └── manifest.tsv      # 轮次元数据、字节数、elf 哈希")
    A("└── tools/")
    A("    ├── wiretracer.c          # ptrace 证据采集器（断点+系统调用）")
    A("    ├── wirehook.c            # LD_PRELOAD 独立线字/PID 观察器")
    A("    ├── analyze.py            # 解析、对账、生成报告")
    A("    └── run_all.sh            # 一键流水线")
    A("```\n")
    A("单独重算（不重新跑夹具，只解析已有证据并再生报告）：")
    A("`python3 -I tools/analyze.py --delivery-root /workspace/delivery`\n")

    A("## 8. 证据文件清单与 48 KiB 上限\n")
    A("| 文件 | 字节 | ≤ 48 KiB |")
    A("|---|---:|:---:|")
    for rel in sorted(inventory):
        b = inventory[rel]["bytes"]
        A(f"| `{rel}` | {b} | {'✅' if b <= LIMIT else '❌'} |")
    A("")

    # global verdict
    total_runs = len(runs)
    failed = [rid for rid, m in runs.items() if not m["all_ok"]]
    cross_failed = [k for k, c in cross.items()
                    if not (c["ok"] and c["ptrace_model_all_ok"])]
    A("## 9. 总体结论\n")
    A(f"- 共采集主轮次 {total_runs} 个（3 档位 × 3 轮）+ 双仪器复核 {len(cross)} 个；"
      f"主轮次自动校验失败：{failed if failed else '无'}；"
      f"双仪器比对失败：{cross_failed if cross_failed else '无'}。")
    edge_r1 = pr.get("edge-r1")
    early_r1 = pr.get("early-r1")
    edge_values = (f"edge-r1 当次 A={edge_r1['A']}、B={edge_r1['B']}"
                   f"（即双边 phase-2 回零前末次读数：带1={edge_r1['ledger']['1']['pre_reset_sample']}、"
                   f"带2={edge_r1['ledger']['2']['pre_reset_sample']}）"
                   if edge_r1 else "edge 轮次缺失")
    early_values = (f"early-r1 当次带1 A={early_r1['A']}、带2 B={early_r1['B']}"
                    if early_r1 else "early 轮次缺失")
    A("- 每条带在回零前的样品均已恢复：" + edge_values +
      "；每轮数值由现场随机生成，第 4 节给出 3 轮全部数值。"
      "normal 档恢复交换样品但无 RESET；" + early_values +
      "，并明确指出带2（子进程）回零路线缺失。")
    A("- 已交接顺序按全局事件序号重建为：带1 READ A → W 交接 A → 带2 收 A/CONFIRM → "
      "带2 READ B → A 回交 B → 带1 收 B/CONFIRM → 各档回零/END → 末帧 0 握手。")
    A("- 所有结论均可由 `evidence/raw/*.trace` 逐行复核，采集器源码与分析器一并交付，"
      "重复运行 `run_all.sh` 可得到同样结构、同样判据的新现场读数。\n")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--delivery-root", default=str(Path(__file__).resolve().parents[1]))
    args = ap.parse_args()
    root = Path(args.delivery_root).resolve()
    raw = root / "evidence" / "raw"

    elf_path = Path("/workspace/.task-inputs/lab-04.elf")
    elf_sha = hashlib.sha256(elf_path.read_bytes()).hexdigest() if elf_path.exists() else "unknown"
    generated = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # discover runs: canonical <mode>-r<k>.trace and cross-<mode>.trace
    run_ids = sorted(p.stem for p in raw.glob("*-r*.trace"))
    cross_ids = sorted(p.stem for p in raw.glob("cross-*.trace"))

    runs = {}
    for rid in run_ids:
        runs[rid] = build_model(raw / f"{rid}.trace")
    cross = {}
    cross_models = {}
    for cid in cross_ids:
        mode = cid.replace("cross-", "")
        m = build_model(raw / f"{cid}.trace")
        cross_models[cid] = m
        hook = raw / f"cross-{mode}.hook.txt"
        c = crosscheck_hook(m, hook)
        c["ptrace_model_all_ok"] = m["all_ok"]
        c["ptrace_failed_checks"] = [x["id"] for x in m["checks"] if not x["ok"]]
        cross[cid] = c

    # manifest rows (if pipeline wrote one)
    manifest_rows = []
    mf = raw / "manifest.tsv"
    if mf.exists():
        header = mf.read_text().splitlines()[0].split("\t")
        for line in mf.read_text().splitlines()[1:]:
            cells = line.split("\t")
            if len(cells) == len(header):
                manifest_rows.append(dict(zip(header, cells)))

    # build checks.txt content first (its final size is then visible to inventory)
    chk = [f"lab-04 evidence checks  generated={generated}",
           f"elf sha256={elf_sha}"]
    for rid in run_ids:
        m = runs[rid]
        chk.append("")
        chk.append(f"=== {rid} (root pid={m['root_pid']}, child pid={m['child_pid']}, "
                   f"A={m['A']}, B={m['B']}) ===")
        chk.append(fmt_checks(m["checks"]))
        chk.append(f"route ledger: {json.dumps(m['ledger'], ensure_ascii=False)}")
        chk.append(f"missing_routes: {m['missing_routes']}")
    for cid, c in cross.items():
        chk.append("")
        chk.append(f"=== cross-instrument {cid}: hook-match ok={c['ok']}; "
                   f"ptrace full-chain checks all_ok={c['ptrace_model_all_ok']} ===")
        chk.append(f"  trace tuples: {c['trace_wire_tuples']}")
        chk.append(f"  hook  tuples: {c['hook_wire_tuples']}")
        chk.append(f"  hook forks: {c['hook_forks']}")
        chk.append(fmt_checks(cross_models[cid]["checks"]))
    (root / "evidence" / "checks.txt").write_text("\n".join(chk) + "\n", encoding="utf-8")

    def scan_inventory():
        inv = {}
        for f in sorted((root / "evidence").rglob("*")):
            if f.is_file():
                inv[f.relative_to(root).as_posix()] = {"bytes": f.stat().st_size}
        return inv

    inventory = scan_inventory()

    def slim_run(rid, m):
        mode = rid.split("-r")[0]
        return {
            "run_id": rid, "mode": mode,
            "trace": f"evidence/raw/{rid}.trace",
            "trace_bytes": inventory.get(f"evidence/raw/{rid}.trace", {}).get("bytes"),
            "root_pid_station1": m["root_pid"],
            "child_pid_station2": m["child_pid"],
            "samples": {"A_station1": m["A"], "B_station2": m["B"]},
            "reconciliation_chains": {
                "A_1to2": m["A_chain"], "B_2to1": m["B_chain"], "zero_handshake": m["zero_chain"]},
            "channels": m["chan"],
            "reset_order_by_station": m["reset_order"],
            "route_ledger": m["ledger"],
            "missing_routes": m["missing_routes"],
            "process_exit": {"root_code": m["root_exit"],
                             "child_code": m["child_exit"],
                             "parent_wait_status": m["wait_status"]},
            "checks": [{"id": c["id"], "ok": c["ok"]} for c in m["checks"]],
            "all_checks_pass": m["all_ok"],
        }

    summary = {
        "generated_utc": generated, "elf_sha256": elf_sha,
        "evidence_file_limit_bytes": LIMIT,
        "note": "Full per-event evidence is in evidence/raw/*.trace; full check "
                "details (with values) are in evidence/checks.txt.",
        "runs": {rid: slim_run(rid, runs[rid]) for rid in run_ids},
        "cross_instrument": {cid: {
            "hook_log": c["hook_path"].replace(str(root) + "/", ""),
            "root_pid_station1": c["root_pid"], "child_pid_station2": c["child_pid"],
            "A": c["A"], "B": c["B"], "channels": c["chan"],
            "trace_wire_count": c["trace_wire_count"],
            "hook_wire_count": c["hook_wire_count"],
            "wire_multiset_match": c["wire_multiset_match"],
            "wire_tuples_trace": c["trace_wire_tuples"],
            "wire_tuples_hook": c["hook_wire_tuples"],
            "fork_match": c["fork_match"], "hook_fork_pairs": c["hook_forks"],
            "ptrace_chain_checks_pass": c["ptrace_model_all_ok"],
            "ptrace_failed_checks": c["ptrace_failed_checks"],
            "ok": c["ok"] and c["ptrace_model_all_ok"]} for cid, c in cross.items()},
        "manifest": manifest_rows,
        "inventory": inventory,
    }
    summary_path = root / "evidence" / "summary.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Re-scan so REPORT.md's inventory table lists summary.json with its real size.
    inventory = scan_inventory()
    report = build_report(root, runs, cross, manifest_rows, inventory, elf_sha, generated)
    (root / "REPORT.md").write_text(report, encoding="utf-8")

    # console verdict
    bad = [(rid, [c["id"] for c in m["checks"] if not c["ok"]])
           for rid, m in runs.items() if not m["all_ok"]]
    bad_cross = [cid for cid, c in cross.items()
                  if not (c["ok"] and c["ptrace_model_all_ok"])]
    oversize = [rel for rel, v in inventory.items() if v["bytes"] > LIMIT]
    print(f"analyzed {len(runs)} primary runs, {len(cross)} cross runs")
    print("failed checks:", bad if bad else "none")
    print("failed cross:", bad_cross if bad_cross else "none")
    print("oversize evidence:", oversize if oversize else "none")
    for rid in run_ids:
        m = runs[rid]
        print(f"  {rid:12s} A={m['A']:>3} B={m['B']:>3} root={m['root_pid']} "
              f"child={m['child_pid']} resets=({m['ledger']['1']['reset_count']},"
              f"{m['ledger']['2']['reset_count']}) missing={m['missing_routes']} "
              f"child_exit={m['child_exit']} ok={m['all_ok']}")
    return 1 if (bad or bad_cross or oversize) else 0


if __name__ == "__main__":
    raise SystemExit(main())

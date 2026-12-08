#!/usr/bin/env bash
# run_all.sh - reproducible evidence pipeline for lab-04 (two conveyor belts).
#
#   1. builds the ptrace tracer (wiretracer) and the LD_PRELOAD wire hook
#   2. captures REPEATS runs of each mode (normal has NO argument, as specified)
#   3. captures one paired run per mode under the LD_PRELOAD hook as an
#      independent same-run instrument cross-check
#   4. enforces the 48 KiB per-evidence cap
#   5. runs analyze.py to cross-check every run and regenerate REPORT.md
#
# Usage: ./run_all.sh [REPEATS]   (default REPEATS=3)
set -u
cd "$(dirname "$0")"

ROOT="$(cd .. && pwd)"
INPUT_ELF="/workspace/.task-inputs/lab-04.elf"
RAW="$ROOT/evidence/raw"
REPEATS="${1:-3}"
LIMIT=49152   # 48 KiB

mkdir -p "$RAW"

echo "[1/5] building instruments"
gcc -O2 -Wall -Wextra -o wiretracer wiretracer.c || { echo "tracer build failed"; exit 1; }
gcc -O2 -Wall -Wextra -fPIC -shared -o wirehook.so wirehook.c -ldl || { echo "hook build failed"; exit 1; }
sha256sum "$INPUT_ELF" | tee "$ROOT/evidence/elf.sha256"

: > "$RAW/manifest.tsv"
echo -e "run_id\tmode\tkind\trepeat\ttrace\tterminal\thook\tbytes_trace\telf_sha256\tstarted_utc" >> "$RAW/manifest.tsv"

elf_sha=$(sha256sum "$INPUT_ELF" | awk '{print $1}')

run_capture() {
    local run_id="$1" mode="$2" kind="$3" rep="$4" extra_env_prefix="$5"
    local trace="$RAW/${run_id}.trace"
    local term="$RAW/${run_id}.terminal"
    local err="$RAW/${run_id}.tracererr"
    local hook="${6:-}"
    local started
    started=$(date -u +%Y-%m-%dT%H:%M:%SZ)

    local mode_arg=()
    if [ "$mode" != "normal" ]; then
        mode_arg=("$mode")
    fi

    echo "  -> $run_id (mode=$mode kind=$kind)"
    if [ -n "$extra_env_prefix" ]; then
        env $extra_env_prefix "$PWD/wiretracer" "$trace" -- "$INPUT_ELF" "${mode_arg[@]}" \
            >"$term" 2>"$err"
    else
        "$PWD/wiretracer" "$trace" -- "$INPUT_ELF" "${mode_arg[@]}" \
            >"$term" 2>"$err"
    fi
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo "ERROR: tracer for $run_id exited $rc; see $err" >&2
        cat "$err" >&2
        exit 1
    fi

    local bytes
    bytes=$(stat -c %s "$trace")
    if [ "$bytes" -gt "$LIMIT" ]; then
        echo "ERROR: evidence $trace is $bytes bytes > 48 KiB ($LIMIT)" >&2
        exit 1
    fi
    for f in "$term" "$err" "$hook"; do
        if [ -n "$f" ] && [ -f "$f" ]; then
            local b
            b=$(stat -c %s "$f")
            if [ "$b" -gt "$LIMIT" ]; then
                echo "ERROR: evidence $f is $b bytes > 48 KiB" >&2
                exit 1
            fi
        fi
    done

    echo -e "${run_id}\t${mode}\t${kind}\t${rep}\t${trace#$ROOT/}\t${term#$ROOT/}\t${hook#$ROOT/}\t${bytes}\t${elf_sha}\t${started}" >> "$RAW/manifest.tsv"
}

echo "[2/5] primary repeated captures (${REPEATS} per mode)"
for mode in normal edge early; do
    for k in $(seq 1 "$REPEATS"); do
        run_capture "${mode}-r${k}" "$mode" primary "$k" ""
    done
done

echo "[3/5] paired ptrace + LD_PRELOAD cross-instrument captures"
for mode in normal edge early; do
    hook="$RAW/cross-${mode}.hook.txt"
    rm -f "$hook"
    run_capture "cross-${mode}" "$mode" cross 1 \
        "WIREHOOK_LOG=$hook LD_PRELOAD=$PWD/wirehook.so" "$hook"
done

echo "[4/5] size gate for every evidence file under evidence/"
over=0
while IFS= read -r f; do
    b=$(stat -c %s "$f")
    if [ "$b" -gt "$LIMIT" ]; then
        echo "OVER 48KiB: $f ($b)"; over=1
    fi
done < <(find "$ROOT/evidence" -type f)
[ "$over" -eq 0 ] && echo "all evidence files <= 48 KiB"

echo "[5/5] analysis + report"
python3 -I "$PWD/analyze.py" --delivery-root "$ROOT" || { echo "analysis failed"; exit 1; }

echo "DONE. Report: $ROOT/REPORT.md ; machine data: $ROOT/evidence/summary.json"

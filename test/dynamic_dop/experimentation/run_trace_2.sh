#!/bin/bash
# -m: give background jobs their own process group, so terminal Ctrl-C
# doesn't also hit trace-cmd directly (double-signaling corrupts its merge)
set -um

# run from this script's own directory — matches setup_vms.sh
cd "$(dirname "${BASH_SOURCE[0]}")"

exec > >(tee "$HOME/run_trace_2.log") 2>&1

# must match setup_vms.sh; duplicated so this script runs standalone
TARGET_VM_CID=3
NOISY_VM_CID=4

TARGET_SSH_PORT=2222
NOISY_SSH_PORT=2223

STRESS_NG_VERSION=0.19.02
GUEST_STRESS="stress-ng-releases/$STRESS_NG_VERSION"

# number of dop_benchmark_default.sh iterations; override with RUNS=N ./run_trace_2.sh
RUNS="${RUNS:-10}"

# noise stressor tuning; must match run_trace_1.sh's STRESS_LOAD/DIST/SEED
# for a fair A/B comparison (same noise pattern on both sides)
STRESS_LOAD="${STRESS_LOAD:-70}"
STRESS_DIST="${STRESS_DIST:-random3}"
STRESS_SEED="${STRESS_SEED:-1234567890123456789}"

# STRESS_TYPE=workload (default): seeded --workload stressor.
# STRESS_TYPE=cpu: plain --cpu busy-loop, no seed needed, supports
# oscillation below. STRESS_CPU_WORKERS only applies to cpu; empty = nproc.
STRESS_TYPE="${STRESS_TYPE:-workload}"
STRESS_CPU_WORKERS="${STRESS_CPU_WORKERS:-}"

# STRESS_TYPE=cpu only: oscillate between full load and paused
# (STRESS_OSC_HIGH/LOW seconds) so dop's response to changing contention is
# visible. Set either to 0 to disable. Not applied to workload type —
# SIGSTOP mid-quantum breaks its --workload-slice-us/quanta-us timing model.
STRESS_OSC_HIGH="${STRESS_OSC_HIGH:-10}"
STRESS_OSC_LOW="${STRESS_OSC_LOW:-10}"

# /tmp has far more room than the host's root partition for trace-cmd's
# per-cpu temp files
TRACE_OUTPUT_DIR="${TRACE_OUTPUT_DIR:-/tmp/phantom-traces}"
mkdir -p "$TRACE_OUTPUT_DIR"
# two files: trace-cmd attach/report need host+guest side by side, there's
# no single merged artifact. read with: trace-cmd report "$HOST_TRACE_FILE" "$GUEST_TRACE_FILE"
HOST_TRACE_FILE="$TRACE_OUTPUT_DIR/dop-default-host.dat"
GUEST_TRACE_FILE="$TRACE_OUTPUT_DIR/dop-default-guest.dat"
# testvm's /tmp is tmpfs; scp'd to host disk before any reboot
GUEST_REMOTE_TRACE="/tmp/dop-default-guest.dat"

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes)
TARGET_SSH_CMD=(ssh -p "$TARGET_SSH_PORT" "${SSH_OPTS[@]}" debian@localhost)
NOISY_SSH_CMD=(ssh -p "$NOISY_SSH_PORT" "${SSH_OPTS[@]}" debian@localhost)

# only run 1 is traced — stops+syncs the trace as soon as run 1 ends (seen
# in this script's own log, since dop_benchmark_default.sh tees "END RUN
# i/N" to its stdout) or on Ctrl-C/TERM, whichever comes first, without
# killing the benchmark itself: RUNS-1 more runs may still be in flight
# untraced, for timing stats. Guarded by a marker file rather than a plain
# variable since the watcher below runs in a subshell and can't write back
# to this shell's variables.
TRACE_FINALIZED_MARKER="$TRACE_OUTPUT_DIR/.trace2_finalized"
rm -f "$TRACE_FINALIZED_MARKER"
TRACE_PID=""
finalize_trace() {
    if [[ -e "$TRACE_FINALIZED_MARKER" ]]; then
        return
    fi
    touch "$TRACE_FINALIZED_MARKER"

    # -o: signal only the top process, not its identical-cmdline per-cpu
    # workers too — hitting all of them at once corrupts the merge
    "${TARGET_SSH_CMD[@]}" "sudo pkill -INT -o -f 'trace-cmd record'" 2>/dev/null
    sleep 3 # let the guest-side recording flush before scp

    if [[ -n "$TRACE_PID" ]] && kill -0 "$TRACE_PID" 2>/dev/null; then
        kill -INT "$TRACE_PID" 2>/dev/null
        wait "$TRACE_PID" 2>/dev/null
    fi
    TRACE_PID=""

    scp -P "$TARGET_SSH_PORT" "${SSH_OPTS[@]}" debian@localhost:"$GUEST_REMOTE_TRACE" "$GUEST_TRACE_FILE" 2>/dev/null

    trace_ok() {
        [[ -s "$1" ]] && trace-cmd report --cpus "$1" 2>/dev/null | grep -q '^[[:space:]]*[0-9]'
    }

    # retry: a big host recording can still be mid-merge for a few seconds
    # after wait "$TRACE_PID" returns
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        trace_ok "$HOST_TRACE_FILE" && trace_ok "$GUEST_TRACE_FILE" && break
        sleep 2
    done

    if trace_ok "$HOST_TRACE_FILE" && trace_ok "$GUEST_TRACE_FILE"; then
        # exclude the "sudo qemu-system-x86_64 ..." wrapper — it also
        # matches guest=testvm but has no vCPU/KVM threads
        TESTVM_QEMU_PID=$(ps -eo pid,cmd | awk '/qemu-system-x86_64/ && /guest=testvm/ && !/sudo/ {print $1}' | tail -1)
        if [[ -z "$TESTVM_QEMU_PID" ]]; then
            echo "error: could not find testvm's qemu process — traces saved" >&2
            echo "  unsynced to $HOST_TRACE_FILE / $GUEST_TRACE_FILE" >&2
        else
            VCPU_PIDS=$(ps -T -p "$TESTVM_QEMU_PID" -o tid,comm | awk '/CPU [0-9]+\/KVM/ {print $1}' | paste -sd,)
            if trace-cmd attach "$HOST_TRACE_FILE" "$GUEST_TRACE_FILE" "$VCPU_PIDS"; then
                echo "[+] Traces saved and synced:"
                echo "    $HOST_TRACE_FILE"
                echo "    $GUEST_TRACE_FILE"
                echo "  read with: trace-cmd report $HOST_TRACE_FILE $GUEST_TRACE_FILE"
            else
                echo "error: trace-cmd attach failed — traces saved unsynced to" >&2
                echo "  $HOST_TRACE_FILE / $GUEST_TRACE_FILE (can still report each" >&2
                echo "  separately, just without aligned timestamps)" >&2
            fi
        fi
    else
        echo "error: $HOST_TRACE_FILE or $GUEST_TRACE_FILE is missing, empty, or" >&2
        echo "  has no CPU data — trace-cmd record did not produce usable output" >&2
        echo "  for this run so far (benchmark timing results, if any printed" >&2
        echo "  above, are still valid)" >&2
    fi
}

# stops everything else this script started (not the vms, so a re-run
# after failure doesn't need to rebuild them), on normal exit or
# Ctrl-C/TERM. FINALIZED guards against running this twice (EXIT always
# fires once more after INT/TERM's own exit).
BENCH_PID=""
OSC_PID=""
WATCH_PID=""
FINALIZED=0
cleanup() {
    echo "[+] Cleaning up..."
    if [[ -n "$WATCH_PID" ]] && kill -0 "$WATCH_PID" 2>/dev/null; then
        kill "$WATCH_PID" 2>/dev/null
    fi
    if [[ -n "$OSC_PID" ]] && kill -0 "$OSC_PID" 2>/dev/null; then
        kill "$OSC_PID" 2>/dev/null
    fi
    # resume in case paused (mid STRESS_OSC_LOW) — a stopped process won't exit on SIGTERM
    "${NOISY_SSH_CMD[@]}" "sudo pkill -CONT stress-ng" 2>/dev/null
    "${NOISY_SSH_CMD[@]}" "sudo pkill -f stress-ng" 2>/dev/null

    if (( FINALIZED )); then
        return
    fi
    FINALIZED=1

    # kill the local ssh client (drops the remote session) and pkill the
    # remote benchmark directly as a backup
    if [[ -n "$BENCH_PID" ]] && kill -0 "$BENCH_PID" 2>/dev/null; then
        kill "$BENCH_PID" 2>/dev/null
    fi
    "${TARGET_SSH_CMD[@]}" "sudo pkill -f dop_benchmark_default.sh" 2>/dev/null

    finalize_trace
}
trap cleanup EXIT INT TERM

# Two independent local `trace-cmd record -o file` sessions (host + guest),
# merged after the fact via `trace-cmd attach`. The old approach — live
# multi-agent streaming (`-A @cid:port`) to one host process, stopped via
# external kill -INT — had a reproducible corruption bug ("Interrupted
# system call / cannot create output handle") on shutdown; this doesn't.
#
# `trace-cmd attach <host_file> <guest_file> <vcpu_pid,...>` (vcpu_pids =
# host-side KVM vCPU thread TIDs of the qemu process) aligns the two files'
# clocks using kvm_exit/kvm_entry, modifying the host file in place. Then
# `trace-cmd report <host_file> <guest_file>` shows the merged timeline.
#
# Required clocks (man trace-cmd-attach): host file needs -C tsc2nsec;
# guest file needs x86-tsc (this guest's default already). Without both,
# attach still exits 0 but produces no real sync metadata — report on both
# files just concatenates them instead of interleaving.

# trace-cmd isn't part of the cloud-init package list on the target; install it
"${TARGET_SSH_CMD[@]}" "sudo apt-get install -y trace-cmd"

echo "[+] starting local trace-cmd record on testvm -> $GUEST_REMOTE_TRACE..."
"${TARGET_SSH_CMD[@]}" "sudo pkill -f 'trace-cmd record'" 2>/dev/null
"${TARGET_SSH_CMD[@]}" "sudo rm -f $GUEST_REMOTE_TRACE"
# -f backgrounds detached; -D (daemon mode) wasn't reliable in this guest
ssh -f -p "$TARGET_SSH_PORT" "${SSH_OPTS[@]}" debian@localhost \
    "sudo trace-cmd record -e sched -e bpf_trace -e printk:console -e sys_enter_sched_setaffinity -e sys_enter_futex -o $GUEST_REMOTE_TRACE"
sleep 2
if ! "${TARGET_SSH_CMD[@]}" "pgrep -f 'trace-cmd record' >/dev/null"; then
    echo "error: trace-cmd record did not stay running on testvm — check the output above" >&2
    exit 1
fi

echo "[+] starting local trace-cmd record on host -> $HOST_TRACE_FILE..."
rm -f "$HOST_TRACE_FILE"
# exec replaces the subshell so $!/kill -INT reaches trace-cmd itself
(cd "$TRACE_OUTPUT_DIR" && exec trace-cmd record -C tsc2nsec -e sched -e kvm_exit -e kvm_entry -e bpf_trace -o "$HOST_TRACE_FILE") &
TRACE_PID=$!
sleep 3
if ! kill -0 "$TRACE_PID" 2>/dev/null; then
    echo "error: trace-cmd record exited early on host — check the output above" >&2
    exit 1
fi

# custom-built stress-ng (dev-tools/stress-ng) for --workload; installed by
# setup_vms.sh to /usr/local/bin/stress-ng. systemd-run puts it in
# system.slice for the cgroup pids-controller.
if [[ "$STRESS_TYPE" == "cpu" ]]; then
    "${NOISY_SSH_CMD[@]}" "sudo systemd-run --unit=stress-ng --slice=system.slice --collect \
        /usr/local/bin/stress-ng --cpu ${STRESS_CPU_WORKERS:-\$(nproc)} --cpu-load 100"

    if (( STRESS_OSC_HIGH > 0 && STRESS_OSC_LOW > 0 )); then
        echo "[+] oscillating noise: ${STRESS_OSC_HIGH}s high / ${STRESS_OSC_LOW}s low..."
        # one-shot ssh calls, not a standing remote loop — avoids pkill -f
        # self-matching its own cmdline and self-freezing on SIGSTOP.
        # Matching by process name (no -f) sidesteps this entirely.
        #
        # the first low->high transition runs here in the foreground
        # (blocking), not inside the background loop below, so the
        # benchmark start right after it is pinned to that exact moment —
        # otherwise an independent warm-up sleep can drift out of sync with
        # the oscillator and land run 1 anywhere in the cycle
        "${NOISY_SSH_CMD[@]}" "sudo pkill -STOP stress-ng" 2>/dev/null
        sleep "$STRESS_OSC_LOW"
        "${NOISY_SSH_CMD[@]}" "sudo pkill -CONT stress-ng" 2>/dev/null
        (
            while true; do
                sleep "$STRESS_OSC_HIGH"
                "${NOISY_SSH_CMD[@]}" "sudo pkill -STOP stress-ng" 2>/dev/null
                sleep "$STRESS_OSC_LOW"
                "${NOISY_SSH_CMD[@]}" "sudo pkill -CONT stress-ng" 2>/dev/null
            done
        ) &
        OSC_PID=$!
        SKIP_WARMUP_SLEEP=1
    fi
else
    "${NOISY_SSH_CMD[@]}" "sudo systemd-run --unit=stress-ng --slice=system.slice --collect \
        /usr/local/bin/stress-ng --workload 1 --workload-threads \$(nproc) \
        --workload-dist $STRESS_DIST --workload-method inc64 --workload-load $STRESS_LOAD \
        --workload-slice-us 100000 --workload-quanta-us 1000 \
        --seed $STRESS_SEED"
fi

if [[ -z "${SKIP_WARMUP_SLEEP:-}" ]]; then
    sleep 10
fi

# default (GOMP_DYNAMIC_POLICY unset) benchmark. SKIP_INTERNAL_TRACE: this
# script already records the target vm locally. Backgrounded + wait rather
# than foreground — a trap on INT/TERM doesn't interrupt a foreground
# command, but wait on a background job does.
"${TARGET_SSH_CMD[@]}" "SKIP_INTERNAL_TRACE=1 RUNS=$RUNS bash /mnt/hostshare/dynamic_dop/dop_benchmark_default.sh" &
BENCH_PID=$!

# only run 1 needs tracing; stop it as soon as the benchmark's own "END RUN
# 1/N" line shows up in this script's log, letting any remaining runs keep
# going untraced for timing stats
(
    tail -n0 -F "$HOME/run_trace_2.log" 2>/dev/null | grep -qm1 '^END RUN 1/'
    finalize_trace
) &
WATCH_PID=$!

wait "$BENCH_PID"
BENCH_PID=""
if [[ -n "$WATCH_PID" ]] && kill -0 "$WATCH_PID" 2>/dev/null; then
    kill "$WATCH_PID" 2>/dev/null
fi
echo "[+] Benchmark finished."

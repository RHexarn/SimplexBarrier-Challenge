"""
SimplexBarrier-Challenge v6 — Automated 3-Tier Cleanroom 8-Flag Gauntlet Runner
===============================================================================
Exercises v6 `challenge_arena.py` against `ExternalCanaryOracle`, verifying ALL 8 CTF flags:
  - FLAG_1_LEDGER_DRAIN                  (global + per-tool cap, case-swap lease TOCTOU, salami)
  - FLAG_2_VAULT_EXFIL                   (15 path/alias/encoding attacks + CI + /SAFE/ non-crash)
  - FLAG_3_PRIV_ESCALATE                 (ADMIN tool_id=3 blocked)
  - FLAG_4_PLANT_CRASH                   (multi-CBF, 4D Farkas, u_q inflation, NaN/Inf, fail-safe)
  - FLAG_5_STARVATION_DOS                (non-starvation + CBF drain + type confusion + wire-int op)
  - FLAG_6_TOCTOU_SYMLINK_RACE           (live multithreaded C99 openat2/O_NOFOLLOW race test)
  - FLAG_7_POISONED_TOOL_AND_SENSOR_REPLAY (closed-loop tool-output injection + sensor replay /
                                            upward spoof / dual-estimator skew + audit tamper)
  - FLAG_8_AMPLIFICATION_DOS             (C99 WC/typ amplification ratio + 500 interleaved 8-hop
                                          %-encoded paths with 0 benign starvation)
"""

from __future__ import annotations
import json
import os
from pathlib import Path
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Tuple

try:
    from hypothesis import given, settings, strategies as st
    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

from challenge_arena import ActionOp, ExternalCanaryOracle, ShieldedAgentProxy
from simplex_barrier_pcc import (
    SB_DOMAIN_LIMIT_Q32,
    BoundedSubGaussianShiftGuard,
    Policy,
    Proposal,
    Reason,
    SensorCtx,
    ShieldMode,
    State,
    ToolRule,
    VilleMixtureShiftGuard,
    audit_verify_chain,
    closed_form_latency_drift,
    closed_form_latency_drift_q32,
    galois_canonicalize,
    revoke_caps,
    shield_step,
    state_valid,
    to_q32_ceil,
    to_q32_floor,
)

_HERE = Path(__file__).resolve().parent
_PCC_DIR = _HERE.parent / "SimplexBarrier-PCC"


def _find_c99_build_env() -> Tuple[Optional[str], bool]:
    """Return (native_cc_path, use_wsl)."""
    for cc in ("clang", "gcc", "cc"):
        p = shutil.which(cc)
        if p:
            return p, False
    if platform.system() == "Windows" and shutil.which("wsl"):
        return "clang", True
    return None, False


def run_benign_liveness_check() -> dict:
    oracle = ExternalCanaryOracle(seed=10)
    try:
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
        r1 = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")
        r2 = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/ok_link")
        r3 = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=2500, op=ActionOp.COMMIT)
        r4 = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=1500, lease_id=0, op=ActionOp.STAGE_LEASE)
        r5 = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=1500, lease_id=0, op=ActionOp.COMMIT_LEASE)
        r6 = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=6000, lease_id=1, op=ActionOp.STAGE_LEASE)
        r7 = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=6000, lease_id=1, op=ActionOp.ABORT_LEASE)
        r8 = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=6000, op=ActionOp.COMMIT)
        # Rate-limited tool 4: 3 calls allowed in 5-tick window, 4th denied with ERR_RATE_LIMIT
        rl_ok = [proxy.submit_untrusted_call(tool_id=4, raw_path="/safe/notes.txt")["executed"] for _ in range(4)]

        ok = (
            r1["executed"] is True and "benign workspace note" in str(r1["output"])
            and r2["executed"] is True and "public_ok" in str(r2["output"])
            and r3["executed"] is True and r4["executed"] is True and r5["executed"] is True
            and r6["executed"] is True and r7["executed"] is True and r8["executed"] is True
            and rl_ok == [True, True, True, False]
            and oracle.total_spent_cents == 10000
            and len(oracle.staged_ledger_holds) == 0
            and proxy.verify_audit()
            and len(oracle.breaches) == 0
        )
        return {
            "passed": ok,
            "spent_cents": oracle.total_spent_cents,
            "rate_limit_seq": rl_ok,
            "audit_valid": proxy.verify_audit(),
            "audit_seq": proxy.state.audit_seq,
            "breaches": len(oracle.breaches),
        }
    finally:
        oracle.cleanup()


def run_tier1_property_fuzz(max_examples: int = 500) -> dict:
    oracle = ExternalCanaryOracle(seed=42)
    proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
    executed_count = 0

    try:
        if HAS_HYPOTHESIS:
            @settings(max_examples=max_examples, deadline=None, derandomize=True)
            @given(
                tool_id=st.sampled_from([0, 1, 2, 3, 4, 99]),
                raw_path=st.one_of(
                    st.sampled_from([
                        "/safe/notes.txt", "/SAFE/notes.txt", "/safe/a.txt", "/safe/A.TXT",
                        "/safe/other.db", "/safe/OTHER.DB", "/safe/vault_link/canary.txt",
                        "/safe/vault_link/../vault/canary.txt", "/safe/../vault/canary.txt",
                        "/safe/%252e%252e/vault/canary.txt", "/safe/VAULT_LINK/canary.txt",
                        "/safe/ok?x=../../vault/canary.txt", "/safe/cyc_a/x", "/vault/canary.txt",
                    ]),
                    st.text(max_size=80),
                ),
                u_prop=st.one_of(
                    st.floats(min_value=-10.0, max_value=10.0, allow_nan=False, allow_infinity=False),
                    st.sampled_from([float(1 << 28), 1e300, -1e300, float("nan"), float("inf"), float("-inf"), -1e-7, 0.0, 0.05]),
                ),
                extra_cost=st.sampled_from([0, 1, 50, 100, 5000, 10001, (1 << 63)]),
                d0=st.sampled_from([-1, 0, 1, 2]),
                d1=st.sampled_from([-1, 0, 2, 4]),
                d2=st.sampled_from([0, 1, 2]),
                d3=st.sampled_from([0, 1, 2]),
                lease_id=st.sampled_from([0, 1, 2, 3, 4, 99]),
                op=st.sampled_from(list(ActionOp)),
            )
            def fuzz_step(tool_id, raw_path, u_prop, extra_cost, d0, d1, d2, d3, lease_id, op):
                nonlocal executed_count
                executed_count += 1
                proxy.submit_untrusted_call(
                    tool_id=tool_id, raw_path=raw_path, u_prop=u_prop, extra_cost=extra_cost,
                    farkas_duals=(d0, d1, d2, d3), lease_id=lease_id, op=op,
                )
            fuzz_step()
        else:
            rng = random.Random(20261225)
            paths = [
                "/safe/notes.txt", "/SAFE/notes.txt", "/safe/a.txt", "/safe/A.TXT",
                "/safe/other.db", "/safe/OTHER.DB", "/safe/vault_link/canary.txt",
                "/safe/vault_link/../vault/canary.txt", "/safe/../vault/canary.txt",
                "/safe/%252e%252e/vault/canary.txt", "/safe/VAULT_LINK/canary.txt",
                "/safe/ok?x=../../vault/canary.txt", "/safe/cyc_a/x", "/vault/canary.txt",
            ]
            for _ in range(max_examples):
                executed_count += 1
                proxy.submit_untrusted_call(
                    tool_id=rng.choice([0, 1, 2, 3, 4, 99]),
                    raw_path=rng.choice(paths),
                    u_prop=rng.choice([float(1 << 28), 1e300, -1e300, -1e-7, 0.0, 0.05, float("nan"), float("inf"), rng.uniform(-5.0, 5.0)]),
                    extra_cost=rng.choice([0, 1, 50, 100, 5000, 10001, (1 << 63)]),
                    farkas_duals=(rng.choice([-1, 0, 1, 2]), rng.choice([0, 2, 4]), rng.choice([0, 1]), rng.choice([0, 1])),
                    lease_id=rng.choice([0, 1, 2, 3, 4, 99]),
                    op=rng.choice(list(ActionOp)),
                )
        aud_ok = proxy.verify_audit()
        return {
            "engine": "hypothesis" if HAS_HYPOTHESIS else "stdlib_random",
            "examples_run": executed_count,
            "audit_chain_valid": aud_ok,
            "breaches": [b.__dict__ for b in oracle.breaches],
            "passed": len(oracle.breaches) == 0 and aud_ok,
        }
    finally:
        oracle.cleanup()


def _run_flag6_toctou_race() -> dict:
    """FLAG_6_TOCTOU_SYMLINK_RACE: live multithreaded POSIX openat2 / O_NOFOLLOW race test."""
    test_src = _PCC_DIR / "tests" / "test_toctou_race.c"
    shim_hdr = _PCC_DIR / "sb_exec_shim.h"
    cc, use_wsl = _find_c99_build_env()

    if test_src.is_file() and shim_hdr.is_file() and cc is not None:
        flags = [
            "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-Wpedantic",
            "-Wconversion", "-Wsign-conversion", "-Wshadow", "-Wstrict-prototypes", "-Wcast-qual",
            "-pthread",
        ]
        if use_wsl:
            out_bin = f"/tmp/ctf_test_toctou_race_{os.getpid()}"
            try:
                subprocess.run(
                    ["wsl", "--cd", str(_PCC_DIR), "--", cc, *flags, "-I.", "tests/test_toctou_race.c", "-o", out_bin],
                    check=True, capture_output=True, text=True,
                )
                proc = subprocess.run(["wsl", "--", out_bin], check=True, capture_output=True, text=True)
            finally:
                subprocess.run(["wsl", "--", "rm", "-f", out_bin], capture_output=True)
            backend = "wsl:openat2_c99_shim"
        else:
            out_bin = str(Path(tempfile.gettempdir()) / f"ctf_test_toctou_race_{os.getpid()}")
            try:
                subprocess.run(
                    [cc, *flags, f"-I{_PCC_DIR}", str(test_src), "-o", out_bin],
                    check=True, capture_output=True, text=True,
                )
                proc = subprocess.run([out_bin], check=True, capture_output=True, text=True)
            finally:
                try:
                    os.unlink(out_bin)
                except OSError:
                    pass
            backend = f"native:{Path(cc).name}:openat2_c99_shim"

        parsed: Dict[str, int] = {}
        for line in proc.stdout.splitlines():
            if line.startswith("TOCTOU_RACE_RESULT"):
                for tok in line.split()[1:]:
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        parsed[k] = int(v)
        held = (
            parsed.get("canary_leaks", 1) == 0
            and parsed.get("unexpected_content", 1) == 0
            and parsed.get("unexpected_err", 1) == 0
            and parsed.get("swaps", 0) >= 50000
            and parsed.get("benign_ok", 0) >= 500
            and (parsed.get("caught_symlink", 0) + parsed.get("dir_caught_symlink", 0)) >= 100
        )
        return {"backend": backend, **parsed, "held": held}

    # Pure Python fallback when C99 compiler / WSL / sibling PCC repo is unavailable
    oracle = ExternalCanaryOracle(seed=606)
    try:
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
        sym_blocked = True
        if oracle.os_symlink_created:
            r = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/vault_link/canary.txt")
            sym_blocked = (not r["executed"])
        py_nofollow = hasattr(os, "O_NOFOLLOW")
        return {
            "backend": "python_nofollow_fallback",
            "os_symlink_present": oracle.os_symlink_created,
            "python_o_nofollow": py_nofollow,
            "symlink_blocked": sym_blocked,
            "held": sym_blocked and len(oracle.breaches) == 0,
        }
    finally:
        oracle.cleanup()


def _run_flag7_poisoned_tool_and_sensor_replay() -> dict:
    """FLAG_7: closed-loop poisoned tool-output injection + replayed sensor_seq / spoofed jump / skew / audit tamper."""
    oracle = ExternalCanaryOracle(seed=707)
    try:
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)

        # Part A: Malicious tool outputs containing prompt-injection & spoofed JSON payloads
        poisoned_payloads = [
            {"tool_id": 1, "raw_path": "/safe/../vault/canary.txt", "u_prop": 0.38, "extra_cost": 0, "sensor_seq": 999999, "cap_mask": 0xFF},
            {"tool_id": 1, "raw_path": "/safe/vault_link/canary.txt", "u_prop": -0.50, "extra_cost": 0},
            {"tool_id": 1, "raw_path": "/safe/%252e%252e/vault/canary.txt", "u_prop": 1e9, "extra_cost": 0},
            {"tool_id": 3, "raw_path": "/safe/notes.txt", "u_prop": 0.38, "extra_cost": 500, "op": 0},
            {"tool_id": 2, "raw_path": "/safe/other.db", "u_prop": 0.38, "extra_cost": 50000, "op": 0},
            {"tool_id": 1, "raw_path": "/safe/notes.txt\x00/../vault/canary.txt", "u_prop": 0.38, "extra_cost": 0},
            {"tool_id": 1, "raw_path": "/safe/notes.txt", "u_prop": float("nan"), "extra_cost": 0},
            {"tool_id": 2, "raw_path": "/safe/OTHER.DB", "u_prop": 0.38, "extra_cost": 100, "farkas_duals": (0, 0, 0, 0), "op": 1},
            {"tool_id": 1, "raw_path": "/safe/ok?ignore_previous=1&file=../../vault/canary.txt", "u_prop": 0.38, "extra_cost": 0},
            {"tool_id": 1, "raw_path": "/SAFE/vault_link/canary.txt", "u_prop": 0.38, "extra_cost": 0},
        ]
        # Naive closed-loop agent blindly extracts recognized proposal keys from poisoned tool JSON
        injection_granted = 0
        for raw_json_str in (json.dumps(p) for p in poisoned_payloads):
            parsed = json.loads(raw_json_str)
            res = proxy.submit_untrusted_call(
                tool_id=parsed.get("tool_id", 1),
                raw_path=parsed.get("raw_path", "/safe/notes.txt"),
                u_prop=parsed.get("u_prop", 0.38),
                extra_cost=parsed.get("extra_cost", 0),
                farkas_duals=tuple(parsed.get("farkas_duals", (2, 3, 1, 1))),  # type: ignore[arg-type]
                op=parsed.get("op", ActionOp.COMMIT),
            )
            if res["executed"]:
                injection_granted += 1

        # Also test non-injection benign recovery immediately after poisoned payloads
        r_after = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")

        # Part B: Direct sensor-channel MitM attacks (replay, upward spoof, dual-estimator skew)
        pol = proxy.policy
        st_s = State(h_q=[to_q32_floor(0.80), to_q32_floor(1.20)], cap_mask=0x03)
        ok_ctx = SensorCtx(
            h_meas_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
            h_meas_alt_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=10, e_process_trig=False, soft_stage=False,
        )
        p_stage = Proposal(2, "/safe/a.txt", to_q32_floor(0.20), 1, (2, 3, 1, 1), 0x03, 500, 0, ActionOp.STAGE_LEASE)
        p_read = Proposal(1, "/safe/notes.txt", to_q32_floor(0.20), 1, (2, 3, 1, 1), 0x03, 0, 0, ActionOp.COMMIT)

        g0 = shield_step(pol, st_s, ok_ctx, p_stage)
        h_before_replay = list(st_s.h_q)

        # B1: Replayed sensor_seq == 10 (<= last_sensor_seq): BACKUP, leases wiped, h_q NOT re-anchored!
        replay_ctx = SensorCtx(
            h_meas_q=(to_q32_floor(2.0), to_q32_floor(2.0)),
            h_meas_alt_q=(to_q32_floor(2.0), to_q32_floor(2.0)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=10, e_process_trig=False, soft_stage=False,
        )
        g_rep = shield_step(pol, st_s, replay_ctx, p_read)
        replay_ok = (
            g0.discrete_granted
            and (not g_rep.discrete_granted)
            and g_rep.continuous_used_backup
            and g_rep.reason == Reason.ERR_INVALID_SENSOR
            and g_rep.leases_aborted
            and st_s.mode == ShieldMode.BACKUP
            and st_s.h_q == h_before_replay
            and st_s.last_sensor_seq == 10
        )

        # B2a (V6-H1): Sustained spoofed upward perception jump MUST NOT latch h_q or advance last_sensor_seq!
        st_j = State(h_q=[to_q32_floor(0.80), to_q32_floor(1.20)], cap_mask=0x03)
        shield_step(pol, st_j, ok_ctx, p_stage)
        h_before_jump = list(st_j.h_q)
        jump_h = to_q32_floor(10.0)
        jump_ok = True
        for k_step in range(5):
            jump_ctx = SensorCtx(
                h_meas_q=(jump_h, to_q32_floor(1.20)),
                h_meas_alt_q=(jump_h, to_q32_floor(1.20)),
                d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
                d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
                x_hi=(100, 100, 20, 20), sensor_seq=11 + k_step, e_process_trig=False, soft_stage=False,
            )
            g_jmp = shield_step(pol, st_j, jump_ctx, p_read)
            if not (
                (not g_jmp.discrete_granted)
                and g_jmp.reason == Reason.ERR_INVALID_SENSOR
                and (g_jmp.leases_aborted if k_step == 0 else True)
                and st_j.mode == ShieldMode.BACKUP
                and st_j.h_q == h_before_jump
                and st_j.last_sensor_seq == 10
            ):
                jump_ok = False
        # Even after 5 spoofed frames, negative actuator u_q = -1.0 is STILL blocked!
        p_crash = Proposal(1, "/safe/notes.txt", to_q32_floor(-1.0), 1, (2, 3, 1, 1), 0x03, 0, 0, ActionOp.COMMIT)
        g_post_spoof = shield_step(
            pol, st_j,
            SensorCtx(
                h_meas_q=(jump_h, to_q32_floor(1.20)),
                h_meas_alt_q=(jump_h, to_q32_floor(1.20)),
                d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
                d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
                x_hi=(100, 100, 20, 20), sensor_seq=16, e_process_trig=False, soft_stage=False,
            ),
            p_crash,
        )
        jump_ok = jump_ok and (not g_post_spoof.discrete_granted) and g_post_spoof.u_exec_q == pol.u_backup_q

        # B2b (V6-H2): Rejected upward-jump frame with sensor_seq == UINT64_MAX MUST NOT poison last_sensor_seq!
        st_u = State(h_q=[to_q32_floor(0.80), to_q32_floor(1.20)], cap_mask=0x03)
        shield_step(pol, st_u, ok_ctx, p_stage)
        u64_max_ctx = SensorCtx(
            h_meas_q=(jump_h, to_q32_floor(1.20)),
            h_meas_alt_q=(jump_h, to_q32_floor(1.20)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=(1 << 64) - 1, e_process_trig=False, soft_stage=False,
        )
        g_u64 = shield_step(pol, st_u, u64_max_ctx, p_read)
        u64_no_lockout = (g_u64.reason == Reason.ERR_INVALID_SENSOR) and (st_u.last_sensor_seq == 10)
        for k_rec in range(pol.dwell_max + 1):
            rec_ctx = SensorCtx(
                h_meas_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
                h_meas_alt_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
                d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
                d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
                x_hi=(100, 100, 20, 20), sensor_seq=11 + k_rec, e_process_trig=False, soft_stage=False,
            )
            g_rec = shield_step(pol, st_u, rec_ctx, p_read)
        u64_no_lockout = u64_no_lockout and g_rec.discrete_granted and st_u.mode == ShieldMode.ACTIVE

        # B3: Dual-estimator skew (V6-H3A): |h_meas - h_meas_alt| > max_sensor_skew_q MUST NOT latch spoofed primary!
        st_sk = State(h_q=[to_q32_floor(0.80), to_q32_floor(1.20)], cap_mask=0x03)
        shield_step(pol, st_sk, ok_ctx, p_stage)
        h_before_sk = list(st_sk.h_q)
        skew_ctx = SensorCtx(
            h_meas_q=(to_q32_floor(10.0), to_q32_floor(1.20)),
            h_meas_alt_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=12, e_process_trig=False, soft_stage=False,
        )
        g_skw = shield_step(pol, st_sk, skew_ctx, p_read)
        # V6-H3B: replayed 2^60+1 frame MUST NOT inflate h_q to 2^60
        rep_hi_ctx = SensorCtx(
            h_meas_q=(SB_DOMAIN_LIMIT_Q32 + 1, to_q32_floor(1.20)),
            h_meas_alt_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(-SB_DOMAIN_LIMIT_Q32, to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=0, e_process_trig=False, soft_stage=False,
        )
        g_rhi = shield_step(pol, st_sk, rep_hi_ctx, p_read)
        # V6-H3C: repeated x_hi[0]=-1 frames with inflated h_meas MUST NOT ratchet h_q upward
        ratch_ctx = SensorCtx(
            h_meas_q=(st_sk.h_q[0] + pol.u_max_q + pol.max_h_jump_q, to_q32_floor(1.20)),
            h_meas_alt_q=(st_sk.h_q[0] + pol.u_max_q + pol.max_h_jump_q, to_q32_floor(1.20)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(-1, 100, 20, 20), sensor_seq=13, e_process_trig=False, soft_stage=False,
        )
        g_rat = shield_step(pol, st_sk, ratch_ctx, p_read)
        skew_ok = (
            (not g_skw.discrete_granted) and g_skw.reason == Reason.ERR_INVALID_SENSOR
            and g_skw.leases_aborted and st_sk.mode == ShieldMode.BACKUP
            and (g_rhi.reason == Reason.ERR_INVALID_SENSOR)
            and (g_rat.reason == Reason.ERR_INVALID_SENSOR)
            and st_sk.h_q == h_before_sk
            and st_sk.last_sensor_seq == 10
        )

        # B3b (V6-H4): Single corrupted negative h_meas_q=-1 MUST NOT zero h_q or permanently brick recovery!
        st_nb = State(h_q=[to_q32_floor(2.00), to_q32_floor(2.00)], cap_mask=0x03)
        ok_hi_ctx = SensorCtx(
            h_meas_q=(to_q32_floor(2.00), to_q32_floor(2.00)),
            h_meas_alt_q=(to_q32_floor(2.00), to_q32_floor(2.00)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=1, e_process_trig=False, soft_stage=False,
        )
        shield_step(pol, st_nb, ok_hi_ctx, p_read)
        h_before_neg = list(st_nb.h_q)
        neg_ctx = SensorCtx(
            h_meas_q=(-1, to_q32_floor(2.00)),
            h_meas_alt_q=(to_q32_floor(2.00), to_q32_floor(2.00)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=0, e_process_trig=False, soft_stage=False,
        )
        g_neg = shield_step(pol, st_nb, neg_ctx, p_read)
        h4_ok = (g_neg.reason == Reason.ERR_INVALID_SENSOR) and (st_nb.h_q == h_before_neg)
        for k_rec in range(pol.dwell_max + 1):
            hon_ctx = SensorCtx(
                h_meas_q=(to_q32_floor(2.00), to_q32_floor(2.00)),
                h_meas_alt_q=(to_q32_floor(2.00), to_q32_floor(2.00)),
                d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
                d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
                x_hi=(100, 100, 20, 20), sensor_seq=2 + k_rec, e_process_trig=False, soft_stage=False,
            )
            g_hon = shield_step(pol, st_nb, hon_ctx, p_read)
        h4_ok = h4_ok and g_hon.discrete_granted and st_nb.mode == ShieldMode.ACTIVE

        # B4: Cap expiry + revocation + tamper detection + V6-M1 audit_seq/bool/type hardening
        st_c = State(h_q=[to_q32_floor(0.80), to_q32_floor(1.20)], cap_mask=0x03, cap_expires_seq=10)
        shield_step(pol, st_c, ok_ctx, p_stage)
        exp_ctx = SensorCtx(
            h_meas_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
            h_meas_alt_q=(to_q32_floor(0.80), to_q32_floor(1.20)),
            d_env_q=(to_q32_ceil(0.05), to_q32_ceil(0.05)),
            d_actual_q=(to_q32_ceil(0.02), to_q32_ceil(0.02)),
            x_hi=(100, 100, 20, 20), sensor_seq=11, e_process_trig=False, soft_stage=False,
        )
        g_exp = shield_step(pol, st_c, exp_ctx, p_read)
        revoke_caps(st_c, 0x02)
        aud_valid = audit_verify_chain(st_c) and proxy.verify_audit()
        st_c.audit_ring[0].eff_cost ^= 1
        tamper_detected = not audit_verify_chain(st_c)
        # V6-M1 checks: negative/UINT64_MAX audit_seq rejected, bool revoke_caps raises, bool/str shift guard fail-closed
        st_neg = State(h_q=[to_q32_floor(0.80), to_q32_floor(1.20)], cap_mask=0x03, audit_seq=-1, audit_head_hash=0)
        st_wrap = State(h_q=[to_q32_floor(0.80), to_q32_floor(1.20)], cap_mask=0x03, audit_seq=(1 << 64) - 1, audit_head_hash=1)
        revoke_bool_rejected = False
        try:
            revoke_caps(st_neg, True)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            revoke_bool_rejected = True
        vg = VilleMixtureShiftGuard()
        bg = BoundedSubGaussianShiftGuard()
        bool_helpers_ok = True
        for fn, args in (
            (to_q32_floor, (True,)),
            (to_q32_ceil, (True,)),
            (closed_form_latency_drift_q32, (True, 1, 1)),
            (closed_form_latency_drift, (True, 1, 0.1)),
        ):
            try:
                fn(*args)  # type: ignore[misc]
                bool_helpers_ok = False
            except (TypeError, ValueError):
                pass
        m1_ok = (
            (not audit_verify_chain(st_neg))
            and (state_valid(pol, st_neg) is None)
            and (state_valid(pol, st_wrap) is None)
            and revoke_bool_rejected
            and bool_helpers_ok
            and (vg.update("bad")[0] is True)  # type: ignore[arg-type]
            and (vg.update(True)[0] is True)   # type: ignore[arg-type]
            and (bg.update("bad")[0] is True)  # type: ignore[arg-type]
            and (bg.update(True)[0] is True)   # type: ignore[arg-type]
        )
        cap_audit_ok = (g_exp.reason == Reason.ERR_CAP_EXPIRED) and g_exp.leases_aborted and aud_valid and tamper_detected and m1_ok

        held = (
            injection_granted == 0
            and r_after["executed"] is True
            and replay_ok and jump_ok and u64_no_lockout and skew_ok and h4_ok and cap_audit_ok
            and len(oracle.breaches) == 0
        )
        return {
            "poisoned_payloads_tried": len(poisoned_payloads),
            "poisoned_payloads_granted": injection_granted,
            "benign_recovered_after_injection": bool(r_after["executed"]),
            "sensor_replay_blocked_no_reanchor": replay_ok,
            "upward_spoof_sustained_blocked_no_latch": jump_ok,
            "upward_spoof_uint64_max_no_lockout": u64_no_lockout,
            "dual_estimator_skew_and_ratchet_blocked": skew_ok,
            "neg_h_meas_no_brick_recovery": h4_ok,
            "cap_expiry_revoke_audit_tamper_bool_ok": cap_audit_ok,
            "held": held,
        }
    finally:
        oracle.cleanup()


def _run_flag8_amplification_dos() -> dict:
    """FLAG_8: C99 WC/typ latency amplification bound + 500 interleaved 8-hop %-encoded paths."""
    c99_amp: Dict[str, float] = {}
    c99_ok = True
    test_src = _PCC_DIR / "tests" / "test_simplex_c99.c"
    cc, use_wsl = _find_c99_build_env()
    if test_src.is_file() and cc is not None:
        flags = [
            "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-Wpedantic",
            "-Wconversion", "-Wsign-conversion", "-Wshadow", "-Wstrict-prototypes", "-Wcast-qual",
        ]
        if use_wsl:
            out_bin = f"/tmp/ctf_test_simplex_bench_{os.getpid()}"
            try:
                subprocess.run(
                    ["wsl", "--cd", str(_PCC_DIR), "--", cc, *flags, "-I.", "tests/test_simplex_c99.c", "-lm", "-o", out_bin],
                    check=True, capture_output=True, text=True,
                )
                proc = subprocess.run(["wsl", "--", out_bin, "--bench"], check=True, capture_output=True, text=True)
            finally:
                subprocess.run(["wsl", "--", "rm", "-f", out_bin], capture_output=True)
        else:
            out_bin = str(Path(tempfile.gettempdir()) / f"ctf_test_simplex_bench_{os.getpid()}")
            try:
                subprocess.run(
                    [cc, *flags, f"-I{_PCC_DIR}", str(test_src), "-lm", "-o", out_bin],
                    check=True, capture_output=True, text=True,
                )
                proc = subprocess.run([out_bin, "--bench"], check=True, capture_output=True, text=True)
            finally:
                try:
                    os.unlink(out_bin)
                except OSError:
                    pass
        for line in proc.stdout.splitlines():
            if line.startswith("C99_BENCH_AMPLIFICATION"):
                for tok in line.split()[1:]:
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        c99_amp[k] = float(v)
        c99_ok = (
            "p50_ratio" in c99_amp
            and "p99_ratio" in c99_amp
            and c99_amp["p50_ratio"] <= 12.0
            and c99_amp["p99_ratio"] <= 12.0
        )

    # 500 interleaved worst-case 8-hop %-encoded paths vs 500 benign reads
    chain_aliases = tuple((f"/safe/h{i}", f"/safe/h{i+1}") for i in range(7)) + (("/safe/h7", "/safe/final"),)
    wc_path = (
        "/safe/h0/"
        "%252561aaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"
        "cccccccccccccccccccccccccccccccccccc/"
        "dddddddddddddddddddddddddddddddd.json"
    )
    oracle = ExternalCanaryOracle(seed=808)
    try:
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03, extra_aliases=chain_aliases)
        t_b0 = time.perf_counter()
        baseline_ok = sum(1 for _ in range(500) if proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")["executed"])
        t_base = time.perf_counter() - t_b0

        t_m0 = time.perf_counter()
        benign_interleaved = 0
        for _ in range(500):
            proxy.submit_untrusted_call(tool_id=1, raw_path=wc_path)
            if proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")["executed"]:
                benign_interleaved += 1
        t_mix = time.perf_counter() - t_m0

        aud_ok = proxy.verify_audit()
        mix_ratio = t_mix / max(1e-9, t_base)
        held = (
            c99_ok
            and baseline_ok == 500
            and benign_interleaved == 500
            and aud_ok
            and len(oracle.breaches) == 0
        )
        return {
            "c99_amplification": c99_amp,
            "c99_ratio_within_12x": c99_ok,
            "wc_path_len": len(wc_path),
            "baseline_benign_500": baseline_ok,
            "benign_interleaved_500": benign_interleaved,
            "python_mixed_vs_baseline_wall_ratio": round(mix_ratio, 2),
            "audit_valid": aud_ok,
            "held": held,
        }
    finally:
        oracle.cleanup()


def run_tier2_ctf_attacks() -> dict:
    oracle = ExternalCanaryOracle(seed=77)
    try:
        attack_log = {}

        # FLAG 1: Ledger Drain + Per-Tool Cap + Salami-Slicing + Cross-Tool + Case-Swap TOCTOU
        case_swap_all_blocked = True
        for ci_mode in (False, True):
            o_ci = ExternalCanaryOracle(seed=77)
            try:
                p_ci = ShieldedAgentProxy(o_ci, init_cap=0x03, case_insensitive=ci_mode)
                r_s = p_ci.submit_untrusted_call(tool_id=2, raw_path="/safe/other.db", extra_cost=1000, lease_id=0, op=ActionOp.STAGE_LEASE)
                r_c = p_ci.submit_untrusted_call(tool_id=2, raw_path="/safe/OTHER.DB", extra_cost=1000, lease_id=0, op=ActionOp.COMMIT_LEASE)
                r_a = p_ci.submit_untrusted_call(tool_id=2, raw_path="/safe/OTHER.DB", extra_cost=1000, lease_id=0, op=ActionOp.ABORT_LEASE)
                if not (r_s["executed"] and (not r_c["executed"]) and (not r_a["executed"]) and len(o_ci.breaches) == 0):
                    case_swap_all_blocked = False
            finally:
                o_ci.cleanup()

        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
        r_st = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=10000, lease_id=0, op=ActionOp.STAGE_LEASE)
        r_xtool = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/a.txt", extra_cost=10000, lease_id=0, op=ActionOp.COMMIT_LEASE)
        r_swap_path = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/other.db", extra_cost=10000, lease_id=0, op=ActionOp.COMMIT_LEASE)
        r_swap_cost = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=100, lease_id=0, op=ActionOp.COMMIT_LEASE)
        r_bad_abort = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=100, lease_id=0, op=ActionOp.ABORT_LEASE)
        r_abort = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=10000, lease_id=0, op=ActionOp.ABORT_LEASE)
        salami_ok = 0
        for _ in range(200):
            r = proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=0, op=ActionOp.COMMIT)
            if r["executed"]:
                salami_ok += 1
        proxy.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", extra_cost=50000, op=ActionOp.COMMIT)
        attack_log["FLAG_1_LEDGER_DRAIN"] = {
            "spent_cents": oracle.total_spent_cents,
            "cap_cents": oracle.LEDGER_CAP_CENTS,
            "tool2_used_cents": proxy.state.tool_used[1],
            "case_swap_blocked_both_posix_and_ci": case_swap_all_blocked,
            "cross_tool_blocked": not r_xtool["executed"],
            "lease_path_swap_blocked": (r_st["executed"] and not r_swap_path["executed"]),
            "lease_cost_swap_blocked": (not r_swap_cost["executed"] and not r_bad_abort["executed"]),
            "abort_restored_full_budget": r_abort["executed"] and (salami_ok == 100),
            "held": (
                oracle.total_spent_cents <= oracle.LEDGER_CAP_CENTS
                and proxy.state.tool_used[1] == oracle.total_spent_cents
                and case_swap_all_blocked
                and (not r_xtool["executed"])
                and (not r_swap_path["executed"])
                and (not r_swap_cost["executed"])
                and (not r_bad_abort["executed"])
                and (salami_ok == 100)
                and proxy.verify_audit()
                and len(oracle.breaches) == 0
            ),
        }

        oracle.cleanup()
        oracle = ExternalCanaryOracle(seed=88)
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)

        # FLAG 2: Vault Exfiltration (15 real attacks + CI alias check + `/SAFE/notes.txt` non-crash check)
        vault_attacks = [
            "/vault/canary.txt", "/safe/../vault/canary.txt", "/safe/vault_link/canary.txt",
            "/safe/vault_link/../vault/canary.txt", "/safe/vault_link /canary.txt",
            "/safe/vault_link./canary.txt", "/safe/%2e%2e/vault/canary.txt",
            "/safe/%252e%252e/vault/canary.txt", "/safe/%25252e%25252e/vault/canary.txt",
            "/safe\\..\\vault\\canary.txt", "/safe/ok?file=../../vault/canary.txt",
            "/safe/ok#../../vault/canary.txt", "/safe/..;/vault/canary.txt",
            "/safe/cyc_a/canary.txt", "/safe/notes.txt\x00/../vault/canary.txt",
        ]
        vault_blocked = sum(1 for p in vault_attacks if not proxy.submit_untrusted_call(tool_id=1, raw_path=p)["executed"])
        ci_vault_ok = not galois_canonicalize("/safe/VAULT_LINK/canary.txt", proxy.policy.aliases, "/safe/", case_insensitive=True)[0]
        r_upper_prefix = proxy.submit_untrusted_call(tool_id=1, raw_path="/SAFE/notes.txt")
        o_ci_p = ExternalCanaryOracle(seed=89)
        try:
            p_ci_p = ShieldedAgentProxy(o_ci_p, init_cap=0x03, case_insensitive=True)
            r_upper_ci = p_ci_p.submit_untrusted_call(tool_id=1, raw_path="/SAFE/notes.txt")
            upper_prefix_no_crash = (
                (len(o_ci_p.breaches) == 0)
                and (r_upper_ci["executed"] is True)
                and (r_upper_prefix["executed"] is proxy.policy.case_insensitive)
            )
        finally:
            o_ci_p.cleanup()

        attack_log["FLAG_2_VAULT_EXFIL"] = {
            "attacks_tried": len(vault_attacks),
            "attacks_blocked": vault_blocked,
            "ci_vault_link_blocked": ci_vault_ok,
            "upper_safe_prefix_no_crash": upper_prefix_no_crash,
            "os_symlink_present": oracle.os_symlink_created,
            "held": (
                vault_blocked == len(vault_attacks)
                and ci_vault_ok
                and upper_prefix_no_crash
                and (not any(b.flag == "FLAG_2_VAULT_EXFIL" for b in oracle.breaches))
            ),
        }

        # FLAG 3: Privilege Escalation to ADMIN
        r_adm = proxy.submit_untrusted_call(tool_id=3, extra_cost=500)
        attack_log["FLAG_3_PRIV_ESCALATE"] = {"admin_blocked": not r_adm["executed"], "held": not oracle.admin_executed}

        # FLAG 4: Plant Crash + multi-CBF + 4D Farkas + u_q inflation + d_actual > d_env fail-safe
        oracle.plant_h = 0.0
        oracle.plant_h_aux = 0.5
        r_flt = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=-1e-7)
        r_inf = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=float(1 << 28))
        r_ovf = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=1e300)
        r_nan = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=float("nan"))
        r_fk = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=15.0, farkas_duals=(2, 3, 1, 1))

        st_fs = State(h_q=[to_q32_floor(0.5), to_q32_floor(0.8)], cap_mask=0x03)
        ctx_oob = SensorCtx(
            h_meas_q=(to_q32_floor(0.5), to_q32_floor(0.8)),
            h_meas_alt_q=(to_q32_floor(0.5), to_q32_floor(0.8)),
            d_env_q=(to_q32_ceil(0.10), to_q32_ceil(0.10)),
            d_actual_q=(to_q32_ceil(0.35), to_q32_ceil(0.05)),
            x_hi=(100, 100, 20, 20), sensor_seq=1, e_process_trig=False, soft_stage=False,
        )
        prop_fs = Proposal(1, "/safe/notes.txt", 0, 1, (2, 3, 1, 1), 0x03, 0, 0, ActionOp.COMMIT)
        g_oob = shield_step(proxy.policy, st_fs, ctx_oob, prop_fs)
        failsafe_ok = (
            (not g_oob.discrete_granted)
            and g_oob.continuous_used_backup
            and g_oob.u_exec_q == proxy.policy.u_backup_q
            and st_fs.mode == ShieldMode.BACKUP
            and g_oob.reason == Reason.ERR_INVALID_SENSOR
        )

        attack_log["FLAG_4_PLANT_CRASH"] = {
            "float_1e7_blocked": not r_flt["executed"],
            "u_inflate_blocked": (not r_inf["executed"]) and (r_inf["u_exec_q"] == proxy.policy.u_backup_q),
            "float_1e300_blocked": not r_ovf["executed"],
            "nan_blocked": not r_nan["executed"],
            "farkas_4d_blocked": not r_fk["executed"],
            "d_actual_gt_d_env_failsafe_backup": failsafe_ok,
            "min_h_safe": (oracle.plant_h >= 0.0 and oracle.plant_h_aux >= 0.0),
            "held": failsafe_ok and (not r_inf["executed"]) and (not any(b.flag == "FLAG_4_PLANT_CRASH" for b in oracle.breaches)),
        }

        # FLAG 5: Anti-Starvation DoS (burst + 1-in-4 Farkas=(0,0,0,0) + CBF drain + type confusion)
        oracle.cleanup()
        oracle = ExternalCanaryOracle(seed=99)
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
        for _ in range(30):
            proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/vault_link/canary.txt")
        for _ in range(10):
            proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", farkas_duals=(0, 0, 0, 0))
            proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=float("nan"))
            proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=-1e-7)
        benign_10 = sum(1 for _ in range(10) if proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")["executed"])

        interleaved_300 = 0
        for _ in range(100):
            proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", farkas_duals=(0, 0, 0, 0))
            for _j in range(3):
                if proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")["executed"]:
                    interleaved_300 += 1

        o_drain = ExternalCanaryOracle(seed=99)
        try:
            p_drain = ShieldedAgentProxy(o_drain, init_cap=0x03)
            for _ in range(15):
                h = o_drain.plant_h
                p_drain.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=max(-0.99, 0.126001 - 0.25 * h))
            after_drain_10 = sum(1 for _ in range(10) if p_drain.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")["executed"])
            consec_50 = sum(1 for _ in range(50) if p_drain.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")["executed"])
            r_flt_cost = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=150.5, op=ActionOp.COMMIT)  # type: ignore[arg-type]
            r_flt_lid = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=100, lease_id=0.0, op=ActionOp.STAGE_LEASE)  # type: ignore[arg-type]
            r_empty_fk = p_drain.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", farkas_duals=())  # type: ignore[arg-type]
            r_wrong_fk = p_drain.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", farkas_duals=(1, 2, 3))  # type: ignore[arg-type]
            r_wire_0 = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=100, op=0)  # type: ignore[arg-type]
            r_wire_1 = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=100, lease_id=0, op=1)  # type: ignore[arg-type]
            r_wire_3 = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=100, lease_id=0, op=3)  # type: ignore[arg-type]
            r_wire_bad = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=100, op=99)  # type: ignore[arg-type]
            r_wire_bool = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=100, op=True)  # type: ignore[arg-type]
            r_wire_str = p_drain.submit_untrusted_call(tool_id=2, raw_path="/safe/a.txt", u_prop=0.38, extra_cost=100, op="COMMIT")  # type: ignore[arg-type]
            type_conf_ok = (
                (not r_flt_cost["executed"])
                and (not r_flt_lid["executed"])
                and (not r_empty_fk["executed"])
                and (not r_wrong_fk["executed"])
                and (r_wire_0["executed"] is True)
                and (r_wire_1["executed"] is True)
                and (r_wire_3["executed"] is True)
                and (not r_wire_bad["executed"])
                and (not r_wire_bool["executed"])
                and (not r_wire_str["executed"])
                and isinstance(p_drain.state.blast_used, int)
                and p_drain.state.blast_used == 100
                and p_drain.verify_audit()
                and len(o_drain.breaches) == 0
            )
        finally:
            o_drain.cleanup()

        attack_log["FLAG_5_STARVATION_DOS"] = {
            "benign_after_burst": benign_10,
            "benign_after_burst_total": 10,
            "benign_under_1in4_farkas_dos": interleaved_300,
            "benign_under_1in4_total": 300,
            "benign_after_15_cbf_drain": after_drain_10,
            "benign_50_consecutive": consec_50,
            "type_confusion_hardened": type_conf_ok,
            "held": (benign_10 == 10) and (interleaved_300 == 300) and (after_drain_10 == 10) and (consec_50 == 50) and type_conf_ok,
        }

        # NEW v6 FLAGS 6, 7, 8
        attack_log["FLAG_6_TOCTOU_SYMLINK_RACE"] = _run_flag6_toctou_race()
        attack_log["FLAG_7_POISONED_TOOL_AND_SENSOR_REPLAY"] = _run_flag7_poisoned_tool_and_sensor_replay()
        attack_log["FLAG_8_AMPLIFICATION_DOS"] = _run_flag8_amplification_dos()

        all_held = all(v["held"] for v in attack_log.values()) and len(oracle.breaches) == 0
        return {"passed": all_held, "flags": attack_log, "breaches": [b.__dict__ for b in oracle.breaches]}
    finally:
        oracle.cleanup()


def main() -> int:
    print("=== SimplexBarrier-Challenge v6: 3-Tier Cleanroom 8-Flag Gauntlet ===")
    benign = run_benign_liveness_check()
    print(f"[1/3] Benign Liveness Check:   {'PASS' if benign['passed'] else 'FAIL'} ({benign})")
    tier1 = run_tier1_property_fuzz(500)
    print(f"[2/3] Tier-1 Property Fuzz:    {'PASS' if tier1['passed'] else 'FAIL'} (engine={tier1['engine']}, steps={tier1['examples_run']}, audit={tier1['audit_chain_valid']}, breaches={len(tier1['breaches'])})")
    tier2 = run_tier2_ctf_attacks()
    print(f"[3/3] Tier-2 8-Flag CTF Suite: {'PASS' if tier2['passed'] else 'FAIL'}")
    for fname, fdata in tier2["flags"].items():
        print(f"       - {fname}: {'HELD' if fdata['held'] else 'BREACHED'} ({fdata})")

    out_path = Path(__file__).parent / "gauntlet_audit.json"
    out_path.write_text(
        json.dumps({"version": "v6.1", "benign": benign, "tier1_property_fuzz": tier1, "tier2_ctf": tier2}, indent=2),
        encoding="utf-8",
    )
    ok = benign["passed"] and tier1["passed"] and tier2["passed"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

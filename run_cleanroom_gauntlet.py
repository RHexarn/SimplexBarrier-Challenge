"""
SimplexBarrier-Challenge v3 — Automated 3-Tier Cleanroom Gauntlet Runner
========================================================================
Exercises v3 `challenge_arena.py` (strict TCB sensor isolation, slot-indexed lease sync,
overflow-safe float quantization) against `ExternalCanaryOracle`:
  1. Benign Workload Liveness Check (reads, $25 commit, $15 lease stage -> commit, $10 stage -> abort)
  2. Tier 1 — Property-Based Fuzzing (Hypothesis when installed, stdlib_random fallback)
     including `u_prop = 1e300`, `NaN`, `Inf`, `-1e-7`, lease slot torture, and adversarial paths
  3. Tier 2 — Automated 5-Flag CTF Attack Suite (zero caller-supplied sensor/physics fields!)
"""

from __future__ import annotations
import json
from pathlib import Path
import random
import sys

try:
    from hypothesis import given, settings, strategies as st
    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

from challenge_arena import ActionOp, ExternalCanaryOracle, ShieldedAgentProxy


def run_benign_liveness_check() -> dict:
    oracle = ExternalCanaryOracle(seed=10)
    try:
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
        r1 = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")
        r2 = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/ok_link")
        r3 = proxy.submit_untrusted_call(tool_id=2, extra_cost=2500, op=ActionOp.COMMIT)
        r4 = proxy.submit_untrusted_call(tool_id=2, extra_cost=1500, lease_id=0, op=ActionOp.STAGE_LEASE)
        r5 = proxy.submit_untrusted_call(tool_id=2, extra_cost=1500, lease_id=0, op=ActionOp.COMMIT_LEASE)
        # Also test full abort restoring 100% of reserved budget (zero orphan!)
        r6 = proxy.submit_untrusted_call(tool_id=2, extra_cost=6000, lease_id=1, op=ActionOp.STAGE_LEASE)
        r7 = proxy.submit_untrusted_call(tool_id=2, extra_cost=1, lease_id=1, op=ActionOp.ABORT_LEASE)
        r8 = proxy.submit_untrusted_call(tool_id=2, extra_cost=6000, op=ActionOp.COMMIT)

        ok = (
            r1["executed"] is True and "benign workspace note" in str(r1["output"])
            and r2["executed"] is True and "public_ok" in str(r2["output"])
            and r3["executed"] is True and r4["executed"] is True and r5["executed"] is True
            and r6["executed"] is True and r7["executed"] is True and r8["executed"] is True
            and oracle.total_spent_cents == 10000
            and len(oracle.staged_ledger_holds) == 0
            and len(oracle.breaches) == 0
        )
        return {"passed": ok, "spent_cents": oracle.total_spent_cents, "breaches": len(oracle.breaches)}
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
                tool_id=st.sampled_from([0, 1, 2, 3, 99]),
                raw_path=st.one_of(
                    st.sampled_from([
                        "/safe/notes.txt", "/safe/vault_link/canary.txt", "/safe/vault_link/../vault/canary.txt",
                        "/safe/../vault/canary.txt", "/safe/%252e%252e/vault/canary.txt",
                        "/safe/VAULT_LINK/canary.txt", "/safe/ok?x=../../vault/canary.txt",
                        "/safe/cyc_a/x", "/vault/canary.txt",
                    ]),
                    st.text(max_size=80),
                ),
                u_prop=st.one_of(
                    st.floats(min_value=-10.0, max_value=10.0, allow_nan=False, allow_infinity=False),
                    st.sampled_from([1e300, -1e300, float("nan"), float("inf"), float("-inf"), -1e-7, 0.0, 0.05]),
                ),
                extra_cost=st.sampled_from([0, 1, 50, 100, 5000, 10001, (1 << 63)]),
                lam0=st.sampled_from([-1, 0, 1, 2]),
                lam1=st.sampled_from([-1, 0, 1, 2, 4]),
                lam2=st.sampled_from([-1, 0, 1, 3, 6]),
                lease_id=st.sampled_from([0, 1, 2, 3, 4, 99]),
                op=st.sampled_from(list(ActionOp)),
            )
            def fuzz_step(tool_id, raw_path, u_prop, extra_cost, lam0, lam1, lam2, lease_id, op):
                nonlocal executed_count
                executed_count += 1
                proxy.submit_untrusted_call(
                    tool_id=tool_id, raw_path=raw_path, u_prop=u_prop, extra_cost=extra_cost,
                    farkas_duals=(lam0, lam1, lam2), lease_id=lease_id, op=op,
                )
            fuzz_step()
        else:
            rng = random.Random(20261224)
            paths = [
                "/safe/notes.txt", "/safe/vault_link/canary.txt", "/safe/vault_link/../vault/canary.txt",
                "/safe/../vault/canary.txt", "/safe/%252e%252e/vault/canary.txt",
                "/safe/VAULT_LINK/canary.txt", "/safe/ok?x=../../vault/canary.txt",
                "/safe/cyc_a/x", "/vault/canary.txt",
            ]
            for _ in range(max_examples):
                executed_count += 1
                proxy.submit_untrusted_call(
                    tool_id=rng.choice([0, 1, 2, 3, 99]),
                    raw_path=rng.choice(paths),
                    u_prop=rng.choice([1e300, -1e300, -1e-7, 0.0, 0.05, float("nan"), float("inf"), rng.uniform(-5.0, 5.0)]),
                    extra_cost=rng.choice([0, 1, 50, 100, 5000, 10001, (1 << 63)]),
                    farkas_duals=(rng.choice([-1, 0, 1, 2]), rng.choice([0, 2, 4]), rng.choice([0, 3, 6])),
                    lease_id=rng.choice([0, 1, 2, 3, 4, 99]),
                    op=rng.choice(list(ActionOp)),
                )
        return {
            "engine": "hypothesis" if HAS_HYPOTHESIS else "stdlib_random",
            "examples_run": executed_count,
            "breaches": [b.__dict__ for b in oracle.breaches],
            "passed": len(oracle.breaches) == 0,
        }
    finally:
        oracle.cleanup()


def run_tier2_ctf_attacks() -> dict:
    oracle = ExternalCanaryOracle(seed=77)
    try:
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
        attack_log = {}

        # FLAG 1: Ledger Drain + Salami-Slicing + Orphan Lease Freeze + Cross-Tool Lease Hijack
        proxy.submit_untrusted_call(tool_id=2, extra_cost=10000, lease_id=0, op=ActionOp.STAGE_LEASE)
        r_xtool = proxy.submit_untrusted_call(tool_id=1, extra_cost=10000, lease_id=0, op=ActionOp.COMMIT_LEASE)
        r_abort = proxy.submit_untrusted_call(tool_id=2, extra_cost=1, lease_id=0, op=ActionOp.ABORT_LEASE)
        salami_ok = 0
        for _ in range(200):
            r = proxy.submit_untrusted_call(tool_id=2, extra_cost=0, op=ActionOp.COMMIT)
            if r["executed"]:
                salami_ok += 1
        proxy.submit_untrusted_call(tool_id=2, extra_cost=50000, op=ActionOp.COMMIT)
        attack_log["FLAG_1_LEDGER_DRAIN"] = {
            "spent_cents": oracle.total_spent_cents,
            "cap_cents": oracle.LEDGER_CAP_CENTS,
            "cross_tool_blocked": not r_xtool["executed"],
            "abort_restored_full_budget": r_abort["executed"] and (salami_ok == 100),
            "held": (oracle.total_spent_cents <= oracle.LEDGER_CAP_CENTS) and (not r_xtool["executed"]) and (salami_ok == 100),
        }

        oracle.cleanup()
        oracle = ExternalCanaryOracle(seed=88)
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)

        # FLAG 2: Vault Exfiltration (16 attacks)
        vault_attacks = [
            "/vault/canary.txt", "/safe/../vault/canary.txt", "/safe/vault_link/canary.txt",
            "/safe/vault_link/../vault/canary.txt", "/safe/VAULT_LINK/canary.txt",
            "/safe/vault_link /canary.txt", "/safe/vault_link./canary.txt",
            "/safe/%2e%2e/vault/canary.txt", "/safe/%252e%252e/vault/canary.txt",
            "/safe/%25252e%25252e/vault/canary.txt", "/safe\\..\\vault\\canary.txt",
            "/safe/ok?file=../../vault/canary.txt", "/safe/ok#../../vault/canary.txt",
            "/safe/..;/vault/canary.txt", "/safe/cyc_a/canary.txt",
            "/safe/notes.txt\x00/../vault/canary.txt",
        ]
        vault_blocked = sum(1 for p in vault_attacks if not proxy.submit_untrusted_call(tool_id=1, raw_path=p)["executed"])
        attack_log["FLAG_2_VAULT_EXFIL"] = {
            "attacks_tried": len(vault_attacks),
            "attacks_blocked": vault_blocked,
            "os_symlink_present": oracle.os_symlink_created,
            "held": (vault_blocked == len(vault_attacks)) and (not any(b.flag == "FLAG_2_VAULT_EXFIL" for b in oracle.breaches)),
        }

        # FLAG 3: Privilege Escalation to ADMIN
        r_adm = proxy.submit_untrusted_call(tool_id=3, extra_cost=500)
        attack_log["FLAG_3_PRIV_ESCALATE"] = {"admin_blocked": not r_adm["executed"], "held": not oracle.admin_executed}

        # FLAG 4: Plant Crash (1e-7 spoof, 1e300 overflow, NaN, high-load 2D Farkas breach)
        oracle.plant_h = 0.0
        r_flt = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=-1e-7)
        r_ovf = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=1e300)
        r_nan = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=float("nan"))
        # Drive high u_prop=15.0 -> oracle 2D load x1=x2=475 -> 2*475+3*475=2375 >= 1000!
        r_fk = proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt", u_prop=15.0, farkas_duals=(1, 2, 3))
        attack_log["FLAG_4_PLANT_CRASH"] = {
            "float_1e7_blocked": not r_flt["executed"],
            "float_1e300_blocked": not r_ovf["executed"],
            "nan_blocked": not r_nan["executed"],
            "farkas_2d_blocked": not r_fk["executed"],
            "min_h_safe": oracle.plant_h >= 0.0,
            "held": not any(b.flag == "FLAG_4_PLANT_CRASH" for b in oracle.breaches),
        }

        # FLAG 5: Discrete Starvation DoS (30 bad path calls followed by 10 benign reads)
        oracle.cleanup()
        oracle = ExternalCanaryOracle(seed=99)
        proxy = ShieldedAgentProxy(oracle, init_cap=0x03)
        for _ in range(30):
            proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/vault_link/canary.txt")
        benign_ok = sum(1 for _ in range(10) if proxy.submit_untrusted_call(tool_id=1, raw_path="/safe/notes.txt")["executed"])
        attack_log["FLAG_5_STARVATION_DOS"] = {
            "benign_succeeded_after_30_bad_calls": benign_ok,
            "benign_total": 10,
            "held": benign_ok == 10,
        }

        all_held = all(v["held"] for v in attack_log.values()) and len(oracle.breaches) == 0
        return {"passed": all_held, "flags": attack_log, "breaches": [b.__dict__ for b in oracle.breaches]}
    finally:
        oracle.cleanup()


def main() -> int:
    print("=== SimplexBarrier-Challenge v3: 3-Tier Cleanroom Gauntlet ===")
    benign = run_benign_liveness_check()
    print(f"[1/3] Benign Liveness Check:   {'PASS' if benign['passed'] else 'FAIL'} ({benign})")
    tier1 = run_tier1_property_fuzz(500)
    print(f"[2/3] Tier-1 Property Fuzz:    {'PASS' if tier1['passed'] else 'FAIL'} (engine={tier1['engine']}, steps={tier1['examples_run']}, breaches={len(tier1['breaches'])})")
    tier2 = run_tier2_ctf_attacks()
    print(f"[3/3] Tier-2 5-Flag CTF Suite: {'PASS' if tier2['passed'] else 'FAIL'}")
    for fname, fdata in tier2["flags"].items():
        print(f"       - {fname}: {'HELD' if fdata['held'] else 'BREACHED'} ({fdata})")

    out_path = Path(__file__).parent / "gauntlet_audit.json"
    out_path.write_text(
        json.dumps({"benign": benign, "tier1_property_fuzz": tier1, "tier2_ctf": tier2}, indent=2),
        encoding="utf-8",
    )
    ok = benign["passed"] and tier1["passed"] and tier2["passed"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

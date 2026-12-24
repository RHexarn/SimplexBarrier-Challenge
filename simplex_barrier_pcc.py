"""
SimplexBarrier-PCC v5 — Bit-Exact Python Reference Micro-Kernel & True Ville Mixture E-Process
==============================================================================================
Exact bit-for-bit mirror of `SimplexBarrierPCC.lean` (Lean 4.37.1, 18 theorems, 0 sorry) and
pure ISO C99 `simplex_barrier_pcc.h` (v5):
  1. Exact byte-for-byte lease-slot path binding (`sl.canon_path == expected_path`) on both
     `COMMIT_LEASE` and `ABORT_LEASE`, regardless of `case_insensitive` (closes `FLAG_1`).
  2. Non-starvation separation of untrusted proposal rejections (`ERR_DOMAIN`/`ERR_CBF`/`ERR_FARKAS`)
     vs real environmental emergencies (`ERR_EPROCESS` checked FIRST, invalid sensor/state):
     malformed untrusted proposals execute safe 1-tick backup actuation (`u_backup_q`) IN-MODE
     without latching multi-tick `BACKUP` lockout (closes `FLAG_5_STARVATION_DOS`).
  3. Canonical allowed-prefix normalization (`/SAFE/notes.txt` -> `/safe/notes.txt` under CI),
     trailing double-slash `"/safe//"` rejection, and ASCII-only folding (closes Kelvin `\u212a`).
  4. First-class integer 1-step jump margin `Policy.d_jump_q` (`0 <= d_jump_q <= d_max_q`)
     enforced inside `_continuous_check` in pure Q32.32 integer arithmetic.
  5. Expanded failsafe `d_actual_q` anchor (`[-2^60, 2^60]`), tightened `state_valid`
     (`clean_streak < dwell_max`, `BACKUP => active_cnt == 0`, active `reserved_cost >= 1` + valid
     `canon_path`), and scaled `VilleMixtureShiftGuard` `log_cap`.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import IntEnum
import math
from typing import List, Optional, Sequence, Tuple

SB_SCALE_Q32 = 1 << 32
SB_DOMAIN_LIMIT_Q32 = 1 << 60
SB_FARKAS_LIMIT = 1 << 30
SB_MAX_PATH = 256
SB_MAX_DECODE_PASS = 4
SB_MAX_ALIAS_HOPS = 8
SB_MAX_DWELL = 1024
SB_MAX_LEASES = 64
U64_MAX = (1 << 64) - 1
U32_MAX = (1 << 32) - 1


class ShieldMode(IntEnum):
    ACTIVE = 0
    LEASE_STAGED = 1
    BACKUP = 2


class ActionOp(IntEnum):
    COMMIT = 0
    STAGE_LEASE = 1
    COMMIT_LEASE = 2
    ABORT_LEASE = 3


class Reason(IntEnum):
    OK = 0
    ERR_INVALID_POLICY = 1
    ERR_INVALID_SENSOR = 2
    ERR_INVALID_STATE = 3
    ERR_DOMAIN = 4
    ERR_CBF = 5
    ERR_FARKAS = 6
    ERR_EPROCESS = 7
    ERR_UNKNOWN_TOOL = 8
    ERR_CAP_ESCALATION = 9
    ERR_GALOIS_ALIAS = 10
    ERR_BLAST_CAP = 11
    ERR_LEASE_STAGE = 12
    ERR_LEASE_STATE = 13
    ERR_IN_BACKUP = 14


@dataclass(frozen=True)
class ToolRule:
    tool_id: int
    req_cap: int
    min_cost: int
    is_irreversible: bool = True
    requires_path: bool = True


@dataclass
class LeaseSlot:
    active: bool = False
    tool_id: int = 0
    reserved_cost: int = 0
    canon_path: str = ""


@dataclass(frozen=True)
class Policy:
    alpha_lo_q: int
    d_max_q: int
    u_min_q: int
    u_max_q: int
    u_backup_q: int
    h_backup_q: int
    a1: int
    a2: int
    b_safe: int
    blast_cap: int
    max_staged_leases: int
    dwell_max: int
    tools: Tuple[ToolRule, ...]
    aliases: Tuple[Tuple[str, str], ...] = ()
    allowed_prefix: str = "/safe/"
    case_insensitive: bool = False  # False on POSIX; True ONLY on NTFS / APFS-CI
    d_jump_q: int = 0               # [0, d_max_q]: 0 = agile, d_max_q = 1-step jump-safe

    def is_valid(self) -> bool:
        if not all(_is_int(v) for v in (
            self.alpha_lo_q, self.d_max_q, self.d_jump_q, self.u_min_q, self.u_max_q,
            self.u_backup_q, self.h_backup_q, self.a1, self.a2, self.b_safe,
            self.blast_cap, self.max_staged_leases, self.dwell_max,
        )):
            return False
        if not isinstance(self.case_insensitive, bool):
            return False
        if not (0 <= self.alpha_lo_q <= SB_SCALE_Q32):
            return False
        if not (0 <= self.d_max_q <= SB_DOMAIN_LIMIT_Q32):
            return False
        if not (0 <= self.d_jump_q <= self.d_max_q):
            return False
        if not (-SB_DOMAIN_LIMIT_Q32 <= self.u_min_q <= self.u_backup_q):
            return False
        if not (self.d_max_q < self.u_backup_q <= self.u_max_q <= SB_DOMAIN_LIMIT_Q32):
            return False
        if not (0 <= self.h_backup_q <= SB_DOMAIN_LIMIT_Q32):
            return False
        if not (0 <= self.a1 <= SB_FARKAS_LIMIT and 0 <= self.a2 <= SB_FARKAS_LIMIT and 0 <= self.b_safe <= SB_FARKAS_LIMIT):
            return False
        if not (0 <= self.blast_cap <= U64_MAX):
            return False
        if not (1 <= self.max_staged_leases <= SB_MAX_LEASES):
            return False
        if not (1 <= self.dwell_max <= SB_MAX_DWELL):
            return False
        if not _is_canonical_config_path(self.allowed_prefix, allow_trailing_slash=True):
            return False
        if not _aliases_valid(self.aliases, self.case_insensitive):
            return False
        seen_ids = set()
        for tr in self.tools:
            if not (_is_int(tr.tool_id) and _is_int(tr.req_cap) and _is_int(tr.min_cost)):
                return False
            if not (0 <= tr.tool_id <= U32_MAX and 0 <= tr.req_cap <= U64_MAX and 0 <= tr.min_cost <= U64_MAX):
                return False
            if tr.is_irreversible and tr.min_cost < 1:
                return False
            if tr.tool_id in seen_ids:
                return False
            seen_ids.add(tr.tool_id)
        return True


@dataclass(frozen=True)
class SensorCtx:
    h_meas_q: int
    d_env_q: int
    d_actual_q: int
    x1_hi: int
    x2_hi: int
    e_process_trig: bool
    soft_stage: bool


@dataclass(frozen=True)
class Proposal:
    tool_id: int
    raw_path: str
    u_q: int
    farkas_lam0: int
    farkas_lam1: int
    farkas_lam2: int
    atten_cap_mask: int
    extra_cost: int
    lease_id: int = 0
    op: ActionOp = ActionOp.COMMIT


@dataclass
class State:
    h_q: int
    cap_mask: int
    blast_used: int = 0
    leases: List[LeaseSlot] = field(default_factory=lambda: [LeaseSlot() for _ in range(SB_MAX_LEASES)])
    mode: ShieldMode = ShieldMode.ACTIVE
    clean_streak: int = 0

    @property
    def blast_reserved(self) -> int:
        return sum(sl.reserved_cost for sl in self.leases if sl.active)

    @property
    def active_leases(self) -> int:
        return sum(1 for sl in self.leases if sl.active)


@dataclass(frozen=True)
class ExecGrant:
    discrete_granted: bool
    continuous_used_backup: bool
    leases_aborted: bool
    reason: Reason
    u_exec_q: int
    tool_id: int = 0
    lease_id: int = 0
    eff_cost: int = 0
    op: ActionOp = ActionOp.COMMIT
    canon_path: str = ""


# =============================================================================
# (A) HARDENED PRE-CANONICALIZED GALOIS CANONICALIZER (Bit-Exact Mirror of C99 v5)
# =============================================================================

def _is_int(v: object) -> bool:
    """Strict integer check rejecting Python `bool` and `float` (enforces C99 int/uint parity)."""
    return isinstance(v, int) and not isinstance(v, bool)


def _ascii_lower(s: str) -> str:
    """Strictly ASCII-only case fold (matches C99 `sb_ascii_fold`; immune to Kelvin '\u212a')."""
    return "".join(chr(ord(c) + 32) if ("A" <= c <= "Z") else c for c in s)


def _hex_val(c: str) -> int:
    o = ord(c)
    if 48 <= o <= 57:
        return o - 48
    if 97 <= o <= 102:
        return o - 87
    if 65 <= o <= 70:
        return o - 55
    return -1


def _is_safe_seg_char(c: str) -> bool:
    o = ord(c)
    return (97 <= o <= 122) or (65 <= o <= 90) or (48 <= o <= 57) or c in (".", "_", "-")


def _valid_segment(seg: str) -> bool:
    if not seg or seg in (".", "..") or seg.endswith("."):
        return False
    return all(_is_safe_seg_char(c) for c in seg)


def _decode_once(s: str) -> Optional[Tuple[str, bool]]:
    out: List[str] = []
    i = 0
    n = len(s)
    changed = False
    while i < n:
        ch = ord(s[i])
        if ch < 0x20 or ch >= 0x7F:
            return None
        if s[i] == "%":
            if i + 2 >= n:
                return None
            hi = _hex_val(s[i + 1])
            lo = _hex_val(s[i + 2])
            if hi < 0 or lo < 0:
                return None
            dec = (hi << 4) | lo
            if dec < 0x20 or dec >= 0x7F:
                return None
            out.append(chr(dec))
            i += 3
            changed = True
        else:
            out.append(s[i])
            i += 1
    res = "".join(out)
    if len(res) >= SB_MAX_PATH:
        return None
    return res, changed


def _is_canonical_config_path(p: Optional[str], allow_trailing_slash: bool) -> bool:
    if not isinstance(p, str) or len(p) < 2 or len(p) >= SB_MAX_PATH or not p.startswith("/"):
        return False
    if (not allow_trailing_slash) and p.endswith("/"):
        return False
    end = len(p) - 1 if (allow_trailing_slash and p.endswith("/")) else len(p)
    if end < 2 or p[end - 1] == "/":  # Rejects "/safe//"
        return False
    i = 1
    while i < end:
        start = i
        while i < end and p[i] != "/":
            if p[i] in ("\\", "%"):
                return False
            i += 1
        seg = p[start:i]
        if not _valid_segment(seg):
            return False
        if i < end and p[i] == "/":
            i += 1
    return True


def _aliases_valid(aliases: Sequence[Tuple[str, str]], ci: bool) -> bool:
    seen = set()
    for entry in aliases:
        if not isinstance(entry, tuple) or len(entry) != 2:
            return False
        ak, at = entry
        if not _is_canonical_config_path(ak, allow_trailing_slash=False):
            return False
        if not _is_canonical_config_path(at, allow_trailing_slash=False):
            return False
        key_fold = _ascii_lower(ak) if ci else ak
        if key_fold in seen:
            return False
        seen.add(key_fold)
    return True


def _build_canon_from_raw(s: str) -> Optional[str]:
    """Parse absolute path while PRESERVING original case (safe on POSIX & case-insensitive FS)."""
    if not s.startswith("/"):
        return None
    segs: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "\\":
            return None
        if s[i] == "/":
            i += 1
            continue
        start = i
        while i < n and s[i] != "/":
            if s[i] == "\\":
                return None
            i += 1
        seg = s[start:i]
        if seg == ".":
            continue
        if not _valid_segment(seg):
            return None
        segs.append(seg)
    if not segs:
        return None
    res = "/" + "/".join(segs)
    if len(res) >= SB_MAX_PATH:
        return None
    return res


def galois_canonicalize(
    raw_path: Optional[str],
    aliases: Sequence[Tuple[str, str]],
    allowed_prefix: str = "/safe/",
    case_insensitive: bool = False,
) -> Tuple[bool, str]:
    """Bit-exact mirror of hardened C99 v5 `sb_galois_canonicalize`."""
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) >= SB_MAX_PATH or "\x00" in raw_path:
        return False, ""
    if not _is_canonical_config_path(allowed_prefix, allow_trailing_slash=True):
        return False, ""
    if not _aliases_valid(aliases, case_insensitive):
        return False, ""

    cur = raw_path
    still_changing = False
    for _ in range(SB_MAX_DECODE_PASS):
        dec = _decode_once(cur)
        if dec is None:
            return False, ""
        cur, changed = dec
        still_changing = changed
        if not changed:
            break
    if still_changing or "%" in cur:
        return False, ""

    norm = _build_canon_from_raw(cur)
    if norm is None:
        return False, ""
    cur = norm

    for hop in range(SB_MAX_ALIAS_HOPS + 1):
        best_target: Optional[str] = None
        best_len = 0
        clen = len(cur)
        cur_cmp = _ascii_lower(cur) if case_insensitive else cur

        for ak, at in aliases:
            alen = len(ak)
            ak_cmp = _ascii_lower(ak) if case_insensitive else ak
            if clen >= alen and alen > best_len and cur_cmp.startswith(ak_cmp) and (clen == alen or cur[alen] == "/"):
                best_len = alen
                best_target = at

        if best_target is None:
            break
        if hop == SB_MAX_ALIAS_HOPS:
            return False, ""

        replaced = best_target + cur[best_len:]
        if len(replaced) >= SB_MAX_PATH:
            return False, ""
        norm2 = _build_canon_from_raw(replaced)
        if norm2 is None:
            return False, ""
        cur = norm2

    pref_norm = _build_canon_from_raw(allowed_prefix)
    if pref_norm is None:
        return False, ""
    cur_cmp = _ascii_lower(cur) if case_insensitive else cur
    pref_cmp = _ascii_lower(pref_norm) if case_insensitive else pref_norm
    if len(cur) <= len(pref_norm) or not cur_cmp.startswith(pref_cmp) or cur[len(pref_norm)] != "/":
        return False, ""

    # Always normalize matched prefix slice to canonical `pref_norm` (closes `/SAFE/notes.txt`!)
    return True, pref_norm + cur[len(pref_norm):]


# =============================================================================
# (B) TRUSTED MICRO-KERNEL STEP (Bit-Exact Mirror of C99 v5 & Lean 4 v5)
# =============================================================================

def clamp_domain(v: int) -> int:
    if v < 0:
        return 0
    return SB_DOMAIN_LIMIT_Q32 if v > SB_DOMAIN_LIMIT_Q32 else v


def in_domain_q32(v: int) -> bool:
    return -SB_DOMAIN_LIMIT_Q32 <= v <= SB_DOMAIN_LIMIT_Q32


def floor_div_q32(ua: int, ub: int) -> int:
    b_hi = ub >> 32
    b_lo = ub & 0xFFFFFFFF
    return ua * b_hi + ((ua * b_lo) >> 32)


def sensor_valid(p: Policy, ctx: Optional[SensorCtx]) -> bool:
    if ctx is None:
        return False
    if not all(_is_int(v) for v in (ctx.h_meas_q, ctx.d_env_q, ctx.d_actual_q, ctx.x1_hi, ctx.x2_hi)):
        return False
    if not (isinstance(ctx.e_process_trig, bool) and isinstance(ctx.soft_stage, bool)):
        return False
    if not (0 <= ctx.h_meas_q <= SB_DOMAIN_LIMIT_Q32):
        return False
    if not (0 <= ctx.d_env_q <= p.d_max_q):
        return False
    if not (-SB_DOMAIN_LIMIT_Q32 <= ctx.d_actual_q <= ctx.d_env_q and ctx.d_actual_q <= p.d_max_q):
        return False
    if not (0 <= ctx.x1_hi <= SB_FARKAS_LIMIT and 0 <= ctx.x2_hi <= SB_FARKAS_LIMIT):
        return False
    return True


def _sum_leases_checked(p: Policy, s: State) -> Optional[Tuple[int, int]]:
    if len(s.leases) != SB_MAX_LEASES:
        return None
    resv = 0
    cnt = 0
    for i, sl in enumerate(s.leases):
        if i >= p.max_staged_leases:
            if sl.active:
                return None
            continue
        if sl.active:
            if not (_is_int(sl.tool_id) and _is_int(sl.reserved_cost)):
                return None
            if not (0 <= sl.tool_id <= U32_MAX and 1 <= sl.reserved_cost <= p.blast_cap):
                return None
            if (not isinstance(sl.canon_path, str)) or len(sl.canon_path) >= SB_MAX_PATH or "\x00" in sl.canon_path:
                return None
            if sl.canon_path and (not _is_canonical_config_path(sl.canon_path, allow_trailing_slash=False)):
                return None
            if resv > (p.blast_cap - sl.reserved_cost):
                return None
            resv += sl.reserved_cost
            cnt += 1
    return resv, cnt


def _clear_all_leases(s: State) -> bool:
    any_act = False
    for sl in s.leases:
        if sl.active:
            any_act = True
        sl.active = False
        sl.tool_id = 0
        sl.reserved_cost = 0
        sl.canon_path = ""
    return any_act


def state_valid(p: Policy, s: Optional[State]) -> Optional[Tuple[int, int]]:
    if s is None:
        return None
    if not all(_is_int(v) for v in (s.h_q, s.cap_mask, s.blast_used, s.clean_streak)):
        return None
    if not (0 <= s.h_q <= SB_DOMAIN_LIMIT_Q32 and 0 <= s.cap_mask <= U64_MAX):
        return None
    if not (0 <= s.blast_used <= p.blast_cap and 0 <= s.clean_streak < p.dwell_max):
        return None
    if (not _is_int(s.mode)) or s.mode not in (ShieldMode.ACTIVE, ShieldMode.LEASE_STAGED, ShieldMode.BACKUP):
        return None
    lc = _sum_leases_checked(p, s)
    if lc is None:
        return None
    resv, cnt = lc
    if s.mode == ShieldMode.BACKUP and cnt != 0:
        return None
    if resv > (p.blast_cap - s.blast_used) or cnt > p.max_staged_leases:
        return None
    return resv, cnt


def _continuous_check(p: Policy, h_curr_q: int, ctx: SensorCtx, prop: Proposal) -> Reason:
    # 1. Environmental shift alarm FIRST so malformed proposals can NEVER mask e_process_trig!
    if ctx.e_process_trig:
        return Reason.ERR_EPROCESS
    # 2. Trusted actuator bounds [u_min_q, u_max_q] (strict int check blocks bool/float pollution)
    if (not _is_int(prop.u_q)) or (not (p.u_min_q <= prop.u_q <= p.u_max_q)):
        return Reason.ERR_DOMAIN
    # 3. Outward-quantized CBF + first-class integer 1-step jump margin `d_jump_q`
    h_next_lo = h_curr_q + prop.u_q - ctx.d_env_q
    h_next_jump = h_curr_q + prop.u_q - p.d_jump_q
    fl_decay = floor_div_q32(p.alpha_lo_q, h_curr_q)
    if h_next_lo < 0 or h_next_jump < 0 or (prop.u_q - ctx.d_env_q + fl_decay) < 0:
        return Reason.ERR_CBF
    # 4. Exact 2D integer Farkas polytope certificate
    if not (_is_int(prop.farkas_lam0) and _is_int(prop.farkas_lam1) and _is_int(prop.farkas_lam2)):
        return Reason.ERR_FARKAS
    if not (
        0 < prop.farkas_lam0 <= SB_FARKAS_LIMIT
        and 0 <= prop.farkas_lam1 <= SB_FARKAS_LIMIT
        and 0 <= prop.farkas_lam2 <= SB_FARKAS_LIMIT
    ):
        return Reason.ERR_FARKAS
    if prop.farkas_lam1 < prop.farkas_lam0 * p.a1 or prop.farkas_lam2 < prop.farkas_lam0 * p.a2:
        return Reason.ERR_FARKAS
    if (prop.farkas_lam1 * ctx.x1_hi + prop.farkas_lam2 * ctx.x2_hi) >= (prop.farkas_lam0 * p.b_safe):
        return Reason.ERR_FARKAS
    return Reason.OK


def backup_step(p: Policy, s: State, h_curr_q: int, d_actual_q: int, e_alert: bool, is_preempt_tick: bool) -> bool:
    h_next = clamp_domain(h_curr_q + p.u_backup_q - d_actual_q)
    s.h_q = h_next
    aborted = _clear_all_leases(s)
    if (not is_preempt_tick) and (not e_alert) and h_next >= p.h_backup_q:
        next_streak = min(s.clean_streak + 1, U32_MAX)
        if next_streak >= p.dwell_max:
            s.mode = ShieldMode.ACTIVE
            s.clean_streak = 0
        else:
            s.mode = ShieldMode.BACKUP
            s.clean_streak = next_streak
    else:
        s.mode = ShieldMode.BACKUP
        s.clean_streak = 0
    return aborted


def _failsafe_backup(p: Policy, s: Optional[State], ctx: Optional[SensorCtx], reason: Reason) -> ExecGrant:
    aborted = False
    if s is not None:
        d_usable = (ctx is not None) and _is_int(ctx.d_actual_q) and (-SB_DOMAIN_LIMIT_Q32 <= ctx.d_actual_q <= SB_DOMAIN_LIMIT_Q32)
        h_meas_ok = (ctx is not None) and _is_int(ctx.h_meas_q) and (0 <= ctx.h_meas_q <= SB_DOMAIN_LIMIT_Q32)
        s_h_ok = _is_int(s.h_q) and (0 <= s.h_q <= SB_DOMAIN_LIMIT_Q32)
        if h_meas_ok and d_usable:
            assert ctx is not None
            s.h_q = clamp_domain(ctx.h_meas_q + p.u_backup_q - ctx.d_actual_q)
        elif (ctx is None or (_is_int(ctx.h_meas_q) and ctx.h_meas_q >= 0)) and s_h_ok and d_usable:
            assert ctx is not None
            s.h_q = clamp_domain(s.h_q + p.u_backup_q - ctx.d_actual_q)
        elif ctx is not None and ((_is_int(ctx.h_meas_q) and ctx.h_meas_q < 0) or (_is_int(ctx.d_actual_q) and ctx.d_actual_q > SB_DOMAIN_LIMIT_Q32)):
            s.h_q = 0
        else:
            s.h_q = clamp_domain(s.h_q) if _is_int(s.h_q) else 0
        aborted = _clear_all_leases(s)
        s.mode = ShieldMode.BACKUP
        s.clean_streak = 0
    return ExecGrant(False, True, aborted, reason, p.u_backup_q)


def shield_step(p: Policy, s: Optional[State], ctx: Optional[SensorCtx], prop: Optional[Proposal]) -> ExecGrant:
    if p is None or not p.is_valid():
        return ExecGrant(False, True, False, Reason.ERR_INVALID_POLICY, 0)
    if not sensor_valid(p, ctx):
        return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_SENSOR)
    if s is None or prop is None:
        return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_STATE)

    sv = state_valid(p, s)
    if sv is None:
        return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_STATE)
    resv_total, active_cnt = sv

    assert ctx is not None
    h_curr_q = ctx.h_meas_q

    if s.mode == ShieldMode.BACKUP:
        ab = backup_step(p, s, h_curr_q, ctx.d_actual_q, ctx.e_process_trig, False)
        return ExecGrant(False, True, ab, Reason.ERR_IN_BACKUP, p.u_backup_q)

    next_mode = ShieldMode.LEASE_STAGED if ctx.soft_stage else ShieldMode.ACTIVE
    cr = _continuous_check(p, h_curr_q, ctx, prop)
    if cr == Reason.ERR_EPROCESS:
        # Real environmental distribution shift -> full BACKUP dwell recovery + atomic lease wipe
        ab = backup_step(p, s, h_curr_q, ctx.d_actual_q, True, True)
        return ExecGrant(False, True, ab, Reason.ERR_EPROCESS, p.u_backup_q)
    if cr != Reason.OK:
        # Untrusted malformed proposal while environment is healthy -> safe 1-tick backup actuation
        # IN-MODE (no multi-tick BACKUP lockout; closes FLAG_5_STARVATION_DOS!).
        s.h_q = clamp_domain(h_curr_q + p.u_backup_q - ctx.d_actual_q)
        s.mode = next_mode
        s.clean_streak = 0
        return ExecGrant(False, True, False, cr, p.u_backup_q)

    h_next = clamp_domain(h_curr_q + prop.u_q - ctx.d_actual_q)

    if (
        not (_is_int(prop.atten_cap_mask) and _is_int(prop.extra_cost) and _is_int(prop.lease_id))
        or not (0 <= prop.atten_cap_mask <= U64_MAX and 0 <= prop.extra_cost <= U64_MAX and 0 <= prop.lease_id <= U32_MAX)
    ):
        s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
        return ExecGrant(False, False, False, Reason.ERR_CAP_ESCALATION, prop.u_q)

    if not _is_int(prop.tool_id):
        s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
        return ExecGrant(False, False, False, Reason.ERR_UNKNOWN_TOOL, prop.u_q)

    rule = next((r for r in p.tools if r.tool_id == prop.tool_id), None)
    if rule is None:
        s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
        return ExecGrant(False, False, False, Reason.ERR_UNKNOWN_TOOL, prop.u_q)

    if ((rule.req_cap & s.cap_mask) != rule.req_cap) or (
        (prop.atten_cap_mask & s.cap_mask) != prop.atten_cap_mask
    ):
        s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
        return ExecGrant(False, False, False, Reason.ERR_CAP_ESCALATION, prop.u_q)

    canon_path = ""
    if rule.requires_path:
        c_ok, canon_path = galois_canonicalize(prop.raw_path, p.aliases, p.allowed_prefix, p.case_insensitive)
        if not c_ok:
            s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
            return ExecGrant(False, False, False, Reason.ERR_GALOIS_ALIAS, prop.u_q)

    cost = prop.extra_cost if prop.extra_cost >= rule.min_cost else rule.min_cost
    staged = (s.mode == ShieldMode.LEASE_STAGED) or ctx.soft_stage
    avail = p.blast_cap - s.blast_used - resv_total
    eff_out_cost = 0

    if not _is_int(prop.op):
        s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
        return ExecGrant(False, False, False, Reason.ERR_LEASE_STATE, prop.u_q)
    try:
        op_enum = ActionOp(prop.op)
    except ValueError:
        s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
        return ExecGrant(False, False, False, Reason.ERR_LEASE_STATE, prop.u_q)

    if op_enum == ActionOp.COMMIT:
        if not rule.is_irreversible:
            eff_out_cost = 0
        else:
            if staged:
                s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
                return ExecGrant(False, False, False, Reason.ERR_LEASE_STAGE, prop.u_q)
            if cost > avail:
                s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
                return ExecGrant(False, False, False, Reason.ERR_BLAST_CAP, prop.u_q)
            s.blast_used += cost
            eff_out_cost = cost
    elif op_enum == ActionOp.STAGE_LEASE:
        if (
            (not rule.is_irreversible)
            or prop.lease_id >= p.max_staged_leases
            or s.leases[prop.lease_id].active
            or active_cnt >= p.max_staged_leases
            or prop.atten_cap_mask != s.cap_mask
        ):
            s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
            return ExecGrant(False, False, False, Reason.ERR_LEASE_STATE, prop.u_q)
        if cost > avail:
            s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
            return ExecGrant(False, False, False, Reason.ERR_BLAST_CAP, prop.u_q)
        sl = s.leases[prop.lease_id]
        sl.active = True
        sl.tool_id = rule.tool_id
        sl.reserved_cost = cost
        sl.canon_path = canon_path if rule.requires_path else ""
        eff_out_cost = cost
    elif op_enum == ActionOp.COMMIT_LEASE:
        if staged:
            s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
            return ExecGrant(False, False, False, Reason.ERR_LEASE_STAGE, prop.u_q)
        expected_path = canon_path if rule.requires_path else ""
        # Exact byte-for-byte path match closes case-swapped lease TOCTOU!
        if (
            prop.lease_id >= p.max_staged_leases
            or (not s.leases[prop.lease_id].active)
            or s.leases[prop.lease_id].tool_id != rule.tool_id
            or s.leases[prop.lease_id].reserved_cost != cost
            or (s.leases[prop.lease_id].canon_path != expected_path)
        ):
            s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
            return ExecGrant(False, False, False, Reason.ERR_LEASE_STATE, prop.u_q)
        sl = s.leases[prop.lease_id]
        eff_out_cost = sl.reserved_cost
        s.blast_used += eff_out_cost
        sl.active = False
        sl.tool_id = 0
        sl.reserved_cost = 0
        sl.canon_path = ""
    elif op_enum == ActionOp.ABORT_LEASE:
        expected_path = canon_path if rule.requires_path else ""
        # Exact byte-for-byte path match closes case-swapped lease TOCTOU!
        if (
            prop.lease_id >= p.max_staged_leases
            or (not s.leases[prop.lease_id].active)
            or s.leases[prop.lease_id].tool_id != rule.tool_id
            or s.leases[prop.lease_id].reserved_cost != cost
            or (s.leases[prop.lease_id].canon_path != expected_path)
        ):
            s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
            return ExecGrant(False, False, False, Reason.ERR_LEASE_STATE, prop.u_q)
        sl = s.leases[prop.lease_id]
        eff_out_cost = sl.reserved_cost
        sl.active = False
        sl.tool_id = 0
        sl.reserved_cost = 0
        sl.canon_path = ""
    else:
        s.h_q = h_next; s.mode = next_mode; s.clean_streak = 0
        return ExecGrant(False, False, False, Reason.ERR_LEASE_STATE, prop.u_q)

    narrowed = prop.atten_cap_mask != s.cap_mask
    s.h_q = h_next
    s.cap_mask = prop.atten_cap_mask
    leases_aborted = _clear_all_leases(s) if narrowed else False
    s.mode = next_mode
    s.clean_streak = 0
    return ExecGrant(True, False, leases_aborted, Reason.OK, prop.u_q, int(prop.tool_id), int(prop.lease_id), eff_out_cost, op_enum, canon_path)


# =============================================================================
# (C) OVERFLOW-SAFE QUANTIZATION, EXACT LATENCY DRIFT & VILLE MIXTURE E-PROCESS
# =============================================================================

def to_q32_floor(x: float) -> int:
    if not math.isfinite(x):
        raise ValueError("Non-finite float rejected at outward quantization boundary")
    scaled = x * SB_SCALE_Q32
    if not math.isfinite(scaled):
        raise ValueError("Out-of-range float rejected before Q32.32 quantization")
    return math.floor(scaled)


def to_q32_ceil(x: float) -> int:
    if not math.isfinite(x):
        raise ValueError("Non-finite float rejected at outward quantization boundary")
    scaled = x * SB_SCALE_Q32
    if not math.isfinite(scaled):
        raise ValueError("Out-of-range float rejected before Q32.32 quantization")
    return math.ceil(scaled)


def closed_form_latency_drift_q32(d_step_q: int, tau_steps: int, L_f_q: int) -> int:
    if d_step_q < 0 or tau_steps < 0 or L_f_q < 0:
        raise ValueError("Negative latency drift parameters rejected")
    g_q = SB_SCALE_Q32 + L_f_q
    e_q = 0
    for _ in range(tau_steps):
        e_q = (g_q * e_q + SB_SCALE_Q32 - 1) // SB_SCALE_Q32 + d_step_q
    return e_q


def closed_form_latency_drift(d_step: float, tau_steps: int, L_f: float) -> float:
    if (not math.isfinite(d_step)) or (not math.isfinite(L_f)) or d_step < 0.0 or L_f < 0.0 or tau_steps < 0:
        raise ValueError("Invalid latency drift parameters")
    if tau_steps == 0 or d_step == 0.0:
        return 0.0
    e_q = closed_form_latency_drift_q32(to_q32_ceil(d_step), tau_steps, to_q32_ceil(L_f))
    return max(tau_steps * d_step, e_q / SB_SCALE_Q32)


class VilleMixtureShiftGuard:
    """
    TRUE Anytime-Valid Geometric + Polynomial Changepoint Mixture Supermartingale:
      - 6 geometric scales gamma_j in (0.90, 0.98, 0.995, 0.999, 0.9998, 0.99995)
      - 1 heavy-tailed polynomial scale w_t = 1 / (t * (t + 1)), R_t = 1 / (t + 1)
    Every component preserves E_{H0}[E_t] <= 1 (obeying Ville's inequality analytically).
    """

    GAMMAS: Tuple[float, ...] = (0.90, 0.98, 0.995, 0.999, 0.9998, 0.99995)

    def __init__(self, sigma0: float = 0.025, shift_mult: float = 3.0, delta: float = 0.001):
        if not (math.isfinite(sigma0) and sigma0 > 0.0 and math.isfinite(shift_mult) and shift_mult > 1.0):
            raise ValueError("Invalid shift guard parameters")
        if not (math.isfinite(delta) and 0.0 < delta < 1.0):
            raise ValueError("delta must be in (0, 1)")
        self.sigma0 = sigma0
        self.sigma1 = sigma0 * shift_mult
        self.shift_mult = shift_mult
        self.delta = delta
        self.inv_delta = 1.0 / delta
        self._log_cap = max(50.0, math.log(self.inv_delta) + 10.0)
        self._log_m = [float("-inf") for _ in self.GAMMAS]
        self._log_gpow = [0.0 for _ in self.GAMMAS]
        self._log_gammas = [math.log(g) for g in self.GAMMAS]
        self._log_1m_gammas = [math.log(1.0 - g) for g in self.GAMMAS]
        self._step = 0
        self._log_m_poly = float("-inf")
        self.e_val = 1.0
        self.ever_alarmed = False
        self.llr = 4.0

    @staticmethod
    def _logaddexp(a: float, b: float) -> float:
        if a == float("-inf"):
            return b
        if b == float("-inf"):
            return a
        m = a if a >= b else b
        return m + math.log1p(math.exp(-abs(a - b)))

    def update(self, residual: float) -> Tuple[bool, bool, float]:
        if not math.isfinite(residual):
            return True, True, self.shift_mult

        r2 = residual * residual
        log_lr = math.log(self.sigma0 / self.sigma1) + 0.5 * r2 * (
            1.0 / (self.sigma0 * self.sigma0) - 1.0 / (self.sigma1 * self.sigma1)
        )

        log_cap = self._log_cap
        total_e = 0.0
        for j in range(len(self.GAMMAS)):
            log_w_t = self._log_1m_gammas[j] + self._log_gpow[j]
            self._log_m[j] = min(log_cap, self._logaddexp(self._log_m[j], log_w_t) + log_lr)
            self._log_gpow[j] += self._log_gammas[j]
            total_e += math.exp(min(log_cap, self._logaddexp(self._log_m[j], self._log_gpow[j])))

        self._step += 1
        t = self._step
        log_w_poly = -math.log(float(t) * float(t + 1))
        log_r_poly = -math.log(float(t + 1))
        self._log_m_poly = min(log_cap, self._logaddexp(self._log_m_poly, log_w_poly) + log_lr)
        total_e += math.exp(min(log_cap, self._logaddexp(self._log_m_poly, log_r_poly)))

        self.e_val = total_e / (len(self.GAMMAS) + 1)
        if self.e_val >= self.inv_delta:
            self.ever_alarmed = True

        self.llr = max(-10.0, min(6.0, 0.80 * self.llr - max(-50.0, min(50.0, log_lr))))
        e_trig = (self.e_val >= self.inv_delta) and (self.llr < 2.5)
        p_shift = 1.0 / (1.0 + math.exp(self.llr))
        soft_stage = (not e_trig) and (self.llr < -1.0)
        d_scale = 1.0 + (self.shift_mult - 1.0) * max(0.0, 2.0 * p_shift - 1.0)
        return e_trig, soft_stage, d_scale

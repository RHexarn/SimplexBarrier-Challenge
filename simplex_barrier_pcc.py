"""
SimplexBarrier-PCC v6 — Bit-Exact Python Reference Micro-Kernel & Anytime-Valid Shift Guards
===========================================================================================
Exact bit-for-bit mirror of pure ISO C99 `simplex_barrier_pcc.h` (v6) and companion to
`SimplexBarrierPCC.lean` / `verify_z3_certificates.py` (8/8 Z3 certificates).

v6 additions (on top of all v5 hardening: exact lease path binding, non-starvation separation of
untrusted-proposal rejects vs. environmental emergencies, canonical prefix normalization, first-class
jump margin, expanded fail-safe anchor, strict `_is_int` typing):
  1. Sensor defense-in-depth: secondary estimator `h_meas_alt_q` + `max_sensor_skew_q`, strictly
     monotone `sensor_seq` (replays fail-safe WITHOUT re-anchoring `h_q`), bounded upward perception
     jump `h_meas_q[k] <= h_q[k] + u_max_q + max_h_jump_q`.
  2. N-dim (N <= 8) Farkas certificate with 2^27 coefficient bound + multi-CBF (M <= 4) composition.
  3. Per-tool budgets (`tool_cap`, active leases included), tumbling-window rate limits on the trusted
     `sensor_seq` clock, capability expiry (`cap_expires_seq`) + `revoke_caps`, and a hash-chained
     append-only audit ring (splitmix64 chaining, FNV-1a-64 path hash) + `audit_verify_chain`.
  4. Canonicalizer alias substitution splices canonical `target + suffix` (no reparse); identical output.
  5. `BoundedSubGaussianShiftGuard`: distribution-free Hoeffding mixture e-process on Z_t in [0, 1].

Array-valued fields are sequences whose length MUST equal `Policy.n_cbfs` (per-barrier) or
`Policy.n_dims` (Farkas); per-tool state arrays have length SB_MAX_TOOLS, indexed by position in
`Policy.tools`.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import IntEnum
import math
import numbers
from typing import List, Optional, Sequence, Tuple

SB_SCALE_Q32 = 1 << 32
SB_DOMAIN_LIMIT_Q32 = 1 << 60
SB_FARKAS_LIMIT = 1 << 27
SB_MAX_PATH = 256
SB_MAX_DECODE_PASS = 4
SB_MAX_ALIAS_HOPS = 8
SB_MAX_DWELL = 1024
SB_MAX_LEASES = 64
SB_MAX_DIM = 8
SB_MAX_CBFS = 4
SB_MAX_TOOLS = 16
SB_AUDIT_RING = 64
SB_MAX_WINDOW_TICKS = 1024
SB_FNV64_OFFSET = 0xCBF29CE484222325
SB_FNV64_PRIME = 0x00000100000001B3
U64_MAX = (1 << 64) - 1
U32_MAX = (1 << 32) - 1

AUDIT_KIND_STEP = 0
AUDIT_KIND_REVOKE = 1
AUDIT_FLAG_GRANTED = 1
AUDIT_FLAG_USED_BACKUP = 2
AUDIT_FLAG_LEASES_ABORTED = 4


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
    ERR_RATE_LIMIT = 15
    ERR_CAP_EXPIRED = 16


@dataclass(frozen=True)
class ToolRule:
    tool_id: int
    req_cap: int
    min_cost: int
    is_irreversible: bool = True
    requires_path: bool = True
    tool_cap: int = 0               # 0 = no per-tool cap; >0 = max cumulative spend (+leases), <= blast_cap
    max_calls_per_window: int = 0   # 0 = unlimited
    window_ticks: int = 0           # [1, 1024] when max_calls_per_window > 0; else <= 1024 (ignored)


@dataclass
class LeaseSlot:
    active: bool = False
    tool_id: int = 0
    reserved_cost: int = 0
    canon_path: str = ""


@dataclass(frozen=True)
class Policy:
    n_cbfs: int
    alpha_lo_q: Tuple[int, ...]
    d_max_q: Tuple[int, ...]
    d_jump_q: Tuple[int, ...]
    h_backup_q: Tuple[int, ...]
    u_min_q: int
    u_max_q: int
    u_backup_q: int
    n_dims: int
    a: Tuple[int, ...]
    b_safe: int
    max_sensor_skew_q: int
    max_h_jump_q: int
    blast_cap: int
    max_staged_leases: int
    dwell_max: int
    tools: Tuple[ToolRule, ...]
    aliases: Tuple[Tuple[str, str], ...] = ()
    allowed_prefix: str = "/safe/"
    case_insensitive: bool = False  # False on POSIX; True ONLY on NTFS / APFS-CI

    def is_valid(self) -> bool:
        if not all(_is_int(v) for v in (
            self.n_cbfs, self.u_min_q, self.u_max_q, self.u_backup_q, self.n_dims, self.b_safe,
            self.max_sensor_skew_q, self.max_h_jump_q, self.blast_cap, self.max_staged_leases,
            self.dwell_max,
        )):
            return False
        if not isinstance(self.case_insensitive, bool):
            return False
        if not (1 <= self.n_cbfs <= SB_MAX_CBFS and 1 <= self.n_dims <= SB_MAX_DIM):
            return False
        n = self.n_cbfs
        for arr in (self.alpha_lo_q, self.d_max_q, self.d_jump_q, self.h_backup_q):
            if not _int_seq(arr, n):
                return False
        if not _int_seq(self.a, self.n_dims):
            return False
        if not (self.u_max_q <= SB_DOMAIN_LIMIT_Q32 and self.u_backup_q <= self.u_max_q):
            return False
        if not (-SB_DOMAIN_LIMIT_Q32 <= self.u_min_q <= self.u_backup_q):
            return False
        for k in range(n):
            if not (0 <= self.alpha_lo_q[k] <= SB_SCALE_Q32):
                return False
            if not (0 <= self.d_max_q[k] <= SB_DOMAIN_LIMIT_Q32):
                return False
            if not (0 <= self.d_jump_q[k] <= self.d_max_q[k]):
                return False
            if not (0 <= self.h_backup_q[k] <= SB_DOMAIN_LIMIT_Q32):
                return False
            if self.u_backup_q <= self.d_max_q[k]:
                return False
        if not all(0 <= aj <= SB_FARKAS_LIMIT for aj in self.a):
            return False
        if not (0 <= self.b_safe <= SB_FARKAS_LIMIT):
            return False
        if not (0 <= self.max_sensor_skew_q <= SB_DOMAIN_LIMIT_Q32 and 0 <= self.max_h_jump_q <= SB_DOMAIN_LIMIT_Q32):
            return False
        if not (0 <= self.blast_cap <= U64_MAX):
            return False
        if not (1 <= self.max_staged_leases <= SB_MAX_LEASES):
            return False
        if not (1 <= self.dwell_max <= SB_MAX_DWELL):
            return False
        if not isinstance(self.tools, (tuple, list)) or len(self.tools) > SB_MAX_TOOLS:
            return False
        seen_ids = set()
        for tr in self.tools:
            if not isinstance(tr, ToolRule):
                return False
            if not all(_is_int(v) for v in (tr.tool_id, tr.req_cap, tr.min_cost, tr.tool_cap,
                                            tr.max_calls_per_window, tr.window_ticks)):
                return False
            if not (isinstance(tr.is_irreversible, bool) and isinstance(tr.requires_path, bool)):
                return False
            if not (0 <= tr.tool_id <= U32_MAX and 0 <= tr.req_cap <= U64_MAX and 0 <= tr.min_cost <= U64_MAX):
                return False
            if not (0 <= tr.tool_cap <= U64_MAX and 0 <= tr.max_calls_per_window <= U32_MAX and 0 <= tr.window_ticks <= U32_MAX):
                return False
            if tr.is_irreversible and tr.min_cost < 1:
                return False
            if tr.tool_cap > self.blast_cap:
                return False
            if tr.window_ticks > SB_MAX_WINDOW_TICKS:
                return False
            if tr.max_calls_per_window > 0 and tr.window_ticks < 1:
                return False
            if tr.tool_id in seen_ids:
                return False
            seen_ids.add(tr.tool_id)
        if not _is_canonical_config_path(self.allowed_prefix, allow_trailing_slash=True):
            return False
        if not _aliases_valid(self.aliases, self.case_insensitive):
            return False
        return True


@dataclass(frozen=True)
class SensorCtx:
    h_meas_q: Tuple[int, ...]
    h_meas_alt_q: Tuple[int, ...]
    d_env_q: Tuple[int, ...]
    d_actual_q: Tuple[int, ...]
    x_hi: Tuple[int, ...]
    sensor_seq: int
    e_process_trig: bool
    soft_stage: bool


@dataclass(frozen=True)
class Proposal:
    tool_id: int
    raw_path: str
    u_q: int
    farkas_lam0: int
    farkas_lam: Tuple[int, ...]
    atten_cap_mask: int
    extra_cost: int
    lease_id: int = 0
    op: ActionOp = ActionOp.COMMIT


@dataclass
class AuditEntry:
    seq: int = 0
    sensor_seq: int = 0
    prev_hash: int = 0
    entry_hash: int = 0
    eff_cost: int = 0
    cap_mask: int = 0
    blast_used: int = 0
    path_hash: int = 0
    tool_id: int = 0
    lease_id: int = 0
    kind: int = 0
    reason: int = 0
    op: int = 0
    flags: int = 0


@dataclass
class State:
    h_q: List[int]
    cap_mask: int
    blast_used: int = 0
    leases: List[LeaseSlot] = field(default_factory=lambda: [LeaseSlot() for _ in range(SB_MAX_LEASES)])
    mode: ShieldMode = ShieldMode.ACTIVE
    clean_streak: int = 0
    last_sensor_seq: int = 0
    has_stepped: bool = False
    cap_expires_seq: int = 0
    tool_used: List[int] = field(default_factory=lambda: [0] * SB_MAX_TOOLS)
    tool_win_count: List[int] = field(default_factory=lambda: [0] * SB_MAX_TOOLS)
    tool_win_start: List[int] = field(default_factory=lambda: [0] * SB_MAX_TOOLS)
    audit_ring: List[AuditEntry] = field(default_factory=lambda: [AuditEntry() for _ in range(SB_AUDIT_RING)])
    audit_seq: int = 0
    audit_head_hash: int = 0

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
# (A) HARDENED PRE-CANONICALIZED GALOIS CANONICALIZER (Bit-Exact Mirror of C99 v6)
# =============================================================================

def _is_int(v: object) -> bool:
    """Strict integer check rejecting Python `bool` and `float` (enforces C99 int/uint parity)."""
    return isinstance(v, int) and not isinstance(v, bool)


def _int_seq(arr: object, n: int) -> bool:
    """Exact-length sequence (tuple/list) of strict ints."""
    return isinstance(arr, (tuple, list)) and len(arr) == n and all(_is_int(v) for v in arr)


def _ascii_lower(s: str) -> str:
    """Strictly ASCII-only case fold (matches C99 `sb_ascii_fold`; immune to Kelvin '\\u212a')."""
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
    if not isinstance(aliases, (tuple, list)):
        return False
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


def _galois_canonicalize_prevalidated(
    raw_path: Optional[str],
    aliases: Sequence[Tuple[str, str]],
    allowed_prefix: str,
    case_insensitive: bool,
) -> Tuple[bool, str]:
    """Mirror of C99 `sb_galois_canonicalize_prevalidated` (prefix + alias table already validated).
    Alias targets are canonical and `cur` is canonical, so `target + suffix` needs no reparse."""
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) >= SB_MAX_PATH or "\x00" in raw_path:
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
        cur = replaced

    pref_norm = allowed_prefix[:-1] if allowed_prefix.endswith("/") else allowed_prefix
    cur_cmp = _ascii_lower(cur) if case_insensitive else cur
    pref_cmp = _ascii_lower(pref_norm) if case_insensitive else pref_norm
    if len(cur) <= len(pref_norm) or not cur_cmp.startswith(pref_cmp) or cur[len(pref_norm)] != "/":
        return False, ""

    # Always normalize matched prefix slice to canonical `pref_norm` (closes `/SAFE/notes.txt`!)
    return True, pref_norm + cur[len(pref_norm):]


def galois_canonicalize(
    raw_path: Optional[str],
    aliases: Sequence[Tuple[str, str]],
    allowed_prefix: str = "/safe/",
    case_insensitive: bool = False,
) -> Tuple[bool, str]:
    """Bit-exact mirror of hardened C99 v6 `sb_galois_canonicalize` (self-validating entry point)."""
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) >= SB_MAX_PATH or "\x00" in raw_path:
        return False, ""
    if not isinstance(case_insensitive, bool):
        return False, ""
    if not _is_canonical_config_path(allowed_prefix, allow_trailing_slash=True):
        return False, ""
    if not _aliases_valid(aliases, case_insensitive):
        return False, ""
    return _galois_canonicalize_prevalidated(raw_path, aliases, allowed_prefix, case_insensitive)


# =============================================================================
# (B) HASH-CHAINED AUDIT RING (Bit-Exact Mirror of C99 v6)
# =============================================================================

def _mix64(x: int) -> int:
    x = (x + 0x9E3779B97F4A7C15) & U64_MAX
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & U64_MAX
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & U64_MAX
    return x ^ (x >> 31)


def fnv1a64_str(s: str) -> int:
    h = SB_FNV64_OFFSET
    for b in s.encode("latin-1", errors="replace"):
        h ^= b
        h = (h * SB_FNV64_PRIME) & U64_MAX
    return h


def audit_entry_hash(e: AuditEntry) -> int:
    words = (e.seq, e.sensor_seq, e.kind, e.reason, e.op, e.flags, e.tool_id, e.lease_id,
             e.eff_cost, e.cap_mask, e.blast_used, e.path_hash)
    h = e.prev_hash & U64_MAX
    for w in words:
        h = _mix64(h ^ (w & U64_MAX))
    return h


def _u64(v: object) -> int:
    return (v & U64_MAX) if _is_int(v) else 0  # type: ignore[operator]


def _is_real_finite(x: object) -> bool:
    """Strict finite real check rejecting Python `bool`, non-numeric types, NaN, Inf, and overflow."""
    if isinstance(x, bool):
        return False
    if isinstance(x, (int, float)):
        try:
            return math.isfinite(x)
        except OverflowError:
            return False
    if isinstance(x, numbers.Real):
        try:
            return math.isfinite(float(x))
        except (TypeError, ValueError, OverflowError):
            return False
    return False


def _audit_entry_valid(e: object) -> bool:
    if not isinstance(e, AuditEntry):
        return False
    u64s = (e.seq, e.sensor_seq, e.prev_hash, e.entry_hash, e.eff_cost, e.cap_mask, e.blast_used, e.path_hash)
    u32s = (e.tool_id, e.lease_id)
    u8s = (e.kind, e.reason, e.op, e.flags)
    if not all(_is_int(v) and 0 <= v <= U64_MAX for v in u64s):
        return False
    if not all(_is_int(v) and 0 <= v <= U32_MAX for v in u32s):
        return False
    if not all(_is_int(v) and 0 <= v <= 0xFF for v in u8s):
        return False
    return True


def _audit_append(s: State, kind: int, sensor_seq: int, g: ExecGrant) -> None:
    if not (_is_int(s.audit_seq) and 0 <= s.audit_seq < U64_MAX):
        return  # saturate; never wrap audit_seq to 0
    if not (isinstance(s.audit_ring, list) and len(s.audit_ring) == SB_AUDIT_RING):
        s.audit_ring = [AuditEntry() for _ in range(SB_AUDIT_RING)]
    s.audit_seq = s.audit_seq + 1
    flags = ((AUDIT_FLAG_GRANTED if g.discrete_granted else 0)
             | (AUDIT_FLAG_USED_BACKUP if g.continuous_used_backup else 0)
             | (AUDIT_FLAG_LEASES_ABORTED if g.leases_aborted else 0))
    e = AuditEntry(
        seq=s.audit_seq, sensor_seq=sensor_seq, prev_hash=_u64(s.audit_head_hash), entry_hash=0,
        eff_cost=_u64(g.eff_cost), cap_mask=_u64(s.cap_mask), blast_used=_u64(s.blast_used),
        path_hash=fnv1a64_str(g.canon_path), tool_id=int(g.tool_id) & U32_MAX,
        lease_id=int(g.lease_id) & U32_MAX, kind=kind, reason=int(g.reason) & 0xFF,
        op=int(g.op) & 0xFF, flags=flags,
    )
    e.entry_hash = audit_entry_hash(e)
    s.audit_ring[(s.audit_seq - 1) & (SB_AUDIT_RING - 1)] = e
    s.audit_head_hash = e.entry_hash


def audit_verify_chain(s: Optional[State]) -> bool:
    """Mirror of C99 `sb_audit_verify_chain` (strict range/type validation, never raises TypeError)."""
    if s is None or not _is_int(s.audit_seq) or not _is_int(s.audit_head_hash):
        return False
    if not (0 <= s.audit_seq <= U64_MAX and 0 <= s.audit_head_hash <= U64_MAX):
        return False
    if not (isinstance(s.audit_ring, list) and len(s.audit_ring) == SB_AUDIT_RING):
        return False
    if s.audit_seq == 0:
        return s.audit_head_hash == 0
    n = min(s.audit_seq, SB_AUDIT_RING)
    first = s.audit_seq - n + 1
    prev = 0
    for i in range(n):
        q = first + i
        e = s.audit_ring[(q - 1) & (SB_AUDIT_RING - 1)]
        if not _audit_entry_valid(e) or e.seq != q:
            return False
        if q == 1 and e.prev_hash != 0:
            return False
        if i > 0 and e.prev_hash != prev:
            return False
        if audit_entry_hash(e) != e.entry_hash:
            return False
        prev = e.entry_hash
    return prev == s.audit_head_hash


# =============================================================================
# (C) TRUSTED MICRO-KERNEL STEP (Bit-Exact Mirror of C99 v6)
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


def budget_fits(cap: int, used: int, resv: int, cost: int) -> bool:
    """Mirror of C99 `sb_budget_fits` (used + resv + cost <= cap without u64 wrap)."""
    if used > cap:
        return False
    rem = cap - used
    if resv > rem:
        return False
    return cost <= rem - resv


def sensor_valid(p: Policy, ctx: Optional[SensorCtx]) -> bool:
    """Static (state-independent) sensor validation incl. dual-estimator skew."""
    if ctx is None:
        return False
    n = p.n_cbfs
    for arr in (ctx.h_meas_q, ctx.h_meas_alt_q, ctx.d_env_q, ctx.d_actual_q):
        if not _int_seq(arr, n):
            return False
    if not _int_seq(ctx.x_hi, p.n_dims):
        return False
    if not (_is_int(ctx.sensor_seq) and 0 <= ctx.sensor_seq <= U64_MAX):
        return False
    if not (isinstance(ctx.e_process_trig, bool) and isinstance(ctx.soft_stage, bool)):
        return False
    for k in range(n):
        hm = ctx.h_meas_q[k]
        ha = ctx.h_meas_alt_q[k]
        if not (0 <= hm <= SB_DOMAIN_LIMIT_Q32 and 0 <= ha <= SB_DOMAIN_LIMIT_Q32):
            return False
        if hm - ha > p.max_sensor_skew_q or ha - hm > p.max_sensor_skew_q:
            return False
        if not (0 <= ctx.d_env_q[k] <= p.d_max_q[k]):
            return False
        if not (-SB_DOMAIN_LIMIT_Q32 <= ctx.d_actual_q[k] <= ctx.d_env_q[k] and ctx.d_actual_q[k] <= p.d_max_q[k]):
            return False
    if not all(0 <= x <= SB_FARKAS_LIMIT for x in ctx.x_hi):
        return False
    return True


def _sum_leases_checked(p: Policy, s: State) -> Optional[Tuple[int, int]]:
    if not isinstance(s.leases, list) or len(s.leases) != SB_MAX_LEASES:
        return None
    resv = 0
    cnt = 0
    for i, sl in enumerate(s.leases):
        if not isinstance(sl, LeaseSlot) or not isinstance(sl.active, bool):
            return None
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


def _tool_resv(p: Policy, s: State, tool_id: int) -> int:
    return sum(sl.reserved_cost for i, sl in enumerate(s.leases)
               if i < p.max_staged_leases and sl.active and sl.tool_id == tool_id)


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
    if not all(_is_int(v) for v in (s.cap_mask, s.blast_used, s.clean_streak, s.last_sensor_seq,
                                    s.cap_expires_seq, s.audit_seq, s.audit_head_hash)):
        return None
    if not isinstance(s.has_stepped, bool):
        return None
    if not _int_seq(s.h_q, p.n_cbfs) or not all(0 <= h <= SB_DOMAIN_LIMIT_Q32 for h in s.h_q):
        return None
    for arr, hi in ((s.tool_used, U64_MAX), (s.tool_win_count, U32_MAX), (s.tool_win_start, U64_MAX)):
        if not _int_seq(arr, SB_MAX_TOOLS) or not all(0 <= v <= hi for v in arr):
            return None
    if not (0 <= s.cap_mask <= U64_MAX and 0 <= s.last_sensor_seq <= U64_MAX and 0 <= s.cap_expires_seq <= U64_MAX):
        return None
    if not (0 <= s.audit_seq < U64_MAX and 0 <= s.audit_head_hash <= U64_MAX):
        return None
    if s.audit_seq == 0 and s.audit_head_hash != 0:
        return None
    if not (0 <= s.clean_streak < p.dwell_max):
        return None
    if (not _is_int(s.mode)) or s.mode not in (ShieldMode.ACTIVE, ShieldMode.LEASE_STAGED, ShieldMode.BACKUP):
        return None
    lc = _sum_leases_checked(p, s)
    if lc is None:
        return None
    resv, cnt = lc
    if s.mode == ShieldMode.BACKUP and cnt != 0:
        return None
    if not (0 <= s.blast_used <= p.blast_cap) or resv > (p.blast_cap - s.blast_used):
        return None
    if cnt > p.max_staged_leases:
        return None
    used_sum = 0
    for i, tr in enumerate(p.tools):
        if s.tool_used[i] > s.blast_used - used_sum:
            return None
        used_sum += s.tool_used[i]
        if tr.tool_cap > 0 and not budget_fits(tr.tool_cap, s.tool_used[i], _tool_resv(p, s, tr.tool_id), 0):
            return None
    return resv, cnt


def _continuous_check(p: Policy, ctx: SensorCtx, prop: Optional[Proposal]) -> Reason:
    # 1. Environmental shift alarm FIRST so missing/malformed proposals can NEVER mask e_process_trig!
    if ctx.e_process_trig:
        return Reason.ERR_EPROCESS
    # 2. Missing/unparseable proposal -> in-mode safe backup actuation (no BACKUP latch; closes Opus F3)
    if prop is None or not isinstance(prop, Proposal):
        return Reason.ERR_DOMAIN
    # 3. Trusted actuator bounds [u_min_q, u_max_q]
    if (not _is_int(prop.u_q)) or (not (p.u_min_q <= prop.u_q <= p.u_max_q)):
        return Reason.ERR_DOMAIN
    # 3. ALL k < n_cbfs CBFs + jump margins simultaneously
    for k in range(p.n_cbfs):
        h = ctx.h_meas_q[k]
        fl_decay = floor_div_q32(p.alpha_lo_q[k], h)
        if (h + prop.u_q - ctx.d_env_q[k] < 0 or h + prop.u_q - p.d_jump_q[k] < 0
                or (prop.u_q - ctx.d_env_q[k] + fl_decay) < 0):
            return Reason.ERR_CBF
    # 4. Exact N-dim integer Farkas polytope certificate
    lam0 = prop.farkas_lam0
    if not _is_int(lam0) or not (0 < lam0 <= SB_FARKAS_LIMIT):
        return Reason.ERR_FARKAS
    if not _int_seq(prop.farkas_lam, p.n_dims):
        return Reason.ERR_FARKAS
    dot = 0
    for j in range(p.n_dims):
        lj = prop.farkas_lam[j]
        if not (0 <= lj <= SB_FARKAS_LIMIT) or lj < lam0 * p.a[j]:
            return Reason.ERR_FARKAS
        dot += lj * ctx.x_hi[j]
    if dot >= lam0 * p.b_safe:
        return Reason.ERR_FARKAS
    return Reason.OK


def backup_step(p: Policy, s: State, ctx: SensorCtx, e_alert: bool, is_preempt_tick: bool) -> bool:
    all_clear = True
    for k in range(p.n_cbfs):
        h_next = clamp_domain(ctx.h_meas_q[k] + p.u_backup_q - ctx.d_actual_q[k])
        s.h_q[k] = h_next
        if h_next < p.h_backup_q[k]:
            all_clear = False
    aborted = _clear_all_leases(s)
    if (not is_preempt_tick) and (not e_alert) and all_clear:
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


def _seq_get(arr: object, k: int, n: int) -> Optional[int]:
    if isinstance(arr, (tuple, list)) and len(arr) == n and _is_int(arr[k]):
        return arr[k]  # type: ignore[index,return-value]
    return None


def _failsafe_backup(p: Policy, s: Optional[State], ctx: Optional[SensorCtx], reason: Reason,
                     trust_meas: bool = True) -> ExecGrant:
    aborted = False
    if s is not None:
        n = p.n_cbfs
        old = s.h_q if _int_seq(s.h_q, n) else None
        ctx_seq = getattr(ctx, "sensor_seq", None) if ctx is not None else None
        fresh = (
            ctx is not None
            and _is_int(ctx_seq) and 0 <= ctx_seq <= U64_MAX
            and isinstance(s.has_stepped, bool)
            and ((not s.has_stepped) or (_is_int(s.last_sensor_seq) and ctx_seq > s.last_sensor_seq))
        )
        new_h: List[int] = []
        for k in range(n):
            sh = old[k] if old is not None else None
            old_h = clamp_domain(sh) if sh is not None else 0
            chan_ok = False
            hm = _seq_get(ctx.h_meas_q, k, n) if ctx is not None else None
            ha = _seq_get(ctx.h_meas_alt_q, k, n) if ctx is not None else None
            de = _seq_get(ctx.d_env_q, k, n) if ctx is not None else None
            da = _seq_get(ctx.d_actual_q, k, n) if ctx is not None else None
            if trust_meas and fresh and hm is not None and ha is not None and de is not None and da is not None:
                est_ok = (
                    0 <= hm <= SB_DOMAIN_LIMIT_Q32
                    and 0 <= ha <= SB_DOMAIN_LIMIT_Q32
                    and (hm - ha) <= p.max_sensor_skew_q
                    and (ha - hm) <= p.max_sensor_skew_q
                    and 0 <= de <= p.d_max_q[k]
                    and -SB_DOMAIN_LIMIT_Q32 <= da <= de
                )
                jump_bad = (
                    s.has_stepped
                    and sh is not None and 0 <= sh <= SB_DOMAIN_LIMIT_Q32
                    and hm > sh + p.u_max_q + p.max_h_jump_q
                )
                chan_ok = est_ok and (not jump_bad)
            if chan_ok and hm is not None and da is not None:
                cand = clamp_domain(hm + p.u_backup_q - da)
                new_h.append(cand if cand < old_h else old_h)
            else:
                new_h.append(old_h)
        if old is not None:
            for k in range(n):
                old[k] = new_h[k]
        else:
            s.h_q = new_h
        if isinstance(s.leases, list) and len(s.leases) == SB_MAX_LEASES and all(isinstance(sl, LeaseSlot) for sl in s.leases):
            aborted = _clear_all_leases(s)
        else:  # Python-only malformed lease table: rebuild (no C99 analogue)
            s.leases = [LeaseSlot() for _ in range(SB_MAX_LEASES)]
        s.mode = ShieldMode.BACKUP
        s.clean_streak = 0
    return ExecGrant(False, True, aborted, reason, p.u_backup_q)


def revoke_caps(s: Optional[State], revoke_mask: int) -> bool:
    """Mirror of C99 `sb_revoke_caps`: monotone cap clear + atomic lease wipe + REVOKE audit entry."""
    if s is None:
        return False
    if not isinstance(s, State):
        raise TypeError("s must be a State instance")
    if not _is_int(revoke_mask):
        raise TypeError("revoke_mask must be a non-bool int in [0, 2^64 - 1]")
    if not (0 <= revoke_mask <= U64_MAX):
        raise ValueError("revoke_mask must be in [0, 2^64 - 1]")
    s.cap_mask = _u64(s.cap_mask) & ~revoke_mask & U64_MAX
    if isinstance(s.leases, list) and len(s.leases) == SB_MAX_LEASES and all(isinstance(sl, LeaseSlot) for sl in s.leases):
        aborted = _clear_all_leases(s)
    else:
        aborted = isinstance(s.leases, list) and any(isinstance(sl, LeaseSlot) and sl.active for sl in s.leases)
        s.leases = [LeaseSlot() for _ in range(SB_MAX_LEASES)]
    g = ExecGrant(False, False, aborted, Reason.OK, 0)
    _audit_append(s, AUDIT_KIND_REVOKE, _u64(s.last_sensor_seq), g)
    return aborted


def _shield_step_core(p: Policy, s: Optional[State], ctx: Optional[SensorCtx], prop: Optional[Proposal]) -> ExecGrant:
    if p is None or not isinstance(p, Policy) or not p.is_valid():
        return ExecGrant(False, True, False, Reason.ERR_INVALID_POLICY, 0)
    if not sensor_valid(p, ctx):
        return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_SENSOR, trust_meas=False)
    if s is None:
        return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_STATE)

    sv = state_valid(p, s)
    if sv is None:
        return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_STATE)
    resv_total, active_cnt = sv
    assert ctx is not None
    n = p.n_cbfs

    # Sensor defense-in-depth (dynamic): strictly monotone sequence AND bounded upward jump,
    # BOTH checked BEFORE advancing last_sensor_seq/has_stepped. Any failure keeps the last
    # trusted s.h_q and s.last_sensor_seq untouched (trust_meas=False; closes V6-H1/H2).
    if s.has_stepped:
        if ctx.sensor_seq <= s.last_sensor_seq:
            return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_SENSOR, trust_meas=False)
        for k in range(n):
            if ctx.h_meas_q[k] > s.h_q[k] + p.u_max_q + p.max_h_jump_q:
                return _failsafe_backup(p, s, ctx, Reason.ERR_INVALID_SENSOR, trust_meas=False)
    s.last_sensor_seq = ctx.sensor_seq
    s.has_stepped = True

    if s.mode == ShieldMode.BACKUP:
        ab = backup_step(p, s, ctx, ctx.e_process_trig, False)
        return ExecGrant(False, True, ab, Reason.ERR_IN_BACKUP, p.u_backup_q)

    next_mode = ShieldMode.LEASE_STAGED if ctx.soft_stage else ShieldMode.ACTIVE
    cr = _continuous_check(p, ctx, prop)
    if cr == Reason.ERR_EPROCESS:
        ab = backup_step(p, s, ctx, True, True)
        return ExecGrant(False, True, ab, Reason.ERR_EPROCESS, p.u_backup_q)
    if cr != Reason.OK:
        # Untrusted malformed proposal while environment is healthy -> safe 1-tick backup IN-MODE
        for k in range(n):
            s.h_q[k] = clamp_domain(ctx.h_meas_q[k] + p.u_backup_q - ctx.d_actual_q[k])
        s.mode = next_mode
        s.clean_streak = 0
        return ExecGrant(False, True, False, cr, p.u_backup_q)

    assert prop is not None
    h_next = [clamp_domain(ctx.h_meas_q[k] + prop.u_q - ctx.d_actual_q[k]) for k in range(n)]
    u = prop.u_q

    def deny(reason: Reason, aborted: bool = False) -> ExecGrant:
        for kk in range(n):
            s.h_q[kk] = h_next[kk]
        s.mode = next_mode
        s.clean_streak = 0
        return ExecGrant(False, False, aborted, reason, u)

    # Capability expiry (trusted sensor_seq clock): reject + atomically wipe leases
    if s.cap_expires_seq > 0 and ctx.sensor_seq > s.cap_expires_seq:
        return deny(Reason.ERR_CAP_EXPIRED, _clear_all_leases(s))

    if (
        not (_is_int(prop.atten_cap_mask) and _is_int(prop.extra_cost) and _is_int(prop.lease_id))
        or not (0 <= prop.atten_cap_mask <= U64_MAX and 0 <= prop.extra_cost <= U64_MAX and 0 <= prop.lease_id <= U32_MAX)
    ):
        return deny(Reason.ERR_CAP_ESCALATION)
    if not _is_int(prop.tool_id):
        return deny(Reason.ERR_UNKNOWN_TOOL)

    ti = next((i for i, r in enumerate(p.tools) if r.tool_id == prop.tool_id), None)
    if ti is None:
        return deny(Reason.ERR_UNKNOWN_TOOL)
    rule = p.tools[ti]

    if ((rule.req_cap & s.cap_mask) != rule.req_cap) or ((prop.atten_cap_mask & s.cap_mask) != prop.atten_cap_mask):
        return deny(Reason.ERR_CAP_ESCALATION)

    # Tumbling-window rate limit (ABORT_LEASE exempt: releasing budget is always safe)
    is_abort = _is_int(prop.op) and prop.op == ActionOp.ABORT_LEASE
    rate_op = rule.max_calls_per_window > 0 and not is_abort
    win_start = s.tool_win_start[ti]
    win_cnt = s.tool_win_count[ti]
    if rate_op:
        if ctx.sensor_seq < win_start or (ctx.sensor_seq - win_start) >= rule.window_ticks:
            win_start = ctx.sensor_seq
            win_cnt = 0
        if win_cnt >= rule.max_calls_per_window:
            return deny(Reason.ERR_RATE_LIMIT)

    canon_path = ""
    if rule.requires_path:
        c_ok, canon_path = _galois_canonicalize_prevalidated(prop.raw_path, p.aliases, p.allowed_prefix, p.case_insensitive)
        if not c_ok:
            return deny(Reason.ERR_GALOIS_ALIAS)

    cost = prop.extra_cost if prop.extra_cost >= rule.min_cost else rule.min_cost
    staged = (s.mode == ShieldMode.LEASE_STAGED) or ctx.soft_stage
    avail = p.blast_cap - s.blast_used - resv_total
    eff_out_cost = 0

    if not _is_int(prop.op):
        return deny(Reason.ERR_LEASE_STATE)
    try:
        op_enum = ActionOp(prop.op)
    except ValueError:
        return deny(Reason.ERR_LEASE_STATE)

    sl = s.leases[prop.lease_id] if prop.lease_id < p.max_staged_leases else None
    expected_path = canon_path if rule.requires_path else ""

    if op_enum == ActionOp.COMMIT:
        if rule.is_irreversible:
            if staged:
                return deny(Reason.ERR_LEASE_STAGE)
            if cost > avail:
                return deny(Reason.ERR_BLAST_CAP)
            if rule.tool_cap > 0 and not budget_fits(rule.tool_cap, s.tool_used[ti], _tool_resv(p, s, rule.tool_id), cost):
                return deny(Reason.ERR_BLAST_CAP)
            s.blast_used += cost
            s.tool_used[ti] += cost
            eff_out_cost = cost
    elif op_enum == ActionOp.STAGE_LEASE:
        if (not rule.is_irreversible) or sl is None or sl.active or active_cnt >= p.max_staged_leases \
                or prop.atten_cap_mask != s.cap_mask:
            return deny(Reason.ERR_LEASE_STATE)
        if cost > avail:
            return deny(Reason.ERR_BLAST_CAP)
        if rule.tool_cap > 0 and not budget_fits(rule.tool_cap, s.tool_used[ti], _tool_resv(p, s, rule.tool_id), cost):
            return deny(Reason.ERR_BLAST_CAP)
        sl.active = True
        sl.tool_id = rule.tool_id
        sl.reserved_cost = cost
        sl.canon_path = expected_path
        eff_out_cost = cost
    elif op_enum == ActionOp.COMMIT_LEASE:
        if staged:
            return deny(Reason.ERR_LEASE_STAGE)
        # Exact byte-for-byte path match closes case-swapped lease TOCTOU!
        if sl is None or (not sl.active) or sl.tool_id != rule.tool_id or sl.reserved_cost != cost \
                or sl.canon_path != expected_path:
            return deny(Reason.ERR_LEASE_STATE)
        eff_out_cost = sl.reserved_cost
        s.blast_used += eff_out_cost
        s.tool_used[ti] += eff_out_cost
        sl.active = False
        sl.tool_id = 0
        sl.reserved_cost = 0
        sl.canon_path = ""
    else:  # ABORT_LEASE
        if sl is None or (not sl.active) or sl.tool_id != rule.tool_id or sl.reserved_cost != cost \
                or sl.canon_path != expected_path:
            return deny(Reason.ERR_LEASE_STATE)
        eff_out_cost = sl.reserved_cost
        sl.active = False
        sl.tool_id = 0
        sl.reserved_cost = 0
        sl.canon_path = ""

    if rate_op:
        s.tool_win_start[ti] = win_start
        s.tool_win_count[ti] = win_cnt + 1
    narrowed = prop.atten_cap_mask != s.cap_mask
    s.cap_mask = prop.atten_cap_mask
    leases_aborted = _clear_all_leases(s) if narrowed else False
    for k in range(n):
        s.h_q[k] = h_next[k]
    s.mode = next_mode
    s.clean_streak = 0
    return ExecGrant(True, False, leases_aborted, Reason.OK, u, int(prop.tool_id), int(prop.lease_id),
                     eff_out_cost, op_enum, canon_path)


def shield_step(p: Policy, s: Optional[State], ctx: Optional[SensorCtx], prop: Optional[Proposal]) -> ExecGrant:
    """Core decision + hash-chained audit append on EVERY call with a non-None state (mirror of C99)."""
    g = _shield_step_core(p, s, ctx, prop)
    if s is not None:
        seq = ctx.sensor_seq if (ctx is not None and _is_int(getattr(ctx, "sensor_seq", None))
                                 and 0 <= ctx.sensor_seq <= U64_MAX) else 0
        _audit_append(s, AUDIT_KIND_STEP, seq, g)
    return g


# =============================================================================

def to_q32_floor(x: float) -> int:
    if not _is_real_finite(x):
        raise ValueError("Non-finite or non-real value rejected at outward quantization boundary")
    scaled = float(x) * SB_SCALE_Q32
    if not math.isfinite(scaled):
        raise ValueError("Out-of-range float rejected before Q32.32 quantization")
    return math.floor(scaled)


def to_q32_ceil(x: float) -> int:
    if not _is_real_finite(x):
        raise ValueError("Non-finite or non-real value rejected at outward quantization boundary")
    scaled = float(x) * SB_SCALE_Q32
    if not math.isfinite(scaled):
        raise ValueError("Out-of-range float rejected before Q32.32 quantization")
    return math.ceil(scaled)


def closed_form_latency_drift_q32(d_step_q: int, tau_steps: int, L_f_q: int) -> int:
    if not (_is_int(d_step_q) and _is_int(tau_steps) and _is_int(L_f_q)):
        raise ValueError("Non-integer latency drift parameters rejected")
    if d_step_q < 0 or tau_steps < 0 or L_f_q < 0:
        raise ValueError("Negative latency drift parameters rejected")
    g_q = SB_SCALE_Q32 + L_f_q
    e_q = 0
    for _ in range(tau_steps):
        e_q = (g_q * e_q + SB_SCALE_Q32 - 1) // SB_SCALE_Q32 + d_step_q
    return e_q


def closed_form_latency_drift(d_step: float, tau_steps: int, L_f: float) -> float:
    if (not _is_real_finite(d_step)) or (not _is_real_finite(L_f)) or (not _is_int(tau_steps)):
        raise ValueError("Invalid latency drift parameters")
    d_f = float(d_step)
    l_f = float(L_f)
    if d_f < 0.0 or l_f < 0.0 or tau_steps < 0:
        raise ValueError("Invalid latency drift parameters")
    if tau_steps == 0 or d_f == 0.0:
        return 0.0
    e_q = closed_form_latency_drift_q32(to_q32_ceil(d_f), tau_steps, to_q32_ceil(l_f))
    return max(tau_steps * d_f, e_q / SB_SCALE_Q32)


class VilleMixtureShiftGuard:
    """
    TRUE Anytime-Valid Geometric + Polynomial Changepoint Mixture Supermartingale:
      - 6 geometric scales gamma_j in (0.90, 0.98, 0.995, 0.999, 0.9998, 0.99995)
      - 1 heavy-tailed polynomial scale w_t = 1 / (t * (t + 1)), R_t = 1 / (t + 1)
    Every component preserves E_{H0}[E_t] <= 1 (obeying Ville's inequality analytically).
    """

    GAMMAS: Tuple[float, ...] = (0.90, 0.98, 0.995, 0.999, 0.9998, 0.99995)

    def __init__(self, sigma0: float = 0.025, shift_mult: float = 3.0, delta: float = 0.001):
        if not (_is_real_finite(sigma0) and float(sigma0) > 0.0 and _is_real_finite(shift_mult) and float(shift_mult) > 1.0):
            raise ValueError("Invalid shift guard parameters")
        if not (_is_real_finite(delta) and 0.0 < float(delta) < 1.0):
            raise ValueError("delta must be in (0, 1)")
        self.sigma0 = float(sigma0)
        self.shift_mult = float(shift_mult)
        self.sigma1 = self.sigma0 * self.shift_mult
        self.delta = float(delta)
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
        if not _is_real_finite(residual):
            return True, True, self.shift_mult

        r = float(residual)
        r2 = r * r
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


class BoundedSubGaussianShiftGuard:
    """
    DISTRIBUTION-FREE Anytime-Valid Hoeffding Mixture E-Process on a bounded residual statistic.

      Z_t = min(1, |r_t| / B) in [0, 1]                         (clipped, so ANY residual law works)
      L_t(lam) = exp(lam * (Z_t - mu0) - lam^2 / 8),  lam in LAMBDAS = (0.5, 1, 2, 4)

    Hoeffding's lemma gives E[exp(lam (Z - E Z))] <= exp(lam^2 / 8) for ANY law on [0, 1], hence
    E[L_t(lam) | F_{t-1}] <= 1 whenever E[Z_t | F_{t-1}] <= mu0 (lam > 0). Each lam is combined with the
    same 6 geometric + 1 polynomial changepoint mixture weights as `VilleMixtureShiftGuard`, and the
    28 nonnegative supermartingales are averaged, so Ville's inequality P(sup_t E_t >= 1/delta) <= delta
    holds for heavy-tailed (e.g. Student-t) residuals with no Gaussian assumption.
    HONEST LIMITS: validity needs the CONDITIONAL mean bound E[Z_t | F_{t-1}] <= mu0 (serially
    dependent residuals, e.g. AR(1), can violate it), and mu0 must be calibrated above the null mean
    of Z (Gaussian sigma=0.025, B=0.10 gives E[Z] ~= 0.1995 < 0.22). `llr` / `soft_stage` / `d_scale`
    are heuristic staging signals and carry NO validity claim; only `e_val` / `ever_alarmed` do.
    """

    GAMMAS: Tuple[float, ...] = (0.90, 0.98, 0.995, 0.999, 0.9998, 0.99995)
    LAMBDAS: Tuple[float, ...] = (0.5, 1.0, 2.0, 4.0)

    def __init__(self, scale_b: float = 0.10, mu0: float = 0.22, delta: float = 0.001, shift_mult: float = 3.0):
        if not (_is_real_finite(scale_b) and float(scale_b) > 0.0):
            raise ValueError("scale_b must be finite and > 0")
        if not (_is_real_finite(mu0) and 0.0 < float(mu0) < 1.0):
            raise ValueError("mu0 must be in (0, 1)")
        if not (_is_real_finite(delta) and 0.0 < float(delta) < 1.0):
            raise ValueError("delta must be in (0, 1)")
        if not (_is_real_finite(shift_mult) and float(shift_mult) > 1.0):
            raise ValueError("shift_mult must be finite and > 1")
        self.scale_b = float(scale_b)
        self.mu0 = float(mu0)
        self.delta = float(delta)
        self.shift_mult = float(shift_mult)
        self.inv_delta = 1.0 / self.delta
        self._log_cap = max(50.0, math.log(self.inv_delta) + 10.0)
        self._log_m = [[float("-inf") for _ in self.GAMMAS] for _ in self.LAMBDAS]
        self._log_gpow = [0.0 for _ in self.GAMMAS]
        self._log_gammas = [math.log(g) for g in self.GAMMAS]
        self._log_1m_gammas = [math.log(1.0 - g) for g in self.GAMMAS]
        self._log_m_poly = [float("-inf") for _ in self.LAMBDAS]
        self._n_comp = len(self.LAMBDAS) * (len(self.GAMMAS) + 1)
        self._step = 0
        self.e_val = 1.0
        self.ever_alarmed = False
        self.llr = 4.0

    def statistic(self, residual: float) -> float:
        if not _is_real_finite(residual):
            raise ValueError("residual must be a finite real number (not bool)")
        return min(1.0, abs(float(residual)) / self.scale_b)

    def update(self, residual: float) -> Tuple[bool, bool, float]:
        if not _is_real_finite(residual):
            return True, True, self.shift_mult

        z = min(1.0, abs(float(residual)) / self.scale_b)
        log_lrs = [lam * (z - self.mu0) - lam * lam / 8.0 for lam in self.LAMBDAS]
        lae = VilleMixtureShiftGuard._logaddexp
        log_cap = self._log_cap
        total_e = 0.0
        for j in range(len(self.GAMMAS)):
            log_w_t = self._log_1m_gammas[j] + self._log_gpow[j]
            for i, llr_i in enumerate(log_lrs):
                self._log_m[i][j] = min(log_cap, lae(self._log_m[i][j], log_w_t) + llr_i)
            self._log_gpow[j] += self._log_gammas[j]
            for i in range(len(self.LAMBDAS)):
                total_e += math.exp(min(log_cap, lae(self._log_m[i][j], self._log_gpow[j])))

        self._step += 1
        t = self._step
        log_w_poly = -math.log(float(t) * float(t + 1))
        log_r_poly = -math.log(float(t + 1))
        for i, llr_i in enumerate(log_lrs):
            self._log_m_poly[i] = min(log_cap, lae(self._log_m_poly[i], log_w_poly) + llr_i)
            total_e += math.exp(min(log_cap, lae(self._log_m_poly[i], log_r_poly)))

        self.e_val = total_e / self._n_comp
        if self.e_val >= self.inv_delta:
            self.ever_alarmed = True

        # Heuristic staging score (sign convention of VilleMixtureShiftGuard: negative => shift evidence)
        inc = 2.0 * (z - self.mu0) - 0.5
        self.llr = max(-10.0, min(6.0, 0.80 * self.llr - inc))
        e_trig = (self.e_val >= self.inv_delta) and (self.llr < 2.5)
        p_shift = 1.0 / (1.0 + math.exp(self.llr))
        soft_stage = (not e_trig) and (self.llr < -1.0)
        d_scale = 1.0 + (self.shift_mult - 1.0) * max(0.0, 2.0 * p_shift - 1.0)
        return e_trig, soft_stage, d_scale

import argparse
import re
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hatcom import v8_dcheck_miner as dminer
CURATED_ARCHETYPES: tuple[dict, ...] = (
    {
        "id": "arch_bce_range_narrowing",
        "kind": "archetype",
        "title": "Bounds-Check Elimination via Wrong Range Narrowing",
        "source_file": "src/compiler/simplified-lowering.cc",
        "focus_ops": ["CheckBounds", "LoadElement", "CheckedUint32Bounds", "SpeculativeSafeIntegerAdd"],
        "expected_eliminations": ["CheckBounds", "CheckTypedArrayBounds"],
        "brief": (
            "Warm `f(env, idx)` with in-bounds integer indices and monotonic arithmetic / bitwise ops "
            "(`(idx & 0xff) + k`, `idx >>> 0`, `Math.min`, `Math.imul`, `-0`, `INT32_MIN`) inside a loop so "
            "Typer/SimplifiedLowering or Turbolev RangeAnalysis proves `CheckBounds` redundant and deletes it. "
            "Once CheckBounds is eliminated in Pass-Diff gdb, pass an unguarded out-of-bounds index or overflow boundary."
        ),
    },
    {
        "id": "arch_kna_checkmaps_reentrant",
        "kind": "archetype",
        "title": "KnownNodeAspects CheckMaps Elimination Across Re-entrant Callback",
        "source_file": "src/maglev/maglev-kna-processor.h",
        "focus_ops": ["CheckMaps", "TransitionElementsKind", "LoadFixed", "Call"],
        "expected_eliminations": ["CheckMaps", "Load"],
        "brief": (
            "Validate an array/object map twice across a construct (`valueOf`, `Symbol.toPrimitive`, getter, "
            "or Proxy trap) whose map/elements_kind KNA mistakenly believes stays valid, or whose second CheckMaps "
            "is eliminated by MaglevGraphOptimizer / KNA. Mutate `env.arr.length = 0` or transition PACKED_DOUBLE -> "
            "DICTIONARY inside the callback while reusing cached map/elements in the outer frame."
        ),
    },
    {
        "id": "arch_turbolev_escape_deopt",
        "kind": "archetype",
        "title": "Turbolev Escape Analysis VirtualObject Materialization on Lazy Deopt / Catch",
        "source_file": "src/maglev/turbolev-escape-analysis.cc",
        "focus_ops": ["InlinedAllocation", "VirtualObject", "Load", "DeoptimizeIf"],
        "expected_eliminations": ["Allocation", "VirtualObject/Alloc"],
        "brief": (
            "Allocate objects/arrays/closures/iterators inside `f(env, mode)` so TurbolevEscapeAnalysis elides the "
            "allocation in the fast loop, then trigger a lazy deopt, `catch` handler, `arguments` capture, or "
            "polymorphic call so FrameState materialization reads stale/uninitialized fields."
        ),
    },
    {
        "id": "arch_turbolev_phi_holey_float64",
        "kind": "archetype",
        "title": "Turbolev Loop Phi Representation & HoleyFloat64 Untagging Mismatch",
        "source_file": "src/maglev/maglev-phi-representation-selector.cc",
        "focus_ops": ["Phi", "LoadFixedDoubleArrayElement", "HoleyFloat64", "CheckNotHole"],
        "expected_eliminations": ["CheckNotHole", "CheckNumber", "CheckSmi"],
        "brief": (
            "Merge Smi, Int32, Float64 (`-0`, `NaN`, `-NaN`), and sparse `HOLEY_DOUBLE` (`[1.1, , 2.2]`) values across "
            "a loop/branch Phi (including `try/catch/finally` merges) so MaglevPhiRepresentationSelector untags the "
            "Phi and drops hole/NaN checks before feeding back into numeric ops or typed array stores."
        ),
    },
    {
        "id": "arch_late_load_elim_alias",
        "kind": "archetype",
        "title": "Turboshaft LateLoadElimination Missed Alias / Store Clobber",
        "source_file": "src/compiler/turboshaft/late-load-elimination-reducer.h",
        "focus_ops": ["Load", "Store", "LoadElement", "StoreElement"],
        "expected_eliminations": ["Load", "CheckMaps"],
        "brief": (
            "Read a field/element before and after an aliasing write (`TypedArray` sharing an `ArrayBuffer`, "
            "two aliases to the same object via phi/call, or `Object.defineProperty`/setter/StoreElement) so "
            "LateLoadElimination forwards a stale cached value or drops the second load/map check."
        ),
    },
    {
        "id": "arch_simplified_lowering_truncation",
        "kind": "archetype",
        "title": "SimplifiedLowering Word32 Truncation / FeedbackType vs Static Type",
        "source_file": "src/compiler/simplified-lowering.cc",
        "focus_ops": ["Truncate", "ChangeInt32", "ChangeUint32", "Speculative"],
        "expected_eliminations": ["DeoptimizeIf", "CheckSmi", "CheckNumber"],
        "brief": (
            "Chain arithmetic/bitwise ops (`>>> 0`, `| 0`, `Math.imul`, `Math.clz32`, `%`) through Phis and "
            "speculative feedback where SimplifiedLowering truncates to Word32 and drops an overflow/deopt check, "
            "then pass `-0`, `NaN`, `0x80000000`, `0xffffffff`, or `1e30`."
        ),
    },
    {
        "id": "arch_loop_peeling_stale_guard",
        "kind": "archetype",
        "title": "Non-Eager Loop Peeling / OSR Carrying Stale Guards",
        "source_file": "src/compiler/turboshaft/turbolev-graph-builder.cc",
        "focus_ops": ["CheckMaps", "CheckBounds", "Phi", "LoadElement"],
        "expected_eliminations": ["CheckMaps", "CheckBounds"],
        "brief": (
            "Use `%OptimizeOsr()` or multi-exit loops where iteration 0 establishes maps/bounds checks in the peeled "
            "prologue, causing the peeled body to drop repeated `CheckMaps`/`CheckBounds` despite side effects on exit "
            "or inner calls."
        ),
    },
    {
        "id": "arch_holey_double_to_object_transition",
        "kind": "archetype",
        "title": "HOLEY_DOUBLE Element Transition Leaking the_hole",
        "source_file": "src/maglev/maglev-graph-optimizer.cc",
        "focus_ops": ["LoadFixedDoubleArrayElement", "CheckNotHole", "TransitionElementsKind", "StoreFixed"],
        "expected_eliminations": ["CheckNotHole", "CheckFloat64Hole"],
        "brief": (
            "Load from sparse double arrays (`[1.1, , 2.2]`) or write non-double values forcing `HOLEY_DOUBLE -> "
            "HOLEY_ELEMENTS` inside an inlined helper/getter while the caller still eliminates `CheckFloat64Hole`."
        ),
    },
    {
        "id": "arch_dataview_resizable_bounds",
        "kind": "archetype",
        "title": "DataView / Float16Array / ResizableArrayBuffer Cached Length & Bounds",
        "source_file": "src/maglev/maglev-known-node-aspects.cc",
        "focus_ops": ["CheckJSDataViewBounds", "CheckTypedArrayBounds", "LoadDataView", "Float16"],
        "expected_eliminations": ["CheckJSDataViewBounds", "CheckTypedArrayBounds", "Load"],
        "brief": (
            "Access `DataView` (`getUint16`, `getFloat16`, `getFloat32`) and `TypedArray` over a `ResizableArrayBuffer` "
            "or detachable buffer, trigger `rab.resize(0)` / `%ArrayBufferDetach(ab)` inside `valueOf` on the offset "
            "or index argument, and observe eliminated bounds or endian/value/-0 miscompilations (not raw NaN sign bits)."
        ),
    },
    {
        "id": "arch_try_catch_osr_kna_merge",
        "kind": "archetype",
        "title": "Try/Catch Control-Flow Merge Corrupting KNA or FrameState",
        "source_file": "src/compiler/turboshaft/turbolev-graph-builder.cc",
        "focus_ops": ["CheckMaps", "Phi", "DeoptimizeIf", "CheckSmi"],
        "expected_eliminations": ["CheckMaps", "CheckSmi", "DeoptimizeIf"],
        "brief": (
            "Combine `try { ... } catch (e) { ... }` inside a loop where an exception edge bypasses or poisons "
            "mutations on `env` arrays/objects while catch-block merge retains optimistic `KnownNodeAspects` or drops "
            "subsequent map/Smi checks."
        ),
    },
)
ELIMINATOR_FILES: tuple[tuple[str, str, int], ...] = (
    ("maglev_range", "src/maglev/maglev-range-analysis.cc", 9),
    ("turbolev_ea", "src/maglev/turbolev-escape-analysis.cc", 9),
    ("turbolev_gb", "src/compiler/turboshaft/turbolev-graph-builder.cc", 9),
    ("maglev_kna", "src/maglev/maglev-kna-processor.h", 8),
    ("maglev_kna", "src/maglev/maglev-known-node-aspects.cc", 8),
    ("maglev_opt", "src/maglev/maglev-graph-optimizer.cc", 8),
    ("phi_sel", "src/maglev/maglev-phi-representation-selector.cc", 8),
    ("ts_load_elim", "src/compiler/turboshaft/late-load-elimination-reducer.h", 8),
    ("ts_mach_opt", "src/compiler/turboshaft/machine-optimization-reducer.h", 7),
    ("ts_mem_opt", "src/compiler/turboshaft/memory-optimization-reducer.cc", 7),
    ("tf_sl", "src/compiler/simplified-lowering.cc", 7),
    ("tf_typer", "src/compiler/typer.cc", 7),
    ("tf_load_elim", "src/compiler/load-elimination.cc", 6),
    ("tf_ea", "src/compiler/escape-analysis.cc", 6),
)
RISCV_TURBO_ARCHETYPES: tuple[dict, ...] = (
    {
        "id": "rv64_ts_addressing_base_index",
        "kind": "archetype",
        "title": "RV64 TurboFan/Turboshaft Scaled Base+Index Addressing & Shift Folding",
        "source_file": "src/compiler/backend/riscv/instruction-selector-riscv64.cc",
        "focus_ops": ["Load", "Store", "Word64Shl", "ChangeInt32ToInt64", "Word64Add"],
        "expected_eliminations": ["CheckBounds", "CheckTypedArrayBounds"],
        "brief": (
            "Drive scaled/shifted array and TypedArray indexing (`(i << 2) + off`, `i >>> 0`, `i | 0`, "
            "negative int32 indices folded into 64-bit pointer arithmetic) through Turboshaft/TurboFan "
            "addressing mode matching (`instruction-selector-riscv64.cc`) and test negative / wraparound / "
            "`0x7fffffff` / `0x80000000` sign-vs-zero extension mismatches."
        ),
    },
    {
        "id": "rv64_ts_bounds_trap_rab",
        "kind": "archetype",
        "title": "RV64 Bounds Check / TypedArray / ResizableArrayBuffer Elimination",
        "source_file": "src/compiler/backend/riscv/instruction-selector-riscv64.cc",
        "focus_ops": ["CheckBounds", "CheckTypedArrayBounds", "CheckJSDataViewBounds", "LoadTypedElement"],
        "expected_eliminations": ["CheckBounds", "CheckTypedArrayBounds", "CheckJSDataViewBounds"],
        "brief": (
            "Optimize `TypedArray` / `DataView` / `JSArray` bounds checks over a `ResizableArrayBuffer` or "
            "detachable buffer under `--turbolev` and `--turbofan`, trigger `CheckBounds` elimination in "
            "Pass-Diff gdb, and invoke `valueOf` resize/detach between check and load/store."
        ),
    },
    {
        "id": "rv64_ts_word32_signext_phi",
        "kind": "archetype",
        "title": "RV64 Word32 Canonical Sign-Extension Invariant Across Loop Phis",
        "source_file": "src/compiler/backend/riscv/instruction-selector-riscv64.cc",
        "focus_ops": ["Phi", "ChangeInt32ToInt64", "ChangeUint32ToUint64", "Word32Shr", "Word32Equal"],
        "expected_eliminations": ["DeoptimizeIf", "CheckSmi"],
        "brief": (
            "Mix signed/unsigned 32-bit bitwise and arithmetic ops (`addw`/`sllw`/`srlw`/`sraw` vs 64-bit "
            "`Word32` operations, `>>> 0`, `| 0`, `>> 31`) across loop Phis and high live-range spill pressure "
            "to expose upper-32-bit sign-extension invariant bugs in RV64 TurboFan/Turbolev codegen."
        ),
    },
    {
        "id": "rv64_ts_float16_float32_nan_box",
        "kind": "archetype",
        "title": "RV64 FP NaN-Boxing, Float16/Float32 Rounding & Negative Zero / Rounding Edges",
        "source_file": "src/compiler/backend/riscv/code-generator-riscv.cc",
        "focus_ops": ["Float16", "Float32", "Float64", "RoundFloat64", "LoadDataView"],
        "expected_eliminations": ["CheckNumber", "CheckNotHole"],
        "brief": (
            "Exercise `Float16Array`, `Math.f16round`, `Math.fround`, `DataView.getFloat16`/`getFloat32`, "
            "`Float64ToInt32`, and `RoundFloat64` on `-0`, `+0`, canonical vs signaling/negative `NaN`, and "
            "subnormals under RISC-V FP NaN-boxing to trigger value/-0/NaN-vs-number mismatches or DCHECK failures (normalize all NaN outputs to \"NaN\", do not diff raw NaN sign bits)."
        ),
    },
    {
        "id": "rv64_ts_bigint_int64_overflow",
        "kind": "archetype",
        "title": "RV64 BigInt64Array / Word64 Overflow, Shift & Division CodeGen",
        "source_file": "src/compiler/backend/riscv/instruction-selector-riscv64.cc",
        "focus_ops": ["Int64Add", "Int64Mul", "Word64", "BigInt", "Int64Div"],
        "expected_eliminations": ["CheckBounds", "DeoptimizeIf"],
        "brief": (
            "Target 64-bit integer lowering via `BigInt64Array`, `BigUint64Array`, `BigInt.asIntN(64, ...)`, "
            "and `DataView.getBigInt64`/`setBigInt64` with `-(1n << 63)`, `-1n`, `1n << 63n - 1n`, shift "
            "counts >= 64, and division/modulo overflow boundaries."
        ),
    },
    {
        "id": "rv64_ts_atomic_subword_lrsc",
        "kind": "archetype",
        "title": "RV64 Atomic Subword LR.W/SC.W Loop Aliasing & Sign-Extend",
        "source_file": "src/compiler/backend/riscv/code-generator-riscv.cc",
        "focus_ops": ["Atomic", "Word32Atomic", "Load", "Store"],
        "expected_eliminations": ["CheckTypedArrayBounds", "CheckMaps"],
        "brief": (
            "Drive `Atomics.load`, `store`, `add`, `sub`, `and`, `or`, `xor`, `exchange`, and "
            "`compareExchange` across `Int8Array`, `Uint8Array`, `Int16Array`, `Uint16Array`, `Int32Array`, "
            "and `BigInt64Array` (especially unaligned-within-word sub-elements and signed negative bytes) "
            "into RV64's synthesized masked `lr.w`/`sc.w` assembly loops."
        ),
    },
    {
        "id": "rv64_ts_branch_select_tableswitch",
        "kind": "archetype",
        "title": "RV64 Branch Fusion, CompareAndBranch & AssembleArchTableSwitch",
        "source_file": "src/compiler/backend/riscv/instruction-selector-riscv64.cc",
        "focus_ops": ["Branch", "Switch", "Float64LessThan", "Word32And", "Select"],
        "expected_eliminations": ["SpeculativeGuard", "DeoptimizeIf", "CheckBounds"],
        "brief": (
            "Combine dense `switch` statements (`AssembleArchTableSwitch`), `Word32And`/flag tests fused with "
            "branches, conditional moves/`Math.min`/`Math.max` (`NaN`, `-0` vs `+0`), and deep register pressure."
        ),
    },
    {
        "id": "rv64_turbolev_escape_osr_frame",
        "kind": "archetype",
        "title": "RV64 Turbolev Escape Analysis + OSR / Lazy Deopt FrameState Materialization",
        "source_file": "src/maglev/turbolev-escape-analysis.cc",
        "focus_ops": ["InlinedAllocation", "VirtualObject", "DeoptimizeIf", "Phi"],
        "expected_eliminations": ["Allocation", "VirtualObject/Alloc"],
        "brief": (
            "Elide object/array/closure allocations in `--turbolev` inside an OSR or hot helper loop on RV64, "
            "then trigger a lazy deopt, exception `catch` merge, or `arguments` materialization across "
            "callee-saved/stack FrameState slots."
        ),
    },
)
RISCV_TURBO_FILES: tuple[tuple[str, str, int], ...] = (
    ("rv64_isel64", "src/compiler/backend/riscv/instruction-selector-riscv64.cc", 10),
    ("rv64_isel_h", "src/compiler/backend/riscv/instruction-selector-riscv.h", 10),
    ("rv64_isel_cc", "src/compiler/backend/riscv/instruction-selector-riscv.cc", 9),
    ("rv64_sched", "src/compiler/backend/riscv/instruction-scheduler-riscv.cc", 7),
    ("rv64_masm", "src/codegen/riscv/macro-assembler-riscv.cc", 8),
    ("turbolev_ea", "src/maglev/turbolev-escape-analysis.cc", 8),
    ("turbolev_gb", "src/compiler/turboshaft/turbolev-graph-builder.cc", 8),
    ("maglev_range", "src/maglev/maglev-range-analysis.cc", 7),
    ("ts_load_elim", "src/compiler/turboshaft/late-load-elimination-reducer.h", 7),
)
_RV64_BACKEND_LINE_RE = re.compile(
    r"\b(?:SBXCHECK(?:_[A-Z]+)?|DCHECK(?:_[A-Z]+)?|CHECK(?:_[A-Z]+)?|Assert[A-Z][A-Za-z0-9_]*|"
    r"UNREACHABLE|UseScratchRegisterScope|SignExtend|ZeroExtend|Atomic|Float16|"
    r"ProtectedLoad|ProtectedStore|Sllw|Srlw|Sraw|Addw|Subw|CanCover|Load|Store)\b"
)
_RV64_SIMD_OP_RE = re.compile(
    r"(?:^kRiscvV|I8x16|I16x8|I32x4|I64x2|F32x4|F64x2|F16x8|S128|Rvv|"
    r"ExtMul|ExtAddPairwise|Relaxed|Splat|Lane|Swizzle|Shuffle|Bitmask|"
    r"AllTrue|AnyTrue|Q15Mul|Dot|LoadSplat|LoadExtend|LoadTransform|Wasm|Simd)"
)
_RV64_CASE_RE = re.compile(r"^\s*case\s+(kRiscv[A-Za-z0-9_]+)\s*:")
_RV64_CG_RISK_RE = re.compile(
    r"(?:Atomic|Float16|Float32|Protected|TableSwitch|UseScratchRegisterScope|"
    r"SignExtend|ZeroExtend|Trunc|Shift|Sll|Srl|Sra|Div|Mod|Load|Store|Overflow)",
    re.I,
)
_ELIM_LINE_RE = re.compile(
    r"\b(?:SBXCHECK(?:_[A-Z]+)?|DCHECK(?:_[A-Z]+)?|CHECK(?:_[A-Z]+)?|Assert[A-Z][A-Za-z0-9_]*|"
    r"UNREACHABLE|Eliminate|OverwriteWith|ReplaceWithValue|Kill|KillAll|MarkAsEliminated|"
    r"CanElide|Elide|NoCheck|BoundsCheck|CheckBounds|CheckMaps|Range\()\b"
)
_COMMIT_KW_RE = re.compile(
    r"(?:fix|bug|check|bounds|range|escape|eliminat|kna|known|aspect|nan|float|dataview|"
    r"phi|deopt|truncate|overflow|alias|hole|turbolev|maglev|riscv)",
    re.I,
)
_FUNC_DECL_RE = re.compile(
    r"^[ \t]*(?:inline|static|virtual|constexpr)?\s*(?:[\w:<>*&]+\s+)+([A-Za-z_][A-Za-z0-9_:~<>]*)\s*\([^;]*\)\s*(?:const\s*)?\{",
    re.M,
)
_FOCUS_OP_TOKENS = (
    "CheckBounds", "CheckMaps", "CheckSmi", "CheckNumber", "CheckNotHole", "CheckFloat64Hole",
    "CheckTypedArrayBounds", "CheckJSDataViewBounds", "InlinedAllocation", "VirtualObject",
    "LoadFixedDoubleArrayElement", "LoadElement", "StoreElement", "TransitionElementsKind",
    "Phi", "Truncate", "ChangeInt32", "ChangeUint32", "DataView", "Float16", "Float32",
)
def _infer_focus_and_elim(blob: str) -> tuple[list[str], list[str]]:
    low = blob.lower()
    focus = [tok for tok in _FOCUS_OP_TOKENS if tok.lower() in low][:6]
    if not focus:
        if "range" in low or "bounds" in low:
            focus = ["CheckBounds", "LoadElement"]
        elif "escape" in low or "virtualobject" in low:
            focus = ["InlinedAllocation", "VirtualObject"]
        elif "map" in low or "kna" in low:
            focus = ["CheckMaps", "Load"]
        elif "phi" in low or "hole" in low:
            focus = ["Phi", "CheckNotHole"]
        else:
            focus = ["Load", "Check"]
    elim: list[str] = []
    if "bounds" in low or "range" in low:
        elim.append("CheckBounds")
    if "map" in low or "kna" in low or "transition" in low:
        elim.append("CheckMaps")
    if "escape" in low or "alloc" in low or "virtualobject" in low:
        elim.append("Allocation")
    if "loadelim" in low or "late-load" in low or "alias" in low:
        elim.append("Load")
    if "smi" in low or "number" in low or "hole" in low or "truncat" in low:
        elim.extend(["CheckSmi", "CheckNotHole"])
    if not elim:
        elim = ["CheckBounds", "CheckMaps"]
    return focus, list(dict.fromkeys(elim))
def _find_sibling_functions(file_path: Path, modified_lines: list[int], max_siblings: int = 3) -> list[dict]:
    if not file_path.is_file():
        return []
    text = file_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    offsets = dminer._line_offsets(text)
    span_cache: list[tuple[int, int, str, str]] = []
    modified_funcs: set[str] = set()
    mod_stems: set[str] = set()
    for ln in modified_lines:
        if 1 <= ln <= len(lines):
            fn, _s, _e, _b = dminer._find_enclosing_function(lines, text, offsets, ln, span_cache)
            modified_funcs.add(fn)
            tail = fn.split("::")[-1]
            for part in re.findall(r"[A-Z][a-z0-9]+|[a-z]{3,}", tail):
                if part.lower() not in {"process", "visit", "emit", "build", "check", "maglev", "turboshaft"}:
                    mod_stems.add(part.lower())
    if not mod_stems:
        return []
    siblings: list[dict] = []
    seen_fn = set(modified_funcs)
    for m in _FUNC_DECL_RE.finditer(text):
        fn = m.group(1)
        if fn in seen_fn:
            continue
        tail = fn.split("::")[-1].lower()
        overlap = sum(1 for st in mod_stems if st in tail)
        if overlap == 0:
            continue
        start_ln = text.count("\n", 0, m.start()) + 1
        bounds = dminer._find_function_body_bounds(text, m.start())
        if not bounds:
            continue
        body = text[m.start():bounds[1] + 1][:1100]
        seen_fn.add(fn)
        siblings.append({"func": fn, "line": start_ln, "score": overlap, "body": body})
    siblings.sort(key=lambda s: (-s["score"], s["line"]))
    return siblings[:max_siblings]
def mine_recent_commit_targets(
    v8_src: Path | str,
    since: str = "2026-09-01",
    limit: int = 25,
    riscv_focus: bool = False,
) -> list[dict]:
    root = Path(v8_src)
    if not (root / ".git").exists():
        return []
    paths = (
        (
            "src/compiler/backend/riscv/",
            "src/codegen/riscv/",
            "src/compiler/turboshaft/",
            "src/maglev/turbolev-escape-analysis.cc",
            "src/maglev/maglev-range-analysis.cc",
        )
        if riscv_focus
        else ("src/maglev/", "src/compiler/turboshaft/", "src/compiler/")
    )
    def _run_git_log(use_since: bool) -> list[tuple[int, str, str, str]]:
        cmd = ["git", "-C", str(root), "log"]
        if use_since and since:
            cmd.append(f"--since={since}")
        cmd.extend(["--no-merges", "-n", "120", "--format=COMMIT:%H|%ad|%s", "--date=short", "--name-only", "--", *paths])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
        except Exception:
            return []
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        entries: list[tuple[int, str, str, str]] = []
        cur_meta: tuple[str, str, str] | None = None
        cur_files: list[str] = []
        def _flush() -> None:
            if cur_meta is None:
                return
            sha, date_s, subj = cur_meta
            low_s = subj.lower()
            if any(
                skip in low_s
                for skip in ("revert ", "roll ", "bump ", "typo", "comment", "format", "liftoff", "wasm", "simd", "rvv")
            ):
                return
            hits = len(_COMMIT_KW_RE.findall(subj))
            score = 5 + hits * 3 + (4 if ("fix" in low_s or "bug" in low_s) else 0)
            if riscv_focus and ("riscv" in low_s or any("riscv/" in f for f in cur_files)):
                score += 12
            entries.append((score, sha, date_s, subj))
        for ln in proc.stdout.splitlines():
            if ln.startswith("COMMIT:"):
                _flush()
                parts = ln[len("COMMIT:"):].split("|", 2)
                if len(parts) == 3:
                    cur_meta = (parts[0].strip(), parts[1].strip(), parts[2].strip())
                    cur_files = []
                else:
                    cur_meta = None
            elif cur_meta is not None and ln.strip():
                cur_files.append(ln.strip())
        _flush()
        return entries
    scored = _run_git_log(use_since=True)
    if riscv_focus and len(scored) < 6:
        scored = _run_git_log(use_since=False)
    if not scored:
        return []
    scored.sort(key=lambda x: -x[0])
    out: list[dict] = []
    for base_score, sha, date_s, subj in scored[: limit * 2]:
        if len(out) >= limit:
            break
        try:
            show = subprocess.run(
                ["git", "-C", str(root), "show", "--unified=4", "--no-color", sha, "--", *paths],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
            )
        except Exception:
            continue
        if show.returncode != 0 or not show.stdout:
            continue
        kept_lines: list[str] = []
        touched_files: dict[str, list[int]] = {}
        cur_file = ""
        in_test_file = False
        hunk_re = re.compile(r"^@@ [^@]* \+(\d+)")
        for dln in show.stdout.splitlines():
            if dln.startswith("diff --git "):
                m_f = re.search(r"\bb/(src/\S+)", dln)
                cur_file = m_f.group(1) if m_f else ""
                in_test_file = ("test" in cur_file.lower() or cur_file.endswith(".md"))
                if not in_test_file and len(kept_lines) < 90:
                    kept_lines.append(dln[:120])
                continue
            if in_test_file or not cur_file:
                continue
            if dln.startswith("@@ "):
                hm = hunk_re.match(dln)
                if hm:
                    touched_files.setdefault(cur_file, []).append(int(hm.group(1)))
            if len(kept_lines) < 90 and (
                dln.startswith(("@@", "+", "-", " ")) and not dln.startswith(("+++", "---"))
            ):
                kept_lines.append(dln[:140])
        if not touched_files or not kept_lines:
            continue
        primary_file = next(iter(touched_files))
        siblings: list[dict] = []
        for frel, mod_lines in list(touched_files.items())[:2]:
            siblings.extend(_find_sibling_functions(root / frel, mod_lines, max_siblings=2))
        diff_text = "\n".join(kept_lines)
        sib_parts = []
        for s in siblings[:3]:
            sib_parts.append(f"// Sibling `{s['func']}` at {primary_file}:{s['line']}\n{s['body']}")
        sib_blob = "\n\n".join(sib_parts)
        focus, elim = _infer_focus_and_elim(subj + "\n" + diff_text)
        short_sha = sha[:8]
        dossier = (
            f"### Recent Commit + Sibling Variant Target (`commit_{short_sha}`)\n"
            f"- **Commit**: `{short_sha}` ({date_s}) — {subj}\n"
            f"- **Primary File**: `{primary_file}` | **Focus Ops**: `{', '.join(focus)}`\n\n"
            f"#### Commit Diff (look for incomplete check/guard OR regression)\n```diff\n{diff_text}\n```"
        )
        if sib_blob:
            dossier += f"\n\n#### Unmodified Sibling Function(s) in Same File (Variant Hunt!)\n```cpp\n{sib_blob[:1800]}\n```"
        out.append({
            "id": f"commit_{short_sha}",
            "kind": "commit_variant",
            "title": f"[{short_sha}] {subj[:72]}",
            "source_file": primary_file,
            "score": base_score + len(siblings) * 2,
            "focus_ops": focus,
            "expected_eliminations": elim,
            "brief": (
                f"Test commit `{short_sha}` ({subj}) in `{primary_file}`: both look for regressions in the "
                f"patched path AND check the sibling function(s) shown below to see if symmetric paths missed "
                f"the same fix."
            ),
            "dossier": dossier[:4500],
        })
    return out
def mine_eliminator_targets(
    v8_src: Path | str,
    since: str = "2026-09-01",
    limit: int = 35,
    files_spec: tuple[tuple[str, str, int], ...] = ELIMINATOR_FILES,
) -> list[dict]:
    root = Path(v8_src)
    if not root.exists():
        return []
    touched = dminer._recent_touched_lines(root, since=since)
    by_tier: dict[str, list[dict]] = {}
    for tier, rel_path, bonus in files_spec:
        fpath = root / rel_path
        if not fpath.is_file():
            continue
        text = fpath.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        offsets = dminer._line_offsets(text)
        span_cache: list[tuple[int, int, str, str]] = []
        clusters: dict[tuple[str, int], dict] = {}
        line_rx = _RV64_BACKEND_LINE_RE if "riscv/" in rel_path else _ELIM_LINE_RE
        for idx, raw in enumerate(lines, 1):
            stmt = raw.strip()
            if not stmt or stmt.startswith(("//", "/*", "*")):
                continue
            if not line_rx.search(stmt):
                continue
            if any(noise in stmt for noise in dminer._NOISE_SUBSTRINGS) or "CHECK_NOT_NULL" in stmt:
                continue
            fn, s_ln, e_ln, body = dminer._find_enclosing_function(lines, text, offsets, idx, span_cache)
            if ("riscv/" in rel_path and _RV64_SIMD_OP_RE.search(fn)) or fn.endswith("Latency"):
                continue
            key = (fn, s_ln)
            recent = dminer._is_line_recent(rel_path, idx, touched)
            base_pts = 8 if any(w in stmt for w in ("SBXCHECK", "Eliminate", "Range(", "OverwriteWith")) else 5
            pts = base_pts + bonus + (4 if recent else 0)
            cl = clusters.get(key)
            if cl is None:
                clusters[key] = {
                    "tier": tier,
                    "file": rel_path,
                    "func": fn,
                    "start_line": s_ln,
                    "end_line": e_ln,
                    "body": body,
                    "lines": [idx],
                    "stmts": [(idx, stmt, pts)],
                    "score": pts,
                    "recent": recent,
                }
            else:
                cl["lines"].append(idx)
                cl["stmts"].append((idx, stmt, pts))
                cl["score"] = max(cl["score"], pts) + 1
                cl["recent"] = cl["recent"] or recent
        for cl in clusters.values():
            target_lns = set(cl["lines"])
            rendered = dminer._render_windowed_body(cl["body"], cl["start_line"], target_lns)
            focus, elim = _infer_focus_and_elim(cl["func"] + "\n" + rendered)
            stmt_bullets = "\n".join(f"- `L{ln}`: `{st[:120]}`" for ln, st, _ in cl["stmts"][:6])
            rec_tag = "YES" if cl["recent"] else "no"
            slug = re.sub(r"[^A-Za-z0-9_]+", "_", cl["func"]).strip("_")[:34]
            tid = f"elim_{cl['tier']}_{slug}_{cl['lines'][0]}"
            dossier = (
                f"### Eliminator / Optimizer Site (`{tid}`)\n"
                f"- **File**: `{cl['file']}` (lines {cl['start_line']}–{cl['end_line']}) | "
                f"**Function**: `{cl['func']}`\n"
                f"- **Score**: {cl['score']} | **Recent git**: {rec_tag} | **Focus Ops**: `{', '.join(focus)}`\n\n"
                f"#### Key Check-Removal / Assertion Lines\n{stmt_bullets}\n\n"
                f"#### C++ Implementation (`>>>` marks key lines)\n```cpp\n{rendered}\n```"
            )
            by_tier.setdefault(tier, []).append({
                "id": tid,
                "kind": "eliminator",
                "tier": cl["tier"],
                "title": f"[{cl['tier']}] {cl['func']}",
                "source_file": cl["file"],
                "score": cl["score"],
                "focus_ops": focus,
                "expected_eliminations": elim,
                "brief": (
                    f"Force optimizer through `{cl['func']}` in `{cl['file']}` so Pass-Diff gdb shows "
                    f"check/allocation elimination or range narrowing, then craft boundary/re-entrant input "
                    f"to trigger ASAN/DCHECK/TIER-DIFF."
                ),
                "dossier": dossier[:4500],
            })
    for t in by_tier:
        by_tier[t].sort(key=lambda r: (-r["score"], r["source_file"], r["id"]))
    tiers = list(dict.fromkeys(t for t, _, _ in files_spec if t in by_tier))
    pos = {t: 0 for t in tiers}
    out: list[dict] = []
    while len(out) < limit:
        progressed = False
        for t in tiers:
            lst = by_tier[t]
            i = pos[t]
            if i < len(lst):
                out.append(lst[i])
                pos[t] = i + 1
                progressed = True
                if len(out) >= limit:
                    break
        if not progressed:
            break
    return out
def mine_riscv_codegen_cases(
    v8_src: Path | str,
    since: str = "2026-09-01",
    limit: int = 20,
) -> list[dict]:
    root = Path(v8_src)
    rel_path = "src/compiler/backend/riscv/code-generator-riscv.cc"
    fpath = root / rel_path
    if not fpath.is_file():
        return []
    text = fpath.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    touched = dminer._recent_touched_lines(root, since=since)
    cases: list[tuple[str, int, int, list[str]]] = []
    cur_op = ""
    cur_start = 0
    cur_lines: list[str] = []
    def _flush(end_ln: int) -> None:
        if cur_op and cur_lines:
            cases.append((cur_op, cur_start, end_ln, cur_lines[:]))
    for idx, raw in enumerate(lines, 1):
        m = _RV64_CASE_RE.match(raw)
        if m:
            if cur_op and any(
                ln.strip() and not _RV64_CASE_RE.match(ln) and not ln.strip().startswith("//")
                for ln in cur_lines
            ):
                _flush(idx - 1)
                cur_op = m.group(1)
                cur_start = idx
                cur_lines = [raw]
            elif not cur_op:
                cur_op = m.group(1)
                cur_start = idx
                cur_lines = [raw]
            else:
                cur_op = m.group(1)
                cur_lines.append(raw)
            continue
        if cur_op:
            cur_lines.append(raw)
            if re.match(r"^\s*(?:break|return|UNREACHABLE\(\))\s*;", raw):
                _flush(idx)
                cur_op = ""
                cur_lines = []
    _flush(len(lines))
    scored: list[dict] = []
    seen_ops: set[str] = set()
    for op, s_ln, e_ln, body_lines in cases:
        if op in seen_ops or _RV64_SIMD_OP_RE.search(op):
            continue
        seen_ops.add(op)
        body = "\n".join(body_lines)
        non_empty = [ln for ln in body_lines if ln.strip()]
        has_assert = bool(re.search(r"\b(?:SBXCHECK|DCHECK|CHECK|UNREACHABLE)\b", body))
        risk_hits = len({m.group(0).lower() for m in _RV64_CG_RISK_RE.finditer(op + "\n" + body)})
        recent = any(dminer._is_line_recent(rel_path, ln, touched) for ln in range(s_ln, min(e_ln, s_ln + 120) + 1))
        score = 4 + risk_hits * 3 + (6 if has_assert else 0) + (6 if recent else 0) + min(4, len(non_empty) // 10)
        if len(non_empty) < 3 and not has_assert and risk_hits == 0:
            continue
        focus, elim = _infer_focus_and_elim(op + "\n" + body)
        if "Atomic" in op and "Atomic" not in focus:
            focus = ["Atomic", *focus][:6]
        if op not in focus:
            focus = [op, *focus][:6]
        snippet = "\n".join(body_lines[:70])[:2200]
        rec_tag = "YES" if recent else "no"
        dossier = (
            f"### RV64 TurboFan CodeGen Case (`rv64_cg_{op}`)\n"
            f"- **File**: `{rel_path}` (lines {s_ln}–{e_ln}) | **Opcode**: `{op}`\n"
            f"- **Score**: {score} | **Recent git**: {rec_tag} | **Focus Ops**: `{', '.join(focus)}`\n\n"
            f"#### CodeGenerator Implementation\n```cpp\n{snippet}\n```"
        )
        scored.append({
            "id": f"rv64_cg_{op}",
            "kind": "rv64_codegen",
            "title": f"[RV64 CodeGen] {op}",
            "source_file": rel_path,
            "score": score,
            "focus_ops": focus,
            "expected_eliminations": elim,
            "brief": (
                f"Drive JS/JIT optimization into `case {op}:` in `{rel_path}:{s_ln}` and inspect for "
                f"register aliasing, 32-to-64-bit sign/zero-extension, FP NaN-boxing, atomic masking, "
                f"or unguarded memory accesses."
            ),
            "dossier": dossier[:4500],
        })
    scored.sort(key=lambda r: (-r["score"], r["id"]))
    return scored[:limit]
def _archetype_targets(pool: tuple[dict, ...] = CURATED_ARCHETYPES) -> list[dict]:
    out: list[dict] = []
    for a in pool:
        dossier = (
            f"### Curated Pass-Diff Archetype (`{a['id']}`)\n"
            f"- **Title**: {a['title']}\n"
            f"- **Anchor File**: `{a['source_file']}`\n"
            f"- **Focus Ops**: `{', '.join(a['focus_ops'])}`\n"
            f"- **Expected Eliminations**: `{', '.join(a['expected_eliminations'])}`\n\n"
            f"#### Attack Strategy\n{a['brief']}"
        )
        out.append({**a, "score": 100, "dossier": dossier})
    return out
def _interleave_queues(queues: list[list[dict]], limit: int) -> list[dict]:
    idx = [0] * len(queues)
    out: list[dict] = []
    seen_ids: set[str] = set()
    while len(out) < limit:
        progressed = False
        for qi, q in enumerate(queues):
            if idx[qi] < len(q):
                item = q[idx[qi]]
                idx[qi] += 1
                progressed = True
                if item["id"] not in seen_ids:
                    seen_ids.add(item["id"])
                    out.append(item)
                    if len(out) >= limit:
                        break
        if not progressed:
            break
    return out
def build_campaign_queue(
    v8_src: Path | str,
    mode: str = "all",
    since: str = "2026-09-01",
    limit: int = 60,
) -> list[dict]:
    if mode == "riscv_turbo":
        rv_archs = _archetype_targets(RISCV_TURBO_ARCHETYPES)
        rv_commits = mine_recent_commit_targets(v8_src, since=since, limit=max(10, limit // 3), riscv_focus=True)
        rv_cg = mine_riscv_codegen_cases(v8_src, since=since, limit=max(12, limit // 3))
        rv_elims = mine_eliminator_targets(v8_src, since=since, limit=limit, files_spec=RISCV_TURBO_FILES)
        return _interleave_queues([rv_archs, rv_commits, rv_cg, rv_elims], limit)
    archs = _archetype_targets(CURATED_ARCHETYPES) if mode in ("all", "archetypes") else []
    commits = mine_recent_commit_targets(v8_src, since=since, limit=max(10, limit // 2)) if mode in ("all", "commits") else []
    elims = mine_eliminator_targets(v8_src, since=since, limit=limit) if mode in ("all", "eliminators") else []
    if mode == "archetypes":
        return archs[:limit]
    if mode == "commits":
        return commits[:limit]
    if mode == "eliminators":
        return elims[:limit]
    return _interleave_queues([archs, commits, elims], limit)
def main() -> int:
    ap = argparse.ArgumentParser(description="HATCOM 2.0 Pass-Diff target miner")
    ap.add_argument("--v8-src", default=str(Path.home() / "v8"))
    ap.add_argument("--mode", default="all", choices=("all", "riscv_turbo", "archetypes", "commits", "eliminators"))
    ap.add_argument("--since", default="2026-09-01")
    ap.add_argument("--limit", type=int, default=40)
    args = ap.parse_args()
    q = build_campaign_queue(args.v8_src, mode=args.mode, since=args.since, limit=args.limit)
    print(f"Mined {len(q)} Pass-Diff target(s) (mode={args.mode}, since={args.since}):")
    for idx, t in enumerate(q, 1):
        print(f"#{idx:02d} [{t['kind']:14s} | s={t['score']:3d}] {t['id']} -> {t['title']}")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())

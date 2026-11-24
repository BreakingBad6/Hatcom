import re
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CFG_PREFIX_RE = re.compile(r"^[\s│║┃┆┇┊┋├┝┞┟┠┡┢┣┤┥┦┧┨┩┪┫┬┴┼┌┍┎┏┐┑┒┓└┕┖┗┘┙┚┛╭╮╯╰─━┄┅┈┉►▼▲↓↑|+\\/-]+")
_NODE_LINE_RE = re.compile(
    r"^(?:[vn]?\d+/[vn]?\d+:\s+|[vn]?\d+:\s+)([A-Za-z][A-Za-z0-9_]*)(.*)$"
)
_PHI_LINE_RE = re.compile(r"^(?:(?:[vn]?\d+/[vn]?\d+|[vn]?\d+):\s*)?(Phi\b.*)$")
_BLOCK_RE = re.compile(r"^Block\s+(b\d+)\b")
_REG_TOKEN_RE = re.compile(r"\[([a-z][a-z0-9:-]*)\|([A-Z])\|([a-z0-9]+)\]")
_STACK_TOKEN_RE = re.compile(r"\[stack:[^\]]+\]")
_M1_CONV_RE = re.compile(
    r"(?:HoleyFloat64|ChangeUint32|ChangeInt32|Truncate|Float64To|Int32To|Uint32To|"
    r"Unsafe|CheckedNumberOrOddball|ConvertHole|CheckedTruncate|Int32Bitwise|Uint32|"
    r"Float16|Float32|Float64RoundToFloat32|SilencedFloat64|Int32ToNumber|IntPtrToInt32|SameValue)",
    re.I,
)
_M3_GUARD_MEM_RE = re.compile(
    r"(?:CheckMaps|CheckSmi|CheckValue|CheckNumber|CheckBounds|CheckTypedArray|"
    r"LoadTypedArray|StoreTypedArray|LoadFixedDoubleArray|StoreFixedDoubleArray|"
    r"LoadFixedArray|StoreFixedArray|TransitionElements|CheckDynamicValue|"
    r"DataView|Float16Array|StringCodePointAt|StringAt|StringCharCodeAt|"
    r"StringFromCharCode|InlinedAllocation|"
    r"Call|GetNamed|SetNamed|ToNumber|ToObject)",
    re.I,
)
_M5_RISCV_OPS_RE = re.compile(
    r"(?:Shift|Divide|Modulus|Multiply|Uint32|Int32AddWithOverflow|Int32SubWithOverflow|"
    r"Int32NegateWithOverflow|Int32Increment|Int32Decrement|Float64Round|Float64Ieee754|"
    r"Float16|DataView|CodePoint|CharCode|Float64Min|Float64Max|Float64Modulus|"
    r"Float64Exponentiate|Float64Sqrt|SameValue|IntPtrToInt32|"
    r"Truncate|Bitwise|Compare|BranchIf)",
    re.I,
)
_BORING_NODES = frozenset({
    "HeapConstant", "Int32Constant", "Uint32Constant", "Float64Constant",
    "RootConstant", "SmiConstant", "InitialValue", "Jump", "JumpLoop",
    "Return", "FunctionEntryStackCheck", "ReduceInterruptBudgetForLoop",
    "ReduceInterruptBudgetForReturn", "IncreaseInterruptBudget",
    "GapMove", "ConstantGapMove", "RegisterInput",
})
def isolate_maglev_block(text: str) -> str:
    pat = re.compile(
        r"Begin compiling method f using Maglev(.*?)Finished compiling method f using Maglev",
        re.DOTALL,
    )
    matches = list(pat.finditer(text))
    if matches:
        return matches[-1].group(1)
    pat_any = re.compile(
        r"Begin compiling method (\S+) using Maglev(.*?)Finished compiling method \1 using Maglev",
        re.DOTALL,
    )
    matches = list(pat_any.finditer(text))
    return matches[-1].group(2) if matches else ""
def extract_maglev_graph(trace_text: str) -> dict:
    block = isolate_maglev_block(trace_text)
    if not block:
        return {
            "compiled": False,
            "function": "f",
            "blocks": 0,
            "nodes": [],
            "interesting_nodes": [],
            "phi_count": 0,
            "untagged_phis": [],
            "spills": 0,
            "gap_moves": 0,
            "eager_deopts": 0,
            "lazy_deopts": 0,
            "reps_seen": [],
            "regs_seen": [],
            "hazards": [],
            "by_rule": {},
            "score": 0,
            "graph_lines": [],
            "notes": ["function was NOT compiled by Maglev (missing 'Begin compiling method f using Maglev')"],
        }
    idx = block.rfind("----- Register allocation -----")
    graph_src = block[idx:] if idx >= 0 else block
    g_idx = graph_src.find("\nGraph\n")
    if g_idx >= 0:
        graph_src = graph_src[g_idx + 1:]
    blocks = 0
    all_nodes: list[str] = []
    seen_nodes: set[str] = set()
    interesting_nodes: list[str] = []
    seen_interesting: set[str] = set()
    phi_count = 0
    untagged_phis: list[str] = []
    spills = 0
    gap_moves = 0
    eager_deopts = 0
    lazy_deopts = 0
    reps_seen: set[str] = set()
    regs_seen: set[str] = set()
    graph_lines: list[str] = []
    hazards: list[dict] = []
    haz_seen: set[tuple[str, str]] = set()
    def _add_hazard(rule: str, w: int, op: str, detail: str) -> None:
        key = (rule, op)
        if key not in haz_seen:
            haz_seen.add(key)
            hazards.append({"rule": rule, "w": w, "op": op, "detail": detail})
    for raw_ln in graph_src.splitlines():
        ln = _ANSI_RE.sub("", raw_ln).rstrip()
        s = ln.strip()
        if not s:
            continue
        core = _CFG_PREFIX_RE.sub("", ln).strip()
        if not core:
            continue
        if core.startswith("0x") and "<SharedFunctionInfo" in core:
            continue
        if re.match(r"^\d+\s*:\s*[0-9a-f]{2}\b", core):
            continue
        if _BLOCK_RE.match(core):
            blocks += 1
            if len(graph_lines) < 85:
                graph_lines.append(core)
            continue
        if "eager @" in core:
            eager_deopts += 1
            if len(graph_lines) < 85:
                graph_lines.append("  " + core[:130])
            continue
        if "lazy @" in core:
            lazy_deopts += 1
            if len(graph_lines) < 85:
                graph_lines.append("  " + core[:130])
            continue
        for reg, _kind, rep in _REG_TOKEN_RE.findall(core):
            regs_seen.add(reg)
            reps_seen.add(rep)
        sp_hits = _STACK_TOKEN_RE.findall(core)
        if sp_hits:
            spills += len(sp_hits)
        if "GapMove(" in core or "ParallelMove" in core:
            gap_moves += 1
            if len(graph_lines) < 85:
                graph_lines.append("  " + core[:130])
            continue
        m = _NODE_LINE_RE.match(core)
        if m:
            op = m.group(1)
            rest = m.group(2)
            if op not in seen_nodes:
                seen_nodes.add(op)
                all_nodes.append(op)
            if op not in _BORING_NODES and op not in seen_interesting:
                seen_interesting.add(op)
                interesting_nodes.append(op)
            if not op.endswith("Constant") and len(graph_lines) < 85:
                graph_lines.append("  " + core[:140])
            if _M1_CONV_RE.search(op):
                _add_hazard("M1", 3, op, f"rep conversion / holey / uint32 seam ({rest.strip()[:70]})")
            if _M3_GUARD_MEM_RE.search(op):
                _add_hazard("M3", 2, op, f"guard/memory/call surface ({rest.strip()[:70]})")
            if _M5_RISCV_OPS_RE.search(op):
                _add_hazard("M5", 1, op, "RV64 hand-written maglev-ir-riscv op")
        if "Phi" in core and (_PHI_LINE_RE.match(core) or (m and m.group(1) == "Phi")):
            phi_count += 1
            if any(tok in core for tok in ("|w32]", "|u32]", "|f64]", "|h]")):
                untagged_phis.append(core[:120])
                _add_hazard("M4", 3, f"Phi#{phi_count}", f"untagged Phi ({core[:80]})")
    if spills >= 4 or gap_moves >= 4:
        _add_hazard("M2", 3, "RegAllocPressure", f"spills={spills}, gap_moves={gap_moves}, regs={len(regs_seen)}")
    by_rule: dict[str, int] = {}
    for h in hazards:
        by_rule[h["rule"]] = by_rule.get(h["rule"], 0) + 1
    score = sum(h["w"] for h in hazards)
    notes: list[str] = []
    if "h" in reps_seen or any("Holey" in n for n in interesting_nodes):
        notes.append("HoleyFloat64 representation active (prime Maglev NaN-hole sentinel confusion surface!)")
    if untagged_phis:
        notes.append(f"{len(untagged_phis)} untagged Phi(s) active (Maglev phi representation selector seam!)")
    if spills >= 4 or gap_moves >= 4:
        notes.append(f"High RV64 register pressure: spills={spills}, gap_moves={gap_moves}, live_regs={len(regs_seen)}")
    if any(k in n for n in interesting_nodes for k in ("Call", "GetNamedGeneric", "ToNumber")) and any(
        k in n for n in interesting_nodes for k in ("CheckMaps", "LoadFixed", "LoadTypedArray", "StoreFixed")
    ):
        notes.append("Side-effect / generic call coexists with map/element access (re-entrancy seam!)")
    if any("Float16" in n or "DataView" in n for n in interesting_nodes):
        notes.append("Float16 / DataView inlined access active (young V8 16.0 RV64 codegen surface!)")
    if any(k in n for n in interesting_nodes for k in ("CodePoint", "CharCode", "StringAt")):
        notes.append("String code-point/char-code node active (RV64 slice/surrogate/index seam!)")
    if eager_deopts == 0 and interesting_nodes:
        notes.append("ZERO eager deopt points in Maglev graph (all checks folded or unchecked path)")
    return {
        "compiled": True,
        "function": "f",
        "blocks": blocks,
        "nodes": all_nodes,
        "interesting_nodes": interesting_nodes,
        "phi_count": phi_count,
        "untagged_phis": untagged_phis,
        "spills": spills,
        "gap_moves": gap_moves,
        "eager_deopts": eager_deopts,
        "lazy_deopts": lazy_deopts,
        "reps_seen": sorted(reps_seen),
        "regs_seen": sorted(regs_seen),
        "hazards": hazards,
        "by_rule": by_rule,
        "score": score,
        "graph_lines": graph_lines,
        "notes": notes,
    }
def evaluate_target_reach(rec: dict, deopt_lines: list[str], reach_spec: dict) -> dict:
    spec_nodes = list(dict.fromkeys(reach_spec["nodes"]))
    spec_preds = list(dict.fromkeys(reach_spec["predicates"]))
    has_spec = bool(spec_nodes or spec_preds)
    if not rec["compiled"]:
        return {
            "has_spec": has_spec,
            "reached": False,
            "matched_nodes": [],
            "missing_nodes": spec_nodes,
            "matched_preds": [],
            "missing_preds": spec_preds,
            "reach_ratio": 0.0,
            "deopt_blocked": False,
            "summary": "NOT_COMPILED (f was not compiled by Maglev)",
        }
    actual_nodes = list(rec["nodes"])
    matched_nodes: list[str] = []
    missing_nodes: list[str] = []
    for sn in spec_nodes:
        if any(sn == an or sn in an for an in actual_nodes):
            matched_nodes.append(sn)
        else:
            missing_nodes.append(sn)
    pred_eval = {
        "needs_phi": rec["phi_count"] > 0,
        "needs_untagged_phi": len(rec["untagged_phis"]) > 0,
        "needs_holey": "h" in rec["reps_seen"] or any("Holey" in n for n in actual_nodes),
        "needs_loop": "JumpLoop" in actual_nodes or rec["blocks"] >= 3,
        "needs_spills": rec["spills"] >= 4 or rec["gap_moves"] >= 4,
        "needs_merge": rec["blocks"] >= 3,
        "needs_lazy_deopt": rec["lazy_deopts"] > 0,
    }
    matched_preds: list[str] = []
    missing_preds: list[str] = []
    for sp in spec_preds:
        if pred_eval[sp]:
            matched_preds.append(sp)
        else:
            missing_preds.append(sp)
    if spec_nodes and spec_preds:
        reached = bool(matched_nodes) and bool(matched_preds)
        reach_ratio = ((1 if matched_nodes else 0) + len(matched_preds)) / (1 + len(spec_preds))
    elif spec_nodes:
        reached = bool(matched_nodes)
        reach_ratio = 1.0 if matched_nodes else 0.0
    elif spec_preds:
        reached = len(missing_preds) == 0
        reach_ratio = len(matched_preds) / len(spec_preds)
    else:
        reached = True
        reach_ratio = 1.0
    deopt_blocked = bool(reached and deopt_lines and len(deopt_lines) >= 2)
    bits: list[str] = []
    if reached:
        if matched_nodes:
            bits.append("matched_nodes=" + ",".join(matched_nodes[:4]))
        if matched_preds:
            bits.append("matched_preds=" + ",".join(matched_preds[:4]))
        if missing_preds:
            bits.append("missing_preds=" + ",".join(missing_preds[:3]))
        if deopt_blocked:
            bits.append(f"WARN: {len(deopt_lines)} runtime deopt(s) may bail before boundary")
        summary = "REACHED (" + ("; ".join(bits) if bits else "ok") + ")"
    else:
        if missing_nodes:
            bits.append("missing_nodes=" + ",".join(missing_nodes[:4]))
        if missing_preds:
            bits.append("missing_preds=" + ",".join(missing_preds[:4]))
        if matched_nodes:
            bits.append("matched_nodes=" + ",".join(matched_nodes[:3]))
        if matched_preds:
            bits.append("matched_preds=" + ",".join(matched_preds[:3]))
        summary = "NOT_REACHED (" + ("; ".join(bits) if bits else "no target signal") + ")"
    return {
        "has_spec": has_spec,
        "reached": reached,
        "matched_nodes": matched_nodes,
        "missing_nodes": missing_nodes,
        "matched_preds": matched_preds,
        "missing_preds": missing_preds,
        "reach_ratio": round(reach_ratio, 3),
        "deopt_blocked": deopt_blocked,
        "summary": summary,
    }
def maglev_quality_score(rec: dict, deopt_events: int, reach: dict) -> int:
    if not rec["compiled"]:
        return 0
    q = rec["score"]
    q += 2 * len(rec["untagged_phis"])
    if rec["spills"] >= 6:
        q += 3
    if "h" in rec["reps_seen"]:
        q += 4
    if deopt_events > 0:
        q -= min(5, deopt_events * 2)
    q = max(0, q)
    if reach["has_spec"]:
        if reach["reached"]:
            q = q + 25 + min(15, 5 * max(0, len(reach["matched_nodes"]) - 1))
        else:
            q = min(q, 12) + int(10 * reach["reach_ratio"])
    return max(0, q)
def diff_maglev(prev: dict | None, cur: dict) -> str:
    if not prev:
        return "(initial round — no previous Maglev graph)"
    p_ops = set(prev["interesting_nodes"])
    c_ops = set(cur["interesting_nodes"])
    new_ops = sorted(c_ops - p_ops)
    gone_ops = sorted(p_ops - c_ops)
    bits = [
        f"score: {prev['score']} -> {cur['score']} ({cur['score'] - prev['score']:+d})",
        f"spills: {prev['spills']} -> {cur['spills']}",
        f"untagged_phis: {len(prev['untagged_phis'])} -> {len(cur['untagged_phis'])}",
        f"eager_deopts: {prev['eager_deopts']} -> {cur['eager_deopts']}",
    ]
    if new_ops:
        bits.append("NEW_nodes=" + ",".join(new_ops[:10]))
    if gone_ops:
        bits.append("GONE_nodes=" + ",".join(gone_ops[:10]))
    if not new_ops and not gone_ops and prev["score"] == cur["score"]:
        bits.append("WARNING: Maglev IR barely moved — try a stronger structural mutation!")
    return " | ".join(bits)
def format_maglev_brief(rec: dict) -> str:
    if not rec["compiled"]:
        return "### Maglev Graph Summary\n- NOT COMPILED by Maglev! Check warmup / %PrepareFunctionForOptimization / %OptimizeFunctionOnNextCall."
    sections: list[str] = []
    summary = (
        f"### Maglev RISC-V64 Graph Summary (fn={rec['function']})\n"
        f"- Score: {rec['score']} by_rule={rec['by_rule']} | blocks={rec['blocks']} | "
        f"spills={rec['spills']} gap_moves={rec['gap_moves']} regs={len(rec['regs_seen'])}\n"
        f"- Deopt points in IR: eager={rec['eager_deopts']} lazy={rec['lazy_deopts']} | "
        f"reps={rec['reps_seen']} | untagged_phis={len(rec['untagged_phis'])}\n"
        f"- Active Maglev IR nodes ({len(rec['interesting_nodes'])}): "
        + (", ".join(rec["interesting_nodes"][:26]) or "(none)")
        + ("\n- Mechanical seam notes:\n  * " + "\n  * ".join(rec["notes"]) if rec["notes"] else "")
    )
    sections.append(summary[:1200])
    if rec["hazards"]:
        h_lines = [f"  {h['rule']}(w{h['w']}) {h['op']}: {h['detail']}" for h in rec["hazards"][:14]]
        sections.append("### 1. Maglev Hazards (M1 conv/holey / M2 regalloc / M3 guard+mem / M4 untagged Phi / M5 RV64 op)\n" + "\n".join(h_lines))
    if rec["graph_lines"]:
        body = "\n".join(rec["graph_lines"])
        if len(body) > 4200:
            body = body[:4170] + "\n  ... (graph truncated)"
        sections.append("### 2. Maglev Post-RegAlloc Graph (physical RV64 regs, reps, stack spills, deopts)\n```text\n" + body + "\n```")
    out = "\n\n".join(sections)
    return out[:7200] + ("\n... (truncated)" if len(out) > 7200 else "")

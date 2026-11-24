import re
from pathlib import Path
from hatcom import v8_turbo_types as _tt
_FE_KEY_PHASES = (
    "V8.TFTyper",
    "V8.TFLoadElimination",
    "V8.TFEscapeAnalysis",
    "V8.TFSimplifiedLowering",
    "V8.TFEarlyOptimization",
)
_SEAM_OP_RE = re.compile(
    r"(?:Check|Speculative|Change|Truncate|Phi|LoadElement|StoreElement|"
    r"LoadTypedElement|LoadDataViewElement|ConvertTaggedHole|TransitionElementsKind|"
    r"Uint32|Int32|Float64|Word32|Word64|BigInt|Bounds|Deoptimize|OverflowChecked|"
    r"Bitcast|Decompress|Compress|Comparison|Shift|WordBinop|FloatBinop|Select)",
    re.I,
)
_TS_GUARD_RE = re.compile(r"(?:DeoptimizeIf|TrapIf|Check|Bounds)", re.I)
_RV_32_OPS_RE = re.compile(
    r"Riscv(?:Add32|Sub32|Mul32|Div32|DivU32|Mod32|ModU32|Shl32|Shr32|Sar32|"
    r"Ror32|Cmp32|SignExtendWord|ZeroExtendWord|Truncate|Cvt)"
)
_NOISE_REF_PREFIXES = (
    "TypedStateValues", "StateValues", "FrameState", "Checkpoint",
    "Start", "End", "Dead", "JSStackCheck", "HeapConstant",
    "ExternalConstant", "RelocatableConstant",
)
def _compact_op(op: str, max_len: int) -> str:
    s = re.sub(r"\[[^\]]{24,}\]", "[...]", op)
    if len(s) > max_len:
        s = s[:max_len - 3] + "..."
    return s
def _is_noise_ref(op: str) -> bool:
    return any(op.startswith(p) for p in _NOISE_REF_PREFIXES)
def _node_label(n: dict) -> str:
    s = n.get("label") or n["title"]
    return s.split(":", 1)[1].strip() if ":" in s[:8] else s
def _index_graph_phase(data: dict) -> tuple[dict[str, dict], dict[str, list[tuple[str, str]]], dict[str, list[tuple[str, str]]]]:
    nodes = {str(n["id"]): n for n in data["nodes"]}
    inputs: dict[str, list[tuple[str, str]]] = {}
    uses: dict[str, list[tuple[str, str]]] = {}
    for e in data["edges"]:
        src, dst = str(e["source"]), str(e["target"])
        etype = str(e.get("type", "val"))[:3]
        inputs.setdefault(dst, []).append((src, etype))
        uses.setdefault(src, []).append((dst, etype))
    return nodes, inputs, uses
def _extract_frontend_causal(obj: dict, hazard_ids: set[str]) -> list[str]:
    phases = obj["phases"]
    phase_map: dict[str, dict] = {}
    for ph in phases:
        data = ph.get("data")
        if isinstance(data, dict) and ph["name"] in _FE_KEY_PHASES and "nodes" in data:
            phase_map[ph["name"]] = data
    picked_phases = [p for p in ("V8.TFSimplifiedLowering", "V8.TFTyper", "V8.TFEarlyOptimization")
                     if p in phase_map]
    if not picked_phases:
        picked_phases = list(phase_map.keys())[:2]
    lines: list[str] = []
    seen_sig: set[tuple[str, str]] = set()
    op_counts: dict[str, int] = {}
    for pname in picked_phases:
        nodes, inputs, uses = _index_graph_phase(phase_map[pname])
        short_ph = pname.replace("V8.TF", "")
        def _fmt_ref(nid: str) -> str:
            nd = nodes[nid]
            op = _node_label(nd)
            if _is_noise_ref(op):
                return ""
            ty = _tt.node_type(nd)
            return f"#{nid}:{_compact_op(op, 28)}" + (f"[{ty}]" if ty and len(ty) <= 28 else "")
        cand_ids = []
        for nid, nd in nodes.items():
            op = _node_label(nd)
            if any(op.startswith(noise) for noise in _tt._NOISE_OPS) or _is_noise_ref(op):
                continue
            if nid in hazard_ids or _SEAM_OP_RE.search(op):
                base_op = op.split("[")[0].strip()
                if nid in hazard_ids:
                    prio = 0
                elif any(k in base_op for k in ("Check", "Speculative", "Change", "Truncate", "ConvertTaggedHole", "LoadTyped", "TransitionElements")):
                    prio = 1
                elif base_op in ("StoreElement", "Phi"):
                    prio = 3
                else:
                    prio = 2
                num = int(nid)
                cand_ids.append((prio, num, nid))
        cand_ids.sort()
        for _, _, nid in cand_ids:
            if len(lines) >= 20:
                break
            nd = nodes[nid]
            op = _node_label(nd)
            base_op = op.split("[")[0].strip()
            ty = _tt.node_type(nd)
            rep_key = f"{base_op}:{ty}"
            if base_op in ("StoreElement", "Phi") and op_counts.get(base_op, 0) >= 2:
                continue
            if op_counts.get(rep_key, 0) >= 2:
                continue
            sig = (short_ph, f"{nid}:{base_op}:{ty}")
            if sig in seen_sig:
                continue
            seen_sig.add(sig)
            op_counts[base_op] = op_counts.get(base_op, 0) + 1
            op_counts[rep_key] = op_counts.get(rep_key, 0) + 1
            val_in = [r for r in (_fmt_ref(s) for s, et in inputs.get(nid, []) if et != "eff") if r][:3]
            val_use = [r for r in (_fmt_ref(d) for d, et in uses.get(nid, []) if et != "eff") if r][:3]
            line = f"[{short_ph}] #{nid} {_compact_op(op, 36)}" + (f" [{ty}]" if ty else "")
            if val_in:
                line += " <- (" + ", ".join(val_in) + ")"
            if val_use:
                line += " -> (" + ", ".join(val_use) + ")"
            lines.append(line)
    return lines
def _extract_turboshaft(obj: dict) -> dict:
    ts_records: list[dict] = []
    current_ts: dict | None = None
    for ph in obj["phases"]:
        name = ph["name"]
        data = ph.get("data")
        if name.startswith("V8.TFTurboshaft") and isinstance(data, dict) and "nodes" in data:
            current_ts = {"name": name, "data": data, "reps": {}, "types": {}}
            ts_records.append(current_ts)
        elif current_ts is not None and isinstance(data, list):
            target = ph["data_target"]
            if target and target != current_ts["name"]:
                dest = next((r for r in reversed(ts_records) if r["name"] == target), current_ts)
            else:
                dest = current_ts
            if name == "Representations":
                for item in data:
                    dest["reps"][str(item["key"])] = str(item["value"])
            elif name == "Types":
                for item in data:
                    dest["types"][str(item["key"])] = str(item["value"])
    if not ts_records:
        return {"guard_counts": [], "final_ops": [], "notes": []}
    guard_counts: list[tuple[str, int]] = []
    for rec in ts_records:
        nodes, _, _ = _index_graph_phase(rec["data"])
        g_cnt = sum(1 for n in nodes.values() if _TS_GUARD_RE.search(_node_label(n)))
        guard_counts.append((rec["name"].replace("V8.TFTurboshaft", "TS."), g_cnt))
    final = ts_records[-1]
    nodes, inputs, _uses = _index_graph_phase(final["data"])
    reps = final["reps"]
    types = final["types"]
    final_ops: list[str] = []
    rep_transitions = 0
    for nid, nd in nodes.items():
        if len(final_ops) >= 36:
            break
        op = _node_label(nd)
        if not _SEAM_OP_RE.search(op):
            continue
        rep = reps.get(nid, "")
        ty = types.get(nid, "")
        in_refs = []
        in_reps = set()
        for src, _et in inputs.get(nid, [])[:4]:
            s_op = _node_label(nodes[src])
            s_rep = reps.get(src, "")
            if s_rep:
                in_reps.add(s_rep)
            in_refs.append(f"#{src}:{s_op}{s_rep}")
        if rep and in_reps and any(r != rep for r in in_reps):
            rep_transitions += 1
        blk = nd.get("block_id", "")
        blk_tag = f"B{blk} " if blk != "" else ""
        ty_tag = f" type={ty}" if ty else ""
        line = f"{blk_tag}#{nid} {op} {rep}{ty_tag}"
        if in_refs:
            line += " <- (" + ", ".join(in_refs) + ")"
        final_ops.append(line.strip())
    notes: list[str] = []
    if len(guard_counts) >= 2:
        first_g, last_g = guard_counts[0][1], guard_counts[-1][1]
        if first_g > last_g:
            notes.append(f"Turboshaft guards dropped: {guard_counts[0][0]}={first_g} -> {guard_counts[-1][0]}={last_g}")
    if any("DecompressionOptimization" in r["name"] for r in ts_records):
        notes.append("Turboshaft DecompressionOptimization ran (pointer decompression seam active)")
    if rep_transitions:
        notes.append(f"Turboshaft final graph has {rep_transitions} cross-representation seam ops before RISCV ISel")
    return {"guard_counts": guard_counts, "final_phase": final["name"], "final_ops": final_ops, "notes": notes}
def _fmt_operand(op: dict) -> str:
    text = op["text"].strip()
    tip = (op.get("tooltip") or "").strip()
    if op["type"] == "constant" and tip:
        short_tip = tip.split("<")[0].strip() if "<" in tip else tip
        if len(short_tip) > 28:
            short_tip = short_tip[:25] + "..."
        return f"{text}={short_tip}"
    return text
def _extract_riscv_backend(obj: dict) -> dict:
    seq_by_name = {ph["name"]: ph for ph in obj["phases"] if ph["type"] == "sequence"}
    chosen_name = ""
    chosen_ph = None
    for cand in ("after register allocation", "after instruction selection", "before register allocation"):
        if cand in seq_by_name:
            chosen_name = cand
            chosen_ph = seq_by_name[cand]
            break
    if chosen_ph is None:
        return {
            "phase": "",
            "lines": [],
            "riscv_opcodes": [],
            "deopt_count": 0,
            "spill_count": 0,
            "notes": ["no RISC-V sequence phase found in turbo JSON"],
        }
    blocks = chosen_ph["blocks"]
    lines: list[str] = []
    riscv_opcodes: list[str] = []
    seen_ops: set[str] = set()
    deopt_count = 0
    spill_count = 0
    has_32bit = False
    has_ext = False
    for blk in blocks:
        bid = blk["id"]
        succs = blk["successors"]
        tags = []
        if blk.get("deferred"):
            tags.append("deferred")
        if blk.get("loop_header"):
            tags.append(f"loop={blk.get('loop_header')}")
        tag_s = (" " + ",".join(tags)) if tags else ""
        succ_s = f" -> {[f'B{s}' for s in succs]}" if succs else ""
        blk_inst_lines: list[str] = []
        for ins in blk["instructions"]:
            opcode = ins["opcode"]
            flags = ins["flags"].strip()
            outs = [_fmt_operand(o) for o in ins["outputs"]]
            ins_ops = [_fmt_operand(i) for i in ins["inputs"]]
            for o in outs + ins_ops:
                if "[sp" in o or "stack:" in o or "fp-" in o:
                    spill_count += 1
            if opcode.startswith("Riscv"):
                if opcode not in seen_ops:
                    seen_ops.add(opcode)
                    riscv_opcodes.append(opcode)
                if _RV_32_OPS_RE.search(opcode):
                    has_32bit = True
                if "Extend" in opcode:
                    has_ext = True
            if "Deoptimize" in opcode or "deopt" in flags.lower():
                deopt_count += 1
            if opcode == "ArchNop" and not flags:
                continue
            iid = ins["id"]
            flag_s = f" [{flags}]" if flags else ""
            out_s = (" out=" + ",".join(outs)) if outs else ""
            in_s = (" in=" + ",".join(ins_ops[:6])) if ins_ops else ""
            blk_inst_lines.append(f"  i{iid}: {opcode}{flag_s}{out_s}{in_s}")
        if blk_inst_lines:
            if len(lines) + 1 >= 65:
                lines.append("  ... (remaining blocks truncated)")
                break
            lines.append(f"B{bid}{tag_s}{succ_s}:")
            for ln in blk_inst_lines:
                if len(lines) >= 65:
                    lines.append("  ... (truncated)")
                    break
                lines.append(ln)
    notes: list[str] = []
    if has_32bit and not has_ext:
        notes.append("RV64 32-bit ops present WITHOUT explicit RiscvSignExtendWord/RiscvZeroExtendWord (check dirty high-32-bit assumptions!)")
    if deopt_count == 0 and riscv_opcodes:
        notes.append("ZERO ArchDeoptimize instructions in optimized RISC-V code (all speculative checks eliminated or pure machine path)")
    if spill_count > 0:
        notes.append(f"Register allocation shows {spill_count} stack/spill operand ref(s) (safepoint/tagged-spill surface)")
    return {
        "phase": chosen_name,
        "lines": lines,
        "riscv_opcodes": riscv_opcodes,
        "deopt_count": deopt_count,
        "spill_count": spill_count,
        "notes": notes,
    }
def extract_seam(json_paths: list[str] | tuple[str, ...]) -> dict:
    paths = [Path(p) for p in json_paths]
    if not paths:
        return {
            "primary_json": "",
            "function": "",
            "frontend": {"score": 0, "by_rule": {}, "hazards": [], "chains": [], "causal": []},
            "turboshaft": {"guard_counts": [], "final_ops": [], "notes": []},
            "backend": {"phase": "", "lines": [], "riscv_opcodes": [], "deopt_count": 0, "spill_count": 0, "notes": []},
            "seam_notes": ["no turbo-*.json produced (function may not have been TurboFan-compiled)"],
        }
    def _rank_path(p: Path) -> tuple[int, int]:
        name = p.name.lower()
        exact = 0 if ("turbo-f-" in name or name.endswith("-f-0.json")) else 1
        return (exact, -p.stat().st_size)
    paths.sort(key=_rank_path)
    primary = paths[0]
    g3 = _tt.analyze_jsons([str(p) for p in paths])
    primary_obj = _tt.load_json(str(primary))
    hazard_ids = {str(h["id"]) for h in g3["hazards"]}
    causal = _extract_frontend_causal(primary_obj, hazard_ids)
    ts = _extract_turboshaft(primary_obj)
    be = _extract_riscv_backend(primary_obj)
    seam_notes: list[str] = []
    if g3["by_rule"].get("H1"):
        seam_notes.append(f"Frontend H1 check-elision fired {g3['by_rule']['H1']}x (Check*/Speculative* removed)")
    if g3["by_rule"].get("H4"):
        seam_notes.append(f"Frontend H4 unsigned-pivot fired {g3['by_rule']['H4']}x (RV64 sign/zero-ext amplifier)")
    seam_notes.extend(ts["notes"])
    seam_notes.extend(be["notes"])
    return {
        "primary_json": primary.name,
        "function": "f",
        "frontend": {
            "score": g3["score"],
            "by_rule": g3["by_rule"],
            "hazards": g3["hazards"],
            "chains": g3["chain_text"][:45],
            "causal": causal,
        },
        "turboshaft": ts,
        "backend": be,
        "seam_notes": seam_notes,
    }
def diff_seams(prev: dict | None, cur: dict) -> str:
    if not prev:
        return "(initial round — no previous trace)"
    p_fe, c_fe = prev["frontend"], cur["frontend"]
    p_be, c_be = prev["backend"], cur["backend"]
    p_ops = set(p_be["riscv_opcodes"])
    c_ops = set(c_be["riscv_opcodes"])
    new_ops = sorted(c_ops - p_ops)
    gone_ops = sorted(p_ops - c_ops)
    p_score, c_score = p_fe["score"], c_fe["score"]
    p_deopt, c_deopt = p_be["deopt_count"], c_be["deopt_count"]
    p_h1 = p_fe["by_rule"].get("H1", 0)
    c_h1 = c_fe["by_rule"].get("H1", 0)
    bits = [
        f"pressure: {p_score} -> {c_score} ({c_score - p_score:+d})",
        f"H1_check_elisions: {p_h1} -> {c_h1}",
        f"RISCV_deopt_insts: {p_deopt} -> {c_deopt}",
    ]
    if new_ops:
        bits.append("NEW_Riscv_ops=" + ",".join(new_ops[:10]))
    if gone_ops:
        bits.append("GONE_Riscv_ops=" + ",".join(gone_ops[:10]))
    if not new_ops and not gone_ops and p_score == c_score and p_deopt == c_deopt:
        bits.append("WARNING: IR & RISC-V opcodes barely changed — try a stronger structural mutation!")
    return " | ".join(bits)
def seam_quality_score(seam: dict, deopt_events: int) -> int:
    fe = seam["frontend"]
    score = fe["score"] + 2 * fe["by_rule"].get("H1", 0)
    if any("WITHOUT explicit RiscvSignExtendWord" in n for n in seam["seam_notes"]):
        score += 4
    if deopt_events > 0:
        score -= min(4, deopt_events * 2)
    if not seam["backend"]["riscv_opcodes"]:
        score = max(0, score - 5)
    return max(0, score)
def _cap_section(text: str, budget: int) -> str:
    if len(text) <= budget:
        return text
    return text[:budget - 26].rstrip() + "\n... (section truncated)"
def format_seam_brief(seam: dict) -> str:
    fe = seam["frontend"]
    ts = seam["turboshaft"]
    be = seam["backend"]
    sections: list[str] = []
    summary = (
        f"### Seam Summary ({seam['primary_json']}, fn={seam['function']})\n"
        f"- Frontend pressure: score={fe['score']} by_rule={fe['by_rule']}\n"
        f"- Emitted RISC-V opcodes ({len(be['riscv_opcodes'])}): "
        + (", ".join(be["riscv_opcodes"][:24]) or "(none)") + "\n"
        f"- Backend phase: {be['phase'] or '(missing)'} | deopt_insts={be['deopt_count']} | spills={be['spill_count']}\n"
        + ("- Mechanical seam notes:\n  * " + "\n  * ".join(seam["seam_notes"]) if seam["seam_notes"] else "")
    )
    sections.append(_cap_section(summary, 1100))
    if fe["hazards"]:
        h_lines = [
            f"  {h['rule']}(w{h['w']}) {_compact_op(h['op'], 44)} @ {str(h['phase']).replace('V8.TF', '')}: {_compact_op(str(h['detail']), 90)}"
            for h in fe["hazards"][:12]
        ]
        sections.append(_cap_section(
            "### 1. Frontend Hazards (H1 check-elision / H2 seams / H3 conv / H4 unsigned)\n" + "\n".join(h_lines),
            1300,
        ))
    if fe["causal"]:
        sections.append(_cap_section(
            "### 2. Frontend Causal Subgraph (inputs -> node[Type] -> uses)\n" + "\n".join(fe["causal"][:18]),
            1800,
        ))
    elif fe["chains"]:
        sections.append(_cap_section(
            "### 2. Frontend Type Chains\n" + "\n".join(fe["chains"][:20]),
            1500,
        ))
    if ts.get("final_ops"):
        g_str = " -> ".join(f"{n}:{c}" for n, c in ts["guard_counts"])
        sections.append(_cap_section(
            f"### 3. Turboshaft Mid-End Seam ({ts['final_phase']}, guards: {g_str})\n"
            + "\n".join(ts["final_ops"][:24]),
            1700,
        ))
    if be.get("lines"):
        be_body = _cap_section("\n".join(be["lines"][:55]), 2200)
        sections.append(f"### 4. Backend RISC-V64 Instructions ({be['phase']})\n```text\n{be_body}\n```")
    out = "\n\n".join(sections)
    if len(out) > 8200:
        out = out[:8200] + "\n... (seam dossier truncated)"
    return out

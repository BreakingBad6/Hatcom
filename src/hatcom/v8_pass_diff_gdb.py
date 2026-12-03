import json
import re
from pathlib import Path
from hatcom import v8_maglev_extractor as mext
from hatcom import v8_seam_extractor as sext
from hatcom import v8_turbo_types as ttypes
_SAFETY_CHECK_FAMILIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CheckTypedArrayBounds", re.compile(r"\bCheckTypedArrayBounds\b|\bCheckTypedArrayNotDetached\b|\bTypedArrayBoundsCheck\b", re.I)),
    ("CheckJSDataViewBounds", re.compile(r"\bCheckJSDataViewBounds\b|\bDataViewBounds\b", re.I)),
    ("CheckBounds", re.compile(r"\b(?:Checked)?(?:Uint32|Uint64|Int32|Int64)?BoundsCheck\b|\bChecked(?:Uint64|Uint32|Int32|Int64)Bounds\b|\bCheckBounds\b", re.I)),
    ("CheckMaps", re.compile(r"\bCheckMaps(?:WithMigration)?\b|\bCompareMaps\b", re.I)),
    ("CheckSmi", re.compile(r"\bCheckSmi\b|\bObjectIsSmi\b", re.I)),
    ("CheckNumber", re.compile(r"\bCheckNumber(?:OrOddball)?\b", re.I)),
    ("CheckNotHole", re.compile(r"\bCheckNotHole\b|\bCheckFloat64Hole\b|\bCheckNotTaggedHole\b|\bConvertHole\b", re.I)),
    ("CheckValue", re.compile(r"\bCheckValue(?:Equals)?\b|\bCheckDynamicValue\b", re.I)),
    ("CheckIf", re.compile(r"\bCheckIf\b", re.I)),
    ("CheckClosure", re.compile(r"\bCheckClosure\b", re.I)),
    ("CheckHeapObject", re.compile(r"\bCheckHeapObject\b|\bCheckString\b", re.I)),
    ("DeoptimizeIf", re.compile(r"\bDeoptimize(?:If|Unless)\b|\bTrapIf\b", re.I)),
    ("SpeculativeGuard", re.compile(r"\bSpeculative[A-Z][A-Za-z0-9_]*", re.I)),
)
_ALLOC_RE = re.compile(r"\b(?:Allocate|InlinedAllocation|FastNewObject|VirtualObject)\b")
_LOAD_RE = re.compile(r"\b(?:LoadElement|LoadTypedElement|LoadDataViewElement|LoadFixed|LoadField|LoadNamed|Load)\b")
_MEM_CONSUMER_RE = re.compile(
    r"\b(?:LoadElement|StoreElement|LoadTypedElement|StoreTypedElement|LoadDataViewElement|"
    r"StoreDataViewElement|LoadFixed(?:Double)?Array|StoreFixed(?:Double)?Array|LoadField|StoreField|"
    r"LoadNamed|StoreNamed|LoadElement|Load|Store)\b"
)
_REENTRANT_OP_RE = re.compile(
    r"\b(?:Call|CallKnownJSFunction|ToNumber|ToObject|ToString|GetNamed|SetNamed|"
    r"GetKeyed|SetKeyed|Runtime|TransitionElementsKind|CheckMaps|Speculative)\b"
)
_RANGE_RE = re.compile(r"Range\(([^)]+)\)")
_MAGLEV_PASS_HDR_RE = re.compile(
    r"^(?:(?:Graph\s+after|After)\s+(.+?)|-{3,}\s*(.+?)\s*-{3,}|Graph)\s*$",
    re.I,
)
_TS_RENUMBER_HINT_RE = re.compile(r"(?:Turboshaft|Turbolev)", re.I)
_LOWERING_TO_PHASES_RE = re.compile(
    r"(?:MachineLowering|MemoryOptimization|DecompressionOptimization|InstructionSelection|"
    r"SelectInstructions|Schedule|RegisterAllocation|StructuralOptimization|CodeGenerator|"
    r"StoreStoreElimination|CSADebug|DebugFeature)",
    re.I,
)
_ALLOC_ELISION_PHASES_RE = re.compile(
    r"(?:EscapeAnalysis|LateEscapeAnalysis|LoadElimination|LateLoadElimination|"
    r"DeadCodeElimination|RedundancyElimination|Optimize|Post\s*optimizer|Maglev)",
    re.I,
)
_LOWERED_GUARD_OP_RE = re.compile(r"(?:Checked|Check|Deoptimize|Trap|Overflow|Bounds)", re.I)
def classify_safety_check(op_label: str) -> str:
    for family, rx in _SAFETY_CHECK_FAMILIES:
        if rx.search(op_label):
            return family
    return ""
def _short_phase(name: str) -> str:
    s = str(name or "").strip()
    if s.startswith("V8.TFTurboshaft"):
        return "TS." + s[len("V8.TFTurboshaft"):]
    if s.startswith("V8.TF"):
        return s[len("V8.TF"):]
    return s
def _collect_phase_records(obj: dict) -> list[dict]:
    phases = obj.get("phases") or []
    records: list[dict] = []
    cur_ts: dict | None = None
    for ph in phases:
        if not isinstance(ph, dict):
            continue
        name = str(ph.get("name") or ph.get("phaseName") or ph.get("title") or "")
        data = ph.get("data")
        if isinstance(data, dict) and "nodes" in data:
            nodes_by_id, inputs, uses = sext._index_graph_phase(data)
            if not nodes_by_id:
                continue
            rec = {
                "name": name,
                "short": _short_phase(name),
                "nodes": nodes_by_id,
                "inputs": inputs,
                "uses": uses,
                "reps": {},
                "types": {},
            }
            records.append(rec)
            cur_ts = rec if _TS_RENUMBER_HINT_RE.search(name) else None
        elif cur_ts is not None and isinstance(data, list):
            target = str(ph.get("data_target") or "")
            dest = cur_ts
            if target and target != cur_ts["name"]:
                matched = next((r for r in reversed(records) if r["name"] == target), None)
                if matched is not None:
                    dest = matched
            if name == "Representations":
                for item in data:
                    if isinstance(item, dict) and "key" in item:
                        dest["reps"][str(item["key"])] = str(item.get("value", ""))
            elif name == "Types":
                for item in data:
                    if isinstance(item, dict) and "key" in item:
                        dest["types"][str(item["key"])] = str(item.get("value", ""))
    return records
def _node_meta_type(rec: dict, nid: str, nd: dict) -> str:
    return rec["types"].get(nid) or ttypes.node_type(nd)
def _node_rep(rec: dict, nid: str) -> str:
    return rec["reps"].get(nid, "")
def _fmt_node_with_inputs(rec: dict, nid: str) -> str:
    nd = rec["nodes"].get(nid)
    if not nd:
        return f"#{nid}"
    op = sext._compact_op(sext._node_label(nd), 36)
    ty = _node_meta_type(rec, nid, nd)
    rep = _node_rep(rec, nid)
    in_parts: list[str] = []
    for src, et in rec["inputs"].get(nid, [])[:3]:
        if et == "eff":
            continue
        snd = rec["nodes"].get(src)
        sop = sext._compact_op(sext._node_label(snd), 24) if snd else "?"
        sty = _node_meta_type(rec, src, snd) if snd else ""
        tag = f"[{sty}]" if sty and len(sty) <= 24 else ""
        in_parts.append(f"#{src}:{sop}{tag}")
    meta = " ".join(x for x in (rep, f"[{ty}]" if ty and len(ty) <= 28 else "") if x)
    line = f"#{nid} {op}" + (f" {meta}" if meta else "")
    if in_parts:
        line += " <- (" + ", ".join(in_parts) + ")"
    return line
def _phase_check_inventory(rec: dict) -> dict[str, list[str]]:
    by_fam: dict[str, list[str]] = {}
    for nid, nd in rec["nodes"].items():
        fam = classify_safety_check(sext._node_label(nd))
        if fam:
            by_fam.setdefault(fam, []).append(nid)
    return by_fam
def _sample_consumers_and_side_effects(rec: dict) -> tuple[list[str], list[str]]:
    mem_ops: list[str] = []
    reentrant_ops: list[str] = []
    seen_mem: set[str] = set()
    seen_re: set[str] = set()
    for nid, nd in rec["nodes"].items():
        op = sext._node_label(nd)
        if _MEM_CONSUMER_RE.search(op) and not classify_safety_check(op):
            fmt = _fmt_node_with_inputs(rec, nid)
            sig = op.split("[", 1)[0].strip()
            if sig not in seen_mem or len(mem_ops) < 8:
                seen_mem.add(sig)
                if len(mem_ops) < 10:
                    mem_ops.append(fmt)
        if _REENTRANT_OP_RE.search(op) and len(reentrant_ops) < 8:
            sig = op.split("[", 1)[0].strip()
            if sig not in seen_re:
                seen_re.add(sig)
                reentrant_ops.append(_fmt_node_with_inputs(rec, nid))
    return mem_ops, reentrant_ops
def analyze_turbo_json(json_path: Path | str) -> dict:
    try:
        obj = ttypes.load_json(str(json_path))
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    records = _collect_phase_records(obj)
    if not records:
        return {"ok": False, "error": "no graph phases in turbo JSON"}
    guard_timeline: list[dict] = []
    eliminated_checks: list[dict] = []
    elided_allocs: list[dict] = []
    seen_elim_keys: set[tuple[str, str, str]] = set()
    seen_alloc_keys: set[tuple[str, str]] = set()
    for idx, rec in enumerate(records):
        inv = _phase_check_inventory(rec)
        guard_timeline.append({
            "phase": rec["short"],
            "guards": sum(len(v) for v in inv.values()),
            "nodes": len(rec["nodes"]),
        })
        if idx == 0:
            continue
        prev = records[idx - 1]
        prev_inv = _phase_check_inventory(prev)
        mem_ops, reentrant_ops = _sample_consumers_and_side_effects(rec)
        so_to_ts = (
            not _TS_RENUMBER_HINT_RE.search(prev["name"])
            and _TS_RENUMBER_HINT_RE.search(rec["name"])
        )
        if not so_to_ts:
            is_lowering_phase = bool(_LOWERING_TO_PHASES_RE.search(rec["short"]))
            is_sl = "simplifiedlowering" in rec["short"].lower()
            if not is_lowering_phase:
                for fam, prev_ids in prev_inv.items():
                    if is_sl and fam == "SpeculativeGuard":
                        continue
                    cur_ids = inv.get(fam, [])
                    cur_id_set = set(cur_ids)
                    if is_sl:
                        eff_prev = [
                            nid for nid in prev_ids
                            if nid in cur_id_set
                            or not (nid in rec["nodes"] and _LOWERED_GUARD_OP_RE.search(sext._node_label(rec["nodes"][nid])))
                        ]
                    else:
                        eff_prev = prev_ids
                    if len(eff_prev) <= len(cur_ids):
                        continue
                    drop_cnt = len(eff_prev) - len(cur_ids)
                    dropped_samples = [
                        _fmt_node_with_inputs(prev, nid)
                        for nid in eff_prev
                        if nid not in cur_id_set
                    ] or [_fmt_node_with_inputs(prev, nid) for nid in eff_prev]
                    key = (prev["short"], rec["short"], fam)
                    if key in seen_elim_keys:
                        continue
                    seen_elim_keys.add(key)
                    eliminated_checks.append({
                        "source": "turbo_json",
                        "family": fam,
                        "from_phase": prev["short"],
                        "to_phase": rec["short"],
                        "prev_count": len(eff_prev),
                        "cur_count": len(cur_ids),
                        "dropped": drop_cnt,
                        "examples": dropped_samples[:4],
                        "surviving_consumers": mem_ops[:5],
                        "reentrant_window": reentrant_ops[:4],
                    })
            check_alloc = bool(_ALLOC_ELISION_PHASES_RE.search(rec["short"])) and not is_lowering_phase
            check_load = not is_lowering_phase
            alloc_load_checks: list[tuple[str, re.Pattern[str]]] = []
            if check_alloc:
                alloc_load_checks.append(("Allocation", _ALLOC_RE))
            if check_load:
                alloc_load_checks.append(("Load", _LOAD_RE))
            for kind, rx in alloc_load_checks:
                p_list = [nid for nid, nd in prev["nodes"].items() if rx.search(sext._node_label(nd)) and not classify_safety_check(sext._node_label(nd))]
                c_list = [nid for nid, nd in rec["nodes"].items() if rx.search(sext._node_label(nd)) and not classify_safety_check(sext._node_label(nd))]
                if len(p_list) > len(c_list):
                    akey = (rec["short"], kind)
                    if akey in seen_alloc_keys:
                        continue
                    seen_alloc_keys.add(akey)
                    c_set = set(c_list)
                    examples = [_fmt_node_with_inputs(prev, nid) for nid in p_list if nid not in c_set][:3]
                    if not examples:
                        examples = [_fmt_node_with_inputs(prev, nid) for nid in p_list[:3]]
                    elided_allocs.append({
                        "kind": kind,
                        "from_phase": prev["short"],
                        "to_phase": rec["short"],
                        "dropped": len(p_list) - len(c_list),
                        "examples": examples,
                        "reentrant_window": reentrant_ops[:4],
                    })
    tt_chains = ttypes.extract_chain(obj)
    tt_hazards = ttypes.detect_hazards(tt_chains)
    narrowed_types: list[dict] = []
    seen_nt: set[tuple[str, str, str]] = set()
    for ch in tt_chains:
        to_t = str(ch.get("to") or "")
        from_t = str(ch.get("from") or "")
        if to_t == "gone" or from_t == to_t:
            continue
        is_narrow = (
            _RANGE_RE.search(to_t)
            or any(k in to_t for k in ("Signed32", "Unsigned32", "Word32", "Word64", "Float64", "HeapNumber", "Smi"))
        )
        if not is_narrow:
            continue
        k = (str(ch.get("phase")), str(ch.get("op")), to_t)
        if k not in seen_nt:
            seen_nt.add(k)
            narrowed_types.append({
                "phase": _short_phase(str(ch.get("phase") or "")),
                "op": str(ch.get("op") or ""),
                "from": from_t,
                "to": to_t,
            })
    ts_records = [r for r in records if _TS_RENUMBER_HINT_RE.search(r["name"]) and (r["reps"] or r["types"])]
    for i in range(1, len(ts_records)):
        prev_r, cur_r = ts_records[i - 1], ts_records[i]
        p_types = sorted({t for t in prev_r["types"].values() if _RANGE_RE.search(t) or "Word" in t})
        c_types = sorted({t for t in cur_r["types"].values() if _RANGE_RE.search(t) or "Word" in t})
        for nt in [t for t in c_types if t not in p_types][:4]:
            k = (cur_r["short"], "TS_Types", nt)
            if k not in seen_nt:
                seen_nt.add(k)
                narrowed_types.append({
                    "phase": cur_r["short"],
                    "op": "TurboshaftType",
                    "from": ",".join(p_types[:2]) or "?",
                    "to": nt,
                })
    final_rec = records[-1]
    active_ops: list[str] = []
    seen_ops: set[str] = set()
    for rec in records:
        for nd in rec["nodes"].values():
            base = sext._node_label(nd).split("[", 1)[0].strip()
            if base and base not in seen_ops:
                seen_ops.add(base)
                active_ops.append(base)
    mem_final, re_final = _sample_consumers_and_side_effects(final_rec)
    return {
        "ok": True,
        "phases_count": len(records),
        "final_phase": final_rec["short"],
        "guard_timeline": guard_timeline,
        "eliminated_checks": eliminated_checks,
        "elided_allocs": elided_allocs,
        "narrowed_types": narrowed_types[:24],
        "hazards": tt_hazards[:12],
        "active_ops": active_ops,
        "final_mem_ops": mem_final[:8],
        "final_reentrant_ops": re_final[:8],
    }
def _isolate_all_target_blocks(trace_text: str, target_func: str = "f") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pat = re.compile(
        rf"Begin compiling method {re.escape(target_func)} using (Maglev|Turbolev)(.*?)Finished compiling method {re.escape(target_func)} using \1",
        re.DOTALL,
    )
    for m in pat.finditer(trace_text or ""):
        out.append((m.group(1), m.group(2)))
    if out:
        return out
    pat_any = re.compile(
        r"Begin compiling method (\S+) using (Maglev|Turbolev)(.*?)Finished compiling method \1 using \2",
        re.DOTALL,
    )
    for m in pat_any.finditer(trace_text or ""):
        out.append((m.group(2), m.group(3)))
    return out
def _parse_maglev_pass_body(pass_name: str, body: str) -> dict:
    checks: dict[str, list[str]] = {}
    allocs: list[str] = []
    mem_ops: list[str] = []
    re_ops: list[str] = []
    all_ops: list[str] = []
    seen_ops: set[str] = set()
    phis: list[str] = []
    for raw in body.splitlines():
        s = mext._ANSI_RE.sub("", raw)
        s = mext._CFG_PREFIX_RE.sub("", s).strip()
        if not s:
            continue
        m_phi = mext._PHI_LINE_RE.match(s)
        if m_phi and len(phis) < 12:
            phis.append(m_phi.group(1)[:110])
        m_nd = mext._NODE_LINE_RE.match(s)
        if not m_nd:
            continue
        op = m_nd.group(1)
        rest = m_nd.group(2).strip()
        if op not in seen_ops:
            seen_ops.add(op)
            all_ops.append(op)
        line_short = f"{op} {rest[:90]}".strip()
        fam = classify_safety_check(op)
        if fam:
            checks.setdefault(fam, []).append(line_short)
        elif _ALLOC_RE.search(op):
            allocs.append(line_short)
        elif _MEM_CONSUMER_RE.search(op):
            mem_ops.append(line_short)
        if _REENTRANT_OP_RE.search(op) and len(re_ops) < 8:
            re_ops.append(line_short)
    return {
        "pass": pass_name,
        "checks": checks,
        "guard_count": sum(len(v) for v in checks.values()),
        "allocs": allocs,
        "mem_ops": mem_ops,
        "reentrant_ops": re_ops,
        "ops": all_ops,
        "phis": phis,
    }
def _extract_maglev(trace_text: str, target_func: str = "f", max_graph_lines: int = 70) -> dict:
    txt = trace_text or ""
    if target_func and target_func != "f":
        txt = re.sub(
            rf"(Begin|Finished) compiling method {re.escape(target_func)} using Maglev",
            r"\1 compiling method f using Maglev",
            txt,
        )
    mg = mext.extract_maglev_graph(txt)
    if len(mg["graph_lines"]) > max_graph_lines:
        mg["graph_lines"] = mg["graph_lines"][:max_graph_lines]
    return mg
def analyze_maglev_multipass(trace_text: str, target_func: str = "f") -> dict:
    blocks = _isolate_all_target_blocks(trace_text, target_func=target_func)
    if not blocks:
        mg = _extract_maglev(trace_text or "", target_func=target_func)
        return {
            "compiled": bool(mg.get("compiled")),
            "passes": [],
            "eliminated_checks": [],
            "elided_allocs": [],
            "active_ops": list(mg.get("nodes") or []),
            "mg": mg,
        }
    compiler_tag, body = blocks[-1]
    pass_chunks: list[tuple[str, list[str]]] = []
    cur_name = f"{compiler_tag}.Initial"
    cur_lines: list[str] = []
    for ln in body.splitlines():
        s = mext._ANSI_RE.sub("", ln).strip()
        hm = _MAGLEV_PASS_HDR_RE.match(s)
        if hm:
            if any(x.strip() for x in cur_lines):
                pass_chunks.append((cur_name, cur_lines))
            hdr = (hm.group(1) or hm.group(2) or "Graph").strip()
            cur_name = f"{compiler_tag}.{hdr[:36]}"
            cur_lines = []
            continue
        cur_lines.append(ln)
    if any(x.strip() for x in cur_lines):
        pass_chunks.append((cur_name, cur_lines))
    parsed_passes = [_parse_maglev_pass_body(name, "\n".join(lns)) for name, lns in pass_chunks]
    parsed_passes = [p for p in parsed_passes if p["ops"]]
    eliminated_checks: list[dict] = []
    elided_allocs: list[dict] = []
    seen_el: set[tuple[str, str, str]] = set()
    for idx in range(1, len(parsed_passes)):
        prev_p, cur_p = parsed_passes[idx - 1], parsed_passes[idx]
        for fam, prev_items in prev_p["checks"].items():
            cur_items = cur_p["checks"].get(fam, [])
            if len(prev_items) > len(cur_items):
                key = (prev_p["pass"], cur_p["pass"], fam)
                if key not in seen_el:
                    seen_el.add(key)
                    eliminated_checks.append({
                        "source": "maglev_multipass",
                        "family": fam,
                        "from_phase": prev_p["pass"],
                        "to_phase": cur_p["pass"],
                        "prev_count": len(prev_items),
                        "cur_count": len(cur_items),
                        "dropped": len(prev_items) - len(cur_items),
                        "examples": prev_items[:3],
                        "surviving_consumers": cur_p["mem_ops"][:4],
                        "reentrant_window": cur_p["reentrant_ops"][:4],
                    })
        if len(prev_p["allocs"]) > len(cur_p["allocs"]):
            elided_allocs.append({
                "kind": "VirtualObject/Alloc",
                "from_phase": prev_p["pass"],
                "to_phase": cur_p["pass"],
                "dropped": len(prev_p["allocs"]) - len(cur_p["allocs"]),
                "examples": prev_p["allocs"][:3],
                "reentrant_window": cur_p["reentrant_ops"][:4],
            })
    synth_maglev = f"Begin compiling method f using Maglev\n{body}\nFinished compiling method f using Maglev\n"
    mg = _extract_maglev(synth_maglev)
    active_ops: list[str] = []
    seen_op: set[str] = set()
    for p in parsed_passes:
        for op in p["ops"]:
            if op not in seen_op:
                seen_op.add(op)
                active_ops.append(op)
    for op in mg.get("nodes") or []:
        if op not in seen_op:
            seen_op.add(op)
            active_ops.append(op)
    return {
        "compiled": True,
        "compiler": compiler_tag,
        "passes": [
            {"pass": p["pass"], "guards": p["guard_count"], "ops": len(p["ops"]), "phis": p["phis"][:4]}
            for p in parsed_passes
        ],
        "eliminated_checks": eliminated_checks,
        "elided_allocs": elided_allocs,
        "active_ops": active_ops,
        "mg": mg,
    }
def extract_deopt_events(trace_out: str, trace_err: str, cap: int = 16) -> list[str]:
    combined = (trace_out or "") + "\n" + (trace_err or "")
    hits: list[str] = []
    seen: set[str] = set()
    for ln in combined.splitlines():
        low = ln.lower()
        if "[bailout (" not in low and "[deoptimizing (" not in low:
            continue
        if ": end" in low or low.rstrip().endswith("end."):
            continue
        s = ln.strip()
        if s and s not in seen:
            seen.add(s)
            hits.append(s[:180])
            if len(hits) >= cap:
                break
    return hits
def _matches_any(patterns: list[str], candidates: list[str]) -> list[str]:
    matched: list[str] = []
    for pat in patterns:
        low_p = pat.lower()
        for c in candidates:
            if low_p in c.lower():
                if pat not in matched:
                    matched.append(pat)
                break
    return matched
def build_pass_diff_report(
    turbo_jsons: list[Path] | None = None,
    maglev_trace_text: str = "",
    deopt_out: str = "",
    deopt_err: str = "",
    focus_ops: list[str] | None = None,
    expected_eliminations: list[str] | None = None,
    target_func: str = "f",
) -> dict:
    turbo_analyses: list[dict] = []
    for jp in turbo_jsons or []:
        if Path(jp).is_file():
            res = analyze_turbo_json(jp)
            if res.get("ok"):
                res["json_file"] = Path(jp).name
                turbo_analyses.append(res)
    maglev_res = analyze_maglev_multipass(maglev_trace_text, target_func=target_func)
    deopts = extract_deopt_events(deopt_out, deopt_err)
    eliminated_checks: list[dict] = []
    narrowed_types: list[dict] = []
    elided_allocs: list[dict] = []
    guard_timeline: list[str] = []
    active_ops: list[str] = list(maglev_res.get("active_ops") or [])
    seen_ops = set(active_ops)
    seen_ec_keys: set[tuple[str, str, str]] = set()
    seen_ea_keys: set[tuple[str, str, str]] = set()
    for ta in turbo_analyses:
        for ec in ta["eliminated_checks"]:
            k = (ec["family"], ec["from_phase"], ec["to_phase"])
            if k not in seen_ec_keys:
                seen_ec_keys.add(k)
                eliminated_checks.append(ec)
        narrowed_types.extend(ta["narrowed_types"])
        for ea in ta["elided_allocs"]:
            k = (ea["kind"], ea["from_phase"], ea["to_phase"])
            if k not in seen_ea_keys:
                seen_ea_keys.add(k)
                elided_allocs.append(ea)
        tl = " -> ".join(f"{x['phase']}({x['guards']})" for x in ta["guard_timeline"] if x["guards"] or x == ta["guard_timeline"][-1])
        if tl:
            guard_timeline.append(f"[{ta.get('json_file', 'turbo')}] {tl}")
        for op in ta["active_ops"]:
            if op not in seen_ops:
                seen_ops.add(op)
                active_ops.append(op)
    for ec in maglev_res["eliminated_checks"]:
        k = (ec["family"], ec["from_phase"], ec["to_phase"])
        if k not in seen_ec_keys:
            seen_ec_keys.add(k)
            eliminated_checks.append(ec)
    for ea in maglev_res["elided_allocs"]:
        k = (ea["kind"], ea["from_phase"], ea["to_phase"])
        if k not in seen_ea_keys:
            seen_ea_keys.add(k)
            elided_allocs.append(ea)
    if maglev_res["passes"]:
        ml = " -> ".join(f"{p['pass']}({p['guards']})" for p in maglev_res["passes"])
        guard_timeline.append(f"[{maglev_res.get('compiler', 'Maglev')}] {ml}")
    compiled = bool(turbo_analyses) or bool(maglev_res.get("compiled"))
    focus = [f for f in (focus_ops or []) if f]
    exp_elim = [e for e in (expected_eliminations or []) if e]
    matched_focus = _matches_any(focus, active_ops) if focus else []
    elim_families = [e["family"] for e in eliminated_checks] + [e["kind"] for e in elided_allocs]
    matched_elim = _matches_any(exp_elim, elim_families) if exp_elim else []
    f_deopts = [d for d in deopts if f" {target_func}>" in d or f"<{target_func}" in d or f"method {target_func}" in d]
    active_deopts = f_deopts or deopts
    if not compiled:
        state = "NO_OPT"
    elif focus and not matched_focus and not matched_elim:
        state = "NO_TARGET"
    elif eliminated_checks or elided_allocs:
        state = "CHECK_ELIMINATED"
    elif active_deopts:
        state = "DEOPT_BLOCKED"
    else:
        state = "ARMOR_INTACT"
    gdb_score = (
        (10 if compiled else 0)
        + 15 * len(matched_focus)
        + 25 * len(eliminated_checks)
        + 20 * len(elided_allocs)
        + 12 * len(narrowed_types[:5])
        + 15 * len(matched_elim)
        - 5 * len(active_deopts)
    )
    lines: list[str] = [
        f"### Pass-Diff IR-gdb Report (`state={state}`, `gdb_score={gdb_score}`)",
        f"- **Compiled**: {compiled} | **Matched focus ops**: {', '.join(matched_focus) or ('(any)' if not focus else 'NONE')} | **Deopts**: {len(active_deopts)}",
    ]
    if guard_timeline:
        lines.append("- **Guard timeline (checks remaining per pass)**:")
        for gt in guard_timeline[:3]:
            lines.append(f"  - `{gt[:220]}`")
    if eliminated_checks:
        lines.append("\n#### ELIMINATED SAFETY CHECKS (OPTIMIZER REMOVED PROTECTION!)")
        for ec in eliminated_checks[:10]:
            lines.append(
                f"- **[DROPPED {ec['dropped']}x `{ec['family']}`]** `{ec['from_phase']}` ({ec['prev_count']}) "
                f"-> `{ec['to_phase']}` ({ec['cur_count']}) [{ec['source']}]"
            )
            for ex in ec.get("examples") or []:
                lines.append(f"  - removed: `{ex}`")
            if ec.get("surviving_consumers"):
                lines.append(f"  - surviving unsafe consumer(s): `{' | '.join(ec['surviving_consumers'][:3])}`")
            if ec.get("reentrant_window"):
                lines.append(f"  - side-effect / alias window: `{' | '.join(ec['reentrant_window'][:3])}`")
    else:
        lines.append("\n#### Safety Checks Status\n- No safety checks eliminated across passes yet (checks stayed intact).")
    if elided_allocs:
        lines.append("\n#### ELIDED ALLOCATIONS / LOADS (ESCAPE / LOAD ELIMINATION)")
        for ea in elided_allocs[:6]:
            lines.append(f"- **[ELIDED {ea['dropped']}x `{ea['kind']}`]** `{ea['from_phase']}` -> `{ea['to_phase']}`")
            for ex in ea.get("examples") or []:
                lines.append(f"  - elided: `{ex}`")
            if ea.get("reentrant_window"):
                lines.append(f"  - escape / re-entrant window: `{' | '.join(ea['reentrant_window'][:3])}`")
    if narrowed_types:
        lines.append("\n#### Range / Type / Representation Narrowing")
        for nt in narrowed_types[:10]:
            lines.append(f"- `[{nt['phase']}]` `{nt['op']}`: `{nt['from']}` -> **`{nt['to']}`**")
    mg = maglev_res.get("mg") or {}
    if mg.get("graph_lines"):
        lines.append("\n#### Maglev/Turbolev Graph Excerpt")
        lines.append("```text\n" + "\n".join(mg["graph_lines"][:35]) + "\n```")
    elif turbo_analyses and turbo_analyses[-1].get("final_mem_ops"):
        lines.append("\n#### Final Turboshaft Memory / Side-Effect Ops")
        for mop in turbo_analyses[-1]["final_mem_ops"][:8]:
            lines.append(f"- `{mop}`")
    if active_deopts and state == "CHECK_ELIMINATED":
        lines.append(f"\n> WARNING: Checks were eliminated, but `--trace-deopt` also fired on `{target_func}` — check whether your boundary input bailed out BEFORE hitting the unsafe eliminated site!")
    return {
        "state": state,
        "compiled": compiled,
        "gdb_score": gdb_score,
        "matched_focus": matched_focus,
        "matched_elim": matched_elim,
        "eliminated_checks": eliminated_checks,
        "elided_allocs": elided_allocs,
        "narrowed_types": narrowed_types,
        "guard_timeline": guard_timeline,
        "active_ops": active_ops,
        "deopts": active_deopts,
        "summary_text": "\n".join(lines),
    }
def round_delta(prev_report: dict | None, cur_report: dict) -> str:
    if not prev_report:
        return (
            f"R1 baseline: state={cur_report['state']}, gdb_score={cur_report['gdb_score']}, "
            f"eliminated_checks={len(cur_report['eliminated_checks'])}, "
            f"elided_allocs={len(cur_report['elided_allocs'])}, deopts={len(cur_report['deopts'])}"
        )
    p_fams = {e["family"] for e in prev_report.get("eliminated_checks", [])}
    c_fams = {e["family"] for e in cur_report.get("eliminated_checks", [])}
    new_fams = sorted(c_fams - p_fams)
    lost_fams = sorted(p_fams - c_fams)
    parts = [
        f"state: {prev_report['state']} -> {cur_report['state']}",
        f"gdb_score: {prev_report['gdb_score']} -> {cur_report['gdb_score']}",
        f"eliminated: {len(prev_report['eliminated_checks'])} -> {len(cur_report['eliminated_checks'])}",
        f"deopts: {len(prev_report['deopts'])} -> {len(cur_report['deopts'])}",
    ]
    if new_fams:
        parts.append("NEW_ELIM=[" + ",".join(new_fams) + "]")
    if lost_fams:
        parts.append("LOST_ELIM=[" + ",".join(lost_fams) + "]")
    return " | ".join(parts)

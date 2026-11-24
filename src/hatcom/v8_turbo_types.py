import json
import re
MAX_CHAINS = 200
def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
def iter_phases(obj):
    for ph in obj["phases"]:
        yield ph["name"], ph.get("data")
def phase_nodes(data):
    if not isinstance(data, dict):
        return None
    nodes = data.get("nodes")
    if not isinstance(nodes, list):
        return None
    return [(str(n["id"]), n) for n in nodes]
def node_type(n):
    t = n.get("type")
    return t.strip() if isinstance(t, str) and t.strip() else ""
def label_op(n):
    label = n.get("label") or n["title"]
    return label.split(":", 1)[1].strip() if ":" in label[:8] else label
def extract_chain(obj):
    typed_seq = []
    for name, data in iter_phases(obj):
        nodes = phase_nodes(data)
        if nodes is not None and any(node_type(n) for _, n in nodes):
            typed_seq.append((name, nodes))
    chains = []
    prev = None
    for name, nodes in typed_seq:
        if prev is not None:
            cur = {i: n for i, n in nodes}
            prev_ids = {i for i, _ in prev}
            for i, n in prev:
                m = cur.get(i)
                t_a = node_type(n)
                if m is None:
                    chains.append({"id": i, "op": label_op(n), "from": t_a or "?",
                                   "to": "gone", "phase": name})
                else:
                    t_b = node_type(m)
                    if t_b and t_a != t_b:
                        lab, curlab = label_op(n), label_op(m)
                        op = f"{lab}>{curlab}" if curlab != lab else lab
                        chains.append({"id": i, "op": op, "from": t_a or "?",
                                       "to": t_b, "phase": name})
            for i, n in nodes:
                if i not in prev_ids:
                    t = node_type(n)
                    chains.append({"id": i, "op": label_op(n), "from": "new",
                                   "to": t or "?", "phase": name})
        prev = nodes
    chains.sort(key=lambda c: int(c["id"]))
    return chains[:MAX_CHAINS]
def format_chains(chains):
    return [f"{c['op']}  [{c['from']}] -> [{c['to']}]" for c in chains]
_RANGE_RE = re.compile(r"Range\((-?\d+),(-?\d+)\)")
_SEAMS = (1 << 30, 1 << 31, 1 << 32, 1 << 53, -(1 << 30), -(1 << 31))
_LATTICE = {"Signed31": (-(1 << 30), (1 << 30) - 1),
            "Signed32": (-(1 << 31), (1 << 31) - 1),
            "Unsigned30": (0, (1 << 30) - 1),
            "Unsigned32": (0, (1 << 32) - 1)}
_NOISE_OPS = ("TypedStateValues", "HeapConstant", "NumberConstant",
              "StringConstant", "ExternalConstant", "RelocatableConstant",
              "Checkpoint")
def _op_base(op):
    return re.sub(r"\[[^\]]*\]\s*$", "", op.split(">")[0]).strip()
def _op_dst(op):
    return re.sub(r"\[[^\]]*\]\s*$", "", op.split(">")[-1]).strip()
def _ranges_of(type_str):
    return [(int(a), int(b)) for a, b in _RANGE_RE.findall(type_str)]
def _is_machine(t):
    return t.startswith("Word") or t.startswith("Float")
def _is_numeric(t):
    return bool(_ranges_of(t)) or any(k in t for k in
        ("Signed32", "Unsigned32", "Signed31", "PlainNumber", "Number"))
def _seam_hit(type_str):
    hits = []
    intervals = _ranges_of(type_str)
    for name, (lo, hi) in _LATTICE.items():
        if name in type_str:
            intervals.append((lo, hi))
    for lo, hi in intervals:
        for s in _SEAMS:
            if s not in hits and (lo <= s <= hi or abs(lo - s) <= 1 or abs(hi - s) <= 1):
                hits.append(s)
    return hits
def detect_hazards(chains):
    hazards = []
    haz_seen = set()
    new_by_phase = {}
    for c in chains:
        if c["from"] == "new":
            new_by_phase.setdefault(c["phase"], []).append(c)
    seen = set()
    for c in chains:
        op_src = c["op"]
        base = _op_base(op_src)
        if any(base.startswith(n) for n in _NOISE_OPS):
            continue
        dst = _op_dst(op_src)
        f, t, ph = c["from"], c["to"], c["phase"]
        key = (c["id"], base, f, t, ph)
        if key in seen:
            continue
        seen.add(key)
        is_check = base.startswith("Speculative") or base.startswith("Check")
        if t == "gone" and is_check:
            partner = base
            for pfx in ("Speculative", "Checked"):
                if partner.startswith(pfx):
                    partner = partner[len(pfx):]
                    break
            if ("H1", op_src, ph) in haz_seen:
                continue
            haz_seen.add(("H1", op_src, ph))
            mates = [d["op"] for d in new_by_phase.get(ph, []) if partner in d["op"]]
            hazards.append({"rule": "H1", "w": 3, "op": op_src, "phase": ph,
                            "id": c["id"],
                            "detail": "check op gone" + (f" -> {mates[0]}" if mates else "")})
            continue
        if ">" in op_src and is_check and not (_op_dst(op_src).startswith("Speculative")
                                               or _op_dst(op_src).startswith("Check")):
            if ("H1", op_src, ph) in haz_seen:
                continue
            haz_seen.add(("H1", op_src, ph))
            hazards.append({"rule": "H1", "w": 3, "op": op_src, "phase": ph,
                            "id": c["id"], "detail": "check op replaced by raw op"})
            continue
        if t == "gone":
            sides = [f]
        elif f == "new":
            sides = [t]
        else:
            sides = [f, t]
        seams = []
        for s_ in sides:
            for hit in _seam_hit(s_):
                if hit not in seams:
                    seams.append(hit)
        lost = (len(sides) == 2 and
                (("MinusZero" in f and "MinusZero" not in t) or
                 ("NaN" in f and "NaN" not in t)))
        if seams:
            hkey = ("H2", op_src, f, t)
            if hkey not in haz_seen:
                haz_seen.add(hkey)
                hazards.append({"rule": "H2", "w": 2, "op": op_src, "phase": ph,
                                "id": c["id"],
                                "detail": f"range touches seams {seams}  [{f}] -> [{t}]"})
        elif lost:
            hkey = ("H2", op_src, f, t)
            if hkey not in haz_seen:
                haz_seen.add(hkey)
                hazards.append({"rule": "H2", "w": 2, "op": op_src, "phase": ph,
                                "id": c["id"],
                                "detail": f"hazard value dropped  [{f}] -> [{t}]"})
        if any(k in op_src for k in ("Change", "Truncate", "Checked", "Bitcast", "Check")):
            has_machine = any(_is_machine(s_) for s_ in sides)
            if len(sides) == 2:
                fires = any(_is_numeric(s_) for s_ in sides) and has_machine
            else:
                fires = has_machine
            if fires:
                hkey = ("H3", op_src, ph)
                if hkey in haz_seen:
                    continue
                haz_seen.add(hkey)
                hazards.append({"rule": "H3", "w": 1, "op": op_src, "phase": ph,
                                "id": c["id"],
                                "detail": f"numeric->machine  [{f}] -> [{t}]"})
        unsigned = any("Unsigned32" in s_ or "Range(0,4294967295)" in s_ for s_ in sides)
        if unsigned and any(k in op_src for k in
                            ("Change", "Less", "Compare", "Truncate", "Equal", "Shr", "Shift",
                             "Check")):
            hkey = ("H4", op_src, tuple(sides))
            if hkey not in haz_seen:
                haz_seen.add(hkey)
                hazards.append({"rule": "H4", "w": 1, "op": op_src, "phase": ph,
                                "id": c["id"], "detail": "unsigned pivot (riscv amplifier)"})
    return hazards
def analyze_jsons(json_paths):
    chains_all, lines_all = [], []
    for path in json_paths:
        chains = extract_chain(load_json(path))
        chains_all.extend(chains)
        lines_all.extend(format_chains(chains))
    hazards = detect_hazards(chains_all)
    by_rule = {}
    for h in hazards:
        by_rule[h["rule"]] = by_rule.get(h["rule"], 0) + 1
    return {"chain_text": lines_all, "hazards": hazards,
            "score": sum(h["w"] for h in hazards),
            "by_rule": by_rule}

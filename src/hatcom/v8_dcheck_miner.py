import re
import subprocess
from pathlib import Path
_TARGET_FILES: tuple[tuple[str, str, int], ...] = (
    ("rv64_ir", "src/maglev/riscv/maglev-ir-riscv.cc", 6),
    ("rv64_asm", "src/maglev/riscv/maglev-assembler-riscv.cc", 6),
    ("rv64_asm", "src/maglev/riscv/maglev-assembler-riscv-inl.h", 5),
    ("phi_sel", "src/maglev/maglev-phi-representation-selector.cc", 5),
    ("shared_ir", "src/maglev/maglev-ir.cc", 4),
    ("regalloc", "src/maglev/maglev-regalloc.cc", 4),
    ("graph_builder", "src/maglev/maglev-graph-builder.cc", 3),
)
_TIER_ORDER: tuple[str, ...] = (
    "rv64_ir",
    "rv64_asm",
    "phi_sel",
    "shared_ir",
    "regalloc",
    "graph_builder",
)
_INV_LINE_RE = re.compile(
    r"\b(?:DCHECK(?:_[A-Z]+)?|SBXCHECK(?:_[A-Z]+)?|Assert[A-Z][A-Za-z0-9_]*)\s*\("
    r"|(?:__\s+|masm->)Check\s*\("
)
_NOISE_SUBSTRINGS: tuple[str, ...] = (
    "DCHECK_NOT_NULL",
    "!= nullptr",
    "!= NULL",
    "allow_call()",
    "allow_allocate()",
    "code_gen_state()->",
    "compilation_info()->zone()->",
    "graph->is_osr()",
    "IsDeoptLabel(",
    "IsStackSlot()",
    ".is_reg()",
    "AssertNotDeoptimized()",
    "AssertStackSizeCorrect()",
)
_ASSERT_DEF_RE = re.compile(
    r"(?:^|\s)(?:[A-Za-z_][A-Za-z0-9_<>]*::Assert[A-Z][A-Za-z0-9_]*\s*\("
    r"|(?:inline|static|virtual|void|bool)\s+(?:[A-Za-z0-9_<>:*&\s]+)?\bAssert[A-Z][A-Za-z0-9_]*\s*\()"
)
_RUNTIME_ASSERT_TOKENS: tuple[str, ...] = (
    "AssertSignExtended",
    "AssertZeroExtended",
    "AssertContextCellState",
    "AssertObjectTypeInRange",
    "AssertObjectType",
    "AssertObjectInRange",
    "AssertSmi",
    "AssertNotSmi",
    "AssertMap",
    "AssertRange",
    "__ Check(",
    "masm->Check(",
)
_REG_ALIAS_TOKENS: tuple[str, ...] = (
    "AreAliased",
    "live_registers",
    "live_tagged_registers",
    "ftmp",
    "scratch",
    "Register",
    "spill",
    "GapMove",
    "!=",
)
_SEMANTIC_TOKENS: tuple[str, ...] = (
    "Representation",
    "Holey",
    "Float16",
    "Float32",
    "Float64",
    "Int32",
    "Uint32",
    "Smi",
    "ContextCell",
    "String",
    "Sliced",
    "DataView",
    "TypedArray",
    "Detached",
    "Bounds",
    "Length",
    "CheckMaps",
    "KnownNodeAspects",
    "elements_kind",
    "Truncat",
    "Overflow",
    "NaN",
    "MinusZero",
    "DCHECK_IMPLIES",
    "DCHECK_EQ",
    "DCHECK_NE",
    "DCHECK_LE",
    "DCHECK_LT",
)
_CTRL_WORDS = frozenset({
    "if", "for", "while", "switch", "catch", "else", "return", "case", "default",
    "do", "sizeof", "alignof", "decltype", "static_assert",
    "DCHECK", "DCHECK_EQ", "DCHECK_NE", "DCHECK_LT", "DCHECK_LE", "DCHECK_GT",
    "DCHECK_GE", "DCHECK_IMPLIES", "DCHECK_NOT_NULL", "SBXCHECK", "CHECK",
})
_QUAL_HEADER_RE = re.compile(
    r"^[ \t]*(?:template\s*<[^;{}]*>\s*)?"
    r"(?:(?:inline|static|virtual|constexpr|explicit|V8_INLINE|V8_NOINLINE)\s+)*"
    r"(?:[A-Za-z_][A-Za-z0-9_:*&<>\s]*\s+)?"
    r"([A-Za-z_][A-Za-z0-9_]*(?:<[^()]*>)?::[~A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_FREE_HEADER_RE = re.compile(
    r"^[ \t]*(?:template\s*<[^;{}]*>\s*)?"
    r"(?:(?:inline|static|constexpr|V8_INLINE)\s+)*"
    r"(?:[A-Za-z_][A-Za-z0-9_:*&<>]*\s+)+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_EMITTED_NODE_RE = re.compile(
    r"\b(?:AddNewNode|BuildAndAddNewNode|CreateNewNode|OverwriteWith)<([A-Z][A-Za-z0-9_]+)>"
)
_SKIP_EMITTED_NODES = frozenset({
    "Node", "ValueNode", "ControlNode", "NodeBase", "Constant",
    "Int32Constant", "Uint32Constant", "Float64Constant", "SmiConstant",
    "RootConstant", "HeapConstant", "ExternalConstant", "InitialValue",
    "Jump", "Return",
})
def _capture_statement(lines: list[str], idx: int, match_col: int) -> str:
    chunks: list[str] = []
    depth = 0
    saw_paren = False
    quote: str | None = None
    escaped = False
    max_j = min(len(lines), idx + 4)
    for j in range(idx, max_j):
        raw_ln = lines[j]
        start_c = match_col if j == idx else 0
        line_slice = raw_ln[start_c:]
        if line_slice.endswith("\\"):
            line_slice = line_slice[:-1]
        end_c = len(line_slice)
        done = False
        for k, ch in enumerate(line_slice):
            if quote is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
                continue
            if ch == "/" and k + 1 < len(line_slice) and line_slice[k + 1] == "/":
                line_slice = line_slice[:k]
                break
            if ch in ('"', "'"):
                quote = ch
                continue
            if ch == "(":
                depth += 1
                saw_paren = True
            elif ch == ")":
                depth -= 1
                if saw_paren and depth <= 0:
                    end_c = k + 1
                    if end_c < len(line_slice) and line_slice[end_c] == ";":
                        end_c += 1
                    done = True
                    break
        chunks.append(line_slice[:end_c])
        if done:
            break
    joined = re.sub(r"\s+", " ", " ".join(chunks)).strip()
    return joined[:220]
def _is_noise_invariant(raw_line: str, stmt: str, prev_line: str = "") -> bool:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
        return True
    if stripped.startswith("#define") or stripped.startswith("#"):
        return True
    if _ASSERT_DEF_RE.search(stripped):
        return True
    if "::Assert" in stripped and not stripped.endswith(";"):
        return True
    if prev_line and re.search(r"\b(?:void|bool|inline)\b", prev_line) and re.match(r"^[A-Za-z_][A-Za-z0-9_:]*Assert[A-Z]", stripped):
        return True
    for tok in _NOISE_SUBSTRINGS:
        if tok in stmt:
            return True
    return False
def _score_invariant(stmt: str, tier_bonus: int) -> tuple[str, int]:
    if "SBXCHECK" in stmt:
        return "SBXCHECK", 10 + tier_bonus
    for tok in _RUNTIME_ASSERT_TOKENS:
        if tok in stmt:
            return "RUNTIME_ASSERT", 8 + tier_bonus
    for tok in _REG_ALIAS_TOKENS:
        if tok in stmt:
            return "REG_ALIAS", 7 + tier_bonus
    for tok in _SEMANTIC_TOKENS:
        if tok in stmt:
            return "SEMANTIC_DCHECK", 5 + tier_bonus
    return "DCHECK", 2 + tier_bonus
def _recent_touched_lines(root: Path, since: str = "2026-08-25") -> dict[str, list[tuple[int, int]]]:
    touched: dict[str, list[tuple[int, int]]] = {}
    proc = subprocess.run(
        ["git", "-C", str(root), "log", f"--since={since}", "--format=", "-p", "-U0", "--", "src/maglev/"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    if proc.returncode != 0:
        return touched
    cur_file = ""
    hunk_re = re.compile(r"^@@ [^@]* \+(\d+)(?:,(\d+))? @@")
    for ln in proc.stdout.splitlines():
        if ln.startswith("+++ b/"):
            cur_file = ln[6:].strip().replace("\\", "/")
            if cur_file not in touched:
                touched[cur_file] = []
        elif cur_file and ln.startswith("@@ "):
            m = hunk_re.match(ln)
            if m:
                start = int(m.group(1))
                cnt = int(m.group(2)) if m.group(2) is not None else 1
                end = start + max(1, cnt) - 1
                touched[cur_file].append((start, end))
    return touched
def _is_line_recent(rel_path: str, lineno: int, touched: dict[str, list[tuple[int, int]]]) -> bool:
    for s, e in touched.get(rel_path, ()):
        if s - 25 <= lineno <= e + 25:
            return True
    return False
def _line_offsets(text: str) -> list[int]:
    offs = [0]
    pos = 0
    for ln in text.splitlines(True):
        pos += len(ln)
        offs.append(pos)
    return offs
def _find_function_body_bounds(text: str, header_offset: int) -> tuple[int, int] | None:
    n = len(text)
    paren_depth = 0
    quote: str | None = None
    escaped = False
    in_line_comment = False
    in_block_comment = False
    open_pos = -1
    i = header_offset
    while i < n:
        ch = text[i]
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and i + 1 < n and text[i + 1] == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                in_line_comment = True
                i += 2
                continue
            if nxt == "*":
                in_block_comment = True
                i += 2
                continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth > 0:
                paren_depth -= 1
        elif ch == ";" and paren_depth == 0:
            return None
        elif ch == "{" and paren_depth == 0:
            open_pos = i
            break
        i += 1
    if open_pos < 0:
        return None
    depth = 0
    quote = None
    escaped = False
    in_line_comment = False
    in_block_comment = False
    i = open_pos
    while i < n:
        ch = text[i]
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and i + 1 < n and text[i + 1] == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                in_line_comment = True
                i += 2
                continue
            if nxt == "*":
                in_block_comment = True
                i += 2
                continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return open_pos, i
        i += 1
    return open_pos, n - 1
def _find_enclosing_function(
    lines: list[str],
    text: str,
    offsets: list[int],
    lineno: int,
    span_cache: list[tuple[int, int, str, str]],
) -> tuple[str, int, int, str]:
    for s_ln, e_ln, fname, body in span_cache:
        if s_ln <= lineno <= e_ln:
            return fname, s_ln, e_ln, body
    min_j = max(0, lineno - 600)
    for j in range(lineno - 1, min_j - 1, -1):
        ln = lines[j]
        stripped = ln.strip()
        if not stripped or stripped.startswith(("//", "/*", "*", "#")):
            continue
        if "(" not in ln:
            continue
        m = _QUAL_HEADER_RE.match(ln) or _FREE_HEADER_RE.match(ln)
        if not m:
            continue
        fname = m.group(1)
        head_tok = fname.split("::")[-1].split("<", 1)[0]
        if head_tok in _CTRL_WORDS or fname in _CTRL_WORDS:
            continue
        if head_tok.startswith(("DCHECK", "SBXCHECK", "CHECK")):
            continue
        header_start_j = j
        if j > 0:
            prev_s = lines[j - 1].strip()
            if prev_s.startswith("template") or (
                not prev_s.endswith(":")
                and re.match(
                    r"^(?:inline|static|virtual|constexpr|void|bool|int|size_t|ProcessResult|ReduceResult|[A-Z][A-Za-z0-9_<>:*& ]*)$",
                    prev_s,
                )
            ):
                header_start_j = j - 1
        bounds = _find_function_body_bounds(text, offsets[header_start_j])
        if bounds is None:
            continue
        _open_pos, close_pos = bounds
        start_line = header_start_j + 1
        end_line = text.count("\n", 0, close_pos) + 1
        if start_line <= lineno <= end_line:
            body = text[offsets[header_start_j]:close_pos + 1]
            span_cache.append((start_line, end_line, fname, body))
            return fname, start_line, end_line, body
    s_ln = max(1, lineno - 25)
    e_ln = min(len(lines), lineno + 25)
    body = "\n".join(lines[s_ln - 1:e_ln])
    return f"L{lineno}", s_ln, e_ln, body
def _find_reverse_callers(
    helper_name: str,
    caller_sources: list[tuple[str, str, list[str], list[int], list[tuple[int, int, str, str]]]],
) -> tuple[list[str], list[dict]]:
    helper_base = helper_name.split("<", 1)[0].strip()
    pat = re.compile(rf"(?:__\s+|masm->){re.escape(helper_base)}\s*\(")
    caller_nodes: list[str] = []
    seen_nodes: set[str] = set()
    snippets: list[dict] = []
    seen_funcs: set[str] = set()
    for rel_path, text, lines, offsets, span_cache in caller_sources:
        for m in pat.finditer(text):
            lineno = text.count("\n", 0, m.start()) + 1
            c_func, c_s, _c_e, c_body = _find_enclosing_function(lines, text, offsets, lineno, span_cache)
            node_clean = c_func.split("::", 1)[0].split("<", 1)[0].strip() if "::" in c_func else c_func
            if node_clean not in seen_nodes:
                seen_nodes.add(node_clean)
                caller_nodes.append(node_clean)
            if c_func not in seen_funcs and len(snippets) < 2:
                seen_funcs.add(c_func)
                body_trim = c_body.rstrip()
                if len(body_trim) > 850:
                    body_trim = body_trim[:850] + "\n  // ...(truncated)"
                snippets.append({
                    "file": rel_path,
                    "func": c_func,
                    "line": c_s,
                    "body": body_trim,
                })
            if len(caller_nodes) >= 3 and len(snippets) >= 2:
                return caller_nodes, snippets
    return caller_nodes, snippets
def _safe_id_part(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", text).strip("_")[:48]
def _extract_emitted_nodes(body: str) -> list[str]:
    nodes: list[str] = []
    seen: set[str] = set()
    for node in _EMITTED_NODE_RE.findall(body):
        if node in _SKIP_EMITTED_NODES or node in seen:
            continue
        seen.add(node)
        nodes.append(node)
        if len(nodes) >= 6:
            break
    return nodes
def _infer_reach_predicates(tier: str, func: str, invs: list[dict]) -> list[str]:
    preds: list[str] = []
    fn_low = func.lower()
    combined = (fn_low + " " + " ".join(inv["stmt"] for inv in invs)).lower()
    if tier == "phi_sel" or "phi" in fn_low:
        preds.append("needs_phi")
        if any(k in fn_low for k in ("untag", "converttaggedphi", "processphi")):
            preds.append("needs_untagged_phi")
    if "holey" in combined:
        preds.append("needs_holey")
    if any(k in combined for k in ("backedge", "loop", "peeled", "osr")):
        preds.append("needs_loop")
    if tier == "regalloc" or any(k in combined for k in ("spill", "live_registers", "gapmove")):
        preds.append("needs_spills")
    if any(k in combined for k in ("merge", "conditionalbranch")):
        preds.append("needs_merge")
    if "lazy_deopt" in combined:
        preds.append("needs_lazy_deopt")
    return list(dict.fromkeys(preds))
def mine_maglev_invariants(
    v8_root: str | Path,
    since: str = "2026-08-25",
    limit: int = 80,
) -> list[dict]:
    root = Path(v8_root)
    touched = _recent_touched_lines(root, since=since)
    loaded = {}
    for tier_name, rel_path, tier_bonus in _TARGET_FILES:
        text = (root / rel_path).read_text(encoding="utf-8", errors="ignore")
        loaded[rel_path] = (tier_name, text.splitlines(), _line_offsets(text), [], text, tier_bonus)
    caller_sources = []
    for caller_rel in ("src/maglev/riscv/maglev-ir-riscv.cc", "src/maglev/maglev-ir.cc"):
        _tn, lns, offs, scache, txt, _tb = loaded[caller_rel]
        caller_sources.append((caller_rel, txt, lns, offs, scache))
    clusters: dict[tuple[str, str], dict] = {}
    for tier_name, rel_path, tier_bonus in _TARGET_FILES:
        _tn, lines, offsets, span_cache, text, _tb = loaded[rel_path]
        for idx, raw_ln in enumerate(lines):
            m = _INV_LINE_RE.search(raw_ln)
            if not m:
                continue
            lineno = idx + 1
            stmt = _capture_statement(lines, idx, m.start())
            prev_ln = lines[idx - 1] if idx > 0 else ""
            if _is_noise_invariant(raw_ln, stmt, prev_ln):
                continue
            kind, inv_score = _score_invariant(stmt, tier_bonus)
            recent = _is_line_recent(rel_path, lineno, touched)
            fname, s_ln, e_ln, body = _find_enclosing_function(lines, text, offsets, lineno, span_cache)
            if fname.split("::")[-1].split("<", 1)[0].startswith("Assert"):
                continue
            ckey = (rel_path, fname)
            entry = clusters.get(ckey)
            inv_rec = {
                "line": lineno,
                "kind": kind,
                "stmt": stmt,
                "score": inv_score,
                "recent": recent,
            }
            if entry is None:
                clusters[ckey] = {
                    "tier": tier_name,
                    "file": rel_path,
                    "func": fname,
                    "start_line": s_ln,
                    "end_line": e_ln,
                    "body": body,
                    "invariants": [inv_rec],
                }
            else:
                entry["invariants"].append(inv_rec)
    by_tier: dict[str, list[dict]] = {t: [] for t in _TIER_ORDER}
    for entry in clusters.values():
        invs = entry["invariants"]
        invs.sort(key=lambda x: x["line"])
        max_inv = max(x["score"] for x in invs)
        any_recent = any(x["recent"] for x in invs)
        score = max_inv + min(4, len(invs) - 1) + (6 if any_recent else 0)
        first_line = invs[0]["line"]
        fname = entry["func"]
        caller_nodes: list[str] = []
        caller_snippets: list[dict] = []
        if fname.startswith("MaglevAssembler::") and caller_sources:
            helper_name = fname.split("::", 1)[1]
            caller_nodes, caller_snippets = _find_reverse_callers(helper_name, caller_sources)
        elif "::" in fname:
            cls_part, meth_part = fname.split("::", 1)
            cls_clean = cls_part.split("<", 1)[0].strip()
            meth_clean = meth_part.split("<", 1)[0].strip()
            if meth_clean in ("GenerateCode", "SetValueLocationConstraints") and cls_clean:
                caller_nodes = [cls_clean]
        emitted_nodes = _extract_emitted_nodes(entry["body"])
        reach_nodes = list(dict.fromkeys(caller_nodes + emitted_nodes))
        reach_preds = _infer_reach_predicates(entry["tier"], fname, invs)
        target_id = f"{entry['tier']}:{Path(entry['file']).name}:{_safe_id_part(fname)}:L{first_line}"
        rec = {
            "id": target_id,
            "tier": entry["tier"],
            "file": entry["file"],
            "func": fname,
            "start_line": entry["start_line"],
            "end_line": entry["end_line"],
            "first_line": first_line,
            "score": score,
            "recent": any_recent,
            "caller_nodes": caller_nodes,
            "emitted_nodes": emitted_nodes,
            "reach_spec": {"nodes": reach_nodes, "predicates": reach_preds},
            "caller_snippets": caller_snippets,
            "invariants": invs,
            "body": entry["body"],
        }
        by_tier[entry["tier"]].append(rec)
    for t in by_tier:
        by_tier[t].sort(key=lambda r: (-r["score"], r["file"], r["first_line"]))
    active_tiers = list(_TIER_ORDER)
    out: list[dict] = []
    pos = {t: 0 for t in active_tiers}
    while len(out) < limit:
        progressed = False
        for t in active_tiers:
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
def _render_windowed_body(body: str, start_line: int, target_lines: set[int]) -> str:
    body_lines = body.splitlines()
    if len(body) <= 2400:
        rendered = []
        for idx, ln in enumerate(body_lines):
            lineno = start_line + idx
            prefix = ">>> " if lineno in target_lines else "    "
            rendered.append(prefix + ln)
        return "\n".join(rendered)
    windows: list[tuple[int, int]] = [(0, min(len(body_lines) - 1, 7))]
    for t_ln in sorted(target_lines):
        t_idx = t_ln - start_line
        windows.append((max(0, t_idx - 18), min(len(body_lines) - 1, t_idx + 18)))
    windows.sort()
    merged: list[tuple[int, int]] = []
    for a, b in windows:
        if merged and a <= merged[-1][1] + 2:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    rendered = []
    for w_idx, (a, b) in enumerate(merged):
        if w_idx > 0:
            rendered.append("  // ...")
        for idx in range(a, b + 1):
            lineno = start_line + idx
            prefix = ">>> " if lineno in target_lines else "    "
            rendered.append(prefix + body_lines[idx])
    return "\n".join(rendered)
def format_invariant_dossier(target: dict, max_chars: int = 4600) -> str:
    invs = target["invariants"]
    target_lines = {int(x["line"]) for x in invs}
    callers_str = ", ".join(target["caller_nodes"]) or "(direct/internal pass)"
    recent_tag = "YES (post-Aug-25)" if target["recent"] else "no"
    inv_bullets = "\n".join(
        f"- `L{x['line']}` [{x['kind']}]: `{x['stmt']}`"
        for x in invs[:8]
    )
    header = (
        f"### Target Invariant Cluster (`{target['id']}`)\n"
        f"- **File**: `{target['file']}` (lines {target['start_line']}–{target['end_line']}) | "
        f"**Function**: `{target['func']}`\n"
        f"- **Tier**: `{target['tier']}` | **Score**: {target['score']} | "
        f"**Recent commit**: {recent_tag} | **Caller IR node(s)**: `{callers_str}`\n\n"
        f"#### TARGET INVARIANT(S) TO BREAK\n{inv_bullets}"
    )
    rendered_body = _render_windowed_body(target["body"], target["start_line"], target_lines)
    main_block = (
        f"\n\n### Enclosing C++ Implementation (`>>>` marks target invariant line(s))\n"
        f"```cpp\n{rendered_body}\n```"
    )
    parts = [header]
    budget = max_chars - len(header)
    if len(main_block) <= budget:
        parts.append(main_block)
        budget -= len(main_block)
    elif budget > 250:
        avail = max(120, budget - 90)
        trimmed = rendered_body[:avail].rstrip() + "\n  // ...(truncated)"
        snippet = (
            "\n\n### Enclosing C++ Implementation (`>>>` marks target invariant line(s))\n"
            f"```cpp\n{trimmed}\n```"
        )
        parts.append(snippet)
        budget -= len(snippet)
    for cs in target["caller_snippets"]:
        c_block = (
            f"\n\n### Reverse Caller Node: `{cs['func']}` ({cs['file']}:{cs['line']})\n"
            f"```cpp\n{cs['body']}\n```"
        )
        if len(c_block) <= budget:
            parts.append(c_block)
            budget -= len(c_block)
        elif budget > 220:
            avail = max(100, budget - 90)
            c_trim = cs["body"][:avail].rstrip() + "\n  // ...(truncated)"
            parts.append(
                f"\n\n### Reverse Caller Node: `{cs['func']}` ({cs['file']}:{cs['line']})\n"
                f"```cpp\n{c_trim}\n```"
            )
            break
        else:
            break
    return "".join(parts)[:max_chars]

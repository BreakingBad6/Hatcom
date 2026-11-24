import re
from pathlib import Path
_SELECTOR_GLOB = (
    "instruction-selector-riscv64.cc",
    "instruction-selector-riscv64.h",
    "instruction-selector-riscv.cc",
    "instruction-selector-riscv.h",
    "instruction-selector-riscv32.cc",
)
_CODEGEN_GLOB = ("code-generator-riscv.cc",)
_FRONTEND_GLOB = ("typer.cc", "simplified-lowering.cc")
_BOILERPLATE_RISCV_OPS = frozenset({
    "kRiscvPush", "kRiscvPeek", "kRiscvStackSlot", "kRiscvPop",
    "kRiscvSync", "kRiscvAssertEqual",
})
_SEAM_OPCODE_KEYWORDS = (
    "Extend", "Trunc", "Cvt", "Round", "Cmp", "Tst", "Shl", "Shr", "Sar",
    "Add32", "Sub32", "Mul32", "Div", "Mod", "Rem", "Bitcast", "Atomic",
    "Load", "Store", "Ovf", "Word32", "Word64", "Float", "Double", "Int32", "Uint32",
)
def _find_file(root: Path, names: tuple[str, ...]) -> list[Path]:
    found: list[Path] = []
    for name in names:
        found.extend(root.rglob(name))
    return found
def _extract_braced(text: str, start_pos: int) -> tuple[str, int, int]:
    brace = text.find("{", start_pos)
    if brace < 0:
        semi = text.find(";", start_pos)
        end = semi if semi > 0 else start_pos + 200
        return text[start_pos:end + 1], text.count("\n", 0, start_pos) + 1, text.count("\n", 0, end) + 1
    depth = 0
    quote: str | None = None
    escaped = False
    for pos in range(brace, len(text)):
        ch = text[pos]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return (text[start_pos:pos + 1],
                        text.count("\n", 0, start_pos) + 1,
                        text.count("\n", 0, pos) + 1)
    return text[start_pos:], text.count("\n", 0, start_pos) + 1, text.count("\n") + 1
def _extract_case_block(text: str, case_end: int, max_chars: int = 1200) -> tuple[str, int]:
    start_line = text.count("\n", 0, case_end) + 1
    m_ws = re.match(r"[\s\r\n]*", text[case_end:])
    pos = case_end + (m_ws.end() if m_ws else 0)
    if pos < len(text) and text[pos] == "{":
        body, _, _ = _extract_braced(text, pos)
        if len(body) > max_chars:
            body = body[:max_chars] + "\n  // ...(truncated)"
        return body, start_line
    window = text[pos:pos + max_chars + 400]
    m_end = re.search(r"\bbreak\s*;", window)
    m_next = re.search(r"\n\s*(?:case\s+\w+\s*:|default\s*:)", window)
    cut = len(window)
    if m_end:
        cut = min(cut, m_end.end())
    if m_next:
        cut = min(cut, m_next.start())
    body = window[:cut].strip()
    if len(body) > max_chars:
        body = body[:max_chars] + "\n  // ...(truncated)"
    return body, start_line
def _score_riscv_opcode(k_op: str) -> int:
    if k_op in _BOILERPLATE_RISCV_OPS:
        return -10
    score = 1
    for kw in _SEAM_OPCODE_KEYWORDS:
        if kw in k_op:
            score += 3
    if "32" in k_op or "Extend" in k_op or "Cvt" in k_op or "Trunc" in k_op:
        score += 2
    return score
def _normalize_k_opcode(op: str) -> str:
    op = op.strip()
    if op.startswith("kRiscv") or op.startswith("kAtomic"):
        return op
    if op.startswith("Riscv") or op.startswith("Atomic"):
        return "k" + op
    return op
def slice_riscv_opcodes(
    v8_root: str | Path,
    opcodes: list[str] | tuple[str, ...],
    max_cases: int,
    max_chars: int,
) -> str:
    root = Path(v8_root)
    normed = []
    seen = set()
    for raw in opcodes:
        k = _normalize_k_opcode(raw)
        if k and k not in seen and k not in _BOILERPLATE_RISCV_OPS:
            seen.add(k)
            normed.append(k)
    normed.sort(key=lambda k: (-_score_riscv_opcode(k), k))
    picked = normed[:max_cases]
    if not picked:
        return ""
    parts: list[str] = []
    used = 0
    cg_text = _find_file(root, _CODEGEN_GLOB)[0].read_text(encoding="utf-8", errors="ignore")
    for k_op in picked:
        m = re.search(rf"\bcase\s+{re.escape(k_op)}\s*:", cg_text)
        if not m:
            continue
        body, line = _extract_case_block(cg_text, m.end(), max_chars=900)
        block = (
            f"### code-generator-riscv.cc:{line} (`case {k_op}:`)\n"
            f"```cpp\ncase {k_op}:\n{body}\n```\n"
        )
        if used + len(block) > max_chars:
            break
        parts.append(block)
        used += len(block)
    selector_files = _find_file(root, _SELECTOR_GLOB)
    if used < max_chars - 500:
        for k_op in picked[:2]:
            found_sel = False
            for sp in selector_files:
                stext = sp.read_text(encoding="utf-8", errors="ignore")
                m = re.search(rf"\b{re.escape(k_op)}\b", stext)
                if not m:
                    continue
                head_window = stext[max(0, m.start() - 3500):m.start()]
                vm = list(re.finditer(
                    r"\b(?:void|bool|Instruction\w*)\s+(?:[A-Za-z0-9_<>,\s]+::)?(Visit[A-Za-z0-9_]+)\s*\(",
                    head_window,
                ))
                if not vm:
                    continue
                v_abs = max(0, m.start() - 3500) + vm[-1].start()
                v_name = vm[-1].group(1)
                body, start_ln, _ = _extract_braced(stext, v_abs)
                if len(body) > 900:
                    body = body[:900] + "\n  // ...(truncated)"
                block = (
                    f"### {sp.name}:{start_ln} (`{v_name}` emitting `{k_op}`)\n"
                    f"```cpp\n{body}\n```\n"
                )
                if used + len(block) <= max_chars:
                    parts.append(block)
                    used += len(block)
                found_sel = True
                break
            if found_sel and used >= max_chars - 300:
                break
    return "\n".join(parts).strip()
def slice_frontend_nodes(
    v8_root: str | Path,
    node_names: list[str] | tuple[str, ...],
    max_blocks: int,
    max_chars: int,
) -> str:
    root = Path(v8_root)
    by_name = {p.name: p.read_text(encoding="utf-8", errors="ignore") for p in _find_file(root, _FRONTEND_GLOB)}
    parts: list[str] = []
    used = 0
    seen = set()
    for raw in node_names:
        node = re.sub(r"\[.*$", "", str(raw)).strip()
        if node in seen or len(parts) >= max_blocks:
            continue
        seen.add(node)
        sl = by_name["simplified-lowering.cc"]
        m = re.search(rf"\bcase\s+IrOpcode::k{re.escape(node)}\s*:", sl)
        if m:
            body, line = _extract_case_block(sl, m.end(), max_chars=950)
            block = (
                f"### simplified-lowering.cc:{line} (`k{node}`)\n"
                f"```cpp\ncase IrOpcode::k{node}:\n{body}\n```\n"
            )
            if used + len(block) <= max_chars:
                parts.append(block)
                used += len(block)
                continue
        tp = by_name["typer.cc"]
        m = re.search(rf"\bType\s+Typer::Visitor::Type{re.escape(node)}\s*\(", tp)
        if m:
            body, line, _ = _extract_braced(tp, m.start())
            if len(body) > 950:
                body = body[:950] + "\n  // ...(truncated)"
            block = (
                f"### typer.cc:{line} (`Type{node}`)\n"
                f"```cpp\n{body}\n```\n"
            )
            if used + len(block) <= max_chars:
                parts.append(block)
                used += len(block)
    return "\n".join(parts).strip()
_MAGLEV_HELPER_RE = re.compile(r"(?:__\s+|masm->)([A-Z][A-Za-z0-9_]+)\s*\(")
_MAGLEV_BOILERPLATE_HELPERS = frozenset({
    "MacroAssembler", "Bind", "Branch", "Move", "LoadRoot", "Jump",
    "DeoptIf", "EmitEagerDeoptIf", "EmitEagerDeopt", "RecordComment",
    "AllocateStackSpace", "Assert", "Check",
})
_INVARIANT_LINE_RE = re.compile(
    r"\b(?:DCHECK(?:_[A-Z]+)?|SBXCHECK(?:_[A-Z]+)?|CHECK(?:_[A-Z]+)?|Assert[A-Z][A-Za-z0-9_]*)\s*\("
)
def _extract_invariant_lines(code: str, tag: str, seen: set, out: list) -> None:
    for raw_ln in code.splitlines():
        if len(out) >= 14:
            break
        stmt = raw_ln.strip()
        if not stmt or stmt.startswith("//") or stmt.startswith("/*"):
            continue
        if not _INVARIANT_LINE_RE.search(stmt):
            continue
        stmt_clean = re.sub(r"\s+", " ", stmt)[:140]
        key = (tag, stmt_clean)
        if key not in seen:
            seen.add(key)
            out.append(f"- `{tag}`: `{stmt_clean}`")
def _find_maglev_constraints(node: str, ir_sources: list[tuple[str, str]], hdr_text: str) -> str:
    con_pat = re.compile(
        rf"(?:template\s*<[^>]*>\s*)?\bvoid\s+{re.escape(node)}(?:<[^>]*>)?::SetValueLocationConstraints\s*\("
    )
    for _fname, src_text in ir_sources:
        m_con = con_pat.search(src_text)
        if m_con:
            c_body, _, _ = _extract_braced(src_text, m_con.start())
            if len(c_body) > 500:
                c_body = c_body[:500] + "\n  // ...(truncated)"
            return c_body.rstrip() + "\n\n"
    m_cls = re.search(rf"\bclass\s+(?:V8_EXPORT_PRIVATE\s+)?{re.escape(node)}\b[^;]*\{{", hdr_text)
    if m_cls:
        cls_body, _, _ = _extract_braced(hdr_text, m_cls.start())
        m_inline = re.search(r"\bvoid\s+SetValueLocationConstraints\s*\(", cls_body)
        if m_inline:
            c_body, _, _ = _extract_braced(cls_body, m_inline.start())
            if len(c_body) > 500:
                c_body = c_body[:500] + "\n  // ...(truncated)"
            return c_body.rstrip() + "\n\n"
    return ""
def slice_maglev_riscv(
    v8_root: str | Path,
    node_names: list[str] | tuple[str, ...],
    max_chars: int,
) -> str:
    root = Path(v8_root)
    rv_ir_text = (root / "src/maglev/riscv/maglev-ir-riscv.cc").read_text(encoding="utf-8", errors="ignore")
    shared_ir_text = (root / "src/maglev/maglev-ir.cc").read_text(encoding="utf-8", errors="ignore")
    hdr_text = (root / "src/maglev/maglev-ir.h").read_text(encoding="utf-8", errors="ignore")
    asm_texts = [
        (Path(rel).name, (root / rel).read_text(encoding="utf-8", errors="ignore"))
        for rel in ("src/maglev/riscv/maglev-assembler-riscv.cc", "src/maglev/riscv/maglev-assembler-riscv-inl.h")
    ]
    parts: list[str] = []
    used = 0
    helpers_wanted: list[str] = []
    seen_nodes: set[str] = set()
    invariants: list[str] = []
    seen_inv: set[tuple[str, str]] = set()
    _inv_hdr = "### Active DCHECK / SBXCHECK / Assert* Invariants (dcheck_always_on=true targets)\n"
    def _inv_len(items: list[str]) -> int:
        if not items:
            return 0
        return len(_inv_hdr) + len("\n".join(items)) + 2
    for raw in node_names:
        node = re.sub(r"[\[(].*$", "", str(raw)).strip()
        if node in seen_nodes or len(seen_nodes) >= 4:
            continue
        matched_fname = ""
        matched_text = ""
        m_gen = re.search(rf"\bvoid\s+{re.escape(node)}::GenerateCode\s*\(", rv_ir_text)
        if m_gen:
            matched_fname = "maglev-ir-riscv.cc"
            matched_text = rv_ir_text
        else:
            m_gen = re.search(
                rf"(?:template\s*<[^>]*>\s*)?\bvoid\s+{re.escape(node)}(?:<[^>]*>)?::GenerateCode\s*\(",
                shared_ir_text,
            )
            if m_gen:
                matched_fname = "maglev-ir.cc"
                matched_text = shared_ir_text
        if m_gen is None:
            continue
        seen_nodes.add(node)
        gen_body_full, gen_line, _ = _extract_braced(matched_text, m_gen.start())
        gen_body = gen_body_full
        if len(gen_body) > 1200:
            gen_body = gen_body[:1200] + "\n  // ...(truncated)"
        search_order = [(matched_fname, matched_text)]
        if matched_fname != "maglev-ir.cc":
            search_order.append(("maglev-ir.cc", shared_ir_text))
        search_order.append(("maglev-ir.h", hdr_text))
        constr_block = _find_maglev_constraints(node, search_order, hdr_text)
        block = (
            f"### {matched_fname}:{gen_line} (`{node}`)\n"
            f"```cpp\n{constr_block}{gen_body.rstrip()}\n```\n"
        )
        sep = 2 if parts else 0
        temp_inv = list(invariants)
        temp_seen = set(seen_inv)
        if constr_block:
            _extract_invariant_lines(constr_block, f"{node}::Constraints", temp_seen, temp_inv)
        _extract_invariant_lines(gen_body_full, node, temp_seen, temp_inv)
        proj_inv_len = _inv_len(temp_inv)
        if used + sep + len(block) + proj_inv_len <= max_chars:
            invariants = temp_inv
            seen_inv = temp_seen
        elif used + sep + len(block) + _inv_len(invariants) <= max_chars:
            pass
        elif not parts and used + len(block) <= max_chars:
            invariants = []
            seen_inv = set()
        else:
            break
        parts.append(block)
        used += sep + len(block)
        for h in _MAGLEV_HELPER_RE.findall(gen_body_full):
            if h not in helpers_wanted and h not in _MAGLEV_BOILERPLATE_HELPERS:
                helpers_wanted.append(h)
    if helpers_wanted and used + _inv_len(invariants) < max_chars - 350:
        added_h = 0
        for h in helpers_wanted:
            if added_h >= 3 or used + _inv_len(invariants) >= max_chars - 300:
                break
            pat = re.compile(
                rf"(?:^|\n)[ \t]*(?:template\s*<[^;{{}}]*>\s*)?(?:inline\s+)?[A-Za-z0-9_:*&<> \t]+(?:\n[ \t]*)?\bMaglevAssembler::{re.escape(h)}\s*\("
            )
            for fname, atext in asm_texts:
                matched_helper = False
                for mh in pat.finditer(atext):
                    semi = atext.find(";", mh.end())
                    brace = atext.find("{", mh.end())
                    if brace < 0 or (0 <= semi < brace):
                        continue
                    start_pos = mh.start() + (len(mh.group(0)) - len(mh.group(0).lstrip("\r\n")))
                    h_body_full, h_line, _ = _extract_braced(atext, start_pos)
                    h_body = h_body_full
                    if len(h_body) > 850:
                        h_body = h_body[:850] + "\n  // ...(truncated)"
                    block = (
                        f"### {fname}:{h_line} (`MaglevAssembler::{h}`)\n"
                        f"```cpp\n{h_body.rstrip()}\n```\n"
                    )
                    sep = 2 if parts else 0
                    temp_inv = list(invariants)
                    temp_seen = set(seen_inv)
                    _extract_invariant_lines(h_body_full, f"MaglevAssembler::{h}", temp_seen, temp_inv)
                    if used + sep + len(block) + _inv_len(temp_inv) <= max_chars:
                        parts.append(block)
                        used += sep + len(block)
                        invariants = temp_inv
                        seen_inv = temp_seen
                        added_h += 1
                    elif used + sep + len(block) + _inv_len(invariants) <= max_chars:
                        parts.append(block)
                        used += sep + len(block)
                        added_h += 1
                    matched_helper = True
                    break
                if matched_helper:
                    break
    if not parts:
        return ""
    if invariants:
        out = _inv_hdr + "\n".join(invariants) + "\n\n" + "\n\n".join(parts)
        if len(out) <= max_chars:
            return out.strip()
    return "\n\n".join(parts).strip()

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from itertools import cycle
from pathlib import Path
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO))
from engine.llm import Client
from hatcom import v8_dcheck_miner as dminer
from hatcom import v8_maglev_extractor as mext
from hatcom import v8_source_slicer as slicer
SYSTEM_PROMPT = (REPO / "engine" / "prompts" / "system-v8-maglev-riscv.md").read_text(encoding="utf-8")
ROUNDS = 5
HITS = ("tier_diff", "asan_hit", "dcheck_hit", "opt_crash")
BROKEN = ("seed_error", "invalid_verdict")
FINDINGS_DIR = Path("findings-maglev")
RUNS_DIR = Path("maglev-runs")
LOG_JSONL = Path("maglev-log.jsonl")
MAGLEV_BASE_FLAGS = (
    "--allow-natives-syntax", "--no-concurrent-recompilation",
    "--no-turbofan", "--no-maglev",
)
MAGLEV_OPT_FLAGS = (
    "--allow-natives-syntax", "--no-concurrent-recompilation",
    "--no-turbofan", "--maglev",
    "--optimize-on-next-call-optimizes-to-maglev",
)
MAGLEV_TRACE_FLAGS = MAGLEV_OPT_FLAGS + (
    "--trace-opt", "--trace-deopt", "--print-maglev-graph",
)
_DEV_BANNER = "V8 is running with developer-only features enabled. Stability and security will suffer."
_CODE_BLOCK_RE = re.compile(r"```(?:javascript|js)?\s*\n(.*?)```", re.DOTALL)
_VERDICT_OK_RE = re.compile(r"^ok$", re.M)
_VERDICT_SUSPECT_RE = re.compile(r"^SUSPECT\(\d+\)", re.M)
_REQUIRED_TOKENS = (
    "function f",
    "%PrepareFunctionForOptimization",
    "%OptimizeFunctionOnNextCall",
    "Object.is",
    "TIER-DIFF",
    "SUSPECT(",
    "print(",
)
_BANNED_RE = (
    (re.compile(r"\bWasmModuleBuilder\b"), "no wasm in Maglev JS track"),
    (re.compile(r"\bd8\.file\.execute\b"), "standalone JS only"),
    (re.compile(r"\bMath\.random\b|\bDate\b|\bsetTimeout\b"), "non-determinism"),
    (re.compile(r"\bconsole\.log\b"), "use print()"),
    (re.compile(r"%DebugPrint\b"), "non-deterministic heap address output"),
    (re.compile(r"\beval\b|\bnew Function\b|\brequire\s*\("), "no dynamic code"),
    (re.compile(r"%GetOptimizationStatus\b"), "tier-dependent output"),
)
_ASAN_RE = (
    ("heap-buffer-overflow", re.compile(r"heap-buffer-overflow", re.I)),
    ("stack-buffer-overflow", re.compile(r"stack-buffer-overflow", re.I)),
    ("heap-use-after-free", re.compile(r"(?:heap-)?use-after-free", re.I)),
    ("use-after-poison", re.compile(r"use-after-poison", re.I)),
    ("container-overflow", re.compile(r"container-overflow", re.I)),
    ("double-free", re.compile(r"attempting double-free", re.I)),
    ("SEGV", re.compile(r"ERROR: AddressSanitizer: SEGV|Segmentation fault", re.I)),
    ("ABRT", re.compile(r"ERROR: AddressSanitizer: ABRT|Fatal error|CHECK failed|DCHECK failed", re.I)),
    ("ILL", re.compile(r"ERROR: AddressSanitizer: ILL|Illegal instruction", re.I)),
    ("BUS", re.compile(r"ERROR: AddressSanitizer: BUS|Bus error", re.I)),
    ("FPE", re.compile(r"ERROR: AddressSanitizer: FPE|Floating point exception", re.I)),
)
_DCHECK_RE = (
    ("SBXCHECK", re.compile(r"Sandbox check failed|SBXCHECK failed", re.I)),
    ("DCHECK", re.compile(r"Debug check failed|DCHECK failed", re.I)),
    ("CHECK", re.compile(r"(?:^|#\s*)Check failed|Fatal error in", re.I | re.M)),
    ("UNREACHABLE", re.compile(r"\bUNREACHABLE\b|Fatal error.*unreachable", re.I)),
)
def detect_asan_or_fatal(text: str) -> str:
    for name, rx in _ASAN_RE:
        if rx.search(text):
            return name
    if "AddressSanitizer" in text and "ERROR" in text:
        return "asan-error"
    return ""
def detect_dcheck(text: str) -> str:
    for name, rx in _DCHECK_RE:
        if rx.search(text):
            return name
    return ""
def validate_js(js: str) -> tuple[bool, str]:
    if len(js.splitlines()) > 190:
        return False, f"seed too long ({len(js.splitlines())} lines > 190)"
    for tok in _REQUIRED_TOKENS:
        if tok not in js:
            return False, f"missing required token: {tok}"
    for rx, why in _BANNED_RE:
        m = rx.search(js)
        if m:
            return False, f"banned construct ({why}): {m.group(0)}"
    return True, ""
def parse_llm_response(raw: str) -> dict:
    obs_m = re.search(r"OBSERVATION:\s*(.+)", raw)
    hyp_m = re.search(r"HYPOTHESIS:\s*(.+)", raw)
    str_m = re.search(r"STRATEGY:\s*([A-Za-z0-9_-]+)", raw)
    code_m = _CODE_BLOCK_RE.search(raw)
    return {
        "observation": obs_m.group(1).strip() if obs_m else "",
        "hypothesis": hyp_m.group(1).strip() if hyp_m else "",
        "strategy": str_m.group(1).strip() if str_m else "unknown",
        "js": code_m.group(1).strip() if code_m else "",
    }
def _strip_banner(stdout: str) -> str:
    return "\n".join(ln for ln in stdout.splitlines() if ln.strip() != _DEV_BANNER).strip()
def extract_deopt_summary(trace_out: str, trace_err: str) -> list[str]:
    combined = trace_out + "\n" + trace_err
    hits, seen = [], set()
    for ln in combined.splitlines():
        low = ln.lower()
        if any(k in low for k in ("[bailout", "deoptimiz", "bailout (", "eager", "lazy deopt")):
            s = ln.strip()
            if s and s not in seen and "↳ lazy @" not in s and "↱ eager @" not in s:
                seen.add(s)
                hits.append(s[:180])
                if len(hits) >= 16:
                    break
    return hits
def judge_probe(probe: dict) -> tuple[str, str]:
    b_rc, o_rc = probe["base_rc"], probe["opt_rc"]
    b_out = _strip_banner(probe["base_out"])
    o_out = _strip_banner(probe["opt_out"])
    b_err, o_err = probe["base_err"], probe["opt_err"]
    b_combined = b_err + "\n" + b_out
    o_combined = o_err + "\n" + o_out
    b_asan = detect_asan_or_fatal(b_combined)
    o_asan = detect_asan_or_fatal(o_combined)
    b_dcheck = detect_dcheck(b_combined)
    o_dcheck = detect_dcheck(o_combined)
    if b_rc != 0:
        if b_rc == 124:
            return "seed_error", "base (Ignition) timed out — shrink loops"
        if b_dcheck and "runtime-test" not in b_combined and "d8.cc" not in b_combined:
            return "dcheck_hit", f"Ignition/Runtime {b_dcheck} (base rc={b_rc}): {(b_err or b_out).strip()[:280]}"
        snip = (b_err or b_out).strip().splitlines()[:5]
        return "seed_error", f"base rc={b_rc}: " + " | ".join(snip)
    if "AddressSanitizer" in o_combined and o_asan and not b_asan:
        return "asan_hit", f"Maglev-only {o_asan} (rc={o_rc}): {(o_err or o_out).strip()[:280]}"
    if o_dcheck and not b_dcheck:
        return "dcheck_hit", f"Maglev-only {o_dcheck} (rc={o_rc}): {(o_err or o_out).strip()[:280]}"
    if o_asan and not b_asan:
        return "asan_hit", f"Maglev-only {o_asan} (rc={o_rc}): {(o_err or o_out).strip()[:280]}"
    if o_rc != 0:
        if o_rc == 124:
            return "opt_crash", "Maglev tier timed out while Ignition base passed (infinite loop miscompile?)"
        snip = (o_err or o_out).strip().splitlines()[:6]
        return "opt_crash", f"Maglev-only rc={o_rc} while base passed: " + " | ".join(snip)
    if "TIER-DIFF" in b_out or _VERDICT_SUSPECT_RE.search(b_out):
        dl = [ln for ln in b_out.splitlines() if "TIER-DIFF" in ln or "SUSPECT(" in ln][:4]
        return (
            "seed_error",
            "non-deterministic or invalid comparator (Ignition base failed self-diff; "
            "never compare fresh objects/arrays by reference with Object.is — return primitives/strings): "
            + " ; ".join(dl),
        )
    if "TIER-DIFF" in o_out or _VERDICT_SUSPECT_RE.search(o_out):
        dl = [ln for ln in o_out.splitlines() if "TIER-DIFF" in ln or "SUSPECT(" in ln][:6]
        return "tier_diff", "in-band Maglev TIER-DIFF: " + " ; ".join(dl)
    if b_out != o_out:
        return "tier_diff", f"base.out != maglev.out | base={b_out[:140]!r} vs opt={o_out[:140]!r}"
    if not _VERDICT_OK_RE.search(o_out):
        return "invalid_verdict", f"rc=0 but missing ok/SUSPECT line (stdout={o_out[:140]!r})"
    return "ok", ""
def _run_d8(cmd: list[str], cwd: str, timeout_s: int) -> tuple[int, str, str]:
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s, cwd=cwd)
        return done.returncode, done.stdout, done.stderr
    except subprocess.TimeoutExpired as e:
        return 124, e.stdout if isinstance(e.stdout, str) else "", e.stderr if isinstance(e.stderr, str) else ""
def run_probe(js_code: str, d8_path: str, work: Path, want_trace: bool = True) -> dict:
    start = time.monotonic()
    work = Path(os.path.abspath(work))
    seed = work / "seed.js"
    seed.write_text(js_code, encoding="utf-8")
    base_rc, base_out, base_err = _run_d8([d8_path, *MAGLEV_BASE_FLAGS, str(seed)], str(work), 60)
    opt_rc, opt_out, opt_err = _run_d8([d8_path, *MAGLEV_OPT_FLAGS, str(seed)], str(work), 60)
    if want_trace and base_rc == 0:
        trace_rc, trace_out, trace_err = _run_d8([d8_path, *MAGLEV_TRACE_FLAGS, str(seed)], str(work), 60)
    else:
        trace_rc, trace_out, trace_err = -1, "", ""
    for name, text in (("base.out", base_out), ("opt.out", opt_out), ("trace.out", trace_out), ("trace.err", trace_err)):
        (work / name).write_text(text, encoding="utf-8")
    return {"base_rc": base_rc, "opt_rc": opt_rc, "trace_rc": trace_rc, "base_out": base_out, "base_err": base_err, "opt_out": opt_out, "opt_err": opt_err, "trace_out": trace_out, "trace_err": trace_err, "elapsed_s": round(time.monotonic() - start, 2)}
def confirm_hit(js_code: str, d8_path: str) -> tuple[int, str]:
    hits, detail = 0, ""
    for _ in range(3):
        with tempfile.TemporaryDirectory(prefix="hatcom_mg_") as tmp:
            verdict, why = judge_probe(run_probe(js_code, d8_path, Path(tmp), want_trace=False))
        if verdict in HITS:
            hits, detail = hits + 1, f"{verdict}: {why}"
    return hits, detail
def _regenerate_inbox(findings_dir: Path) -> None:
    recs = [json.loads(ln) for ln in (findings_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
    lines = ["# RISC-V64 Maglev Findings Inbox", "", f"{len(recs)} archived signal(s) (newest last).", ""]
    for r in recs:
        badge = "CONFIRMED" if r["confirmed"] else "FLAKE"
        lines.append(f"- **[{badge} | {r['verdict']}]** `{r['id']}` (session `{r['session']}`, round {r['round']}, {r['ts']})")
        lines.append(f"  - confirm: `{r['confirm_hits']}/{r['confirm_rounds']}` | {r['detail'][:260]}")
        if r["hypothesis"]:
            lines.append(f"  - hypothesis: {r['hypothesis'][:220]}")
        lines.append(f"  - repro: `{r['repro_path']}`")
    (findings_dir / "INBOX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
def archive_finding(session_name: str, round_idx: int, verdict: str, detail: str, js_code: str, maglev_brief: str, trace_raw: str, hypothesis: str, confirm_hits: int) -> Path:
    folder = FINDINGS_DIR / f"{time.strftime('%Y%m%d_%H%M%S')}_{session_name}_r{round_idx}_{verdict}"
    folder.mkdir(parents=True)
    (folder / "repro.js").write_text(js_code, encoding="utf-8")
    (folder / "maglev_graph.md").write_text(maglev_brief, encoding="utf-8")
    (folder / "trace_raw.txt").write_text(trace_raw, encoding="utf-8")
    _log_jsonl(FINDINGS_DIR / "findings.jsonl", {"id": folder.name, "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": round_idx, "verdict": verdict, "confirmed": confirm_hits == 3, "confirm_hits": confirm_hits, "confirm_rounds": 3, "detail": detail[:500], "hypothesis": hypothesis[:300], "repro_path": str(folder / "repro.js")})
    _regenerate_inbox(FINDINGS_DIR)
    return folder
def build_bootstrap_invariant_prompt(target: dict) -> str:
    dossier = dminer.format_invariant_dossier(target, max_chars=4400)
    callers = ", ".join(target["caller_nodes"]) or target["func"]
    parts = [
        f"## Bootstrap Invariant-First RISC-V64 Maglev Attack — `{target['id']}`",
        dossier,
        (
            "### Task — 2-Step Invariant Falsification\n"
            f"1. **Reachability**: Write standalone JS + warmup so Maglev compiles and executes `{target['func']}` "
            f"(confirm `{callers}` or the target path is active in `--print-maglev-graph`).\n"
            "2. **Falsification**: Craft edge inputs, `makeEnv()` re-entrant transitions (map/elements/ContextCell/TypedArray/RAB), "
            "Phi untagging, unsigned/spilled Word32 producers, Float16/DataView accesses, or register-aliasing shapes that violate "
            "the `>>>`-marked `DCHECK` / `SBXCHECK` / `Assert*` condition (triggering `dcheck_hit` or `tier_diff`).\n"
            "Follow all Hard Oracle Rules (`function f(...)`, `makeEnv()` per call if mutating, `Object.is` self-diff) and output "
            "ONLY: OBSERVATION, HYPOTHESIS, STRATEGY, ```javascript."
        ),
    ]
    return "\n\n".join(parts)
def build_iteration_prompt(
    round_idx: int, max_rounds: int, current_js: str, maglev_brief: str,
    delta_line: str, deopt_lines: list[str], source_slice: str,
    history: list[dict], target_note: str = "", steering_note: str = "",
    reach_summary: str = "", pinned_dossier: str = "",
) -> str:
    parts = [f"## Round {round_idx}/{max_rounds} — RISC-V64 Maglev White-Box Feedback"]
    if target_note:
        parts.append(f"### Campaign Target Focus\n{target_note}")
    if steering_note:
        parts.append(f"### Search Steering Directive (FOLLOW THIS)\n{steering_note}")
    if reach_summary:
        parts.append(f"### Target Reachability Feedback\n{reach_summary}")
    parts.append(f"### Round-over-Round Delta\n{delta_line}")
    if deopt_lines:
        parts.append("### Runtime Deopt Trace (`--trace-deopt`)\n```text\n" + "\n".join(deopt_lines) + "\n```")
    else:
        parts.append("### Runtime Deopt Trace (`--trace-deopt`)\n(no bailout events — Maglev code ran straight through)")
    parts.append(maglev_brief)
    if pinned_dossier:
        parts.append(f"### Pinned Target Invariant C++ Dossier (DO NOT drift away from this!)\n{pinned_dossier}")
    if source_slice:
        parts.append("### 3. Real `src/maglev/riscv/` + `maglev-ir.cc` C++ Source for Active Nodes\n" + source_slice)
    if history:
        hl = [
            f"- R{h['round']} [{h['strategy']}] score={h['score']} q={h['quality']} "
            f"reach={'Y' if h.get('reached', True) else 'N'} deopts={h['deopts']} | {h['hypothesis'][:120]}"
            for h in history[-4:]
        ]
        parts.append("### Previous Rounds (DO NOT repeat stalled strategies)\n" + "\n".join(hl))
    parts.append("### Current JS Seed (Ignition and Maglev currently agreed)\n```javascript\n" + current_js.strip() + "\n```")
    parts.append(
        "### Your Task for Next Round\n"
        "Inspect the Maglev post-regalloc graph, RV64 registers/spills/GapMoves, deopts, and `maglev-ir-riscv.cc` C++ above. "
        "Propose ONE sharper structural mutation to break a Maglev RISC-V64 assumption (remember `makeEnv()` lets you safely "
        "use re-entrant side effects, detach, map transitions, and length shrinks with zero false positives!). "
        "Output OBSERVATION, HYPOTHESIS, STRATEGY, and one ```javascript block."
    )
    return "\n\n".join(parts)
def _log_jsonl(path: Path, rec: dict) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
def ask(prompt: str, client: Client, client_low: Client) -> tuple[str | None, str, str]:
    for attempt in range(1, 4):
        response = parse_llm_response((client if attempt < 3 else client_low).generate(SYSTEM_PROMPT, prompt))
        ok, why = validate_js(response["js"])
        if ok:
            return response["js"], response["strategy"], response["hypothesis"] or "(no hypothesis text)"
        print(f"  rejected: {why}", flush=True)
        prompt += f"\n\n### Gate-0 Rejection Feedback\n{why}. Fix and re-output."
    return None, "", ""
def repair(js: str, verdict: str, detail: str, d8_path: str, work: Path, client_low: Client, prefix: str, instruction: str):
    probe = None
    for attempt in range(1, 3):
        print(f"  repair {attempt}/2", flush=True)
        prompt = f"{prefix} `{verdict}`:\n{detail}\n\nPrevious JS:\n```javascript\n{js}\n```\n\n{instruction}"
        fixed = parse_llm_response(client_low.generate(SYSTEM_PROMPT, prompt))
        ok, detail = validate_js(fixed["js"])
        if ok:
            js = fixed["js"]
            probe = run_probe(js, d8_path, work)
            verdict, detail = judge_probe(probe)
            print(f"  repair {attempt}/2: {verdict} {detail[:120]}", flush=True)
        else:
            detail = f"GATE0 rejected repair: {detail}"
        if verdict not in BROKEN:
            return js, probe, verdict, detail, True
    return js, probe, verdict, detail, False
@dataclass
class State:
    round: int
    quality: int
    score: int
    js: str
    mg: dict
    brief: str
    deopts: list
    reach: dict
def not_compiled():
    return (
        "TARGET NOT COMPILED: `function f` was NOT compiled by Maglev! "
        "Ensure `%PrepareFunctionForOptimization(f)` + warmup + `%OptimizeFunctionOnNextCall(f)` executes `f` cleanly."
    )
def drift_note(r, last_strategy, lost_desc, reach, best_state):
    return (
        f"DRIFT ROLLBACK: R{r} (`{last_strategy}`) drifted off-target and LOST {lost_desc} ({reach['summary']}). "
        f"Reverted to on-target R{best_state.round}. DO NOT abandon the target node/invariant — stay inside it and push harder!"
    )
def phase1(reach):
    return (
        f"PHASE 1 — REACH TARGET FIRST: Maglev compiled `f` but has NOT reached target yet ({reach['summary']}). "
        "Simplify/reshape `f` and its warmup feedback so Maglev emits the exact target node(s)/structure BEFORE adding extra attacks!"
    )
def phase2a(reach, deopt_lines):
    return (
        f"PHASE 2A — BYPASS EAGER DEOPT: Target is in the Maglev graph ({reach['summary']}), but "
        f"{len(deopt_lines)} runtime deopt(s) fired! Adjust warmup/input guards so boundary values execute through the compiled target path."
    )
def phase2b(r, quality, reach):
    return (
        f"PHASE 2B — TARGET REACHED! FALSIFY INVARIANT (R{r}, quality={quality}, {reach['summary']}): "
        "Keep the target active and sharpen boundary inputs, register aliasing, spills, or `makeEnv()` re-entrancy to trigger `dcheck_hit` or `tier_diff`!"
    )
def breakthrough(r, quality, score, mg):
    return (
        f"BREAKTHROUGH on R{r} (quality climbed to {quality}, score={score}, spills={mg['spills']}, "
        f"untagged_phis={len(mg['untagged_phis'])})! STAY on this core Maglev seam and DIG DEEPER — "
        "push harder to turn it into a real TIER-DIFF, DCHECK, or ASAN crash before switching classes."
    )
def rollback_note(r, last_strategy, quality, best_state):
    return (
        f"ROLLBACK: R{r} (`{last_strategy}`) regressed quality ({quality} vs best {best_state.quality} @ R{best_state.round}). "
        f"Reverted to R{best_state.round}. Do NOT repeat `{last_strategy}` — attack from a sharper angle."
    )
def stall_at_target(stall_rounds, best_state, reach):
    return (
        f"STALL ({stall_rounds} rounds at target quality={best_state.quality}): KEEP target active ({reach['summary']}), "
        "and make a sharp `structural_pivot` around it (re-entrant `valueOf`/getter via `makeEnv()`, HoleyFloat64 Phi, "
        "or heavy RV64 register-spill + late deopt)."
    )
def stall_blind(stall_rounds, best_state):
    return (
        f"STALL ({stall_rounds} rounds without beating quality={best_state.quality}): "
        "make a bold `structural_pivot` (re-entrant `valueOf`/getter via `makeEnv()`, HoleyFloat64 Phi, "
        "or heavy RV64 register-spill + late deopt)."
    )
def steer(cur: State, reach: dict, best: State | None, stall: int, strategy: str) -> tuple[str, State, State | None, int]:
    has_spec, reached = reach["has_spec"], reach["reached"]
    blocked = has_spec and reach["deopt_blocked"]
    if not cur.mg["compiled"]:
        return not_compiled(), best if best is not None and best.mg["compiled"] else cur, best, stall + 1
    if has_spec and not reached and best is not None and best.reach["reached"]:
        lost = []
        if best.reach["matched_nodes"]:
            lost.append("nodes=" + ",".join(best.reach["matched_nodes"][:4]))
        if best.reach["matched_preds"]:
            lost.append("preds=" + ",".join(best.reach["matched_preds"][:4]))
        lost = " ".join(lost) or "target pattern"
        print(f"  drift: R{cur.round} lost {lost}, back to R{best.round}", flush=True)
        return drift_note(cur.round, strategy, lost, reach, best), best, best, stall + 1
    if has_spec and not reached:
        if best is None or cur.quality > best.quality:
            stall, best = stall + 1 if best is None else 0, cur
        else:
            stall += 1
        return phase1(reach), cur, best, stall
    newly_reached = has_spec and (best is None or not best.reach["reached"])
    had_best = best is not None
    if best is None or newly_reached or cur.quality > best.quality:
        best, stall = cur, 0
        if blocked:
            note = phase2a(reach, cur.deopts)
        elif has_spec:
            note = phase2b(cur.round, cur.quality, reach)
        elif had_best:
            note = breakthrough(cur.round, cur.quality, cur.score, cur.mg)
        else:
            note = ""
        return note, cur, best, stall
    if cur.quality < int(best.quality * 0.6) and best.quality >= 8:
        print(f"  rollback: R{cur.round} quality {cur.quality} < best {best.quality} at R{best.round}", flush=True)
        return rollback_note(cur.round, strategy, cur.quality, best), best, best, stall + 1
    stall += 1
    if blocked:
        return phase2a(reach, cur.deopts), cur, best, stall
    if stall >= 2:
        return (stall_at_target(stall, best, reach) if has_spec else stall_blind(stall, best)), cur, best, stall
    return "", cur, best, stall
def hunt_maglev_session(session_name: str, initial_js: str, d8_path: str, v8_src: str, target_note: str, focus_nodes: list[str], reach_spec: dict, pinned_dossier: str, client: Client, client_low: Client) -> int:
    session = RUNS_DIR / f"{time.strftime('%Y%m%d_%H%M%S')}_{session_name}"
    session.mkdir(parents=True)
    print(f"\n== {session_name}, {ROUNDS} rounds ==", flush=True)
    js, strategy, hypothesis = initial_js, "bootstrap", "(initial seed)"
    prev = best = None
    stall, history, confirmed = 0, [], 0
    for r in range(1, ROUNDS + 1):
        work = session / f"r{r:02d}"
        work.mkdir()
        probe = run_probe(js, d8_path, work)
        verdict, detail = judge_probe(probe)
        print(f"R{r}/{ROUNDS} {verdict} ({probe['elapsed_s']}s) {detail[:140]}", flush=True)
        if verdict in BROKEN:
            js, probe, verdict, detail, repaired = repair(js, verdict, detail, d8_path, work, client_low, "Your JS failed on RISC-V64 Ignition baseline with", "Fix ONLY this error while keeping your Maglev attack and self-differential skeleton.")
            if not repaired:
                _log_jsonl(LOG_JSONL, {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": r, "verdict": verdict, "detail": detail[:240]})
                break
        trace = probe["trace_out"] + "\n" + probe["trace_err"]
        mg = mext.extract_maglev_graph(trace)
        brief = mext.format_maglev_brief(mg)
        (work / "maglev.md").write_text(brief, encoding="utf-8")
        delta = mext.diff_maglev(prev, mg)
        deopts = extract_deopt_summary(probe["trace_out"], probe["trace_err"])
        reach = mext.evaluate_target_reach(mg, deopts, reach_spec)
        quality = mext.maglev_quality_score(mg, len(deopts), reach)
        print(f"  graph: compiled={mg['compiled']} score={mg['score']} quality={quality} deopts={len(deopts)} reach={reach['summary']}", flush=True)
        if verdict in HITS:
            hits, hit_detail = confirm_hit(js, d8_path)
            folder = archive_finding(session_name, r, verdict, hit_detail or detail, js, brief, trace, hypothesis, hits)
            confirmed += hits == 3
            print(f"  candidate: {hits}/3 confirmed, archived to {folder}", flush=True)
            _log_jsonl(LOG_JSONL, {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": r, "verdict": verdict, "confirmed": hits == 3, "confirm": f"{hits}/3", "score": mg["score"], "quality": quality, "nodes": mg["interesting_nodes"][:15], "target_reached": reach["reached"], "hypothesis": hypothesis, "archive": str(folder)})
            if hits == 3:
                break
        _log_jsonl(LOG_JSONL, {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": r, "verdict": verdict, "compiled": mg["compiled"], "score": mg["score"], "quality": quality, "by_rule": mg["by_rule"], "spills": mg["spills"], "gap_moves": mg["gap_moves"], "untagged_phis": len(mg["untagged_phis"]), "deopt_events": len(deopts), "target_reached": reach["reached"], "reach_matched": reach["matched_nodes"][:6], "reach_missing": reach["missing_nodes"][:6], "nodes": mg["interesting_nodes"][:16], "strategy": strategy, "hypothesis": hypothesis})
        history.append({"round": r, "strategy": strategy, "hypothesis": hypothesis, "score": mg["score"], "quality": quality, "reached": reach["reached"], "deopts": len(deopts)})
        note, base, best, stall = steer(State(r, quality, mg["score"], js, mg, brief, deopts, reach), reach, best, stall, strategy)
        prev = base.mg
        if r == ROUNDS:
            break
        nodes = list(dict.fromkeys(focus_nodes + base.mg["interesting_nodes"]))
        prompt = build_iteration_prompt(round_idx=r, max_rounds=ROUNDS, current_js=base.js, maglev_brief=base.brief, delta_line=delta, deopt_lines=base.deopts, source_slice=slicer.slice_maglev_riscv(v8_src, nodes, 3200), history=history, target_note=target_note, steering_note=note, reach_summary=base.reach["summary"] if base.reach["has_spec"] else "", pinned_dossier=pinned_dossier)
        js, strategy, hypothesis = ask(prompt, client, client_low)
        if js is None:
            print("  stop: no valid test after 3 tries", flush=True)
            break
        print(f"  model: {strategy} | {hypothesis[:130]}", flush=True)
    return confirmed
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--v8-src", required=True)
    ap.add_argument("--local-d8", default="")
    ap.add_argument("--list-invariants", action="store_true")
    ap.add_argument("--invariant", default="", help="run the first target whose id, function or statement contains QUERY")
    ap.add_argument("--dcheck-campaign", action="store_true")
    args = ap.parse_args()
    if args.list_invariants:
        for idx, t in enumerate(dminer.mine_maglev_invariants(args.v8_src, limit=80), 1):
            callers = ",".join(t["caller_nodes"]) or "-"
            rec = "RECENT" if t["recent"] else "-"
            print(f"#{idx:02d} [{t['score']:2d} | {t['tier']:13s} | {rec:6s}] {t['file']}:{t['first_line']} {t['func']} (callers={callers}) | {t['invariants'][0]['stmt'][:85]}")
        return 0
    if not args.local_d8 or not (args.invariant or args.dcheck_campaign):
        ap.error("pass --local-d8 and either --invariant QUERY or --dcheck-campaign")
    d8_path = os.path.abspath(args.local_d8)
    client, client_low = Client("medium"), Client("low")
    def run_target(target: dict, suffix: str) -> int:
        js, _, _ = ask(build_bootstrap_invariant_prompt(target), client, client_low)
        if js is None:
            return 0
        tag = re.sub(r"[^A-Za-z0-9_]+", "_", target["func"]).strip("_")[:40]
        callers = ", ".join(target["caller_nodes"]) or "-"
        stmts = "; ".join(inv["stmt"] for inv in target["invariants"][:4])
        target_note = f"Invariant-First Target `{target['file']}:{target['first_line']}` in `{target['func']}` (callers: `{callers}`). Break: {stmts}"
        return hunt_maglev_session(f"inv_{tag}{suffix}", js, d8_path, args.v8_src, target_note, list(target["caller_nodes"]), target["reach_spec"], dminer.format_invariant_dossier(target, max_chars=2200), client, client_low)
    if args.invariant:
        query = args.invariant.lower()
        targets = [t for t in dminer.mine_maglev_invariants(args.v8_src, limit=200) if query in (t["id"] + " " + t["file"] + " " + t["func"] + " " + " ".join(inv["stmt"] for inv in t["invariants"])).lower()]
        if not targets:
            ap.error(f"no target matches {args.invariant!r}")
        return 2 if run_target(targets[0], "") else 0
    targets = dminer.mine_maglev_invariants(args.v8_src, limit=80)
    print(f"campaign: {len(targets)} targets, Ctrl-C to stop", flush=True)
    confirmed = 0
    try:
        for done, t in enumerate(cycle(targets), 1):
            try:
                confirmed += run_target(t, f"_dc{done}")
            except Exception as exc:
                print(f"campaign: session #{done} ({t['id']}) failed: {exc}", flush=True)
    except KeyboardInterrupt:
        print("\ncampaign stopped", flush=True)
        return 130
    return 2 if confirmed else 0
if __name__ == "__main__":
    raise SystemExit(main())

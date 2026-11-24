import argparse
import json
import os
import re
import shutil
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
from hatcom import v8_seam_extractor as seam_ext
from hatcom import v8_source_slicer as slicer
from hatcom import v8_tier_targets as targets
SYSTEM_PROMPT = (REPO / "engine" / "prompts" / "system-v8-riscv-seam.md").read_text(encoding="utf-8")
ROUNDS = 6
HITS = ("tier_diff", "asan_hit", "opt_crash")
BROKEN = ("seed_error", "invalid_verdict")
FINDINGS_DIR = Path("findings-seam")
RUNS_DIR = Path("seam-runs")
LOG_JSONL = Path("seam-log.jsonl")
SKILLS_DIR = REPO / "skills"
SEEDS_DIR = REPO / "seeds"
BASE_FLAGS = ("--allow-natives-syntax", "--no-concurrent-recompilation", "--no-turbofan", "--no-maglev")
OPT_FLAGS = ("--allow-natives-syntax", "--no-concurrent-recompilation")
TRACE_FLAGS = OPT_FLAGS + ("--trace-turbo", "--trace-deopt")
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
    (re.compile(r"\bWasmModuleBuilder\b"), "no wasm in seam track"),
    (re.compile(r"\bd8\.file\.execute\b"), "standalone JS only"),
    (re.compile(r"\bMath\.random\b|\bDate\b|\bsetTimeout\b"), "non-determinism"),
    (re.compile(r"\bconsole\.log\b"), "use print()"),
    (re.compile(r"%DebugPrint\b"), "non-deterministic heap address output"),
    (re.compile(r"\beval\b|\bnew Function\b|\brequire\s*\("), "no dynamic code"),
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
def detect_asan_or_fatal(text: str) -> str:
    for name, rx in _ASAN_RE:
        if rx.search(text or ""):
            return name
    if "AddressSanitizer" in (text or "") and "ERROR" in (text or ""):
        return "asan-error"
    return ""
def validate_js(js: str) -> tuple[bool, str]:
    if len(js.splitlines()) > 180:
        return False, f"seed too long ({len(js.splitlines())} lines > 180)"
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
    js = code_m.group(1).strip() if code_m else ""
    return {
        "observation": obs_m.group(1).strip() if obs_m else "",
        "hypothesis": hyp_m.group(1).strip() if hyp_m else "",
        "strategy": str_m.group(1).strip() if str_m else "unknown",
        "js": js,
    }
def _strip_banner(stdout: str) -> str:
    lines = [ln for ln in stdout.splitlines() if ln.strip() != _DEV_BANNER]
    return "\n".join(lines).strip()
def extract_deopt_summary(trace_out: str, trace_err: str) -> list[str]:
    combined = trace_out + "\n" + trace_err
    hits: list[str] = []
    seen: set[str] = set()
    for ln in combined.splitlines():
        low = ln.lower()
        if any(k in low for k in ("[bailout", "deoptimiz", "bailout (", "eager", "lazy deopt")):
            s = ln.strip()
            if s and s not in seen:
                seen.add(s)
                hits.append(s[:180])
                if len(hits) >= 16:
                    break
    return hits
def judge_probe(probe: dict) -> tuple[str, str]:
    b_rc = probe["base_rc"]
    o_rc = probe["opt_rc"]
    b_out = _strip_banner(probe["base_out"])
    o_out = _strip_banner(probe["opt_out"])
    b_err = probe["base_err"]
    o_err = probe["opt_err"]
    b_asan = detect_asan_or_fatal(b_err + "\n" + b_out)
    o_asan = detect_asan_or_fatal(o_err + "\n" + o_out)
    if b_rc != 0:
        if b_rc == 124:
            return "seed_error", "base (Ignition) timed out - shrink loop count"
        err_snip = (b_err or b_out).strip().splitlines()[:5]
        return "seed_error", f"base rc={b_rc}: " + " | ".join(err_snip)
    if o_asan and not b_asan:
        return "asan_hit", f"opt-only {o_asan} (rc={o_rc}): {(o_err or o_out).strip()[:280]}"
    if o_rc != 0:
        if o_rc == 124:
            return "opt_crash", "opt tier timed out while Ignition base passed (infinite loop miscompile?)"
        err_snip = (o_err or o_out).strip().splitlines()[:6]
        return "opt_crash", f"opt-only rc={o_rc} while base passed: " + " | ".join(err_snip)
    if "TIER-DIFF" in o_out or _VERDICT_SUSPECT_RE.search(o_out):
        diff_lines = [ln for ln in o_out.splitlines() if "TIER-DIFF" in ln or "SUSPECT(" in ln][:6]
        return "tier_diff", "in-band self-report: " + " ; ".join(diff_lines)
    if b_out != o_out:
        return "tier_diff", f"base.out != opt.out | base={b_out[:140]!r} vs opt={o_out[:140]!r}"
    if not _VERDICT_OK_RE.search(o_out):
        return "invalid_verdict", f"rc=0 but missing 'ok'/'SUSPECT(n)' line (stdout={o_out[:140]!r})"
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
    base_rc, base_out, base_err = _run_d8([d8_path, *BASE_FLAGS, str(seed)], str(work), 60)
    opt_rc, opt_out, opt_err = _run_d8([d8_path, *OPT_FLAGS, str(seed)], str(work), 60)
    if want_trace and base_rc == 0:
        trace_rc, trace_out, trace_err = _run_d8([d8_path, *TRACE_FLAGS, str(seed)], str(work), 90)
    else:
        trace_rc, trace_out, trace_err = -1, "", ""
    return {"base_rc": base_rc, "opt_rc": opt_rc, "trace_rc": trace_rc, "base_out": base_out, "base_err": base_err, "opt_out": opt_out, "opt_err": opt_err, "trace_out": trace_out, "trace_err": trace_err, "elapsed_s": round(time.monotonic() - start, 2), "turbo_jsons": sorted(str(p) for p in work.glob("turbo-*.json"))}
def confirm_hit(js_code: str, d8_path: str) -> tuple[int, str]:
    hits, detail = 0, ""
    for _ in range(3):
        with tempfile.TemporaryDirectory(prefix="hatcom_seam_") as tmp:
            verdict, why = judge_probe(run_probe(js_code, d8_path, Path(tmp), want_trace=False))
        if verdict in HITS:
            hits, detail = hits + 1, f"{verdict}: {why}"
    return hits, detail
def _regenerate_inbox(findings_dir: Path) -> None:
    recs = [json.loads(ln) for ln in (findings_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
    lines = ["# RISC-V64 Seam Findings Inbox", "", f"{len(recs)} archived signal(s) (newest last).", ""]
    for r in recs:
        badge = "CONFIRMED" if r["confirmed"] else "FLAKE"
        lines.append(f"- **[{badge} | {r['verdict']}]** `{r['id']}` (session `{r['session']}`, round {r['round']}, {r['ts']})")
        lines.append(f"  - confirm: `{r['confirm_hits']}/{r['confirm_rounds']}` | {r['detail'][:260]}")
        if r["hypothesis"]:
            lines.append(f"  - hypothesis: {r['hypothesis'][:220]}")
        lines.append(f"  - repro: `{r['repro_path']}`")
    (findings_dir / "INBOX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
def archive_finding(session_name: str, round_idx: int, verdict: str, detail: str, js_code: str, seam_brief: str, hypothesis: str, confirm_hits: int, turbo_jsons: list[str]) -> Path:
    folder = FINDINGS_DIR / f"{time.strftime('%Y%m%d_%H%M%S')}_{session_name}_r{round_idx}_{verdict}"
    folder.mkdir(parents=True)
    (folder / "repro.js").write_text(js_code, encoding="utf-8")
    (folder / "seam.md").write_text(seam_brief, encoding="utf-8")
    for jp in turbo_jsons:
        shutil.copy2(jp, folder / Path(jp).name)
    _log_jsonl(FINDINGS_DIR / "findings.jsonl", {"id": folder.name, "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": round_idx, "verdict": verdict, "confirmed": confirm_hits == 3, "confirm_hits": confirm_hits, "confirm_rounds": 3, "detail": detail[:500], "hypothesis": hypothesis[:300], "repro_path": str(folder / "repro.js")})
    _regenerate_inbox(FINDINGS_DIR)
    return folder
def build_iteration_prompt(
    round_idx: int,
    max_rounds: int,
    current_js: str,
    seam_brief: str,
    delta_line: str,
    deopt_lines: list[str],
    source_slice: str,
    history: list[dict],
    target_note: str = "",
    steering_note: str = "",
) -> str:
    parts = [f"## Round {round_idx}/{max_rounds} — RISC-V64 Front-End × Back-End Seam Feedback"]
    if target_note:
        parts.append(f"### Campaign Target Focus\n{target_note}")
    if steering_note:
        parts.append(f"### Search Steering Directive (FOLLOW THIS)\n{steering_note}")
    parts.append(f"### Round-over-Round Delta\n{delta_line}")
    if deopt_lines:
        parts.append(
            "### Deopt Trace (`--trace-deopt`) — CRITICAL: check if boundary inputs bailed out!\n"
            "```text\n" + "\n".join(deopt_lines) + "\n```"
        )
    else:
        parts.append("### Deopt Trace (`--trace-deopt`)\n(no bailout lines recorded — optimized RISC-V code ran through the sweep)")
    parts.append(seam_brief)
    if source_slice:
        parts.append("### 5. Real V8 C++ Source Slice (ground truth from v8-src)\n" + source_slice)
    if history:
        h_lines = []
        for h in history[-4:]:
            h_lines.append(
                f"- R{h['round']} [{h['strategy']}] pressure={h['pressure']} "
                f"deopts={h['deopts']} | hyp: {h['hypothesis'][:120]}"
            )
        parts.append("### Previous Rounds (DO NOT repeat stalled strategies)\n" + "\n".join(h_lines))
    parts.append("### Current JS Seed (both Ignition and TurboFan currently agreed)\n```javascript\n" + current_js.strip() + "\n```")
    parts.append(
        "### Your Task for Next Round\n"
        "Inspect the front-end hazards, Turboshaft representations, RISC-V64 instructions, deopts, and C++ source above.\n"
        "Identify ONE concrete seam weakness and structurally rewrite `f` / `INPUTS` / warmup to break it on RISC-V64.\n"
        "Follow the exact output format: OBSERVATION, HYPOTHESIS, STRATEGY, and one ```javascript block."
    )
    return "\n\n".join(parts)
def _log_jsonl(path: Path, rec: dict) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
def build_bootstrap_prompt(target: targets.TierTarget, v8_src: str) -> str:
    skill_txt = "\n".join((SKILLS_DIR / f"{target.category}.md").read_text(encoding="utf-8").splitlines()[:110])
    fe_src = slicer.slice_frontend_nodes(v8_src, [target.node], max_blocks=1, max_chars=1500)
    parts = [
        f"## Bootstrap Initial RISC-V64 Seam Seed for Target: `{target.node}` [{target.priority}]",
        f"Category: `{target.category}`",
        "### JS Surfaces\n" + "\n".join(f"- {s}" for s in target.js_surfaces),
        "### Required Boundary Inputs\n" + ", ".join(target.boundaries),
        f"### Vulnerability Note\n{target.note}",
    ]
    parts.append("### Reference Skill\n" + skill_txt)
    if fe_src:
        parts.append("### V8 Frontend Source Anchor\n" + fe_src)
    parts.append(
        "### Task\nGenerate an initial runnable, fast, deterministic self-differential seed targeting "
        f"`{target.node}` on V8 15.4 RISC-V64. Output OBSERVATION, HYPOTHESIS, STRATEGY, and one ```javascript block."
    )
    return "\n\n".join(parts)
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
    pressure: int
    js: str
    seam: dict
    brief: str
    deopts: list
def breakthrough(r, quality, fe_score):
    return (
        f"BREAKTHROUGH on R{r} (seam quality climbed to {quality}, pressure={fe_score})! "
        "STAY on this core seam and DIG DEEPER — do NOT switch to an unrelated bug class. "
        "Push harder to weaponize the eliminated check / missing RV64 extension into a real TIER-DIFF or ASAN crash."
    )
def rollback_note(r, last_strategy, quality, best_state):
    return (
        f"ROLLBACK: your R{r} strategy (`{last_strategy}`) regressed seam quality ({quality} vs best {best_state.quality} on R{best_state.round}). "
        f"Reverted to R{best_state.round} below. Do NOT repeat `{last_strategy}` — attack the R{best_state.round} seam from a sharper angle."
    )
def stall_note(stall_rounds, best_state):
    return (
        f"STALL ({stall_rounds} rounds without beating quality={best_state.quality}): "
        "make a bold `structural_pivot` (new control-flow Phi, loop, monomorphic shape table, or detached TypedArray)."
    )
def steer(cur: State, best: State | None, stall: int, strategy: str):
    if best is None or cur.quality > best.quality:
        return (breakthrough(cur.round, cur.quality, cur.pressure) if best is not None else ""), cur, cur, 0
    if cur.quality < int(best.quality * 0.6) and best.quality >= 8:
        print(f"  rollback: R{cur.round} quality {cur.quality} < best {best.quality} at R{best.round}", flush=True)
        return rollback_note(cur.round, strategy, cur.quality, best), best, best, stall + 1
    stall += 1
    return (stall_note(stall, best) if stall >= 2 else ""), cur, best, stall
def hunt_session(session_name: str, initial_js: str, d8_path: str, v8_src: str, target_note: str, client: Client, client_low: Client) -> int:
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
            js, probe, verdict, detail, repaired = repair(js, verdict, detail, d8_path, work, client_low, "Your previous JS failed on RISC-V64 Ignition baseline with", "Fix ONLY this error while keeping your seam attack hypothesis and the exact self-differential skeleton (`ok` / `SUSPECT(n)`). Follow the required output format.")
            if not repaired:
                print("  abort: cannot repair the test", flush=True)
                _log_jsonl(LOG_JSONL, {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": r, "verdict": verdict, "detail": detail[:240]})
                break
        record = seam_ext.extract_seam(probe["turbo_jsons"])
        brief = seam_ext.format_seam_brief(record)
        (work / "seam.md").write_text(brief, encoding="utf-8")
        delta = seam_ext.diff_seams(prev, record)
        deopts = extract_deopt_summary(probe["trace_out"], probe["trace_err"])
        pressure = record["frontend"]["score"]
        ops = record["backend"]["riscv_opcodes"]
        quality = seam_ext.seam_quality_score(record, len(deopts))
        print(f"  seam: pressure={pressure} quality={quality} rv_ops={len(ops)} deopts={len(deopts)}", flush=True)
        if verdict in HITS:
            hits, hit_detail = confirm_hit(js, d8_path)
            folder = archive_finding(session_name, r, verdict, hit_detail or detail, js, brief, hypothesis, hits, probe["turbo_jsons"])
            confirmed += hits == 3
            print(f"  candidate: {hits}/3 confirmed, archived to {folder}", flush=True)
            _log_jsonl(LOG_JSONL, {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": r, "verdict": verdict, "confirmed": hits == 3, "confirm": f"{hits}/3", "pressure": pressure, "rv_ops": ops[:15], "hypothesis": hypothesis, "archive": str(folder)})
            if hits == 3:
                break
        _log_jsonl(LOG_JSONL, {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "round": r, "verdict": verdict, "pressure": pressure, "by_rule": record["frontend"]["by_rule"], "rv_ops": ops[:15], "deopt_events": len(deopts), "strategy": strategy, "hypothesis": hypothesis})
        history.append({"round": r, "strategy": strategy, "hypothesis": hypothesis, "pressure": pressure, "quality": quality, "deopts": len(deopts)})
        note, base, best, stall = steer(State(r, quality, pressure, js, record, brief, deopts), best, stall, strategy)
        prev = base.seam
        if r == ROUNDS:
            break
        opcodes = base.seam["backend"]["riscv_opcodes"]
        node_names = [h["op"].split(">")[0] for h in base.seam["frontend"]["hazards"][:4]]
        source_slice = "\n\n".join(part for part in (slicer.slice_riscv_opcodes(v8_src, opcodes, 4, 3600), slicer.slice_frontend_nodes(v8_src, node_names, 1, 1400)) if part)
        prompt = build_iteration_prompt(round_idx=r, max_rounds=ROUNDS, current_js=base.js, seam_brief=base.brief, delta_line=delta, deopt_lines=base.deopts, source_slice=source_slice, history=history, target_note=target_note, steering_note=note)
        js, strategy, hypothesis = ask(prompt, client, client_low)
        if js is None:
            print("  stop: no valid test after 3 tries", flush=True)
            break
        print(f"  model: {strategy} | {hypothesis[:130]}", flush=True)
    return confirmed
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--v8-src", required=True)
    ap.add_argument("--local-d8", required=True)
    args = ap.parse_args()
    d8_path = os.path.abspath(args.local_d8)
    client, client_low = Client("medium"), Client("low")
    def run_target(target: targets.TierTarget, session_name: str) -> int:
        js, _, _ = ask(build_bootstrap_prompt(target, args.v8_src), client, client_low)
        if js is None:
            print(f"bootstrap failed for {target.node}", file=sys.stderr)
            return 0
        return hunt_session(session_name, js, d8_path, args.v8_src, f"{target.node} ({target.category}): {target.note}", client, client_low)
    seeds = sorted(SEEDS_DIR.glob("td*.js"), key=lambda p: p.name) + sorted(SEEDS_DIR.glob("tier_*.js"), key=lambda p: p.name)
    queue = [(p.stem, p.read_text(encoding="utf-8"), None) for p in seeds] + [(f"tgt_{t.node}", "", t) for t in targets.TIER_TARGETS.values()]
    confirmed = 0
    try:
        for done, (name, js, target) in enumerate(cycle(queue), 1):
            try:
                confirmed += run_target(target, name) if target is not None else hunt_session(f"{name}_c{done}", js, d8_path, args.v8_src, "", client, client_low)
            except Exception as exc:
                print(f"campaign: session #{done} ({name}) failed: {exc}", flush=True)
    except KeyboardInterrupt:
        print("\ncampaign stopped", flush=True)
        return 130
    return 2 if confirmed else 0
if __name__ == "__main__":
    raise SystemExit(main())

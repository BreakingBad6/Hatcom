import argparse
import hashlib
import http.client
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO))
from hatcom import v8_pass_diff_gdb as pgdb
from hatcom import v8_pass_diff_miner as pminer
SYSTEM_PROMPT_PATH = REPO / "engine" / "prompts" / "system-v8-pass-diff-v2.md"
DEFAULT_API_BASE = os.environ.get("HATCOM_LLM_API_BASE", "https://api.deepseek.com")
DEFAULT_API_KEY = os.environ.get("HATCOM_LLM_API_KEY", "")
DEFAULT_FAST_MODEL = os.environ.get("HATCOM_LLM_FAST_MODEL", "deepseek-flash")
DEFAULT_HEAVY_MODEL = os.environ.get("HATCOM_LLM_HEAVY_MODEL", "deepseek-reasoner")
DEFAULT_API_FORMAT = os.environ.get("HATCOM_LLM_API_FORMAT", "openai")
FINDINGS_DIR = Path("findings-v2")
RUNS_DIR = Path("v2-passdiff-runs")
LOG_JSONL = Path("v2-passdiff-log.jsonl")
BASE_FLAGS_CANDIDATE = (
    "--allow-natives-syntax",
    "--expose-gc",
    "--no-concurrent-recompilation",
    "--no-turbofan",
    "--no-maglev",
    "--no-turbolev",
)
OPT_PROFILES_CANDIDATES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "turbolev",
        ("--allow-natives-syntax", "--expose-gc", "--no-concurrent-recompilation", "--turbolev"),
        ("--turbolev-future",),
    ),
    (
        "turbolev_range",
        ("--allow-natives-syntax", "--expose-gc", "--no-concurrent-recompilation", "--turbolev", "--maglev-range-verification"),
        ("--turbolev-future",),
    ),
    (
        "turbofan",
        ("--allow-natives-syntax", "--expose-gc", "--no-concurrent-recompilation"),
        ("--no-turbolev", "--no-maglev"),
    ),
    (
        "maglev",
        ("--allow-natives-syntax", "--expose-gc", "--no-concurrent-recompilation", "--no-turbofan", "--maglev", "--optimize-on-next-call-optimizes-to-maglev"),
        ("--no-turbolev",),
    ),
)
HITS = ("asan_hit", "dcheck_hit", "range_hit", "opt_crash", "base_crash_hit", "tier_diff")
BROKEN = ("seed_error", "flaky_seed")
_DEV_BANNER = "V8 is running with developer-only features enabled. Stability and security will suffer."
_JS_FENCE_RE = re.compile(r"```(?:javascript|js)[ \t]*\r?\n(.*?)```", re.DOTALL | re.I)
_UNLABELED_FENCE_RE = re.compile(r"```[ \t]*\r?\n(.*?)```", re.DOTALL)
_CALLABLE_RE = re.compile(r"\bfunction\b|\bclass\b|=>|\basync\s+[A-Za-z_$]")
_AST_CALL_RUNTIME_RE = re.compile(
    r"CALL\s+RUNTIME\s+(OptimizeFunctionOnNextCall|OptimizeMaglevOnNextCall|PrepareFunctionForOptimization)\b"
)
_AST_VAR_PROXY_RE = re.compile(r'VAR\s+PROXY\b.*"([A-Za-z_$][A-Za-z0-9_$]*)"')
_HARNESS_HELPERS = frozenset({
    "makeEnv", "reopt", "warmAll", "warmup", "bits", "fmt", "baseline", "ref", "oracle",
})
_BANNED_RE = (
    (re.compile(r"\bWasmModuleBuilder\b"), "no WasmModuleBuilder in v2 JS track"),
    (re.compile(r"\bd8\.file\.execute\b"), "standalone JS only"),
    (re.compile(r"(?<![A-Za-z0-9_$.])load\s*\(\s*['\"`]"), "standalone JS only"),
    (re.compile(r"\bMath\.random\b|\bDate\b|\bsetTimeout\b"), "non-determinism"),
    (re.compile(r"%DebugPrint\b"), "non-deterministic heap address output"),
    (re.compile(r"%GetOptimizationStatus\b"), "tier-status intrinsic causes false tier_diff"),
    (re.compile(r"%ActiveTierIs[A-Za-z]+\b"), "tier-status intrinsic causes false tier_diff"),
    (re.compile(r"%IsBeingInterpreted\b"), "tier-status intrinsic causes false tier_diff"),
    (re.compile(r"%Has(?:Fast|Smi|Double|Object|Packed|Holey|Dictionary|SloppyArguments)[A-Za-z]*\b"), "internal elements/tier inspection intrinsic"),
    (re.compile(r"%HeapObjectVerify\b|%DisassembleFunction\b"), "internal verify/disassemble intrinsic"),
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
    ("ABRT", re.compile(r"ERROR: AddressSanitizer: ABRT", re.I)),
    ("ILL", re.compile(r"ERROR: AddressSanitizer: ILL|Illegal instruction", re.I)),
    ("BUS", re.compile(r"ERROR: AddressSanitizer: BUS|Bus error", re.I)),
    ("FPE", re.compile(r"ERROR: AddressSanitizer: FPE|Floating point exception", re.I)),
)
_DCHECK_RE = (
    ("SBXCHECK", re.compile(r"Sandbox check failed|SBXCHECK failed", re.I)),
    ("DCHECK", re.compile(r"Debug check failed|DCHECK failed", re.I)),
    ("CHECK", re.compile(r"(?:^|#\s*)Check failed|Fatal error in", re.I | re.M)),
    ("UNREACHABLE", re.compile(r"Fatal error[\s\S]{0,160}unreachable|#\s*unreachable code\b", re.I)),
)
_RANGE_RE = re.compile(r"range[- ]verification|maglev-range-verification|CheckRange|range check failed", re.I)
_JS_EXCEPTION_RE = re.compile(
    r"(?:^|\n)(?:Uncaught\s+)?(?:SyntaxError|ReferenceError|TypeError|RangeError|URIError|EvalError|Error|"
    r"(?:WebAssembly\.)?(?:CompileError|LinkError|RuntimeError)):",
    re.M,
)
_IO_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_LAST_REQ_TS = 0.0
_RETRYABLE_HTTP_CODES = frozenset({408, 429, 500, 502, 503, 504, 509, 520, 521, 522, 524, 529})
_EFFORT_LADDER = ("high", "medium", "low", "")
def _step_down_thinking(cur_eff: str, cur_max: int) -> tuple[str, int]:
    new_max = min(49152, max(cur_max, 32768) + 8192) if cur_max < 49152 else cur_max
    low_eff = (cur_eff or "").strip().lower()
    if low_eff in _EFFORT_LADDER[:-1]:
        new_eff = _EFFORT_LADDER[_EFFORT_LADDER.index(low_eff) + 1]
    elif low_eff:
        new_eff = "low"
    else:
        new_eff = ""
    return new_eff, new_max
class _RetryableRelayError(RuntimeError):
    pass
class ChatClient:
    def __init__(
        self,
        api_base: str,
        api_key: str,
        model: str,
        timeout: int = 360,
        reasoning_effort: str = "",
        max_retries: int = 8,
        min_interval: float = 1.0,
        max_tokens: int = 32768,
        api_format: str = "openai",
        thinking_budget: int = -1,
    ):
        self.api_base = api_base.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort.strip()
        self.max_retries = max(1, int(max_retries))
        self.min_interval = max(0.0, float(min_interval))
        self.max_tokens = max(0, int(max_tokens))
        self.api_format = (api_format or "openai").strip().lower()
        self.thinking_budget = int(thinking_budget)
    def _pace(self) -> None:
        if self.min_interval <= 0:
            return
        global _LAST_REQ_TS
        with _RATE_LOCK:
            if _LAST_REQ_TS > 0.0:
                wait = self.min_interval - (time.monotonic() - _LAST_REQ_TS)
                if wait > 0:
                    time.sleep(wait)
            _LAST_REQ_TS = time.monotonic()
    def _build_request(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        max_tokens: int,
        thinking_budget: int,
        reasoning_effort: str,
    ) -> tuple[str, urllib.request.Request]:
        if self.api_format == "anthropic":
            url = f"{self.api_base}/messages"
            eff_max = max_tokens or 32768
            if thinking_budget > 0 and eff_max <= thinking_budget:
                eff_max = thinking_budget + 4096
            payload: dict = {
                "model": self.model,
                "max_tokens": eff_max,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
                "stream": True,
            }
            if thinking_budget == 0:
                payload["thinking"] = {"type": "disabled"}
                payload["temperature"] = temperature
            elif thinking_budget > 0:
                payload["thinking"] = {"type": "enabled", "budget_tokens": thinking_budget}
            else:
                payload["temperature"] = temperature
            if reasoning_effort:
                payload["output_config"] = {"effort": reasoning_effort}
            headers = {
                "Content-Type": "application/json",
                "Accept": "text/event-stream, application/json",
                "x-api-key": self.api_key,
                "Authorization": f"Bearer {self.api_key}",
                "anthropic-version": "2023-06-01",
                "Connection": "close",
                "User-Agent": "hatcom-v2-passdiff/2.0",
            }
        else:
            url = f"{self.api_base}/chat/completions"
            payload = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "stream": True,
            }
            if max_tokens > 0:
                payload["max_tokens"] = max_tokens
            if reasoning_effort:
                payload["reasoning_effort"] = reasoning_effort
            else:
                payload["temperature"] = temperature
            headers = {
                "Content-Type": "application/json",
                "Accept": "text/event-stream, application/json",
                "Authorization": f"Bearer {self.api_key}",
                "Connection": "close",
                "User-Agent": "hatcom-v2-passdiff/2.0",
            }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        return url, req
    def generate(self, system_prompt: str, user_prompt: str, temperature: float = 0.3) -> str:
        if not self.api_key:
            raise ValueError("API key is empty. Set HATCOM_LLM_API_KEY or pass --api-key.")
        last_err: Exception | None = None
        cur_max = self.max_tokens
        cur_tb = self.thinking_budget
        cur_eff = self.reasoning_effort
        for attempt in range(1, self.max_retries + 1):
            retry_after = 0.0
            url, req = self._build_request(system_prompt, user_prompt, temperature, cur_max, cur_tb, cur_eff)
            try:
                self._pace()
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    content = _read_response(resp)
                if content:
                    return content
                last_err = _RetryableRelayError(f"[{self.model}] empty response")
            except urllib.error.HTTPError as e:
                err_body = ""
                try:
                    err_body = e.read().decode("utf-8", errors="replace")[:300]
                except Exception:
                    pass
                low_err = err_body.lower()
                if e.code == 400 and "max_tokens" in low_err and cur_max > 8192 and attempt < self.max_retries:
                    cur_max = max(8192, cur_max // 2)
                    self.max_tokens = cur_max
                    if cur_tb >= cur_max > 0:
                        cur_tb = max(1024, cur_max // 2)
                        self.thinking_budget = cur_tb
                    continue
                if e.code == 400 and ("thinking" in low_err or "budget_tokens" in low_err) and cur_tb >= 0 and attempt < self.max_retries:
                    cur_tb = -1
                    self.thinking_budget = -1
                    continue
                if e.code == 400 and ("output_config" in low_err or "effort" in low_err) and cur_eff and attempt < self.max_retries:
                    cur_eff = ""
                    self.reasoning_effort = ""
                    continue
                if getattr(e, "headers", None):
                    ra = e.headers.get("Retry-After")
                    if ra is not None:
                        try:
                            retry_after = min(max(0.0, float(ra)), 60.0)
                        except (TypeError, ValueError):
                            pass
                last_err = RuntimeError(f"[{self.model}] HTTP {e.code} for {url}: {err_body}")
                if e.code not in _RETRYABLE_HTTP_CODES or attempt == self.max_retries:
                    raise last_err from e
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, _RetryableRelayError) as e:
                err_msg = str(getattr(e, "reason", e))
                step_note = ""
                if isinstance(e, _RetryableRelayError) and "empty content after" in err_msg:
                    cur_eff, cur_max = _step_down_thinking(cur_eff, cur_max)
                    step_note = f" (stepped down effort={cur_eff or 'none'}, max_tokens={cur_max})"
                last_err = RuntimeError(f"[{self.model}] {type(e).__name__} for {url}: {err_msg}{step_note}")
                if attempt == self.max_retries:
                    raise last_err from e
            backoff = max(retry_after, min(3.0 * (1.7 ** (attempt - 1)), 45.0) + random.uniform(0.5, 2.5))
            print(f"  [llm-retry {attempt}/{self.max_retries} {self.model}] {str(last_err)[:180]} -> {backoff:.1f}s", file=sys.stderr, flush=True)
            time.sleep(backoff)
        raise last_err or RuntimeError("LLM request failed")
def _extract_plain_json_content(data: dict) -> str:
    if data.get("error"):
        raise _RetryableRelayError(f"relay error: {str(data['error'])[:200]}")
    if isinstance(data.get("content"), list):
        parts = [str(b["text"]) for b in data["content"] if isinstance(b, dict) and b.get("type") == "text" and b.get("text")]
        t_chars = sum(len(str(b.get("thinking", ""))) for b in data["content"] if isinstance(b, dict) and b.get("type") == "thinking")
        text = "".join(parts).strip()
        if not text and t_chars > 0:
            raise _RetryableRelayError(f"empty content after {t_chars} thinking chars")
        return text
    choices = data.get("choices") or []
    if not choices:
        return ""
    msg = choices[0].get("message") or {}
    content = (msg.get("content") or "").strip()
    if not content and (msg.get("reasoning_content") or msg.get("reasoning")):
        raise _RetryableRelayError("empty content after reasoning")
    return content
def _read_response(resp) -> str:
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "application/json" in ctype and "event-stream" not in ctype:
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise _RetryableRelayError("invalid JSON response") from exc
        return _extract_plain_json_content(data) if isinstance(data, dict) else ""
    parts: list[str] = []
    raw_lines: list[str] = []
    saw_sse = "event-stream" in ctype
    saw_done = False
    finish_reason = ""
    reasoning_chars = 0
    for raw_line in resp:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line or line.startswith(":"):
            continue
        raw_lines.append(line)
        if not line.startswith("data:"):
            continue
        saw_sse = True
        data_str = line[len("data:"):].strip()
        if data_str == "[DONE]":
            saw_done = True
            break
        try:
            chunk = json.loads(data_str)
        except json.JSONDecodeError:
            continue
        if not isinstance(chunk, dict):
            continue
        if chunk.get("error") or chunk.get("type") == "error":
            raise _RetryableRelayError(f"SSE error: {str(chunk.get('error', chunk))[:200]}")
        choices = chunk.get("choices") or []
        if choices:
            fr = choices[0].get("finish_reason")
            if fr:
                finish_reason = str(fr)
            delta = choices[0].get("delta") or {}
            rp = delta.get("reasoning_content") or delta.get("reasoning") or ""
            if rp:
                reasoning_chars += len(rp)
            if delta.get("content"):
                parts.append(delta["content"])
            elif not parts:
                msg = choices[0].get("message") or {}
                if msg.get("content"):
                    parts.append(msg["content"])
        elif chunk.get("type"):
            ev = chunk.get("type")
            if ev == "content_block_delta":
                delta = chunk.get("delta") or {}
                if delta.get("type") == "text_delta" and delta.get("text"):
                    parts.append(str(delta["text"]))
                elif delta.get("type") == "thinking_delta" and delta.get("thinking"):
                    reasoning_chars += len(str(delta["thinking"]))
            elif ev == "message_delta":
                sr = (chunk.get("delta") or {}).get("stop_reason")
                if sr:
                    finish_reason = str(sr)
            elif ev == "message_stop":
                saw_done = True
                break
    if not parts and raw_lines and not saw_sse:
        try:
            data = json.loads("\n".join(raw_lines))
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            return _extract_plain_json_content(data)
    content = "".join(parts).strip()
    if not content and reasoning_chars > 0:
        raise _RetryableRelayError(f"empty content after {reasoning_chars} reasoning chars")
    if saw_sse and content and not saw_done and not finish_reason and (content.count("```") % 2 == 1):
        raise http.client.IncompleteRead(content.encode("utf-8", errors="ignore"))
    return content
def auto_detect_d8(v8_src: Path, explicit: str = "") -> str:
    if explicit:
        return explicit
    for cand in (
        v8_src / "out/x64.head.asan/d8",
        v8_src / "out/x64.asan/d8",
        v8_src / "out/riscv64.sim/d8",
        v8_src / "out/x64.debug/d8",
    ):
        if cand.is_file():
            return str(cand)
    return str(v8_src / "out/riscv64.sim/d8")
def _run_d8(cmd: list[str], cwd: str, timeout_s: int, cap_bytes: int = 2_000_000) -> tuple[int, str, str]:
    try:
        done = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout_s, cwd=cwd,
        )
        out = done.stdout[:cap_bytes] if done.stdout and len(done.stdout) > cap_bytes else (done.stdout or "")
        err = done.stderr[:cap_bytes] if done.stderr and len(done.stderr) > cap_bytes else (done.stderr or "")
        return done.returncode, out, err
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else ""
        err = e.stderr if isinstance(e.stderr, str) else ""
        return 124, out[:cap_bytes], err[:cap_bytes]
def build_flag_profiles(d8_path: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="hatcom_v2_probe_") as td:
        rc, help_out, help_err = _run_d8([d8_path, "--help"], td, 15, cap_bytes=4_000_000)
        help_txt = help_out + "\n" + help_err
        def _supported(flag: str) -> bool:
            name = flag.split("=", 1)[0]
            if name.startswith("--no-"):
                return ("--" + name[5:]) in help_txt or name in help_txt
            return name in help_txt
        base_flags = tuple(f for f in BASE_FLAGS_CANDIDATE if _supported(f))
        opt_modes: list[tuple[str, tuple[str, ...]]] = []
        for name, req_flags, opt_flags in OPT_PROFILES_CANDIDATES:
            if not all(_supported(f) for f in req_flags):
                continue
            flags = tuple(req_flags) + tuple(f for f in opt_flags if _supported(f))
            rc_p, out_p, err_p = _run_d8([d8_path, *flags, "-e", "print('OK');"], td, 15)
            if rc_p == 0 and "OK" in out_p and "unrecognized flag" not in (out_p + err_p).lower():
                opt_modes.append((name, flags))
        if not opt_modes:
            raise RuntimeError(f"No working optimization profile found on {d8_path} (help rc={rc})")
        ea_flag = ("--trace-turbolev-escape-analysis",) if _supported("--trace-turbolev-escape-analysis") else ()
        tl_gf = next((gf for gf in ("--print-turbolev-frontend", "--print-maglev-graphs", "--print-maglev-graph") if _supported(gf)), "")
        ml_gf = next((gf for gf in ("--print-maglev-graphs", "--print-maglev-graph") if _supported(gf)), "")
        trace_configs: list[tuple[str, tuple[str, ...], str]] = []
        mode_map = dict(opt_modes)
        if _supported("--trace-turbo"):
            if "turbolev" in mode_map:
                trace_configs.append(("turbolev_turbo", mode_map["turbolev"] + ("--trace-turbo", "--trace-deopt"), "turbo_json"))
            if "turbofan" in mode_map:
                trace_configs.append(("turbofan_turbo", mode_map["turbofan"] + ("--trace-turbo", "--trace-deopt"), "turbo_json"))
        if "turbolev" in mode_map and tl_gf:
            trace_configs.append(("turbolev_graph", mode_map["turbolev"] + (tl_gf,) + ea_flag + ("--trace-deopt",), "maglev_text"))
        if "maglev" in mode_map and ml_gf:
            trace_configs.append(("maglev_graph", mode_map["maglev"] + (ml_gf, "--trace-deopt"), "maglev_text"))
        ast_flags: tuple[str, ...] = ()
        ast_mode = "none"
        if _supported("--allow-natives-syntax") and _supported("--print-ast"):
            ast_probe = ("--allow-natives-syntax",) + (("--no-lazy",) if _supported("--no-lazy") else ()) + ("--print-ast",)
            rc_a, out_a, err_a = _run_d8([d8_path, *ast_probe, "-e", "if(false){function f(){}}"], td, 10)
            comb_a = out_a + "\n" + err_a
            if rc_a == 0 and ("FUNC" in comb_a or "AST" in comb_a):
                ast_flags = ast_probe
                ast_mode = "print_ast"
        if ast_mode == "none" and _supported("--allow-natives-syntax"):
            rc_a, _oa, _ea = _run_d8([d8_path, "--allow-natives-syntax", "-e", "if(false){function f(){}}"], td, 10)
            if rc_a == 0:
                ast_flags = ("--allow-natives-syntax",)
                ast_mode = "syntax_only"
        return {
            "base": base_flags,
            "opt_modes": tuple(opt_modes),
            "trace_configs": tuple(trace_configs),
            "ast_flags": ast_flags,
            "ast_mode": ast_mode,
        }
def clean_stdout(text: str) -> str:
    lines: list[str] = []
    for raw in (text or "").splitlines():
        s = raw.strip()
        if not s or _DEV_BANNER in s or s.startswith("[COV]"):
            continue
        lines.append(raw.rstrip())
    return "\n".join(lines).strip()
def detect_asan_or_fatal(text: str) -> str:
    for name, rx in _ASAN_RE:
        if rx.search(text or ""):
            return name
    if "AddressSanitizer" in (text or "") and "ERROR" in (text or ""):
        return "asan-error"
    return ""
def detect_dcheck(text: str, rc: int | None = None) -> str:
    txt = text or ""
    is_js_exc = (rc == 1) and bool(_JS_EXCEPTION_RE.search(txt))
    for name, rx in _DCHECK_RE:
        if name == "UNREACHABLE" and is_js_exc and "Fatal error" not in txt:
            continue
        if rx.search(txt):
            return name
    return ""
def detect_range_verif(text: str) -> bool:
    return bool(_RANGE_RE.search(text or ""))
def extract_target_func(js: str, ast_text: str = "") -> str:
    ast_opt: list[str] = []
    ast_prep: list[str] = []
    if ast_text:
        lines = ast_text.splitlines()
        for i, ln in enumerate(lines):
            m = _AST_CALL_RUNTIME_RE.search(ln)
            if not m:
                continue
            kind = m.group(1)
            base_indent = len(ln) - len(ln.lstrip(" .\t|"))
            for nxt in lines[i + 1 : i + 8]:
                if not nxt.strip():
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" .\t|"))
                if nxt_indent <= base_indent:
                    break
                vm = _AST_VAR_PROXY_RE.search(nxt)
                if vm:
                    if kind.startswith("Optimize"):
                        ast_opt.append(vm.group(1))
                    else:
                        ast_prep.append(vm.group(1))
                    break
    js_opt = re.findall(r"%Optimize(?:Function|Maglev)OnNextCall\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)", js or "")
    js_prep = re.findall(r"%PrepareFunctionForOptimization\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)", js or "")
    for pool in (ast_opt or js_opt, ast_prep or js_prep):
        if not pool:
            continue
        non_helpers = [n for n in pool if n not in _HARNESS_HELPERS]
        cand = non_helpers or pool
        if "f" in cand:
            return "f"
        return cand[0]
    return "f"
def ast_validate_js(
    js: str,
    d8_path: str = "",
    profiles: dict | None = None,
) -> tuple[bool, str, str]:
    if not js or len(js.strip()) < 30:
        return False, "empty or trivially short JS", "f"
    if "%PrepareFunctionForOptimization" not in js:
        return False, "missing `%PrepareFunctionForOptimization`", "f"
    if "%OptimizeFunctionOnNextCall" not in js and "%OptimizeMaglevOnNextCall" not in js and "%OptimizeOsr" not in js:
        return False, "missing optimization trigger (`%OptimizeFunctionOnNextCall` / `%OptimizeOsr`)", "f"
    if "print(" not in js:
        return False, "missing `print(...)` deterministic output", "f"
    for rx, why in _BANNED_RE:
        m = rx.search(js)
        if m:
            return False, f"banned construct ({why}): {m.group(0)}", "f"
    ast_text = ""
    ast_flags = (profiles or {}).get("ast_flags") or ()
    ast_mode = (profiles or {}).get("ast_mode") or "none"
    if d8_path and ast_flags:
        with tempfile.TemporaryDirectory(prefix="hatcom_v2_ast_") as td:
            ast_file = Path(td) / "ast_check.js"
            ast_file.write_text("if (false) {\n" + js + "\n}\n", encoding="utf-8")
            rc_a, out_a, err_a = _run_d8([d8_path, *ast_flags, str(ast_file)], td, 8)
            comb_a = out_a + "\n" + err_a
            if rc_a != 0:
                return False, f"V8 AST syntax error: {_snip(err_a or out_a, 180)}", "f"
            if ast_mode == "print_ast" and "FUNC" in comb_a:
                ast_text = comb_a
    if not (_CALLABLE_RE.search(js) or "FUNC" in ast_text):
        return False, "no callable function defined for optimization", "f"
    return True, "", extract_target_func(js, ast_text)
def validate_js(js: str) -> tuple[bool, str]:
    ok, why, _tf = ast_validate_js(js)
    return ok, why
def parse_llm_response(raw: str) -> dict:
    obs_m = re.search(r"\*{0,2}OBSERVATION\*{0,2}:\*{0,2}\s*(.+)", raw)
    hyp_m = re.search(r"\*{0,2}HYPOTHESIS\*{0,2}:\*{0,2}\s*(.+)", raw)
    str_m = re.search(r"\*{0,2}STRATEGY\*{0,2}:\*{0,2}\s*`?([A-Za-z0-9_-]+)`?", raw)
    js_blocks = [m.group(1).strip() for m in _JS_FENCE_RE.finditer(raw) if m.group(1).strip()]
    if js_blocks:
        js_code = js_blocks[-1]
    else:
        fb_blocks = [
            m.group(1).strip()
            for m in _UNLABELED_FENCE_RE.finditer(raw)
            if m.group(1).strip()
            and not re.match(r"^(?:OBSERVATION|HYPOTHESIS|STRATEGY)\s*:", m.group(1).strip(), re.I)
            and any(tok in m.group(1) for tok in ("function", "=>", "const ", "let ", "var ", "print(", "%"))
        ]
        js_code = fb_blocks[-1] if fb_blocks else ""
    return {
        "observation": obs_m.group(1).strip().strip("*").strip() if obs_m else "",
        "hypothesis": hyp_m.group(1).strip().strip("*").strip() if hyp_m else "",
        "strategy": str_m.group(1).strip() if str_m else "unknown",
        "js": js_code,
    }
def _snip(text: str, limit: int = 240) -> str:
    return " | ".join(ln.strip() for ln in (text or "").splitlines() if ln.strip())[:limit]
def judge_probe(probe: dict) -> tuple[str, str, str]:
    b_rc = probe["base_rc"]
    b_comb = (probe.get("base_err") or "") + "\n" + (probe.get("base_out") or "")
    b_asan = detect_asan_or_fatal(b_comb)
    b_dcheck = detect_dcheck(b_comb, rc=b_rc)
    if b_rc != 0:
        if b_rc == 124:
            return "seed_error", "", "base (Ignition) timed out — shrink loops"
        if b_asan:
            return "base_crash_hit", "base", f"Ignition ASAN {b_asan} (rc={b_rc}): {_snip(b_comb)}"
        if "runtime-test" in b_comb or "d8.cc" in b_comb:
            return "seed_error", "", f"invalid % intrinsic / d8 usage (rc={b_rc}): {_snip(b_comb, 200)}"
        if b_dcheck:
            return "base_crash_hit", "base", f"Ignition {b_dcheck} (rc={b_rc}): {_snip(b_comb)}"
        if b_rc < 0 or b_rc >= 128:
            return "base_crash_hit", "base", f"Ignition signal crash (rc={b_rc}): {_snip(b_comb)}"
        return "seed_error", "", f"base rc={b_rc}: {_snip(b_comb, 200)}"
    base_clean = clean_stdout(probe.get("base_out") or "")
    base2_clean = clean_stdout(probe.get("base2_out") or "") if probe.get("base2_checked") else base_clean
    if probe.get("base2_checked") and (probe.get("base2_rc") != 0 or base2_clean != base_clean):
        return "flaky_seed", "", "Ignition output non-deterministic across two baseline runs"
    for run in probe.get("opt_runs") or []:
        mode = run["mode"]
        rc = run["rc"]
        comb = (run.get("err") or "") + "\n" + (run.get("out") or "")
        asan = detect_asan_or_fatal(comb)
        dcheck = detect_dcheck(comb, rc=rc)
        is_range = mode == "turbolev_range" and detect_range_verif(comb)
        if asan:
            return "asan_hit", mode, f"{mode} ASAN {asan} (rc={rc}): {_snip(comb)}"
        if is_range:
            return "range_hit", mode, f"{mode} range verification failed (rc={rc}): {_snip(comb)}"
        if dcheck:
            return "dcheck_hit", mode, f"{mode} {dcheck} (rc={rc}): {_snip(comb)}"
        if rc == 124:
            return "opt_crash", mode, f"{mode} timed out while Ignition passed"
        if rc != 0:
            return "opt_crash", mode, f"{mode} exited rc={rc} while Ignition passed: {_snip(comb)}"
        opt_clean = clean_stdout(run.get("out") or "")
        if base_clean and opt_clean != base_clean:
            b_lines = base_clean.splitlines()
            o_lines = opt_clean.splitlines()
            diff_desc = f"len {len(b_lines)} vs {len(o_lines)}"
            for i in range(max(len(b_lines), len(o_lines))):
                bl = b_lines[i] if i < len(b_lines) else "<EOF>"
                ol = o_lines[i] if i < len(o_lines) else "<EOF>"
                if bl != ol:
                    diff_desc = f"L{i+1}: base={bl!r} vs {mode}={ol!r}"
                    break
            return "tier_diff", mode, f"Ignition != {mode} ({diff_desc[:180]})"
    return "ok", "", ""
def run_probe(
    js_code: str,
    d8_path: str,
    profiles: dict,
    work: Path,
    want_trace: bool = True,
    only_mode: str = "",
    target_func: str = "f",
) -> dict:
    start = time.monotonic()
    work = Path(os.path.abspath(work))
    seed = work / "seed.js"
    seed.write_text(js_code, encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="hatcom_v2_run_") as td:
        base_rc, base_out, base_err = _run_d8([d8_path, *profiles["base"], str(seed)], td, 20)
        (work / "base.out").write_text(base_out, encoding="utf-8")
        (work / "base.err").write_text(base_err, encoding="utf-8")
        opt_runs: list[dict] = []
        base2_checked = False
        base2_rc = 0
        base2_out = ""
        if base_rc == 0:
            base_clean = clean_stdout(base_out)
            need_base2 = False
            for mode_name, flags in profiles["opt_modes"]:
                if only_mode and mode_name != only_mode:
                    continue
                rc, out, err = _run_d8([d8_path, *flags, str(seed)], td, 20)
                opt_runs.append({"mode": mode_name, "flags": flags, "rc": rc, "out": out, "err": err})
                (work / f"{mode_name}.out").write_text(out, encoding="utf-8")
                (work / f"{mode_name}.err").write_text(err, encoding="utf-8")
                if rc == 0 and base_clean and clean_stdout(out) != base_clean:
                    need_base2 = True
            if need_base2:
                base2_checked = True
                base2_rc, base2_out, _ = _run_d8([d8_path, *profiles["base"], str(seed)], td, 20)
    turbo_jsons: list[Path] = []
    maglev_text = ""
    deopt_out = ""
    deopt_err = ""
    if base_rc == 0 and want_trace and not only_mode:
        for t_name, t_flags, t_kind in profiles.get("trace_configs") or ():
            with tempfile.TemporaryDirectory(prefix=f"hatcom_v2_tr_{t_name}_") as tdir:
                _rc_t, out_t, err_t = _run_d8([d8_path, *t_flags, str(seed)], tdir, 25)
                deopt_out += "\n" + out_t
                deopt_err += "\n" + err_t
                if t_kind == "turbo_json":
                    jfiles = sorted(
                        Path(tdir).glob("turbo-*.json"),
                        key=lambda p: (0 if f"-{target_func}-" in p.name else 1, -p.stat().st_size),
                    )
                    seen_digests: set[str] = set()
                    kept = 0
                    for jf in jfiles:
                        raw_bytes = jf.read_bytes()
                        dig = hashlib.sha256(raw_bytes).hexdigest()
                        if dig in seen_digests:
                            continue
                        seen_digests.add(dig)
                        dest = work / f"{t_name}_{jf.name}"
                        dest.write_bytes(raw_bytes)
                        turbo_jsons.append(dest)
                        kept += 1
                        if kept >= 2:
                            break
                elif t_kind == "maglev_text":
                    maglev_text += "\n" + out_t + "\n" + err_t
        if maglev_text:
            (work / "maglev_trace.txt").write_text(maglev_text[:400_000], encoding="utf-8")
    return {
        "base_rc": base_rc,
        "base_out": base_out,
        "base_err": base_err,
        "base2_checked": base2_checked,
        "base2_rc": base2_rc,
        "base2_out": base2_out,
        "opt_runs": opt_runs,
        "turbo_jsons": turbo_jsons,
        "maglev_text": maglev_text,
        "deopt_out": deopt_out,
        "deopt_err": deopt_err,
        "elapsed_s": round(time.monotonic() - start, 2),
    }
def confirm_hit(
    js_code: str,
    expected_verdict: str,
    hit_mode: str,
    d8_path: str,
    profiles: dict,
    rounds: int = 3,
) -> tuple[int, str]:
    passed = 0
    last_detail = ""
    for _ in range(rounds):
        with tempfile.TemporaryDirectory(prefix="hatcom_v2_cfm_") as td:
            res = run_probe(js_code, d8_path, profiles, Path(td), want_trace=False, only_mode=(hit_mode if hit_mode != "base" else ""))
            if res["base_rc"] == 0 and not res["base2_checked"]:
                b2_rc, b2_out, _ = _run_d8([d8_path, *profiles["base"], str(Path(td) / "seed.js")], td, 20)
                res["base2_checked"], res["base2_rc"], res["base2_out"] = True, b2_rc, b2_out
            v, _m, detail = judge_probe(res)
            last_detail = detail or v
            if v == expected_verdict:
                passed += 1
    return passed, last_detail
def build_bootstrap_prompt(target: dict) -> str:
    return "\n\n".join([
        f"## Bootstrap Pass-Diff Attack — `{target['id']}` ({target['kind']})",
        target["dossier"],
        (
            "### Task — Pass-Diff IR-gdb Loop\n"
            f"1. **Compile & Reach**: Write deterministic standalone JS (`makeEnv()`, `function f(env, x, mode)`, "
            f"`INPUTS`, warmup + `%PrepareFunctionForOptimization(f)` + `%OptimizeFunctionOnNextCall(f)`, "
            f"Object.is(-0) formatting (normalize all NaN to \"NaN\", no raw NaN hex bits) + `DONE`) hitting `{target.get('source_file', 'V8 JIT')}`.\n"
            "2. **Trigger Check Elimination & Violate**: Shape types/control flow so V8 eliminates CheckBounds / "
            "CheckMaps / CheckSmi / Allocations or narrows Range, then violate that assumption on boundaries or re-entrant "
            "callbacks (`valueOf`/getter/Proxy/`%ArrayBufferDetach`/`gc()`).\n"
            "Output ONLY: OBSERVATION, HYPOTHESIS, STRATEGY, ```javascript."
        ),
    ])
def build_iteration_prompt(
    round_idx: int,
    max_rounds: int,
    current_js: str,
    report: dict,
    delta_line: str,
    history: list[dict],
    target: dict,
    steering_note: str,
) -> str:
    parts = [
        f"## Round {round_idx}/{max_rounds} — HATCOM 2.0 Pass-Diff IR-gdb",
        f"### Target (`{target['id']}`)\n{target['brief']}",
    ]
    if steering_note:
        parts.append(f"### Steering Directive (FOLLOW THIS)\n{steering_note}")
    parts.append(f"### Round-over-Round GDB Delta\n{delta_line}")
    if report.get("deopts"):
        parts.append("### Runtime Deopts (`--trace-deopt`)\n```text\n" + "\n".join(report["deopts"][:12]) + "\n```")
    parts.append(report["summary_text"])
    parts.append(f"### Reference Target Context\n{target['dossier'][:2600]}")
    if history:
        hl = [
            f"- R{h['round']} [{h['model']} | {h['strategy']}] state={h['gdb_state']} score={h['gdb_score']} "
            f"elim={h['elim_cnt']} | {h['hypothesis'][:100]}"
            for h in history[-4:]
        ]
        parts.append("### Previous Rounds\n" + "\n".join(hl))
    parts.append("### Current JS Seed\n```javascript\n" + current_js.strip() + "\n```")
    parts.append(
        "### Next Step\n"
        "Follow the Steering Directive and Pass-Diff IR-gdb findings above to trigger check elimination or violate an "
        "already-eliminated check. Output OBSERVATION, HYPOTHESIS, STRATEGY, and one ```javascript block."
    )
    return "\n\n".join(parts)
@dataclass
class State:
    round: int
    score: int
    state: str
    js: str
    report: dict
    target_func: str = "f"
def steer_round(
    cur: State,
    best: State | None,
    stall: int,
    strategy: str,
    target_func: str = "f",
) -> tuple[str, State, State | None, int]:
    s = cur.state
    if s == "NO_OPT":
        note = (
            f"NO_OPT: `{target_func}` did NOT compile under any optimization tier! Ensure `%PrepareFunctionForOptimization({target_func})` "
            f"+ clean warmup calls + `%OptimizeFunctionOnNextCall({target_func})` (or `%OptimizeOsr()`) run cleanly."
        )
        active = best if (best is not None and best.state != "NO_OPT") else cur
        return note, active, best, stall + 1
    if best is not None and best.state == "CHECK_ELIMINATED" and s != "CHECK_ELIMINATED":
        note = (
            f"DRIFT ROLLBACK: R{cur.round} (`{strategy}`) dropped safety-check elimination (`{best.state}` @ R{best.round} -> `{s}`). "
            f"Reverted to R{best.round}. Keep the eliminated check(s) gone and mutate only boundary values / re-entrant side effects!"
        )
        return note, best, best, stall + 1
    if best is not None and best.state in ("ARMOR_INTACT", "DEOPT_BLOCKED") and s == "NO_TARGET":
        note = (
            f"DRIFT ROLLBACK: R{cur.round} (`{strategy}`) lost the target path (`NO_TARGET`). "
            f"Reverted to R{best.round}. Stay on-target!"
        )
        return note, best, best, stall + 1
    if best is None or cur.score > best.score or (cur.state == "CHECK_ELIMINATED" and best.state != "CHECK_ELIMINATED"):
        best = cur
        stall = 0
    else:
        stall += 1
    if s == "CHECK_ELIMINATED":
        fams = ", ".join(sorted({e["family"] for e in cur.report["eliminated_checks"]})[:4]) or "Alloc/Load"
        note = (
            f"CHECK ELIMINATED (`{fams}`)! Armor is off — keep this optimization active and craft boundary numbers "
            "or `env` re-entrant callbacks (`valueOf`/detach/resize/gc) right in the unguarded consumer / alias window!"
        )
        if cur.report.get("deopts"):
            note += " Note: some deopts fired — verify your attack input does not bail out before reaching the unguarded site."
        return note, cur, best, stall
    if s == "DEOPT_BLOCKED":
        return (
            "DEOPT BLOCKED: Target compiled but eager deopt(s) aborted boundary inputs. Stabilize warmup feedback "
            "or separate warmup types from trigger branches.",
            cur, best, stall,
        )
    if s == "NO_TARGET":
        return (
            "NO TARGET: Compiled IR did not hit target ops yet. Simplify `f` and adjust JS constructs to directly exercise the target ops.",
            cur, best, stall,
        )
    if stall >= 2:
        return (
            f"ARMOR STILL INTACT ({stall} rounds): Make loops/types more monomorphic during warmup so Range/KNA/EscapeAnalysis "
            "actually deletes CheckBounds / CheckMaps / Allocations, or pivot structure!",
            cur, best, stall,
        )
    return (
        "ARMOR INTACT: Target reached without deopting, but safety checks remained. Make types/bounds predictable on the fast path "
        "so the optimizer eliminates CheckBounds / CheckMaps / Allocations.",
        cur, best, stall,
    )
def choose_model(policy: str, cur_state: str, round_idx: int, fast: ChatClient, heavy: ChatClient) -> ChatClient:
    if policy == "fast":
        return fast
    if policy == "heavy":
        return heavy
    if cur_state == "CHECK_ELIMINATED":
        return heavy
    if cur_state == "ARMOR_INTACT" and round_idx >= 2:
        return heavy
    return fast
def _log_jsonl(rec: dict) -> None:
    with _IO_LOCK:
        with LOG_JSONL.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
def archive_finding(
    session_name: str,
    target: dict,
    round_idx: int,
    verdict: str,
    hit_mode: str,
    detail: str,
    confirm_n: int,
    confirm_detail: str,
    js_code: str,
    hypothesis: str,
    report: dict,
) -> Path:
    FINDINGS_DIR.mkdir(parents=True, exist_ok=True)
    slug = f"{time.strftime('%Y%m%d_%H%M%S')}_{session_name}_r{round_idx}_{hit_mode}_{verdict}"
    out_dir = FINDINGS_DIR / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "repro.js").write_text(js_code, encoding="utf-8")
    (out_dir / "gdb_report.md").write_text(report.get("summary_text") or "", encoding="utf-8")
    meta = {
        "session": session_name,
        "target_id": target["id"],
        "kind": target["kind"],
        "source_file": target.get("source_file", ""),
        "round": round_idx,
        "verdict": verdict,
        "hit_mode": hit_mode,
        "detail": detail,
        "confirm": f"{confirm_n}/3",
        "confirm_detail": confirm_detail,
        "hypothesis": hypothesis,
        "gdb_state": report.get("state"),
        "eliminated_checks": [e["family"] for e in report.get("eliminated_checks", [])],
    }
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    inbox = FINDINGS_DIR / "INBOX.md"
    entry = (
        f"\n## [{confirm_n}/3] {verdict} (`{hit_mode}`) — `{target['id']}` (R{round_idx})\n"
        f"- **Detail**: {detail}\n"
        f"- **Eliminated checks**: {', '.join(meta['eliminated_checks']) or '-'}\n"
        f"- **Hypothesis**: {hypothesis}\n"
        f"- **Repro**: `{out_dir / 'repro.js'}`\n"
    )
    with _IO_LOCK:
        with inbox.open("a", encoding="utf-8") as fh:
            fh.write(entry)
    return out_dir
def _ask(
    prompt: str,
    client: ChatClient,
    system_prompt: str,
    d8_path: str = "",
    profiles: dict | None = None,
) -> tuple[str | None, str, str, str]:
    cur_p = prompt
    for attempt in range(1, 4):
        resp = parse_llm_response(client.generate(system_prompt, cur_p))
        ok, why, tf = ast_validate_js(resp["js"], d8_path=d8_path, profiles=profiles)
        if ok:
            return resp["js"], resp["strategy"], resp["hypothesis"] or "(no hypothesis)", tf
        print(f"  [{client.model}] rejected ({attempt}/3): {why}", flush=True)
        cur_p += f"\n\n### Validation Error\n{why}. Fix ONLY this issue and output valid JS."
    return None, "", "", "f"
def _repair_seed(
    js: str,
    detail: str,
    d8_path: str,
    profiles: dict,
    work: Path,
    fast_client: ChatClient,
    system_prompt: str,
    target_func: str = "f",
) -> tuple[str, dict | None, str, str, str, str, bool]:
    probe = None
    verdict, hit_mode = "seed_error", ""
    tf = target_func
    for attempt in range(1, 3):
        p = (
            f"Your JS failed Ignition baseline validation ({verdict}):\n{detail}\n\n"
            f"JS:\n```javascript\n{js}\n```\n\n"
            "Fix ONLY this baseline issue so Ignition exits rc=0 deterministically. Output OBSERVATION, HYPOTHESIS, STRATEGY, ```javascript."
        )
        try:
            fixed = parse_llm_response(fast_client.generate(system_prompt, p))
        except Exception as exc:
            detail = f"LLM error: {exc}"
            continue
        ok, why, tf_new = ast_validate_js(fixed["js"], d8_path=d8_path, profiles=profiles)
        if not ok:
            detail = why
            continue
        js = fixed["js"]
        tf = tf_new
        probe = run_probe(js, d8_path, profiles, work, target_func=tf)
        verdict, hit_mode, detail = judge_probe(probe)
        print(f"  [{work.parent.name}] repair {attempt}/2 -> {verdict} {detail[:100]}", flush=True)
        if verdict not in BROKEN:
            return js, probe, verdict, hit_mode, detail, tf, True
    return js, probe, verdict, hit_mode, detail, tf, False
def hunt_target(
    target: dict,
    d8_path: str,
    profiles: dict,
    system_prompt: str,
    fast_client: ChatClient,
    heavy_client: ChatClient,
    policy: str,
    rounds: int,
) -> int:
    session_name = re.sub(r"[^A-Za-z0-9_]+", "_", target["id"]).strip("_")[:50]
    session_dir = RUNS_DIR / f"{time.strftime('%Y%m%d_%H%M%S')}_{session_name}"
    session_dir.mkdir(parents=True, exist_ok=True)
    print(f"\n== {session_name} ({rounds} rounds, policy={policy}) ==", flush=True)
    init_client = fast_client if policy == "fast" else heavy_client
    cur_js, strategy, hypothesis, target_func = _ask(
        build_bootstrap_prompt(target), init_client, system_prompt, d8_path=d8_path, profiles=profiles,
    )
    cur_model = init_client.model
    if not cur_js:
        _log_jsonl({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "target_id": target["id"], "kind": target["kind"], "round": 0, "model": cur_model, "verdict": "llm_reject", "completed": True})
        return 0
    best: State | None = None
    prev_report: dict | None = None
    history: list[dict] = []
    stall = 0
    hits_found = 0
    for r in range(1, rounds + 1):
        rdir = session_dir / f"r{r:02d}"
        rdir.mkdir(exist_ok=True)
        probe = run_probe(cur_js, d8_path, profiles, rdir, want_trace=True, target_func=target_func)
        verdict, hit_mode, detail = judge_probe(probe)
        used_model = cur_model
        if verdict in BROKEN:
            repaired_js, rep_probe, rep_v, rep_m, rep_d, rep_tf, ok_rep = _repair_seed(
                cur_js, detail, d8_path, profiles, rdir, fast_client, system_prompt, target_func=target_func,
            )
            if ok_rep and rep_probe is not None:
                cur_js, probe, verdict, hit_mode, detail, target_func = (
                    repaired_js, rep_probe, rep_v, rep_m, rep_d, rep_tf
                )
            else:
                print(f"  [{session_name}] R{r}/{rounds} {verdict} (unrepaired): {rep_d[:120]}", flush=True)
                _log_jsonl({
                    "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "target_id": target["id"],
                    "kind": target["kind"], "round": r, "model": used_model, "verdict": verdict,
                    "detail": rep_d[:240], "completed": (r == rounds),
                })
                if r == rounds:
                    break
                cur_js, strategy, hypothesis, target_func = _ask(
                    build_bootstrap_prompt(target), fast_client, system_prompt, d8_path=d8_path, profiles=profiles,
                )
                cur_model = fast_client.model
                if not cur_js:
                    break
                continue
        if verdict in HITS:
            cfm_n, cfm_detail = confirm_hit(cur_js, verdict, hit_mode, d8_path, profiles, rounds=3)
            print(f"  [{session_name}] R{r}/{rounds} SIGNAL {verdict} ({hit_mode}) confirm={cfm_n}/3 | {detail[:120]}", flush=True)
            report = pgdb.build_pass_diff_report(
                turbo_jsons=probe.get("turbo_jsons"),
                maglev_trace_text=probe.get("maglev_text") or "",
                deopt_out=probe.get("deopt_out") or "",
                deopt_err=probe.get("deopt_err") or "",
                focus_ops=target.get("focus_ops"),
                expected_eliminations=target.get("expected_eliminations"),
                target_func=target_func,
            )
            arch = ""
            if cfm_n == 3:
                arch = str(archive_finding(session_name, target, r, verdict, hit_mode, detail, cfm_n, cfm_detail, cur_js, hypothesis, report))
                hits_found += 1
                print(f"  >>> CONFIRMED 3/3 ARCHIVED -> {arch}", flush=True)
            _log_jsonl({
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "target_id": target["id"],
                "kind": target["kind"], "round": r, "model": used_model, "strategy": strategy,
                "hypothesis": hypothesis[:200], "verdict": verdict, "hit_mode": hit_mode,
                "gdb_state": report["state"], "gdb_score": report["gdb_score"],
                "eliminated_checks": [e["family"] for e in report["eliminated_checks"]],
                "confirm": f"{cfm_n}/3", "archive": arch, "elapsed_s": probe["elapsed_s"],
                "completed": (cfm_n == 3 or r == rounds),
            })
            if cfm_n == 3:
                break
        report = pgdb.build_pass_diff_report(
            turbo_jsons=probe.get("turbo_jsons"),
            maglev_trace_text=probe.get("maglev_text") or "",
            deopt_out=probe.get("deopt_out") or "",
            deopt_err=probe.get("deopt_err") or "",
            focus_ops=target.get("focus_ops"),
            expected_eliminations=target.get("expected_eliminations"),
            target_func=target_func,
        )
        delta_line = pgdb.round_delta(prev_report, report)
        cur_state = State(round=r, score=report["gdb_score"], state=report["state"], js=cur_js, report=report, target_func=target_func)
        steering_note, active_state, best, stall = steer_round(cur_state, best, stall, strategy, target_func=target_func)
        prev_report = active_state.report
        elims = sorted({e["family"] for e in report["eliminated_checks"]})
        print(
            f"  [{session_name}] R{r}/{rounds} ok ({probe['elapsed_s']}s) | state={report['state']} "
            f"score={report['gdb_score']} elim={elims or '-'} deopts={len(report['deopts'])}",
            flush=True,
        )
        history.append({
            "round": r, "model": used_model, "strategy": strategy, "hypothesis": hypothesis,
            "gdb_state": report["state"], "gdb_score": report["gdb_score"], "elim_cnt": len(report["eliminated_checks"]),
        })
        _log_jsonl({
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "session": session_name, "target_id": target["id"],
            "kind": target["kind"], "round": r, "model": used_model, "strategy": strategy,
            "hypothesis": hypothesis[:200], "verdict": verdict, "gdb_state": report["state"],
            "gdb_score": report["gdb_score"], "eliminated_checks": elims,
            "elided_allocs": [e["kind"] for e in report["elided_allocs"]],
            "deopts": len(report["deopts"]), "elapsed_s": probe["elapsed_s"],
            "completed": (r == rounds),
        })
        if r == rounds:
            break
        next_client = choose_model(policy, active_state.state, r + 1, fast_client, heavy_client)
        iter_prompt = build_iteration_prompt(
            r + 1, rounds, active_state.js, active_state.report, delta_line, history, target, steering_note,
        )
        try:
            nxt_js, nxt_strat, nxt_hyp, nxt_tf = _ask(
                iter_prompt, next_client, system_prompt, d8_path=d8_path, profiles=profiles,
            )
        except Exception as exc:
            print(f"  [{session_name}] LLM error ({next_client.model}): {str(exc)[:140]}", flush=True)
            break
        if not nxt_js:
            break
        cur_js, strategy, hypothesis, target_func = nxt_js, nxt_strat, nxt_hyp, nxt_tf
        cur_model = next_client.model
    return hits_found
def _load_completed_targets() -> set[str]:
    done: set[str] = set()
    if not LOG_JSONL.is_file():
        return done
    for ln in LOG_JSONL.read_text(encoding="utf-8", errors="replace").splitlines():
        if not ln.strip():
            continue
        try:
            rec = json.loads(ln)
            if rec.get("completed") and rec.get("target_id"):
                done.add(str(rec["target_id"]))
        except json.JSONDecodeError:
            continue
    return done
def main() -> int:
    ap = argparse.ArgumentParser(description="HATCOM 2.0 Pass-Diff IR-gdb Bug Hunter")
    ap.add_argument("--campaign", action="store_true", help="Run full Pass-Diff bug hunting campaign")
    ap.add_argument("--target", default="", help="Run a single target ID substring")
    ap.add_argument("--mode", default="all", choices=("all", "riscv_turbo", "archetypes", "commits", "eliminators"))
    ap.add_argument("--since", default="2026-09-01")
    ap.add_argument("--limit", type=int, default=60)
    ap.add_argument("--rounds", type=int, default=7)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--policy", default="hybrid", choices=("hybrid", "fast", "heavy"))
    ap.add_argument("--resume", action="store_true", help="Skip target_ids already completed in v2-passdiff-log.jsonl")
    ap.add_argument("--v8-src", default=str(Path.home() / "v8"))
    ap.add_argument("--d8", default="")
    ap.add_argument("--api-base", default=DEFAULT_API_BASE)
    ap.add_argument("--api-key", default=DEFAULT_API_KEY)
    ap.add_argument("--fast-model", default=DEFAULT_FAST_MODEL)
    ap.add_argument("--heavy-model", default=DEFAULT_HEAVY_MODEL)
    ap.add_argument("--api-format", default=DEFAULT_API_FORMAT, choices=("openai", "anthropic"))
    ap.add_argument("--effort", default="medium", choices=("", "low", "medium", "high"))
    ap.add_argument("--thinking-budget", type=int, default=-1)
    ap.add_argument("--min-interval", type=float, default=1.0)
    args = ap.parse_args()
    if not args.campaign and not args.target:
        ap.print_help()
        return 1
    v8_src = Path(args.v8_src)
    d8_path = auto_detect_d8(v8_src, args.d8)
    if not Path(d8_path).is_file():
        print(f"ERROR: d8 binary not found at {d8_path}", file=sys.stderr)
        return 1
    profiles = build_flag_profiles(d8_path)
    print(f"d8={d8_path}", flush=True)
    print("active opt profiles:", [n for n, _ in profiles["opt_modes"]], flush=True)
    print("active trace profiles:", [n for n, _, _ in profiles["trace_configs"]], flush=True)
    print(f"ast validation mode: {profiles.get('ast_mode', 'none')}", flush=True)
    system_prompt = SYSTEM_PROMPT_PATH.read_text(encoding="utf-8")
    fast_client = ChatClient(
        args.api_base, args.api_key, args.fast_model,
        thinking_budget=args.thinking_budget, min_interval=args.min_interval, api_format=args.api_format,
    )
    heavy_client = ChatClient(
        args.api_base, args.api_key, args.heavy_model,
        reasoning_effort=args.effort, thinking_budget=args.thinking_budget, min_interval=args.min_interval, api_format=args.api_format,
    )
    queue = pminer.build_campaign_queue(v8_src, mode=args.mode, since=args.since, limit=args.limit)
    if args.target:
        q = args.target.lower()
        queue = [t for t in queue if q in t["id"].lower() or q in t["title"].lower()][:1]
    if args.resume:
        done = _load_completed_targets()
        queue = [t for t in queue if t["id"] not in done]
        print(f"resume: skipped {len(done)} completed target(s), {len(queue)} remaining", flush=True)
    if not queue:
        print("No targets to run.", flush=True)
        return 0
    print(f"Launching HATCOM 2.0 campaign: {len(queue)} targets, rounds={args.rounds}, workers={args.workers}, policy={args.policy}", flush=True)
    total_hits = 0
    if args.workers <= 1 or len(queue) == 1:
        for t in queue:
            total_hits += hunt_target(t, d8_path, profiles, system_prompt, fast_client, heavy_client, args.policy, args.rounds)
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = [
                ex.submit(hunt_target, t, d8_path, profiles, system_prompt, fast_client, heavy_client, args.policy, args.rounds)
                for t in queue
            ]
            for fut in as_completed(futs):
                try:
                    total_hits += fut.result()
                except Exception as exc:
                    print(f"  [worker error] {exc}", file=sys.stderr, flush=True)
    print(f"\nCampaign finished. Confirmed 3/3 findings: {total_hits}", flush=True)
    return 2 if total_hits > 0 else 0
if __name__ == "__main__":
    raise SystemExit(main())

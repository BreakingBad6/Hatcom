import json
import os
import sys
import time
import urllib.error
import urllib.request
API_BASE = "https://api.deepseek.com"
API_KEY = os.environ.get("HATCOM_LLM_API_KEY", "use yours")
MODEL = "deepseek-flash"
class Client:
    def __init__(self, reasoning_effort: str):
        self.reasoning_effort = reasoning_effort
    def generate(self, system_prompt: str, user_prompt: str) -> str:
        body = json.dumps({"model": MODEL, "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}], "stream": True, "reasoning_effort": self.reasoning_effort}).encode("utf-8")
        url = f"{API_BASE}/chat/completions"
        for attempt in range(1, 6):
            request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {API_KEY}"}, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=240) as response:
                    content = read_stream(response)
                if content:
                    return content
                error = RuntimeError("Empty streamed response (no content deltas)")
                if attempt == 5:
                    raise error
            except urllib.error.HTTPError as e:
                error = RuntimeError(f"API returned HTTP {e.code} for {url}\n{e.read().decode('utf-8', errors='replace')[:300]}")
                if e.code not in (502, 503, 504, 429) or attempt == 5:
                    raise error from e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                error = RuntimeError(f"Network error connecting to {url}: {getattr(e, 'reason', e)}")
                if attempt == 5:
                    raise error from e
            print(f"  retry {attempt}/5 in {min(2 ** attempt, 30)}s: {str(error)[:140]}", file=sys.stderr, flush=True)
            time.sleep(min(2 ** attempt, 30))
def read_stream(resp) -> str:
    parts = []
    for raw_line in resp:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line.startswith("data:"):
            continue
        data = line[len("data:"):].strip()
        if data == "[DONE]":
            break
        try:
            chunk = json.loads(data)
        except json.JSONDecodeError:
            continue
        choices = chunk.get("choices")
        if not choices:
            continue
        piece = (choices[0].get("delta") or {}).get("content")
        if piece:
            parts.append(piece)
    return "".join(parts)

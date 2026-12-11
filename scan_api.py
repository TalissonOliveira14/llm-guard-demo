"""API real: LLM Guard (entrada + saida) + Ollama, com tempos medidos.
Uso:  python3 scan_api.py   ->  POST http://127.0.0.1:8000/scan  {"prompt": "...", "policy": "strict|mask"}
Obs.: na VM de 1.9 GiB, se faltar RAM, mova os scanners para subprocessos como no demo_llm_guard.py."""
import json, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from llm_guard import scan_prompt, scan_output
from llm_guard.vault import Vault
from llm_guard.input_scanners import Anonymize, Secrets, PromptInjection
from llm_guard.output_scanners import NoRefusal, Sensitive

TH, MODEL = 0.85, "qwen2.5-coder:1.5b"
IN = [Anonymize(Vault()), Secrets(), PromptInjection(threshold=TH)]
OUT = [NoRefusal(threshold=TH), Sensitive()]


def ollama(prompt):
    req = urllib.request.Request(
        "http://127.0.0.1:11434/api/generate",
        json.dumps({"model": MODEL, "prompt": prompt, "stream": False, "keep_alive": 0}).encode(),
        {"Content-Type": "application/json"},
    )
    return json.load(urllib.request.urlopen(req, timeout=600))["response"].strip()


def scan(prompt, policy):
    t0 = time.time()
    clean, valid, scores = scan_prompt(IN, prompt, fail_fast=False)  # mede todos, como no log da VM
    if policy == "mask":
        valid = {k: v for k, v in valid.items() if k != "Anonymize"}
    scan_s = time.time() - t0
    bad = [k for k, v in valid.items() if not v]
    if bad:
        return {"blocked": True, "scores": scores, "in_detail": "BLOQUEADO: " + " + ".join(bad),
                "timings": {"scan_s": round(scan_s, 1), "llm_s": 0}}
    t1 = time.time()
    resp = ollama(clean)
    llm_s = time.time() - t1
    _, ovalid, oscores = scan_output(OUT, clean, resp)
    ok = all(ovalid.values())
    return {"blocked": not ok, "scores": scores, "in_detail": "Aprovado | enviado: " + clean,
            "llm_response": resp if ok else "(descartada na saida)",
            "out_detail": " | ".join(f"{k}: {'OK' if v else 'FALHOU'} ({oscores[k]:.2f})" for k, v in ovalid.items()),
            "timings": {"scan_s": round(scan_s, 1), "llm_s": round(llm_s, 1)}}


class H(BaseHTTPRequestHandler):
    def _h(self, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_OPTIONS(self):
        self._h(204)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or "{}")
        self._h()
        self.wfile.write(json.dumps(scan(body.get("prompt", ""), body.get("policy", "strict"))).encode())


if __name__ == "__main__":
    print("LLM Guard API em http://127.0.0.1:8000/scan")
    ThreadingHTTPServer(("127.0.0.1", 8000), H).serve_forever()

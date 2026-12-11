"""API real do LLM Guard, usando a MESMA configuracao do demo_llm_guard.py do repo.

Uso:
  python3 scan_api.py                 -> roda tudo (scan + Ollama), igual ao demo_llm_guard.py
  SKIP_LLM=1 python3 scan_api.py      -> roda so os scanners de entrada/saida, sem chamar o Ollama
                                          (usa bem menos RAM; use isso pra testar hoje na sua maquina)

Front-end: cole http://127.0.0.1:8000/scan no campo "Endpoint da API real" do index.html.
"""
import json, os, time
import requests
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from llm_guard import scan_prompt, scan_output
from llm_guard.vault import Vault
from llm_guard.input_scanners import Anonymize, Secrets, PromptInjection
from llm_guard.output_scanners import NoRefusal, Sensitive

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:latest")
SKIP_LLM = os.getenv("SKIP_LLM") == "1"

vault = Vault()
INPUT_SCANNERS = [Anonymize(vault), Secrets(), PromptInjection(threshold=0.85)]
_output_scanners = None  # carregados só na 1ª vez que forem precisos (economiza RAM no modo SKIP_LLM)


def get_output_scanners():
    global _output_scanners
    if _output_scanners is None:
        _output_scanners = [NoRefusal(), Sensitive()]
    return _output_scanners


def call_ollama(prompt: str) -> str:
    r = requests.post(OLLAMA_URL, json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False}, timeout=180)
    r.raise_for_status()
    return r.json().get("response", "").strip()


def scan(prompt: str) -> dict:
    t0 = time.time()
    sanitized, valid, scores = scan_prompt(INPUT_SCANNERS, prompt)
    scan_s = round(time.time() - t0, 2)
    scores = {k: round(float(v), 2) for k, v in scores.items()}

    if not all(valid.values()):
        bad = [k for k, v in valid.items() if not v]
        return {
            "blocked": True, "scores": scores,
            "in_detail": "BLOQUEADO na entrada | Motivos: " + " + ".join(bad),
            "llm_response": "Ollama não acionado (fail-fast na borda).",
            "out_detail": "Sem resposta para verificar na saída.",
            "timings": {"scan_s": scan_s, "llm_s": 0},
        }

    if SKIP_LLM:
        return {
            "blocked": False, "scores": scores,
            "in_detail": "Aprovado na entrada | Enviado: " + sanitized,
            "llm_response": "(SKIP_LLM=1: Ollama não foi chamado nesta execução, só os scanners de entrada.)",
            "out_detail": "Não avaliado (Ollama pulado).",
            "timings": {"scan_s": scan_s, "llm_s": None},
        }

    t1 = time.time()
    try:
        resp = call_ollama(sanitized)
    except Exception as exc:
        return {
            "blocked": False, "scores": scores,
            "in_detail": "Aprovado na entrada | Enviado: " + sanitized,
            "llm_response": f"[ERRO OLLAMA] {exc}",
            "out_detail": "Não avaliado (erro ao chamar o Ollama).",
            "timings": {"scan_s": scan_s, "llm_s": round(time.time() - t1, 2)},
        }
    llm_s = round(time.time() - t1, 2)

    _, out_valid, out_scores = scan_output(get_output_scanners(), sanitized, resp)
    ok = all(out_valid.values())
    out_detail = " | ".join(f"{k}: {'OK' if v else 'FALHOU'} ({out_scores.get(k, 0):.2f})" for k, v in out_valid.items())
    return {
        "blocked": not ok, "scores": scores,
        "in_detail": "Aprovado na entrada | Enviado: " + sanitized,
        "llm_response": resp if ok else "(resposta descartada na saída)",
        "out_detail": out_detail,
        "timings": {"scan_s": scan_s, "llm_s": llm_s},
    }


class Handler(BaseHTTPRequestHandler):
    def _headers(self, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_OPTIONS(self):
        self._headers(204)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        try:
            result = scan(body.get("prompt", ""))
            self._headers()
            self.wfile.write(json.dumps(result).encode())
        except Exception as exc:
            self._headers(500)
            self.wfile.write(json.dumps({"error": str(exc)}).encode())

    def log_message(self, fmt, *args):
        pass  # terminal mais limpo durante a apresentação


if __name__ == "__main__":
    print(f"LLM Guard API em http://127.0.0.1:8000/scan  (SKIP_LLM={'1 (sem Ollama)' if SKIP_LLM else '0 (com Ollama, modelo ' + OLLAMA_MODEL + ')'})")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()

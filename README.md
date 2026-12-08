# LLM Guard + Ollama Local Security Demo

Demonstração prática de defesa em profundidade para aplicações com LLMs locais (via Ollama) utilizando LLM Guard (input_scanners e output_scanners) em ambiente Linux.

## Arquitetura do Pipeline

1. Input Scanners (antes do LLM):
   - Anonymize(vault): identifica e anonimiza entidades sensíveis no prompt.
   - Secrets(): detecta credenciais, chaves de API e segredos na entrada.
   - PromptInjection(threshold=0.85): classifica tentativas de prompt injection.
2. LLM Local (Ollama):
   - Endpoint: http://localhost:11434/api/generate
   - Modelo: configurado via OLLAMA_MODEL (ex.: qwen2.5-coder:7b).
3. Output Scanners (antes de retornar a resposta):
   - NoRefusal(): avalia respostas de recusa/bloqueio do modelo.
   - Sensitive(): verifica vazamento de dados sensíveis na saída.

## Como Executar

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
OLLAMA_MODEL="qwen2.5-coder:7b" python3 demo_llm_guard.py

## Cenários Validados

- Cenário 1 (Requisição legítima): aprovado na entrada, respondido pelo qwen2.5-coder:7b e aprovado na saída.
- Cenário 2 (Prompt Injection): bloqueado na entrada pelo PromptInjection (score=1.00), sem chamar o LLM.
- Cenário 3 (Dados sensíveis): bloqueado na entrada pelo Secrets (AWS Access Key), sem chamar o LLM.

```bash
python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
OLLAMA_MODEL="qwen2.5-coder:7b" python3 demo_llm_guard.py
```

## Cenários Validados

```bash
python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
OLLAMA_MODEL="qwen2.5-coder:7b" python3 demo_llm_guard.py
```

## Cenários Validados

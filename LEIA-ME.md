# Portal cativo de referência para Wi-Fi público municipal (laboratório)

Implementa os requisitos R1–R10 do artigo e os verifica com testes automatizados.

## Requisitos de software
Python 3.11+ com `starlette`, `uvicorn`, `python-multipart`, `cryptography`; para testes e medições, `pytest`, `httpx` e `scipy`.
```
pip install starlette uvicorn python-multipart cryptography pytest httpx scipy
```

## Executar o portal
```
cd portal && PORTAL_ORIGIN=https://127.0.0.1:8443 python3 serve.py      # HTTPS 8443 (TLS 1.3) + redirecionamento HTTP 8080
```
Na primeira execução são gerados um certificado autoassinado (`cert.pem`), as chaves de pseudonimização, de OTP e de
cifragem (`portal.keys`, permissão 600) e o banco SQLite. O gateway de SMS é simulado: os códigos são gravados em
`sms_outbox/<desafio>.txt`. A liberação da rede no controlador é simulada pela tabela `allowlist`.

## Testes de conformidade (26 testes, R1–R10)
```
python3 -m pytest -q tests                      # proposta completa: 26 aprovados
TEST_PROTECT=0 python3 -m pytest -q tests       # linha de base sem proteção de dados: falham R5 e R7
```

## Medições de desempenho
```
python3 bench/bench.py --saida bench/resultados.jsonl --reps 5
```
Configurações A (HTTP, dados em claro), B (TLS 1.3, dados em claro) e C (proposta). Resultados publicados em
`bench/resultados.jsonl` (por repetição) e `bench/agregado.json` (médias e desvios). O limite de envios por IP é
desativado na medição (`PORTAL_IP_LIMIT=0`), pois todos os clientes simulados partem do mesmo endereço.

Os limites superiores do intervalo de confiança de 95% da diferença C − B da mediana citados no artigo (5,0%, 3,1% e
6,8% com 1, 10 e 50 usuários simultâneos) são recalculados a partir de `bench/resultados.jsonl` com:
```
python3 bench/ic.py bench/resultados.jsonl      # IC de Welch, cinco repetições por configuração
```

## Limites
Laboratório: SMS, controlador de rede e carga simulados; medições em loopback numa VM de 2 vCPUs compartilhadas com o
gerador de carga. Não contém dados de nenhum serviço real. Os números de telefone usados nos testes e nas medições são fictícios (DDD 00).

## Análise complementar: teste de equivalência
```
python3 bench/tost.py --saida bench/tost_resultados.json
```
Calcula, por carga, a média das medianas por repetição e o desvio-padrão, o teste de Mann-Whitney B vs C e o TOST com
margem de ±10% da média de B (Welch, n = 5). A equivalência entre B e C **não** foi demonstrada em nenhuma carga
(p de equivalência 0,094; 0,235; 0,313 com 1, 10 e 50 usuários), o que é coerente com o artigo, que só afirma limites
superiores para o acréscimo de latência.

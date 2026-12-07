"""
Intervalo de confiança de 95% (Welch) da diferença C − B da média das medianas (p50) entre repetições,
em porcentagem da média de B, para 1, 10 e 50 usuários simultâneos. Reproduz os limites superiores
citados no artigo (§5.2).
Uso: python3 ic.py [resultados.jsonl]
"""
import json
import statistics as st
import sys

from scipy import stats

arq = sys.argv[1] if len(sys.argv) > 1 else "resultados.jsonl"
rs = [json.loads(l) for l in open(arq) if l.strip()]
print("usuários  n_B  n_C  dif(%)  IC95% inf(%)  IC95% sup(%)")
for conc in sorted({r["concorrencia"] for r in rs}):
    B = [r["p50_ms"] for r in rs if r["config"] == "B" and r["concorrencia"] == conc]
    C = [r["p50_ms"] for r in rs if r["config"] == "C" and r["concorrencia"] == conc]
    mb, mc = st.mean(B), st.mean(C)
    vb, vc = st.variance(B) / len(B), st.variance(C) / len(C)
    se = (vb + vc) ** 0.5
    gl = (vb + vc) ** 2 / (vb ** 2 / (len(B) - 1) + vc ** 2 / (len(C) - 1))   # Welch–Satterthwaite
    t = stats.t.ppf(0.975, gl)
    d = mc - mb
    print(f"{conc:8d}  {len(B):3d}  {len(C):3d}  {100*d/mb:6.1f}  {100*(d-t*se)/mb:12.1f}  {100*(d+t*se)/mb:12.1f}")

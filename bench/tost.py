"""Teste de equivalência (TOST) B vs C por carga, a partir de bench/resultados.jsonl.

Reproduz os números da Tabela 2 do artigo (v4): medianas por repetição (p50_ms),
média das medianas, desvio-padrão, Mann-Whitney B vs C e TOST com margem de
±10% da média de B (Welch, n = 5 por configuração). Uso:
    python3 bench/tost.py [--saida bench/tost_resultados.json]
"""
import argparse, json
import numpy as np
from scipy import stats

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--entrada", default="bench/resultados.jsonl")
    ap.add_argument("--saida", default="bench/tost_resultados.json")
    args = ap.parse_args()
    rows = [json.loads(l) for l in open(args.entrada)]
    out = {}
    for load in (1, 10, 50):
        d = {}
        for cfg in ("A", "B", "C"):
            v = np.array([r["p50_ms"] for r in rows if r["config"] == cfg and r["concorrencia"] == load])
            d[cfg] = {"media_das_medianas_ms": round(float(v.mean()), 1),
                      "dp_ms": round(float(v.std(ddof=1)), 1), "n": len(v)}
        B = np.array([r["p50_ms"] for r in rows if r["config"] == "B" and r["concorrencia"] == load])
        C = np.array([r["p50_ms"] for r in rows if r["config"] == "C" and r["concorrencia"] == load])
        mw = stats.mannwhitneyu(B, C, alternative="two-sided")
        margin = 0.10 * B.mean()
        diff = float(C.mean() - B.mean())
        se = float(np.sqrt(B.var(ddof=1) / 5 + C.var(ddof=1) / 5))
        df = float((B.var(ddof=1) / 5 + C.var(ddof=1) / 5) ** 2 /
                   ((B.var(ddof=1) / 5) ** 2 / 4 + (C.var(ddof=1) / 5) ** 2 / 4))
        t1 = (diff + margin) / se
        t2 = (margin - diff) / se
        p1 = float(1 - stats.t.cdf(t1, df))
        p2 = float(1 - stats.t.cdf(t2, df))
        ci = stats.t.interval(0.90, df, loc=diff, scale=se)
        d["mann_whitney_B_vs_C_p"] = round(float(mw.pvalue), 2)
        d["tost_margem_ms"] = round(float(margin), 2)
        d["tost_diferenca_C_menos_B_ms"] = round(diff, 2)
        d["tost_p_equivalencia"] = round(max(p1, p2), 3)
        d["tost_ic90_diferenca_ms"] = [round(float(ci[0]), 2), round(float(ci[1]), 2)]
        d["tost_equivalencia_demonstrada"] = bool(max(p1, p2) < 0.05)
        out[f"carga_{load}"] = d
    json.dump(out, open(args.saida, "w"), indent=1, ensure_ascii=False)
    print(json.dumps(out, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main()

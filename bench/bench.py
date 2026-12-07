"""
Mede o custo das medidas de segurança no fluxo completo de autenticação.

Configurações:
  A  linha de base: HTTP, telefone e registros em claro          (PORTAL_TLS=0, PORTAL_PROTECT=0)
  B  só transporte: TLS 1.3, telefone e registros em claro        (PORTAL_TLS=1, PORTAL_PROTECT=0)
  C  proposta: TLS 1.3 + pseudônimo HMAC + registros AES-GCM      (PORTAL_TLS=1, PORTAL_PROTECT=1)

Cada usuário virtual abre uma conexão nova (como um dispositivo que chega à praça) e executa:
GET / -> POST /otp -> leitura do SMS simulado -> POST /verify -> GET /status -> GET /captive-api.
Uso: python3 bench.py --saida resultados.jsonl [--reps 5]
"""
import argparse
import asyncio
import json
import os
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "portal", "serve.py")
PORT = 28443
CONFIGS = {"A": ("0", "0"), "B": ("1", "0"), "C": ("1", "1")}
LEVELS = [(1, 100), (10, 300), (50, 500)]          # (usuários simultâneos, fluxos por rodada)


def wait(port):
    for _ in range(150):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close(); return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("servidor não subiu")


async def flow(base, ctx, outbox, phone, origin):
    t0 = time.perf_counter()
    async with httpx.AsyncClient(base_url=base, verify=ctx, headers={"Origin": origin}, timeout=30) as c:
        await c.get("/")
        r = await c.post("/otp", data={"phone": phone, "consent": "1"})
        cid = re.search(r"name='challenge' value='([^']+)'", r.text).group(1)
        code = open(os.path.join(outbox, f"{cid}.txt")).read().strip().split(";")[1]
        r = await c.post("/verify", data={"challenge": cid, "code": code})
        assert r.status_code == 303, r.status_code
        st = await c.get("/status")
        assert st.status_code == 200
        await c.get("/captive-api")
    return time.perf_counter() - t0


async def level(base, ctx, outbox, origin, conc, total, offset):
    sem = asyncio.Semaphore(conc)
    lat = []

    async def one(i):
        async with sem:
            lat.append(await flow(base, ctx, outbox, f"+55009{offset + i:08d}", origin))
    t0 = time.perf_counter()
    await asyncio.gather(*(one(i) for i in range(total)))
    wall = time.perf_counter() - t0
    lat.sort()
    return {"p50_ms": 1000 * statistics.median(lat), "p95_ms": 1000 * lat[int(0.95 * (len(lat) - 1))],
            "media_ms": 1000 * statistics.mean(lat), "fluxos_s": total / wall, "n": total}


def run_config(name, rep, out):
    tls, prot = CONFIGS[name]
    d = tempfile.mkdtemp(prefix=f"bench{name}")
    scheme = "https" if tls == "1" else "http"
    origin = f"{scheme}://127.0.0.1:{PORT}"
    env = dict(os.environ, PORTAL_DB=f"{d}/p.db", PORTAL_KEYS=f"{d}/p.keys", PORTAL_OUTBOX=f"{d}/out",
               PORTAL_ORIGIN=origin, PORTAL_TLS=tls, PORTAL_PROTECT=prot, PORTAL_IP_LIMIT="0")
    p = subprocess.Popen([sys.executable, SERVER, "--tls", tls, "--https-port", str(PORT), "--http-port", str(PORT + 1)],
                         cwd=d, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait(PORT)
        ctx = ssl.create_default_context(cafile=f"{d}/cert.pem") if tls == "1" else False
        offset = 0
        asyncio.run(level(origin, ctx, f"{d}/out", origin, 5, 20, 90_000_000))      # aquecimento
        for conc, total in LEVELS:
            res = asyncio.run(level(origin, ctx, f"{d}/out", origin, conc, total, offset))
            offset += total
            res.update(config=name, rep=rep, concorrencia=conc)
            with open(out, "a") as f:
                f.write(json.dumps(res) + "\n")
            print(name, rep, conc, {k: round(v, 1) for k, v in res.items() if isinstance(v, float)}, flush=True)
    finally:
        p.terminate(); p.wait(10); shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--saida", required=True)
    ap.add_argument("--reps", type=int, default=5)
    a = ap.parse_args()
    for rep in range(a.reps):
        for name in ("A", "B", "C") if rep % 2 == 0 else ("C", "B", "A"):     # ordem alternada entre repetições
            run_config(name, rep, a.saida)

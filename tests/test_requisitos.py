"""Testes de conformidade: cada função verifica um requisito (R1–R10) do artigo."""
import json
import socket
import sqlite3
import ssl
import sys
import os
from datetime import date, timedelta

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from conftest import HTTP, HTTPS, ORIGIN, login, new_phone, read_sms, request_otp


def db(server):
    return sqlite3.connect(server["db"])


# R1 ---------------------------------------------------------------------------------------------
def test_R1_http_apenas_redireciona(server):
    for path in ["/", "/status", "/captive-api", "/termos"]:
        r = httpx.get(f"http://127.0.0.1:{HTTP}{path}")
        assert r.status_code == 308 and r.headers["location"].startswith("https://") and r.content == b""


def test_R1_somente_tls13(server):
    ctx = ssl.create_default_context(cafile=server["cert"])
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ssl.SSLError):
        with socket.create_connection(("127.0.0.1", HTTPS)) as s, ctx.wrap_socket(s, server_hostname="127.0.0.1"):
            pass
    ctx = ssl.create_default_context(cafile=server["cert"])
    with socket.create_connection(("127.0.0.1", HTTPS)) as s, ctx.wrap_socket(s, server_hostname="127.0.0.1") as t:
        assert t.version() == "TLSv1.3"


# R2 ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/", "/termos", "/captive-api", "/status"])
def test_R2_cabecalhos_de_seguranca(client, path):
    h = client.get(path).headers
    assert "max-age=31536000" in h["strict-transport-security"]
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer" and "server" not in h


# R3 ---------------------------------------------------------------------------------------------
def test_R3_cookie_de_sessao_protegido(client, server):
    _, r = login(client, server)
    sc = r.headers["set-cookie"]
    assert sc.startswith("__Host-sess=") and "Secure" in sc and "HttpOnly" in sc and "SameSite=strict" in sc
    tok = client.cookies.get("__Host-sess")
    assert len(tok) >= 43                                         # 32 bytes aleatórios em base64url
    assert tok not in r.headers.get("location", "")
    st = client.get("/status")
    assert st.status_code == 200 and tok not in st.text           # token nunca aparece em HTML
    with db(server) as c:
        assert c.execute("SELECT count(*) FROM session WHERE token_hash=?", (tok,)).fetchone()[0] == 0


def test_R3_sessao_renovada_a_cada_login(client, server):
    phone, _ = login(client, server)
    t1 = client.cookies.get("__Host-sess")
    with httpx.Client(base_url=ORIGIN, verify=ssl.create_default_context(cafile=server["cert"]), headers={"Origin": ORIGIN}) as c2:
        login(c2, server, phone)
        t2 = c2.cookies.get("__Host-sess")
    assert t1 != t2
    assert client.get("/status", follow_redirects=False).status_code == 303     # sessão antiga invalidada


def test_R3_sem_sessao_nao_ha_status(server):
    with httpx.Client(base_url=ORIGIN, verify=ssl.create_default_context(cafile=server["cert"])) as c:
        assert c.get("/status").status_code == 303
        c.cookies.set("__Host-sess", "x" * 43)
        assert c.get("/status").status_code == 303


# R4 ---------------------------------------------------------------------------------------------
def test_R4_otp_uso_unico(client, server):
    _, cid = request_otp(client, new_phone())
    code = read_sms(server, cid)
    assert client.post("/verify", data={"challenge": cid, "code": code}).status_code in (200, 303)
    with httpx.Client(base_url=ORIGIN, verify=ssl.create_default_context(cafile=server["cert"]), headers={"Origin": ORIGIN}) as c2:
        assert c2.post("/verify", data={"challenge": cid, "code": code}).status_code == 401


def test_R4_otp_limite_de_tentativas(client, server):
    _, cid = request_otp(client, new_phone())
    code = read_sms(server, cid)
    wrong = f"{(int(code) + 1) % 10**6:06d}"
    for _ in range(5):
        assert client.post("/verify", data={"challenge": cid, "code": wrong}).status_code == 401
    assert client.post("/verify", data={"challenge": cid, "code": code}).status_code == 401   # bloqueado


def test_R4_otp_expira(client, server):
    _, cid = request_otp(client, new_phone())
    code = read_sms(server, cid)
    with db(server) as c:
        c.execute("UPDATE challenge SET expires=0 WHERE id=?", (cid,))
    assert client.post("/verify", data={"challenge": cid, "code": code}).status_code == 401


def test_R4_limite_de_envios_e_resposta_indistinguivel(client, server):
    phone = new_phone()
    bodies, sent = [], 0
    for _ in range(5):
        r, cid = request_otp(client, phone)
        bodies.append(r.text.replace(cid, "X"))
        sent += read_sms(server, cid) is not None
    assert sent == 3                                              # no máximo 3 envios por número na janela
    assert len(set(bodies)) == 1                                  # resposta idêntica com e sem envio


def test_R4_codigo_com_6_digitos_e_entropia(client, server):
    codes = set()
    for _ in range(30):
        _, cid = request_otp(client, new_phone())
        c = read_sms(server, cid)
        assert len(c) == 6 and c.isdigit()
        codes.add(c)
    assert len(codes) >= 29


# R5 ---------------------------------------------------------------------------------------------
def test_R5_minimizacao_esquema(server):
    with db(server) as c:
        cols = {r[1].lower() for t in ("subscriber", "consent", "challenge", "session", "conn_log", "allowlist")
                for r in c.execute(f"PRAGMA table_info({t})")}
    proibidos = {"cpf", "nascimento", "birth", "nome", "name", "email", "phone", "telefone", "senha", "password"}
    assert not cols & proibidos


def test_R5_telefone_nunca_em_claro(client, server):
    phone, _ = login(client, server)
    raw = b""
    for f in (server["db"], server["db"] + "-wal"):
        if os.path.exists(f):
            raw += open(f, "rb").read()
    assert phone.encode() not in raw and phone[3:].encode() not in raw


# R6 ---------------------------------------------------------------------------------------------
def test_R6_consentimento_registrado_e_revogavel(client, server):
    login(client, server)
    with db(server) as c:
        pseudo, ver, sha = c.execute("SELECT pseudo, terms_version, terms_sha256 FROM consent "
                                     "ORDER BY rowid DESC LIMIT 1").fetchone()
    assert ver == "1.0" and len(sha) == 64
    assert client.post("/revogar").status_code == 200
    with db(server) as c:
        assert c.execute("SELECT count(*) FROM subscriber WHERE pseudo=?", (pseudo,)).fetchone()[0] == 0
        assert c.execute("SELECT count(*) FROM session WHERE pseudo=?", (pseudo,)).fetchone()[0] == 0
        assert c.execute("SELECT revoked FROM consent WHERE pseudo=? ORDER BY rowid DESC", (pseudo,)).fetchone()[0]


def test_R6_sem_consentimento_nao_ha_envio(client, server):
    r = client.post("/otp", data={"phone": new_phone()})
    assert r.status_code == 400


# R7 ---------------------------------------------------------------------------------------------
def test_R7_registros_de_conexao_cifrados(client, server):
    login(client, server)
    keys = {k: bytes.fromhex(v) for k, v in json.load(open(server["keys"])).items()}
    with db(server) as c:
        blob = c.execute("SELECT blob FROM conn_log ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert b"127.0.0.1" not in blob and b"inicio" not in blob
    rec = json.loads(AESGCM(keys["log"]).decrypt(blob[:12], blob[12:], b"conn_log"))
    assert rec["ip"] == "127.0.0.1" and rec["inicio"] > 0
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(Exception):
        AESGCM(keys["log"]).decrypt(tampered[:12], tampered[12:], b"conn_log")      # integridade (AEAD)


def test_R7_chave_fora_do_banco(server):
    assert os.stat(server["keys"]).st_mode & 0o077 == 0
    keys = json.load(open(server["keys"]))
    raw = open(server["db"], "rb").read()
    assert all(v.encode() not in raw for v in keys.values())


# R8 ---------------------------------------------------------------------------------------------
def test_R8_descarte_por_prazo_de_retencao(server, monkeypatch):
    with db(server) as c:
        old = (date.today() - timedelta(days=366)).isoformat()
        recent = (date.today() - timedelta(days=364)).isoformat()
        c.execute("INSERT INTO conn_log (day, blob) VALUES (?, x'00')", (old,))
        c.execute("INSERT INTO conn_log (day, blob) VALUES (?, x'00')", (recent,))
    for k in ("PORTAL_DB", "PORTAL_KEYS", "PORTAL_OUTBOX"):
        monkeypatch.setenv(k, {"PORTAL_DB": server["db"], "PORTAL_KEYS": server["keys"],
                               "PORTAL_OUTBOX": server["outbox"]}[k])
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "portal"))
    import app as portal
    assert portal.purge_logs() >= 1
    with db(server) as c:
        assert c.execute("SELECT count(*) FROM conn_log WHERE day=?", (old,)).fetchone()[0] == 0
        assert c.execute("SELECT count(*) FROM conn_log WHERE day=?", (recent,)).fetchone()[0] == 1


# R9 ---------------------------------------------------------------------------------------------
def test_R9_api_rfc8908(server):
    with httpx.Client(base_url=ORIGIN, verify=ssl.create_default_context(cafile=server["cert"]), headers={"Origin": ORIGIN}) as c:
        with db(server) as d:
            d.execute("DELETE FROM allowlist")
        r = c.get("/captive-api")
        assert r.headers["content-type"].startswith("application/captive+json")
        assert r.json() == {"captive": True, "user-portal-url": f"{ORIGIN}/"}
        login(c, server)
        j = c.get("/captive-api").json()
        assert j["captive"] is False and 0 < j["seconds-remaining"] <= 3600


# R10 --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/otp", "/verify", "/logout", "/revogar"])
def test_R10_origem_cruzada_recusada(server, path):
    with httpx.Client(base_url=ORIGIN, verify=ssl.create_default_context(cafile=server["cert"]), headers={"Origin": "https://malicioso.example"}) as c:
        assert c.post(path, data={"phone": new_phone(), "consent": "1"}).status_code == 403

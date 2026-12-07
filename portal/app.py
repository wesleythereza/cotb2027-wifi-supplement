"""
Portal cativo de referência (laboratório) para Wi-Fi público municipal.

Implementa os requisitos R1–R10 do artigo:
  R1  todo o fluxo sob TLS; a porta HTTP apenas redireciona (sem conteúdo);
  R2  cabeçalhos de segurança (HSTS, CSP, no-store, nosniff, no-referrer);
  R3  sessão com identificador aleatório de 256 bits, só em cookie __Host- Secure/HttpOnly/SameSite=Strict,
      nunca em URL ou HTML; armazenado no servidor apenas como hash; renovado a cada login; vida curta;
  R4  OTP de uso único, com expiração, limite de tentativas e de envios; resposta idêntica para qualquer número;
  R5  minimização: nenhum documento, data de nascimento, nome ou e-mail; telefone guardado só como pseudônimo HMAC;
  R6  consentimento registrado (versão e hash dos termos) e revogável, com exclusão do perfil;
  R7  registros de conexão (Marco Civil) cifrados com AES-GCM, chave fora do banco;
  R8  descarte automático dos registros ao fim do prazo de retenção;
  R9  API de portal cativo (RFC 8908) sob TLS;
  R10 proteção contra requisições entre origens (verificação de Origin) em todas as ações POST.

Configurações (variáveis de ambiente):
  PORTAL_PROTECT=1|0   1 = proposta completa (HMAC + AES-GCM); 0 = linha de base sem proteção de dados
  PORTAL_DB, PORTAL_KEYS, PORTAL_OUTBOX, PORTAL_IP_LIMIT (0 desativa o limite por IP, só para medição de carga)
O gateway de SMS é simulado: cada mensagem é gravada em PORTAL_OUTBOX/<desafio>.txt, como faria um provedor externo.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

# ---------------------------------------------------------------- configuração
PROTECT = os.environ.get("PORTAL_PROTECT", "1") == "1"
TLS = os.environ.get("PORTAL_TLS", "1") == "1"         # 0 só na linha de base de medição
COOKIE = "__Host-sess" if TLS else "sess"
DB_PATH = os.environ.get("PORTAL_DB", "portal.db")
KEYS_PATH = os.environ.get("PORTAL_KEYS", "portal.keys")
OUTBOX = os.environ.get("PORTAL_OUTBOX", "sms_outbox")
IP_LIMIT = int(os.environ.get("PORTAL_IP_LIMIT", "20"))      # envios de OTP por IP por janela (0 = sem limite)
PUBLIC_ORIGIN = os.environ.get("PORTAL_ORIGIN", "https://portal.lab:8443")

OTP_TTL = 300               # s
OTP_MAX_ATTEMPTS = 5
OTP_SENDS_PER_NUMBER = 3    # por janela
RATE_WINDOW = 900           # s
SESSION_TTL = 3600          # s (vida absoluta da sessão)
RETENTION_DAYS = 365        # Marco Civil, art. 13
TERMS_VERSION = "1.0"
TERMS_TEXT = ("Termos de uso do Wi-Fi público (laboratório). Dados tratados: pseudônimo do telefone, consentimento e "
              "registros de conexão (IP, início e fim), guardados por 1 ano por obrigação legal e cifrados.")
TERMS_SHA256 = hashlib.sha256(TERMS_TEXT.encode()).hexdigest()
PHONE_RE = re.compile(r"^\+55\d{2}9\d{8}$")


def _load_keys():
    if os.path.exists(KEYS_PATH):
        k = json.load(open(KEYS_PATH))
    else:
        k = {"pseudo": secrets.token_hex(32), "otp": secrets.token_hex(32), "log": AESGCM.generate_key(256).hex()}
        fd = os.open(KEYS_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(k, f)
    return {n: bytes.fromhex(v) for n, v in k.items()}


KEYS = _load_keys()
AEAD = AESGCM(KEYS["log"])
os.makedirs(OUTBOX, exist_ok=True)

# ---------------------------------------------------------------- persistência
_db_lock = threading.Lock()
_db = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
_db.execute("PRAGMA journal_mode=WAL")
_db.executescript("""
CREATE TABLE IF NOT EXISTS subscriber (pseudo TEXT PRIMARY KEY, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS consent (pseudo TEXT NOT NULL, terms_version TEXT NOT NULL, terms_sha256 TEXT NOT NULL,
                                    granted INTEGER NOT NULL, revoked INTEGER);
CREATE TABLE IF NOT EXISTS challenge (id TEXT PRIMARY KEY, pseudo TEXT NOT NULL, code_mac TEXT NOT NULL,
                                      expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS session (token_hash TEXT PRIMARY KEY, pseudo TEXT NOT NULL, ip TEXT NOT NULL,
                                    expires INTEGER NOT NULL, log_id INTEGER);
CREATE TABLE IF NOT EXISTS conn_log (id INTEGER PRIMARY KEY AUTOINCREMENT, day TEXT NOT NULL, blob BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS allowlist (ip TEXT PRIMARY KEY, expires INTEGER NOT NULL);
""")


def q(sql, args=(), one=False):
    with _db_lock:
        cur = _db.execute(sql, args)
        rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


# ---------------------------------------------------------------- primitivas de proteção
def pseudonym(phone: str) -> str:
    if not PROTECT:
        return phone                                         # linha de base: telefone em claro
    return hmac.new(KEYS["pseudo"], phone.encode(), hashlib.sha256).hexdigest()


def otp_mac(challenge_id: str, code: str) -> str:
    if not PROTECT:
        return code
    return hmac.new(KEYS["otp"], f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


def seal(record: dict) -> bytes:
    data = json.dumps(record, separators=(",", ":")).encode()
    if not PROTECT:
        return data
    nonce = secrets.token_bytes(12)
    return nonce + AEAD.encrypt(nonce, data, b"conn_log")


def unseal(blob: bytes) -> dict:
    if not PROTECT:
        return json.loads(blob)
    return json.loads(AEAD.decrypt(blob[:12], blob[12:], b"conn_log"))


def token_hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


# ---------------------------------------------------------------- limites de taxa
_rl_lock = threading.Lock()
_rl = defaultdict(deque)


def allow(key: str, limit: int) -> bool:
    if limit <= 0:
        return True
    now = time.time()
    with _rl_lock:
        dq = _rl[key]
        while dq and dq[0] <= now - RATE_WINDOW:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True


# ---------------------------------------------------------------- gateway de SMS simulado
def sms_send(phone: str, challenge_id: str, code: str):
    with open(os.path.join(OUTBOX, f"{challenge_id}.txt"), "w") as f:
        f.write(f"{phone};{code}\n")


# ---------------------------------------------------------------- respostas
SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
}
if TLS:
    SEC_HEADERS["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = (f"<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'><meta name='viewport' "
           f"content='width=device-width,initial-scale=1'><title>{html.escape(title)}</title></head>"
           f"<body><main><h1>{html.escape(title)}</h1>{body}</main></body></html>")
    return HTMLResponse(doc, status_code=status, headers=SEC_HEADERS)


def client_ip(req: Request) -> str:
    return req.client.host if req.client else "0.0.0.0"


def same_origin(req: Request) -> bool:
    o = req.headers.get("origin")
    return o is None or o == PUBLIC_ORIGIN    # navegadores modernos enviam Origin em POST; ausente = cliente não navegador


def current_session(req: Request):
    tok = req.cookies.get(COOKIE)
    if not tok:
        return None
    row = q("SELECT pseudo, ip, expires, log_id FROM session WHERE token_hash=?", (token_hash(tok),), one=True)
    if not row or row[2] < time.time():
        return None
    return row


# ---------------------------------------------------------------- rotas
async def index(req: Request):
    body = ("<p>Acesso gratuito à Internet. Informe seu celular para receber um código de uso único.</p>"
            "<form method='post' action='/otp'>"
            "<label>Celular <input name='phone' inputmode='tel' autocomplete='tel' placeholder='+55DD9XXXXXXXX' required></label>"
            "<label><input type='checkbox' name='consent' value='1' required> Li e aceito os "
            "<a href='/termos'>termos de uso</a></label><button>Receber código</button></form>")
    return page("Wi-Fi público", body)


async def terms(req: Request):
    return page("Termos de uso", f"<p>Versão {TERMS_VERSION}.</p><p>{html.escape(TERMS_TEXT)}</p>")


async def request_otp(req: Request):
    if not same_origin(req):
        return page("Requisição recusada", "<p>Origem inválida.</p>", 403)
    form = await req.form()
    phone = str(form.get("phone", "")).replace(" ", "").replace("-", "")
    if form.get("consent") != "1":
        return page("Consentimento necessário", "<p>É preciso aceitar os termos de uso.</p>", 400)
    if not PHONE_RE.match(phone):
        return page("Número inválido", "<p>Use o formato +55DD9XXXXXXXX.</p>", 400)
    if not allow(f"ip:{client_ip(req)}", IP_LIMIT):
        return page("Muitas tentativas", "<p>Aguarde alguns minutos.</p>", 429)
    pseudo = pseudonym(phone)
    cid = secrets.token_urlsafe(16)
    if allow(f"num:{pseudo}", OTP_SENDS_PER_NUMBER):
        code = f"{secrets.randbelow(10**6):06d}"
        q("INSERT INTO challenge (id, pseudo, code_mac, expires) VALUES (?,?,?,?)",
          (cid, pseudo, otp_mac(cid, code), int(time.time()) + OTP_TTL))
        sms_send(phone, cid, code)
    # mesma resposta com ou sem envio: não revela limites nem a existência de cadastro
    body = ("<p>Se o número for válido, você receberá um código por SMS em instantes.</p>"
            "<form method='post' action='/verify'>"
            f"<input type='hidden' name='challenge' value='{html.escape(cid)}'>"
            "<label>Código <input name='code' inputmode='numeric' autocomplete='one-time-code' pattern='[0-9]{6}' required></label>"
            f"<input type='hidden' name='consent_version' value='{TERMS_VERSION}'><button>Conectar</button></form>")
    return page("Confirme o código", body)


async def verify(req: Request):
    if not same_origin(req):
        return page("Requisição recusada", "<p>Origem inválida.</p>", 403)
    form = await req.form()
    cid, code = str(form.get("challenge", "")), str(form.get("code", ""))
    row = q("SELECT pseudo, code_mac, expires, attempts, used FROM challenge WHERE id=?", (cid,), one=True)
    fail = page("Código inválido", "<p>Código inválido ou expirado. <a href='/'>Recomeçar</a>.</p>", 401)
    if not row or row[4] or row[2] < time.time() or row[3] >= OTP_MAX_ATTEMPTS:
        return fail
    q("UPDATE challenge SET attempts=attempts+1 WHERE id=?", (cid,))
    if not hmac.compare_digest(row[1], otp_mac(cid, code)):
        return fail
    q("UPDATE challenge SET used=1 WHERE id=?", (cid,))
    pseudo, now, ip = row[0], int(time.time()), client_ip(req)
    q("INSERT OR IGNORE INTO subscriber (pseudo, created) VALUES (?,?)", (pseudo, now))
    q("INSERT INTO consent (pseudo, terms_version, terms_sha256, granted) VALUES (?,?,?,?)",
      (pseudo, TERMS_VERSION, TERMS_SHA256, now))
    q("DELETE FROM session WHERE pseudo=?", (pseudo,))                    # renovação: invalida sessões anteriores
    day = datetime.now(timezone.utc).date().isoformat()
    with _db_lock:
        cur = _db.execute("INSERT INTO conn_log (day, blob) VALUES (?,?)",
                          (day, seal({"pseudo": pseudo, "ip": ip, "inicio": now, "fim": None})))
        log_id = cur.lastrowid
    tok = secrets.token_urlsafe(32)
    q("INSERT INTO session (token_hash, pseudo, ip, expires, log_id) VALUES (?,?,?,?,?)",
      (token_hash(tok), pseudo, ip, now + SESSION_TTL, log_id))
    q("INSERT OR REPLACE INTO allowlist (ip, expires) VALUES (?,?)", (ip, now + SESSION_TTL))   # liberação simulada
    resp = RedirectResponse("/status", status_code=303, headers=SEC_HEADERS)
    resp.set_cookie(COOKIE, tok, max_age=SESSION_TTL, path="/", secure=TLS, httponly=True, samesite="strict")
    return resp


async def status(req: Request):
    s = current_session(req)
    if not s:
        return RedirectResponse("/", status_code=303, headers=SEC_HEADERS)
    rest = max(0, s[2] - int(time.time())) // 60
    body = (f"<p>Conectado. Tempo restante: {rest} min.</p>"
            "<form method='post' action='/logout'><button>Desconectar</button></form>"
            "<form method='post' action='/revogar'><button>Revogar consentimento e excluir meu cadastro</button></form>")
    return page("Conexão ativa", body)


def _close(s, ip):
    if s[3]:
        row = q("SELECT blob FROM conn_log WHERE id=?", (s[3],), one=True)
        if row:
            rec = unseal(row[0]); rec["fim"] = int(time.time())
            q("UPDATE conn_log SET blob=? WHERE id=?", (seal(rec), s[3]))
    q("DELETE FROM allowlist WHERE ip=?", (ip,))


async def logout(req: Request):
    if not same_origin(req):
        return page("Requisição recusada", "<p>Origem inválida.</p>", 403)
    s = current_session(req)
    if s:
        _close(s, s[1])
        q("DELETE FROM session WHERE pseudo=?", (s[0],))
    resp = page("Desconectado", "<p>Sessão encerrada.</p>")
    resp.delete_cookie(COOKIE, path="/", secure=TLS, httponly=True, samesite="strict")
    return resp


async def revoke(req: Request):
    if not same_origin(req):
        return page("Requisição recusada", "<p>Origem inválida.</p>", 403)
    s = current_session(req)
    if not s:
        return RedirectResponse("/", status_code=303, headers=SEC_HEADERS)
    _close(s, s[1])
    now = int(time.time())
    q("UPDATE consent SET revoked=? WHERE pseudo=? AND revoked IS NULL", (now, s[0]))
    q("DELETE FROM session WHERE pseudo=?", (s[0],))
    q("DELETE FROM challenge WHERE pseudo=?", (s[0],))
    q("DELETE FROM subscriber WHERE pseudo=?", (s[0],))
    # registros de conexão permanecem até o fim do prazo legal (LGPD, art. 16, I; Marco Civil, art. 13)
    resp = page("Consentimento revogado", "<p>Seu cadastro foi excluído. Registros de conexão exigidos por lei "
                "permanecem cifrados até o fim do prazo legal.</p>")
    resp.delete_cookie(COOKIE, path="/", secure=TLS, httponly=True, samesite="strict")
    return resp


async def captive_api(req: Request):
    """RFC 8908: API de portal cativo (application/captive+json)."""
    ip = client_ip(req)
    row = q("SELECT expires FROM allowlist WHERE ip=?", (ip,), one=True)
    now = int(time.time())
    if row and row[0] > now:
        data = {"captive": False, "seconds-remaining": row[0] - now}
    else:
        data = {"captive": True, "user-portal-url": f"{PUBLIC_ORIGIN}/"}
    return JSONResponse(data, media_type="application/captive+json", headers=SEC_HEADERS)


def purge_logs(today=None) -> int:
    """R8: remove registros de conexão com mais de RETENTION_DAYS dias."""
    today = today or datetime.now(timezone.utc).date()
    limit = (today - timedelta(days=RETENTION_DAYS)).isoformat()
    with _db_lock:
        n = _db.execute("DELETE FROM conn_log WHERE day < ?", (limit,)).rowcount
    q("DELETE FROM challenge WHERE expires < ?", (int(time.time()) - OTP_TTL,))
    q("DELETE FROM session WHERE expires < ?", (int(time.time()),))
    return n


app = Starlette(routes=[
    Route("/", index), Route("/termos", terms),
    Route("/otp", request_otp, methods=["POST"]), Route("/verify", verify, methods=["POST"]),
    Route("/status", status), Route("/logout", logout, methods=["POST"]),
    Route("/revogar", revoke, methods=["POST"]), Route("/captive-api", captive_api),
])


# ---------------------------------------------------------------- porta HTTP: só redireciona (R1)
async def http_redirect(scope, receive, send):
    if scope["type"] != "http":
        return
    await send({"type": "http.response.start", "status": 308,
                "headers": [(b"location", f"{PUBLIC_ORIGIN}/".encode()), (b"content-length", b"0"),
                            (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": b""})

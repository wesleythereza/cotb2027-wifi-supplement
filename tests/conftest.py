import os
import ssl
import re
import socket
import subprocess
import sys
import time

import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "portal", "serve.py")
HTTPS, HTTP = 18443, 18080
ORIGIN = f"https://127.0.0.1:{HTTPS}"


def _wait(port, t=15):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("servidor não subiu")


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    d = tmp_path_factory.mktemp("portal")
    env = dict(os.environ, PORTAL_DB=str(d / "portal.db"), PORTAL_KEYS=str(d / "portal.keys"),
               PORTAL_OUTBOX=str(d / "outbox"), PORTAL_ORIGIN=ORIGIN, PORTAL_PROTECT=os.environ.get("TEST_PROTECT", "1"), PORTAL_TLS="1",
               PORTAL_IP_LIMIT="0")
    p = subprocess.Popen([sys.executable, SERVER, "--https-port", str(HTTPS), "--http-port", str(HTTP)], cwd=d,
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    _wait(HTTPS); _wait(HTTP)
    yield {"dir": d, "cert": str(d / "cert.pem"), "db": str(d / "portal.db"), "keys": str(d / "portal.keys"),
           "outbox": str(d / "outbox")}
    p.terminate(); p.wait(10)


@pytest.fixture
def client(server):
    with httpx.Client(base_url=ORIGIN, verify=ssl.create_default_context(cafile=server["cert"]), headers={"Origin": ORIGIN}) as c:
        yield c


_n = [0]


def new_phone():
    _n[0] += 1
    return f"+55659{_n[0]:08d}"


def request_otp(c, phone):
    r = c.post("/otp", data={"phone": phone, "consent": "1"})
    m = re.search(r"name='challenge' value='([^']+)'", r.text)
    return r, (m.group(1) if m else None)


def read_sms(server, cid):
    p = os.path.join(server["outbox"], f"{cid}.txt")
    if not os.path.exists(p):
        return None
    return open(p).read().strip().split(";")[1]


def login(c, server, phone=None):
    phone = phone or new_phone()
    _, cid = request_otp(c, phone)
    code = read_sms(server, cid)
    r = c.post("/verify", data={"challenge": cid, "code": code})
    return phone, r

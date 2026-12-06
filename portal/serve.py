"""Inicia o portal: HTTPS (TLS 1.3 mínimo) na porta 8443 e redirecionamento HTTP na 8080.
Uso: python3 serve.py [--tls 1|0] [--https-port 8443] [--http-port 8080]
Com --tls 0 (só na linha de base de medição), o portal é servido em HTTP puro na porta https-port."""
import argparse
import asyncio
import datetime
import ipaddress
import os
import ssl
import sys

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))


def ensure_cert(cert="cert.pem", key="key.pem"):
    if os.path.exists(cert) and os.path.exists(key):
        return cert, key
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "portal.lab")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("portal.lab"), x509.DNSName("localhost"),
                                                     x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
         .sign(k, hashes.SHA256()))
    open(cert, "wb").write(c.public_bytes(serialization.Encoding.PEM))
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    return cert, key


async def main(a):
    sys.path.insert(0, HERE)
    import app as portal
    servers = []
    if a.tls:
        cert, key = ensure_cert()
        cfg = uvicorn.Config(portal.app, host="127.0.0.1", port=a.https_port, ssl_certfile=cert, ssl_keyfile=key,
                             log_level="warning", access_log=False, server_header=False)
        cfg.load()
        cfg.ssl.minimum_version = ssl.TLSVersion.TLSv1_3        # R1: somente TLS 1.3
        servers.append(uvicorn.Server(cfg))
        rcfg = uvicorn.Config(portal.http_redirect, host="127.0.0.1", port=a.http_port, log_level="warning",
                              access_log=False, server_header=False)
        servers.append(uvicorn.Server(rcfg))
    else:
        servers.append(uvicorn.Server(uvicorn.Config(portal.app, host="127.0.0.1", port=a.https_port,
                                                     log_level="warning", access_log=False, server_header=False)))
    await asyncio.gather(*(s.serve() for s in servers))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tls", type=int, default=1)
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--http-port", type=int, default=8080)
    asyncio.run(main(ap.parse_args()))

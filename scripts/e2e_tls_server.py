#!/usr/bin/env python3
"""종단 시험용 서버. 같은 앱을 http·https·mTLS 세 포트에서 함께 서빙한다(127.0.0.1 만).

    python scripts/e2e_tls_server.py 설정.json
설정: {"folder": "인증서 폴더", "ports": [http, https, mTLS], "env": {"SWINV_DB_URL": "…", …}}
폴더에 인증서가 없으면 만든다: ca.pem, server.pem·server.key(localhost), client.pem·client.key, 이들을 발급하지 않은 other-ca.pem
"""
from __future__ import annotations

import json
import ssl
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from swinventory.server.main import create_app_from_env


def issue(folder: Path, name: str, issuer: tuple[x509.Name, rsa.RSAPrivateKey] | None = None,
          usage: x509.ObjectIdentifier | None = None) -> tuple[x509.Name, rsa.RSAPrivateKey]:
    """name.pem 과 name.key 를 쓰고 (이름, 키) 를 돌려준다. 발급자가 없으면 CA 다."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"swinventory e2e {name}")])
    issuer_name, issuer_key = issuer or (subject, key)
    ca, now = issuer is None, datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder(issuer_name, subject, key.public_key(), x509.random_serial_number(), now - timedelta(hours=1), now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=not ca, key_encipherment=not ca, key_cert_sign=ca, crl_sign=ca, content_commitment=False,
                                     data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if usage is not None:
        builder = (builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False))
    (folder / f"{name}.pem").write_bytes(builder.sign(issuer_key, hashes.SHA256()).public_bytes(Encoding.PEM))
    (folder / f"{name}.key").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return subject, key


def main(config: dict) -> None:
    folder = Path(config["folder"])
    if not (folder / "ca.pem").exists():
        ca = issue(folder, "ca")
        issue(folder, "server", ca, ExtendedKeyUsageOID.SERVER_AUTH)
        issue(folder, "client", ca, ExtendedKeyUsageOID.CLIENT_AUTH)
        issue(folder, "other-ca")
    app = create_app_from_env(config["env"])
    tls = {"ssl_certfile": folder / "server.pem", "ssl_keyfile": folder / "server.key"}
    mtls = {**tls, "ssl_ca_certs": str(folder / "ca.pem"), "ssl_cert_reqs": ssl.CERT_REQUIRED}
    # 앱의 시작 작업은 앱마다 한 번만 할 수 있고, 수집과 등록에는 필요 없다
    servers = [uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, lifespan="off", **options))
               for port, options in zip(config["ports"], ({}, tls, mtls), strict=True)]
    for server in servers[1:]:
        threading.Thread(target=server.run, daemon=True).start()
    while not all(server.started for server in servers[1:]):
        time.sleep(0.05)
    servers[0].run()   # http 포트가 답하면 나머지도 준비된 것이다


if __name__ == "__main__":
    main(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))

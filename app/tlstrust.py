"""2.58.0 사설 인증서 장비 접속 — 서버가 준 인증서를 관리자가 지문으로 확인하고 그 커넥터에만 신뢰로 등록(ca_pem)

  · 인증서 사슬 맨 위가 자체 서명 CA 이고 접속 주소가 인증서 이름과 맞으면 그 CA 를 신뢰(장비 인증서를 갱신해도 유지)
  · 그렇지 않으면(이름 불일치·CA 없음) 서버 인증서 한 장만 고정 — 그 인증서와 정확히 같을 때만 접속, 바뀌면 다시 등록
"""
from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
from typing import Any


def as_bool(v: Any) -> bool:
    """verify_tls 값 정리 — JSON 편집·YAML 의 "false"·0·빈 값도 '끔'으로"""
    return v.strip().lower() in ("1", "true", "yes", "on") if isinstance(v, str) else bool(v)


def pinned_ctx(pem: str, hostname_check: bool) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)          # 공개 CA 는 넣지 않는다 — 등록한 것만 신뢰
    ctx.check_hostname = hostname_check
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN      # 서버 인증서 한 장만 등록해도 검증되게
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)   # 장비 자체 CA 는 확장 필드가 빠진 경우가 많음
    ctx.load_verify_locations(cadata=pem)
    return ctx


def fetch_chain(host: str, port: int, timeout: float = 8.0) -> list[bytes]:
    """검증 없이 핸드셰이크만 해서 서버가 준 인증서들(DER, 서버 인증서가 맨 앞). 데이터는 보내지 않는다"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        leaf = t.getpeercert(binary_form=True)
        try:
            raw = t.get_unverified_chain() if hasattr(t, "get_unverified_chain") else t._sslobj.get_unverified_chain()
            chain = [c if isinstance(c, bytes) else ssl.PEM_cert_to_DER_cert(c.public_bytes()) for c in raw or []]
        except Exception:  # noqa: BLE001 — 사슬을 못 읽는 파이썬이면 서버 인증서만
            chain = []
    if not leaf:
        raise ValueError("서버가 인증서를 주지 않았습니다")
    return chain if chain and chain[0] == leaf else [leaf]


def _is_ca(der: bytes) -> bool:
    from cryptography import x509
    c = x509.load_der_x509_certificate(der)
    try:
        return c.subject == c.issuer and bool(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _handshake(host: str, port: int, pem: str, check: bool) -> bool:
    try:
        with socket.create_connection((host, port), timeout=8) as s, pinned_ctx(pem, check).wrap_socket(s, server_hostname=host):
            return True
    except ssl.SSLError:
        return False


def inspect(host: str, port: int) -> dict[str, Any]:
    """화면에 보여 줄 인증서 정보와 등록할 값(pem·mode)"""
    from .certs import _cert_from_der
    chain = fetch_chain(host, port)
    mode, der = "leaf", chain[0]
    if len(chain) > 1 and _is_ca(chain[-1]) and _handshake(host, port, ssl.DER_cert_to_PEM_cert(chain[-1]), True):
        mode, der = "ca", chain[-1]
    pem = ssl.DER_cert_to_PEM_cert(der)
    if not _handshake(host, port, pem, mode == "ca"):
        raise ValueError("이 인증서는 등록해도 검증되지 않습니다(만료됐거나 형식 문제) — 장비 인증서를 교체하거나 검증을 끄세요")
    fp = lambda d: ":".join(f"{b:02X}" for b in hashlib.sha256(d).digest())   # noqa: E731
    leaf = _cert_from_der(chain[0])
    return {"mode": mode, "pem": pem, "sha256": fp(der), "server": {**leaf, "sha256": fp(chain[0])}, "trust": {**_cert_from_der(der), "sha256": fp(der)}}


def split_host(target: str) -> tuple[str, int]:
    t = str(target).split("://")[-1].split("/")[0]
    try:
        return str(ipaddress.ip_address(t.strip("[]"))), 443
    except ValueError:
        pass
    h, _, p = t.rpartition(":")
    return (h.strip("[]"), int(p)) if h and p.isdigit() else (t, 443)

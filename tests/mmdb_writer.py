"""시험용 최소 MaxMind DB 작성기(형식: https://maxmind.github.io/MaxMind-DB/) — 네트워크 → 국가 코드만.
IPv6 트리, IPv4 는 ::/96 아래(::a.b.c.d). 레코드 크기 24·28·32."""
from __future__ import annotations

import ipaddress
import struct


def _ctrl(t: int, size: int) -> bytes:
    ext = t > 7
    head_t = 0 if ext else t
    if size < 29:
        out = bytes([(head_t << 5) | size])
        rest = b""
    elif size < 285:
        out, rest = bytes([(head_t << 5) | 29]), bytes([size - 29])
    elif size < 65821:
        out, rest = bytes([(head_t << 5) | 30]), (size - 285).to_bytes(2, "big")
    else:
        out, rest = bytes([(head_t << 5) | 31]), (size - 65821).to_bytes(3, "big")
    if ext:
        out += bytes([t - 7])
    return out + rest


def ptr(p: int) -> bytes:
    if p < 2048:
        return bytes([0x20 | (p >> 8), p & 0xFF])
    if p < 526336:
        q = p - 2048
        return bytes([0x28 | (q >> 16)]) + (q & 0xFFFF).to_bytes(2, "big")
    q = p - 526336
    return bytes([0x30 | (q >> 24)]) + (q & 0xFFFFFF).to_bytes(3, "big")


def enc(v, pool: dict | None = None, at: int = 0) -> bytes:
    """pool 을 주면 같은 문자열 키를 두 번째부터 포인터로(실제 DB 처럼) — at 은 이 값이 놓일 데이터 영역 오프셋"""
    if isinstance(v, dict) and pool is not None:
        out = _ctrl(7, len(v))
        for k, x in v.items():
            if k in pool:
                out += ptr(pool[k])
            else:
                pool[k] = at + len(out)
                out += enc(k)
            out += enc(x, pool, at + len(out))
        return out
    if isinstance(v, tuple):                         # ("u16"|"u32"|"u64", 값) — 메타데이터는 형식이 정해져 있음(libmaxminddb 검사)
        t, n = {"u16": (5, 2), "u32": (6, 4), "u64": (9, 8)}[v[0]]
        return _ctrl(t, n) + v[1].to_bytes(n, "big")
    if isinstance(v, bool):
        return _ctrl(14, int(v))
    if isinstance(v, str):
        b = v.encode()
        return _ctrl(2, len(b)) + b
    if isinstance(v, float):
        return _ctrl(3, 8) + struct.pack(">d", v)
    if isinstance(v, int):
        if v < 0:
            return _ctrl(8, 4) + struct.pack(">i", v)
        n = (v.bit_length() + 7) // 8
        t = 5 if n <= 2 else 6 if n <= 4 else 9
        return _ctrl(t, n) + (v.to_bytes(n, "big") if n else b"")
    if isinstance(v, dict):
        return _ctrl(7, len(v)) + b"".join(enc(k) + enc(x) for k, x in v.items())
    if isinstance(v, list):
        return _ctrl(11, len(v)) + b"".join(enc(x) for x in v)
    raise TypeError(type(v))


def build(nets: dict[str, str], record_size: int = 28, nested: bool = True) -> bytes:
    """nets: {"1.2.3.0/24": "US", "2001:db8::/32": "KR"} → .mmdb 바이트"""
    root: list = [None, None]
    data = b""
    offsets: dict[str, int] = {}
    pool: dict = {}
    for net, cc in nets.items():
        n = ipaddress.ip_network(net)
        if n.version == 4:
            bits = [0] * 96 + [int(x) for x in format(int(n.network_address), "032b")][:n.prefixlen]
        else:
            bits = [int(x) for x in format(int(n.network_address), "0128b")][:n.prefixlen]
        if cc not in offsets:
            offsets[cc] = len(data)
            data += enc({"country": {"iso_code": cc, "names": {"en": cc}}} if nested else {"country_code": cc}, pool, len(data))
        node = root
        for b in bits[:-1]:
            if not isinstance(node[b], list):
                node[b] = [None, None]
            node = node[b]
        node[bits[-1]] = ("D", offsets[cc])
    nodes: list[list] = []

    def number(n):
        idx = len(nodes)
        nodes.append(n)
        for i in (0, 1):
            if isinstance(n[i], list):
                number(n[i])
    number(root)
    ids = {id(n): i for i, n in enumerate(nodes)}
    cnt = len(nodes)
    tree = b""
    for n in nodes:
        recs = []
        for x in n:
            if x is None:
                recs.append(cnt)
            elif isinstance(x, list):
                recs.append(ids[id(x)])
            else:
                recs.append(cnt + 16 + x[1])
        l, r = recs
        if record_size == 24:
            tree += l.to_bytes(3, "big") + r.to_bytes(3, "big")
        elif record_size == 28:
            tree += l.to_bytes(4, "big")[1:] + bytes([((l >> 24) & 0x0F) << 4 | ((r >> 24) & 0x0F)]) + r.to_bytes(4, "big")[1:]
        else:
            tree += l.to_bytes(4, "big") + r.to_bytes(4, "big")
    meta = {"node_count": ("u32", cnt), "record_size": ("u16", record_size), "ip_version": ("u16", 6), "database_type": "Test-Country",
            "languages": ["en"], "binary_format_major_version": ("u16", 2), "binary_format_minor_version": ("u16", 0),
            "build_epoch": ("u64", 1766000000), "description": {"en": "test"}}
    return tree + b"\x00" * 16 + data + b"\xab\xcd\xefMaxMind.com" + enc(meta)

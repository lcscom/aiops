"""2.55.0 IP → 국가(오프라인) — MaxMind DB(.mmdb) 형식 읽기 전용 판독기. 외부 조회 없음.

2.58.0 부터 DB-IP Lite(CC BY 4.0, 출처 링크 표기)를 제품에 넣어 바로 쓴다(app/assets/geoip-country.mmdb — scripts/dev/update-geoip.sh 로 갱신).
더 새 파일을 쓰려면 '보안 › 관제 대시보드 › 설정'에서 올린다(올린 파일 우선, 지우면 내장으로 돌아감)
  · DB-IP IP to Country Lite (dbip-country-lite-YYYY-MM.mmdb, CC BY 4.0 — 화면에 출처 표기)
  · MaxMind GeoLite2-Country.mmdb (GeoLite2 EULA — 계정 필요)
형식: https://maxmind.github.io/MaxMind-DB/ (검색 트리 + 데이터 영역 + 메타데이터)

사설·예약 대역(RFC 1918·CGNAT·루프백·링크로컬·ULA 등)은 조회하지 않고 '내부'로 본다.
"""
from __future__ import annotations

import ipaddress
import os
import struct
import threading
from collections import OrderedDict
from typing import Any

META_MARK = b"\xab\xcd\xefMaxMind.com"


class MMDBError(ValueError):
    pass


class MMDB:
    """MaxMind DB 판독기(레코드 24·28·32비트, IPv4·IPv6 트리). 파일 전체를 메모리에 올린다(국가 DB ≈ 5~10MB)."""

    def __init__(self, data: bytes):
        i = data.rfind(META_MARK, max(0, len(data) - 128 * 1024))
        if i < 0:
            raise MMDBError("MaxMind DB 메타데이터 표식이 없습니다(.mmdb 파일이 아님)")
        self.buf = data
        self.meta, _ = self._decode(i + len(META_MARK), i + len(META_MARK))
        if not isinstance(self.meta, dict):
            raise MMDBError("메타데이터 해석 실패")
        try:
            self.node_count = int(self.meta["node_count"])
            self.record_size = int(self.meta["record_size"])
            self.ip_version = int(self.meta["ip_version"])
        except (KeyError, TypeError, ValueError) as e:
            raise MMDBError(f"메타데이터 필드 누락: {e}") from None
        if self.record_size not in (24, 28, 32):
            raise MMDBError(f"지원하지 않는 레코드 크기 {self.record_size}")
        self.node_bytes = self.record_size * 2 // 8
        self.tree_size = self.node_count * self.node_bytes
        self.data_start = self.tree_size + 16
        if self.data_start > i:
            raise MMDBError("검색 트리 크기가 파일보다 큽니다(손상)")
        self._v4_start = 0
        if self.ip_version == 6:
            n = 0
            for _ in range(96):
                if n >= self.node_count:
                    break
                n = self._read_node(n, 0)
            self._v4_start = n

    # ---------------------------------------------------------------- 트리
    def _read_node(self, node: int, bit: int) -> int:
        off = node * self.node_bytes
        b = self.buf
        if self.record_size == 24:
            o = off + bit * 3
            return int.from_bytes(b[o:o + 3], "big")
        if self.record_size == 28:
            if bit == 0:
                return ((b[off + 3] & 0xF0) << 20) | int.from_bytes(b[off:off + 3], "big")
            return ((b[off + 3] & 0x0F) << 24) | int.from_bytes(b[off + 4:off + 7], "big")
        o = off + bit * 4
        return int.from_bytes(b[o:o + 4], "big")

    def lookup(self, ip: str) -> Any:
        a = ipaddress.ip_address(ip)
        if a.version == 6 and self.ip_version == 4:
            return None
        packed = a.packed
        node = self._v4_start if (a.version == 4 and self.ip_version == 6) else 0
        bits = len(packed) * 8
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._read_node(node, (packed[i >> 3] >> (7 - (i & 7))) & 1)
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MMDBError("검색 트리 끝에 도달하지 못함(손상)")
        off = (node - self.node_count) - 16 + self.data_start
        if off >= len(self.buf):
            raise MMDBError("데이터 포인터가 파일 밖(손상)")
        v, _ = self._decode(off, self.data_start)
        return v

    # ---------------------------------------------------------------- 데이터 영역
    def _decode(self, off: int, base: int) -> tuple[Any, int]:
        b = self.buf
        ctrl = b[off]
        off += 1
        t = ctrl >> 5
        if t == 1:                                   # 포인터
            ss = (ctrl >> 3) & 3
            vvv = ctrl & 7
            if ss == 0:
                p = (vvv << 8) | b[off]
                off += 1
            elif ss == 1:
                p = ((vvv << 16) | int.from_bytes(b[off:off + 2], "big")) + 2048
                off += 2
            elif ss == 2:
                p = ((vvv << 24) | int.from_bytes(b[off:off + 3], "big")) + 526336
                off += 3
            else:
                p = int.from_bytes(b[off:off + 4], "big")
                off += 4
            v, _ = self._decode(base + p, base)
            return v, off
        if t == 0:                                   # 확장 형식
            t = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size >= 29:
            if size == 29:
                size = 29 + b[off]
                off += 1
            elif size == 30:
                size = 285 + int.from_bytes(b[off:off + 2], "big")
                off += 2
            else:
                size = 65821 + int.from_bytes(b[off:off + 3], "big")
                off += 3
        if t == 2:
            return b[off:off + size].decode("utf-8", "replace"), off + size
        if t == 3:
            return struct.unpack(">d", b[off:off + 8])[0], off + 8
        if t == 4:
            return bytes(b[off:off + size]), off + size
        if t in (5, 6, 9, 10):
            return int.from_bytes(b[off:off + size], "big"), off + size
        if t == 8:
            v = int.from_bytes(b[off:off + size], "big")
            if size == 4 and v & 0x80000000:
                v -= 1 << 32
            return v, off + size
        if t == 7:
            out = {}
            for _ in range(size):
                k, off = self._decode(off, base)
                v, off = self._decode(off, base)
                out[k] = v
            return out, off
        if t == 11:
            arr = []
            for _ in range(size):
                v, off = self._decode(off, base)
                arr.append(v)
            return arr, off
        if t == 14:
            return bool(size), off
        if t == 15:
            return struct.unpack(">f", b[off:off + 4])[0], off + 4
        if t in (12, 13):
            return None, off
        raise MMDBError(f"알 수 없는 데이터 형식 {t}")


def internal(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return bool(a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified
                or (a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10")))


def _country(rec: Any) -> str:
    if not isinstance(rec, dict):
        return ""
    for k in ("country", "registered_country", "represented_country"):
        c = rec.get(k)
        if isinstance(c, dict) and c.get("iso_code"):
            return str(c["iso_code"]).upper()[:2]
    if isinstance(rec.get("country_code"), str):                     # 일부 무료 DB(평면 형식)
        return rec["country_code"].upper()[:2]
    return ""


BUILTIN = os.path.join(os.path.dirname(__file__), "assets", "geoip-country.mmdb")


class GeoIP:
    """파일이 없으면 조회하지 않음(국가 = ''). 결과 캐시 LRU 20,000개."""

    def __init__(self, path: str, builtin: str | None = BUILTIN):
        self.path, self.builtin = path, builtin
        self.db: MMDB | None = None
        self.info: dict[str, Any] = {}
        self.cache: OrderedDict[str, str] = OrderedDict()
        self.lock = threading.Lock()
        self.error = ""
        self.reload()

    def reload(self) -> None:
        self.db, self.info, self.error = None, {}, ""
        self.cache.clear()
        if os.path.exists(self.path):
            self._load(self.path, False)
        if not self.db and self.builtin and os.path.exists(self.builtin):      # 올린 파일이 없거나 손상 → 내장 DB
            err = self.error
            self._load(self.builtin, True)
            self.error = err or self.error

    def _load(self, path: str, builtin: bool) -> None:
        try:
            with open(path, "rb") as f:
                db = MMDB(f.read())
            db.lookup("8.8.8.8")
            self.db = db
            m = db.meta
            self.info = {"type": str(m.get("database_type", "")), "built": int(m.get("build_epoch") or 0),
                         "ip_version": db.ip_version, "nodes": db.node_count, "size": os.path.getsize(path), "builtin": builtin,
                         "description": (m.get("description") or {}).get("en", "") if isinstance(m.get("description"), dict) else ""}
            if builtin:
                self.info.update(type="DB-IP Country Lite", description="DB-IP.com")
        except (OSError, MMDBError, ValueError, IndexError, struct.error) as e:
            self.error = f"{type(e).__name__}: {e}"[:200]

    @staticmethod
    def validate(data: bytes) -> dict[str, Any]:
        db = MMDB(data)
        db.lookup("8.8.8.8")
        return {"type": str(db.meta.get("database_type", "")), "built": int(db.meta.get("build_epoch") or 0), "ip_version": db.ip_version}

    def country(self, ip: str) -> str:
        """ISO 3166-1 alpha-2, 내부 대역이면 'LAN', 모르면 ''"""
        if not ip:
            return ""
        if internal(ip):
            return "LAN"
        if not self.db:
            return ""
        with self.lock:
            v = self.cache.get(ip)
            if v is not None:
                self.cache.move_to_end(ip)
                return v
        try:
            v = _country(self.db.lookup(ip))
        except (ValueError, MMDBError, IndexError, struct.error):
            v = ""
        with self.lock:
            self.cache[ip] = v
            if len(self.cache) > 20000:
                self.cache.popitem(last=False)
        return v

"""2.60.0 외부 IP 의 주인 — Cloudflare·AWS·Azure·Google·국내 통신사 등(오프라인 판정, 외부 조회 없음)

  ① 알려진 서비스 주소(Cloudflare Tunnel 접속점·공용 DNS)  ② 클라우드가 공개한 대역(리전 포함)  ③ AS 번호(DB-IP Lite)
자료: app/assets/geoip-asn.mmdb · cloudranges.json.gz (scripts/dev/update-geoip.sh 로 갱신)
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import os
from collections import OrderedDict
from typing import Any

from .geoip import MMDB, internal

A = os.path.join(os.path.dirname(__file__), "assets")
KIND = {"cdn": "CDN·엣지", "cloud": "클라우드", "isp": "통신사", "saas": "서비스", "dns": "공용 DNS", "hosting": "호스팅", "other": "기타"}
# AS 번호 → (키, 표시 이름, 종류)
ASN: dict[int, tuple[str, str, str]] = {}
for _k, _n, _t, _a in (
        ("cloudflare", "Cloudflare", "cdn", (13335, 209242, 132892)), ("aws", "AWS", "cloud", (16509, 14618, 8987)), ("azure", "Microsoft·Azure", "cloud", (8075, 8068, 8069, 12076)),
        ("google", "Google", "saas", (15169, 139070, 43515, 36040)), ("gcp", "Google Cloud", "cloud", (396982,)), ("oracle", "Oracle Cloud", "cloud", (31898,)), ("ibm", "IBM Cloud", "cloud", (36351,)),
        ("alibaba", "Alibaba Cloud", "cloud", (45102, 37963)), ("tencent", "Tencent Cloud", "cloud", (132203, 45090)), ("akamai", "Akamai", "cdn", (20940, 16625, 32787, 12222)), ("linode", "Akamai(Linode)", "cloud", (63949,)),
        ("fastly", "Fastly", "cdn", (54113,)), ("digitalocean", "DigitalOcean", "cloud", (14061,)), ("vultr", "Vultr", "cloud", (20473,)), ("ovh", "OVH", "hosting", (16276,)), ("hetzner", "Hetzner", "hosting", (24940, 213230)),
        ("naver", "NAVER Cloud", "cloud", (23576,)), ("kakao", "Kakao", "saas", (7625, 38099)), ("kt", "KT", "isp", (4766,)), ("skb", "SK브로드밴드", "isp", (9318,)), ("lgu", "LG유플러스", "isp", (3786, 17858)), ("kinx", "KINX", "hosting", (9286,)),
        ("meta", "Meta", "saas", (32934,)), ("apple", "Apple", "saas", (714, 6185)), ("github", "GitHub", "saas", (36459,)), ("yahoo", "Yahoo", "saas", (56173, 10310, 36647, 24376)), ("netflix", "Netflix", "saas", (2906,)),
        ("telegram", "Telegram", "saas", (62041, 59930))):
    for _x in _a:
        ASN[_x] = (_k, _n, _t)
CLOUD = {"aws": ("aws", "AWS", "cloud"), "azure": ("azure", "Azure", "cloud"), "googlecloud": ("gcp", "Google Cloud", "cloud"), "oracle": ("oracle", "Oracle Cloud", "cloud"), "cloudflare": ("cloudflare", "Cloudflare", "cdn"),
         "digitalocean": ("digitalocean", "DigitalOcean", "cloud"), "fastly": ("fastly", "Fastly", "cdn"), "linode": ("linode", "Akamai(Linode)", "cloud")}
# 서비스 주소: Cloudflare 문서(Tunnel with firewall)의 region1·region2.v2.argotunnel.com, 각 사 공용 DNS
SERVICE = [(ipaddress.ip_network(n), s) for n, s in (("198.41.192.0/24", "Cloudflare Tunnel"), ("198.41.200.0/24", "Cloudflare Tunnel"), ("8.8.8.8/32", "Google DNS"), ("8.8.4.4/32", "Google DNS"), ("1.1.1.1/32", "Cloudflare DNS"),
           ("1.0.0.1/32", "Cloudflare DNS"), ("168.126.63.1/32", "KT DNS"), ("168.126.63.2/32", "KT DNS"), ("9.9.9.9/32", "Quad9 DNS"), ("208.67.222.222/32", "OpenDNS"), ("208.67.220.220/32", "OpenDNS"))]
PORTS = {"udp/53": "DNS", "tcp/53": "DNS", "udp/7844": "Cloudflare Tunnel(QUIC)", "tcp/7844": "Cloudflare Tunnel(HTTP/2)", "tcp/443": "HTTPS", "udp/443": "HTTPS(QUIC)", "tcp/80": "HTTP", "udp/123": "시간 동기화(NTP)",
         "tcp/5228": "Google 푸시(FCM)", "tcp/5223": "Apple 푸시", "tcp/8883": "MQTT(TLS)", "tcp/1883": "MQTT", "udp/3478": "STUN(화상·P2P)", "tcp/22": "SSH", "tcp/3389": "원격 데스크톱(RDP)", "tcp/25": "메일(SMTP)",
         "tcp/587": "메일(SMTP)", "tcp/993": "메일(IMAPS)", "udp/500": "IPsec", "udp/4500": "IPsec", "udp/51820": "WireGuard", "tcp/853": "DNS(TLS)", "udp/514": "Syslog", "tcp/6514": "Syslog(TLS)", "tcp/445": "SMB"}


class Owners:
    def __init__(self, asn: str = os.path.join(A, "geoip-asn.mmdb"), ranges: str = os.path.join(A, "cloudranges.json.gz")):
        self.error, self.asn, self.nets = "", None, {}
        self.cache: OrderedDict[str, dict] = OrderedDict()
        try:
            with open(asn, "rb") as f:
                self.asn = MMDB(f.read())
        except (OSError, ValueError) as e:
            self.error = f"{type(e).__name__}: {e}"[:160]
        try:
            with gzip.open(ranges, "rt", encoding="utf-8") as f:
                for p, regs in json.load(f).items():
                    for reg, nets in regs.items():
                        for n in nets:
                            a, ln = n.split("/")
                            d, k = self.nets.setdefault(int(ln), {}), int(ipaddress.IPv4Address(a))
                            if reg or k not in d:
                                d[k] = (p, reg)
        except (OSError, ValueError) as e:
            self.error = f"{type(e).__name__}: {e}"[:160]
        self.lens = sorted(self.nets, reverse=True)

    def _range(self, a) -> tuple[str, str] | None:
        if a.version != 4:
            return None
        v, hit = int(a), None
        for ln in self.lens:                                       # 가장 구체적인 대역 우선, 리전이 없으면 더 넓은 대역에서 같은 사업자의 리전을 찾음
            x = self.nets[ln].get(v >> (32 - ln) << (32 - ln))
            if x and (hit is None or (x[0] == hit[0] and x[1])):
                hit = x
                if x[1]:
                    break
        return hit

    def get(self, ip: str) -> dict[str, Any]:
        """{key, name, kind, kind_ko, region, service, asn, org} — 내부·미상이면 {}"""
        c = self.cache.get(ip)
        if c is not None:
            return c
        out: dict[str, Any] = {}
        try:
            a = ipaddress.ip_address(ip)
            if not internal(ip):
                r = (self.asn.lookup(ip) if self.asn else None) or {}
                n, org = int(r.get("autonomous_system_number") or 0), str(r.get("autonomous_system_organization") or "")
                rg = self._range(a)
                k = CLOUD[rg[0]] if rg else ASN.get(n)
                if k or org:
                    k = k or ("as" + str(n), org, "other")
                    out = {"key": k[0], "name": k[1], "kind": k[2], "kind_ko": KIND[k[2]], "region": rg[1] if rg else "", "service": next((s for net, s in SERVICE if a.version == net.version and a in net), ""), "asn": n, "org": org}
                    if out["service"].endswith("DNS"):
                        out["kind"], out["kind_ko"] = "dns", KIND["dns"]
        except (ValueError, IndexError, KeyError):
            out = {}
        self.cache[ip] = out
        if len(self.cache) > 30000:
            self.cache.popitem(last=False)
        return out

    def label(self, ip: str) -> str:
        o = self.get(ip)
        return "" if not o else (o["service"] or o["name"]) + (f" · {o['region']}" if o["region"] else "")

    def shared(self, ip: str) -> bool:
        """막으면 관계없는 서비스까지 끊기는 주소 — CDN 엣지·공용 DNS·Cloudflare Tunnel"""
        o = self.get(ip)
        return bool(o and (o["service"] or o["kind"] in ("cdn", "dns")))

"""2.57.0 GitHub 에서 최신 버전 확인·내려받기 → 기존 패치 경로(서명 검증 → root 유닛 적용)로 설치

  GET  /api/system/update            설정·마지막 확인 결과·진행 상태
  POST /api/system/update/check      지금 확인
  POST /api/system/update/install    {"version": 화면에서 확인한 버전} — 내려받기 → 검증 → 적용 요청
  PUT  /api/system/update/config     저장소·브랜치·프록시·매일 자동 확인
모두 system 권한(관리자).

믿는 것은 번들의 Ed25519 서명뿐이다. releases/latest.json 과 조각 해시는 전송 오류·불일치를 빨리 알아내는 용도이고,
GitHub 저장소가 뚫려 latest.json 이 바뀌어도 이 서버가 믿는 키로 서명된 '현재보다 새' 번들이 아니면 설치되지 않는다(root 쪽도 다시 확인).
자동 설치는 하지 않는다 — 자동 확인(기본 꺼짐, 폐쇄망 고려)도 알려 주기만 한다. 서버가 보내는 정보는 파일 요청뿐이다.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

import httpx

from . import patching

RAW = "https://raw.githubusercontent.com"
DEFAULTS: dict[str, Any] = {"repo": "lcscom/aiops", "branch": "main", "proxy": "", "auto_check": False}
VER = re.compile(r"\d+\.\d+\.\d+")
SHA = re.compile(r"[0-9a-f]{64}")
BUSY = ("checking", "downloading", "verifying")


class UpdateError(ValueError):
    pass


def clean_config(c: dict) -> dict[str, Any]:
    c = {**DEFAULTS, **{k: v for k, v in (c or {}).items() if k in DEFAULTS and v is not None}}
    c["repo"], c["branch"], c["proxy"] = (str(c[k]).strip() for k in ("repo", "branch", "proxy"))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", c["repo"]) or c["repo"].split("/")[1] in (".", ".."):
        raise UpdateError("저장소는 '소유자/이름' 형식입니다")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", c["branch"]):
        raise UpdateError("브랜치 이름이 올바르지 않습니다")
    if c["proxy"]:
        u = urlsplit(c["proxy"])
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            raise UpdateError("프록시는 http://주소:포트 형식입니다(계정이 필요한 프록시는 지원하지 않음)")
    c["auto_check"] = bool(c["auto_check"])
    return c


def parse_latest(j: Any) -> dict[str, Any]:
    """latest.json 검사 — 파일 이름은 버전으로 정해진 형식만(경로 조작 방지)"""
    if not isinstance(j, dict) or j.get("product") != "vcf-aiops":
        raise UpdateError("latest.json 이 VCF AIops 릴리스 정보가 아닙니다")
    v = str(j.get("version", ""))
    if not VER.fullmatch(v):
        raise UpdateError("latest.json 버전 형식 오류")
    parts = j.get("parts")
    if not isinstance(parts, list) or not 1 <= len(parts) <= 99 or not SHA.fullmatch(str(j.get("sha256", ""))):
        raise UpdateError("latest.json 조각 목록 오류")
    out = []
    for i, p in enumerate(parts):
        if not isinstance(p, dict) or p.get("name") != f"vcf-aiops-patch-{v}.tgz.part{i:02d}" or not SHA.fullmatch(str(p.get("sha256", ""))) \
                or type(p.get("size")) is not int or not 0 < p["size"] <= 100 * 2**20:
            raise UpdateError(f"latest.json 조각 {i} 오류")
        out.append({"name": p["name"], "size": p["size"], "sha256": p["sha256"]})
    size = sum(p["size"] for p in out)
    if size > patching.MAX_BYTES:
        raise UpdateError("번들이 너무 큽니다")
    ch = [{"version": str(x.get("version", ""))[:20], "title": str(x.get("title", ""))[:200]} for x in (j.get("changes") or []) if isinstance(x, dict)][:30]
    key = str(j.get("signing_key_sha256", ""))
    return {"version": v, "created": str(j.get("created", ""))[:40], "sha256": j["sha256"], "size": size, "parts": out, "changes": ch,
            "signing_key_sha256": key if SHA.fullmatch(key) else ""}


class SelfUpdate:
    def __init__(self, cfg: dict | None, audit: Callable[..., Awaitable[Any]] | None = None, notify: Callable[[str], None] | None = None,
                 transport: httpx.AsyncBaseTransport | None = None):
        try:
            self.cfg = clean_config(cfg or {})
        except UpdateError as e:
            print(f"[update] 설정 오류 — 기본값 사용: {e}", flush=True)
            self.cfg = dict(DEFAULTS)
        self.audit, self.notify, self.transport = audit, notify or (lambda m: None), transport
        self.latest: dict[str, Any] | None = None
        self.checked = 0.0
        self.error = ""
        self.job: dict[str, Any] = {"state": "idle"}
        self.task: asyncio.Task | None = None
        self._told = ""

    def configure(self, c: dict) -> None:
        new = clean_config({**self.cfg, **c})
        if (new["repo"], new["branch"]) != (self.cfg["repo"], self.cfg["branch"]):
            self.latest, self.checked, self.error = None, 0.0, ""
        self.cfg = new

    def _client(self) -> httpx.AsyncClient:
        kw: dict[str, Any] = {"transport": self.transport} if self.transport else {"proxy": self.cfg["proxy"] or None}
        return httpx.AsyncClient(timeout=httpx.Timeout(60, connect=10), follow_redirects=False, headers={"User-Agent": "vcf-aiops-update"}, **kw)

    def _url(self, path: str) -> str:
        return f"{RAW}/{self.cfg['repo']}/{self.cfg['branch']}/releases/{path}"

    @property
    def newer(self) -> bool:
        return bool(self.latest) and patching.newer(self.latest)

    @property
    def available(self) -> str:
        return self.latest["version"] if self.newer else ""

    def _key_ok(self) -> bool | None:
        fp = (self.latest or {}).get("signing_key_sha256")
        return None if not fp else fp in {patching.key_fingerprint(k) for k in patching.trusted_keys()}

    def snapshot(self) -> dict[str, Any]:
        cur = patching.current_version()
        lt = {k: v for k, v in self.latest.items() if k != "parts"} if self.latest else None
        if lt:
            lt["changes"] = [c for c in lt["changes"] if patching._vt(c["version"]) > patching._vt(cur)]
        return {"config": self.cfg, "current": cur, "latest": lt, "newer": self.newer, "key_trusted": self._key_ok(), "checked": self.checked,
                "error": self.error, "job": {k: v for k, v in self.job.items()}, "web_apply": patching.UNIT.exists()}

    # ---------------------------------------------------------------- 확인
    async def check(self) -> dict[str, Any]:
        try:
            async with self._client() as c:
                r = await c.get(self._url("latest.json"), headers={"Cache-Control": "no-cache"})
            if r.status_code == 404:
                raise UpdateError(f"{self.cfg['repo']}({self.cfg['branch']})에 releases/latest.json 이 없습니다")
            if r.status_code != 200:
                raise UpdateError(f"GitHub 응답 HTTP {r.status_code}")
            if len(r.content) > 256 * 1024:
                raise UpdateError("latest.json 이 너무 큽니다")
            try:
                j = r.json()
            except ValueError:
                raise UpdateError("latest.json 형식 오류") from None
            self.latest, self.error = parse_latest(j), ""
        except httpx.HTTPError as e:
            self.error = f"GitHub 에 연결하지 못했습니다({type(e).__name__}) — 서버에서 raw.githubusercontent.com:443 이 열려 있는지, 프록시가 필요한지 확인하세요"
            raise UpdateError(self.error) from None
        except UpdateError as e:
            self.error = str(e)
            raise
        finally:
            self.checked = time.time()
        if self.available and self._told != self.available:
            self._told = self.available
            self.notify(f"VCF AIops 새 버전 {self.available} 이 있습니다(현재 {patching.current_version()}) — 시스템 › 패치에서 설치할 수 있습니다")
        return self.snapshot()

    # ---------------------------------------------------------------- 설치
    def start(self, version: str, user: str, ip: str = "") -> dict[str, Any]:
        if self.task and not self.task.done():
            raise RuntimeError("이미 내려받는 중입니다")
        if not patching.UNIT.exists():
            raise RuntimeError("이 설치본에는 웹 패치 적용 유닛(vcf-aiops-patch.path)이 없습니다 — 서버에서 sudo bash scripts/linux/update.sh 로 설치하세요")
        st = patching.status()
        if st.get("state") in ("queued", "running", "rolling_back") and time.time() - float(st.get("ts") or 0) < 1800:
            raise RuntimeError("패치가 진행 중입니다")
        if not self.latest or self.latest["version"] != version:
            raise RuntimeError("확인한 버전과 다릅니다 — '최신 버전 확인'을 다시 누르세요")
        if not self.newer:
            raise RuntimeError(f"현재 {patching.current_version()} 이 최신입니다")
        if self._key_ok() is False:
            raise RuntimeError("이 번들을 서명한 키를 이 서버가 아직 신뢰하지 않습니다 — 서버에서 sudo vcf-aiopsctl trust-key add 로 키를 먼저 등록하세요(docs/PATCH.md)")
        self.job = {"state": "downloading", "version": version, "done": 0, "total": self.latest["size"], "ts": time.time(), "by": user}
        self.task = asyncio.create_task(self._install(dict(self.latest), user, ip))
        return self.job

    async def _install(self, lt: dict, user: str, ip: str) -> None:
        dst: Path | None = None
        try:
            dst = await self._download(lt)
            self.job.update(state="verifying")
            m = await asyncio.to_thread(patching.verify_bundle, dst)
            if m["sha256"] != lt["sha256"]:
                raise UpdateError("합친 번들의 SHA-256 이 다릅니다")
            if m.get("version") != lt["version"]:
                raise UpdateError(f"번들 버전({m.get('version')})이 안내된 버전({lt['version']})과 다릅니다")
            if not patching.newer(m):
                raise UpdateError("현재보다 새 버전이 아닙니다")
            patching.request("apply", str(dst), user, force=False)
            self.job.update(state="queued", ts=time.time())
            await self._log(user, ip, lt["version"], "queued", {"from": patching.current_version(), "sha256": m["sha256"], "signed_by": m["signed_by"], "repo": self.cfg["repo"]})
        except asyncio.CancelledError:
            if dst:
                dst.unlink(missing_ok=True)
            self.job = {"state": "idle"}
            raise
        except Exception as e:  # noqa: BLE001
            if dst:
                dst.unlink(missing_ok=True)
            msg = str(e) if isinstance(e, (ValueError, RuntimeError)) else f"{type(e).__name__}: {e}"
            self.job.update(state="error", error=msg[:300], ts=time.time())
            await self._log(user, ip, lt["version"], "fail", {"error": msg[:300], "repo": self.cfg["repo"]})

    async def _log(self, user: str, ip: str, ver: str, result: str, detail: dict) -> None:
        if self.audit:
            try:
                await self.audit("system.update_install", user=user, ip=ip, target=ver, result=result, detail=detail)
            except Exception as e:  # noqa: BLE001
                print(f"[update] 감사 기록 실패: {type(e).__name__}", flush=True)

    async def _download(self, lt: dict) -> Path:
        d = patching.pdir() / "incoming"
        for old in d.glob("*"):
            if time.time() - old.stat().st_mtime > 60:
                old.unlink(missing_ok=True)
        if shutil.disk_usage(d).free < lt["size"] + 200 * 2**20:
            raise UpdateError(f"디스크 여유가 부족합니다(내려받기에 {lt['size'] // 2**20 + 200}MB 필요)")
        dst = d / f"{int(time.time())}-vcf-aiops-patch-{lt['version']}.tgz"
        try:
            async with self._client() as c:
                with dst.open("wb") as f:
                    base = 0
                    for p in lt["parts"]:
                        await self._part(c, f, base, lt["version"], p)
                        base += p["size"]
            os.chmod(dst, 0o640)
            return dst
        except BaseException:
            dst.unlink(missing_ok=True)
            raise

    async def _part(self, c: httpx.AsyncClient, f, base: int, ver: str, p: dict) -> None:
        err = ""
        for n in range(3):
            if n:
                await asyncio.sleep(2 * n)
            f.seek(base)
            f.truncate()
            h, got = hashlib.sha256(), 0
            try:
                async with c.stream("GET", self._url(f"{ver}/{p['name']}")) as r:
                    if r.status_code == 404:
                        raise UpdateError("GitHub 에서 파일을 찾지 못했습니다 — 방금 새 버전이 올라왔을 수 있으니 5분 뒤 '최신 버전 확인'부터 다시 하세요")
                    if r.status_code != 200:
                        err = f"HTTP {r.status_code}"
                        continue
                    async for chunk in r.aiter_bytes(1 << 18):
                        got += len(chunk)
                        if got > p["size"]:
                            break
                        h.update(chunk)
                        f.write(chunk)
                        self.job["done"] = base + got
            except httpx.HTTPError as e:
                err = type(e).__name__
                continue
            if got == p["size"] and h.hexdigest() == p["sha256"]:
                return
            err = "크기 또는 SHA-256 불일치"
        raise UpdateError(f"{p['name']} 내려받기 실패({err}, 3회 시도)")

    # ---------------------------------------------------------------- 매일 자동 확인(켰을 때만)
    async def loop(self) -> None:
        await asyncio.sleep(120)
        while True:
            if self.cfg["auto_check"] and time.time() - self.checked >= 86400 and self.job["state"] not in BUSY:
                try:
                    await self.check()
                except UpdateError:
                    pass
            await asyncio.sleep(600)

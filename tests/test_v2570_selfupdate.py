"""2.57.0 GitHub 최신 버전 확인·설치 — 가짜 GitHub(MockTransport) + 시험용 키로 서명한 번들"""
import asyncio
import hashlib
import io
import json
import tarfile

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app import patching, selfupdate as SU

sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


def bundle(key, version="9.9.9"):
    pay, app = b"payload", b"#!/bin/sh\n"
    man = json.dumps({"product": "vcf-aiops", "version": version, "payload_sha256": sha(pay), "apply_sha256": sha(app), "files": {}}).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for n, b in (("manifest.json", man), ("manifest.sig", key.sign(man)), ("payload.tar.gz", pay), ("apply.sh", app)):
            ti = tarfile.TarInfo(f"p/{n}")
            ti.size = len(b)
            tf.addfile(ti, io.BytesIO(b))
    return buf.getvalue()


class Hub:
    """가짜 GitHub — latest.json + 조각 2개"""
    def __init__(self, data, version="9.9.9", fp="", **over):
        cut = len(data) // 2
        ps = [data[:cut], data[cut:]]
        self.files = {f"{version}/vcf-aiops-patch-{version}.tgz.part{i:02d}": p for i, p in enumerate(ps)}
        self.latest = {"product": "vcf-aiops", "version": version, "created": "2026-12-27T21:00:00+0900", "sha256": sha(data), "size": len(data), "signing_key_sha256": fp,
                       "parts": [{"name": n.split("/")[1], "size": len(p), "sha256": sha(p)} for n, p in self.files.items()],
                       "changes": [{"version": version, "title": "새 기능"}, {"version": "0.0.1", "title": "옛것"}], **over}
        self.calls, self.fail_first = [], 0

    def __call__(self, req):
        assert req.url.host == "raw.githubusercontent.com" and req.url.path.startswith("/lcscom/aiops/main/releases/")
        n = req.url.path.split("/releases/")[1]
        self.calls.append(n)
        if n == "latest.json":
            return httpx.Response(200, json=self.latest)
        if self.fail_first:
            self.fail_first -= 1
            return httpx.Response(200, content=b"x" * len(self.files[n]))        # 크기는 같고 내용이 깨짐
        return httpx.Response(200, content=self.files[n]) if n in self.files else httpx.Response(404)


@pytest.fixture
def env(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    pub = tmp_path / "t.pub"
    pub.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setenv("AIOPS_WORKDIR", str(tmp_path))
    monkeypatch.setattr(patching, "trusted_keys", lambda: [pub])
    monkeypatch.setattr(patching, "UNIT", pub)
    monkeypatch.setattr(SU.asyncio, "sleep", _nosleep(asyncio.sleep))
    return key, patching.key_fingerprint(pub), tmp_path


def _nosleep(real):
    async def s(_t):
        await real(0)
    return s


def drive(hub, install=True):
    log, told = [], []

    async def audit(action, **kw):
        log.append((action, kw["result"], kw["detail"]))
    u = SU.SelfUpdate({}, audit=audit, notify=told.append, transport=httpx.MockTransport(hub))

    async def go():
        await u.check()
        if install:
            u.start(u.latest["version"], "admin")
            await u.task
    asyncio.run(go())
    return u, log, told


def test_check_download_verify_and_request(env):
    key, fp, tmp = env
    hub = Hub(bundle(key), fp=fp)
    hub.fail_first = 1                                              # 첫 조각이 한 번 깨져도 다시 받음
    u, log, told = drive(hub)
    assert u.job["state"] == "queued", u.job
    rq = json.loads((tmp / "patches/request.json").read_text())
    assert rq["action"] == "apply" and rq["force"] is False and rq["by"] == "admin"
    f = (tmp / "patches/incoming").glob("*.tgz")
    assert str(next(f)) == rq["file"] and patching.verify_bundle(patching.Path(rq["file"]))["version"] == "9.9.9"
    import re
    assert re.fullmatch(r"\d+-[A-Za-z0-9._-]+\.tgz", patching.Path(rq["file"]).name)     # root 쪽이 받는 이름 형식
    assert log[0][:2] == ("system.update_install", "queued") and len(told) == 1 and "9.9.9" in told[0]
    s = u.snapshot()
    assert s["newer"] and s["key_trusted"] is True and [c["version"] for c in s["latest"]["changes"]] == ["9.9.9"] and "parts" not in s["latest"]


def test_untrusted_signature_rejected_and_cleaned(env):
    key, fp, tmp = env
    u, log, _ = drive(Hub(bundle(Ed25519PrivateKey.generate())))
    assert u.job["state"] == "error" and "서명" in u.job["error"] and log[0][1] == "fail"
    assert not list((tmp / "patches/incoming").glob("*")) and not (tmp / "patches/request.json").exists()


def test_unknown_key_stops_before_download(env):
    key, fp, tmp = env
    hub = Hub(bundle(key), fp="a" * 64)
    u, _, _ = drive(hub, install=False)
    with pytest.raises(RuntimeError, match="trust-key"):
        u.start("9.9.9", "admin")
    assert hub.calls == ["latest.json"]


def test_replayed_old_signed_bundle_rejected(env):
    """latest.json 은 9.9.9 라는데 실제로는 예전에 제대로 서명된 옛 번들"""
    key, fp, tmp = env
    old = bundle(key, "0.1.0")
    u, _, _ = drive(Hub(old))
    assert u.job["state"] == "error" and "다릅니다" in u.job["error"] and not (tmp / "patches/request.json").exists()


def test_corrupt_parts_and_not_newer(env):
    key, fp, tmp = env
    hub = Hub(bundle(key))
    hub.fail_first = 99
    u, _, _ = drive(hub)
    assert u.job["state"] == "error" and "3회" in u.job["error"] and len(hub.calls) == 4
    u, _, told = drive(Hub(bundle(key, "0.0.2"), version="0.0.2"), install=False)
    assert not u.newer and u.available == "" and not told
    with pytest.raises(RuntimeError, match="최신"):
        u.start("0.0.2", "admin")
    with pytest.raises(RuntimeError, match="다릅니다"):
        u.start("9.9.9", "admin")


def test_latest_json_validation():
    good = Hub(b"abcdef").latest
    assert SU.parse_latest(good)["size"] == 6
    p0 = good["parts"][0]
    for bad in ({**good, "product": "x"}, {**good, "version": "../1"}, {**good, "parts": []}, {**good, "parts": [{**p0, "name": "../../etc/passwd"}]},
                {**good, "parts": [{**p0, "size": 10**12}]}, {**good, "parts": [{**p0, "sha256": "z"}]}, []):
        with pytest.raises(SU.UpdateError):
            SU.parse_latest(bad)


def test_config_validation():
    assert SU.clean_config({})["auto_check"] is False
    for bad in ({"repo": "evil"}, {"repo": "a/.."}, {"repo": "a/b/c"}, {"branch": "../x"}, {"proxy": "file:///x"}, {"proxy": "http://u:p@h:1"}):
        with pytest.raises(SU.UpdateError):
            SU.clean_config(bad)


def test_network_error_message(env):
    def boom(req):
        raise httpx.ConnectError("x")
    u = SU.SelfUpdate({}, transport=httpx.MockTransport(boom))
    with pytest.raises(SU.UpdateError, match="raw.githubusercontent.com"):
        asyncio.run(u.check())
    assert u.snapshot()["error"]


def test_routes_need_system_permission():
    import re
    from app.security import auth
    for m, p in (("GET", "/api/system/update"), ("POST", "/api/system/update/install"), ("PUT", "/api/system/update/config"), ("POST", "/api/system/update/check")):
        assert next(r for r in auth.ROUTE_RULES if r[0] in (m, "*") and re.match(r[1], p))[2] == "system"


def test_released_latest_json_matches_files():
    root = patching.ROOT
    f = root / "releases/latest.json"
    if not f.exists():
        pytest.skip("릴리스 산출물 없음(설치본)")
    j = SU.parse_latest(json.loads(f.read_text(encoding="utf-8")))
    h = hashlib.sha256()
    for p in j["parts"]:
        b = (root / "releases" / j["version"] / p["name"]).read_bytes()
        assert len(b) == p["size"] and sha(b) == p["sha256"]
        h.update(b)
    assert h.hexdigest() == j["sha256"] and j["signing_key_sha256"] == patching.key_fingerprint(root / "appliance/patch/patch-signing.pub")

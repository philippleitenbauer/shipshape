"""Minimal OCI / Docker registry v2 client: remote digests and tag lists.

Uses HEAD requests for manifests (free on Docker Hub's rate limit), anonymous or
credentialed bearer-token auth, and handles multi-arch manifest lists / OCI indexes.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import re
import threading
import time
from dataclasses import dataclass

import httpx

from ..core.refs import ImageRef, normalize_registry

log = logging.getLogger("shipshape.registry")

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.v1+prettyjws",
])
_CHALLENGE_RE = re.compile(r'(\w+)="([^"]*)"')


class RegistryError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass
class Credential:
    username: str
    password: str


class RegistryClient:
    def __init__(self, credentials: list[dict] | None = None, timeout: float = 20.0, transport: httpx.BaseTransport | None = None):
        self._creds: dict[str, Credential] = {}
        for c in credentials or []:
            reg = normalize_registry((c.get("registry") or "").strip().removeprefix("https://").removeprefix("http://").rstrip("/"))
            if reg and c.get("username"):
                self._creds[reg] = Credential(c["username"], c.get("password") or "")
        self._tokens: dict[tuple[str, str], tuple[str, float]] = {}
        self._lock = threading.Lock()
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "shipshape-update-checker/1.0"},
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def credential_for(self, registry: str) -> Credential | None:
        return self._creds.get(normalize_registry(registry))

    # ------------------------------------------------------------ auth
    def _auth_header(self, ref: ImageRef, scope: str, challenge: str | None) -> dict[str, str]:
        cred = self.credential_for(ref.registry)
        if challenge is None:
            return {}
        scheme, _, params = challenge.partition(" ")
        if scheme.lower() == "basic":
            if not cred:
                raise RegistryError("registry requires credentials", 401)
            raw = base64.b64encode(f"{cred.username}:{cred.password}".encode()).decode()
            return {"Authorization": f"Basic {raw}"}
        if scheme.lower() != "bearer":
            raise RegistryError(f"unsupported auth scheme {scheme}", 401)
        fields = dict(_CHALLENGE_RE.findall(params))
        realm = fields.get("realm")
        if not realm:
            raise RegistryError("malformed auth challenge", 401)
        key = (ref.registry, scope)
        with self._lock:
            cached = self._tokens.get(key)
            if cached and cached[1] > time.time():
                return {"Authorization": f"Bearer {cached[0]}"}
        query = {"scope": scope}
        if fields.get("service"):
            query["service"] = fields["service"]
        auth = (cred.username, cred.password) if cred else None
        r = self._client.get(realm, params=query, auth=auth)
        if r.status_code in (401, 403):
            raise RegistryError("authentication with registry failed (check credentials)", r.status_code)
        if r.status_code >= 400:
            raise RegistryError(f"token endpoint returned HTTP {r.status_code}", r.status_code)
        data = r.json()
        token = data.get("token") or data.get("access_token")
        if not token:
            raise RegistryError("token endpoint returned no token", r.status_code)
        ttl = int(data.get("expires_in") or 60)
        with self._lock:
            self._tokens[key] = (token, time.time() + max(30, ttl - 15))
        return {"Authorization": f"Bearer {token}"}

    def _request(self, method: str, ref: ImageRef, path: str, headers: dict | None = None, params: dict | None = None) -> httpx.Response:
        url = f"https://{ref.api_host}/v2/{ref.repository}/{path}"
        scope = f"repository:{ref.repository}:pull"
        hdrs = dict(headers or {})
        key = (ref.registry, scope)
        with self._lock:
            cached = self._tokens.get(key)
        if cached and cached[1] > time.time():
            hdrs["Authorization"] = f"Bearer {cached[0]}"
        try:
            r = self._client.request(method, url, headers=hdrs, params=params)
            if r.status_code == 401:
                hdrs.update(self._auth_header(ref, scope, r.headers.get("WWW-Authenticate")))
                r = self._client.request(method, url, headers=hdrs, params=params)
        except httpx.HTTPError as e:
            raise RegistryError(f"{ref.registry}: {e.__class__.__name__}: {e}") from e
        return r

    # ------------------------------------------------------------ API
    def remote_digest(self, ref: ImageRef) -> str:
        """Digest the tag currently points to (manifest list digest for multi-arch images)."""
        target = ref.effective_tag
        r = self._request("HEAD", ref, f"manifests/{target}", headers={"Accept": MANIFEST_ACCEPT})
        if r.status_code == 404:
            raise RegistryError(f"tag {target} not found in {ref.name}", 404)
        if r.status_code == 429:
            raise RegistryError("registry rate limit reached", 429)
        if r.status_code in (401, 403):
            raise RegistryError("access denied (private image? add registry credentials in settings)", r.status_code)
        digest = r.headers.get("Docker-Content-Digest")
        if r.status_code in (200,) and digest:
            return digest
        # some registries don't return the digest on HEAD - fall back to GET and hash the body
        r = self._request("GET", ref, f"manifests/{target}", headers={"Accept": MANIFEST_ACCEPT})
        if r.status_code != 200:
            raise RegistryError(f"manifest request returned HTTP {r.status_code}", r.status_code)
        return r.headers.get("Docker-Content-Digest") or "sha256:" + hashlib.sha256(r.content).hexdigest()

    def list_tags(self, ref: ImageRef, max_tags: int = 20000) -> list[str]:
        tags: list[str] = []
        params: dict | None = {"n": "1000"}
        path = "tags/list"
        for _ in range(40):
            r = self._request("GET", ref, path, params=params)
            if r.status_code != 200:
                raise RegistryError(f"tag list returned HTTP {r.status_code}", r.status_code)
            tags.extend(r.json().get("tags") or [])
            if len(tags) >= max_tags:
                break
            link = r.headers.get("Link")
            if not link:
                break
            m = re.search(r"<([^>]+)>", link)
            if not m:
                break
            nxt = m.group(1)
            # Link is relative to the registry root: /v2/<repo>/tags/list?last=..&n=..
            if "/tags/list" not in nxt:
                break
            q = httpx.URL(nxt).params
            params = dict(q)
        return tags

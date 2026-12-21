"""Docker image reference parsing / normalisation (same rules as the docker CLI)."""
from __future__ import annotations

import re
from dataclasses import dataclass

DOCKER_HUB = "docker.io"
_HUB_ALIASES = {"docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}
_DIGEST_RE = re.compile(r"^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[a-fA-F0-9]{32,}$")
_TAG_RE = re.compile(r"^[\w][\w.-]{0,127}$")
_IMAGE_ID_RE = re.compile(r"^(sha256:)?[a-f0-9]{64}$")


@dataclass(frozen=True)
class ImageRef:
    registry: str          # docker.io, ghcr.io, localhost:5000 ...
    repository: str        # library/nginx, linuxserver/sonarr ...
    tag: str | None        # None when only a digest was given
    digest: str | None

    @property
    def name(self) -> str:
        """Fully qualified repository name, e.g. docker.io/library/nginx."""
        return f"{self.registry}/{self.repository}"

    @property
    def short_name(self) -> str:
        """Familiar name as shown by docker, e.g. nginx or ghcr.io/foo/bar."""
        if self.registry == DOCKER_HUB:
            return self.repository[len("library/"):] if self.repository.startswith("library/") else self.repository
        return self.name

    @property
    def effective_tag(self) -> str:
        return self.tag or "latest"

    @property
    def is_pinned(self) -> bool:
        return self.digest is not None

    @property
    def api_host(self) -> str:
        return "registry-1.docker.io" if self.registry == DOCKER_HUB else self.registry

    def with_tag(self, tag: str) -> str:
        return f"{self.short_name}:{tag}"

    def canonical(self) -> str:
        s = f"{self.name}:{self.effective_tag}" if self.tag or not self.digest else self.name
        if self.digest:
            s += f"@{self.digest}"
        return s

    def familiar(self) -> str:
        s = self.short_name
        if self.tag:
            s += f":{self.tag}"
        if self.digest:
            s += f"@{self.digest}"
        if not self.tag and not self.digest:
            s += ":latest"
        return s


def is_image_id(value: str) -> bool:
    return bool(_IMAGE_ID_RE.match(value or ""))


def normalize_registry(host: str) -> str:
    host = host.lower()
    return DOCKER_HUB if host in _HUB_ALIASES else host


def parse(ref: str) -> ImageRef | None:
    """Parse an image reference.  Returns None for image IDs / unparsable values."""
    if not ref or is_image_id(ref):
        return None
    ref = ref.strip()
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
        if not _DIGEST_RE.match(digest):
            return None
    parts = ref.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost" or parts[0] != parts[0].lower()):
        registry = normalize_registry(parts[0])
        rest = parts[1:]
    else:
        registry = DOCKER_HUB
        rest = parts
    if not rest or not rest[-1]:
        return None
    tag = None
    last = rest[-1]
    if ":" in last:
        last, tag = last.rsplit(":", 1)
        if not _TAG_RE.match(tag):
            return None
        rest = rest[:-1] + [last]
    repository = "/".join(rest)
    if not repository or repository != repository.lower():
        return None
    if registry == DOCKER_HUB and "/" not in repository:
        repository = f"library/{repository}"
    return ImageRef(registry=registry, repository=repository, tag=tag, digest=digest)


def repo_digests_for(repo_digests: list[str] | None, ref: ImageRef) -> set[str]:
    """Digests from an image's RepoDigests that belong to the same repository as ref."""
    out: set[str] = set()
    for entry in repo_digests or []:
        if "@" not in entry:
            continue
        name, digest = entry.split("@", 1)
        p = parse(name)
        if p and p.name == ref.name:
            out.add(digest)
    return out


# ---------------------------------------------------------------- version tags
_VER_RE = re.compile(r"^(?P<prefix>v?)(?P<ver>\d+(?:\.\d+){0,3})(?P<suffix>(?:[-_+.~][A-Za-z0-9._+~-]*)?)$")
_PRERELEASE_RE = re.compile(r"(alpha|beta|rc|dev|pre|preview|nightly|snapshot|test|canary|edge|unstable)", re.I)


def parse_version_tag(tag: str | None) -> tuple[str, tuple[int, ...], str] | None:
    """Split '1.25.3-alpine' into ('', (1, 25, 3), '-alpine').  None if not version-like."""
    if not tag:
        return None
    m = _VER_RE.match(tag)
    if not m:
        return None
    nums = tuple(int(x) for x in m.group("ver").split("."))
    # avoid treating dates / build numbers like 20240101 as semver majors
    if nums and nums[0] > 9999:
        return None
    return m.group("prefix"), nums, m.group("suffix") or ""


def _bump_kind(new: tuple[int, ...], cur: tuple[int, ...]) -> str:
    if new[0] != cur[0]:
        return "major"
    if len(new) > 1 and new[1] != cur[1]:
        return "minor"
    return "patch"


def find_newer_tag(current: str | None, tags: list[str]) -> dict | None:
    """Return the highest tag of the same "shape" newer than current.

    Same shape = same prefix (v), same suffix (-alpine, -ls12 is excluded since it
    contains digits that change), same number of version components.  Pre-releases are
    skipped unless the current tag is one.

    ``line`` is the newest tag with the same major version when the overall newest is a new
    major (8.7 -> tag 9.16, line 8.40): moving within the line is usually safe, a new major
    often is not.  None otherwise.
    """
    cur = parse_version_tag(current)
    if not cur:
        return None
    prefix, cur_nums, suffix = cur
    cur_pre = bool(_PRERELEASE_RE.search(suffix))
    suffix_shape = re.sub(r"\d+", "#", suffix)
    best: tuple[tuple[int, ...], str] | None = None
    best_line: tuple[tuple[int, ...], str] | None = None
    for t in tags:
        p = parse_version_tag(t)
        if not p:
            continue
        tp, nums, sfx = p
        if tp != prefix or len(nums) != len(cur_nums):
            continue
        if sfx != suffix:
            # allow suffixes that only differ in digits (e.g. -ls123 build numbers) - shape must match
            if re.sub(r"\d+", "#", sfx) != suffix_shape or not suffix_shape:
                continue
        if not cur_pre and _PRERELEASE_RE.search(sfx):
            continue
        if nums <= cur_nums:
            continue
        if best is None or nums > best[0]:
            best = (nums, t)
        if len(cur_nums) > 1 and nums[0] == cur_nums[0] and (best_line is None or nums > best_line[0]):
            best_line = (nums, t)
    if not best:
        return None
    kind = _bump_kind(best[0], cur_nums)
    line = None
    if kind == "major" and best_line:
        line = {"tag": best_line[1], "kind": _bump_kind(best_line[0], cur_nums)}
    return {"tag": best[1], "kind": kind, "line": line}


def same_line_newer(newer: dict | None) -> dict | None:
    """The newer tag within the current major version, if any (see find_newer_tag)."""
    if not newer or not newer.get("tag"):
        return None
    if newer.get("kind") in ("minor", "patch"):
        return {"tag": newer["tag"], "kind": newer["kind"]}
    return newer.get("line")

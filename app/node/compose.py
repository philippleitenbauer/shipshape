"""Docker Compose project handling.

Compose labels on containers record *host* paths.  To run `docker compose` correctly
(relative bind mounts, .env files, build contexts) the files must be visible at the
identical path.  Two strategies, tried in order:

  local   - the directories are mounted into the Shipshape container at the same path
  helper  - a short-lived container from our own image bind-mounts exactly those host
            directories at the same path and runs compose there (works with only the
            docker socket mounted - ideal for Synology / QNAP)
"""
from __future__ import annotations

import json
import logging
import os
import posixpath
import subprocess
from typing import Callable

from ..core.util import mask_config_text, now
from . import helper_tasks
from .dockerapi import DockerHost

log = logging.getLogger("shipshape.compose")


class ComposeError(Exception):
    pass


def project_from_containers(name: str, containers: list[dict]) -> dict:
    wd = next((c["compose_working_dir"] for c in containers if c.get("compose_working_dir")), None)
    files: list[str] = []
    envs: list[str] = []
    for c in containers:
        for f in c.get("compose_config_files") or []:
            if f not in files:
                files.append(f)
        for e in c.get("compose_env_files") or []:
            if e not in envs:
                envs.append(e)
    return {"name": name, "working_dir": wd, "config_files": files, "env_files": envs}


def base_args(project: dict) -> list[str]:
    args = ["compose", "-p", project["name"]]
    if project.get("working_dir"):
        args += ["--project-directory", project["working_dir"]]
    for f in project.get("config_files") or []:
        args += ["-f", f]
    for e in project.get("env_files") or []:
        args += ["--env-file", e]
    return args


def _dirs(project: dict) -> list[str]:
    """Host directories that must be visible for compose to work, de-duplicated."""
    dirs: list[str] = []
    # host paths are POSIX paths whatever OS this code runs on
    cands = [project.get("working_dir")] + [posixpath.dirname(f) for f in project.get("config_files") or []] + \
            [posixpath.dirname(f) for f in project.get("env_files") or []]
    for d in cands:
        if not d or not d.startswith("/"):
            continue
        d = posixpath.normpath(d)
        if any(d == x or d.startswith(x.rstrip("/") + "/") for x in dirs):
            continue
        dirs = [x for x in dirs if not x.startswith(d.rstrip("/") + "/")]
        dirs.append(d)
    return dirs


class ComposeRunner:
    def __init__(self, docker: DockerHost, docker_bin: str = "docker"):
        self.docker = docker
        self.docker_bin = docker_bin

    def locally_visible(self, project: dict) -> bool:
        wd = project.get("working_dir")
        files = project.get("config_files") or []
        if not files and not wd:
            return False
        if wd and not os.path.isdir(wd):
            return False
        return all(os.path.isfile(f) for f in files)

    def mode_for(self, project: dict) -> str:
        if self.locally_visible(project):
            return "local"
        if self.docker.helper_image() and _dirs(project):
            return "helper"
        return "none"

    # ------------------------------------------------------------ probe
    def probe(self, project: dict) -> dict:
        info = dict(project)
        info.update({"probed_at": now(), "mode": "none", "reachable": False, "error": None, "files": [], "services": {}})
        if not project.get("config_files") and not project.get("working_dir"):
            info["error"] = "Container labels do not record compose file locations (very old compose version?)"
            return info
        mode = self.mode_for(project)
        args = {
            "files": project.get("config_files") or [],
            "env_files": project.get("env_files") or [],
            "base_args": base_args(project),
            "working_dir": project.get("working_dir"),
            "docker_bin": self.docker_bin,
        }
        try:
            if mode == "local":
                result = helper_tasks.probe(args)
            elif mode == "helper":
                args["docker_bin"] = "docker"
                dirs = _dirs(project)
                code, out = self.docker.run_helper(
                    ["python", "-m", "app.node.helper_tasks", "probe", json.dumps(args)],
                    binds=[(d, d, True) for d in dirs], timeout=180, workdir="/app", purpose="compose-probe",
                )
                result = _parse_marker(out)
                if result is None:
                    raise ComposeError(_explain_helper_failure(out, code))
            else:
                info["error"] = ("Compose files are not reachable: mount the compose directory at the same path, "
                                 "or run Shipshape itself in a container so helper containers can be used.")
                return info
        except ComposeError as e:
            info["error"] = str(e)
            info["mode"] = mode
            return info
        except Exception as e:  # noqa: BLE001
            info["error"] = _explain_helper_failure(str(e), -1)
            info["mode"] = mode
            return info
        info["mode"] = mode
        missing = result.get("missing") or []
        info["reachable"] = not missing or not any(m in (project.get("config_files") or []) for m in missing)
        if missing:
            info["error"] = "Missing: " + ", ".join(missing)
        if result.get("config_error"):
            info["config_error"] = result["config_error"][-800:]
        info["files"] = [{"path": p, "content": mask_config_text(c)} for p, c in (result.get("files") or {}).items()]
        info["services"] = result.get("services") or {}
        return info

    # ------------------------------------------------------------ execution
    def run(self, project: dict, args: list[str], log_fn: Callable[[str], None], timeout: int = 1800,
            env: dict | None = None) -> int:
        """Run `docker compose <args>` for a project and stream output to log_fn.  Returns exit code."""
        full = base_args(project) + args
        mode = self.mode_for(project)
        log_fn("$ docker " + " ".join(_quote(a) for a in full))
        if mode == "local":
            try:
                p = subprocess.run(
                    [self.docker_bin, *full], capture_output=True, text=True, timeout=timeout,
                    cwd=project.get("working_dir") or None, env={**os.environ, **(env or {})},
                )
            except subprocess.TimeoutExpired:
                log_fn(f"compose command timed out after {timeout}s")
                return 124
            for line in (p.stdout + p.stderr).splitlines():
                if line.strip():
                    log_fn(line)
            return p.returncode
        if mode == "helper":
            dirs = _dirs(project)
            code, out = self.docker.run_helper(
                ["docker", *full], binds=[(d, d, True) for d in dirs], env=env, timeout=timeout,
                workdir=project.get("working_dir"), purpose="compose",
            )
            for line in out.splitlines():
                if line.strip():
                    log_fn(line)
            return code
        raise ComposeError("compose files are not reachable from Shipshape")


def _parse_marker(out: str) -> dict | None:
    for line in reversed(out.splitlines()):
        if line.startswith(helper_tasks.MARKER):
            try:
                return json.loads(line[len(helper_tasks.MARKER):])
            except ValueError:
                return None
    return None


def _explain_helper_failure(out: str, code: int) -> str:
    low = out.lower()
    if "bind source path does not exist" in low or "invalid mount config" in low:
        return ("Compose directory does not exist on the host (stack managed by another tool, e.g. Portainer, "
                "whose files live inside its own container?)")
    tail = out.strip().splitlines()[-3:] if out.strip() else []
    return f"Helper failed (exit {code}): " + " | ".join(tail)[-500:]


def _quote(a: str) -> str:
    return a if a and all(ch.isalnum() or ch in "-_./:=@" for ch in a) else json.dumps(a)

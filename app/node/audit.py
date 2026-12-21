"""Runtime security audit of containers based on `docker inspect` data.

Works the same for compose services and plain `docker run` containers because it looks
at what is actually running, not at the file that was used to start it.
"""
from __future__ import annotations

import time

from ..core.refs import parse
from ..core.util import is_secret_name

DANGEROUS_CAPS = {
    "ALL": "high", "SYS_ADMIN": "high", "SYS_MODULE": "high", "SYS_PTRACE": "high", "SYS_RAWIO": "high",
    "DAC_READ_SEARCH": "high", "BPF": "medium", "PERFMON": "low", "NET_ADMIN": "medium", "SYS_BOOT": "medium",
    "SYS_TIME": "low", "MKNOD": "low", "NET_RAW": "low", "SETFCAP": "low", "LINUX_IMMUTABLE": "low",
}
SENSITIVE_HOST_PATHS = {
    "/": "high", "/etc": "high", "/root": "high", "/boot": "high", "/proc": "high", "/sys": "medium",
    "/dev": "medium", "/var/run": "medium", "/run": "medium", "/var/lib/docker": "high", "/usr": "medium",
    "/bin": "medium", "/sbin": "medium", "/lib": "medium", "/home": "medium",
    "/volume1": "medium", "/share": "medium",   # whole NAS volumes (Synology / QNAP)
}
SENSITIVE_PORTS = {
    "2375": "Docker API (unencrypted)", "2376": "Docker API", "3306": "MySQL/MariaDB", "5432": "PostgreSQL",
    "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch", "11211": "Memcached", "5984": "CouchDB",
    "8086": "InfluxDB", "9000": "Portainer/MinIO", "22": "SSH", "23": "Telnet", "445": "SMB", "139": "NetBIOS",
    "5900": "VNC", "1433": "MSSQL", "1521": "Oracle DB", "9092": "Kafka", "15672": "RabbitMQ admin",
}
STALE_IMAGE_DAYS = 365


def _f(rule: str, severity: str, title: str, detail: str = "", fix: str = "") -> dict:
    return {"rule": rule, "severity": severity, "title": title, "detail": detail, "fix": fix}


def audit_container(inspect: dict, image: dict | None, is_self: bool = False) -> list[dict]:
    cfg = inspect.get("Config") or {}
    hc = inspect.get("HostConfig") or {}
    findings: list[dict] = []

    if hc.get("Privileged"):
        findings.append(_f("privileged", "high", "Runs in privileged mode",
                           "The container has full access to all host devices and can escape to the host.",
                           "Remove `privileged: true`; grant only the specific capabilities/devices needed."))

    # docker socket / sensitive mounts
    for m in inspect.get("Mounts") or []:
        if m.get("Type") != "bind":
            continue
        src = (m.get("Source") or "").rstrip("/") or "/"
        rw = bool(m.get("RW"))
        if src.endswith("docker.sock") or src.endswith("containerd.sock") or src.endswith("podman.sock"):
            if is_self:
                findings.append(_f("docker_socket", "info", "Docker socket mounted (required by Shipshape)",
                                   "Shipshape needs the socket to inspect and update containers."))
            else:
                findings.append(_f("docker_socket", "high", "Docker socket mounted",
                                   f"{src} -> {m.get('Destination')}: anyone controlling this container controls the host.",
                                   "Use a socket proxy with a minimal allow-list, or remove the mount."))
            continue
        sev = SENSITIVE_HOST_PATHS.get(src)
        if sev:
            if not rw and sev == "medium":
                continue
            findings.append(_f("sensitive_mount", sev if rw else "low",
                               f"Host path {src} mounted {'read-write' if rw else 'read-only'}",
                               f"{src} -> {m.get('Destination')}",
                               "Mount only the specific sub-directory the application needs, read-only where possible."))

    # namespaces
    netmode = hc.get("NetworkMode") or ""
    if netmode == "host":
        findings.append(_f("host_network", "medium", "Uses the host network",
                           "All ports the process opens are exposed on the host and network isolation is disabled.",
                           "Use a bridge network and publish only required ports."))
    if hc.get("PidMode") == "host":
        findings.append(_f("host_pid", "high", "Shares the host PID namespace", "The container can see and signal host processes."))
    if hc.get("IpcMode") == "host":
        findings.append(_f("host_ipc", "medium", "Shares the host IPC namespace"))
    if hc.get("UsernsMode") == "host":
        findings.append(_f("host_userns", "medium", "User namespace remapping disabled for this container"))
    if hc.get("CgroupnsMode") == "host":
        findings.append(_f("host_cgroupns", "low", "Shares the host cgroup namespace"))

    # capabilities
    for cap in hc.get("CapAdd") or []:
        name = cap.upper().removeprefix("CAP_")
        if name in DANGEROUS_CAPS:
            findings.append(_f("capability", DANGEROUS_CAPS[name], f"Adds capability {name}",
                               fix="Drop the capability unless it is strictly required."))

    # security options
    secopts = [s.lower() for s in hc.get("SecurityOpt") or []]
    if any(s.replace("=", ":").startswith("seccomp:unconfined") for s in secopts):
        findings.append(_f("seccomp_unconfined", "medium", "Seccomp profile disabled"))
    if any(s.replace("=", ":").startswith("apparmor:unconfined") for s in secopts):
        findings.append(_f("apparmor_unconfined", "medium", "AppArmor profile disabled"))
    if not any(s.startswith("no-new-privileges") and not s.endswith("false") for s in secopts) and not hc.get("Privileged"):
        findings.append(_f("no_new_privileges", "info", "no-new-privileges not set",
                           fix="Add `security_opt: [\"no-new-privileges:true\"]` to block setuid escalation."))

    # user
    user = (cfg.get("User") or "").split(":")[0]
    if user in ("", "0", "root"):
        findings.append(_f("root_user", "low", "Process runs as root inside the container",
                           fix="Run as an unprivileged user (`user:` or PUID/PGID for linuxserver images)."))

    # devices
    devices = hc.get("Devices") or []
    if devices:
        names = ", ".join(sorted({d.get("PathOnHost", "?") for d in devices})[:6])
        findings.append(_f("devices", "low", f"{len(devices)} host device(s) passed through", names))

    # published ports
    exposed_sensitive = []
    all_interfaces = []
    for cport, bindings in ((inspect.get("NetworkSettings") or {}).get("Ports") or {}).items():
        for b in bindings or []:
            ip = b.get("HostIp") or ""
            hp = b.get("HostPort") or ""
            if ip in ("", "0.0.0.0", "::", "[::]"):
                all_interfaces.append(f"{hp}->{cport}")
                port = cport.split("/")[0]
                if port in SENSITIVE_PORTS or hp in SENSITIVE_PORTS:
                    exposed_sensitive.append(f"{hp} ({SENSITIVE_PORTS.get(port) or SENSITIVE_PORTS.get(hp)})")
    if exposed_sensitive:
        sev = "high" if any(s.startswith(("2375", "2376")) for s in exposed_sensitive) else "medium"
        findings.append(_f("sensitive_port", sev, "Sensitive service published on all interfaces",
                           ", ".join(sorted(set(exposed_sensitive))),
                           "Bind to 127.0.0.1 or an internal network instead of 0.0.0.0."))
    elif all_interfaces:
        findings.append(_f("public_ports", "info", f"{len(set(all_interfaces))} port(s) published on all interfaces",
                           ", ".join(sorted(set(all_interfaces))[:10])))

    # image reference hygiene
    ref = cfg.get("Image") or ""
    p = parse(ref)
    if p and not p.digest and (p.tag in (None, "latest")):
        findings.append(_f("latest_tag", "low", "Uses the 'latest' (or no) tag",
                           f"{ref}: updates are not reproducible and rollbacks are harder.",
                           "Pin a version tag, or keep 'latest' and let Shipshape track digests."))

    # stale image
    if image and image.get("Created"):
        from ..core.util import parse_iso
        created = parse_iso(image.get("Created"))
        if created and time.time() - created > STALE_IMAGE_DAYS * 86400:
            days = int((time.time() - created) / 86400)
            findings.append(_f("stale_image", "medium", f"Image was built {days} days ago",
                               "Old images accumulate unpatched vulnerabilities.",
                               "A fixed version tag (like 8.7) is never rebuilt: move to the newest tag of the same "
                               "line, or a floating one (like 8). If no newer tag exists, check whether the project "
                               "is still maintained."))

    # secrets in environment variables (names only - never values)
    image_env = {e.split("=", 1)[0] for e in ((image or {}).get("Config") or {}).get("Env") or []}
    secret_vars = []
    for e in cfg.get("Env") or []:
        k, _, v = e.partition("=")
        if v and k not in image_env and is_secret_name(k) and not k.endswith("_FILE"):
            secret_vars.append(k)
    if secret_vars:
        findings.append(_f("env_secrets", "low", f"{len(secret_vars)} secret-looking environment variable(s)",
                           ", ".join(sorted(secret_vars)[:8]),
                           "Prefer Docker secrets or *_FILE variables; env vars leak via inspect and logs."))

    # robustness
    if not hc.get("Memory") and not hc.get("NanoCpus") and not hc.get("CpuQuota"):
        findings.append(_f("no_limits", "info", "No CPU/memory limits", fix="Set `mem_limit` / `cpus` to contain runaway processes."))
    if (hc.get("RestartPolicy") or {}).get("Name") in (None, "", "no") and not hc.get("AutoRemove"):
        findings.append(_f("no_restart", "info", "No restart policy", fix="Use `restart: unless-stopped`."))
    if not cfg.get("Healthcheck") and not ((image or {}).get("Config") or {}).get("Healthcheck"):
        findings.append(_f("no_healthcheck", "info", "No healthcheck defined",
                           "Without a healthcheck Shipshape can only verify updates by 'still running'."))
    return findings


SEV_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}


def audit_summary(findings: list[dict]) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    return counts

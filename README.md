# Shipshape

Shipshape is a container update manager with vulnerability scanning and a web portal. It runs
as a container next to your other containers: on plain Linux, Synology DSM (Container Manager)
or QNAP QTS (Container Station). It talks to Docker through the socket file.

What it does:

- **Finds** every container on the host and groups it into its **compose project** (from the
  `com.docker.compose.*` labels) or treats it as a **standalone container**.
- **Checks for updates** by comparing the local image digest with the registry digest for the
  same tag. This works for multi-arch images, private registries and Docker Hub rate limits. It also
  points out newer version tags (for example `1.4.2` → `1.5.0`) without acting on them.
- **Scans images** with [Trivy](https://trivy.dev) and shows every CVE with its **CVSS score**
  and vector. Scores come from NVD first, then the vendor, then GHSA. Each CVE also shows its
  severity, whether a fixed version exists, whether it is on the CISA **KEV** list (known to be
  exploited) and its FIRST **EPSS** exploit probability.
- **Flags end-of-life software.** Trivy reports an unmaintained base OS. On top of that,
  Shipshape detects runtimes, databases and apps (Node.js, Python, PHP, Java, Go, Ruby, .NET,
  PostgreSQL, MySQL, MariaDB, MongoDB, Redis, nginx, Tomcat, Traefik, Grafana, Nextcloud, …).
  It reads the version from image variables like `NODE_VERSION` or `PG_MAJOR`, which derived
  images inherit, and from the tag of official images (`node:14-alpine`). It then checks the
  release line against [endoflife.date](https://endoflife.date). An end-of-life runtime raises
  the container's priority, and you get one notification when software reaches end-of-life or
  comes within 6 months of it. This matters because old release lines often stop getting CVEs
  filed against them, so a low vulnerability count can hide the risk.
- **Audits the configuration** of each container and compose file. It flags privileged mode, a
  mounted Docker socket, host network/PID, dangerous capabilities, sensitive host mounts
  (`/`, `/etc`, `/volume1`, `/share`…), secrets in environment variables, admin ports open on
  `0.0.0.0`, root user, missing limits or health checks, `:latest` tags, and images older than a year.
- **Ranks** environments by priority, for example "critical CVE on KEV in an exposed container". The
  portal shows why each one got its rank.
- **Updates** on your terms. The policy is `auto`, `notify` or `ignore`, set per container, per
  compose project or globally. Auto-updates only run in a maintenance window, after a cooldown
  (new image at least N hours old), and optionally only if the new image is not worse.
  Manual updates are one click per environment, a bulk action, or per compose service.
- **Rolls back** if an updated container does not come up healthy. Shipshape then blocks that digest so
  auto-update won't try it again.
- **Notifies** about new findings only (no repeats) by e-mail (SMTP), Telegram, or
  webhook (generic JSON, Discord, Slack, ntfy, Gotify).
- **Summarizes** everything as plain text (Markdown) to paste into an AI assistant, a ticket or a
  chat: **Summary** in the top bar for all hosts, or in an environment's details for just that one.
  It lists the issues by priority, with CVEs and CVSS scores, fixed versions, end-of-life software
  and configuration findings. Optionally it starts with instructions for the assistant. Also
  available as `GET /api/summary` (`?host=`, `&env=`, `&min_severity=`, `&prompt=true`,
  `&download=true`).
- **Updates itself** from the portal (manual or automatic). It does this through a short-lived
  helper container, so it never cuts itself off mid-update.
- **Scales out**: run it standalone, or as a central server with an agent on each Docker host / NAS.

**Platforms:** linux/amd64 and linux/arm64. That covers Intel/AMD Synology "+" models,
x86 and ARMv8 QNAP models, and Raspberry Pi 4/5 with a 64-bit OS. 32-bit ARM (armv7) is
untested: the build fails early (at the `trivy --version` step) if a base image is missing for
that platform.

## Quick start (standalone)

The image is published to `ghcr.io/philippleitenbauer/shipshape` for linux/amd64 and
linux/arm64. All you need is `docker-compose.yml` from this repository:

```sh
mkdir shipshape && cd shipshape
curl -fsSLO https://raw.githubusercontent.com/philippleitenbauer/shipshape/main/docker-compose.yml
docker compose up -d
docker compose logs shipshape        # first start prints a one-time setup token
```

Open `http://<host>:18930`, enter the setup token and create the admin account. The token is
also stored in the data volume as `setup-token.txt`. To skip this step, set `ADMIN_PASSWORD`
for the first start and remove it afterwards.

The first check starts a minute after startup. Trivy downloads its vulnerability database
(about 80 MB, cached in `/data/trivy-cache`), so the first scan takes a few minutes.

### Synology DSM 7.2+ (Container Manager)

1. Put `docker-compose.yml` into `/volume1/docker/shipshape` (File Station).
2. Container Manager → **Project** → **Create** → path `/volume1/docker/shipshape`, source
   "Use existing docker-compose.yml" → Next → Done. DSM pulls the image and starts it.
3. Container Manager → Container → `shipshape` → Log shows the setup token.

DSM projects keep their compose files in the project folder. Shipshape reads them through a
helper container that sees the same host paths, so you don't need to mount `/volume1`
into Shipshape.

### QNAP QTS / QuTS hero (Container Station 3)

1. Container Station → **Applications** → **Create** → paste `docker-compose.yml`.
2. Container Station pulls the image and starts it; the application log shows the setup token.
3. On older Container Station versions the socket is `/var/run/system-docker.sock`. Mount it
   as `/var/run/system-docker.sock:/var/run/docker.sock`.

Applications that Container Station creates are compose projects in
`/share/Container/container-station-data/application/<name>`, and Shipshape picks them up
the same way.

## Distributed mode: one portal, many hosts

```
 NAS 1 (agent) ──┐
 NAS 2 (agent) ──┼── HTTPS long-poll ──▶  central server (portal)  ◀── you
 VM    (agent) ──┘   outbound only          + its own Docker host
```

1. Start the server on one machine with `examples/server/docker-compose.yml`: `docker compose up -d`.
   Port 18930 serves the portal and port 18931 serves the agent endpoint (self-signed certificate).
2. In the portal go to **Hosts → Add host**. It shows the token, the server certificate
   fingerprint and a ready-made compose file.
3. Start the agent on each host with that compose file (`examples/agent` is a template).

Agents keep running their own schedule when the server is unreachable. They connect
outbound only (no open ports), pin the server certificate by SHA-256 fingerprint, and only
accept a fixed set of job types (check, scan, update, self-update). Each agent has its own token,
which you can rotate or revoke in the portal. With `AGENT_READONLY=true` a host only reports
and refuses every change.

### Over Tailscale

Shipshape works over a tailnet without code changes.

**Portal (port 18930)**

- Open `http://<tailscale-ip>:18930` directly. Docker publishes the port on all interfaces,
  so the tailnet reaches it.
- For HTTPS with a real certificate, use Tailscale Serve: `tailscale serve --bg 18930`, then
  open `https://<machine>.<tailnet>.ts.net`. Set **`TRUST_PROXY=true`**. Without it, every
  request appears to come from 127.0.0.1, so the login throttle (10 failures in 15 minutes)
  would lock everyone out at once. It also makes the session cookie HTTPS-only. Serve keeps
  the original Host header, so the cross-site request check works unchanged.
- Don't use **Tailscale Funnel**. It puts the portal on the public internet, and whoever
  controls Shipshape controls the Docker host.

**Agents (port 18931)**

- Set `SERVER_URL` to the server's Tailscale IP, e.g. `https://100.101.102.103:18931`. Agents
  trust the server by its certificate fingerprint, not its name, so a bare IP is fine. Prefer
  the IP over the MagicDNS name, because containers often can't resolve MagicDNS names.
- Don't route agents through Tailscale Serve. Its certificate renews about every 90 days, which
  changes the fingerprint and disconnects agents until `SERVER_FINGERPRINT` is updated.
- **Synology:** by default the Tailscale package only accepts connections *into* the NAS, so a
  container on it can't reach other tailnet addresses. If an agent on a Synology logs "server
  unreachable" while the portal works, enable outbound connections as described in Tailscale's
  Synology guide. Other NAS Tailscale packages may have the same limitation: test with
  `docker run --rm curlimages/curl -sk https://<server-tailscale-ip>:18931/healthz`.

## How updates work

**Compose projects.** Shipshape runs the real `docker compose` with the project's own files,
env files and project name (taken from the container labels):
`pull` → `up -d --no-deps <services>`. Then it waits until each container is running and
healthy (or stable for 15 s without a health check). If the files are not visible inside
Shipshape, it runs compose in a helper container (same image) with exactly those host paths
mounted. If they don't exist on the host at all (for example a stack deployed from a UI that kept
no files), the portal says so and updates fall back to recreating containers one by one.
Services with `build:` are rebuilt with `--pull` on request.

**Standalone containers.** Shipshape recreates them with the same configuration: env (minus
values that came from the old image), mounts including anonymous volumes, networks with
aliases and static IPs, ports, labels, restart policy, resources, and containers sharing its
network namespace. The old container is kept as `<name>-shipshape-old-<time>` until the new
one is healthy. If the new one fails, the old one is renamed back and started.

**Rollback** for compose re-tags the previous image and runs `up -d --no-deps --pull never`.

**Self-update.** Shipshape pulls its new image and then starts a detached helper container
that recreates Shipshape. For compose that's `docker compose up -d --no-deps shipshape`; with
`build:` it rebuilds with fresh base images. After the restart, the new instance confirms the
result in the job log. The published image is rebuilt every week from fresh base images, so
self-update also delivers OS patches. If you build locally (`build: .`), self-update rebuilds
with fresh base images instead; new Shipshape code then arrives with `git pull` plus self-update.

## Configuration

**Ports.** The defaults are 18930 (portal) and 18931 (agent endpoint, server mode). They are
deliberately unusual, so they don't clash with the NAS admin UI (QNAP uses 8080, Synology
5000/5001) or with common apps. To use another host port, change only the left side of the
mapping in the compose file, e.g. `"9000:18930"`.

Almost everything is set in the portal (**Settings**): schedule (interval, daily at a time on
chosen weekdays, or manual), maintenance window, cooldown, rollback, image pruning, scanner
options, registries, notifications, and the self-update policy. Environment variables:

| Variable | Default | |
|---|---|---|
| `MODE` | `standalone` | `standalone`, `server` or `agent` |
| `TZ` | UTC | time zone for schedules and maintenance windows |
| `PORT` / `TLS_PORT` | 18930 / 18931 | HTTP portal / HTTPS (server mode) |
| `TLS_MODE` | `auto` | `auto` (self-signed in server mode), `off`, `selfsigned`, `custom` (+ `TLS_CERT`, `TLS_KEY`) |
| `HOST_NAME` | container hostname | name of this host in the portal |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | admin / – | create the first account without the setup token |
| `AUTH` | `on` | `off` only behind an authenticating reverse proxy |
| `SECRET_KEY` | generated into `/data/.secret_key` | encrypts stored SMTP, Telegram and registry secrets |
| `TRUST_PROXY` | `false` | honour `X-Forwarded-*` from a reverse proxy |
| `COOKIE_SECURE` | `auto` | force secure cookies (`true`) behind an HTTPS proxy |
| `LOCAL_NODE` | `auto` | server mode: also manage the server's own Docker host |
| `SERVER_URL`, `AGENT_TOKEN`, `SERVER_FINGERPRINT` | – | agent mode |
| `AGENT_READONLY` | `false` | report only, never change containers on this host |
| `METRICS_TOKEN` | – | enables `/metrics` (Prometheus text format, bearer token) |
| `DOCKER_HOST` | socket | e.g. `tcp://socket-proxy:2375` |
| `DEMO` | `false` | synthetic data, touches no Docker host: try the portal on any machine |
| `LOG_LEVEL` | `INFO` | |

### Labels on your containers

| Label | Values | |
|---|---|---|
| `shipshape.policy` | `auto`, `notify`, `ignore` | update policy (a portal override wins) |
| `shipshape.scan` | `false` | don't scan this container's image |
| `shipshape.self` | `true` | marks Shipshape's own container (already set in the compose files) |

Precedence: portal setting for the container → label → portal setting for the compose project
→ global default (`notify`).

## Security

- **The Docker socket is root on the host.** Anyone who controls Shipshape controls the host,
  so treat the portal like an SSH login: keep it on your LAN or behind a VPN or an
  authenticating reverse proxy with TLS. Shipshape runs as root in its container for the same
  reason, because the socket's group id differs between Linux, DSM and QTS.
- The portal has a password (scrypt), server-side sessions (HttpOnly, SameSite=Strict),
  CSRF protection, login throttling, a strict Content-Security-Policy and no inline scripts.
  Notification and registry secrets are encrypted at rest and never sent back to the browser.
- The text summary is meant to leave the portal, so it holds only names, versions, CVEs and
  findings: no labels (they can hold password hashes), environment values, compose file
  contents, settings or tokens. It still reveals your host names, paths and what you run, so
  only paste it where you would share that.
- Use `AGENT_READONLY=true` on hosts where you want visibility without remote changes.
- `DOCKER_HOST=tcp://…` works with a socket proxy, but it gains less than it seems. Updates need
  to create containers with arbitrary mounts, and that is root-equivalent anyway. A proxy is
  useful mostly with `AGENT_READONLY=true`, where read-only API access (containers, images
  including image export for Trivy, networks, info) is enough.
- Tool versions are pinned in the `Dockerfile` (the Trivy and docker CLI `FROM` lines). Trivy
  0.69.4 was a compromised release, so bump the version deliberately and never use `latest`.
  Dependabot proposes bumps as pull requests, and CI scans every image with its own
  Trivy before it is pushed: a critical CVE that has a fix stops the run, so no image or
  release goes out.
- The bundled docker CLI and compose need Docker 19.03 (API 1.40) or newer on the host.

## Try it without Docker

```sh
pip install -r requirements.txt
MODE=server DEMO=true DATA_DIR=./.demo-data ADMIN_PASSWORD=demo-password-123 python -m app
```

Open `http://localhost:18930` and log in as `admin` / `demo-password-123`. Two demo hosts
(Synology, QNAP) with realistic findings are included, and their updates are simulated.

## Images and releases

`.github/workflows/image.yml` runs the tests and builds linux/amd64 + linux/arm64 images with
provenance and an SBOM:

| Trigger | Tags |
|---|---|
| push to `main` | `latest`, `edge`, `sha-<commit>` |
| tag `v1.2.3` (must match `__version__` in `app/__init__.py`) | `1.2.3`, `1.2`, `1`, plus a GitHub release with the `## 1.2.3` section of `CHANGELOG.md` |
| every Monday | rebuild of `main` without cache, for patched base images |
| pull request | tests and build only, nothing pushed |

Pin `:1` to stay on one major version. `:latest` follows `main`.

## Development

```sh
pip install -r requirements.txt pytest
python -m pytest
```

Layout: `app/node` (Docker access, scanning, updates; runs on every host), `app/hub` (state,
API, notifications, portal backend), `app/agent` (agent transport), `app/web` (portal, no
build step).

## License

[MIT](LICENSE). The software is provided "as is", without warranty of any kind. Shipshape
pulls images and recreates containers on your hosts, so keep backups of your data and
compose files, and try `notify` before you switch environments to `auto`.

The container image also bundles third-party software under its own licenses, including
Trivy, the Docker CLI with the compose and buildx plugins, Python and the packages in
`requirements.txt`.

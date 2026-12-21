# Changelog

The release workflow publishes the section of the tagged version as the GitHub release notes.

## 1.1.2

Security update of the tools inside the Shipshape image. Shipshape's report on itself showed
2 critical and 91 high CVEs, nearly all in the bundled docker CLI, buildx and Trivy binaries.

```sh
docker pull ghcr.io/philippleitenbauer/shipshape:1.1.2
```

- The docker CLI, compose and buildx now come from `docker:29-cli` (Docker 29.10, compose 5.8,
  buildx 0.39). `docker:27-cli` had not been rebuilt since February 2025, so it kept old Go
  and BuildKit versions. The CLI still works with hosts down to Docker 19.03 (API 1.40), which
  covers current Synology DSM and QNAP Container Station.
- Trivy 0.77.0 (was 0.73.0), with fixed oras-go and golang.org/x libraries.
- Python packages: cryptography 51.0.1 and starlette 1.10.0 fix 4 high CVEs; fastapi 0.168.3,
  pydantic 2.14.4, uvicorn 0.58.0 and httpx 0.29.0 come with them (Dependabot's first update).
- CI now scans every image with its own Trivy before pushing it. A critical CVE that has a fix
  stops the run, so no image and no release go out. Pull requests (Dependabot's too) get the same
  scan; the weekly rebuild only warns, so OS patches still ship.
- Dependabot proposes weekly bumps for the Trivy and docker CLI images, the GitHub actions and
  the Python packages.
- The text summary's legend explains that a CVE in a compiled Go binary means the library is
  built in, not necessarily used, and that the severity word can differ from the CVSS band.

## 1.1.1

More accurate update hints and CVE counts. These changes come from checking a real paperless-ngx
report against the paperless source.

```sh
docker pull ghcr.io/philippleitenbauer/shipshape:1.1.1
```

- **Newer tags within the same major version.** When the newest tag is a new major version,
  Shipshape now also shows the newest tag with the same major version. For example, for
  `gotenberg:8.7` it shows 8.40 next to 9.16. A move within the same major version is usually
  safe; a new major version can break the app that uses it. Paperless, for instance, does not
  support Gotenberg 9 yet. Tag results stored by an older version are re-checked on the next check.
- **Fixed version tags that are no longer rebuilt.** A tag like `8.7` never gets a new image, so its
  digest never changes and it used to show as "up to date". It now shows "Tag not rebuilt",
  with the image's age and the newer tag of the same major version. This also appears as a reason in
  the environment and in the summary.
- **Old-image advice.** The fix text now explains fixed version tags and no longer suggests
  switching to another image when the project is maintained.
- **CVE counts.** Counts are now distinct CVEs. Trivy reports one finding per affected package,
  so one ffmpeg CVE used to count four times. Stored scans of newer images are rescanned
  once, so the "block if worse" check never compares old and new counts.
- **Summary report:**
  - Each CVE gets one line, with all of its packages.
  - The Linux distribution's own rating is shown ("distro: will not fix", "fix deferred").
  - Findings in binaries and libraries name the file they are in.
  - Go findings in `gosu` carry a note that its maintainers consider them not applicable.
  - Update lines distinguish a safe same-version move from a new major version.
- **Notifications** for newer tags name both the same-major tag and the new major version.

## 1.1.0

Adds a text summary of all issues, to paste into an AI assistant, a ticket or a chat.

```sh
docker pull ghcr.io/philippleitenbauer/shipshape:1.1.0
```

- **Summary** button in the top bar (all hosts, or one host) and in an environment's details (just
  that environment). It opens the report as Markdown, with **Copy** and **Download .md**.
- The report lists environments by priority, with the reasons, update status and newer tags, base
  OS, end-of-life software with the recommended upgrade, configuration findings with their fix, and
  the most important CVEs per image (KEV first, then CVSS; installed and fixed version, EPSS).
  Accepted risks are left out, gaps (offline hosts, unscanned images) are stated, and long reports
  are cut by priority to stay within about 60,000 characters.
- Optional opening instructions ask the assistant to rank the issues, propose concrete fixes and
  call out upgrades that need migration steps.
- `GET /api/summary` with `host`, `env`, `min_severity`, `max_cves`, `max_chars`, `prompt` and
  `download` for scripts (session cookie required).
- The report leaves out labels, environment values, compose file contents, settings and tokens.
- Copy buttons now also work when the portal is opened over plain HTTP, where browsers offer no
  clipboard API.

## 1.0.1

Adds the MIT license.

```sh
docker pull ghcr.io/philippleitenbauer/shipshape:1.0.1
```

- `LICENSE` (MIT) in the repository and in the image at `/app/LICENSE`; the image carries the
  `org.opencontainers.image.licenses=MIT` label.
- README: license section, with a note on the third-party software bundled in the image.
- No functional changes since 1.0.0.

## 1.0.0

First release.

```sh
docker pull ghcr.io/philippleitenbauer/shipshape:1.0.0
```

Images for linux/amd64 and linux/arm64, with provenance and an SBOM. Tags: `1.0.0`, `1.0`, `1`.

### What it does

- **Finds** every container on a Docker host or NAS and groups it into its compose project or
  treats it as a standalone container.
- **Checks for updates** by comparing local and registry digests (multi-arch, private
  registries) and points out newer version tags.
- **Scans images** with Trivy: CVSS scores (NVD, then vendor, then GHSA), fixed versions, CISA
  KEV and FIRST EPSS.
- **Flags end-of-life software:** the base OS, plus runtimes, databases and apps (Node.js,
  Python, PHP, Java, PostgreSQL, MySQL, Redis, nginx, Nextcloud, …), checked against
  endoflife.date.
- **Audits container settings:** privileged mode, Docker socket mounts, host network, dangerous
  capabilities, secrets in environment variables, exposed admin ports, and more.
- **Updates** compose projects and standalone containers per policy (`auto`, `notify`,
  `ignore`), with a maintenance window, a cooldown, health checks and automatic rollback.
- **Notifies** about new findings only, by e-mail, Telegram or webhook (Discord, Slack, ntfy,
  Gotify, JSON).
- **Updates itself** from the portal through a helper container.
- **Runs standalone or distributed:** a central portal with agents on other hosts that connect
  outbound over certificate-pinned HTTPS.
- **Portal** with login, CSRF protection and a strict Content-Security-Policy. Default ports:
  18930 (portal) and 18931 (agent endpoint).

### Known limitations

- Tested with unit and API tests and in demo mode; this release has not yet been run against a
  live Synology or QNAP. Please report issues.
- 32-bit ARM (armv7) images are not built.

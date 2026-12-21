# Changelog

The release workflow publishes the section of the tagged version as the GitHub release notes.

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

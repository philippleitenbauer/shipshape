"""Notifications: e-mail (SMTP), Telegram and webhooks (generic JSON, Discord, Slack, ntfy, Gotify).

Only *changes* are notified: every vulnerability / update is remembered in the
`notified` table so the same finding is reported once, not on every scan.
"""
from __future__ import annotations

import html
import logging
import queue
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import TYPE_CHECKING

import httpx

from ..core.eol import describe as eol_describe
from ..core.refs import parse
from ..core.util import now, short_digest, truncate
from ..core.vulns import effective_score, sev_rank

if TYPE_CHECKING:
    from .hub import Hub

log = logging.getLogger("shipshape.notify")

LEVEL_ICON = {"critical": "\U0001F6A8", "warning": "\u26A0\uFE0F", "info": "\u2139\uFE0F", "success": "\u2705", "error": "\u274C"}
LEVEL_COLOR = {"critical": 0xD92D20, "warning": 0xF79009, "info": 0x2E90FA, "success": 0x12B76A, "error": 0xD92D20}


class Message:
    def __init__(self, title: str, level: str = "info", host: str | None = None, event: str = "info"):
        self.title = title
        self.level = level
        self.host = host
        self.event = event
        self.sections: list[tuple[str | None, list[str]]] = []
        self.link: str | None = None

    def section(self, heading: str | None, lines: list[str]) -> None:
        if lines:
            self.sections.append((heading, lines))

    def text(self) -> str:
        out = []
        for heading, lines in self.sections:
            if heading:
                out.append(heading)
            out.extend(f"\u2022 {ln}" for ln in lines)
            out.append("")
        if self.link:
            out.append(self.link)
        return "\n".join(out).strip()

    def telegram_html(self) -> str:
        out = [f"{LEVEL_ICON.get(self.level, '')} <b>{html.escape(self.title)}</b>"]
        for heading, lines in self.sections:
            out.append("")
            if heading:
                out.append(f"<b>{html.escape(heading)}</b>")
            out.extend(f"\u2022 {html.escape(ln)}" for ln in lines)
        if self.link:
            out.append("")
            out.append(f'<a href="{html.escape(self.link, quote=True)}">Open Shipshape</a>')
        return "\n".join(out)

    def email_html(self) -> str:
        color = "#%06x" % LEVEL_COLOR.get(self.level, 0x2E90FA)
        parts = [
            "<div style=\"font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:720px;margin:auto;color:#101828\">",
            f"<div style=\"border-left:4px solid {color};padding:8px 16px;background:#f9fafb\">",
            f"<h2 style=\"margin:4px 0;font-size:18px\">{html.escape(self.title)}</h2></div>",
        ]
        for heading, lines in self.sections:
            if heading:
                parts.append(f"<h3 style=\"font-size:15px;margin:18px 0 6px\">{html.escape(heading)}</h3>")
            parts.append("<ul style=\"margin:0;padding-left:20px;font-size:14px;line-height:1.5\">")
            parts.extend(f"<li>{html.escape(ln)}</li>" for ln in lines)
            parts.append("</ul>")
        if self.link:
            parts.append(f"<p style=\"margin-top:20px\"><a href=\"{html.escape(self.link, quote=True)}\" "
                         f"style=\"background:{color};color:#fff;padding:8px 14px;border-radius:6px;text-decoration:none\">Open Shipshape</a></p>")
        parts.append("<p style=\"color:#667085;font-size:12px;margin-top:24px\">Sent by Shipshape</p></div>")
        return "".join(parts)


class Notifier:
    def __init__(self, hub: "Hub"):
        self.hub = hub
        self._q: "queue.Queue[Message]" = queue.Queue()
        threading.Thread(target=self._sender, name="notifier", daemon=True).start()

    # ================================================================ channels
    def _channels(self) -> dict:
        return self.hub.settings()["notifications"]

    def any_enabled(self) -> bool:
        n = self._channels()
        return any(n[c].get("enabled") for c in ("email", "telegram", "webhook"))

    def _sender(self) -> None:
        while True:
            msg = self._q.get()
            n = self._channels()
            for ch in ("email", "telegram", "webhook"):
                if not n[ch].get("enabled"):
                    continue
                for attempt in range(3):
                    try:
                        getattr(self, f"send_{ch}")(n, msg)
                        break
                    except Exception as e:  # noqa: BLE001
                        log.warning("%s notification failed (attempt %d): %s", ch, attempt + 1, e)
                        time.sleep(5 * (attempt + 1))

    def emit(self, msg: Message) -> None:
        portal = (self._channels().get("portal_url") or "").strip().rstrip("/")
        if portal and not msg.link:
            msg.link = portal + "/"
        if self.any_enabled():
            self._q.put(msg)

    def send_test(self, channel: str) -> None:
        n = self._channels()
        msg = Message("Shipshape test notification", "success", event="test")
        msg.section(None, [f"Channel '{channel}' is configured correctly.", f"Sent at {time.strftime('%Y-%m-%d %H:%M:%S')}"])
        portal = (n.get("portal_url") or "").strip().rstrip("/")
        msg.link = portal + "/" if portal else None
        if channel not in ("email", "telegram", "webhook"):
            raise ValueError("unknown channel")
        getattr(self, f"send_{channel}")(n, msg)

    # ------------------------------------------------------------ email
    def send_email(self, n: dict, msg: Message) -> None:
        e = n["email"]
        recipients = [r.strip() for r in (e.get("to") or "").replace(";", ",").split(",") if r.strip()]
        if not e.get("host") or not recipients:
            raise ValueError("SMTP host and recipient are required")
        mail = EmailMessage()
        mail["Subject"] = f"[Shipshape] {msg.title}"
        mail["From"] = e.get("from") or e.get("username") or "shipshape@localhost"
        mail["To"] = ", ".join(recipients)
        mail["Date"] = formatdate(localtime=True)
        mail["Message-ID"] = make_msgid(domain="shipshape.local")
        mail.set_content(msg.title + "\n\n" + msg.text())
        mail.add_alternative(msg.email_html(), subtype="html")
        port = int(e.get("port") or 587)
        security = e.get("security") or "starttls"
        ctx = ssl.create_default_context()
        if security == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(e["host"], port, timeout=30, context=ctx)
        else:
            server = smtplib.SMTP(e["host"], port, timeout=30)
        try:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
            if e.get("username"):
                server.login(e["username"], e.get("password") or "")
            server.send_message(mail)
        finally:
            try:
                server.quit()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------ telegram
    def send_telegram(self, n: dict, msg: Message) -> None:
        t = n["telegram"]
        if not t.get("bot_token") or not t.get("chat_id"):
            raise ValueError("bot token and chat id are required")
        url = f"https://api.telegram.org/bot{t['bot_token']}/sendMessage"
        for part in _split(msg.telegram_html(), 3900):
            payload = {"chat_id": t["chat_id"], "text": part, "parse_mode": "HTML", "disable_web_page_preview": True}
            if str(t.get("thread_id") or "").strip():
                payload["message_thread_id"] = int(str(t["thread_id"]).strip())
            r = httpx.post(url, json=payload, timeout=20)
            if r.status_code == 429:
                retry = (r.json().get("parameters") or {}).get("retry_after", 5)
                time.sleep(min(int(retry), 30))
                r = httpx.post(url, json=payload, timeout=20)
            if r.status_code != 200:
                desc = ""
                try:
                    desc = r.json().get("description", "")
                except ValueError:
                    pass
                raise RuntimeError(f"Telegram API HTTP {r.status_code}: {desc}")

    # ------------------------------------------------------------ webhook
    def send_webhook(self, n: dict, msg: Message) -> None:
        w = n["webhook"]
        url = (w.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError("webhook URL must start with http:// or https://")
        fmt = w.get("format") or "json"
        token = (w.get("token") or "").strip()
        headers = {"User-Agent": "shipshape/1.0"}
        text = msg.text()
        if fmt == "discord":
            payload = {"embeds": [{"title": truncate(msg.title, 250), "description": truncate(text, 4000),
                                   "color": LEVEL_COLOR.get(msg.level, 0x2E90FA), "url": msg.link or None}]}
            r = httpx.post(url, json=payload, headers=headers, timeout=20)
        elif fmt == "slack":
            r = httpx.post(url, json={"text": f"*{msg.title}*\n{truncate(text, 3500)}"}, headers=headers, timeout=20)
        elif fmt == "ntfy":
            headers.update({"Title": msg.title.encode("ascii", "ignore").decode() or "Shipshape",
                            "Priority": {"critical": "urgent", "error": "high", "warning": "high"}.get(msg.level, "default"),
                            "Tags": {"critical": "rotating_light", "error": "x", "warning": "warning", "success": "white_check_mark"}.get(msg.level, "information_source")})
            if msg.link:
                headers["Click"] = msg.link
            if token:
                headers["Authorization"] = f"Bearer {token}"
            r = httpx.post(url, content=truncate(text, 4000).encode(), headers=headers, timeout=20)
        elif fmt == "gotify":
            if token:
                headers["X-Gotify-Key"] = token
            r = httpx.post(url, json={"title": msg.title, "message": truncate(text, 8000),
                                      "priority": {"critical": 9, "error": 8, "warning": 6}.get(msg.level, 4)},
                           headers=headers, timeout=20)
        else:
            if token:
                headers["Authorization"] = f"Bearer {token}"
            r = httpx.post(url, json={"title": msg.title, "text": text, "level": msg.level, "event": msg.event,
                                      "host": msg.host, "link": msg.link, "sections": [{"heading": h, "lines": ls} for h, ls in msg.sections]},
                           headers=headers, timeout=20)
        if r.status_code >= 300:
            raise RuntimeError(f"webhook returned HTTP {r.status_code}: {truncate(r.text, 200)}")

    # ================================================================ events
    def _new_keys(self, keys: list[str]) -> set[str]:
        if not keys:
            return set()
        existing: set[str] = set()
        for i in range(0, len(keys), 500):
            batch = keys[i:i + 500]
            ph = ",".join("?" * len(batch))
            existing |= {r["key"] for r in self.hub.db.query(f"SELECT key FROM notified WHERE key IN ({ph})", tuple(batch))}
        new = [k for k in keys if k not in existing]
        t = now()
        with self.hub.db.tx() as c:
            c.executemany("INSERT OR IGNORE INTO notified(key, first_at) VALUES (?,?)", [(k, t) for k in new])
        return set(new)

    def on_report(self, host_id: str, report: dict, prev: dict | None) -> None:
        host = self.hub.db.one("SELECT name FROM hosts WHERE id=?", (host_id,))
        host_name = host["name"] if host else host_id
        ev = self._channels()["events"]
        hinfo = report.get("host") or {}

        # docker connectivity
        key = f"e|{host_id}|docker"
        if not hinfo.get("docker_ok", True):
            if self._new_keys([key]) and ev.get("errors"):
                m = Message(f"{host_name}: Docker not reachable", "error", host_name, "error")
                m.section(None, [truncate(hinfo.get("docker_error") or "unknown error", 400)])
                self.emit(m)
            return
        self.hub.db.execute("DELETE FROM notified WHERE key=?", (key,))

        from .views import Views
        ctx = Views(self.hub)._ctx()
        min_rank = sev_rank(ev.get("min_severity", "HIGH"))
        min_cvss = float(ev.get("min_cvss") or 0)
        images = report.get("images") or {}
        updates = report.get("updates") or {}

        vuln_keys: dict[str, tuple[dict, dict]] = {}
        upd_keys: dict[str, tuple[dict, dict]] = {}
        tag_keys: dict[str, tuple[dict, dict]] = {}
        eol_keys: dict[str, tuple[dict, dict]] = {}
        for env in report.get("environments") or []:
            for c in env.get("containers") or []:
                for e in Views.software_status(c, ctx):
                    if e["status"] in ("eol", "eol_soon"):
                        eol_keys[f"l|{host_id}|{c['name']}|{e['product']}|{e.get('cycle')}|{e['status']}"] = (c, e)
                img = images.get(c["image_id"]) or {}
                p = parse(c["image_ref"])
                repo = p.short_name if p else None
                for v in img.get("vulns") or []:
                    e = Views.enrich_vuln(v, ctx, repo)
                    if e.get("ignored"):
                        continue
                    qualifies = sev_rank(e.get("sev")) >= min_rank and effective_score(e) >= min_cvss
                    if ev.get("only_fixable") and not e.get("fix"):
                        qualifies = False
                    if ev.get("kev_always") and e.get("kev"):
                        qualifies = True
                    if qualifies:
                        vuln_keys[f"v|{host_id}|{c['name']}|{e['id']}|{e.get('pkg')}"] = (c, e)
                if c.get("update_status") == "update_available" and c.get("remote_digest"):
                    upd_keys[f"u|{host_id}|{c['image_ref']}|{c['remote_digest']}"] = (c, updates.get(c["image_ref"]) or {})
                newer = (updates.get(c["image_ref"]) or {}).get("newer")
                if newer and newer.get("tag"):
                    line = (newer.get("line") or {}).get("tag") or ""
                    tag_keys[f"t|{host_id}|{c['image_ref']}|{newer['tag']}|{line}"] = (c, newer)

        new_v = self._new_keys(list(vuln_keys))
        new_u = self._new_keys(list(upd_keys))
        new_t = self._new_keys(list(tag_keys))
        new_l = self._new_keys(list(eol_keys))

        if new_l and ev.get("eol", True):
            items = [eol_keys[k] for k in new_l]
            eol_now = [(c, e) for c, e in items if e["status"] == "eol"]
            soon = [(c, e) for c, e in items if e["status"] == "eol_soon"]
            m = Message(f"{host_name}: end-of-life software in {len({c['name'] for c, _ in items})} container(s)",
                        "warning", host_name, "eol")
            m.section("No longer maintained", [f"{c['name']}: {eol_describe(e)} ({e.get('source')})" for c, e in eol_now][:25])
            m.section("Reaching end-of-life soon", [f"{c['name']}: {eol_describe(e)}" for c, e in soon][:25])
            self.emit(m)

        if new_v and ev.get("vulns"):
            items = [vuln_keys[k] for k in new_v]
            per_container: dict[str, list[dict]] = {}
            for c, e in items:
                per_container.setdefault(c["name"], []).append(e)
            crit = sum(1 for _, e in items if e.get("sev") == "CRITICAL")
            kev = sum(1 for _, e in items if e.get("kev"))
            level = "critical" if (crit or kev) else "warning"
            m = Message(f"{host_name}: {len(items)} new vulnerabilit{'y' if len(items) == 1 else 'ies'}"
                        + (f" ({crit} critical)" if crit else ""), level, host_name, "vulns")
            if kev:
                m.section("Actively exploited (CISA KEV)", [
                    f"{e['id']} in {c['name']} ({e.get('pkg')}) CVSS {e.get('cvss') or '?'}"
                    for c, e in items if e.get("kev")][:15])
            lines = []
            for cname, vs in sorted(per_container.items(), key=lambda kv: -max(effective_score(v) for v in kv[1])):
                vs.sort(key=lambda v: -effective_score(v))
                top = ", ".join(f"{v['id']} ({v.get('cvss') or v.get('sev')})" for v in vs[:4])
                more = f" +{len(vs) - 4} more" if len(vs) > 4 else ""
                fixable = sum(1 for v in vs if v.get("fix"))
                lines.append(f"{cname}: {len(vs)} new - {top}{more}" + (f" - {fixable} fixable" if fixable else ""))
            m.section("Affected containers", lines[:25])
            self.emit(m)

        if (new_u and ev.get("updates")) or (new_t and ev.get("newer_tags")):
            m = Message(f"{host_name}: image updates available", "info", host_name, "updates")
            if new_u and ev.get("updates"):
                lines = []
                seen_refs = set()
                for k in new_u:
                    c, u = upd_keys[k]
                    if c["image_ref"] in seen_refs:
                        continue
                    seen_refs.add(c["image_ref"])
                    users = [x["name"] for env in report.get("environments") or [] for x in env.get("containers") or []
                             if x["image_ref"] == c["image_ref"]]
                    lines.append(f"{c['image_ref']} -> {short_digest(c['remote_digest'])} (used by {', '.join(users[:4])})")
                m.section("New image digests", lines[:30])
            if new_t and ev.get("newer_tags"):
                m.section("Newer version tags", [_newer_text(tag_keys[k][0]["image_ref"], tag_keys[k][1]) for k in new_t][:30])
            if m.sections:
                self.emit(m)

    def on_job(self, job: dict | None) -> None:
        if not job:
            return
        ev = self._channels()["events"]
        host = self.hub.db.one("SELECT name FROM hosts WHERE id=?", (job["host_id"],))
        host_name = host["name"] if host else job["host_id"]
        status = job["status"]
        result = job.get("result") or {}
        if job["type"] in ("update", "self_update"):
            if not ev.get("update_results"):
                return
            target = (job.get("params") or {}).get("env") or ("Shipshape" if job["type"] == "self_update" else "?")
            target = target.split(":", 1)[-1]
            if status in ("success", "warning"):
                if job["type"] == "update" and not result.get("changed"):
                    return
                m = Message(f"{host_name}: updated {target}", "success", host_name, "update_result")
                m.section(None, [job.get("progress") or "update applied"] + [f"warning: {w}" for w in (result.get("warnings") or [])[:5]])
                if job.get("origin") == "auto":
                    m.section(None, ["applied automatically"])
            elif status in ("failed", "lost"):
                rolled = result.get("rolled_back")
                m = Message(f"{host_name}: update of {target} failed" + (" - rolled back" if rolled else ""),
                            "warning" if rolled else "error", host_name, "update_result")
                m.section(None, [truncate(result.get("error") or job.get("progress") or status, 600)])
            else:
                return
            self.emit(m)
        elif job["type"] == "check" and status in ("failed", "lost") and ev.get("errors"):
            m = Message(f"{host_name}: scheduled check failed", "error", host_name, "error")
            m.section(None, [truncate(result.get("error") or job.get("progress") or status, 600)])
            self.emit(m)

    def host_offline(self, name: str, last_seen: float | None) -> None:
        if not self._channels()["events"].get("host_offline"):
            return
        m = Message(f"Host {name} is offline", "warning", name, "host_offline")
        ago = int((now() - (last_seen or now())) / 60)
        m.section(None, [f"No contact from the agent for {ago} minutes."])
        self.emit(m)

    def host_back_online(self, name: str) -> None:
        if not self._channels()["events"].get("host_offline"):
            return
        m = Message(f"Host {name} is back online", "success", name, "host_offline")
        m.section(None, ["The agent reconnected."])
        self.emit(m)


def _split(text: str, limit: int) -> list[str]:
    if len(text) <= limit:
        return [text]
    parts, cur = [], ""
    for line in text.split("\n"):
        while len(line) > limit:
            if cur:
                parts.append(cur)
                cur = ""
            parts.append(line[:limit])
            line = line[limit:]
        if cur and len(cur) + len(line) + 1 > limit:
            parts.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    if cur:
        parts.append(cur)
    return parts


def _newer_text(ref: str, newer: dict) -> str:
    line = newer.get("line")
    if line:
        return f"{ref} -> {line['tag']} (newest in the same line) or {newer['tag']} (new major: read the upgrade notes first)"
    return f"{ref} -> {newer['tag']} ({newer['kind']})"

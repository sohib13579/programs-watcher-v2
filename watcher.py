#!/usr/bin/env python3
"""Programs Watcher: monitor bug-bounty programs and notify via Telegram.

Platforms: HackerOne, Bugcrowd, Intigriti, YesWeHack.
Data source: the platforms' own public APIs (direct.py), with the
arkadiyt JSON feeds kept in config.yml as an alternative (source: feed).
State: a local JSON file (no database needed).
Secrets: environment variables only, never in config or code.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from zoneinfo import ZoneInfo

import requests
import yaml
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from direct import DirectFetcher  # noqa: E402
PLATFORM_LABELS = {
    "hackerone": "HackerOne",
    "bugcrowd": "Bugcrowd",
    "intigriti": "Intigriti",
    "yeswehack": "YesWeHack",
}
# config notification key -> event kinds it enables
NOTIFY_KEYS = {
    "new_program": {"new_program"},
    "removed_program": {"removed_program"},
    "new_inscope": {"scope_added"},
    "new_scope": {"scope_added"},
    "removed_inscope": {"scope_removed"},
    "removed_scope": {"scope_removed"},
    "new_out_of_scope": {"out_scope_added"},
    "removed_out_of_scope": {"out_scope_removed"},
    "changed_scope": {"scope_added", "scope_removed"},
    "new_type": {"type_changed"},
    "new_bounty_table": {"reward_changed"},
    "program_changed": {"program_changed", "status_changed"},
}
PLATFORM_ICONS = {"hackerone": "⚫", "bugcrowd": "🟢",
                  "intigriti": "🟣", "yeswehack": "🟠"}
# Scope lists cost one request per program: refresh this many per check,
# oldest first (new programs always included). Directory data is cheap
# and refreshes fully every check.
SCOPE_BATCH = {"hackerone": 80, "bugcrowd": 40, "intigriti": 40,
               "yeswehack": 100}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Updated after every check; served by the health endpoint below.
HEALTH = {"status": "starting", "last_check": None, "checks_total": 0,
          "programs": 0, "errors": []}


def start_health_server(port: int) -> ThreadingHTTPServer:
    """Tiny HTTP health endpoint for hosts that expect a web service.

    Render's free tier only runs web services and spins them down after
    15 minutes without inbound traffic, so an external pinger hitting
    /health keeps the watcher awake. Exposes no secrets or program data.
    """
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (http.server API)
            if self.path.split("?")[0] not in ("/", "/health"):
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(HEALTH).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep logs clean
            pass

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def make_session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=3, backoff_factor=1.5,
                  status_forcelist=[429, 500, 502, 503, 504],
                  allowed_methods=["GET", "POST"])
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.headers["User-Agent"] = "programs-watcher/2.0"
    return s


# ---------------------------------------------------------------- parsers
def _clean(items) -> list[str]:
    return sorted({str(i).strip() for i in items if i and str(i).strip()})


def parse_hackerone(raw: list) -> dict[str, dict]:
    # arkadiyt/bounty-targets-data schema (flat, targets.in_scope)
    if raw and "targets" in raw[0]:
        out = {}
        for prog in raw:
            handle = prog.get("handle")
            if not handle:
                continue
            url = f"https://hackerone.com/{handle}?type=team"
            targets = prog.get("targets") or {}
            out[url] = {
                "name": prog.get("name") or handle, "url": url,
                "type": "rdp" if prog.get("offers_bounties") else "vdp",
                "reward": "",
                "in_scope": _clean([x.get("asset_identifier") for x in targets.get("in_scope") or []]),
                "out_scope": _clean([x.get("asset_identifier") for x in targets.get("out_of_scope") or []]),
            }
        return out
    out = {}
    for p in raw:
        a = p.get("attributes") or {}
        handle = a.get("handle")
        if not handle:
            continue
        url = f"https://hackerone.com/{handle}?type=team"
        in_scope, out_scope = [], []
        scopes = ((p.get("relationships") or {}).get("structured_scopes") or {}).get("data") or []
        for t in scopes:
            ta = t.get("attributes") or {}
            asset = ta.get("asset_identifier")
            if not asset:
                continue
            (in_scope if ta.get("eligible_for_submission") else out_scope).append(asset)
        out[url] = {
            "name": a.get("name") or handle, "url": url,
            "type": "rdp" if a.get("offers_bounties") else "vdp",
            "reward": "", "in_scope": _clean(in_scope), "out_scope": _clean(out_scope),
        }
    return out


def parse_bugcrowd(raw: list) -> dict[str, dict]:
    if raw and "targets" in raw[0]:
        out = {}
        for prog in raw:
            url = prog.get("url")
            if not url:
                continue
            targets = prog.get("targets") or {}
            max_payout = prog.get("max_payout") or 0
            out[url] = {
                "name": prog.get("name") or url, "url": url,
                "type": "rdp" if max_payout else "vdp",
                "reward": f"up to {max_payout}" if max_payout else "",
                "in_scope": _clean([x.get("target") or x.get("name") for x in targets.get("in_scope") or []]),
                "out_scope": _clean([x.get("target") or x.get("name") for x in targets.get("out_of_scope") or []]),
            }
        return out
    out = {}
    for p in raw:
        if not p.get("briefUrl"):
            continue
        url = "https://bugcrowd.com" + p["briefUrl"]
        in_scope, out_scope = [], []
        for group in p.get("target_groups") or []:
            names = [t.get("name") for t in group.get("targets") or []]
            (in_scope if group.get("in_scope") else out_scope).extend(names)
        reward = ""
        rs = p.get("rewardSummary")
        if rs:
            reward = f"{rs.get('minReward', '')} - {rs.get('maxReward', '')}".strip(" -")
        out[url] = {
            "name": p.get("name") or url, "url": url,
            "type": "rdp" if rs else "vdp", "reward": reward,
            "in_scope": _clean(in_scope), "out_scope": _clean(out_scope),
        }
    return out


def parse_intigriti(raw: list) -> dict[str, dict]:
    if raw and "targets" in raw[0]:
        out = {}
        for prog in raw:
            url = prog.get("url")
            if not url:
                continue
            targets = prog.get("targets") or {}
            max_b = (prog.get("max_bounty") or {}).get("value") or 0
            min_b = prog.get("min_bounty") or {}
            reward = ""
            if max_b:
                reward = (f"{min_b.get('value', '')} {min_b.get('currency', '')} - "
                          f"{max_b} {(prog.get('max_bounty') or {}).get('currency', '')}").strip()
            out[url] = {
                "name": prog.get("name") or url, "url": url,
                "type": "rdp" if max_b else "vdp", "reward": reward,
                "in_scope": _clean([x.get("endpoint") for x in targets.get("in_scope") or []]),
                "out_scope": _clean([x.get("endpoint") for x in targets.get("out_of_scope") or []]),
            }
        return out
    out = {}
    for p in raw:
        detail = (p.get("webLinks") or {}).get("detail")
        if not detail:
            continue
        url = f"https://app.intigriti.com/{detail}"
        in_scope = [d.get("endpoint") for d in p.get("domains") or []]
        max_b = (p.get("maxBounty") or {}).get("value") or 0
        min_b = p.get("minBounty") or {}
        reward = ""
        if max_b:
            reward = (f"{min_b.get('value', '')} {min_b.get('currency', '')} - "
                      f"{max_b} {(p.get('maxBounty') or {}).get('currency', '')}").strip()
        out[url] = {
            "name": p.get("name") or url, "url": url,
            "type": "rdp" if max_b else "vdp", "reward": reward,
            "in_scope": _clean(in_scope), "out_scope": [],
        }
    return out


def parse_yeswehack(raw: list) -> dict[str, dict]:
    if raw and "targets" in raw[0]:
        out = {}
        for prog in raw:
            slug = prog.get("id")
            if not slug:
                continue
            url = f"https://yeswehack.com/programs/{slug}"
            targets = prog.get("targets") or {}
            max_b = prog.get("max_bounty") or 0
            out[url] = {
                "name": prog.get("name") or url, "url": url,
                "type": "rdp" if max_b else "vdp",
                "reward": f"{prog.get('min_bounty', '')} - {max_b}".strip(" -") if max_b else "",
                "in_scope": _clean([x.get("target") for x in targets.get("in_scope") or []]),
                "out_scope": _clean([x.get("target") for x in targets.get("out_of_scope") or []]),
            }
        return out
    out = {}
    for p in raw:
        if not p.get("slug"):
            continue
        url = f"https://yeswehack.com/programs/{p['slug']}"
        in_scope = [s.get("scope") for s in p.get("scopes") or []]
        reward = ""
        if p.get("bounty"):
            currency = (p.get("business_unit") or {}).get("currency", "")
            reward = f"{p.get('bounty_reward_min', '')} - {p.get('bounty_reward_max', '')} {currency}".strip()
        out[url] = {
            "name": p.get("title") or url, "url": url,
            "type": "rdp" if p.get("bounty") else "vdp", "reward": reward,
            "in_scope": _clean(in_scope), "out_scope": [],
        }
    return out


PARSERS = {
    "hackerone": parse_hackerone,
    "bugcrowd": parse_bugcrowd,
    "intigriti": parse_intigriti,
    "yeswehack": parse_yeswehack,
}


# ---------------------------------------------------------------- diffing
def diff_platform(platform: str, old: dict, new: dict, cfg: dict) -> list[dict]:
    """Events for one platform. `old` empty means baseline: no events."""
    if not old:
        return []
    monitor = cfg.get("monitor") or {}
    notifications = cfg.get("notifications") or {}
    enabled = set()
    for key, kinds in NOTIFY_KEYS.items():
        if notifications.get(key, True):
            enabled |= kinds
    specific = set(monitor.get("specific_programs") or [])
    excluded = set(monitor.get("excluded_programs") or [])

    def wanted(prog: dict) -> bool:
        if prog["url"] in excluded:
            return False
        if prog["url"] in specific:
            return True
        return bool(monitor.get(prog["type"], True))

    events = []

    def add(kind, prog, detail=None):
        if kind in enabled and wanted(prog):
            events.append({"kind": kind, "platform": platform,
                           "program": prog, "detail": detail or []})

    for url, prog in new.items():
        prev = old.get(url)
        if prev is None:
            add("new_program", prog)
            continue
        before = len(events)
        # First scope fetch for a known program is a silent seed, not a
        # flood of "scope added" for scope that was always there.
        if prev.get("scope_known", True) and prog.get("scope_known", True):
            add("scope_added", prog, sorted(set(prog["in_scope"]) - set(prev["in_scope"])))
            add("scope_removed", prog, sorted(set(prev["in_scope"]) - set(prog["in_scope"])))
            add("out_scope_added", prog, sorted(set(prog["out_scope"]) - set(prev["out_scope"])))
            add("out_scope_removed", prog, sorted(set(prev["out_scope"]) - set(prog["out_scope"])))
        if prog["type"] != prev["type"]:
            add("type_changed", prog, [f"{prev['type']} ← {prog['type']}"])
        if prog["reward"] != prev["reward"] and prog["reward"]:
            add("reward_changed", prog, [prog["reward"]])
        if prog.get("status") and prev.get("status") and prog["status"] != prev["status"]:
            add("status_changed", prog, [f"{prev['status']} ← {prog['status']}"])
        # Any other platform-side edit: updated_at moved but nothing above
        # explains it. The owner wants even tiny updates.
        if (len(events) == before and prog.get("updated_at")
                and prev.get("updated_at")
                and prog["updated_at"] != prev["updated_at"]):
            add("program_changed", prog, [prog["updated_at"]])
    for url, prog in old.items():
        if url not in new:
            add("removed_program", prog)
    # drop empty-detail change events
    return [e for e in events if e["kind"] in ("new_program", "removed_program") or e["detail"]]


EVENT_TITLES = {
    "new_program": "🆕 برنامج جديد",
    "removed_program": "🗑️ برنامج اتشال",
    "scope_added": "➕ سكوب جديد اتضاف",
    "scope_removed": "➖ سكوب اتشال",
    "out_scope_added": "🚫 Out of scope جديد",
    "out_scope_removed": "✅ Out of scope اتشال",
    "type_changed": "🔄 نوع البرنامج اتغير",
    "reward_changed": "💰 جدول المكافآت اتغير",
    "status_changed": "🔁 حالة البرنامج اتغيرت",
    "program_changed": "♻️ البرنامج اتحدث",
}


def _cairo(iso: str) -> str:
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(ZoneInfo("Africa/Cairo")).strftime("%Y-%m-%d %H:%M")
    except (ValueError, TypeError):
        return str(iso or "")



def _detail_lines(detail: list, max_items: int) -> list[str]:
    """Bullet lines; platform-redacted scope (████) collapses to one note."""
    redacted = [d for d in detail if set(str(d)) == {"█"}]
    visible = [d for d in detail if set(str(d)) != {"█"}]
    lines = [f"• <code>{html.escape(str(item))}</code>"
             for item in visible[:max_items]]
    if len(visible) > max_items:
        lines.append(f"…و {len(visible) - max_items} عنصر تاني")
    if redacted:
        lines.append(f"• 🔒 {len(redacted)} عنصر سكوب مخفي من المنصة نفسها")
    return lines

def format_event(event: dict, max_items: int = 20) -> str:
    prog = event["program"]
    label = PLATFORM_LABELS.get(event["platform"], event["platform"])
    icon = PLATFORM_ICONS.get(event["platform"], "👀")
    kind_label = "مدفوع (RDP)" if prog["type"] == "rdp" else "VDP"
    lines = [
        f"{icon} {html.escape(label)} · {EVENT_TITLES[event['kind']]}",
        f"📌 <b>{html.escape(prog['name'])}</b> · {kind_label}",
    ]
    when = prog.get("updated_at") or event.get("at") or ""
    if when:
        lines.append(f"🕒 {_cairo(when)} Cairo")
    lines.append(f'<a href="{html.escape(prog["url"], quote=True)}">🔗 صفحة البرنامج</a>')
    detail = event.get("detail") or []
    if event["kind"] == "new_program" and prog["in_scope"]:
        detail = prog["in_scope"]
        lines += ["", "🎯 السكوب:"]
    elif detail and event["kind"] != "program_changed":
        lines.append("")
    if event["kind"] != "program_changed":
        lines += _detail_lines(detail, max_items)
    if prog.get("reward"):
        lines += ["", f"💰 المكافأة: {html.escape(prog['reward'])}"]
    return "\n".join(lines)



def format_program_events(events: list[dict], max_items: int = 20) -> str:
    """One message per program: every change kind as its own section."""
    first = events[0]
    prog = first["program"]
    label = PLATFORM_LABELS.get(first["platform"], first["platform"])
    icon = PLATFORM_ICONS.get(first["platform"], "👀")
    kind_label = "مدفوع (RDP)" if prog["type"] == "rdp" else "VDP"
    titles = " · ".join(EVENT_TITLES[e["kind"]] for e in events)
    lines = [f"{icon} {html.escape(label)} · {titles}",
             f"📌 <b>{html.escape(prog['name'])}</b> · {kind_label}"]
    when = prog.get("updated_at") or first.get("at") or ""
    if when:
        lines.append(f"🕒 {_cairo(when)} Cairo")
    for event in events:
        detail = event.get("detail") or []
        if event["kind"] == "new_program" and prog["in_scope"]:
            detail = prog["in_scope"]
            lines += ["", "🎯 السكوب:"]
        elif detail and event["kind"] != "program_changed":
            lines += ["", EVENT_TITLES[event["kind"]] + ":"]
        if event["kind"] != "program_changed":
            lines += _detail_lines(detail, max_items)
    if prog.get("reward"):
        lines += ["", f"💰 المكافأة: {html.escape(prog['reward'])}"]
    return "\n".join(lines)


# ---------------------------------------------------------------- telegram
class Telegram:
    def __init__(self, token: str, session: requests.Session, dry_run: bool = False):
        self.token = token
        self.session = session
        self.dry_run = dry_run
        self.sent: list[tuple[str, str]] = []

    def _call(self, method: str, payload: dict, timeout: int = 30) -> dict:
        if self.dry_run:
            return {"ok": True, "result": []}
        url = f"https://api.telegram.org/bot{self.token}/{method}"
        for attempt in range(4):
            resp = self.session.post(url, json=payload, timeout=timeout)
            if resp.status_code == 429:
                wait = (resp.json().get("parameters") or {}).get("retry_after", 5)
                time.sleep(min(int(wait), 60))
                continue
            resp.raise_for_status()
            return resp.json()
        raise RuntimeError(f"telegram {method}: rate limited")

    def send(self, chat_id: str, text: str, button_url: str = "") -> None:
        if not chat_id:
            return
        chunks = _chunks(text, 3900)
        for i, chunk in enumerate(chunks):
            if self.dry_run:
                self.sent.append((str(chat_id), chunk))
                print(f"[dry-run] -> {chat_id}: {chunk[:200]}")
                continue
            payload = {
                "chat_id": chat_id, "text": chunk, "parse_mode": "HTML",
                "disable_web_page_preview": True,
            }
            if button_url and i == len(chunks) - 1:
                payload["reply_markup"] = {"inline_keyboard": [[
                    {"text": "🔗 Open program page", "url": button_url}]]}
            self._call("sendMessage", payload)

    def get_updates(self, offset: int, timeout: int = 0) -> list[dict]:
        data = self._call("getUpdates", {
            "offset": offset, "timeout": timeout,
            "allowed_updates": ["message"],
        }, timeout=timeout + 15)
        return data.get("result") or []


def _chunks(text: str, limit: int) -> list[str]:
    if len(text) <= limit:
        return [text]
    chunks, current = [], ""
    for line in text.split("\n"):
        if len(current) + len(line) + 1 > limit and current:
            chunks.append(current)
            current = ""
        current += line + "\n"
    if current.strip():
        chunks.append(current.rstrip())
    return chunks


def send_discord(session: requests.Session, webhook: str, text: str, dry_run: bool) -> None:
    if not webhook:
        return
    plain = (text.replace("<b>", "**").replace("</b>", "**")
             .replace("<code>", "`").replace("</code>", "`"))
    plain = html.unescape(plain)
    if dry_run:
        print(f"[dry-run] discord: {plain[:200]}")
        return
    session.post(webhook, json={"content": plain[:1900]}, timeout=30).raise_for_status()


# ---------------------------------------------------------------- state
class State:
    def __init__(self, path: Path):
        self.path = path
        self.data = {"platforms": {}, "stats": {}, "update_offset": 0, "errors": {}}
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data.update(loaded)
            except (ValueError, OSError) as exc:
                print(f"warning: state unreadable ({exc}); starting fresh", file=sys.stderr)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)


# ---------------------------------------------------------------- watcher
class Watcher:
    def __init__(self, cfg: dict, state: State, telegram: Telegram | None,
                 owner_id: str, channel_id: str, discord_webhook: str,
                 session: requests.Session, dry_run: bool = False):
        self.cfg = {p["name"]: p for p in cfg.get("platforms") or []}
        self.state = state
        self.telegram = telegram
        self.owner_id = str(owner_id or "")
        self.channel_id = str(channel_id or "")
        self.discord_webhook = discord_webhook
        self.session = session
        self.dry_run = dry_run
        self.direct = DirectFetcher(session)
        self.cfg_heartbeat = bool(cfg.get("heartbeat_owner"))

    def notify_event(self, event: dict) -> None:
        self.notify_events([event])

    def notify_events(self, events: list[dict]) -> None:
        """One message per program, with an Open program page button."""
        grouped: dict[tuple, list[dict]] = {}
        for event in events:
            grouped.setdefault(
                (event["platform"], event["program"]["url"]), []).append(event)
        target = self.channel_id or self.owner_id
        for group in grouped.values():
            text = format_program_events(group)
            if self.telegram and target:
                self.telegram.send(target, text,
                                   button_url=group[0]["program"]["url"])
            send_discord(self.session, self.discord_webhook, text,
                         self.dry_run)

    def notify_owner(self, text: str) -> None:
        if self.telegram and self.owner_id:
            self.telegram.send(self.owner_id, text)

    def _direct_check(self, name: str, pcfg: dict, old: dict,
                      stats: dict) -> dict:
        """Directory from the platform API + rotating scope refresh."""
        new = self.direct.directory(name)
        # Flap guard: directory pagination can drop a program for one
        # check (Bugcrowd promoted sort did this to SaaSJet). A removal
        # is only reported after two consecutive misses.
        for url, prev in old.items():
            if url not in new and not prev.get("missing_count"):
                ghost = dict(prev)
                ghost["missing_count"] = 1
                new[url] = ghost
        for prog in new.values():
            if not prog.get("missing_count"):
                prog.pop("missing_count", None)
        # Carry known scope forward; directory data alone has none.
        for url, prog in new.items():
            prev = old.get(url)
            if prev:
                prog["in_scope"] = prev.get("in_scope") or []
                prog["out_scope"] = prev.get("out_scope") or []
                prog["scope_known"] = bool(prev.get("scope_known", True))
                prog["scope_checked_at"] = prev.get("scope_checked_at") or ""
                prog["scope_attempted_at"] = \
                    prev.get("scope_attempted_at") or ""
                if not prog.get("updated_at"):
                    prog["updated_at"] = prev.get("updated_at") or ""
        # Refresh scope: new programs first, then oldest-checked.
        batch = int(pcfg.get("scope_batch") or SCOPE_BATCH.get(name, 40))
        # Sort by last attempt, not last success: a program whose scope
        # endpoint permanently 403s (14 Intigriti VDPs) otherwise stays
        # at the front forever and eats batch slots every check.
        queue = sorted(
            new.values(),
            key=lambda p: (p["url"] in old,
                           max(p.get("scope_checked_at") or "",
                               p.get("scope_attempted_at") or "")))
        queue = [p for p in queue if not p.get("missing_count")]
        queue = [p for p in queue if p["url"] not in old][:batch] + \
            [p for p in queue if p["url"] in old][:max(0, batch)]
        seen, todo = set(), []
        for prog in queue:
            if prog["url"] not in seen:
                seen.add(prog["url"])
                todo.append(prog)
        todo = todo[:batch] if old else todo[:batch]

        def refresh(prog):
            in_scope, out_scope, updated = self.direct.scope(name, prog)
            # A scope list that suddenly empties or halves is a broken
            # fetch, not a mass removal: keep the previous scope.
            prev_in = prog.get("in_scope") or []
            if prog.get("scope_known") and len(prev_in) >= 4 and \
                    len(in_scope) < len(prev_in) * 0.5:
                raise RuntimeError(
                    f"suspicious scope drop {len(prev_in)} -> {len(in_scope)}")
            prog["in_scope"], prog["out_scope"] = in_scope, out_scope
            prog["scope_known"] = True
            prog["scope_checked_at"] = now_iso()
            if updated and updated > (prog.get("updated_at") or ""):
                prog["updated_at"] = updated

        failures = 0
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = {pool.submit(refresh, prog): prog for prog in todo}
            for future in futures:
                try:
                    future.result()
                except Exception:
                    failures += 1  # keep previous scope
                    # Stamp the attempt so this program goes to the back
                    # of the rotation instead of blocking the batch.
                    futures[future]["scope_attempted_at"] = now_iso()
        if failures:
            stats.setdefault("scope_failures", {})[name] = failures
        return new

    def check_once(self) -> dict:
        stats = {"at": now_iso(), "platforms": {}, "events": 0, "errors": {}}
        for name, pcfg in self.cfg.items():
            parser = PARSERS.get(name)
            if parser is None:
                continue
            old = self.state.data["platforms"].get(name) or {}
            try:
                if pcfg.get("source", "direct") == "feed":
                    resp = self.session.get(pcfg["url"], timeout=60)
                    resp.raise_for_status()
                    new = parser(resp.json())
                else:
                    new = self._direct_check(name, pcfg, old, stats)
            except Exception as exc:  # one platform failing must not stop the rest
                stats["errors"][name] = f"{type(exc).__name__}: {exc}"[:300]
                continue
            # Sanity guard: a feed that suddenly loses most programs is a
            # broken feed, not hundreds of removals. Keep the old state.
            if len(old) > 20 and len(new) < len(old) * 0.5:
                stats["errors"][name] = (
                    f"suspicious drop {len(old)} -> {len(new)}; keeping previous state")
                continue
            events = diff_platform(name, old, new, pcfg)
            for event in events:
                event["at"] = stats["at"]
            try:
                self.notify_events(events)
            except Exception as exc:
                stats["errors"][f"notify:{name}"] = f"{type(exc).__name__}: {exc}"[:300]
            self.state.data["platforms"][name] = new
            # Persist per platform: a later timeout must not re-send
            # notifications this platform already delivered.
            self.state.save()
            stats["platforms"][name] = {"programs": len(new), "events": len(events),
                                        "baseline": not old}
            stats["events"] += len(events)
        # alert the owner only when the error set changes (no spam every cycle)
        if stats["errors"] != self.state.data.get("errors"):
            if stats["errors"]:
                lines = ["⚠️ Programs Watcher: فيه مشكلة في الفحص"]
                lines += [f"• {k}: {html.escape(v)}" for k, v in stats["errors"].items()]
                try:
                    self.notify_owner("\n".join(lines))
                except Exception:
                    pass
            self.state.data["errors"] = stats["errors"]
        prev = self.state.data.get("stats") or {}
        stats["checks_total"] = int(prev.get("checks_total") or 0) + 1
        stats["events_total"] = int(prev.get("events_total") or 0) + stats["events"]
        self.state.data["stats"] = stats
        self.state.save()
        if self.cfg_heartbeat:
            try:
                self.notify_owner(self.heartbeat_text(stats))
            except Exception:
                pass
        HEALTH.update({
            "status": "ok" if not stats["errors"] else "degraded",
            "last_check": stats["at"],
            "checks_total": stats["checks_total"],
            "programs": sum(i["programs"] for i in stats["platforms"].values()),
            "errors": sorted(stats["errors"]),
        })
        return stats

    def heartbeat_text(self, stats: dict) -> str:
        lines = [f"💓 Programs Watcher شغال · {_cairo(stats['at'])} Cairo",
                 f"فحص #{stats.get('checks_total', 0)} · "
                 f"تغييرات الفحص ده: {stats.get('events', 0)} · "
                 f"إجمالي الإشعارات: {stats.get('events_total', 0)}"]
        for name, info in (stats.get("platforms") or {}).items():
            icon = PLATFORM_ICONS.get(name, "👀")
            label = PLATFORM_LABELS.get(name, name)
            lines.append(f"{icon} {label}: {info.get('programs', 0)} برنامج"
                         + (f" · {info['events']} تغيير" if info.get("events") else ""))
        if stats.get("errors"):
            lines.append("⚠️ أخطاء: " + ", ".join(stats["errors"]))
        return "\n".join(lines)

    def status_text(self) -> str:
        stats = self.state.data.get("stats") or {}
        if not stats:
            return "👀 Programs Watcher لسه ما عملش أول فحص."
        lines = ["👀 <b>Programs Watcher</b>",
                 f"آخر فحص: {_cairo(str(stats.get('at', '')))} Cairo",
                 f"عدد الفحوصات: {stats.get('checks_total', 0)} · "
                 f"إشعارات اتبعتت: {stats.get('events_total', 0)}"]
        for name, info in (stats.get("platforms") or {}).items():
            label = PLATFORM_LABELS.get(name, name)
            lines.append(f"• {label}: {info.get('programs', 0)} برنامج")
        errors = stats.get("errors") or {}
        lines.append("الحالة: ⚠️ " + ", ".join(errors) if errors else "الحالة: ✅ شغال")
        return "\n".join(lines)

    def handle_updates(self, timeout: int = 0) -> bool:
        """Process pending bot commands. Returns True if /check was asked.

        Only the owner gets replies; everyone else is ignored completely.
        """
        if not self.telegram:
            return False
        check_requested = False
        updates = self.telegram.get_updates(
            int(self.state.data.get("update_offset") or 0), timeout=timeout)
        for update in updates:
            self.state.data["update_offset"] = int(update["update_id"]) + 1
            msg = update.get("message") or {}
            sender = str((msg.get("from") or {}).get("id") or "")
            chat = msg.get("chat") or {}
            if sender != self.owner_id or chat.get("type") != "private":
                continue  # not the owner: silence
            text = (msg.get("text") or "").strip()
            command = text.split()[0].split("@")[0].lower() if text.startswith("/") else ""
            if command in ("/start", "/help"):
                self.notify_owner(
                    "👋 أهلًا بيك في Programs Watcher\n"
                    "براقب HackerOne وBugcrowd وIntigriti وYesWeHack "
                    "وببعت الجديد والتغييرات على القناة.\n\n"
                    "/status — حالة المراقبة\n/check — فحص فوري دلوقتي")
            elif command in ("/status", "/statue", "/stats"):
                self.notify_owner(self.status_text())
            elif command == "/check":
                check_requested = True
        if updates:
            self.state.save()
        return check_requested


def load_config(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Bug bounty programs watcher")
    ap.add_argument("--config", default=str(ROOT / "config.yml"))
    ap.add_argument("--state", default=os.environ.get("STATE_PATH", str(ROOT / "data/state.json")))
    ap.add_argument("--once", action="store_true", help="one check, then exit (cron hosting)")
    ap.add_argument("--interval", type=int,
                    default=int(os.environ.get("CHECK_INTERVAL_SECONDS", "300")))
    ap.add_argument("--dry-run", action="store_true",
                    help="fetch and diff, print instead of sending")
    args = ap.parse_args(argv)

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    owner_id = os.environ.get("TELEGRAM_OWNER_ID", "")
    channel_id = os.environ.get("TELEGRAM_CHANNEL_ID", "")
    if not args.dry_run and not token:
        print("TELEGRAM_BOT_TOKEN is not set", file=sys.stderr)
        return 2
    if not args.dry_run and not owner_id:
        print("TELEGRAM_OWNER_ID is not set", file=sys.stderr)
        return 2

    session = make_session()
    telegram = Telegram(token, session, dry_run=args.dry_run) if (token or args.dry_run) else None
    watcher = Watcher(load_config(Path(args.config)), State(Path(args.state)),
                      telegram, owner_id, channel_id,
                      os.environ.get("DISCORD_WEBHOOK_URL", ""), session,
                      dry_run=args.dry_run)

    if args.once:
        watcher.handle_updates(timeout=0)
        stats = watcher.check_once()
        print(json.dumps(stats, ensure_ascii=False))
        return 0

    port = os.environ.get("PORT")
    if port:
        start_health_server(int(port))
        print(f"health endpoint on port {port} (/health)", flush=True)
    print(f"watching every {args.interval}s; commands answered between checks")
    next_check = 0.0
    while True:
        try:
            if watcher.handle_updates(timeout=15) or time.monotonic() >= next_check:
                stats = watcher.check_once()
                print(json.dumps(stats, ensure_ascii=False), flush=True)
                next_check = time.monotonic() + args.interval
        except KeyboardInterrupt:
            return 0
        except Exception as exc:  # keep the bot alive through transient failures
            print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            time.sleep(10)


if __name__ == "__main__":
    raise SystemExit(main())

"""Direct platform API fetchers (no third-party feed).

Directory listings are cheap (a handful of requests) and run every check,
so new/removed programs, reward/type/status changes and platform
`updated_at` bumps are caught immediately. Full scope lists cost one
request per program, so they refresh in rotating batches (oldest first);
new programs always get their scope fetched in the same check.

Endpoints are the platforms' own public APIs, the same ones their
directory pages use. No accounts or tokens.
"""
from __future__ import annotations

import html as html_mod
import json
import re
import time
from urllib.parse import quote

import requests

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/130.0 Safari/537.36")


def _clean(items) -> list[str]:
    return sorted({str(i).strip() for i in items if i and str(i).strip()})


def _prog(name, url, ptype, reward="", updated_at="", status="", **extra):
    prog = {"name": name or url, "url": url, "type": ptype,
            "reward": reward or "", "updated_at": updated_at or "",
            "status": status or "", "in_scope": [], "out_scope": [],
            "scope_known": False, "scope_checked_at": ""}
    prog.update(extra)
    return prog


class DirectFetcher:
    def __init__(self, session: requests.Session | None = None):
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", UA)
        self._h1_csrf = None

    # ------------------------------------------------------------- helpers
    def _get_json(self, url, **kwargs):
        last = None
        for attempt in range(3):
            try:
                resp = self.session.get(url, timeout=30, **kwargs)
                resp.raise_for_status()
                return resp.json()
            except Exception as exc:  # transient proxy/5xx: retry briefly
                last = exc
                time.sleep(1 + attempt)
        raise last

    # ------------------------------------------------------------ directory
    def directory(self, platform: str) -> dict[str, dict]:
        return getattr(self, f"_dir_{platform}")()

    def _dir_yeswehack(self):
        out, page = {}, 1
        while True:
            data = self._get_json("https://api.yeswehack.com/programs",
                                  params={"page": page})
            for p in data.get("items") or []:
                slug = p.get("slug")
                if not slug:
                    continue
                url = f"https://yeswehack.com/programs/{slug}"
                max_b = p.get("bounty_reward_max") or 0
                out[url] = _prog(
                    p.get("title"), url,
                    "rdp" if p.get("bounty") and max_b else "vdp",
                    f"{p.get('bounty_reward_min') or 0} – {max_b}" if max_b else "",
                    p.get("last_update_at") or "",
                    "disabled" if p.get("disabled") else ("archived" if p.get("archived") else "open"),
                    slug=slug)
            pag = data.get("pagination") or {}
            if page >= int(pag.get("nb_pages") or 1):
                total = int(pag.get("nb_results") or 0)
                if total and len(out) != total:
                    raise RuntimeError(
                        f"yeswehack directory incomplete: {len(out)}/{total}")
                return out
            page += 1

    def _dir_bugcrowd(self):
        out, page = {}, 1
        while True:
            data = self._get_json(
                "https://bugcrowd.com/engagements.json",
                params={"category": "bug_bounty", "sort_by": "name",
                        "sort_direction": "asc", "page": page})
            engagements = data.get("engagements") or []
            for p in engagements:
                brief = p.get("briefUrl") or ""
                if not brief:
                    continue
                url = f"https://bugcrowd.com{brief}"
                summary = (p.get("rewardSummary") or {}).get("summary") or ""
                out[url] = _prog(
                    p.get("name"), url,
                    "vdp" if "points" in summary.lower() and "$" not in summary else "rdp",
                    summary, "", p.get("accessStatus") or "",
                    brief_path=brief)
            total = int((data.get("paginationMeta") or {}).get("totalCount") or 0)
            if not engagements or page * 24 >= total:
                if total and len(out) != total:
                    raise RuntimeError(
                        f"bugcrowd directory incomplete: {len(out)}/{total}")
                return out
            page += 1

    def _dir_intigriti(self):
        data = self._get_json("https://app.intigriti.com/api/core/public/programs")
        statuses = {3: "open", 4: "suspended", 5: "closing", 6: "closed"}
        out = {}
        for p in data:
            company, handle = p.get("companyHandle"), p.get("handle")
            if not company or not handle:
                continue
            url = (f"https://www.intigriti.com/programs/{quote(company)}/"
                   f"{quote(handle)}/detail")
            min_b, max_b = p.get("minBounty") or {}, p.get("maxBounty") or {}
            reward = ""
            if max_b.get("value"):
                reward = (f"{min_b.get('value', '')} {min_b.get('currency', '')} – "
                          f"{max_b['value']} {max_b.get('currency', '')}").strip()
            out[url] = _prog(
                p.get("name"), url, "rdp" if max_b.get("value") else "vdp",
                reward, p.get("lastUpdatedAt") or "",
                statuses.get(p.get("status"), str(p.get("status") or "")),
                company=company, handle=handle,
                confidentiality=p.get("confidentialityLevel"))
        return out

    def _h1_graphql(self, query, variables):
        if not self._h1_csrf:
            resp = self.session.get("https://hackerone.com/directory/programs",
                                    timeout=30)
            resp.raise_for_status()
            match = re.search(r'name="csrf-token" content="([^"]+)"', resp.text)
            if not match:
                raise RuntimeError("hackerone csrf token not found")
            self._h1_csrf = match.group(1)
        last = None
        for attempt in range(4):
            try:
                resp = self.session.post(
                    "https://hackerone.com/graphql",
                    json={"query": query, "variables": variables},
                    headers={"X-Csrf-Token": self._h1_csrf,
                             "Accept": "application/json",
                             "Referer": "https://hackerone.com/directory/programs"},
                    timeout=30)
                if resp.status_code == 200 and resp.text.strip().startswith("{"):
                    data = resp.json()
                    if data.get("errors"):
                        raise RuntimeError(f"hackerone graphql: {data['errors']}"[:300])
                    return data
                last = RuntimeError(f"hackerone graphql HTTP {resp.status_code}")
                if resp.status_code in (401, 403):
                    self._h1_csrf = None  # stale token: re-init next try
            except Exception as exc:
                last = exc
            time.sleep(1 + attempt)
        raise last

    _H1_DIR = """
    query($after: String) {
      teams(first: 100, after: $after,
            secure_order_by: {started_accepting_at: {_direction: DESC}},
            where: {_and: [
              {_or: [{submission_state: {_eq: open}},
                     {submission_state: {_eq: paused}}]},
              {_not: {external_program: {}}},
              {_and: [{state: {_neq: sandboxed}},
                      {state: {_neq: soft_launched}}]}
            ]}) {
        pageInfo { endCursor hasNextPage }
        nodes { handle name offers_bounties submission_state }
      }
    }"""

    def _dir_hackerone(self):
        out, after = {}, None
        while True:
            data = self._h1_graphql(self._H1_DIR, {"after": after})
            teams = data["data"]["teams"]
            for node in teams.get("nodes") or []:
                handle = node.get("handle")
                if not handle:
                    continue
                url = f"https://hackerone.com/{handle}?type=team"
                out[url] = _prog(
                    node.get("name") or handle, url,
                    "rdp" if node.get("offers_bounties") else "vdp",
                    "", "", node.get("submission_state") or "", handle=handle)
            if not teams["pageInfo"]["hasNextPage"]:
                return out
            after = teams["pageInfo"]["endCursor"]

    # ---------------------------------------------------------------- scope
    def scope(self, platform: str, prog: dict):
        """(in_scope, out_scope, updated_at) for one program."""
        return getattr(self, f"_scope_{platform}")(prog)

    def _scope_yeswehack(self, prog):
        data = self._get_json(
            f"https://api.yeswehack.com/programs/{quote(prog['slug'])}")
        return (_clean([s.get("scope") for s in data.get("scopes") or []]),
                _clean(data.get("out_of_scope") or []),
                data.get("last_update_at") or "")

    def _scope_bugcrowd(self, prog):
        resp = self.session.get(prog["url"], timeout=30)
        resp.raise_for_status()
        match = re.search(r'data-api-endpoints="([^"]+)"', resp.text)
        if not match:
            raise RuntimeError("bugcrowd brief endpoints not found")
        endpoints = json.loads(html_mod.unescape(match.group(1)))
        doc = (endpoints.get("engagementBriefApi") or {}).get("getBriefVersionDocument")
        if not doc:
            raise RuntimeError("bugcrowd brief document not found")
        brief = self._get_json(f"https://bugcrowd.com{doc}.json")
        groups = (brief.get("data") or {}).get("scope") or []
        in_scope, out_scope = [], []
        for group in groups:
            targets = [t.get("uri") or t.get("name") or t.get("ipAddress")
                       for t in group.get("targets") or []]
            (in_scope if group.get("inScope") else out_scope).extend(targets)
        return _clean(in_scope), _clean(out_scope), brief.get("publishedAt") or ""

    def _scope_intigriti(self, prog):
        if prog.get("confidentiality") != 4:
            # Registered-only programs hide scope from the public API;
            # updated_at from the directory still tracks their changes.
            return [], [], prog.get("updated_at") or ""
        data = self._get_json(
            "https://app.intigriti.com/api/core/public/programs/"
            f"{quote(prog['company'])}/{quote(prog['handle'])}")
        collections = data.get("assetsCollection") or []
        if not collections:
            return [], [], prog.get("updated_at") or ""
        latest = max(collections, key=lambda c: c.get("createdAt") or "")
        assets = ((latest.get("content") or {}).get("assetsAndGroups")) or []
        flat = []
        for item in assets:
            flat.extend(item.get("assets") or [item])
        in_scope = [a.get("name") for a in flat if a.get("bountyTierId") != 5]
        out_scope = [a.get("name") for a in flat if a.get("bountyTierId") == 5]
        return _clean(in_scope), _clean(out_scope), prog.get("updated_at") or ""

    _H1_SCOPE = """
    query($handle: String!, $after: String) {
      team(handle: $handle) {
        structured_scopes(first: 100, after: $after, archived: false) {
          pageInfo { endCursor hasNextPage }
          nodes { asset_identifier eligible_for_submission updated_at }
        }
      }
    }"""

    def _scope_hackerone(self, prog):
        in_scope, out_scope, after, latest = [], [], None, ""
        while True:
            data = self._h1_graphql(self._H1_SCOPE,
                                    {"handle": prog["handle"], "after": after})
            scopes = data["data"]["team"]["structured_scopes"]
            for node in scopes.get("nodes") or []:
                target = in_scope if node.get("eligible_for_submission") else out_scope
                target.append(node.get("asset_identifier"))
                latest = max(latest, node.get("updated_at") or "")
            if not scopes["pageInfo"]["hasNextPage"]:
                return _clean(in_scope), _clean(out_scope), latest
            after = scopes["pageInfo"]["endCursor"]

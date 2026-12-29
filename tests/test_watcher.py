import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import watcher as w

CFG = {"monitor": {"rdp": True, "vdp": True, "specific_programs": [],
                   "excluded_programs": []},
       "notifications": {}}


def prog(name="Acme", url="https://hackerone.com/acme?type=team", **kw):
    base = {"name": name, "url": url, "type": "rdp", "reward": "",
            "in_scope": ["*.acme.com"], "out_scope": []}
    base.update(kw)
    return base


def test_parsers():
    h1 = w.parse_hackerone([{"attributes": {"name": "Acme", "handle": "acme",
                                            "offers_bounties": True},
                             "relationships": {"structured_scopes": {"data": [
                                 {"attributes": {"asset_identifier": "*.acme.com",
                                                 "eligible_for_submission": True}},
                                 {"attributes": {"asset_identifier": "old.acme.com",
                                                 "eligible_for_submission": False}}]}}}])
    p = list(h1.values())[0]
    assert p["type"] == "rdp" and p["in_scope"] == ["*.acme.com"]
    assert p["out_scope"] == ["old.acme.com"]

    bc = w.parse_bugcrowd([{"name": "Beta", "briefUrl": "/beta",
                            "rewardSummary": {"minReward": 100, "maxReward": 500},
                            "target_groups": [{"in_scope": True,
                                               "targets": [{"name": "beta.com"}]}]}])
    assert list(bc.values())[0]["reward"] == "100 - 500"

    ig = w.parse_intigriti([{"name": "Gamma", "webLinks": {"detail": "programs/g/g"},
                             "domains": [{"endpoint": "gamma.com"}],
                             "minBounty": {"value": 50, "currency": "EUR"},
                             "maxBounty": {"value": 1000, "currency": "EUR"}}])
    assert list(ig.values())[0]["type"] == "rdp"

    yw = w.parse_yeswehack([{"title": "Delta", "slug": "delta", "bounty": False,
                             "scopes": [{"scope": "delta.com"}]}])
    assert list(yw.values())[0]["type"] == "vdp"


def test_baseline_is_silent():
    assert w.diff_platform("hackerone", {}, {prog()["url"]: prog()}, CFG) == []


def test_diff_events():
    old = {prog()["url"]: prog(), "https://x/old": prog("Old", "https://x/old")}
    new = {prog()["url"]: prog(in_scope=["*.acme.com", "api.acme.com"],
                                reward="100 - 900"),
           "https://x/new": prog("New", "https://x/new")}
    kinds = {e["kind"] for e in w.diff_platform("hackerone", old, new, CFG)}
    assert kinds == {"scope_added", "reward_changed", "new_program", "removed_program"}


def test_excluded_and_type_filter():
    cfg = {"monitor": {"rdp": False, "vdp": True, "specific_programs": [],
                       "excluded_programs": []}, "notifications": {}}
    old = {prog()["url"]: prog()}
    new = {prog()["url"]: prog(in_scope=["*.acme.com", "api.acme.com"])}
    assert w.diff_platform("hackerone", old, new, cfg) == []


def test_format_escapes_html():
    event = {"kind": "new_program", "platform": "hackerone",
             "program": prog(name="<script>x</script>"), "detail": []}
    text = w.format_event(event)
    assert "<script>" not in text and "&lt;script&gt;" in text


class FakeTelegram(w.Telegram):
    def __init__(self, updates):
        super().__init__("token", session=None, dry_run=True)
        self._updates = updates

    def get_updates(self, offset, timeout=0):
        return [u for u in self._updates if u["update_id"] >= offset]


def make_watcher(tmp_path, updates):
    state = w.State(tmp_path / "state.json")
    tg = FakeTelegram(updates)
    return w.Watcher({"platforms": []}, state, tg, owner_id="111",
                     channel_id="-100999", discord_webhook="",
                     session=None, dry_run=True), tg


def msg(uid, sender, text, chat_type="private"):
    return {"update_id": uid, "message": {"from": {"id": sender},
                                          "chat": {"id": sender, "type": chat_type},
                                          "text": text}}


def test_only_owner_gets_replies(tmp_path):
    watcher, tg = make_watcher(tmp_path, [
        msg(1, 222, "/start"),          # stranger: silence
        msg(2, 111, "/start"),          # owner
        msg(3, 111, "/status", chat_type="channel"),  # not private: silence
        msg(4, 333, "/check"),          # stranger cannot trigger
    ])
    assert watcher.handle_updates() is False
    assert len(tg.sent) == 1 and tg.sent[0][0] == "111"
    assert watcher.state.data["update_offset"] == 5


def test_owner_check_command(tmp_path):
    watcher, tg = make_watcher(tmp_path, [msg(1, 111, "/check")])
    assert watcher.handle_updates() is True


def test_sanity_guard_keeps_state(tmp_path, monkeypatch):
    state = w.State(tmp_path / "state.json")
    state.data["platforms"]["hackerone"] = {
        f"https://hackerone.com/p{i}?type=team": prog(f"P{i}", f"https://hackerone.com/p{i}?type=team")
        for i in range(100)}
    cfg = {"platforms": [{"name": "hackerone", "source": "feed", "url": "https://example.invalid/x.json",
                          **CFG}]}
    watcher = w.Watcher(cfg, state, None, "111", "", "", session=None, dry_run=True)

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return [{"attributes": {"name": "Only", "handle": "only",
                                    "offers_bounties": True},
                     "relationships": {"structured_scopes": {"data": []}}}]

    class Session:
        def get(self, url, timeout=0):
            return Resp()

    watcher.session = Session()
    stats = watcher.check_once()
    assert "suspicious drop" in stats["errors"]["hackerone"]
    assert len(state.data["platforms"]["hackerone"]) == 100
    assert stats["events"] == 0


def test_health_endpoint():
    server = w.start_health_server(0)
    try:
        port = server.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
            data = json.loads(resp.read())
        assert data["status"] in ("starting", "ok", "degraded")
        assert "checks_total" in data
    finally:
        server.shutdown()


def test_parsers_arkadiyt_schema():
    h1 = w.parse_hackerone([{"handle": "acme", "name": "Acme",
                             "offers_bounties": True,
                             "targets": {"in_scope": [{"asset_identifier": "*.acme.com"}],
                                         "out_of_scope": [{"asset_identifier": "old.acme.com"}]}}])
    p = list(h1.values())[0]
    assert p["in_scope"] == ["*.acme.com"] and p["out_scope"] == ["old.acme.com"]
    bc = w.parse_bugcrowd([{"name": "Beta", "url": "https://bugcrowd.com/engagements/beta",
                            "max_payout": 500,
                            "targets": {"in_scope": [{"target": "beta.com"}],
                                        "out_of_scope": []}}])
    assert list(bc.values())[0]["reward"] == "up to 500"
    ig = w.parse_intigriti([{"name": "Gamma", "url": "https://www.intigriti.com/programs/g/g/detail",
                             "min_bounty": {"value": 50, "currency": "EUR"},
                             "max_bounty": {"value": 1000, "currency": "EUR"},
                             "targets": {"in_scope": [{"endpoint": "gamma.com"}],
                                         "out_of_scope": [{"endpoint": "old.gamma.com"}]}}])
    assert list(ig.values())[0]["out_scope"] == ["old.gamma.com"]
    yw = w.parse_yeswehack([{"id": "delta", "name": "Delta", "min_bounty": 50,
                             "max_bounty": 5000,
                             "targets": {"in_scope": [{"target": "delta.com"}],
                                         "out_of_scope": []}}])
    assert list(yw.values())[0]["type"] == "rdp"


def test_diff_program_changed_and_scope_seed():
    cfg = {"monitor": {"rdp": True, "vdp": True},
           "notifications": {"program_changed": True, "new_scope": True}}
    old = {"https://x/1": {"name": "A", "url": "https://x/1", "type": "rdp",
                           "reward": "", "in_scope": [], "out_scope": [],
                           "updated_at": "2026-12-01T00:00:00Z",
                           "scope_known": False}}
    new = {"https://x/1": dict(old["https://x/1"], in_scope=["a.com"],
                               scope_known=True,
                               updated_at="2026-12-02T00:00:00Z")}
    events = w.diff_platform("yeswehack", old, new, cfg)
    # scope seed is silent; the updated_at bump still reports
    assert [e["kind"] for e in events] == ["program_changed"]


def test_format_event_has_icon_and_cairo_date():
    event = {"kind": "scope_added", "platform": "yeswehack",
             "detail": ["new.example.com"], "at": "2026-12-28T16:00:00+00:00",
             "program": {"name": "Acme", "url": "https://yeswehack.com/programs/acme",
                         "type": "rdp", "reward": "50 – 5000",
                         "in_scope": [], "out_scope": [],
                         "updated_at": "2026-12-28T16:00:00+00:00"}}
    text = w.format_event(event)
    assert text.startswith("🟠 YesWeHack")
    assert "2026-12-28 18:00 Cairo" in text
    assert "new.example.com" in text


def test_grouped_message_and_button():
    prog = {"name": "Acme", "url": "https://hackerone.com/acme?type=team",
            "type": "rdp", "reward": "", "in_scope": ["a.com"],
            "out_scope": [], "updated_at": ""}
    events = [
        {"kind": "scope_added", "platform": "hackerone", "program": prog,
         "detail": ["new.acme.com"]},
        {"kind": "out_scope_added", "platform": "hackerone", "program": prog,
         "detail": ["old.acme.com"]},
    ]
    text = w.format_program_events(events)
    assert text.count("Acme") == 1
    assert "new.acme.com" in text and "old.acme.com" in text

    calls = []

    class FakeTelegram(w.Telegram):
        def _call(self, method, payload, timeout=30):
            calls.append((method, payload))
            return {"ok": True}

    tg = FakeTelegram(token="x", session=None)
    tg.send("-100", text, button_url=prog["url"])
    assert len(calls) == 1
    button = calls[0][1]["reply_markup"]["inline_keyboard"][0][0]
    assert button == {"text": "🔗 Open program page", "url": prog["url"]}


def test_redacted_scope_collapses():
    lines = w._detail_lines(["a.com", "█████", "███████"], 20)
    assert lines[0].count("a.com") == 1
    assert "2 عنصر سكوب مخفي" in lines[1]
    assert "█" not in "".join(lines)


def test_removal_needs_two_consecutive_misses(tmp_path):
    cfg = {"platforms": [{"name": "bugcrowd", **CFG}]}
    state = w.State(tmp_path / "state.json")
    prog_a = {"name": "A", "url": "https://bugcrowd.com/engagements/a",
              "type": "rdp", "reward": "", "in_scope": [], "out_scope": [],
              "scope_known": True, "scope_checked_at": "x"}
    state.data["platforms"]["bugcrowd"] = {prog_a["url"]: dict(prog_a)}
    watcher = w.Watcher(cfg, state, None, "111", "", "", session=None,
                        dry_run=True)

    class FakeDirect:
        def directory(self, name):
            return {}

        def scope(self, name, prog):
            return [], [], ""

    watcher.direct = FakeDirect()
    stats = watcher.check_once()
    assert stats["events"] == 0  # first miss: flap guard holds it
    stats = watcher.check_once()
    assert stats["events"] == 1  # second miss: really removed


def test_scope_drop_guard_keeps_previous(tmp_path):
    cfg = {"platforms": [{"name": "hackerone", **CFG}]}
    state = w.State(tmp_path / "state.json")
    prog_a = {"name": "A", "url": "https://hackerone.com/a?type=team",
              "type": "rdp", "reward": "",
              "in_scope": [f"s{i}.a.com" for i in range(10)],
              "out_scope": [], "scope_known": True, "scope_checked_at": ""}
    state.data["platforms"]["hackerone"] = {prog_a["url"]: dict(prog_a)}
    watcher = w.Watcher(cfg, state, None, "111", "", "", session=None,
                        dry_run=True)

    class FakeDirect:
        def directory(self, name):
            return {prog_a["url"]: dict(prog_a, in_scope=[], out_scope=[],
                                        scope_known=False)}

        def scope(self, name, prog):
            return [], [], ""  # broken fetch: empty scope

    watcher.direct = FakeDirect()
    stats = watcher.check_once()
    assert stats["events"] == 0
    kept = state.data["platforms"]["hackerone"][prog_a["url"]]
    assert len(kept["in_scope"]) == 10


def test_permanent_scope_failure_goes_to_back_of_rotation(tmp_path):
    # A program whose scope endpoint always fails must not eat a batch
    # slot every check: after one failed attempt, the next check's
    # single slot goes to the other program.
    cfg = {"platforms": [{"name": "intigriti", "scope_batch": 1, **CFG}]}
    state = w.State(tmp_path / "state.json")
    base = {"type": "rdp", "reward": "", "in_scope": [], "out_scope": [],
            "scope_known": False, "scope_checked_at": ""}
    prog_a = dict(base, name="A", url="https://www.intigriti.com/a")
    prog_b = dict(base, name="B", url="https://www.intigriti.com/b",
                  scope_checked_at="2026-01-01T00:00:00+00:00")
    state.data["platforms"]["intigriti"] = {
        prog_a["url"]: dict(prog_a), prog_b["url"]: dict(prog_b)}
    watcher = w.Watcher(cfg, state, None, "111", "", "", session=None,
                        dry_run=True)
    tried = []

    class FakeDirect:
        def directory(self, name):
            return {prog_a["url"]: dict(prog_a),
                    prog_b["url"]: dict(prog_b)}

        def scope(self, name, prog):
            tried.append(prog["name"])
            if prog["name"] == "A":
                raise RuntimeError("403 Forbidden")
            return ["b.com"], [], ""

    watcher.direct = FakeDirect()
    watcher.check_once()
    assert tried == ["A"]  # never-checked first, fails
    watcher.check_once()
    assert tried == ["A", "B"]  # A stamped, B gets the slot
    kept = state.data["platforms"]["intigriti"][prog_a["url"]]
    assert kept["scope_attempted_at"]  # attempt recorded, scope untouched
    assert kept["in_scope"] == []

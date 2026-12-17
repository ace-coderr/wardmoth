"""Which updates are challenged, the look at first releases after a stop, and the guards on both."""
import asyncio
import random
import time
from types import SimpleNamespace

import httpx

from feeds import registry, selection
from groundtruth.labeler import SECURITY_HOLDING
from subnet import traffic
from subnet.protocol.ledger import Ledger
from subnet.protocol.models import Release
from subnet.validator import gating, main
from subnet.validator.main import Validator
from subnet.validator.store import Store


def days(n: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(1_790_000_000 + n * 86400))


def package(name: str, versions: int, first_day: float = 0, last_day: float = 1, extra: dict = None) -> dict:
    """A registry document with ``versions`` versions spread from ``first_day`` to ``last_day``."""
    at = lambda i: days(first_day + (last_day - first_day) * i / max(1, versions - 1))
    d = {"name": name, "time": {f"1.0.{i}": at(i) for i in range(versions)},
         "versions": {f"1.0.{i}": {"dist": {"tarball": f"https://registry.npmjs.org/{name}/-/{name}-1.0.{i}.tgz", "integrity": "sha512-x"}}
                      for i in range(versions)},
         "dist-tags": {"latest": f"1.0.{versions - 1}"}}
    return d | (extra or {})


def release(name="x", versions=3, born=0.0, at=1.0, first=False, version="1.0.2") -> Release:
    return Release(ecosystem="npm", name=name, version=version, published_at=days(at), tarball_url=f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
                   metadata={"first_publish_of_name": first, "version_count": versions, "created": days(born)})


def test_a_young_unscoped_package_with_a_short_history_qualifies_and_nothing_else_does():
    assert selection.qualifies(release(versions=4, born=0, at=3))
    assert selection.qualifies(release(versions=selection.MAX_PRIOR_VERSIONS + 1, born=0, at=6.9))
    assert not selection.qualifies(release(versions=selection.MAX_PRIOR_VERSIONS + 2, born=0, at=1))       # too many before it
    assert not selection.qualifies(release(versions=3, born=0, at=7.1))                                    # not young
    assert not selection.qualifies(release("@scope/x", versions=3, born=0, at=1))                          # scoped
    assert not selection.qualifies(release(versions=1, born=1, at=1, first=True))                          # a first release is always taken, not by this rule
    assert not selection.qualifies(Release(ecosystem="npm", name="x", version="1", published_at=days(1), tarball_url="https://x/y.tgz", metadata={}))


def test_a_feed_row_may_qualify_only_when_unscoped_and_a_few_revisions_past_new():
    assert selection.row_may_qualify("left-pad", 4, 3) and selection.row_may_qualify("left-pad", selection.MAX_REVISION, 3)
    assert not selection.row_may_qualify("left-pad", 3, 3) and not selection.row_may_qualify("left-pad", selection.MAX_REVISION + 1, 3)
    assert not selection.row_may_qualify("@scope/left-pad", 5, 3)


def test_the_rule_reads_nothing_that_could_carry_a_label():
    import ast
    import inspect
    imported = set()
    for n in ast.walk(ast.parse(inspect.getsource(selection))):
        if isinstance(n, ast.Import):
            imported |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            imported.add(n.module)
    assert imported <= {"__future__", "random", "datetime", "typing", "subnet.protocol.models"}
    assert not [n for n in vars(selection) if any(w in n.lower() for w in ("osv", "advis", "labeler", "answer", "score"))]


def test_removed_means_not_served_replaced_or_unpublished():
    d = package("p", 3)
    assert not selection.removed(d, "1.0.2")
    assert selection.removed(d, "9.9.9")
    assert selection.removed(package("p", 3) | {"versions": {**d["versions"], SECURITY_HOLDING: {}}}, "1.0.2")
    assert selection.removed(d | {"dist-tags": {"latest": SECURITY_HOLDING}}, "1.0.2")
    assert selection.removed(d | {"time": {**d["time"], "unpublished": {"time": days(2)}}}, "1.0.2")
    assert selection.HOLDING == SECURITY_HOLDING
    assert selection.removal(d, "1.0.2") is None
    assert selection.removal(d, "9.9.9") == "removed"
    assert selection.removal(d | {"dist-tags": {"latest": SECURITY_HOLDING}}, "1.0.2") == "holding"
    assert selection.removal(d | {"time": {**d["time"], "unpublished": {"time": days(2)}}}, "1.0.2") == "unpublished"


def changes(rows):
    return httpx.Response(200, json={"results": [{"id": n, "seq": i + 1, "changes": [{"rev": f"{rev}-a"}]} for i, (n, rev) in enumerate(rows)],
                                     "last_seq": len(rows)})


def feed_for(rows, docs, fetched, **kw):
    def handler(request):
        if request.url.host == "replicate.npmjs.com":
            return changes(rows)
        name = request.url.path.lstrip("/").replace("%2F", "/")
        fetched.append(name)
        return httpx.Response(200, json=docs[name]) if name in docs else httpx.Response(404)
    return registry.NpmFeed(since=0, client=httpx.Client(transport=httpx.MockTransport(handler)), **kw)


def test_young_unscoped_updates_are_taken_and_old_ones_only_by_the_blind_sample():
    fetched = []
    rows = [("young", 5), ("old", 6), ("@scope/young", 5), ("far-past-new", 30), ("blind", 40)]
    docs = {"young": package("young", 4, 0, 1), "old": package("old", 4, -60, 1), "far-past-new": package("far-past-new", 40, -60, 1),
            "blind": package("blind", 40, -60, 1)}
    feed = feed_for(rows, docs, fetched, pick=lambda n: n == "blind", candidate=lambda n: True)
    got = sorted(r.name for r in feed.poll())
    assert got == ["blind", "young"]
    assert sorted(fetched) == ["blind", "old", "young"]          # the old one's document was fetched to find out, and not used; the scoped one never
    assert feed.sampled == {"young", "blind"}


def test_no_candidate_document_is_fetched_when_the_day_is_out_of_budget():
    fetched = []
    docs = {"young": package("young", 4, 0, 1)}
    feed = feed_for([("young", 5)], docs, fetched, pick=lambda n: False, candidate=lambda n: False)
    assert list(feed.poll()) == [] and fetched == []


def test_a_package_the_registry_has_taken_down_is_not_looked_at():
    fetched = []
    taken = package("gone", 3, 0, 1)
    taken["versions"][SECURITY_HOLDING] = {"dist": {"tarball": "https://registry.npmjs.org/gone/-/gone-0.0.1-security.tgz"}}
    feed = feed_for([("gone", 5)], {"gone": taken}, fetched, pick=lambda n: False, candidate=lambda n: True)
    assert list(feed.poll()) == []
    feed = feed_for([("fine", 5)], {"fine": package("fine", 3, 0, 1)}, [], pick=lambda n: False, candidate=lambda n: True)
    assert [r.name for r in feed.poll()] == ["fine"]


def test_the_first_release_of_a_package_is_found_after_a_stop_unless_gone_or_too_old():
    docs = {"new": package("new", 2, 1.0, 1.5), "later-updated": package("later-updated", 5, 1.0, 1.9),
            "old": package("old", 2, -3.0, -2.0), "gone": package("gone", 1, 1.0, 1.0) | {"dist-tags": {"latest": SECURITY_HOLDING}}}
    feed = feed_for([], docs, [])
    not_before = 1_790_000_000 + 0.5 * 86400
    assert feed.first_release("new", not_before).version == "1.0.0"
    got = feed.first_release("later-updated", not_before)
    assert got.version == "1.0.0" and got.metadata["first_publish_of_name"] is True
    assert feed.first_release("old", not_before) is None          # published before the window
    assert feed.first_release("gone", not_before) is None         # taken down
    assert feed.first_release("missing", not_before) is None
    traffic.METER.drain_events()
    unpublished = package("away", 1, 1.0, 1.0)
    unpublished["time"]["unpublished"] = {"time": days(2)}
    gone = package("replaced", 1, 1.0, 1.0)
    gone["versions"][SECURITY_HOLDING] = {}
    feed = feed_for([], {"away": unpublished, "replaced": gone, "old": docs["old"]}, [])
    for name in ("away", "replaced", "old", "never-existed"):
        assert feed.first_release(name, not_before) is None
    seen = traffic.METER.drain_events()
    assert {k: v for k, v in seen.items() if k.startswith("catch_up_skipped")} == {
        "catch_up_skipped_unpublished": 1, "catch_up_skipped_holding": 1, "catch_up_skipped_before_window": 1,
        "catch_up_skipped_not_served": 1}


def test_a_page_of_the_feed_gives_the_packages_at_their_first_revisions():
    feed = feed_for([("new-a", 1), ("old", 9), ("new-b", 2), ("_design/x", 1)], {}, [])
    assert feed.scan_first_revisions(0) == (["new-a", "new-b"], 4, 4)


def validator(tmp_path, advisories=(), maturity=10.0**10, stages=(0.0,)) -> Validator:
    v = object.__new__(Validator)
    v.store, v.ledger = Store(tmp_path / "validator.sqlite"), Ledger(tmp_path / "ledger.sqlite")
    v.rng, v.npm = SimpleNamespace(random=lambda: 0.0), SimpleNamespace(client=None, sampled=set())
    v.pypi = SimpleNamespace(sampled=set())
    v.traffic = SimpleNamespace(state=lambda: "ok", pace_allows=lambda *a, **k: True)
    v.advisories = SimpleNamespace(lookup=lambda eco, name, version: [1] if (name, version) in set(advisories) else [])
    v.cfg = SimpleNamespace(update_sample=1.0, max_per_min=1000, stages_s=stages, maturity_s=maturity, max_update_unpacked=3_000_000,
                            catch_up_hours=24, ecosystems=("npm",), seed_osv_hours=1, netuid=1, window_s=60)
    v.bucket, v.bucket_at = 1000.0, main.time.monotonic()
    v.busy, v.hotkey = {}, "5" + "x" * 47
    v.miners = lambda: []
    return v


def test_a_release_whose_advisory_is_already_known_is_not_challenged(tmp_path, monkeypatch):
    v = validator(tmp_path, advisories=[("named", "1.0.2")])
    monkeypatch.setattr(main.inert, "check", lambda rel, client: False)
    traffic.METER.drain_events()
    assert v.admit(release("named", first=True)) is False
    assert traffic.METER.drain_events() == {"releases_skipped_advisory_known": 1}
    assert v.admit(release("named", first=True), catch_up=True) is False
    assert traffic.METER.drain_events() == {"catch_up_skipped_advisory_known": 1}
    assert v.admit(release("other", first=True), catch_up=True) is True
    assert v.admit(release("other", first=True), catch_up=True) is False
    assert traffic.METER.drain_events() == {"catch_up_skipped_already_challenged": 1}
    assert v.admit(release("fine", first=True)) is True
    assert v.admit(release("named", first=True), forced=True) is True       # someone asked for it by name


def test_a_late_find_is_looked_at_once_now_and_is_not_in_a_provisional_round(tmp_path, monkeypatch):
    v = validator(tmp_path, maturity=3600.0, stages=(0.0, 1800.0, 7200.0))
    monkeypatch.setattr(main.inert, "check", lambda rel, client: False)
    old = release("late", first=True, born=-3, at=-3)                       # published far longer ago than the provisional window
    assert v.admit(old) is True and v.store.rows("SELECT * FROM schedule") == []   # a normal release this old is never asked
    assert v.admit(release("late2", first=True, born=-3, at=-3), catch_up=True) is True
    assert [(r["item_key"], r["stage"]) for r in v.store.rows("SELECT item_key, stage FROM schedule")] == [("npm:late2@1.0.2", 0)]
    assert v.store.one("SELECT source FROM items WHERE key='npm:late2@1.0.2'")["source"] == "catchup"
    assert v.admit(release("upd", versions=3, born=-3, at=-3), catch_up=True) is False   # only first releases are found this way


def test_a_late_find_marked_benign_at_twelve_hours_is_still_asked_but_one_named_malicious_is_not(tmp_path, monkeypatch):
    v = validator(tmp_path)
    monkeypatch.setattr(main.inert, "check", lambda rel, client: False)
    for name in ("a", "b", "c"):
        v.admit(release(name, first=True), catch_up=True)
    v.store.x("UPDATE items SET label=0 WHERE name='a'")
    v.store.x("UPDATE items SET label=1 WHERE name='b'")
    v.advisories = SimpleNamespace(lookup=lambda eco, name, version: [1] if name == "c" else [])
    for name in ("a", "b", "c"):
        asyncio.run(v.issue(f"npm:{name}@1.0.2", 0))
    asked = {r["item_key"] for r in v.store.rows("SELECT item_key FROM challenges")}
    assert asked == {"npm:a@1.0.2"}


def test_the_label_pass_leaves_a_late_find_alone_until_it_has_been_asked(tmp_path, monkeypatch):
    v = validator(tmp_path)
    v.cfg.final_s = 7 * 86400
    monkeypatch.setattr(main, "osv_sync", lambda *a, **k: None)
    v.labeler = SimpleNamespace(label=lambda **k: SimpleNamespace(label=0, label_ns=1, sources=[]))
    v.final_labeler = None
    monkeypatch.setattr(main.settlement, "update_waiting_labels", lambda *a, **k: 0)
    monkeypatch.setattr(main.inert, "check", lambda rel, client: False)
    v.admit(release("waiting", first=True), catch_up=True)
    assert v.label_pass() == 0 and v.store.one("SELECT label FROM items")["label"] is None
    v.store.x("UPDATE schedule SET done=1")
    assert v.label_pass() == 1


def test_the_gate_window_includes_the_ones_found_late(tmp_path):
    store = Store(tmp_path / "validator.sqlite")
    published = int((time.time() - 3 * 86400) * 1e9)
    for key, source in (("npm:a@1", "feed"), ("npm:b@1", "catchup"), ("npm:c@1", "synthetic")):
        rel = release(key[4])
        store.x("INSERT INTO items(key, ecosystem, name, version, published_ns, first_seen_ns, release, first_publish, source) VALUES (?,?,?,?,?,?,?,?,?)",
                (key, "npm", key[4], "1", published, published, rel.model_dump_json(), 1, source))
        store.x("INSERT INTO challenges VALUES (?,?,?,?,?,?,?,?)", (key + "c", key, 0, published + 1, published + 2, 1, 1, 1))
    from subnet.scoring.engine import Params
    got = gating.window(store, Params(), time.time_ns(), 12 * 3600)
    assert sorted(got) == ["npm:a@1", "npm:b@1"]


def test_a_catch_up_reads_the_skipped_changes_and_challenges_what_is_left(tmp_path, monkeypatch):
    v = validator(tmp_path)
    monkeypatch.setattr(main, "osv_sync", lambda *a, **k: None)
    monkeypatch.setattr(main.inert, "check", lambda rel, client: False)
    pages = {0: (["new-1", "named", "gone"], 2, 3), 2: (["new-2"], 4, 2), 4: ([], 4, 0)}
    fresh = {n: release(n, first=True) for n in ("new-1", "named", "new-2")}
    v.npm = SimpleNamespace(client=None, sampled=set(), scan_first_revisions=lambda since: pages[since],
                            first_release=lambda name, not_before: fresh.get(name))
    v.advisories = SimpleNamespace(lookup=lambda eco, name, version: [1] if name == "named" else [])
    v.start_catch_up(0, 4)
    assert v.store.get("catch_up")["seq"] == 0
    assert v.catch_up_pass() == 2
    assert v.store.get("catch_up") is None
    got = {r["key"]: r["source"] for r in v.store.rows("SELECT key, source FROM items")}
    assert got == {"npm:new-1@1.0.2": "catchup", "npm:new-2@1.0.2": "catchup"}       # one named by an advisory, one taken down: neither


def test_a_catch_up_does_not_start_when_it_is_off_and_never_reaches_further_back_than_a_day_of_changes(tmp_path):
    v = validator(tmp_path)
    v.cfg.catch_up_hours = 0
    v.start_catch_up(0, 10_000)
    assert v.store.get("catch_up") is None
    v.cfg.catch_up_hours = 24
    v.start_catch_up(0, 500_000)
    assert v.store.get("catch_up")["seq"] == 500_000 - selection.CATCH_UP_SEQ


def test_the_blind_sample_is_one_share_of_updates_when_the_selection_is_on(tmp_path):
    v = validator(tmp_path)
    v.cfg.update_selection, v.cfg.blind_sample = "young", 0.01
    v.rng = random.Random(1)
    v.traffic = SimpleNamespace(state=lambda: "ok", pace_allows=lambda *a, **k: True)
    hits = sum(v.pick_update(f"p{i}") for i in range(20_000))
    assert 120 < hits < 280
    v.cfg.update_selection = "random"
    assert sum(v.pick_update(f"p{i}") for i in range(2000)) == 2000        # update_sample is 1.0 in this stub


def test_the_synthetic_generator_gives_way_to_the_budget_before_real_releases(tmp_path):
    t = traffic.Traffic(tmp_path, 1_000_000)
    day_start = (time.time() // 86400) * 86400
    noon = day_start + 43200
    t.today = {"npm_documents": [int(1_000_000 * (0.1 + 0.9 * 0.5) * 0.9), 0, 0]}        # 90% of the pace line used at noon
    t.day = traffic._day(noon)
    assert t.pace_allows(noon) and not t.pace_allows(noon, share=main.SYNTHETIC_PACE)
    t.today = {"npm_documents": [int(1_000_000 * (0.1 + 0.9 * 0.5) * 0.5), 0, 0]}
    assert t.pace_allows(noon) and t.pace_allows(noon, share=main.SYNTHETIC_PACE)


def test_synthetic_challenges_are_not_made_when_the_day_is_nearly_spent(tmp_path):
    v = validator(tmp_path)
    made = []
    v.synthetic = SimpleNamespace(make=lambda: made.append(1))
    v.miners = lambda: [1]
    v.make_synthetic()
    v.traffic = SimpleNamespace(state=lambda: "saving", pace_allows=lambda *a, **k: True)
    v.make_synthetic()
    v.traffic = SimpleNamespace(state=lambda: "ok", pace_allows=lambda *a, **k: False)
    v.make_synthetic()
    assert made == [1]

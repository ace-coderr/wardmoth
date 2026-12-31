"""Bytes are counted by source, the day's budget holds, and the cheaper fetches ask for less."""
import json
from datetime import datetime, timezone

import httpx

from feeds import registry
from groundtruth import osv
from subnet import traffic
from subnet.synthetic import reservoir


def doc(name, versions):
    return {"name": name, "time": {f"1.0.{i}": f"2026-12-15T10:0{i}:00.000Z" for i in range(versions)},
            "versions": {f"1.0.{i}": {"dist": {"tarball": "https://registry.npmjs.org/x.tgz", "integrity": "sha512-x"}}
                         for i in range(versions)}}


def test_sources_are_told_apart_by_host_and_path():
    assert traffic.classify("replicate.npmjs.com", "/registry/_changes") == "npm_changes"
    assert traffic.classify("registry.npmjs.org", "/left-pad") == "npm_documents"
    assert traffic.classify("registry.npmjs.org", "/left-pad/-/left-pad-1.0.0.tgz") == "npm_tarballs"
    assert traffic.classify("osv-vulnerabilities.storage.googleapis.com", "/npm/modified_id.csv") == "osv"
    assert traffic.classify("pypi.org", "/pypi/x/json") == "pypi"
    assert traffic.classify("example.org", "/") == "other"


def test_the_transport_counts_what_travels(monkeypatch):
    body = b"x" * 1000
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", lambda self, request: httpx.Response(
        200, headers={"content-length": "1000"}, stream=httpx.ByteStream(body), request=request))
    meter = traffic.Meter()
    c = httpx.Client(transport=traffic.Transport(meter=meter))
    assert c.get("https://registry.npmjs.org/pkg").content == body
    rx, tx, n = meter.peek()["npm_documents"]
    assert 1000 < rx < 1200 and 0 < tx < 400 and n == 1          # the body plus the headers, both ways


def test_a_day_has_a_budget_that_saves_then_pauses(tmp_path):
    meter = traffic.Meter()
    t = traffic.Traffic(tmp_path, 1000, meter=meter)
    assert t.state() == "ok"
    meter.add("npm_documents", rx=800)
    meter.add("miners", rx=5000)                  # on this machine: not network data
    assert t.state() == "ok" and t.used_today() == 800
    meter.add("osv", rx=100, tx=10)
    assert t.state() == "saving"
    meter.add("osv", rx=100)
    assert t.state() == "paused"
    t.sample()
    state = json.loads((tmp_path / "traffic_state.json").read_text())
    assert state["status"] == "paused" and state["today"]["osv"] == [200, 10, 0]
    again = traffic.Traffic(tmp_path, 1000, meter=traffic.Meter())      # a restart keeps the day's total
    assert again.used_today() == 1010 and again.state() == "paused"


def test_the_hourly_line_closes_when_the_hour_turns(tmp_path):
    meter = traffic.Meter()
    t = traffic.Traffic(tmp_path, 0, meter=meter)
    t.line_hour, t.day = "2026-12-15T09", "2026-12-15"
    meter.add("osv", rx=500, tx=20, n=2)
    meter.count("docs_sampled", 3)
    t.sample(now=datetime(2026, 12, 15, 10, 26, tzinfo=timezone.utc).timestamp())
    line = json.loads((tmp_path / "traffic.jsonl").read_text().splitlines()[0])
    assert line["at"] == "2026-12-15T09:00:00Z" and line["sources"]["osv"] == {"rx": 500, "tx": 20, "requests": 2}
    assert line["counts"] == {"docs_sampled": 3}
    assert t.line == {} and t.line_hour == "2026-12-15T10"


def test_the_budget_is_spent_evenly_over_the_day(tmp_path):
    meter = traffic.Meter()
    t = traffic.Traffic(tmp_path, 1000, meter=meter)
    meter.add("npm_documents", rx=150)
    assert not t.pace_allows(now=3600)               # 1 am: only a tenth and a bit is allowed so far
    assert t.pace_allows(now=43200)                  # noon: more than half is


def osv_handler(rows, etag='"v1"'):
    text = "".join(f"{ts},{vid}\n" for ts, vid in rows).encode()
    seen = []

    def handler(request):
        seen.append(dict(request.headers))
        if request.headers.get("if-none-match") == etag:
            return httpx.Response(304)
        lo, hi = request.headers["range"].removeprefix("bytes=").split("-")
        part = text[int(lo):int(hi) + 1]
        return httpx.Response(206, content=part, headers={"etag": etag, "content-range": f"bytes {lo}-{int(lo) + len(part) - 1}/{len(text)}"})
    return handler, seen


def test_osv_reads_the_front_of_the_list_and_asks_again_only_if_unchanged_is_false(monkeypatch):
    monkeypatch.setattr(osv, "FIRST_RANGE", 250)
    rows = [(f"2026-12-15T10:{59 - i:02d}:00Z", f"MAL-2026-{1000 - i}") for i in range(40)]
    handler, seen = osv_handler(rows)
    c = httpx.Client(transport=httpx.MockTransport(handler))
    cursor = osv.to_ns(osv.parse_ts("2026-12-15T10:55:00Z"))
    got, etag = osv.modified_rows(c, "npm", cursor, None)
    assert [v for _, v in got] == ["MAL-2026-1000", "MAL-2026-999", "MAL-2026-998", "MAL-2026-997"] and etag == '"v1"'
    assert len(seen) == 1                                             # the first 250 bytes were enough
    far = osv.to_ns(osv.parse_ts("2026-12-15T10:30:00Z"))
    got, _ = osv.modified_rows(c, "npm", far, None)
    assert len(got) == 29 and len(seen) > 2                           # it asked for four times as much, until it reached the cursor
    assert osv.modified_rows(c, "npm", cursor, '"v1"') == (None, '"v1"')   # unchanged: nothing is read


def test_the_npm_feed_fetches_documents_only_for_new_packages_and_the_ones_it_picks():
    fetched = []

    def handler(request):
        if request.url.host == "replicate.npmjs.com":
            rows = [{"id": "brand-new", "seq": 1, "changes": [{"rev": "1-a"}]}, {"id": "old-quiet", "seq": 2, "changes": [{"rev": "40-b"}]},
                    {"id": "old-picked", "seq": 3, "changes": [{"rev": "41-c"}]}, {"id": "odd", "seq": 4}]
            return httpx.Response(200, json={"results": rows, "last_seq": 4})
        name = request.url.path.lstrip("/")
        fetched.append(name)
        return httpx.Response(200, json=doc(name, 1 if name == "brand-new" else 3))
    feed = registry.NpmFeed(since=0, client=httpx.Client(transport=httpx.MockTransport(handler)), pick=lambda n: n == "old-picked")
    got = [r.name for r in feed.poll()]
    assert sorted(fetched) == ["brand-new", "old-picked"] and sorted(got) == ["brand-new", "old-picked"]
    assert feed.sampled == {"old-picked"}


def test_after_a_long_stop_the_feed_starts_from_near_the_head():
    def handler(request):
        return httpx.Response(200, json={"last_seq": 50_000, "results": []})
    feed = registry.NpmFeed(since=10_000, client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert feed.skip_ahead() == 50_000 - 10_000 - 100 and feed.since == 49_900
    assert feed.skip_ahead() == 0


def test_the_pypi_feed_fetches_documents_for_new_projects_and_the_ones_it_picks(monkeypatch):
    events = [("brand-new", None, 1, "create", 11), ("brand-new", "0.1", 2, "new release", 12),
              ("old-quiet", "2.0", 3, "new release", 13), ("old-picked", "3.0", 4, "new release", 14)]

    class Rpc:
        def changelog_since_serial(self, since):
            return events

    feed = registry.PypiFeed(since=10, pick=lambda n: n == "old-picked")
    fetched = []
    monkeypatch.setattr(feed, "_rpc", lambda: Rpc())
    monkeypatch.setattr(feed, "release", lambda name, version, attempts=3, fresh=False: fetched.append(name) or None)
    list(feed.poll())
    assert fetched == ["brand-new", "old-picked"] and feed.sampled == {"old-picked"} and feed.since == 14


def test_the_screen_keeps_the_whole_document_from_being_fetched_for_a_name_it_rejects():
    fetched = []

    def handler(request):
        if request.url.host == "replicate.npmjs.com":
            return httpx.Response(200, json={"results": [{"id": "big", "seq": 1, "changes": [{"rev": "9-a"}]},
                                                         {"id": "small", "seq": 2, "changes": [{"rev": "9-b"}]}], "last_seq": 2})
        fetched.append(request.url.path)
        if request.url.path.endswith("/latest"):
            files = 5000 if "big" in request.url.path else 12
            return httpx.Response(200, json={"dist": {"tarball": "https://x/y.tgz", "fileCount": files, "unpackedSize": 5000}})
        return httpx.Response(200, json=doc("small", 3))
    feed = registry.NpmFeed(since=0, client=httpx.Client(transport=httpx.MockTransport(handler)), pick=lambda n: True)
    feed.screen = lambda name: reservoir.small_enough(feed.manifest(name))
    assert [r.name for r in feed.poll()] == ["small"]
    assert sorted(fetched) == ["/big/latest", "/small", "/small/latest"]        # no document for "big"


def test_an_updates_document_is_dropped_once_too_much_has_arrived():
    big = {"name": "big", "padding": "x" * 50_000}
    c = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=big)))
    assert registry._get_json(c, "https://registry.npmjs.org/big", wire_limit=1000) is None
    assert registry._get_json(c, "https://registry.npmjs.org/big")["name"] == "big"


def test_a_new_pypi_project_skips_the_project_document_and_a_later_release_does_not(monkeypatch):
    docs = []

    def get(client, url, wire_limit=0):
        docs.append(url.rsplit("/", 2)[-2:])
        return {"info": {"name": "p", "version": "1.0", "summary": "", "project_urls": None},
                "urls": [{"filename": "p-1.0.tar.gz", "packagetype": "sdist", "url": "https://files/x", "digests": {"sha256": "a" * 64},
                          "upload_time_iso_8601": "2026-12-15T10:00:00Z", "size": 10}]}
    monkeypatch.setattr(registry, "_get_json", get)
    monkeypatch.setattr(registry, "pypi_release", lambda d: registry.Release(ecosystem="PyPI", name="p", version="1.0", published_at="2026-12-15T10:00:00Z", tarball_url="https://files/x", metadata={}))
    asked = []
    monkeypatch.setattr(registry, "pypi_project_meta", lambda c, n: asked.append(n) or {})
    feed = registry.PypiFeed()
    assert feed.release("p", "1.0", fresh=True).metadata["first_publish_of_name"] is True and asked == []
    feed.release("p", "1.1")
    assert asked == ["p"]


def test_a_window_of_counters_is_divided_by_the_time_the_validator_was_up():
    import importlib.util
    from datetime import datetime, timezone
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("mtd", Path(__file__).resolve().parents[1] / "scripts" / "measure_traffic_day.py")
    mtd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mtd)
    start, end = datetime(2026, 12, 17, 0, tzinfo=timezone.utc), datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
    hour = 3600 * 1000
    gaps = [{"from_ms": start.timestamp() * 1000 - hour, "to_ms": start.timestamp() * 1000 + 2 * hour},     # half before the window
            {"from_ms": start.timestamp() * 1000 + 8 * hour, "to_ms": end.timestamp() * 1000 + hour}]        # runs past its end
    assert mtd.up_seconds(start, end, gaps) == 6 * 3600                                                      # 12 h minus 2 h minus 4 h
    rows = [{"at": "2026-12-17T03:00:00Z", "sources": {"npm_documents": {"rx": 60_000_000, "tx": 0, "requests": 5},
                                                       "miners": {"rx": 6_000_000, "tx": 0, "requests": 1}}, "counts": {"docs_all": 3}}]
    s = mtd.summarise(rows, 6 * 3600)
    assert s["total_mb"] == 66.0 and s["mb_per_hour_up"] == 11.0 and s["mb_per_day_of_24_hours_up"] == 264.0
    assert s["mb_per_day_by_source"]["npm_documents"] == 240.0 and s["counts"] == {"docs_all": 3}


def test_an_author_field_is_published_without_the_email_address():
    from feeds.registry import no_email
    assert no_email("A Person <a.person@mail.invalid>") == "A Person"
    assert no_email("a@mail.invalid, B (b@mail.invalid)") == "B"
    assert no_email("Some Team") == "Some Team" and no_email(None) == ""

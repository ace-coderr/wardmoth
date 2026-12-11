from subnet.scoring.rounds import build_items

S = 10**9


def ch(i, key, issued, stage=0):
    return {"challenge_id": f"c{i}", "item_key": key, "stage": stage, "issued_ns": issued, "ledger_seq": i}


def asked(_seq):
    return frozenset({"m1", "m2"})


def test_a_positive_is_never_already_labelled_when_challenged():
    labelled = [{"key": "npm:evil@1.0.0", "label": 1, "label_ns": 100 * S},
                {"key": "npm:old@1.0.0", "label": 1, "label_ns": 5 * S}]    # advisory predates the challenge
    challenges = [ch(1, "npm:evil@1.0.0", 10 * S), ch(2, "npm:evil@1.0.0", 99 * S, stage=1),
                  ch(3, "npm:evil@1.0.0", 100 * S, stage=2),                 # issued at the label instant
                  ch(4, "npm:evil@1.0.0", 250 * S, stage=3),                 # issued after it
                  ch(5, "npm:old@1.0.0", 10 * S)]
    items, _, skipped = build_items(labelled, challenges, asked, family_cap=5)
    assert {i.challenge_id for i in items} == {"c1", "c2"}
    assert all(i.label_ns > 0 for i in items)
    assert skipped["challenged_after_label"] == 3
    # the invariant, stated directly
    issued = {c["challenge_id"]: c["issued_ns"] for c in challenges}
    assert all(issued[i.challenge_id] < i.label_ns for i in items)


def test_only_scored_ecosystems_count():
    labelled = [{"key": "npm:a@1.0.0", "label": 0, "label_ns": 50 * S}, {"key": "PyPI:b@1.0.0", "label": 0, "label_ns": 50 * S}]
    items, _, skipped = build_items(labelled, [ch(1, "npm:a@1.0.0", S), ch(2, "PyPI:b@1.0.0", S)], asked, family_cap=5)
    assert [i.release for i in items] == ["npm:a@1.0.0"]
    assert skipped["unscored_ecosystem"] == 1
    items, _, _ = build_items(labelled, [ch(1, "npm:a@1.0.0", S), ch(2, "PyPI:b@1.0.0", S)], asked, family_cap=5,
                              scored=("npm", "PyPI"))
    assert len(items) == 2


def test_family_cap_applies_before_challenges_are_counted():
    labelled = [{"key": f"npm:@box/p{i}@1.0.0", "label": 0, "label_ns": 50 * S} for i in range(20)]
    chs = [ch(i, f"npm:@box/p{i}@1.0.0", S) for i in range(20)]
    items, _, skipped = build_items(labelled, chs, asked, family_cap=5)
    assert len(items) == 5 and skipped["over_family_cap"] == 15

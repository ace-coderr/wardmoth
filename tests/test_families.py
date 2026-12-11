from subnet.scoring.families import cap_families, family


def test_scope_and_longest_token_define_families():
    assert family("npm", "@box/readable-time") == family("npm", "@box/content-field") == "npm:@box"
    assert family("npm", "aemeat-baileys") == family("npm", "xx-baileys-2") == "npm:baileys"
    assert family("npm", "left-pad") != family("PyPI", "left-pad")


def test_cap_keeps_at_most_n_per_family_and_ignores_labels():
    keys = [(f"npm:@box/p{i}@1.0.0", "npm", f"@box/p{i}") for i in range(30)] + [("npm:solo@1.0.0", "npm", "solo")]
    kept = cap_families(keys, cap=5)
    assert sum(k.startswith("npm:@box") for k in kept) == 5
    assert "npm:solo@1.0.0" in kept
    assert cap_families(keys, cap=5) == kept          # deterministic
    assert cap_families(keys, cap=5, salt="x") != kept  # but not steerable without the salt

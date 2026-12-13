"""The attack on our own synthetic source: what chimeras take from it and what they do not."""
import random

from attacks import diff
from subnet.synthetic import build, catalog
from tests.test_synthetic import BASE, tarball

SOURCE = ("function padName(first, size) {\n  let out = first;\n  while (out.length < size) out = ' ' + out;\n  return out;\n}\n"
          "const joinAll = (parts) => parts.map((part) => padName(part, 4)).join(',');\nmodule.exports = { padName, joinAll };\n")


def chimera(template):
    sources = [(BASE.model_copy(update={"name": name}), tarball({"index.js": SOURCE.replace("pad", tag), f"lib/{tag}.js": SOURCE.replace("join", tag)}))
               for name, tag in (("alpha-tools", "alpha"), ("bravo-utils", "bravo"), ("carbon-kit", "carbon"))]
    index = diff.Index()
    for _, data in sources:
        index.add(diff.contents(data)[0])
    return index, diff.contents(build.chimera(sources, template, random.Random(5)).data)[0]


def test_an_attacker_that_indexed_the_sources_still_finds_added_code_by_shape_but_not_by_line():
    template = next(t for t in catalog.PUBLIC if t["id"] == "m-env-post")
    index, files = chimera(template)
    by_shape = "\n".join(code for _, code in index.unseen_statements(files))
    by_line = "\n".join(code for _, code in index.unseen_lines(files))
    assert "process.env" in by_shape                                  # the added code is isolated
    assert ".map(" not in by_shape and "return " not in by_shape      # and the renamed, reordered base is not
    assert ".map(" in by_line                                         # line matching lost the base: it is all "new"


def test_an_attacker_that_never_saw_the_sources_learns_nothing_from_subtracting():
    _, files = chimera(catalog.PUBLIC[0])
    left = "\n".join(code for _, code in diff.Index().unseen_statements(files))
    assert ".map(" in left and "return " in left                     # the base is all still there to be classified

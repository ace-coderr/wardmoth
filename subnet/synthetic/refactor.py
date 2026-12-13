"""Changes that leave code meaning the same and make it look different.

Applied to every script of every chimera variant, base code and added code alike, so that
style says nothing about which is which: local names are renamed, comments removed, quotes
swapped, top-level functions reordered and the layout changed. They defeat matching by line;
they do not change the shape of a syntax tree (attacks/diff.py measures both).

The result is read, never run (every artifact is unparseable on purpose), so a rare
construct that these rules get wrong costs nothing but realism. Files that do not parse are
left as they are.
"""
from __future__ import annotations

import random

from tree_sitter import Language, Parser
import tree_sitter_javascript

JS = Language(tree_sitter_javascript.language())
RESERVED = frozenset("require module exports process console Buffer global globalThis window document arguments "
                     "undefined NaN Infinity eval fetch setTimeout setInterval Promise Object Array String JSON Math".split())
LETTERS = "abcdefghijklmnopqrstuvwxyz"


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.named_children))


def _declared(nodes) -> set[str]:
    names: set[str] = set()
    keep: set[str] = set()
    for n in nodes:
        if n.type in ("variable_declarator", "function_declaration", "generator_function_declaration"):
            name = n.child_by_field_name("name")
            if name is not None and name.type == "identifier":
                names.add(name.text.decode())
        elif n.type == "formal_parameters":
            names.update(c.text.decode() for c in n.named_children if c.type == "identifier")
        elif n.type in ("shorthand_property_identifier", "shorthand_property_identifier_pattern"):
            keep.add(n.text.decode())          # the name is also a property: leave it
        elif n.type == "export_statement":
            keep.update(c.text.decode() for c in _walk(n) if c.type == "identifier")
    return names - keep - RESERVED


def _apply(data: bytes, edits: list[tuple[int, int, bytes]]) -> bytes:
    out, at = [], 0
    for start, end, new in sorted(edits):
        if start < at:
            continue
        out.append(data[at:start])
        out.append(new)
        at = end
    out.append(data[at:])
    return b"".join(out)


def _rename_and_strip(data: bytes, rnd: random.Random) -> bytes:
    nodes = list(_walk(Parser(JS).parse(data).root_node))
    used = {n.text.decode("utf-8", errors="replace") for n in nodes if n.type == "identifier"}
    names: dict[bytes, bytes] = {}
    for old in sorted(_declared(nodes)):
        new = old
        while new in used or new == old:
            new = rnd.choice(LETTERS) + rnd.choice(LETTERS) + str(rnd.randrange(100))
        used.add(new)
        names[old.encode()] = new.encode()
    quote = rnd.choice((b"'", b'"'))
    edits = []
    for n in nodes:
        if n.type == "comment":
            edits.append((n.start_byte, n.end_byte, b" "))
        elif n.type == "identifier" and n.text in names:
            edits.append((n.start_byte, n.end_byte, names[n.text]))
        elif n.type == "string":
            body = n.text[1:-1]
            if not any(c in body for c in (b"'", b'"', b"\\", b"\n")):
                edits.append((n.start_byte, n.end_byte, quote + body + quote))
    return _apply(data, edits)


def _reorder(data: bytes, rnd: random.Random) -> bytes:
    root = Parser(JS).parse(data).root_node
    functions = [n for n in root.named_children if n.type == "function_declaration"]      # hoisted: order is free
    if root.has_error or len(functions) < 2:
        return data
    shuffled = [n.text for n in functions]
    rnd.shuffle(shuffled)
    return _apply(data, [(n.start_byte, n.end_byte, new) for n, new in zip(functions, shuffled)])


def _layout(text: str, rnd: random.Random) -> str:
    if "`" in text:                                   # a template string may span lines
        return text
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    style = rnd.choice(("compact", "  ", "    ", "\t"))
    out: list[str] = []
    if style == "compact":
        for line in lines:
            if out and out[-1][-1] in "{,([;" and len(out[-1]) < 2000:
                out[-1] += line
            else:
                out.append(line)
    else:
        depth = 0
        for line in lines:
            if line[0] in "}])":
                depth = max(0, depth - 1)
            out.append(style * depth + line)
            if line[-1] in "{[(":
                depth += 1
    return "\n".join(out) + "\n"


def refactor(data: bytes, rnd: random.Random) -> bytes:
    if Parser(JS).parse(data).root_node.has_error:
        return data
    changed = _reorder(_rename_and_strip(data, rnd), rnd)
    out = _layout(changed.decode("utf-8", errors="replace"), rnd).encode()
    return changed if Parser(JS).parse(out).root_node.has_error else out

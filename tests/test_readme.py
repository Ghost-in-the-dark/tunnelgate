"""The two front pages, checked instead of eyeballed.

README.md is the page GitHub renders at the repository root, and docs/README.md is the guided tour
it links to. Both are hand-written Markdown with raw HTML around it, which fails in two ways that
no other test notices:

* an embedded image that does not exist renders as a broken image on the project landing page -
  and only there, because a Markdown renderer never errors on a missing src;
* an ASCII diagram is easy to edit into something whose box borders no longer line up, which is
  invisible in the source and ugly on the page.

The old README embedded no image at all, so the first defect could never have fired. Its diagram
was aligned; a careless rewrite of this file was not. Both are cheap to assert.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
README = REPO / "README.md"
DOCS_README = REPO / "docs" / "README.md"

# Every document that may embed a local image, with the directory its relative paths resolve to.
IMAGE_HOSTS = [README, DOCS_README]

LOCAL_IMAGE = re.compile(r'(?:src|href)="(?P<src>[^"#?]+\.(?:png|jpg|jpeg|svg|webp|gif))"')
MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\((?P<src>[^)\s]+)\)")

# A box-drawing block: consecutive lines that contain a border or vertical glyph. The horizontal
# glyphs are excluded from the column set on purpose - a top border row legitimately draws one at
# every column, so it would establish the whole row as a "border column" and prove nothing.
BOX_GLYPHS = "┌┐└┘│├┤┬┴┼─"
CORNER_GLYPHS = "┌┐└┘│"


def _image_paths(document: Path) -> list[tuple[str, int]]:
    """(relative src, line) for every local image the document embeds, html or Markdown."""
    text = document.read_text(encoding="utf-8")
    found: list[tuple[str, int]] = []
    for pattern in (LOCAL_IMAGE, MARKDOWN_IMAGE):
        for match in pattern.finditer(text):
            src = match.group("src")
            if src.startswith(("http://", "https://", "data:", "//")):
                continue
            found.append((src, text[: match.start()].count("\n") + 1))
    return found


@pytest.mark.parametrize("document", IMAGE_HOSTS, ids=lambda path: path.name)
def test_every_embedded_image_exists(document: Path) -> None:
    """A missing screenshot is a broken image on the landing page, and nothing else complains."""
    missing = [
        f"{document.name}:{line} embeds {src}, which does not exist"
        for src, line in _image_paths(document)
        if not (document.parent / src).is_file()
    ]
    assert not missing, "broken image reference(s):\n" + "\n".join(missing)


def _box_blocks(document: Path) -> list[list[tuple[int, str]]]:
    """Runs of consecutive non-blank lines that contain box-drawing glyphs, with line numbers."""
    blocks: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []
    for number, line in enumerate(document.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip() and any(glyph in line for glyph in BOX_GLYPHS):
            current.append((number, line))
        else:
            if current:
                blocks.append(current)
            current = []
    if current:
        blocks.append(current)
    return blocks


@pytest.mark.parametrize("document", IMAGE_HOSTS, ids=lambda path: path.name)
def test_ascii_diagram_borders_line_up(document: Path) -> None:
    """A border glyph in a diagram must sit in the same column on every line that has one.

    A mis-aligned box is invisible in the source and obvious on the rendered page: the content
    spills out of the border. The shipped diagram has two columns of borders (the router box and
    the VPS box), so the set of glyph columns is collected per block and compared.
    """
    for block in _box_blocks(document):
        # Columns that carry a corner or a vertical edge. Horizontal runs are ignored: a top
        # border draws a glyph at every column between its corners, so including them here would
        # make the first row "establish" every column and the test could never fail.
        established: set[int] = set()
        for number, line in block:
            here = {index for index, char in enumerate(line) if char in CORNER_GLYPHS}
            if not here:
                continue
            if not established:
                established = here
                continue
            stray = here - established
            assert not stray, (
                f"{document.name}:{number} draws a border at column(s) {sorted(stray)}, "
                f"but the diagram's borders are at {sorted(established)} - the box no longer "
                f"lines up:\n{line}"
            )
        assert established, f"{document.name} has a box-glyph block with no borders"


def test_the_guided_tour_is_linked_from_both_ends() -> None:
    """README.md must point at docs/README.md, and docs/INDEX.md must list both pages.

    The README was split into a front page and a tour; a link dropped in any direction makes one
    of the two pages unreachable from the other.
    """
    assert "docs/README.md" in README.read_text(encoding="utf-8"), (
        "the front page no longer links the guided tour at docs/README.md"
    )
    index = (REPO / "docs" / "INDEX.md").read_text(encoding="utf-8")
    assert "(README.md)" in index, "docs/INDEX.md does not list the guided tour"
    assert "(../README.md)" in index, "docs/INDEX.md does not list the front page"

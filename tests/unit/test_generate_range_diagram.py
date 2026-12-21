"""The README's range diagram is what docs/images/generate_range_diagram.py draws."""

from __future__ import annotations

import importlib.util
from pathlib import Path

IMAGES = Path(__file__).resolve().parents[2] / "docs" / "images"
_spec = importlib.util.spec_from_file_location(
    "generate_range_diagram", IMAGES / "generate_range_diagram.py"
)
generate_range_diagram = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(generate_range_diagram)


def test_main_check_passes_on_the_committed_diagram():
    assert generate_range_diagram.main(["--check"]) == 0, (
        "run: uv run python docs/images/generate_range_diagram.py, then commit"
    )


def test_main_check_fails_on_a_stale_diagram_and_writing_fixes_it(
    tmp_path, monkeypatch
):
    stale = tmp_path / "range-diagram.svg"
    stale.write_text("<svg/>\n", encoding="utf-8")
    monkeypatch.setattr(generate_range_diagram, "OUT", stale)
    assert generate_range_diagram.main(["--check"]) == 1
    assert generate_range_diagram.main([]) == 0
    assert stale.read_text(encoding="utf-8") == generate_range_diagram.render()
    assert generate_range_diagram.main(["--check"]) == 0


def test_render_draws_every_posture_target_and_the_legend():
    svg = generate_range_diagram.render()
    assert svg.startswith(
        '<svg xmlns="http://www.w3.org/2000/svg" width="1500" height="1180"'
    )
    assert svg.endswith("</svg>\n")
    for name, _, _ in generate_range_diagram.TARGETS:
        assert f">{name}</tspan>" in svg, name
    assert "Logs planted for the IR hunts" in svg


def test_drawing_helpers_write_their_elements():
    d = generate_range_diagram.Drawing()
    d.box(1, 2, 3, 4, "#fff", title="T", subtitle="S", dash="5 5")
    d.icon("server", 10, 20, ["name", "role"])
    d.line(0, 0, 1, 1)
    d.route("M 0,0 L 1,1", "#000", "arrow-red", both=True)
    joined = "".join(d.parts)
    assert (
        '<rect x="1" y="2" width="3" height="4"' in joined
        and 'stroke-dasharray="5 5"' in joined
    )
    assert '<use href="#server" transform="translate(10 20) scale(1.0)"/>' in joined
    assert ">name</tspan>" in joined and ">role</tspan>" in joined
    assert '<line x1="0" y1="0" x2="1" y2="1"' in joined
    assert (
        'marker-start="url(#arrow-red)"' in joined
        and 'marker-end="url(#arrow-red)"' in joined
    )
    d.text(5, 6, "a & b")
    assert ">a &amp; b</tspan>" in d.parts[-1]

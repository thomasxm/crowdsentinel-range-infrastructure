#!/usr/bin/env python3
"""Draw the range diagram in the README: docs/images/range-diagram.svg.

    uv run python docs/images/generate_range_diagram.py           # (re)write the diagram
    uv run python docs/images/generate_range_diagram.py --check   # exit 1 if it is out of date

Classic network-diagram style: zones as boxes with their CIDRs, 3D device icons (the symbols in
range-diagram-parts/icons.svg.part), coloured dashed routes with labels, and the legend band of the
logs planted for the IR hunts (range-diagram-parts/legend.svg.part). Change the drawing here and
re-run it; the SVG is never edited by hand.
"""

from __future__ import annotations

import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARTS = HERE / "range-diagram-parts"
OUT = HERE / "range-diagram.svg"
W, H = 1500, 1180
FONT = "Liberation Sans, Arial, sans-serif"


class Drawing:
    """The diagram's SVG elements, in drawing order."""

    def __init__(self) -> None:
        self.parts: list[str] = []

    def text(
        self,
        x,
        y,
        lines,
        size=13,
        bold=False,
        anchor="middle",
        color="#000",
        rotate=None,
        italic=False,
    ):
        lines = [lines] if isinstance(lines, str) else lines
        weight = "bold" if bold else "normal"
        style = "italic" if italic else "normal"
        turn = f' transform="rotate({rotate} {x} {y})"' if rotate else ""
        spans = "".join(
            f'<tspan x="{x}" dy="{0 if i == 0 else size * 1.18:.1f}">{escape(line)}</tspan>'
            for i, line in enumerate(lines)
        )
        self.parts.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" font-style="{style}" '
                          f'text-anchor="{anchor}" fill="{color}"{turn}>{spans}</text>')  # fmt: skip

    def box(
        self,
        x,
        y,
        w,
        h,
        fill,
        title=None,
        subtitle=None,
        stroke="#3d3d3d",
        dash=None,
        radius=0,
        title_size=14,
    ):
        dashed = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{fill}" '
                          f'stroke="{stroke}" stroke-width="1.4"{dashed}/>')  # fmt: skip
        if title:
            self.text(x + w / 2, y + 20, title, size=title_size, bold=True)
        if subtitle:
            self.text(x + w / 2, y + 38, subtitle, size=12)

    def icon(self, kind, x, y, label=None, scale=1.0, label_dy=52, label_size=12):
        self.parts.append(
            f'<use href="#{kind}" transform="translate({x} {y}) scale({scale})"/>'
        )
        if label:
            lines = [label] if isinstance(label, str) else label
            self.text(x, y + label_dy, [lines[0]], size=label_size, bold=True)
            if len(lines) > 1:
                self.text(
                    x,
                    y + label_dy + label_size * 1.25,
                    lines[1:],
                    size=label_size - 1.5,
                )

    def line(self, x1, y1, x2, y2, color="#000", width=1):
        self.parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{width}"/>'
        )

    def route(self, d, color, marker, width=3.2, dash="7 6", both=False):
        start = f' marker-start="url(#{marker})"' if both else ""
        self.parts.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}" '
                          f'stroke-dasharray="{dash}" stroke-linecap="round" marker-end="url(#{marker})"{start}/>')  # fmt: skip


def zones(d: Drawing) -> None:
    """The AWS account, the two VPCs with their subnets, and the AWS services column."""
    d.parts.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
    d.box(250, 168, 1230, 872, "#ffffff", stroke="#7f7f7f", dash="10 6", radius=14)
    d.text(1460, 194, "AWS eu-west-2 · built by Terraform (two roots) with a scoped operator role", size=14,
           bold=True, anchor="end", color="#404040")  # fmt: skip
    d.box(282, 214, 730, 404, "#ffffff", title="CrowdSentinel range VPC",
          subtitle="10.50.0.0/16 by default (RANGE_VPC_CIDR) · make up / make destroy", stroke="#2e7d32")  # fmt: skip
    d.box(306, 270, 682, 92, "#d8ecc4", title=None)
    d.text(976, 290, "Public subnet 10.50.0.0/24", size=12, bold=True, anchor="end")
    d.box(306, 380, 682, 220, "#92d050")
    d.text(647, 402, "Private subnet 10.50.1.0/24", size=14, bold=True)
    d.text(647, 420, "no public IPs · IMDSv2 · encrypted disks", size=12)
    d.box(282, 646, 884, 374, "#00b0f0", title="Posture network domain VPC",
          subtitle="10.60.0.0/16 by default (POSTURE_VPC_CIDR) · make posture-up / posture-down")  # fmt: skip
    d.text(
        724,
        708,
        "Private subnet 10.60.1.0/24 · no internet route (no IGW, NAT or EIP)",
        size=12.5,
        bold=True,
    )
    d.text(724, 726, "SG: no ingress, egress only TCP 443 to the endpoints · NACL: 10.60.0.0/16 only · "
           "WinRM/sshd on 127.0.0.1", size=11.5)  # fmt: skip
    d.box(
        1196,
        214,
        262,
        806,
        "#92d050",
        title="AWS services",
        subtitle="regional, reached privately",
    )


# posture network domain targets: name, what it is, x (one row, spread evenly)
TARGETS = [
    ("win2025", "Server 2025 · PSRP + SSH", 352),
    ("win2022", "Server 2022 · PSRP", 507),
    ("dc2022", "domain controller · lab CA", 662),
    ("ubuntu2404", "Ubuntu 24.04 · SSH", 817),
    ("ubuntu2204", "Ubuntu 22.04 · SSH", 972),
]


def devices(d: Drawing) -> None:
    """The operator, the range boxes, the posture targets and the AWS services."""
    d.icon("laptop", 112, 120, ["Operator workstation", "CrowdSentinel CLI + MCP", "posture (scan, patch)"],
           scale=1.25, label_dy=62)  # fmt: skip
    d.icon("cloud", 430, 90, None, scale=1.1)
    d.text(430, 96, "Internet", size=14, bold=True)
    d.icon("router", 430, 318, ["IGW"], label_dy=36)
    d.icon("router", 640, 318, None)
    d.text(674, 342, "NAT gateway + EIP", size=12, bold=True, anchor="start")
    d.line(456, 318, 614, 318, "#333", 1.2)
    d.icon("firewall", 992, 470, ["SG + NACL"], scale=0.9, label_dy=48)
    d.icon(
        "router",
        900,
        506,
        ["VPC endpoints", "ssm · ssmmessages", "ec2messages · S3 (gateway)"],
        label_dy=36,
    )
    d.icon("server", 448, 492, ["siem-linux", "Ubuntu 22.04: Elasticsearch :9200 (TLS),",
           "Velociraptor server, Beats, auditd, ART"], label_dy=52)  # fmt: skip
    d.icon("server", 716, 492, ["windows", "Server 2022: Sysmon, Winlogbeat,", "Velociraptor agent, ART + PurpleSharp"],
           label_dy=52)  # fmt: skip
    for name, role, x in TARGETS:
        d.icon("server", x, 820, [name, role], scale=0.95, label_dy=52)
    d.text(662, 923, "posture.internal · AD CS lab", size=11, italic=True)
    d.icon(
        "router",
        1086,
        780,
        ["VPC endpoints", "ssm · ssmmessages", "ec2messages"],
        label_dy=36,
    )
    d.icon(
        "firewall",
        1086,
        924,
        ["DNS Firewall", "AWS names only"],
        scale=0.75,
        label_dy=40,
    )
    d.icon("cloud", 1327, 296, None, scale=0.95)
    d.text(1327, 340, "Systems Manager", size=13, bold=True)
    d.text(
        1327, 358, ["Session Manager tunnels", "Run Command (attack runs)"], size=11.5
    )
    d.icon("bucket", 1327, 440, ["Parameter Store", "lab passwords (SecureString),", "ES CA, Velociraptor config"],
           label_dy=40)  # fmt: skip
    d.icon(
        "bucket",
        1327,
        600,
        ["S3", "artifact bucket (provisioning,", "kill-chains) · Terraform state"],
        label_dy=40,
    )
    d.icon(
        "server",
        1327,
        772,
        ["CloudWatch", "VPC flow logs (both VPCs)"],
        scale=0.85,
        label_dy=48,
    )
    d.text(1327, 900, ["Teardown", "make destroy · posture-down", "backstop timer · guest self-stop",
           "cost check: nothing billing"], size=11.5)  # fmt: skip


def routes(d: Drawing) -> None:
    """The tunnels, the log and attack paths, NAT egress, and the note that the VPCs are apart."""
    # operator -> range over Session Manager tunnels
    d.route("M 150,214 C 205,330 300,520 386,520", "#1565c0", "arrow-blue")
    d.text(236, 590, "Range tunnels (SSM): Elasticsearch :19200, Velociraptor API :8001", size=12.5, bold=True,
           color="#0d47a1", rotate=-90)  # fmt: skip
    # operator -> network domain targets over Session Manager tunnels (PSRP / SSH)
    d.route("M 96,214 C 120,520 170,868 300,868", "#1b9e3a", "arrow-green")
    d.text(58, 610, "Posture tunnels (SSM): PSRP 15986 / 25986 / 35986 · SSH 2322 / 2324-2325", size=12.5,
           bold=True, color="#1b5e20", rotate=-90)  # fmt: skip
    # logs and Velociraptor from the Windows victim to siem-linux
    d.route("M 680,470 C 620,440 560,440 500,470", "#7b2ca8", "arrow-purple")
    d.text(
        590,
        432,
        "Winlogbeat :9200 · Velociraptor :8000",
        size=11.5,
        bold=True,
        color="#4a148c",
    )
    # attack runs: Run Command on each victim
    d.route("M 1250,330 C 1050,330 900,380 752,460", "#ef6c00", "arrow-orange")
    d.text(
        1104,
        404,
        ["Attack runs:", "Run Command →", "ART on each victim"],
        size=12,
        bold=True,
        color="#bf360c",
    )
    # NAT egress
    d.route("M 640,380 L 640,342", "#c62828", "arrow-red", width=2.4, dash="none")
    d.route("M 430,296 L 430,124", "#c62828", "arrow-red", width=2.4, dash="none")
    d.text(
        444,
        150,
        "egress 80 / 443 / 53 only",
        size=11.5,
        bold=True,
        color="#b71c1c",
        anchor="start",
    )
    d.text(
        724,
        636,
        "✕  the two VPCs are not connected (no peering, no transit)",
        size=12,
        bold=True,
        color="#b71c1c",
    )


def render() -> str:
    """The whole diagram: the SVG file's text."""
    d = Drawing()
    zones(d)
    devices(d)
    routes(d)
    d.parts.append((PARTS / "legend.svg.part").read_text(encoding="utf-8").rstrip("\n"))
    icons = (PARTS / "icons.svg.part").read_text(encoding="utf-8")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
            f'font-family="{FONT}">{icons}{"".join(d.parts)}</svg>\n')  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    check = "--check" in (sys.argv[1:] if argv is None else argv)
    svg = render()
    if check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != svg:
            print("out of date (run: uv run python docs/images/generate_range_diagram.py): range-diagram.svg",
                  file=sys.stderr)  # fmt: skip
            return 1
        return 0
    OUT.write_text(svg, encoding="utf-8")
    print(f"wrote docs/images/range-diagram.svg ({W}x{H})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

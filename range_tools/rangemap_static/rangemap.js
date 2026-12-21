// Range map page: polls /api/state, draws the topology, the box list, the drawer and the recent
// changes. Every value from the API reaches the page through textContent or an SVG attribute,
// never as HTML.
"use strict";
(() => {
  const POLL_MS = 2000;
  const SVGNS = "http://www.w3.org/2000/svg";
  const ICONS = window.RANGEMAP_ICONS || {};
  const THEME_KEY = "rangemap-theme";
  const GLYPH = { up: "●", late: "▲", down: "✕", failed: "✕", provisioning: "◌", not_deployed: "○", unknown: "?",
    present: "●", partial: "◐", regressed: "↺", remediated: "✓", removed: "∅", not_planted: "–" };
  const BADGE = { up: "✓", late: "!", down: "✕", failed: "!", provisioning: "…", not_deployed: "–", unknown: "?" };
  const WORDS = { not_deployed: "not deployed", not_planted: "not planted", up: "Up", late: "Late", down: "Down",
    failed: "Setup failed", provisioning: "Provisioning", checking: "Checking", deferred: "Waiting (box busy)" };
  const PLANT_ORDER = ["present", "regressed", "partial", "remediated", "removed", "not_planted", "unknown"];
  const LINK_ORDER = ["up", "late", "provisioning", "failed", "down"];
  const ACTIVE = new Set(["new", "open", "reopened"]);

  // Map geometry (viewBox 1000 x 464): zones, then each box's card (top-left corner).
  const CARD = { w: 204, h: 84 };
  const ZONES = [["Operator", 16, 16, 236, 148], ["Local · Docker", 16, 182, 236, 266],
    ["Range VPC", 286, 16, 698, 148], ["Posture network domain", 286, 182, 698, 266]];
  const POS = { operator: [32, 64], "local-ubuntu2404": [32, 230], "siem-linux": [306, 64], windows: [534, 64],
    win2025: [306, 230], win2022: [534, 230], dc2022: [762, 230], ubuntu2204: [306, 348], ubuntu2404: [534, 348] };
  const TRUNK_X = 266;
  const BUSES = [{ y: 50, ids: ["siem-linux", "windows"] }, { y: 216, ids: ["win2025", "win2022", "dc2022"] },
    { y: 334, ids: ["ubuntu2204", "ubuntu2404"] }];

  const view = { data: null, selected: null, filter: "all", open: new Set(), nodes: {}, rows: {}, lastEvent: 0,
    beats: {}, links: [] };

  const $ = (id) => document.getElementById(id);
  const word = (s) => WORDS[s] || s;
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function svg(tag, attrs, parent) {
    const e = document.createElementNS(SVGNS, tag);
    Object.entries(attrs || {}).forEach(([k, v]) => e.setAttribute(k, v));
    if (parent) parent.appendChild(e);
    return e;
  }
  function osIcon(os, attrs, parent) {
    const icon = ICONS[os] || ICONS.linux || { viewBox: "0 0 1 1", d: "" };  // no icon file: a blank tile
    const s = svg("svg", { viewBox: icon.viewBox, "aria-hidden": "true", ...attrs }, parent);
    svg("path", { class: icon.parts ? "os-mono" : "", d: icon.d }, s);
    if (icon.parts) {  // the logo in its own colours, shown instead of the grey one while the box is up
      const colour = svg("g", { class: "os-colour" }, s);
      icon.parts.forEach(([cls, d]) => svg("path", { class: cls, d }, colour));
    }
    return s;
  }
  function ago(ts) {
    if (!ts) return "never";
    const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s ago`;
    return `${Math.floor(s / 3600)}h ago`;
  }
  function setupNote(beatAt) {  // a box setting up may go quiet: its setup reboots it
    const quiet = Date.now() / 1000 - beatAt > 10;
    return quiet ? `Setting up; last heartbeat ${ago(beatAt)} (a setup may reboot the box).`
      : "Reporting in; its setup has not finished yet.";
  }
  function counts(plants) {
    const c = {};
    plants.forEach((p) => { c[p.state] = (c[p.state] || 0) + 1; });
    return c;
  }
  const weakFixed = (c) => [(c.present || 0) + (c.partial || 0) + (c.regressed || 0), (c.remediated || 0) + (c.removed || 0)];
  const off = (b) => b.state === "not_deployed" || b.state === "unknown";
  const live = (b) => b.state === "up" || b.state === "late";  // running and reporting in: its logo in colour
  const readable = (b) => live(b) && b.plants.length > 0;  // plant counts mean something
  const techUrl = (t) => `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`;
  const best = (states) => LINK_ORDER.find((s) => states.includes(s)) || "not_deployed";

  // Shorten an SVG label until it fits (box names are fixed, so this runs once per card).
  function fit(text, max) {
    const full = text.textContent;
    let n = full.length;
    while (n > 4 && text.getComputedTextLength() > max) {
      n -= 1;
      text.textContent = `${full.slice(0, n)}…`;
    }
    if (n < full.length) svg("title", {}, text).textContent = full;
  }

  // ── map ───────────────────────────────────────────────────────────────────────────────────
  const link = (parent, d) => svg("path", { class: "link dim", d }, parent);

  function buildMap(boxes) {
    const map = $("map");
    ZONES.forEach(([label, x, y, w, h]) => {
      const g = svg("g", { class: "zone" }, map);
      svg("rect", { x, y, width: w, height: h, rx: 3 }, g);
      svg("text", { x: x + 12, y: y + 20 }, g).textContent = label;
    });
    const wires = svg("g", {}, map);
    const [ox, oy] = POS.operator;
    const midY = oy + CARD.h / 2;
    const cx = (id) => POS[id][0] + CARD.w / 2;
    const known = new Set(boxes.map((b) => b.id));
    // SSM: operator → trunk → one bus per row → a drop to each box
    view.links.push({ el: link(wires, `M${ox + CARD.w} ${midY} H${TRUNK_X}`), ids: "aws" });
    view.links.push({ el: link(wires, `M${TRUNK_X} ${BUSES[0].y} V${BUSES[BUSES.length - 1].y}`), ids: "aws" });
    BUSES.forEach((bus) => {
      const ids = bus.ids.filter((id) => known.has(id));
      if (!ids.length) return;
      view.links.push({ el: link(wires, `M${TRUNK_X} ${bus.y} H${Math.max(...ids.map(cx))}`), ids });
      ids.forEach((id) => {
        view.nodes[id] = { drop: link(wires, `M${cx(id)} ${bus.y} V${POS[id][1]}`) };
      });
    });
    svg("text", { class: "link-label", x: (ox + CARD.w + TRUNK_X) / 2, y: midY - 6, "text-anchor": "middle" }, map)
      .textContent = "SSM";
    // docker exec: operator → the local box (its label sits in the gap between the two zones)
    const local = boxes.find((b) => b.zone === "local");
    if (local && POS[local.id]) {
      view.nodes[local.id] = { drop: link(wires, `M${cx("operator")} ${oy + CARD.h} V${POS[local.id][1]}`) };
      svg("text", { class: "link-label", x: cx("operator") + 8, y: ZONES[1][2] - 5 }, map).textContent = "docker exec";
    }
    buildOperator(map);
    boxes.forEach((b) => buildNode(map, b));
  }

  function buildOperator(map) {
    const [x, y] = POS.operator;
    const g = svg("g", { class: "node operator" }, map);
    svg("rect", { class: "card", x, y, width: CARD.w, height: CARD.h, rx: 3 }, g);
    svg("rect", { class: "op-stripe", x, y, width: 4, height: CARD.h }, g);
    osIcon("operator", { class: "os", x: x + 14, y: y + 18, width: 32, height: 32 }, g);
    svg("text", { class: "name", x: x + 60, y: y + 30 }, g).textContent = "This machine";
    svg("text", { class: "count", x: x + 60, y: y + 48 }, g).textContent = "range map · posture · MCP";
    svg("text", { class: "count", x: x + 60, y: y + 64 }, g).textContent = "operator workstation";
  }

  function buildNode(map, b) {
    if (!POS[b.id]) return;
    const [x, y] = POS[b.id];
    const g = svg("g", { class: `node os-${b.os}`, tabindex: "0", role: "button", "aria-label": `${b.label}, ${b.platform}` }, map);
    const n = view.nodes[b.id] || {};
    view.nodes[b.id] = n;
    n.g = g;
    svg("rect", { class: "card", x, y, width: CARD.w, height: CARD.h, rx: 3 }, g);
    n.stripe = svg("rect", { x, y, width: 4, height: CARD.h }, g);
    osIcon(b.os, { class: "os", x: x + 14, y: y + 14, width: 32, height: 32 }, g);
    n.halo = svg("circle", { class: "halo", cx: x + 44, cy: y + 46, r: 7 }, g);
    svg("circle", { class: "badge-ring", cx: x + 44, cy: y + 46, r: 9.5 }, g);
    n.badge = svg("circle", { cx: x + 44, cy: y + 46, r: 7.5 }, g);
    n.badgeGlyph = svg("text", { class: "badge-glyph", x: x + 44, y: y + 46.5 }, g);
    const name = svg("text", { class: "name", x: x + 60, y: y + 24 }, g);
    name.textContent = b.label;
    fit(name, CARD.w - 68);
    n.ip = svg("text", { class: "ip", x: x + 60, y: y + 41 }, g);
    n.stat = svg("text", { class: "stat", x: x + 60, y: y + 58 }, g);
    n.state = svg("tspan", {}, n.stat);
    n.count = svg("tspan", { class: "count" }, n.stat);
    svg("rect", { class: "track", x: x + 60, y: y + 67, width: CARD.w - 72, height: 5, rx: 2 }, g);
    n.bar = svg("g", {}, g);
    n.barBox = [x + 60, y + 67, CARD.w - 72];
    g.addEventListener("click", () => select(b.id));
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(b.id); } });
  }

  function updateMap(boxes) {
    const byId = Object.fromEntries(boxes.map((b) => [b.id, b]));
    const aws = boxes.filter((b) => b.transport === "ssm").map((b) => b.state);
    view.links.forEach(({ el: path, ids }) => {
      const state = best(ids === "aws" ? aws : ids.map((id) => byId[id] && byId[id].state));
      path.setAttribute("class", `link l-${state}${LINK_ORDER.includes(state) ? "" : " dim"}`);
    });
    boxes.forEach((b) => {
      const n = view.nodes[b.id];
      if (!n || !n.g) return;
      n.g.classList.toggle("off", off(b));
      n.g.classList.toggle("live", live(b));
      n.g.classList.toggle("sel", view.selected === b.id);
      if (n.drop) n.drop.setAttribute("class", `link l-${b.state}${LINK_ORDER.includes(b.state) ? "" : " dim"}`);
      n.stripe.setAttribute("class", `f-${b.state}`);
      n.badge.setAttribute("class", `f-${b.state}`);
      n.badgeGlyph.textContent = BADGE[b.state] || "?";
      n.ip.textContent = b.ip || (off(b) ? "no address" : "–");
      n.stat.setAttribute("class", `stat s-${b.state}`);
      n.state.textContent = word(b.state).replace(/^./, (ch) => ch.toUpperCase());
      const [weak, fixed] = weakFixed(counts(b.plants));
      n.count.textContent = readable(b) ? `  ·  ${weak} weak, ${fixed} fixed` : "";
      drawBar(n, b);
      const beat = b.beat_at || (b.state === "up" ? b.checked_at : null);  // a check-in pulses, in the box's colour
      if (beat && view.beats[b.id] !== beat) {
        view.beats[b.id] = beat;
        n.halo.setAttribute("class", `halo h-${b.state}`);
        n.halo.getBoundingClientRect();  // restart the heartbeat animation
        n.halo.setAttribute("class", `halo h-${b.state} beat`);
      }
    });
  }

  function drawBar(n, b) {
    const [x0, y0, width] = n.barBox;
    const c = counts(b.plants);
    let x = x0;
    const parts = off(b) || !b.plants.length ? [] : PLANT_ORDER.filter((s) => c[s]).map((s) => {
      const w = (width * c[s]) / b.plants.length;
      const r = svg("rect", { class: `f-${s}`, x, y: y0, width: w, height: 5 });
      svg("title", {}, r).textContent = `${c[s]} ${word(s)}`;
      x += w;
      return r;
    });
    n.bar.replaceChildren(...parts);
  }

  // ── box list ──────────────────────────────────────────────────────────────────────────────
  function iconWithBadge(cls, os) {
    const wrap = el("span", cls);
    osIcon(os, {}, wrap);
    const badge = wrap.appendChild(el("span", "badge"));
    return [wrap, badge];
  }

  function updateList(boxes) {
    const list = $("box-list");
    const order = { local: 0, range: 1, posture: 2 };
    const sorted = [...boxes].sort((a, b) => (off(a) - off(b)) || (order[a.zone] - order[b.zone]));
    sorted.forEach((b) => {
      let r = view.rows[b.id];
      if (!r) {
        r = view.rows[b.id] = { row: el("div", `box-row os-${b.os}`) };
        r.row.setAttribute("role", "listitem");
        r.row.tabIndex = 0;
        [r.icon, r.badge] = iconWithBadge("os-icon", b.os);
        r.row.appendChild(r.icon);
        r.title = r.row.appendChild(el("span", "title"));
        r.seen = r.row.appendChild(el("span", "seen"));
        r.sub = r.row.appendChild(el("div", "sub"));
        r.bar = r.row.appendChild(el("div", "bar"));
        r.row.addEventListener("click", () => select(b.id));
        r.row.addEventListener("keydown", (e) => { if (e.key === "Enter") select(b.id); });
      }
      list.appendChild(r.row);  // keeps the sorted order
      r.row.classList.toggle("off", off(b));
      r.row.classList.toggle("live", live(b));
      r.row.classList.toggle("sel", view.selected === b.id);
      r.badge.className = `badge f-${b.state}`;
      r.badge.textContent = BADGE[b.state] || "?";
      r.badge.title = word(b.state);
      r.title.textContent = b.label;
      r.seen.dataset.ts = b.checked_at || "";
      r.seen.textContent = off(b) ? word(b.state) : ago(b.checked_at);
      const c = counts(b.plants);
      const [weak, fixed] = weakFixed(c);
      r.sub.replaceChildren(el("span", "", `${b.platform} · ${b.ip || "no address"}`),
        el("span", "", readable(b) ? `${weak} weak · ${fixed} fixed` : ""));
      r.bar.replaceChildren(...(off(b) ? [] : PLANT_ORDER.filter((s) => c[s]).map((s) => {
        const seg = el("i", `f-${s}`);
        seg.style.width = `${(100 * c[s]) / b.plants.length}%`;
        seg.title = `${c[s]} ${word(s)}`;
        return seg;
      })));
    });
    $("box-count").textContent = `${boxes.filter((b) => !off(b)).length} of ${boxes.length} deployed`;
  }

  // ── drawer ────────────────────────────────────────────────────────────────────────────────
  function select(id) {
    if (view.selected !== id) { view.open.clear(); view.filter = "all"; }
    view.selected = id;
    $("drawer").classList.add("open");
    $("drawer").setAttribute("aria-hidden", "false");
    render();
  }

  function closeDrawer() {
    view.selected = null;
    $("drawer").classList.remove("open");
    $("drawer").setAttribute("aria-hidden", "true");
    render();
  }

  function updateDrawer(boxes) {
    const b = boxes.find((x) => x.id === view.selected);
    if (!b) return;
    if ($("d-icon").dataset.os !== b.os) {
      const [icon] = iconWithBadge("", b.os);
      $("d-icon").replaceChildren(...icon.childNodes);
      $("d-icon").dataset.os = b.os;
    }
    $("d-icon").className = `d-icon os-${b.os}${live(b) ? " live" : ""}`;
    const badge = $("d-icon").querySelector(".badge");
    badge.className = `badge f-${b.state}`;
    badge.textContent = BADGE[b.state] || "?";
    $("d-title").textContent = b.label;
    const meta = [[`${GLYPH[b.state]} ${word(b.state)}`, `s-${b.state}`], [b.platform, ""], [b.ip ? `IP ${b.ip}` : "", "mono"],
      [b.address && b.address !== b.ip ? `via ${b.address}` : "", "mono"], [b.instance_id || "", "mono"],
      [b.beat_at ? `heartbeat ${ago(b.beat_at)}` : b.checked_at ? `seen ${ago(b.checked_at)}` : "", ""],
      [b.probed_at ? `probed ${ago(b.probed_at)}` : "", ""],
      [b.posture_read_at ? `posture read ${ago(b.posture_read_at)}` : "", ""]];
    $("d-meta").replaceChildren(...meta.filter(([t]) => t).map(([t, c]) => el("span", c, t)));
    $("d-note").textContent = (b.state === "failed" ? `Setup failed on the box${b.setup_detail ? `: ${b.setup_detail}` : "."}` : "") ||
      b.probe_error || b.error || (b.posture_error ? `posture: ${b.posture_error}` : "") ||
      (b.state === "not_deployed" ? "Not deployed: its plants are listed from the manifest." : "") ||
      (b.state === "provisioning" && b.beat_at ? setupNote(b.beat_at) : "") ||
      (b.watch_note ? `Heartbeat: ${b.watch_note}.` : "");
    const c = counts(b.plants);
    $("d-filters").replaceChildren(...["all", ...PLANT_ORDER.filter((s) => c[s])].map((s) => {
      const chip = el("button", `chip${view.filter === s ? " on" : ""}`, s === "all" ? `All ${b.plants.length}` : `${GLYPH[s]} ${word(s)} ${c[s]}`);
      chip.type = "button";
      chip.addEventListener("click", () => { view.filter = s; render(); });
      return chip;
    }));
    const firstSeen = [...new Set(b.plants.map((p) => p.category))];
    const shown = b.plants.filter((p) => view.filter === "all" || p.state === view.filter)
      .sort((x, y) => firstSeen.indexOf(x.category) - firstSeen.indexOf(y.category));  // stable: manifest order within
    const out = [];
    let category = null;
    shown.forEach((p) => {
      if (p.category !== category) { category = p.category; out.push(el("div", "cat", category || "other")); }
      out.push(plantRow(p));
    });
    $("d-plants").replaceChildren(...out);
  }

  function plantRow(p) {
    const wrap = el("div", `plant${view.open.has(p.id) ? " open" : ""}${p.state === "unknown" ? " stale" : ""}`);
    const head = wrap.appendChild(el("div", "plant-head"));
    head.tabIndex = 0;
    head.appendChild(el("span", `s-${p.state}`, GLYPH[p.state] || "?"));
    head.appendChild(el("span", "pid", p.id));
    const title = head.appendChild(el("span", "ptitle", p.title));
    if (p.technique) {
      const a = title.appendChild(el("a", "tech", p.technique));
      a.href = techUrl(p.technique);
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.addEventListener("click", (e) => e.stopPropagation());
    }
    const label = p.state === "unknown" && p.last_known ? `unknown (was ${word(p.last_known)})` : word(p.state);
    head.appendChild(postureChip(p));
    head.appendChild(el("span", `label l-${p.state}`, label));
    const toggle = () => { if (view.open.has(p.id)) view.open.delete(p.id); else view.open.add(p.id); wrap.classList.toggle("open"); };
    head.addEventListener("click", toggle);
    head.addEventListener("keydown", (e) => { if (e.key === "Enter") toggle(); });
    const arts = wrap.appendChild(el("div", "artefacts"));
    (p.artefacts.length ? p.artefacts : [{ label: "not probed yet", kind: "", exists: null, weak: null, detail: "" }]).forEach((a) => {
      const row = arts.appendChild(el("div", "art"));
      const mark = a.exists === null ? ["?", "s-unknown"] : a.weak ? ["●", "s-present"] : a.exists ? ["✓", "s-remediated"] : ["∅", "s-removed"];
      row.appendChild(el("span", mark[1], mark[0]));
      row.appendChild(el("span", "what", `${a.label}${a.kind ? `  (${a.kind})` : ""}`));
      if (a.detail) row.appendChild(el("span", "ev", a.detail));
    });
    if (p.posture && p.posture.findings.length) {
      arts.appendChild(el("div", "pf-head", `CrowdSentinel posture: ${p.posture.count} finding${p.posture.count === 1 ? "" : "s"}`));
      p.posture.findings.forEach((f) => {
        const row = arts.appendChild(el("div", "art"));
        row.appendChild(el("span", ACTIVE.has(f.state) ? "s-present" : "s-remediated", ACTIVE.has(f.state) ? "●" : "✓"));
        row.appendChild(el("span", "what", `${f.state} · ${f.check || f.layer}`));
        row.appendChild(el("span", "ev", `${f.title}${f.last_seen ? ` (last seen ${ago(f.last_seen)})` : ""}`));
      });
    }
    return wrap;
  }

  // What CrowdSentinel posture says next to what the box says; a disagreement is flagged.
  function postureChip(p) {
    const ps = p.posture;
    if (!ps) return el("span", "pchip p-none", "");
    const weak = ["present", "partial", "regressed"].includes(p.state);
    const fixed = ["remediated", "removed"].includes(p.state);
    if (weak && ps.state === "fixed") {
      const chip = el("span", "pchip p-conflict", "⚠ posture: fixed");
      chip.title = "CrowdSentinel posture says fixed, but the box still has this plant";
      return chip;
    }
    const text = { open: `posture: open ${ps.count}`, fixed: "posture: fixed", excepted: "posture: excepted",
      not_reported: "posture: not reported" }[ps.state] || `posture: ${ps.state}`;
    const chip = el("span", `pchip p-${ps.state}${fixed && ps.state === "open" ? " p-rescan" : ""}`, text);
    chip.title = fixed && ps.state === "open" ? "Fixed on the box; posture has not rescanned since" : "What CrowdSentinel posture reports";
    return chip;
  }

  // ── summary and recent changes ────────────────────────────────────────────────────────────
  function setKpi(id, value) {
    const node = $(id);
    const text = String(value);
    if (node.textContent !== text && node.textContent !== "–") {
      node.classList.remove("bump");
      node.getBoundingClientRect();
      node.classList.add("bump");
    }
    node.textContent = text;
  }

  function updateTop(d) {
    const t = d.totals;
    const p = t.plants || {};
    const pct = t.fixed_pct === null || t.fixed_pct === undefined ? null : t.fixed_pct;
    setKpi("kpi-boxes", `${t.boxes_up}/${t.boxes_deployed}`);
    setKpi("kpi-present", (p.present || 0) + (p.regressed || 0));
    setKpi("kpi-partial", p.partial || 0);
    setKpi("kpi-remediated", p.remediated || 0);
    setKpi("kpi-removed", p.removed || 0);
    setKpi("kpi-fixed", pct === null ? "–" : `${pct}%`);
    $("kpi-fixed-bar").style.width = `${pct || 0}%`;
    $("updated").dataset.ts = d.generated_at;
    $("updated").textContent = ago(d.generated_at);
  }

  function updateTimeline(events) {
    const rows = events.slice(0, 60).map((e) => {
      const tr = el("tr", e.at > view.lastEvent && view.lastEvent ? "fresh" : "");
      tr.appendChild(el("td", "when", new Date(e.at * 1000).toLocaleTimeString([], { hour12: false })));
      tr.appendChild(el("td", "who", e.box));
      tr.appendChild(el("td", "", e.plant ? `${e.plant} · ${e.title}` : e.kind === "plant_checks" ? e.title : "Box health"));
      const chg = tr.appendChild(el("td", "chg"));
      chg.append(el("span", `s-${e.from}`, `${GLYPH[e.from] || ""} ${word(e.from)}`), el("span", "arrow", "→"),
        el("span", `s-${e.to}`, `${GLYPH[e.to] || ""} ${word(e.to)}`));
      return tr;
    });
    if (!rows.length) {
      const tr = el("tr", "empty");
      const td = tr.appendChild(el("td", "", "No changes yet. Plant or remediate a box and they appear here."));
      td.colSpan = 4;
      rows.push(tr);
    }
    $("timeline").replaceChildren(...rows);
    view.lastEvent = Math.max(view.lastEvent, ...events.map((e) => e.at), 0);
  }

  function buildLegend() {
    $("legend").replaceChildren(...PLANT_ORDER.filter((s) => s !== "regressed").map((s) => {
      const item = el("span", "");
      item.append(el("i", `f-${s}`), document.createTextNode(word(s)));
      return item;
    }));
  }

  // ── theme ─────────────────────────────────────────────────────────────────────────────────
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const next = theme === "dark" ? "light" : "dark";
    $("theme").textContent = `${next[0].toUpperCase()}${next.slice(1)} theme`;
    $("theme").setAttribute("aria-label", `Switch to the ${next} theme`);
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (err) { saved = null; }
    applyTheme(saved === "dark" ? "dark" : "light");
    $("theme").addEventListener("click", () => {
      const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      applyTheme(theme);
      try { localStorage.setItem(THEME_KEY, theme); } catch (err) { /* private window: not remembered */ }
    });
  }

  // ── loop ──────────────────────────────────────────────────────────────────────────────────
  function render() {
    const d = view.data;
    if (!d) return;
    if (!Object.keys(view.nodes).length) buildMap(d.boxes);
    updateTop(d);
    updateMap(d.boxes);
    updateList(d.boxes);
    updateDrawer(d.boxes);
  }

  async function poll() {
    try {
      const resp = await fetch("/api/state", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      view.data = await resp.json();
      $("live-text").textContent = "Live";
      $("live").classList.remove("down");
      render();
      updateTimeline(view.data.events);
    } catch (err) {
      $("live-text").textContent = "Disconnected";
      $("live").classList.add("down");
    }
  }

  async function recheck() {
    if (!view.selected) return;
    const btn = $("d-recheck");
    btn.disabled = true;
    btn.textContent = "Queued…";
    try {
      await fetch(`/api/recheck/${encodeURIComponent(view.selected)}`, { method: "POST", headers: { "X-Range-Map": "1" } });
    } finally {
      setTimeout(() => { btn.disabled = false; btn.textContent = "Re-check"; }, 2500);
    }
  }

  function tick() {
    document.querySelectorAll("[data-ts]").forEach((node) => {
      if (node.dataset.ts && !(node.closest(".box-row") && node.closest(".box-row").classList.contains("off"))) {
        node.textContent = ago(Number(node.dataset.ts));
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    buildLegend();
    $("d-close").addEventListener("click", closeDrawer);
    $("d-recheck").addEventListener("click", recheck);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
    poll();
    setInterval(poll, POLL_MS);
    setInterval(tick, 1000);
  });
})();

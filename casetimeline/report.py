"""Write the case as one HTML page or as a CSV file.

Evidence can contain hostile text, so everything taken from it is escaped.
The page loads nothing from the internet.
"""
import csv
from datetime import datetime, timedelta
from html import escape

ROW_LIMIT = 5000

STYLE = """
:root { --page:#f9f9f9; --card:#fff; --ink:#191919; --soft:#666; --line:#e7e7e7; --base:#c2c2c2;
  --bar:#257de0; --high:#dc3c3d; --medium:#f18a59; --low:#fbb315; --info:#c2c2c2; }
@media (prefers-color-scheme: dark) { :root { --page:#0b0b0b; --card:#191919; --ink:#efefef;
  --soft:#9c9c9c; --line:#303030; --base:#474747; --bar:#338ced; } }
* { box-sizing:border-box }
body { margin:0; background:var(--page); color:var(--ink); font:15px/1.5 system-ui,sans-serif }
main { max-width:1120px; margin:auto; padding:32px 20px }
h1 { font-size:28px; margin:0 } h2 { font-size:19px; margin:36px 0 10px }
p { margin:6px 0 } .soft { color:var(--soft) }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:16px; overflow-x:auto }
.finding { border-top:1px solid var(--line); padding:12px 0; display:grid; grid-template-columns:90px 1fr; gap:12px }
.finding:first-child { border:0 } .finding b { display:block }
.level::before { content:""; display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:7px; background:var(--dot) }
table { border-collapse:collapse; width:100%; font-size:13px }
th,td { text-align:left; padding:6px 10px 6px 0; border-bottom:1px solid var(--line); vertical-align:top }
th { color:var(--soft); font-weight:600 } td { overflow-wrap:anywhere } .nowrap { white-space:nowrap }
.hash { font-family:ui-monospace,Consolas,monospace; font-size:12px }
.filters { display:flex; gap:10px; margin-bottom:12px; flex-wrap:wrap }
input,select,button { font:inherit; color:inherit; background:var(--page); border:1px solid var(--base); border-radius:6px; padding:6px 10px }
input[type=search] { flex:1; min-width:200px } .filters label { align-self:center }
svg { display:block; width:100%; min-width:640px; height:auto } svg text { fill:var(--soft); font-size:12px }
svg .hit { fill:transparent } svg g:hover .bar { opacity:.7 }
"""

SCRIPT = """
const search = document.getElementById('search'), kind = document.getElementById('kind');
const flagged = document.getElementById('flagged'), shown = document.getElementById('shown');
const rows = [...document.querySelectorAll('#events tbody tr')];
const texts = rows.map(row => row.textContent.toLowerCase());
let only = null;
function update() {
  const words = search.value.toLowerCase().trim();
  let count = 0;
  rows.forEach((row, i) => {
    const findings = row.dataset.findings.split(' ');
    const keep = texts[i].includes(words) && (!kind.value || row.dataset.kind === kind.value)
      && (!flagged.checked || row.dataset.findings) && (!only || findings.includes(only));
    row.hidden = !keep;
    count += keep;
  });
  shown.textContent = count + ' of ' + rows.length + ' rows shown' + (only ? ', for one finding' : '');
}
[search, kind, flagged].forEach(control => control.addEventListener('input', update));
document.querySelectorAll('[data-show]').forEach(button => button.addEventListener('click', () => {
  search.value = ''; kind.value = ''; flagged.checked = false; only = button.dataset.show;
  update(); document.getElementById('timeline').scrollIntoView();
}));
document.getElementById('clear').addEventListener('click', () => {
  search.value = ''; kind.value = ''; flagged.checked = false; only = null; update();
});
update();
"""


def buckets(times):
    """Group times into bars by hour, day, month or year, whichever suits the range."""
    first, last = min(times), max(times)
    span = last - first
    if span <= timedelta(hours=48):
        style, unit = "%d %b %H:00", "hour"
        start, step = first.replace(minute=0, second=0), timedelta(hours=1)
    elif span <= timedelta(days=62):
        style, unit = "%d %b", "day"
        start, step = first.replace(hour=0, minute=0, second=0), timedelta(days=1)
    elif span <= timedelta(days=5 * 365):
        style, unit = "%b %Y", "month"
        start, step = first.replace(day=1, hour=0, minute=0, second=0), None
    else:
        style, unit = "%Y", "year"
        start, step = first.replace(month=1, day=1, hour=0, minute=0, second=0), None
    labels = []
    while start <= last:
        labels.append(start.strftime(style))
        if step:
            start += step
        elif unit == "month":
            start = (start + timedelta(days=32)).replace(day=1)
        else:
            start = start.replace(year=start.year + 1)
    counts = dict.fromkeys(labels, 0)
    for when in times:
        counts[when.strftime(style)] += 1
    return unit, list(counts.items())


def scale(highest):
    """Round axis marks for the chart."""
    step = 1
    while highest / step > 4:
        step = step * 2 if str(step)[0] in "15" else step * 5 // 2
    return list(range(0, highest + step, step))


def chart(bars):
    width, height, left, bottom = 1060, 240, 46, 210
    marks = scale(max(count for _, count in bars))
    slot = (width - left) / len(bars)
    bar = min(24, max(1, slot - 2))
    every = -(-len(bars) // 10)                            # about ten labels at most
    parts = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Events over time">']
    for mark in marks:
        y = bottom - mark / marks[-1] * 190
        colour = "--line" if mark else "--base"
        parts.append(f'<line x1="{left}" x2="{width}" y1="{y:.1f}" y2="{y:.1f}" stroke="var({colour})"/>'
                     f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end">{mark:,}</text>')
    for index, (label, count) in enumerate(bars):
        x, tall = left + index * slot, count / marks[-1] * 190
        centre = x + slot / 2
        shape = ""
        if count:
            round_ = min(4, bar / 2, tall)
            a, b, top = centre - bar / 2, centre + bar / 2, bottom - tall
            shape = (f'<path class="bar" fill="var(--bar)" d="M{a:.1f} {bottom}V{top + round_:.1f}'
                     f'Q{a:.1f} {top:.1f} {a + round_:.1f} {top:.1f}H{b - round_:.1f}'
                     f'Q{b:.1f} {top:.1f} {b:.1f} {top + round_:.1f}V{bottom}Z"/>')
        parts.append(f'<g><title>{escape(label)}: {count:,} event{"" if count == 1 else "s"}</title>{shape}'
                     f'<rect class="hit" x="{x:.1f}" y="20" width="{slot:.1f}" height="190"/></g>')
        if index % every == 0:
            # Keep the first and last labels inside the picture.
            anchor = "start" if centre < left + 34 else "end" if centre > width - 34 else "middle"
            place = left if anchor == "start" else width if anchor == "end" else centre
            parts.append(f'<text x="{place:.1f}" y="{height - 10}" text-anchor="{anchor}">{escape(label)}</text>')
    return "".join(parts) + "</svg>"


def table(headings, rows):
    head = "".join(f"<th>{escape(heading)}</th>" for heading in headings)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"


def write_html(db, path):
    settings = dict(db.execute("SELECT name, value FROM settings").fetchall())
    evidence = db.execute("SELECT e.*, (SELECT COUNT(*) FROM events WHERE evidence_id = e.id) AS events "
                          "FROM evidence e ORDER BY path").fetchall()
    findings = db.execute("SELECT f.*, (SELECT COUNT(*) FROM finding_events WHERE finding_id = f.id) "
                          "AS events FROM findings f ORDER BY id").fetchall()
    total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    links = {}
    for row in db.execute("SELECT * FROM finding_events ORDER BY finding_id"):
        links.setdefault(row["event_id"], []).append(str(row["finding_id"]))

    out = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
           '<meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>Case report</title><style>{STYLE}</style></head><body><main><h1>Case report</h1>",
           f'<p class="soft">{total:,} events from {len(evidence)} files. All times are in UTC.</p>']

    out.append('<h2>Findings</h2><div class="card">')
    for row in findings:
        technique = f" (MITRE ATT&amp;CK {escape(row['technique'])})" if row["technique"] else ""
        out.append(f'<div class="finding"><span class="level" style="--dot:var(--{row["severity"]})">'
                   f'{row["severity"].capitalize()}</span><div><b>{escape(row["title"])}</b>'
                   f'{escape(row["detail"])}{technique}<p><button type="button" data-show="{row["id"]}">'
                   f'Show {row["events"]:,} event{"" if row["events"] == 1 else "s"}</button></p></div></div>')
    out.append("<p>No rule matched. That does not mean nothing happened.</p>" if not findings else "")
    out.append('<p class="soft">Findings are leads to check. They are not proof.</p></div>')

    if total:
        times = [datetime.strptime(row[0], "%Y-%m-%dT%H:%M:%SZ") for row in db.execute("SELECT time FROM events")]
        unit, bars = buckets(times)
        out.append(f'<h2>Events per {unit}</h2><div class="card">{chart(bars)}</div>')

    # Every flagged event is kept, then the earliest others up to the limit.
    events = db.execute(
        "SELECT v.*, e.path FROM events v JOIN evidence e ON v.evidence_id = e.id "
        "ORDER BY v.id NOT IN (SELECT event_id FROM finding_events), v.time, v.id LIMIT ?",
        (max(ROW_LIMIT, len(links)),)).fetchall()
    events.sort(key=lambda row: (row["time"], row["id"]))
    kinds = "".join(f"<option>{escape(row[0])}</option>" for row in
                    db.execute("SELECT DISTINCT kind FROM events ORDER BY kind"))
    out.append('<h2 id="timeline">Timeline</h2>')
    if len(events) < total:
        out.append(f"<p>This page shows {len(events):,} of {total:,} events, including every flagged one. "
                   "Use the export command for all of them.</p>")
    out.append('<div class="card"><div class="filters"><input id="search" type="search" '
               'placeholder="Search the timeline" aria-label="Search the timeline">'
               f'<select id="kind" aria-label="Kind of event"><option value="">All kinds</option>{kinds}</select>'
               '<label><input id="flagged" type="checkbox"> Flagged only</label>'
               '<button id="clear" type="button">Clear</button></div><p id="shown" class="soft"></p><div id="events">')
    out.append(table(["Time (UTC)", "Kind", "Action", "Actor", "Detail", "Source"], [
        f'<tr data-kind="{escape(row["kind"])}" data-findings="{" ".join(links.get(row["id"], []))}">'
        f'<td class="nowrap">{escape(row["time"][:-1].replace("T", " "))}</td><td>{escape(row["kind"])}</td>'
        f'<td>{escape(row["action"])}</td><td>{escape(row["actor"])}</td><td>{escape(row["detail"])}</td>'
        f'<td>{escape(row["path"])}, {escape(row["record"])}</td></tr>' for row in events]))
    out.append("</div></div>")

    out.append('<h2>Evidence</h2><div class="card">')
    out.append(table(["File", "Bytes", "Events", "SHA-256", "Notes"], [
        f'<tr><td>{escape(row["path"])}</td><td>{row["size"]:,}</td><td>{row["events"]:,}</td>'
        f'<td class="hash">{row["sha256"]}</td>'
        f'<td>{escape(row["note"] or ("" if row["parser"] else "not a supported file, hashed only"))}</td></tr>'
        for row in evidence]))
    out.append('</div><h2>Case settings</h2><div class="card">')
    out.append(table(["Setting", "Value"], [f"<tr><td>{escape(name)}</td><td>{escape(value)}</td></tr>"
                                            for name, value in settings.items()]))
    out.append(f"</div></main><script>{SCRIPT if total else ''}</script></body></html>")
    with open(path, "w", encoding="utf-8", errors="replace") as handle:
        handle.write("".join(out))


def safe_cell(value):
    """Stop a spreadsheet from running evidence text as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def write_csv(db, path):
    rows = db.execute("SELECT v.time, v.kind, v.action, v.actor, v.detail, e.path, v.record "
                      "FROM events v JOIN evidence e ON v.evidence_id = e.id ORDER BY v.time, v.id")
    with open(path, "w", newline="", encoding="utf-8-sig", errors="replace") as handle:
        writer = csv.writer(handle)
        writer.writerow(["time_utc", "kind", "action", "actor", "detail", "evidence", "record"])
        writer.writerows([safe_cell(value) for value in row] for row in rows)

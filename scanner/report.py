"""Render findings as a self-contained HTML report."""

from datetime import datetime, timezone
from html import escape

SEVERITY_ORDER = ["critical", "high", "medium", "low"]

SEVERITY_STYLES = {
    "critical": ("#ff0000", "#fecaca"),
    "high":     ("#ea580c", "#fed7aa"),
    "medium":   ("#eab308", "#fef9c3"),
    "low":      ("#2563eb", "#bfdbfe"),
}

def render(tenant, findings, output_path):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    by_sev = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        by_sev[f.severity] += 1

    by_app = {}
    for f in findings:
        by_app.setdefault((f.app_id, f.display_name), []).append(f)

    apps_sorted = sorted(
        by_app.items(),
        key=lambda kv: (
            min(SEVERITY_ORDER.index(f.severity) for f in kv[1]),
            kv[0][1].lower(),
        ),
    )

    parts = [_HEAD.format(now=escape(now))]
    parts.append(_summary(tenant, by_sev, len(findings)))

    if not findings:
        parts.append('<p class="empty">No findings. Tenant is clean.</p>')
    else:
        parts.append('<div class="findings">')
        for (app_id, name), fs in apps_sorted:
            parts.append(_app_block(app_id, name, fs))
        parts.append('</div>')

    parts.append(_FOOT)

    with open(output_path, "w") as fp:
        fp.write("".join(parts))


def _summary(tenant, by_sev, total):
    counts = "".join(
        f'<div class="stat sev-{s}"><span class="n">{by_sev[s]}</span>'
        f'<span class="l">{s}</span></div>'
        for s in SEVERITY_ORDER if by_sev[s]
    )
    return f"""
      <section class="summary">
        <div class="meta">
          <div><span class="n">{len(tenant.applications)}</span><span class="l">applications</span></div>
          <div><span class="n">{len(tenant.service_principals)}</span><span class="l">service principals</span></div>
          <div><span class="n">{len(tenant.ownerless_app_ids)}</span><span class="l">ownerless apps</span></div>
          <div><span class="n">{len(tenant.sign_in_activity)}</span><span class="l">sign-in records</span></div>
        </div>
        <div class="tally">
          <div class="total"><span class="n">{total}</span><span class="l">findings</span></div>
          {counts}
        </div>
      </section>
    """


def _app_block(app_id, name, findings):
    top = min(SEVERITY_ORDER.index(f.severity) for f in findings)
    top_sev = SEVERITY_ORDER[top]

    rows = "".join(
        f'<li class="sev-{f.severity}">'
        f'<span class="pill">{f.severity}</span>'
        f'<div class="row"><span class="rule">{escape(f.rule)}</span>'
        f'<span class="detail">{escape(f.detail)}</span></div>'
        f'</li>'
        for f in sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
    )

    return f"""
      <article class="app sev-{top_sev}">
        <header>
          <h2>{escape(name)}</h2>
          <code>{escape(app_id)}</code>
        </header>
        <ul>{rows}</ul>
      </article>
    """


_HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Entra Workload Identity Scan</title>
<style>
  :root {{
    --bg: #f8fafc; --card: #fff; --border: #e2e8f0;
    --text: #0f172a; --muted: #64748b;
    --sev-critical: #ff0000;
    --sev-high: #ea580c;
    --sev-medium: #eab308;
    --sev-low: #2563eb;

    --bg-critical: #fecaca;
    --bg-high: #fed7aa;
    --bg-medium: #fef9c3;
    --bg-low: #bfdbfe;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5; }}
  main {{ max-width: 1100px; margin: 0 auto; padding: 2rem 1.5rem 4rem; }}
  h1 {{ margin: 0 0 0.25rem; font-size: 1.5rem; }}
  .ts {{ color: var(--muted); font-size: 0.875rem; margin: 0 0 2rem; }}
  .summary {{ display: grid; gap: 1rem; grid-template-columns: 1fr; margin-bottom: 2rem; }}
  @media (min-width: 720px) {{ .summary {{ grid-template-columns: 1fr 1fr; }} }}
  .meta, .tally {{ display: flex; flex-wrap: wrap; gap: 0.5rem;
    background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1rem; }}
  .meta > div, .tally > div {{ flex: 1 1 auto; min-width: 6rem; padding: 0.5rem 0.75rem; }}
  .n {{ display: block; font-size: 1.5rem; font-weight: 600; }}
  .l {{ display: block; font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .total .n {{ color: var(--text); }}
  .stat.sev-critical .n {{ color: var(--sev-critical); }}
  .stat.sev-high .n {{ color: var(--sev-high); }}
  .stat.sev-medium .n {{ color: var(--sev-medium); }}
  .stat.sev-low .n {{ color: var(--sev-low); }}
  .findings {{ display: flex; flex-direction: column; gap: 1rem; }}
  .app {{ background: var(--card); border: 1px solid var(--border); border-left: 4px solid;
    border-radius: 12px; padding: 1.25rem 1.5rem; }}
  .app.sev-critical {{ border-left-color: var(--sev-critical); }}
  .app.sev-high {{ border-left-color: var(--sev-high); }}
  .app.sev-medium {{ border-left-color: var(--sev-medium); }}
  .app.sev-low {{ border-left-color: var(--sev-low); }}
  .app header {{ display: flex; justify-content: space-between; align-items: baseline;
    gap: 1rem; flex-wrap: wrap; margin-bottom: 0.75rem; }}
  .app h2 {{ margin: 0; font-size: 1.1rem; }}
  .app code {{ font-size: 0.75rem; color: var(--muted); font-family: ui-monospace, monospace; }}
  .app ul {{ margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 0.5rem; }}
  .app li {{ display: flex; gap: 0.75rem; align-items: flex-start;
    padding: 0.625rem 0.875rem; border-radius: 8px; }}
  .app li.sev-critical {{ background: var(--bg-critical); }}
  .app li.sev-high {{ background: var(--bg-high); }}
  .app li.sev-medium {{ background: var(--bg-medium); }}
  .app li.sev-low {{ background: var(--bg-low); }}
  .pill {{ display: inline-block; font-size: 0.7rem; font-weight: 600; text-transform: uppercase;
    letter-spacing: 0.05em; padding: 0.125rem 0.5rem; border-radius: 999px; white-space: nowrap; }}
  .sev-critical .pill {{ background: var(--sev-critical); color: white; }}
  .sev-high .pill {{ background: var(--sev-high); color: white; }}
  .sev-medium .pill {{ background: var(--sev-medium); color: white; }}
  .sev-low .pill {{ background: var(--sev-low); color: white; }}
  .row {{ display: flex; flex-direction: column; gap: 0.125rem; flex: 1; }}
  .rule {{ font-family: ui-monospace, monospace; font-size: 0.8rem; color: var(--muted); }}
  .detail {{ font-size: 0.9375rem; }}
  .empty {{ text-align: center; padding: 3rem; color: var(--muted); }}
</style>
</head>
<body>
<main>
  <h1>Entra Workload Identity Scan</h1>
  <p class="ts">{now}</p>
"""

_FOOT = """
</main>
</body>
</html>
"""

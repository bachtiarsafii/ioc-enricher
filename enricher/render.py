"""Render enrichment results as Markdown (default) or JSON.

Row shape (dict):
    indicator, kind, source, verdict (Low/Medium/High/Unknown),
    score (display string), detail (free text).
"""

import json


def render_markdown(rows, title="IoC enrichment"):
    lines = [f"# {title}", "", "| Indicator | Type | Source | Verdict | Score | Detail |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(
            f"| {r.get('indicator', '')} | {r.get('kind', '')} | {r.get('source', '')} "
            f"| {r.get('verdict', '')} | {r.get('score', '')} | {r.get('detail', '')} |"
        )
    lines.append("")
    lines.append("_Sample data is SYNTHETIC unless the row says otherwise. "
                 "Verify before acting on any indicator._")
    return "\n".join(lines) + "\n"


def render_json(rows):
    return json.dumps({"indicators": rows}, indent=2) + "\n"

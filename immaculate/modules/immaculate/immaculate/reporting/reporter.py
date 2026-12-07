
import json
import re

from pathlib import Path
from datetime import datetime, timezone
from html import escape


SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note"
}


def create_sarif(target, findings):
    rules = {}
    results = []

    for index, item in enumerate(findings):
        rule_id = re.sub(
            r"[^a-zA-Z0-9_.-]",
            "_",
            str(item.get("title", "finding"))
        )

        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {
                    "text": str(item.get("title", "Security finding"))
                },
                "help": {
                    "text": str(
                        item.get("recommendation", "Review finding.")
                    )
                }
            }

        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVELS.get(
                item.get("severity", "INFO"),
                "note"
            ),
            "message": {
                "text": (
                    f"{item.get('title', 'Finding')}. "
                    f"Evidence: {item.get('evidence', 'Unavailable')}. "
                    f"Recommendation: "
                    f"{item.get('recommendation', 'Review manually.')}"
                )
            },
            "properties": {
                "severity": item.get("severity", "INFO"),
                "module": item.get("module", "UNKNOWN"),
                "confidence": item.get("confidence", "Unknown")
            }
        })

    return {
        "$schema": (
            "https://json.schemastore.org/sarif-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "IMMACULATE",
                    "version": "3.2.0",
                    "informationUri": (
                        "https://github.com/YOUR_USERNAME/IMMACULATE"
                    ),
                    "rules": list(rules.values())
                }
            },
            "invocations": [{
                "executionSuccessful": True
            }],
            "properties": {
                "target": target or "Local source assessment"
            },
            "results": results
        }]
    }


def save_report(target, findings):
    output = Path("reports")
    output.mkdir(exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S"
    )

    target_name = target or "Local source assessment"

    json_path = output / f"immaculate_{stamp}.json"
    html_path = output / f"immaculate_{stamp}.html"
    sarif_path = output / f"immaculate_{stamp}.sarif"

    report = {
        "tool": "IMMACULATE",
        "version": "3.2.0",
        "target": target_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "findings": findings
    }

    json_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    sarif_path.write_text(
        json.dumps(
            create_sarif(target_name, findings),
            indent=4
        ),
        encoding="utf-8"
    )

    rows = ""

    for item in findings:
        cells = [
            "severity",
            "module",
            "title",
            "evidence",
            "confidence",
            "recommendation"
        ]

        rows += "<tr>" + "".join(
            f"<td>{escape(str(item.get(key, '')))}</td>"
            for key in cells
        ) + "</tr>"

    html_document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IMMACULATE V3.2 Report</title>
<style>
body {{
    background: #080b12;
    color: #e7edf8;
    font-family: Arial, sans-serif;
    padding: 25px;
}}
h1 {{ color: #55c9ff; }}
table {{
    width: 100%;
    border-collapse: collapse;
}}
th, td {{
    padding: 12px;
    border: 1px solid #29364b;
    text-align: left;
    overflow-wrap: anywhere;
}}
th {{ background: #152137; }}
tr:nth-child(even) {{ background: #101827; }}
</style>
</head>
<body>
<h1>IMMACULATE V3.2</h1>
<p>Blockchain & Web Application Security Assessment</p>
<p>Target: {escape(str(target_name))}</p>
<p>Total findings: {len(findings)}</p>
<table>
<thead>
<tr>
<th>Severity</th>
<th>Module</th>
<th>Finding</th>
<th>Evidence</th>
<th>Confidence</th>
<th>Recommendation</th>
</tr>
</thead>
<tbody>{rows}</tbody>
</table>
<p>Automated findings require manual verification.</p>
</body>
</html>
"""

    html_path.write_text(
        html_document,
        encoding="utf-8"
    )

    return json_path, html_path, sarif_path

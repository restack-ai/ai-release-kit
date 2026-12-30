"""Render one monitor report as a standalone offline page."""
import base64
import hashlib
import json
from pathlib import Path

TEMPLATE = Path(__file__).with_name("dashboard.html")


def render(report):
    page = TEMPLATE.read_text(encoding="utf-8")
    policy = "default-src 'none'; base-uri 'none'; form-action 'none'"
    for tag in ("script", "style"):
        body = page.split(f"<{tag}>")[1].split(f"</{tag}>")[0]
        checksum = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        policy += f"; {tag}-src 'sha256-{checksum}'"
    # Without "<" the report cannot close its script element. JSON.parse restores it.
    data = json.dumps(report, sort_keys=True, allow_nan=False).replace("<", "\\u003c")
    return page.replace("{{policy}}", policy).replace("{{report}}", data).encode()

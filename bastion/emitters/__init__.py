"""Report emitters: JSON, self-contained HTML, and SARIF 2.1.0.

Every emitter renders the *same* report object and must agree on counts. All
three are deterministic: identical input produces byte-identical output, with
the single top-level scan timestamp as the only exception.
"""

from __future__ import annotations

from bastion.emitters.html_emitter import render_html
from bastion.emitters.json_emitter import render_json
from bastion.emitters.sarif_emitter import render_sarif

__all__ = ["render_html", "render_json", "render_sarif"]

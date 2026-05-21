"""Export scan results as plain text."""

import os
from datetime import datetime
from typing import List

from scankey.scanners.base import ScanResult


class TextExporter:
    """Export scan results to a well-formatted text file."""

    def __init__(self, output_dir: str = "."):
        self.output_dir = output_dir

    def export(self, results: List[ScanResult], filename: str = "") -> str:
        """Export results to a .txt file. Returns the file path."""
        if not filename:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"scankey_results_{ts}.txt"

        filepath = os.path.join(self.output_dir, filename)
        lines = self._render(results)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return filepath

    def _render(self, results: List[ScanResult]) -> List[str]:
        """Render results as lines of text."""
        out = []

        by_platform = {}
        for r in results:
            by_platform.setdefault(r.platform, []).append(r)

        out.append("=" * 72)
        out.append("  SCANKEY — Exposed AI API Key Scan Report")
        out.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}")
        out.append(f"  Total findings: {len(results)}")
        out.append("=" * 72)
        out.append("")

        for platform, items in sorted(by_platform.items()):
            out.append(f"── Platform: {platform.upper()} ({len(items)} findings) ──")
            out.append("")
            for i, r in enumerate(items, 1):
                out.append(f"  [{i}] {r.pattern.provider} — {r.pattern.name}")
                out.append(f"      Severity  : {r.pattern.severity.upper()}")
                out.append(f"      Key (redacted): {r.redact_key()}")
                out.append(f"      Repo      : {r.repo_full_name}")
                out.append(f"      URL       : {r.repo_url}")
                out.append(f"      File      : {r.file_path}")
                if r.line_number:
                    out.append(f"      Line      : {r.line_number}")
                if r.context:
                    out.append(f"      Context   : {r.context[:120]}")
                out.append(f"      Found at  : {r.found_at}")
                out.append("")
            out.append("")

        # Summary
        out.append("─" * 72)
        out.append("  Summary by Provider")
        out.append("─" * 72)
        by_provider = {}
        for r in results:
            by_provider[r.pattern.provider] = by_provider.get(r.pattern.provider, 0) + 1
        for provider, count in sorted(by_provider.items(), key=lambda x: -x[1]):
            out.append(f"  {provider:<30s} : {count:>4d}")

        by_severity = {}
        for r in results:
            by_severity[r.pattern.severity] = by_severity.get(r.pattern.severity, 0) + 1
        out.append("")
        out.append("  Severity Breakdown:")
        for sev in ("critical", "high", "medium", "low"):
            count = by_severity.get(sev, 0)
            out.append(f"    {sev:<8s} : {count:>4d}")

        out.append("")
        out.append("=" * 72)
        out.append("  End of Report")
        out.append("=" * 72)
        return out

"""Export scan results as JSON."""

import json
import os
from datetime import datetime
from typing import List

from scankey.scanners.base import ScanResult


class JsonExporter:
    """Export scan results to a JSON file."""

    def __init__(self, output_dir: str = ".", redact_keys: bool = True):
        self.output_dir = output_dir
        self.redact_keys = redact_keys

    def export(self, results: List[ScanResult], filename: str = "") -> str:
        """Export results to a .json file. Returns the file path."""
        if not filename:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"scankey_results_{ts}.json"

        filepath = os.path.join(self.output_dir, filename)
        data = self._build_json(results)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return filepath

    def _build_json(self, results: List[ScanResult]) -> dict:
        items = []
        for r in results:
            item = r.to_dict()
            if self.redact_keys:
                item["match"] = r.redact_key()
            items.append(item)

        return {
            "scan_metadata": {
                "generated_at": datetime.now().isoformat(),
                "total_findings": len(results),
                "tool": "scankey",
            },
            "findings": items,
        }

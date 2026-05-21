"""Export scan results as CSV."""

import csv
import os
from datetime import datetime
from typing import List

from scankey.scanners.base import ScanResult


class CsvExporter:
    """Export scan results to a CSV file."""

    FIELDNAMES = [
        "provider", "key_type", "description", "severity",
        "match", "file_path", "repo_full_name", "repo_url",
        "platform", "line_number", "found_at",
    ]

    def __init__(self, output_dir: str = ".", redact_keys: bool = True):
        self.output_dir = output_dir
        self.redact_keys = redact_keys

    def export(self, results: List[ScanResult], filename: str = "") -> str:
        """Export results to a .csv file. Returns the file path."""
        if not filename:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"scankey_results_{ts}.csv"

        filepath = os.path.join(self.output_dir, filename)
        with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=self.FIELDNAMES)
            writer.writeheader()
            for r in results:
                row = r.to_dict()
                if self.redact_keys:
                    row["match"] = r.redact_key()
                writer.writerow({k: row.get(k, "") for k in self.FIELDNAMES})
        return filepath

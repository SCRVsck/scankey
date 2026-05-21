"""Base scanner interface for code-hosting platforms."""

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Optional

from scankey.patterns import KeyPattern, compile_patterns


@dataclass
class ScanResult:
    """A single detected API key finding."""

    pattern: KeyPattern
    match: str
    file_path: str
    repo_full_name: str
    repo_url: str
    platform: str
    line_number: Optional[int] = None
    context: str = ""
    found_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict:
        return {
            "provider": self.pattern.provider,
            "key_type": self.pattern.name,
            "description": self.pattern.description,
            "severity": self.pattern.severity,
            "match": self.match,
            "file_path": self.file_path,
            "repo_full_name": self.repo_full_name,
            "repo_url": self.repo_url,
            "platform": self.platform,
            "line_number": self.line_number,
            "context": self.context,
            "found_at": self.found_at,
        }

    def redact_key(self) -> str:
        """Return match with middle section redacted."""
        s = self.match
        if len(s) <= 12:
            return s[:4] + "****" + s[-4:]
        return s[:6] + "****" + s[-6:]


class BaseScanner(ABC):
    """Abstract base for platform-specific code scanners."""

    platform_name: str = "base"

    def __init__(
        self,
        token: Optional[str] = None,
        patterns: Optional[List[KeyPattern]] = None,
        max_results_per_query: int = 100,
    ):
        self.token = token
        self.patterns = patterns
        self._compiled = compile_patterns(patterns)
        self.max_results_per_query = max_results_per_query

    @abstractmethod
    def search(self, query: str) -> Iterator[ScanResult]:
        """Search code on the platform and yield ScanResult for matches."""
        ...

    # Patterns with premium prefix: these beat generic patterns on overlap
    PRIORITY_PREFIXES = frozenset({
        "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-ant-api03-", "sk-ant-admin-",
        "sk-ant-", "hf_", "hf_org_", "r8_", "gsk_", "pplx-", "jina_", "vo-",
        "fw_", "esecret_", "AIza",
    })

    @staticmethod
    def _has_priority_prefix(s: str) -> bool:
        return any(s.startswith(p) for p in BaseScanner.PRIORITY_PREFIXES)

    def scan_text(
        self,
        text: str,
        file_path: str,
        repo_full_name: str,
        repo_url: str,
        line_offset: int = 1,
    ) -> List[ScanResult]:
        """Scan a block of text for API key patterns with dedup."""
        results = []
        lines = text.split("\n")
        for i, line in enumerate(lines):
            line_results = []
            for pattern, compiled in self._compiled:
                for m in compiled.finditer(line):
                    match_text = m.group(0)
                    if self._is_likely_false_positive(line):
                        continue
                    if len(match_text) < 12:
                        continue
                    line_results.append(
                        ScanResult(
                            pattern=pattern,
                            match=match_text,
                            file_path=file_path,
                            repo_full_name=repo_full_name,
                            repo_url=repo_url,
                            platform=self.platform_name,
                            line_number=line_offset + i,
                            context=line.strip(),
                        )
                    )
            results.extend(self._dedup_matches(line_results))
        return results

    def _dedup_matches(self, matches: List[ScanResult]) -> List[ScanResult]:
        """Filter overlapping/duplicate matches: keep higher-specificity patterns."""
        if len(matches) <= 1:
            return matches

        # Group by match text; keep the most specific pattern per match text
        by_text = {}
        for m in matches:
            key = m.match
            if key in by_text:
                existing = by_text[key]
                # Keep the one with the more specific (longer) pattern regex
                if len(m.pattern.regex) > len(existing.pattern.regex):
                    by_text[key] = m
            else:
                by_text[key] = m

        # Now filter substring overlaps: if M1.match in M2.match and M2 has priority prefix but M1 doesn't, drop M1
        kept = list(by_text.values())
        filtered = []
        for m in kept:
            has_prefix = self._has_priority_prefix(m.match)
            drop = False
            for other in kept:
                if other is m:
                    continue
                # If m's text is a proper substring of a priority-prefix match, drop m
                if (m.match in other.match or other.match in m.match):
                    other_has = self._has_priority_prefix(other.match)
                    if other_has and not has_prefix:
                        drop = True
                        break
                    # Both have prefix or both don't — keep the longer match
                    if other_has == has_prefix and len(other.match) > len(m.match):
                        drop = True
                        break
            if not drop:
                filtered.append(m)
        return filtered

    def _is_likely_false_positive(self, line: str) -> bool:
        """Heuristic to filter out common false positives."""
        low = line.lower()
        placeholders = {
            "your-api-key", "your_api_key", "<api_key>", "${api_key}",
            "your-key", "example-key", "api_key_here", "api-key-here",
            "sk-your-", "sk-proj-your-", "sk-proj-...", "sk-...",
            "sk-xxxx", "sk-proj-xxxx",
        }
        if any(p in low for p in placeholders):
            return True
        if low.startswith(("import ", "from ", "//", "#", "/*", "*", "<!--")):
            if any(kw in low for kw in ("example", "placeholder", "test", "mock", "fake")):
                return True
        return False

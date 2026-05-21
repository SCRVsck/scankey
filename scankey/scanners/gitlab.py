"""GitLab code search scanner."""

import time
import urllib.parse
from typing import Iterator, List, Optional

import httpx

from scankey.scanners.base import BaseScanner, ScanResult
from scankey.patterns import KeyPattern


class GitLabScanner(BaseScanner):
    """Scans GitLab for exposed AI API keys using GitLab REST API."""

    platform_name = "gitlab"

    DEFAULT_BASE_URL = "https://gitlab.com/api/v4"

    def __init__(
        self,
        token: Optional[str] = None,
        base_url: str = DEFAULT_BASE_URL,
        max_results_per_query: int = 100,
        max_pages: int = 10,
        delay: float = 1.0,
    ):
        super().__init__(token=token, max_results_per_query=max_results_per_query)
        self.max_pages = max_pages
        self.delay = delay
        self.api_base = base_url
        self._client = httpx.Client(
            base_url=self.api_base,
            headers=self._build_headers(),
            timeout=30.0,
            follow_redirects=True,
        )

    def _build_headers(self) -> dict:
        headers = {
            "Accept": "application/json",
            "User-Agent": "scankey/1.0",
        }
        if self.token:
            headers["PRIVATE-TOKEN"] = self.token
        return headers

    def search(self, query: str) -> Iterator[ScanResult]:
        """Search GitLab projects via the search API."""
        page = 1
        per_page = min(self.max_results_per_query, 100)

        while page <= self.max_pages:
            params = {
                "scope": "blobs",
                "search": query,
                "per_page": per_page,
                "page": page,
            }
            try:
                resp = self._client.get("/search", params=params)
            except httpx.RequestError as e:
                print(f"  [gitlab] Request error: {e}")
                break

            if resp.status_code == 429:
                print("  [gitlab] Rate limited. Waiting 30s...")
                time.sleep(30)
                continue
            if resp.status_code != 200:
                print(f"  [gitlab] HTTP {resp.status_code}: {resp.text[:200]}")
                break

            items = resp.json()
            if not items:
                break

            for item in items:
                repo_name = item.get("project_id", "unknown")
                repo_url = item.get("web_url", "")
                file_path = item.get("filename", item.get("path", ""))
                data = item.get("data", "")

                if not data:
                    continue

                for result in self.scan_text(
                    data, file_path, str(repo_name), repo_url,
                ):
                    yield result

            page += 1
            if page <= self.max_pages:
                time.sleep(self.delay)

    def search_queries(self, queries: List[str]) -> Iterator[ScanResult]:
        """Run multiple queries, deduplicating results."""
        seen = set()
        for q in queries:
            for result in self.search(q):
                key = (result.match, result.repo_full_name, result.file_path)
                if key not in seen:
                    seen.add(key)
                    yield result

    def close(self):
        self._client.close()

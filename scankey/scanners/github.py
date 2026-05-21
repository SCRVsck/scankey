"""GitHub code search scanner."""

import time
from typing import Iterator, List, Optional

import httpx

from scankey.scanners.base import BaseScanner, ScanResult


class GitHubScanner(BaseScanner):
    """Scans GitHub for exposed AI API keys using GitHub Code Search API."""

    platform_name = "github"

    BASE_URL = "https://api.github.com"
    SEARCH_URL = "https://api.github.com/search/code"

    def __init__(
        self,
        token: Optional[str] = None,
        max_results_per_query: int = 100,
        max_pages: int = 10,
        delay: float = 2.0,
    ):
        super().__init__(token=token, max_results_per_query=max_results_per_query)
        self.max_pages = max_pages
        self.delay = delay
        self._client = httpx.Client(
            base_url=self.BASE_URL,
            headers=self._build_headers(),
            timeout=30.0,
            follow_redirects=True,
        )

    def _build_headers(self) -> dict:
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "scankey/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def search(self, query: str) -> Iterator[ScanResult]:
        """Search GitHub code with the given query string."""
        page = 1
        per_page = min(self.max_results_per_query, 100)

        while page <= self.max_pages:
            params = {"q": query, "per_page": per_page, "page": page}
            try:
                resp = self._client.get("/search/code", params=params)
            except httpx.RequestError as e:
                print(f"  [github] Request error: {e}")
                break

            if resp.status_code == 403:
                print("  [github] Rate limited. Waiting 60s...")
                time.sleep(60)
                continue
            if resp.status_code == 422:
                print(f"  [github] Query too complex or invalid: {query[:80]}...")
                break
            if resp.status_code != 200:
                print(f"  [github] HTTP {resp.status_code}: {resp.text[:200]}")
                break

            data = resp.json()
            items = data.get("items", [])
            if not items:
                break

            for item in items:
                repo = item.get("repository", {})
                repo_name = repo.get("full_name", "unknown")
                repo_url = repo.get("html_url", "")
                file_path = item.get("path", "")
                file_url = item.get("html_url", "")

                gh_file_url = item.get("url", "")
                content_text = self._fetch_file_content(gh_file_url)
                if not content_text:
                    continue

                for result in self.scan_text(
                    content_text, file_path, repo_name, repo_url,
                ):
                    yield result

            page += 1
            if page <= self.max_pages:
                time.sleep(self.delay)

    def search_queries(self, queries: List[str]) -> Iterator[ScanResult]:
        """Run multiple queries sequentially, deduplicating by match text."""
        seen = set()
        for q in queries:
            for result in self.search(q):
                key = (result.match, result.repo_full_name, result.file_path)
                if key not in seen:
                    seen.add(key)
                    yield result

    def _fetch_file_content(self, url: str) -> Optional[str]:
        """Fetch raw file content from GitHub API."""
        try:
            resp = self._client.get(url)
        except httpx.RequestError:
            return None
        if resp.status_code != 200:
            return None
        data = resp.json()
        content = data.get("content", "")
        import base64
        try:
            return base64.b64decode(content).decode("utf-8", errors="replace")
        except Exception:
            return None

    def close(self):
        self._client.close()

"""Gitee (码云) code search scanner."""

import time
import urllib.parse
from typing import Iterator, List, Optional

import httpx

from scankey.scanners.base import BaseScanner, ScanResult


class GiteeScanner(BaseScanner):
    """Scans Gitee for exposed AI API keys using Gitee Open API."""

    platform_name = "gitee"

    BASE_URL = "https://gitee.com/api/v5"
    SEARCH_URL = "https://gitee.com/api/v5/search/repositories"

    def __init__(
        self,
        token: Optional[str] = None,
        max_results_per_query: int = 100,
        max_pages: int = 10,
        delay: float = 1.0,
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
            "Accept": "application/json",
            "User-Agent": "scankey/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def search(self, query: str) -> Iterator[ScanResult]:
        """Search Gitee repositories by keyword."""
        page = 1
        per_page = min(self.max_results_per_query, 100)

        while page <= self.max_pages:
            params = {
                "q": query,
                "per_page": per_page,
                "page": page,
                "order": "desc",
                "sort": "stars_count",
            }
            try:
                resp = self._client.get("/search/repositories", params=params)
            except httpx.RequestError as e:
                print(f"  [gitee] Request error: {e}")
                break

            if resp.status_code == 403:
                print("  [gitee] Rate limited. Waiting 30s...")
                time.sleep(30)
                continue
            if resp.status_code != 200:
                print(f"  [gitee] HTTP {resp.status_code}: {resp.text[:200]}")
                break

            repos = resp.json()
            if not repos:
                break

            for repo in repos:
                repo_name = repo.get("full_name", repo.get("path", "unknown"))
                repo_url = repo.get("html_url", "")
                repo_path = repo.get("path", "")

                repo_files = self._list_repo_files(repo_path)
                for file_info in repo_files:
                    file_path = file_info.get("path", "")
                    if not self._is_text_file(file_path):
                        continue
                    content = self._fetch_file_content(repo_path, file_path)
                    if not content:
                        continue
                    for result in self.scan_text(
                        content, file_path, repo_name, repo_url,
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

    def _list_repo_files(self, repo_path: str, path: str = "") -> List[dict]:
        """List files in a Gitee repository."""
        url = f"/repos/{repo_path}/contents/{path}"
        try:
            resp = self._client.get(url)
        except httpx.RequestError:
            return []
        if resp.status_code != 200:
            return []
        return resp.json() if isinstance(resp.json(), list) else [resp.json()]

    def _fetch_file_content(self, repo_path: str, file_path: str) -> Optional[str]:
        """Fetch a single file's content from Gitee."""
        url = f"/repos/{repo_path}/contents/{file_path}"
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

    @staticmethod
    def _is_text_file(path: str) -> bool:
        """Check if file path appears to be a text file."""
        text_exts = {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
            ".toml", ".env", ".cfg", ".ini", ".xml", ".html", ".css", ".scss",
            ".md", ".txt", ".sh", ".bash", ".zsh", ".go", ".rs", ".java",
            ".kt", ".swift", ".c", ".cpp", ".h", ".hpp", ".rb", ".php",
            ".pl", ".r", ".jl", ".lua", ".sql", ".graphql", ".proto",
            ".dockerfile", ".gitignore", ".editorconfig",
        }
        low = path.lower()
        return any(low.endswith(ext) for ext in text_exts)

    def close(self):
        self._client.close()

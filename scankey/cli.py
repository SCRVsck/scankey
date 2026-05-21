"""Scankey CLI -- Scan GitHub, Gitee, GitLab for exposed AI API keys."""

import os
import sys
from typing import List

import click

from scankey import __version__
from scankey.scanners.base import ScanResult
from scankey.scanners.github import GitHubScanner
from scankey.scanners.gitee import GiteeScanner
from scankey.scanners.gitlab import GitLabScanner
from scankey.exporters.text_exporter import TextExporter
from scankey.exporters.json_exporter import JsonExporter
from scankey.exporters.csv_exporter import CsvExporter


def _load_dotenv(env_file=None):
    """Load KEY=VALUE pairs from .env files into os.environ.

    Searches (first found wins):
      1. Explicit --env-file path
      2. ./.env
      3. ../.env
      4. ~/.scankey.env

    Existing OS env vars take precedence.
    Returns path of loaded file, or None.
    """
    candidates = []
    if env_file:
        candidates.append(os.path.abspath(env_file))
    candidates.extend([
        os.path.abspath(".env"),
        os.path.abspath(os.path.join("..", ".env")),
        os.path.expanduser(os.path.join("~", ".scankey.env")),
    ])

    loaded_from = None
    for cand in candidates:
        if not os.path.isfile(cand):
            continue
        loaded_from = cand
        with open(cand, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                key = key.strip()
                val = val.strip().strip("'").strip('"')
                if key and key not in os.environ:
                    os.environ[key] = val
        break

    return loaded_from


def _generate_search_queries():
    """Generate targeted search queries for code-hosting platforms."""
    queries = [
        "sk-proj-",
        "sk-svcacct-",
        "sk-ant-api03-",
        "sk-ant-admin-",
        "AIza",
        "hf_",
        "r8_",
        "gsk_",
        "pplx-",
        "jina_",
        "vo-",
        "fw_",
        "esecret_",
        "sk-admin-",
    ]

    contextual = [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GOOGLE_API_KEY",
        "COHERE_API_KEY",
        "HUGGINGFACE_API_KEY",
        "MISTRAL_API_KEY",
        "DASHSCOPE_API_KEY",
        "DEEPSEEK_API_KEY",
        "TOGETHER_API_KEY",
        "REPLICATE_API_TOKEN",
        "GROQ_API_KEY",
        "ZHIPU_API_KEY",
        "MOONSHOT_API_KEY",
    ]

    return queries + contextual


@click.group()
@click.version_option(__version__, "-v", "--version")
def cli():
    """Scankey -- Scan code-hosting platforms for exposed AI API keys."""


@cli.command()
@click.option(
    "--platform", "-p",
    default="github,gitee,gitlab",
    help="Platforms to scan (comma-separated: github,gitee,gitlab)",
)
@click.option(
    "--queries", "-q",
    multiple=True,
    help="Additional search queries (can be specified multiple times)",
)
@click.option(
    "--output-dir", "-o",
    default="./scankey_results",
    help="Output directory for result files",
)
@click.option(
    "--format", "-f", "output_formats",
    default="text,json,csv",
    help="Output formats (comma-separated: text,json,csv)",
)
@click.option(
    "--env-file", default=None,
    help="Path to .env file with API tokens",
)
@click.option(
    "--github-token", envvar="GITHUB_TOKEN", default="",
    help="GitHub API token (or set GITHUB_TOKEN env var)",
)
@click.option(
    "--gitee-token", envvar="GITEE_TOKEN", default="",
    help="Gitee API token (or set GITEE_TOKEN env var)",
)
@click.option(
    "--gitlab-token", envvar="GITLAB_TOKEN", default="",
    help="GitLab API token (or set GITLAB_TOKEN env var)",
)
@click.option(
    "--max-pages", type=int, default=10,
    help="Max pages per query per platform",
)
@click.option(
    "--max-per-page", type=int, default=100,
    help="Max results per page",
)
@click.option(
    "--no-redact", is_flag=True,
    help="Do NOT redact keys in output (use with caution!)",
)
@click.option(
    "--verbose", "-V", is_flag=True,
    help="Verbose output",
)
def scan(
    platform,
    queries,
    output_dir,
    output_formats,
    env_file,
    github_token,
    gitee_token,
    gitlab_token,
    max_pages,
    max_per_page,
    no_redact,
    verbose,
):
    """Scan for exposed AI API keys on code-hosting platforms."""

    loaded_env = _load_dotenv(env_file)
    if verbose and loaded_env:
        click.secho("Loaded tokens from: {}".format(loaded_env), fg="green")

    platforms = [p.strip().lower() for p in platform.split(",") if p.strip()]
    search_queries = _generate_search_queries()
    if queries:
        search_queries.extend(queries)

    fmt_list = [f.strip().lower() for f in output_formats.split(",") if f.strip()]

    os.makedirs(output_dir, exist_ok=True)

    all_results = []

    for plat in platforms:
        scanner = _make_scanner(
            plat, github_token, gitee_token, gitlab_token,
            max_pages, max_per_page,
        )
        if scanner is None:
            if verbose:
                click.secho(
                    "Skipping '{}': unsupported or no token.".format(plat),
                    fg="yellow",
                )
            continue

        click.secho(
            "\nScanning {} ({} queries)...".format(plat.upper(), len(search_queries)),
            fg="cyan", bold=True,
        )
        count = 0
        try:
            for result in scanner.search_queries(search_queries):
                all_results.append(result)
                count += 1
                if verbose:
                    click.echo(
                        "  [{prov}] {key}  in {repo}/{file}".format(
                            prov=result.pattern.provider,
                            key=result.redact_key(),
                            repo=result.repo_full_name,
                            file=result.file_path,
                        )
                    )
        finally:
            if hasattr(scanner, "close"):
                scanner.close()

        click.secho("  {}: {} findings".format(plat, count), fg="green")

    click.secho(
        "\nTotal findings across all platforms: {}".format(len(all_results)),
        fg="green", bold=True,
    )

    if not all_results:
        click.secho("No exposed keys found.", fg="yellow")
        return

    redact = not no_redact
    for fmt_name in fmt_list:
        if fmt_name == "text":
            path = TextExporter(output_dir).export(all_results)
        elif fmt_name == "json":
            path = JsonExporter(output_dir, redact_keys=redact).export(all_results)
        elif fmt_name == "csv":
            path = CsvExporter(output_dir, redact_keys=redact).export(all_results)
        else:
            click.secho("Unknown format: {}".format(fmt_name), fg="red")
            continue
        click.secho("  Exported: {}".format(path), fg="green")

    click.echo()
    _print_summary(all_results)


def _make_scanner(plat, github_token, gitee_token, gitlab_token, max_pages, max_per_page):
    if plat == "github":
        return GitHubScanner(
            token=github_token or None,
            max_pages=max_pages,
            max_results_per_query=max_per_page,
        )
    elif plat == "gitee":
        return GiteeScanner(
            token=gitee_token or None,
            max_pages=max_pages,
            max_results_per_query=max_per_page,
        )
    elif plat == "gitlab":
        return GitLabScanner(
            token=gitlab_token or None,
            max_pages=max_pages,
            max_results_per_query=max_per_page,
        )
    return None


def _print_summary(results):
    """Print a summary table to stdout."""
    from collections import Counter

    by_provider = Counter(r.pattern.provider for r in results)
    by_severity = Counter(r.pattern.severity for r in results)

    click.secho("Summary by Provider:", bold=True)
    for provider, count in by_provider.most_common():
        click.echo("  {:<35s} {:>5d}".format(provider, count))

    click.echo()
    click.secho("Severity Breakdown:", bold=True)
    for sev in ("critical", "high", "medium", "low"):
        count = by_severity.get(sev, 0)
        color = {
            "critical": "red", "high": "yellow",
            "medium": "cyan", "low": "white",
        }.get(sev, "white")
        click.secho("  {:<10s} {:>5d}".format(sev, count), fg=color)


if __name__ == "__main__":
    cli()

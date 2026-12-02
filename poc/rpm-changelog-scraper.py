#!/usr/bin/env python3

# THIS WHOLE THING IS AI GENERATED

"""Fetch GitHub release notes and exercise generate-rpm-changelog.py.

``--releases`` counts GitHub *releases/tags*, because release notes belong to
GitHub Releases rather than arbitrary commits. ``--releases 0`` processes every
published release returned by the GitHub Releases API.
"""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, dataclass, field
from io import StringIO
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

GITHUB_API = "https://api.github.com"
USER_AGENT = "podman-release-stress-test/1.0"
HTTP_TIMEOUT = 30
MAX_ATTEMPTS = 4
MAX_RETRY_DELAY = 30
MAX_WORKERS = 8
PER_PAGE = 100
DEFAULT_REPO = "https://github.com/podman-container-tools/podman"
GENERATOR_API = ("extract_cves", "generate_changelog_lines", "print_changelog")

HEADING_RE = re.compile(r"^\s*(#+)\s*(.*?)\s*#*\s*$")
CVE_RE = re.compile(r"\b(CVE-\d{4}-\d+)\b", re.IGNORECASE)
STANDARD_ADDRESSED_RE = re.compile(r"^\s*[-*]\s+Addresses\s+\[?CVE-\d{4}-\d+\b")
BULLET_RE = re.compile(r"^(\s*[-*]\s+)(.*)$")
BOILERPLATE_PREFIX_RE = re.compile(
    r"^(?:(?:this|the)\s+release\s+(?:also\s+)?)?(?:addresses|fixes|resolves)$",
    re.IGNORECASE,
)
LEADING_PUNCT_RE = re.compile(r"^[\s,;:()\[\]—-]+")
LEADING_CONJUNCTION_RE = re.compile(r"^(?:and|or)\s+", re.IGNORECASE)
UNSAFE_PATH_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")


class GitHubAPIError(RuntimeError):
    """An API request failed or returned an unexpected response."""


# Data containers ##############################################################

@dataclass(frozen=True)
class Options:
    """Settings shared by every release-processing worker."""

    component: str
    product: str
    normalize: bool
    use_bugzilla: bool
    output_root: Path


@dataclass(frozen=True)
class BugzillaWarning:
    cve: str
    warning: str


@dataclass
class ReleaseResult:
    tag: str
    published_at: str | None
    html_url: str | None
    normalizer_rewritten_lines: int
    cves: list[str]
    changelog_lines: list[str]
    bugzilla_warnings: list[BugzillaWarning] = field(default_factory=list)

    def metadata(self) -> dict[str, Any]:
        """JSON-safe description of the release, as written to disk."""
        return asdict(self)


# Repository / GitHub helpers# #################################################

def parse_repo(args: argparse.Namespace) -> tuple[str, str]:
    """Resolve (owner, repo) from --git-org/--git-repo or --repo."""
    if args.git_org or args.git_repo:
        if not (args.git_org and args.git_repo):
            raise ValueError("--git-org and --git-repo must be supplied together")
        owner, repo = args.git_org, args.git_repo
    else:
        raw = args.repo.strip()
        if raw.startswith(("http://", "https://")):
            parsed = urlparse(raw)
            if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
                raise ValueError("--repo URL must point to github.com")
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) < 2:
                raise ValueError("--repo must identify an owner and repository")
            owner, repo = parts[:2]
        else:
            parts = raw.strip("/").split("/")
            if len(parts) != 2:
                raise ValueError("--repo must be OWNER/REPO or a GitHub repository URL")
            owner, repo = parts

    repo = repo.removesuffix(".git")
    if not owner or not repo:
        raise ValueError("Repository owner/name cannot be empty")
    return owner, repo


def _retry_delay(exc: HTTPError, attempt: int) -> float | None:
    """Seconds to wait before retrying `exc`, or None if it is not retryable.

    Honors Retry-After and an exhausted rate-limit window, but never sleeps
    longer than MAX_RETRY_DELAY so an exhausted quota fails fast.
    """
    if exc.code in (403, 429):
        retry_after = exc.headers.get("Retry-After")
        if retry_after:
            return min(max(int(retry_after), 1), MAX_RETRY_DELAY)
        reset = exc.headers.get("X-RateLimit-Reset")
        if exc.headers.get("X-RateLimit-Remaining") == "0" and reset:
            return min(max(int(reset) - int(time.time()) + 1, 1), MAX_RETRY_DELAY)
    if exc.code >= 500:
        return 2**attempt
    return None


def github_json(url: str, token: str | None) -> Any:
    """GET a GitHub API URL and decode the JSON body, with bounded retries."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    last_error: Exception | None = None
    for attempt in range(MAX_ATTEMPTS):
        is_last = attempt == MAX_ATTEMPTS - 1
        try:
            with urlopen(Request(url, headers=headers), timeout=HTTP_TIMEOUT) as response:
                payload = response.read().decode("utf-8")
            try:
                return json.loads(payload)
            except json.JSONDecodeError as exc:
                raise GitHubAPIError(f"GitHub returned invalid JSON for {url}: {exc}") from exc
        except HTTPError as exc:
            last_error = exc
            delay = None if is_last else _retry_delay(exc, attempt)
            if delay is None:
                detail = exc.read().decode("utf-8", errors="replace")[:500]
                raise GitHubAPIError(
                    f"GitHub API returned HTTP {exc.code} for {url}: {detail}"
                ) from exc
            time.sleep(delay)
        except (URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if is_last:
                break
            time.sleep(2**attempt)

    raise GitHubAPIError(f"Could not fetch {url}: {last_error}") from last_error


def fetch_releases(
    owner: str, repo: str, limit: int, token: str | None
) -> list[dict[str, Any]]:
    """Fetch published GitHub releases, newest first; limit=0 means all."""
    releases: list[dict[str, Any]] = []
    for page in itertools.count(1):
        url = f"{GITHUB_API}/repos/{owner}/{repo}/releases?per_page={PER_PAGE}&page={page}"
        payload = github_json(url, token)
        if not isinstance(payload, list):
            raise GitHubAPIError(f"Unexpected releases response for {owner}/{repo}")
        releases.extend(item for item in payload if isinstance(item, dict))
        if len(payload) < PER_PAGE or (limit and len(releases) >= limit):
            break

    releases.sort(key=lambda item: str(item.get("published_at") or ""), reverse=True)
    return releases[:limit] if limit else releases


# Release-note normalization ###################################################

def _clean_detail(text: str) -> str:
    """Strip leading punctuation/conjunctions from text trailing a CVE id."""
    text = LEADING_PUNCT_RE.sub("", text.strip())
    if text.casefold() in {"and", "or"}:
        return ""
    return LEADING_CONJUNCTION_RE.sub("", text)


def _rewrite_cve_bullet(bullet_prefix: str, content: str, ending: str) -> list[str]:
    """Split one legacy bullet into one `Addresses CVE-...` bullet per CVE."""
    matches = list(CVE_RE.finditer(content))
    context = content[: matches[0].start()].strip(" \t,;:()[]-—")
    # "This release addresses" is implied by the new wording; keep other text.
    context = BOILERPLATE_PREFIX_RE.sub("", context).strip()

    lines = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(content)
        detail = _clean_detail(content[match.end():end])
        pieces = [piece for piece in (context if index == 0 else "", detail) if piece]
        suffix = f": {' '.join(pieces)}" if pieces else ""
        lines.append(f"{bullet_prefix}Addresses {match.group(1).upper()}{suffix}{ending}")
    return lines


def normalize_legacy_cves(release_notes: str) -> tuple[str, int]:
    """Standardize legacy CVE bullets anywhere in Markdown release notes.

    Each CVE on a legacy bullet becomes its own `- Addresses CVE-...` bullet.
    Already standardized lines and non-bullet text are preserved.

    Returns (normalized_text, number_of_rewritten_lines).
    """
    output: list[str] = []
    rewritten = 0

    for original in release_notes.splitlines(keepends=True):
        line = original.rstrip("\r\n")
        ending = original[len(line):]
        bullet = BULLET_RE.match(line)

        if (
            bullet is None
            or STANDARD_ADDRESSED_RE.match(line)
            or not CVE_RE.search(bullet.group(2))
        ):
            output.append(original)
            continue

        output.extend(_rewrite_cve_bullet(bullet.group(1), bullet.group(2), ending))
        rewritten += 1

    return "".join(output), rewritten


# Generator integration ########################################################

def load_generator(path: Path) -> ModuleType:
    """Import generate-rpm-changelog.py (hyphenated, so not importable by name)."""
    if not path.is_file():
        raise FileNotFoundError(
            f"Could not find the changelog generator at {path}. "
            "Pass its path with --generator."
        )
    spec = importlib.util.spec_from_file_location("rpm_changelog_generator", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load Python module from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in GENERATOR_API:
        if not callable(getattr(module, name, None)):
            raise AttributeError(f"{path} does not expose {name}()")
    return module


def safe_component(value: str) -> str:
    """Make `value` safe to use as a single path component."""
    return UNSAFE_PATH_CHARS_RE.sub("_", value).strip("._") or "release"


def release_dir_for(options: Options, tag: str) -> Path:
    return options.output_root / safe_component(tag)


def process_one_release(
    release: dict[str, Any], generator: ModuleType, options: Options
) -> ReleaseResult:
    """Normalize one release's notes, extract CVEs and (optionally) query Bugzilla."""
    tag = str(release.get("tag_name") or "untagged")
    body = release.get("body") or ""
    if not isinstance(body, str):
        body = str(body)

    normalized, rewritten = (
        normalize_legacy_cves(body) if options.normalize else (body, 0)
    )
    cves = generator.extract_cves(normalized, from_section=None)

    # Persist inputs before any Bugzilla lookups so that a later failure still
    # leaves the exact notes and parser output available for inspection.
    release_dir = release_dir_for(options, tag)
    release_dir.mkdir(parents=True, exist_ok=True)
    (release_dir / "release-notes.raw.md").write_text(body, encoding="utf-8")
    (release_dir / "release-notes.normalized.md").write_text(normalized, encoding="utf-8")
    (release_dir / "cves.txt").write_text("".join(f"{c}\n" for c in cves), encoding="utf-8")

    changelog_lines: list[str] = []
    warnings: list[tuple[str, Exception]] = []
    if options.use_bugzilla:
        changelog_lines, warnings = generator.generate_changelog_lines(
            cves, options.component, options.product
        )

    result = ReleaseResult(
        tag=tag,
        published_at=release.get("published_at"),
        html_url=release.get("html_url"),
        normalizer_rewritten_lines=rewritten,
        cves=cves,
        changelog_lines=changelog_lines,
        bugzilla_warnings=[BugzillaWarning(cve, str(exc)) for cve, exc in warnings],
    )
    (release_dir / "metadata.json").write_text(
        json.dumps(result.metadata(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return result


def render_release_output(
    result: ReleaseResult, generator: ModuleType, options: Options
) -> None:
    """Render generator output serially (redirect_stdout is process-global)."""
    stdout, stderr = StringIO(), StringIO()

    if options.use_bugzilla:
        version = result.tag.removeprefix("v").removeprefix("V")
        warnings = [
            (w.cve, generator.BugzillaLookupError(w.warning))
            for w in result.bugzilla_warnings
        ]
        with redirect_stdout(stdout), redirect_stderr(stderr):
            generator.print_changelog(version, result.changelog_lines, warnings)
    else:
        stdout.write("Parser-only run: Bugzilla lookups were skipped.\n")
        stdout.write(f"Release tag: {result.tag}\n")
        stdout.write(f"Extracted CVEs ({len(result.cves)}):\n")
        stdout.writelines(f"- {cve}\n" for cve in result.cves)

    release_dir = release_dir_for(options, result.tag)
    (release_dir / "changelog.stdout.txt").write_text(stdout.getvalue(), encoding="utf-8")
    (release_dir / "warnings.stderr.txt").write_text(stderr.getvalue(), encoding="utf-8")


def record_failure(options: Options, tag: str, exc: Exception) -> dict[str, str]:
    """Report a failed release and leave an error file next to its output."""
    message = f"{type(exc).__name__}: {exc}"
    print(f"  {tag}: ERROR: {exc}", file=sys.stderr)

    error_dir = options.output_root / "_errors"
    error_dir.mkdir(exist_ok=True)
    (error_dir / f"{safe_component(tag)}.txt").write_text(message + "\n", encoding="utf-8")

    release_dir = release_dir_for(options, tag)
    if release_dir.is_dir():
        (release_dir / "processing.error.txt").write_text(message + "\n", encoding="utf-8")
    return {"tag": tag, "error": message}


# CLI ##########################################################################

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Fetch GitHub release notes and run them through the supplied "
            "RPM changelog generator."
        )
    )
    parser.add_argument(
        "--repo", default=DEFAULT_REPO,
        help="GitHub repository URL or OWNER/REPO (default: Podman).",
    )
    parser.add_argument("--git-org", help="Repository owner (alternative to --repo).")
    parser.add_argument("--git-repo", help="Repository name (alternative to --repo).")
    parser.add_argument(
        "-n", "--limit", "--releases", dest="limit", type=int, default=10,
        help="number of newest GitHub releases/tags to process; 0 means all.",
    )
    parser.add_argument(
        "--generator", type=Path,
        default=Path(__file__).resolve().with_name("generate-rpm-changelog.py"),
        help="Path to the existing generate-rpm-changelog.py module.",
    )
    parser.add_argument(
        "--output-dir", type=Path, default=Path("podman-release-stress-output"),
        help="Directory for per-release output files.",
    )
    parser.add_argument(
        "--bugzilla-component", help="Bugzilla component (default: repository name)."
    )
    parser.add_argument(
        "--bugzilla-product", default="Fedora", help="Bugzilla product (default: Fedora)."
    )
    parser.add_argument(
        "--workers", type=int, default=3,
        help=f"parallel releases to process (1-{MAX_WORKERS}; default: 3).",
    )
    parser.add_argument(
        "--no-bugzilla", "--skip-bugzilla", action="store_true",
        help="only test parsing/normalization; do not query Fedora Bugzilla.",
    )
    parser.add_argument(
        "--no-normalize", action="store_true",
        help="do not rewrite legacy CVE bullets before extraction.",
    )
    parser.add_argument(
        "--token-env", default="GITHUB_TOKEN",
        help="environment variable holding an optional GitHub API token "
             "(default: GITHUB_TOKEN).",
    )
    return parser


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.limit < 0:
        parser.error("--limit/--releases must be 0 or a positive integer")
    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"--workers must be between 1 and {MAX_WORKERS}")

    try:
        owner, repo = parse_repo(args)
        generator = load_generator(args.generator.expanduser().resolve())
    except (ValueError, FileNotFoundError, ImportError, AttributeError) as exc:
        parser.error(str(exc))

    token = os.environ.get(args.token_env) or None
    output_root = args.output_dir.expanduser().resolve() / safe_component(f"{owner}-{repo}")
    output_root.mkdir(parents=True, exist_ok=True)
    options = Options(
        component=args.bugzilla_component or repo,
        product=args.bugzilla_product,
        normalize=not args.no_normalize,
        use_bugzilla=not args.no_bugzilla,
        output_root=output_root,
    )

    print(f"Fetching releases for {owner}/{repo} (limit={args.limit or 'all'}) ...")
    try:
        releases = fetch_releases(owner, repo, args.limit, token)
    except GitHubAPIError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not releases:
        print("No published releases were returned by GitHub.")
        return 0

    print(f"Processing {len(releases)} release(s) with {args.workers} worker(s) ...")
    results: list[ReleaseResult] = []
    failures: list[dict[str, str]] = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {
            executor.submit(process_one_release, release, generator, options): release
            for release in releases
        }
        for future in as_completed(futures):
            tag = str(futures[future].get("tag_name") or "untagged")
            try:
                result = future.result()
            except Exception as exc:  # keep processing the other releases
                failures.append(record_failure(options, tag, exc))
            else:
                results.append(result)
                print(
                    f"  {tag}: {len(result.cves)} CVE(s), "
                    f"{len(result.bugzilla_warnings)} Bugzilla warning(s)"
                )

    # The generator's formatter redirects the global stdout/stderr, so it must
    # run serially, outside the worker threads.
    for result in results:
        render_release_output(result, generator, options)

    results.sort(key=lambda r: r.published_at or "", reverse=True)
    summary_path = output_root / "summary.json"
    write_json(summary_path, {
        "repository": f"{owner}/{repo}",
        "processed_releases": len(results),
        "failed_releases": failures,
        "bugzilla_enabled": options.use_bugzilla,
        "normalization_enabled": options.normalize,
        "releases": [result.metadata() for result in results],
    })
    write_json(output_root / "errors.json", failures)

    print(f"\nDone: {len(results)} release(s), {len(failures)} error(s).")
    print(f"Output: {output_root}")
    print(f"Summary: {summary_path}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

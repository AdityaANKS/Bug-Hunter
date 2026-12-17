"""Jina AI Reader integration for Bug Hunter — web scraping & search for AI agents.

Provides three core capabilities powered by Jina AI's Reader API:
  - **web_read**: Convert any URL to clean, LLM-friendly markdown (r.jina.ai)
  - **web_search**: Search the web and get full-content results (s.jina.ai)
  - **web_ground**: Fact-check / ground a statement against the web (g.jina.ai)

These are registered as built-in tools available to the agent during pentesting
and OSINT reconnaissance phases.

API Documentation: https://github.com/jina-ai/reader
"""

from __future__ import annotations

import asyncio
import os
import urllib.parse
from typing import Any

# Jina Reader endpoints
JINA_READ_URL = "https://r.jina.ai/"
JINA_SEARCH_URL = "https://s.jina.ai/"
JINA_GROUND_URL = "https://g.jina.ai/"

# Limits
_MAX_CONTENT_LENGTH = 50_000  # truncate responses to avoid context overflow
_REQUEST_TIMEOUT = 30  # seconds

_MISSING_API_KEY_ERROR = (
    "[!] JINA_API_KEY is not set. Configure JINA_API_KEY in environment or .env."
)


def _get_api_key() -> str:
    """Resolve the Jina API key from environment."""
    return os.environ.get("JINA_API_KEY", "").strip()


def _build_headers(*, json_mode: bool = False, api_key: str | None = None) -> dict[str, str]:
    """Build request headers with API key and optional JSON mode."""
    resolved_key = _get_api_key() if api_key is None else api_key
    headers = {
        "Accept": "text/plain",
    }
    if resolved_key:
        headers["Authorization"] = f"Bearer {resolved_key}"
    if json_mode:
        headers["Accept"] = "application/json"
        headers["X-Return-Format"] = "markdown"
    return headers


async def web_read(url: str, *, target_selector: str = "", timeout: int = _REQUEST_TIMEOUT) -> str:
    """Read/scrape a URL and return clean markdown content.

    Uses Jina Reader's r.jina.ai endpoint which:
    - Renders JavaScript-heavy pages via headless Chrome
    - Extracts main content, strips ads/navigation
    - Converts to clean markdown suitable for LLM consumption
    - Handles PDFs, MS Office docs, and images

    Args:
        url: The URL to read/scrape
        target_selector: Optional CSS selector to focus on specific page section
        timeout: Request timeout in seconds

    Returns:
        Clean markdown content of the page
    """
    api_key = _get_api_key()
    if not api_key:
        return _MISSING_API_KEY_ERROR

    import requests

    reader_url = f"{JINA_READ_URL}{url}"
    headers = _build_headers(api_key=api_key)

    if target_selector:
        headers["X-Target-Selector"] = target_selector

    headers["X-No-Cache"] = "true"

    loop = asyncio.get_running_loop()

    def _fetch():
        try:
            resp = requests.get(reader_url, headers=headers, timeout=timeout)
            resp.raise_for_status()
            content = resp.text
            if len(content) > _MAX_CONTENT_LENGTH:
                content = content[:_MAX_CONTENT_LENGTH] + "\n\n... [content truncated]"
            return content
        except requests.exceptions.HTTPError as e:
            return f"[!] HTTP Error {e.response.status_code}: {e.response.reason}"
        except requests.exceptions.ConnectionError as e:
            return f"[!] Connection Error: {e}"
        except requests.exceptions.Timeout:
            return f"[!] Request timed out after {timeout}s"
        except Exception as e:
            return f"[!] Error reading URL: {e}"

    return await loop.run_in_executor(None, _fetch)


async def web_search(
    query: str,
    *,
    site: str = "",
    num_results: int = 5,
    timeout: int = _REQUEST_TIMEOUT,
) -> str:
    """Search the web and return full-content results as markdown.

    Uses Jina Reader's s.jina.ai endpoint which:
    - Searches the web for the query
    - Fetches the top results
    - Visits each URL and extracts content
    - Returns rich, full-content results (not just snippets)

    Args:
        query: Search query string
        site: Optional site restriction (e.g., "github.com" to search only GitHub)
        num_results: Number of results to return (default 5)
        timeout: Request timeout in seconds

    Returns:
        Markdown-formatted search results with full content
    """
    api_key = _get_api_key()
    if not api_key:
        return _MISSING_API_KEY_ERROR

    import requests

    encoded_query = urllib.parse.quote(query)
    search_url = f"{JINA_SEARCH_URL}{encoded_query}"

    if site:
        search_url += f"?site={urllib.parse.quote(site)}"

    headers = _build_headers(api_key=api_key)
    headers["X-No-Cache"] = "true"

    loop = asyncio.get_running_loop()

    def _fetch():
        try:
            resp = requests.get(search_url, headers=headers, timeout=timeout)
            resp.raise_for_status()
            content = resp.text
            if len(content) > _MAX_CONTENT_LENGTH:
                content = content[:_MAX_CONTENT_LENGTH] + "\n\n... [content truncated]"
            return content
        except requests.exceptions.HTTPError as e:
            return f"[!] HTTP Error {e.response.status_code}: {e.response.reason}"
        except requests.exceptions.ConnectionError as e:
            return f"[!] Connection Error: {e}"
        except requests.exceptions.Timeout:
            return f"[!] Request timed out after {timeout}s"
        except Exception as e:
            return f"[!] Error searching: {e}"

    return await loop.run_in_executor(None, _fetch)


async def web_ground(statement: str, *, timeout: int = _REQUEST_TIMEOUT) -> str:
    """Fact-check a statement against the web.

    Uses Jina Reader's g.jina.ai endpoint which:
    - Takes a factual statement
    - Searches the web for supporting/contradicting evidence
    - Returns a grounding assessment

    Args:
        statement: The factual statement to verify
        timeout: Request timeout in seconds

    Returns:
        Grounding result with evidence assessment
    """
    api_key = _get_api_key()
    if not api_key:
        return _MISSING_API_KEY_ERROR

    import requests

    encoded = urllib.parse.quote(statement)
    ground_url = f"{JINA_GROUND_URL}{encoded}"
    headers = _build_headers(api_key=api_key)

    loop = asyncio.get_running_loop()

    def _fetch():
        try:
            resp = requests.get(ground_url, headers=headers, timeout=timeout)
            resp.raise_for_status()
            content = resp.text
            if len(content) > _MAX_CONTENT_LENGTH:
                content = content[:_MAX_CONTENT_LENGTH] + "\n\n... [content truncated]"
            return content
        except requests.exceptions.HTTPError as e:
            return f"[!] HTTP Error {e.response.status_code}: {e.response.reason}"
        except requests.exceptions.ConnectionError as e:
            return f"[!] Connection Error: {e}"
        except requests.exceptions.Timeout:
            return f"[!] Request timed out after {timeout}s"
        except Exception as e:
            return f"[!] Error grounding statement: {e}"

    return await loop.run_in_executor(None, _fetch)


# ── Tool schemas for OpenAI function-calling ────────────────────────

JINA_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "web_read",
            "description": (
                "Read/scrape any URL and return clean markdown content. "
                "Handles web pages (with JavaScript rendering), PDFs, MS Office docs, and images. "
                "Use for OSINT reconnaissance, reading CVE advisories, documentation, "
                "target web pages, and any URL content extraction."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "The URL to read and convert to markdown",
                    },
                    "target_selector": {
                        "type": "string",
                        "description": "Optional CSS selector to focus on a specific page section",
                    },
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "web_search",
            "description": (
                "Search the web and return full-content results (not just snippets). "
                "Automatically fetches and reads the top search result pages. "
                "Use for live OSINT research, finding CVEs, exploit databases, "
                "vulnerability advisories, target information gathering, and any web research."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "The search query",
                    },
                    "site": {
                        "type": "string",
                        "description": "Optional site restriction (e.g., 'exploit-db.com' to search only Exploit-DB)",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "web_ground",
            "description": (
                "Fact-check a statement against the web. "
                "Use to verify vulnerability claims, validate findings, "
                "or ground-truth technical assertions against live web sources."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "statement": {
                        "type": "string",
                        "description": "The factual statement to verify against the web",
                    },
                },
                "required": ["statement"],
            },
        },
    },
]


# ── Tool execution dispatcher ────────────────────────────────────────

async def execute_jina_tool(tool_name: str, args: dict[str, Any]) -> str:
    """Execute a Jina Reader tool by name.

    Args:
        tool_name: One of 'web_read', 'web_search', 'web_ground'
        args: Tool arguments dict

    Returns:
        Tool execution result as a string
    """
    if tool_name == "web_read":
        url = args.get("url", "")
        if not url:
            return "[!] web_read requires a 'url' argument"
        selector = args.get("target_selector", "")
        return await web_read(url, target_selector=selector)

    elif tool_name == "web_search":
        query = args.get("query", "")
        if not query:
            return "[!] web_search requires a 'query' argument"
        site = args.get("site", "")
        return await web_search(query, site=site)

    elif tool_name == "web_ground":
        statement = args.get("statement", "")
        if not statement:
            return "[!] web_ground requires a 'statement' argument"
        return await web_ground(statement)

    return f"[!] Unknown Jina tool: {tool_name}"


def is_jina_tool(tool_name: str) -> bool:
    """Check if a tool name is a Jina Reader tool."""
    return tool_name in ("web_read", "web_search", "web_ground")

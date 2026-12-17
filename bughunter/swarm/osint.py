"""OSINT API Clients for BugHunter Swarm.

Provides passive discovery and leak detection via:
1. ShodanClient — service discovery and exposed port lookup.
2. CensysClient — certificate, DNS, and virtual host discovery.
3. GitHubSearchClient — public repository secret and token leak detection.
4. GitLabSearchClient — GitLab project secret leak detection.
"""

from __future__ import annotations

import base64
import os
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx


@dataclass
class OsintAsset:
    target: str
    asset_type: str  # subdomain, ip, service, secret
    value: str
    metadata: dict[str, Any] = field(default_factory=dict)


class ShodanClient:
    """Shodan API client for passive intelligence."""

    def __init__(self, api_key: Optional[str] = None) -> None:
        self.api_key = (
            api_key
            or os.environ.get("SHODAN_API_KEY", "")
            or os.environ.get("SHODAN_KEY", "")
            or os.environ.get("BUGHUNTER_RECON_SHODAN_KEY", "")
        )
        self.base_url = "https://api.shodan.io"

    def is_available(self) -> bool:
        return bool(self.api_key)

    async def search_host(self, target: str) -> list[OsintAsset]:
        if not self.is_available():
            return []
        assets: list[OsintAsset] = []
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                query = urllib.parse.quote(f"hostname:{target}")
                resp = await client.get(f"{self.base_url}/shodan/host/search?key={self.api_key}&query={query}")
                if resp.status_code == 200:
                    data = resp.json()
                    for match in data.get("matches", []):
                        ip = match.get("ip_str", "")
                        port = match.get("port", 0)
                        product = match.get("product", "unknown")
                        assets.append(OsintAsset(
                            target=target,
                            asset_type="service",
                            value=f"{ip}:{port}",
                            metadata={"product": product, "org": match.get("org", "")},
                        ))
        except Exception:
            pass
        return assets


class CensysClient:
    """Censys Search v2 API client."""

    def __init__(self, api_id: Optional[str] = None, api_secret: Optional[str] = None) -> None:
        self.api_id = api_id or os.environ.get("CENSYS_API_ID", "")
        self.api_secret = api_secret or os.environ.get("CENSYS_API_SECRET", "")
        self.base_url = "https://search.censys.io/api/v2"

    def is_available(self) -> bool:
        return bool(self.api_id and self.api_secret)

    async def search_names(self, target: str) -> list[OsintAsset]:
        if not self.is_available():
            return []
        assets: list[OsintAsset] = []
        try:
            auth_str = base64.b64encode(f"{self.api_id}:{self.api_secret}".encode()).decode()
            headers = {"Authorization": f"Basic {auth_str}"}
            async with httpx.AsyncClient(timeout=15.0) as client:
                query = urllib.parse.quote(f"names: {target}")
                resp = await client.get(f"{self.base_url}/certificates/search?q={query}", headers=headers)
                if resp.status_code == 200:
                    data = resp.json()
                    for hit in data.get("result", {}).get("hits", []):
                        for name in hit.get("names", []):
                            if target in name:
                                assets.append(OsintAsset(
                                    target=target,
                                    asset_type="subdomain",
                                    value=name,
                                    metadata={"fingerprint": hit.get("fingerprint_sha256", "")},
                                ))
        except Exception:
            pass
        return assets


class GitHubSearchClient:
    """GitHub public code search client for sensitive leaks."""

    def __init__(self, token: Optional[str] = None) -> None:
        self.token = (
            token
            or os.environ.get("GITHUB_SEARCH_TOKEN", "")
            or os.environ.get("GITHUB_TOKEN", "")
        )
        self.base_url = "https://api.github.com"

    def is_available(self) -> bool:
        return bool(self.token)

    async def search_leaks(self, target: str) -> list[OsintAsset]:
        if not self.is_available():
            return []
        assets: list[OsintAsset] = []
        queries = [
            f'"{target}" password',
            f'"{target}" api_key',
            f'"{target}" BEGIN RSA PRIVATE KEY',
        ]
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github.v3+json",
        }
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                for q in queries:
                    resp = await client.get(
                        f"{self.base_url}/search/code?q={urllib.parse.quote(q)}",
                        headers=headers,
                    )
                    if resp.status_code == 200:
                        items = resp.json().get("items", [])
                        for item in items[:5]:
                            assets.append(OsintAsset(
                                target=target,
                                asset_type="secret",
                                value=item.get("html_url", ""),
                                metadata={"path": item.get("path", ""), "query": q},
                            ))
        except Exception:
            pass
        return assets


class GitLabSearchClient:
    """GitLab blob search client for sensitive leaks."""

    def __init__(self, token: Optional[str] = None, base_url: str = "https://gitlab.com/api/v4") -> None:
        self.token = (
            token
            or os.environ.get("GITLAB_TOKEN", "")
            or os.environ.get("GITLAB_ACCESS_TOKEN", "")
        )
        self.base_url = base_url.rstrip("/")

    def is_available(self) -> bool:
        return bool(self.token)

    async def search_leaks(self, target: str) -> list[OsintAsset]:
        if not self.is_available():
            return []
        assets: list[OsintAsset] = []
        headers = {"PRIVATE-TOKEN": self.token}
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    f"{self.base_url}/search?scope=blobs&search={urllib.parse.quote(target)}",
                    headers=headers,
                )
                if resp.status_code == 200:
                    for item in resp.json()[:5]:
                        assets.append(OsintAsset(
                            target=target,
                            asset_type="secret",
                            value=f"{item.get('project_id', '')}:{item.get('filename', '')}",
                            metadata={"ref": item.get("ref", ""), "path": item.get("path", "")},
                        ))
        except Exception:
            pass
        return assets

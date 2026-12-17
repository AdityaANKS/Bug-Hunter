"""Skills service for the Bug Hunter Web UI backend."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any


def _get_skills_root() -> Path:
    return Path(__file__).resolve().parents[2] / "skills" / "cybersecurity-skills" / "skills"


def _get_builtin_skills_root() -> Path:
    return Path(__file__).resolve().parents[2] / "skills"


def _get_repo_skills_root() -> Path:
    return Path(__file__).resolve().parents[3] / "skills"


def _get_index_path() -> Path:
    return Path(__file__).resolve().parents[2] / "skills" / "cybersecurity-skills" / "index.json"


def _validate_skill_name(skill_name: str) -> str:
    """Validate a skill name and reject path traversal attempts."""
    if not skill_name or not skill_name.strip():
        raise PermissionError("Skill name cannot be empty")
    decoded = urllib.parse.unquote(skill_name)
    for candidate in (skill_name, decoded):
        stripped = candidate.strip()
        lowered = candidate.lower()
        if (
            "\x00" in candidate
            or ".." in candidate
            or "/" in candidate
            or "\\" in candidate
            or "%2f" in lowered
            or "%5c" in lowered
            or "%2e%2e" in lowered
            or stripped in {".", ".."}
        ):
            raise PermissionError(f"Path traversal blocked for skill: {skill_name}")
    return decoded.strip()


def _resolve_within(root: Path, *parts: str) -> Path | None:
    root_resolved = root.resolve()
    candidate = root_resolved.joinpath(*parts).resolve()
    if not candidate.is_relative_to(root_resolved) or candidate == root_resolved:
        raise PermissionError(f"Path traversal blocked: {parts}")
    if candidate.exists() and candidate.is_file():
        return candidate
    return None


def _parse_skill_metadata(skill_md: Path, default_name: str) -> dict[str, str]:
    """Extract optional YAML frontmatter title/description from a skill file."""
    description = ""
    name = default_name
    try:
        text = skill_md.read_text(encoding="utf-8")
    except OSError:
        return {
            "name": name,
            "title": name.replace("-", " ").title(),
            "description": description,
        }

    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            for line in parts[1].splitlines():
                stripped = line.strip()
                if stripped.startswith("name:"):
                    val = stripped.split(":", 1)[1].strip().strip('"').strip("'")
                    if val:
                        name = val
                elif stripped.startswith("description:"):
                    description = stripped.split(":", 1)[1].strip().strip('"').strip("'")

    return {
        "name": name,
        "title": name.replace("-", " ").title(),
        "description": description,
    }


def _iter_builtin_skills() -> list[dict[str, Any]]:
    """Discover built-in skills from core/, specialized/, direct dirs, and repo skills/."""
    builtin_root = _get_builtin_skills_root()
    repo_root = _get_repo_skills_root()
    discovered: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    def _add(skill_name: str, skill_file: Path) -> None:
        if skill_name in seen_names:
            return
        seen_names.add(skill_name)
        meta = _parse_skill_metadata(skill_file, skill_name)
        discovered.append({
            "name": skill_name,
            "title": meta["title"],
            "description": meta["description"],
            "category": "Built-in",
            "path": str(skill_file),
        })

    core_dir = builtin_root / "core"
    if core_dir.is_dir():
        for item in sorted(core_dir.glob("*.md")):
            if item.is_file():
                _add(item.stem, item)

    specialized_dir = builtin_root / "specialized"
    if specialized_dir.is_dir():
        for item in sorted(specialized_dir.iterdir()):
            skill_md = item / "SKILL.md"
            if item.is_dir() and skill_md.is_file():
                _add(item.name, skill_md)

    if builtin_root.is_dir():
        for item in sorted(builtin_root.iterdir()):
            if item.name in {"core", "specialized", "cybersecurity-skills", "__pycache__"}:
                continue
            skill_md = item / "SKILL.md"
            if item.is_dir() and skill_md.is_file():
                _add(item.name, skill_md)

    if repo_root.is_dir():
        for item in sorted(repo_root.iterdir()):
            skill_md = item / "SKILL.md"
            if item.is_dir() and skill_md.is_file():
                _add(item.name, skill_md)

    return discovered


def get_skills_categories() -> dict[str, Any]:
    """Get all skills grouped by category."""
    builtin_skills = _iter_builtin_skills()

    categories: dict[str, list[dict[str, Any]]] = {"Built-in": builtin_skills}
    index_path = _get_index_path()

    if index_path.exists():
        try:
            index_data = json.loads(index_path.read_text(encoding="utf-8"))
            all_skills = index_data if isinstance(index_data, list) else index_data.get("skills", [])

            for s in all_skills:
                name = s.get("name", "")
                desc = s.get("description", "")
                desc_lower = desc.lower()

                if any(kw in desc_lower for kw in ("web", "http", "xss", "sql", "injection", "api")):
                    cat = "Web Security"
                elif any(kw in desc_lower for kw in ("network", "tcp", "dns", "port", "firewall")):
                    cat = "Network Security"
                elif any(kw in desc_lower for kw in ("cloud", "aws", "azure", "gcp", "kubernetes", "docker")):
                    cat = "Cloud & Containers"
                elif any(kw in desc_lower for kw in ("crypto", "tls", "ssl", "certificate", "encryption")):
                    cat = "Cryptography"
                elif any(kw in desc_lower for kw in ("forensic", "memory", "incident", "malware", "reverse")):
                    cat = "Forensics & RE"
                elif any(kw in desc_lower for kw in ("active directory", "windows", "kerberos", "ldap")):
                    cat = "Active Directory"
                elif any(kw in desc_lower for kw in ("mobile", "android", "ios", "apk")):
                    cat = "Mobile Security"
                elif any(kw in desc_lower for kw in ("osint", "recon", "intelligence", "footprint")):
                    cat = "OSINT & Recon"
                else:
                    cat = "General Security"

                categories.setdefault(cat, []).append({
                    "name": name,
                    "title": name.replace("-", " ").title(),
                    "description": desc,
                    "category": cat,
                })
        except Exception:
            pass

    return {
        "total_skills": sum(len(v) for v in categories.values()),
        "categories": {cat: skills for cat, skills in sorted(categories.items())},
    }


def search_skills(query: str, max_results: int = 30) -> list[dict[str, Any]]:
    """Search skills by query."""
    keywords = query.lower().split()
    if not keywords:
        return []

    scored: list[tuple[int, dict[str, Any]]] = []
    seen_names: set[str] = set()

    for skill in _iter_builtin_skills():
        text = f"{skill.get('name', '')} {skill.get('description', '')}".lower()
        score = sum(1 for kw in keywords if kw in text)
        if score > 0:
            seen_names.add(skill["name"])
            scored.append((score, {
                "name": skill["name"],
                "title": skill["title"],
                "description": skill.get("description", ""),
                "category": "Built-in",
                "relevance_score": score,
            }))

    index_path = _get_index_path()
    if index_path.exists():
        try:
            index_data = json.loads(index_path.read_text(encoding="utf-8"))
            all_skills = index_data if isinstance(index_data, list) else index_data.get("skills", [])

            for s in all_skills:
                name = s.get("name", "")
                if name in seen_names:
                    continue
                text = f"{name} {s.get('description', '')}".lower()
                score = sum(1 for kw in keywords if kw in text)
                if score > 0:
                    scored.append((score, {
                        "name": name,
                        "title": name.replace("-", " ").title(),
                        "description": s.get("description", ""),
                        "relevance_score": score,
                    }))
        except Exception:
            pass

    scored.sort(key=lambda x: (-x[0], x[1]["name"]))
    return [item[1] for item in scored[:max_results]]


def get_skill_content(skill_name: str) -> dict[str, Any]:
    """Get full skill markdown content."""
    safe_name = _validate_skill_name(skill_name)
    builtin_root = _get_builtin_skills_root()
    repo_root = _get_repo_skills_root()
    skills_root = _get_skills_root()

    candidate_paths = [
        (skills_root, (safe_name, "SKILL.md")),
        (builtin_root / "core", (f"{safe_name}.md",)),
        (builtin_root / "specialized", (safe_name, "SKILL.md")),
        (builtin_root, (safe_name, "SKILL.md")),
        (repo_root, (safe_name, "SKILL.md")),
    ]

    skill_md: Path | None = None
    for root, parts in candidate_paths:
        found = _resolve_within(root, *parts)
        if found is not None:
            skill_md = found
            break

    if skill_md is None:
        return {"found": False, "name": safe_name, "content": f"Skill '{safe_name}' not found."}

    try:
        content = skill_md.read_text(encoding="utf-8")
        return {"found": True, "name": safe_name, "content": content}
    except Exception as e:
        return {"found": False, "name": safe_name, "content": f"Failed to load skill content: {e}"}

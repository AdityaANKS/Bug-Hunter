"""Skills browser for the Bug Hunter REPL.

Provides functions to list, search, and preview available cybersecurity
skills from the skills library. Used by the `skills` REPL command.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

# ── Skills directory paths ───────────────────────────────────────────


def _get_skills_root() -> Path:
    """Get the root directory for cybersecurity skills."""
    return Path(__file__).parent.parent / "skills" / "cybersecurity-skills" / "skills"


def _get_builtin_skills_root() -> Path:
    """Get the root directory for built-in skills."""
    return Path(__file__).parent.parent / "skills"


def _get_repo_skills_root() -> Path:
    """Get the repo-root skills directory (e.g. skills/google-lighthouse)."""
    return Path(__file__).resolve().parents[2] / "skills"


def _get_index_path() -> Path:
    """Get the path to the cybersecurity skills index."""
    return Path(__file__).parent.parent / "skills" / "cybersecurity-skills" / "index.json"


def _is_safe_skill_name(skill_name: str) -> bool:
    """Return True if skill_name is a single safe path segment without traversal."""
    if not skill_name or not skill_name.strip():
        return False
    decoded = unquote(skill_name)
    for candidate in (skill_name, decoded):
        if "\x00" in candidate:
            return False
        if candidate in (".", ".."):
            return False
        if ".." in candidate or "/" in candidate or "\\" in candidate:
            return False
        lowered = candidate.lower()
        if "%2f" in lowered or "%5c" in lowered or "%2e" in lowered:
            return False
        if Path(candidate).is_absolute():
            return False
    return True


def _extract_skill_description(path: Path) -> str:
    """Extract a short description from a skill markdown file."""
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return ""
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        for line in lines[1:30]:
            stripped = line.strip()
            if stripped == "---":
                break
            if stripped.lower().startswith("description:"):
                return stripped.split(":", 1)[1].strip().strip("\"'")
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and stripped != "---":
            return stripped[:120]
    return ""


def _discover_builtin_skills() -> list[tuple[str, str, Path]]:
    """Discover built-in skills across core, specialized, and repo-root directories.

    Returns list of (name, category_label, file_path).
    """
    discovered: list[tuple[str, str, Path]] = []
    seen_names: set[str] = set()

    builtin_root = _get_builtin_skills_root()
    if builtin_root.exists():
        # 1. Core flat skills: bughunter/skills/core/*.md
        core_dir = builtin_root / "core"
        if core_dir.is_dir():
            for md_file in sorted(core_dir.glob("*.md")):
                if md_file.is_file() and md_file.stem not in seen_names:
                    discovered.append((md_file.stem, "core", md_file))
                    seen_names.add(md_file.stem)

        # 2. Specialized directory skills: bughunter/skills/specialized/*/SKILL.md
        specialized_dir = builtin_root / "specialized"
        if specialized_dir.is_dir():
            for item in sorted(specialized_dir.iterdir()):
                skill_md = item / "SKILL.md" if item.is_dir() else None
                if skill_md and skill_md.is_file() and item.name not in seen_names:
                    discovered.append((item.name, "specialized", skill_md))
                    seen_names.add(item.name)

        # 3. Direct built-in directory skills (if any / test fixtures)
        for item in sorted(builtin_root.iterdir()):
            if item.name in ("core", "specialized", "cybersecurity-skills"):
                continue
            skill_md = item / "SKILL.md" if item.is_dir() else None
            if skill_md and skill_md.is_file() and item.name not in seen_names:
                discovered.append((item.name, "builtin", skill_md))
                seen_names.add(item.name)

    # 4. Repo-root skills: skills/*/SKILL.md (e.g. google-lighthouse)
    repo_root = _get_repo_skills_root()
    if repo_root.is_dir():
        for item in sorted(repo_root.iterdir()):
            skill_md = item / "SKILL.md" if item.is_dir() else None
            if skill_md and skill_md.is_file() and item.name not in seen_names:
                discovered.append((item.name, "repo", skill_md))
                seen_names.add(item.name)

    return discovered


# ── Core functions ───────────────────────────────────────────────────


def list_all_skills(max_display: int = 30) -> str:
    """List all available skills with categorization.

    Returns a formatted string with skill counts and categories.
    """
    lines: list[str] = []

    builtin_skills = _discover_builtin_skills()
    if builtin_skills:
        lines.append(f"[bold cyan]📘 Built-in Skills ({len(builtin_skills)})[/bold cyan]")
        for name, source, _path in builtin_skills[:max_display]:
            lines.append(f"  • {name} [dim]({source})[/dim]")
        if len(builtin_skills) > max_display:
            lines.append(f"  [dim]... and {len(builtin_skills) - max_display} more[/dim]")
        lines.append("")

    # Cybersecurity skills library
    index_path = _get_index_path()
    if index_path.exists():
        try:
            index_data = json.loads(index_path.read_text(encoding="utf-8"))
            all_skills = index_data if isinstance(index_data, list) else index_data.get("skills", [])

            # Categorize by keyword
            categories: dict[str, list[str]] = {}
            for s in all_skills:
                name = s.get("name", "")
                desc = s.get("description", "").lower()
                if any(kw in desc for kw in ("web", "http", "xss", "sql", "injection", "api")):
                    cat = "🌐 Web Security"
                elif any(kw in desc for kw in ("network", "tcp", "dns", "port", "firewall")):
                    cat = "🔌 Network"
                elif any(kw in desc for kw in ("cloud", "aws", "azure", "gcp", "kubernetes", "docker")):
                    cat = "☁️  Cloud & Container"
                elif any(kw in desc for kw in ("crypto", "tls", "ssl", "certificate", "encryption")):
                    cat = "🔐 Cryptography"
                elif any(kw in desc for kw in ("forensic", "memory", "incident", "malware", "reverse")):
                    cat = "🔍 Forensics & RE"
                elif any(kw in desc for kw in ("active directory", "windows", "kerberos", "ldap", "ad ")):
                    cat = "🏢 Active Directory"
                elif any(kw in desc for kw in ("mobile", "android", "ios", "apk")):
                    cat = "📱 Mobile"
                elif any(kw in desc for kw in ("osint", "recon", "intelligence", "footprint")):
                    cat = "🕵️  OSINT & Recon"
                else:
                    cat = "📦 Other"
                categories.setdefault(cat, []).append(name)

            lines.append(f"[bold cyan]📚 Cybersecurity Skills Library ({len(all_skills)} skills)[/bold cyan]")
            for cat, skills in sorted(categories.items()):
                lines.append(f"  {cat}: {len(skills)} skills")

            lines.append("")
            lines.append("[dim]Use [cyan]skills <keyword>[/cyan] to search, e.g. [cyan]skills sql injection[/cyan][/dim]")

        except Exception as e:
            lines.append(f"[yellow]⚠ Failed to load skills index: {e}[/yellow]")
    else:
        lines.append("[yellow]⚠ Cybersecurity skills library not found.[/yellow]")
        lines.append("[dim]  Clone: git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills.git[/dim]")

    return "\n".join(lines)


def search_skills(query: str, max_results: int = 15) -> str:
    """Search skills by keyword.

    Args:
        query: Search keywords (space-separated)
        max_results: Maximum results to show

    Returns:
        Formatted search results string
    """
    lines: list[str] = []
    keywords = query.lower().split()

    if not keywords:
        return list_all_skills()

    # Search built-in skills (core, specialized, repo-root)
    builtin_matches: list[tuple[str, str, str]] = []
    for name, source, path in _discover_builtin_skills():
        desc = _extract_skill_description(path)
        haystack = f"{name} {desc}".lower()
        if any(kw in haystack for kw in keywords):
            builtin_matches.append((name, source, desc))

    if builtin_matches:
        lines.append("[bold cyan]📘 Built-in Matches[/bold cyan]")
        for name, source, desc in builtin_matches[:max_results]:
            suffix = f" — {desc[:80]}" if desc else ""
            lines.append(f"  • {name} [dim]({source})[/dim]{suffix}")
        lines.append("")

    # Search cybersecurity skills
    index_path = _get_index_path()
    found_external = False
    if index_path.exists():
        try:
            index_data = json.loads(index_path.read_text(encoding="utf-8"))
            all_skills = index_data if isinstance(index_data, list) else index_data.get("skills", [])

            scored = []
            for s in all_skills:
                text = f"{s.get('name', '')} {s.get('description', '')}".lower()
                score = sum(1 for kw in keywords if kw in text)
                if score > 0:
                    scored.append((score, s))
            scored.sort(key=lambda x: -x[0])
            results = scored[:max_results]

            if results:
                found_external = True
                lines.append(f"[bold cyan]📚 Found {len(scored)} matching skills (showing top {len(results)})[/bold cyan]")
                for i, (_score, s) in enumerate(results, 1):
                    desc = s.get("description", "")[:100]
                    lines.append(f"  {i}. [bold]{s['name']}[/bold]")
                    lines.append(f"     {desc}")
                lines.append("")
                lines.append('[dim]Load a skill: [cyan]load_skill_reference(skill_name="<name>", reference_name="api-reference.md")[/cyan][/dim]')
        except Exception as e:
            lines.append(f"[yellow]⚠ Search error: {e}[/yellow]")

    if not builtin_matches and not found_external:
        lines.append(f"[yellow]No skills found matching '{query}'[/yellow]")
        lines.append("[dim]Try broader keywords, e.g. 'web', 'network', 'cloud', 'forensic'[/dim]")

    return "\n".join(lines)


def _resolve_contained(root: Path, *parts: str) -> Path | None:
    """Resolve parts under root and return the Path only if safely contained."""
    try:
        root_resolved = root.resolve()
        candidate = root_resolved.joinpath(*parts).resolve()
        if candidate.is_relative_to(root_resolved) and candidate != root_resolved:
            return candidate
    except (OSError, ValueError):
        return None
    return None


def preview_skill(skill_name: str) -> str:
    """Show a preview of a specific skill.

    Args:
        skill_name: Name of the skill to preview

    Returns:
        Formatted skill preview string
    """
    if not _is_safe_skill_name(skill_name):
        return f"[red]Invalid skill name '{skill_name}': path traversal is not allowed.[/red]"

    skills_root = _get_skills_root()
    builtin_root = _get_builtin_skills_root()
    repo_root = _get_repo_skills_root()

    core_filename = skill_name if skill_name.endswith(".md") else f"{skill_name}.md"
    candidates = [
        _resolve_contained(skills_root, skill_name, "SKILL.md"),
        _resolve_contained(builtin_root / "specialized", skill_name, "SKILL.md"),
        _resolve_contained(builtin_root / "core", core_filename),
        _resolve_contained(builtin_root, skill_name, "SKILL.md"),
        _resolve_contained(repo_root, skill_name, "SKILL.md"),
    ]

    skill_md: Path | None = None
    for candidate in candidates:
        if candidate is not None and candidate.is_file():
            skill_md = candidate
            break

    if skill_md is None:
        return f"[yellow]Skill '{skill_name}' not found.[/yellow]"

    try:
        content = skill_md.read_text(encoding="utf-8")
        # Show first 50 lines
        all_lines = content.split("\n")
        preview_lines = all_lines[:50]
        preview = "\n".join(preview_lines)
        if len(all_lines) > 50:
            preview += f"\n\n[dim]... ({len(all_lines)} total lines)[/dim]"
        return preview
    except Exception as e:
        return f"[yellow]Failed to read skill: {e}[/yellow]"

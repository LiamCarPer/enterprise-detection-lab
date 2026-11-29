"""Documentation style, link, JSON duplicate, and safety checks."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import config

EM_DASH = "\u2014"
DENIED_TERMS = (
    "portfolio",
    "curriculum vitae",
    "resume",
    "hiring",
    "job title",
    "career goal",
    "as requested",
    "this conversation",
    "the user said",
)
DENIED_EMPLOYERS = (
    "jpmorgan",
    "goldman sachs",
    "morgan stanley",
    "blackrock",
    "two sigma",
    "jane street",
    "mandiant",
    "red canary",
    "huntress",
    "crowdstrike",
    "sentinelone",
    "palo alto networks",
    "unit 42",
    "kroll",
    "ibm x-force",
    "anthropic",
    "openai",
    "citadel",
)
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)


def public_markdown(root: Path = config.ROOT) -> list[Path]:
    files: list[Path] = []
    readme = root / "README.md"
    if readme.is_file():
        files.append(readme)
    for directory in (
        "docs",
        "reports",
        "lab",
        "telemetry",
        "detections",
        "investigations",
        "hunts",
    ):
        base = root / directory
        if base.is_dir():
            files.extend(sorted(base.rglob("*.md")))
    return files


def check_style(root: Path = config.ROOT) -> list[str]:
    errors: list[str] = []
    for path in public_markdown(root):
        text = path.read_text(encoding="utf-8")
        if EM_DASH in text:
            errors.append(f"{path}: contains an em dash")
        lower = text.lower()
        for term in DENIED_TERMS:
            if term in lower:
                errors.append(f"{path}: contains denied term {term!r}")
        for term in DENIED_EMPLOYERS:
            if term in lower:
                errors.append(f"{path}: contains employer term {term!r}")
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                errors.append(f"{path}: contains a secret-like value")
    readme = root / "README.md"
    if not readme.is_file() or "```mermaid" not in readme.read_text(encoding="utf-8"):
        errors.append("README.md: no Mermaid diagram")
    return errors


def check_links(root: Path = config.ROOT) -> list[str]:
    errors: list[str] = []
    for path in public_markdown(root):
        text = path.read_text(encoding="utf-8")
        for raw in LINK_RE.findall(text):
            target = raw.strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = target.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue
            resolved = (path.parent / target).resolve()
            try:
                resolved.relative_to(root.resolve())
            except ValueError:
                errors.append(f"{path}: link escapes repository: {raw}")
                continue
            if not resolved.exists():
                errors.append(f"{path}: broken link: {raw}")
    return errors


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def check_json_duplicates(root: Path = config.ROOT) -> list[str]:
    errors: list[str] = []
    for path in list(root.glob("schemas/*.json")) + list(
        root.glob("lab/bootstrap/opensearch/*.json")
    ):
        try:
            json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
        except ValueError as exc:
            errors.append(f"{path}: {exc}")
    return errors


def check_all(root: Path = config.ROOT) -> list[str]:
    return check_style(root) + check_links(root) + check_json_duplicates(root)

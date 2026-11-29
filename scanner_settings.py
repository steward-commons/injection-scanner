"""Per-user settings for the injection scanner.

Names and site-specific terms are not hard-coded. Each user copies
settings.example.json to settings.json (or points INJECTION_SCANNER_SETTINGS
at their own file) and fills in their own values.

Lookup order:
  1. the path in the INJECTION_SCANNER_SETTINGS environment variable
  2. settings.json next to this file
  3. built-in empty defaults (generic patterns still work)
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

ENV_VAR = "INJECTION_SCANNER_SETTINGS"

DEFAULTS: dict = {
    "owner_names": [],
    "assistant_names": [],
    "extra_guard_terms": [],
    "extra_secret_terms": [],
    "protected_hosts": [],
}

NEVER_MATCH = r"(?!)"


def settings_path() -> Path | None:
    env = os.environ.get(ENV_VAR, "").strip()
    if env:
        return Path(env).expanduser()
    local = Path(__file__).resolve().parent / "settings.json"
    if local.is_file():
        return local
    return None


def load_settings(path: Path | None = None) -> dict:
    """Return settings merged over DEFAULTS. Unknown keys are ignored."""
    data = {k: list(v) for k, v in DEFAULTS.items()}
    path = path if path is not None else settings_path()
    if path is None:
        return data
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"settings file must hold a JSON object: {path}")
    for key in DEFAULTS:
        value = raw.get(key, [])
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            raise ValueError(f"settings key {key!r} must be a list of strings")
        data[key] = [x.strip() for x in value if x.strip()]
    return data


def _clean(terms) -> list[str]:
    seen: list[str] = []
    for term in terms:
        t = " ".join(term.lower().split())
        if t and t not in seen:
            seen.append(t)
    return sorted(seen, key=len, reverse=True)


def name_alt(terms) -> str:
    """Regex group matching any term (case handled by the caller's flags)."""
    parts = [r"\s+".join(re.escape(w) for w in t.split(" ")) for t in _clean(terms)]
    return "(?:" + "|".join(parts) + ")" if parts else NEVER_MATCH


def letters_alt(terms) -> str:
    """Regex group of each term with everything but a-z removed."""
    parts = []
    for t in _clean(terms):
        letters = re.sub(r"[^a-z]", "", t)
        if letters and letters not in parts:
            parts.append(letters)
    return "(?:" + "|".join(re.escape(p) for p in parts) + ")" if parts else NEVER_MATCH


SETTINGS = load_settings()

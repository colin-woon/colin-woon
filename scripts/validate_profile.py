#!/usr/bin/env python3
"""Validate profile.yaml against LinkedIn character limits, schema rules, and privacy checks."""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PROFILE_PATH = REPO_ROOT / "profile.yaml"

# LinkedIn hard character limits
LIMITS = {
    "headline": 220,
    "about": 2600,
    "experience_description": 2000,
    "project_description": 2000,
}

# One-way SHA-256 hashes of lowercased forbidden client tokens (keeps public repo free of client names)
FORBIDDEN_TOKEN_HASHES = {
    "b3733477164d87458b778ce7edb812a8a993e6cbbbb531b3f1b2f99b744a8242",
}

# Patterns that should never appear in a public profile.yaml
FORBIDDEN_PATTERNS = [
    (r"\(\+?60\)\s*\d|\+60\s*1\d|\b01\d[-\s]?\d{3,4}[-\s]?\d{4}\b", "Possible personal phone number"),
    (r"\b(?:RM|MYR)\s?\d[\d,]*(?:\s*[-–]\s*(?:RM|MYR)?\s?\d[\d,]*)?", "Possible salary / currency figure"),
    (r"&(?:amp|lt|gt|quot);", "Unescaped HTML entity"),
    (r"(?i)microsoft\s+jira", "Known typo ('Microsoft Jira' -> 'Jira')"),
]


def check_text_hygiene(raw_text: str) -> list[str]:
    errors: list[str] = []

    # Check one-way hashed forbidden tokens
    tokens = set(re.findall(r"[a-z0-9]+", raw_text.lower()))
    for token in tokens:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if digest in FORBIDDEN_TOKEN_HASHES:
            errors.append("Privacy violation: forbidden anonymized client name detected in profile.yaml")

    # Check regex patterns
    for pattern, label in FORBIDDEN_PATTERNS:
        matches = re.findall(pattern, raw_text)
        if matches:
            errors.append(f"Hygiene/privacy check failed ({label}): matched {matches[:3]}")

    return errors


def check_date_order(label: str, start: str | None, end: str | None) -> list[str]:
    errors: list[str] = []
    ym_re = re.compile(r"^\d{4}-\d{2}$")
    if start and end and ym_re.match(str(start)) and ym_re.match(str(end)):
        if str(end) < str(start):
            errors.append(f"Date order error in {label}: end_date ({end}) < start_date ({start})")
    return errors


def main() -> int:
    if not PROFILE_PATH.exists():
        print(f"ERROR: {PROFILE_PATH} not found", file=sys.stderr)
        return 1

    raw_text = PROFILE_PATH.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)

    errors: list[str] = []
    errors.extend(check_text_hygiene(raw_text))

    profile = data.get("profile", {})
    headline = (profile.get("headline") or "").strip()
    about = (profile.get("about") or "").strip()

    print("=== LinkedIn Character Limit Report ===")
    print(f"Headline: {len(headline):>4} / {LIMITS['headline']}")
    if len(headline) > LIMITS["headline"]:
        errors.append(f"Headline exceeds {LIMITS['headline']} chars ({len(headline)})")

    print(f"About:    {len(about):>4} / {LIMITS['about']}")
    if len(about) > LIMITS["about"]:
        errors.append(f"About exceeds {LIMITS['about']} chars ({len(about)})")

    print("\nExperience descriptions:")
    for idx, role in enumerate(data.get("experience", []), 1):
        label = f"{role.get('company', '?')} — {role.get('title', '?')}"
        desc = (role.get("description") or "").strip()
        print(f"  {idx}. {label}: {len(desc):>4} / {LIMITS['experience_description']}")
        if len(desc) > LIMITS["experience_description"]:
            errors.append(f"Experience '{label}' exceeds {LIMITS['experience_description']} chars ({len(desc)})")
        errors.extend(check_date_order(label, role.get("start_date"), role.get("end_date")))

    print("\nEducation date checks:")
    for edu in data.get("education", []):
        label = f"{edu.get('school', '?')} — {edu.get('degree', '?')}"
        errors.extend(check_date_order(label, edu.get("start_date"), edu.get("end_date")))
        print(f"  OK  {label} ({edu.get('start_date')} -> {edu.get('end_date')})")

    print("\nProject descriptions:")
    for idx, proj in enumerate(data.get("projects", []), 1):
        label = proj.get("name", "?")
        desc = (proj.get("description") or "").strip()
        li_flag = " [LinkedIn]" if proj.get("show_on_linkedin") else ""
        print(f"  {idx:>2}. {label}{li_flag}: {len(desc):>4} / {LIMITS['project_description']}")
        if len(desc) > LIMITS["project_description"]:
            errors.append(f"Project '{label}' exceeds {LIMITS['project_description']} chars ({len(desc)})")

    if errors:
        print("\nVALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("\nVALIDATION PASSED: all LinkedIn limits, dates, and privacy checks OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

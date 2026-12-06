"""Критерій проходження (quality gate) — КАРКАС для лабораторної роботи 6.

Читає звіти SAST і завершується з ненульовим кодом, якщо порушено умову варіанта.
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter

def finding_counts(report: dict) -> Counter:
    return Counter(r.get("check_id") for r in report.get("results", []))


def load(path: str) -> dict | None:
    """Читає JSON-звіт. Повертає None, якщо звіту немає або його пошкоджено."""
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def main() -> int:
    baseline = load("baseline.json")
    if baseline is None:
        print("::error::Quality gate: звіт baseline.json відсутній або пошкоджений — складання заблоковано")
        return 1

    semgrep = load("semgrep.json")
    if semgrep is None:
        print("::error::Quality gate: звіт semgrep.json відсутній або пошкоджений — складання заблоковано")
        return 1

    baseline_counts = finding_counts(baseline)
    current_counts = finding_counts(semgrep)

    new_or_increased = {}
    for check_id, count in current_counts.items():
        base_count = baseline_counts.get(check_id, 0)
        if count > base_count:
            new_or_increased[check_id] = (base_count, count)

    for check_id, (base, cur) in new_or_increased.items():
        print(f"  - {check_id}: було {base}, стало {cur}")

    if new_or_increased:
        print("::error::Quality gate: виявлено нові знахідки відносно базової лінії")
        return 1

    print("Quality gate: пройдено")
    return 0

if __name__ == "__main__":
    sys.exit(main())

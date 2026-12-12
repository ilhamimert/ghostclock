#!/usr/bin/env python3
"""Pano, alarm kuralları ve collector yapılandırmasındaki metrik adlarını denetler.

`deploy/` altındaki dosyalarda geçen her `ghostclock_*` adı, daemon / correlator /
fabric kaynaklarında tırnaklı bir sabit olarak bulunmalıdır. JSON ve YAML
dosyaları ayrıca ayrıştırılır (YAML için PyYAML gerekir; yoksa uyarılır,
`--require-yaml` ile hata sayılır). Uyuşmazlıkta liste yazılır ve 1 ile çıkılır.

Kullanım: python3 scripts/check-metrics.py [--require-yaml] [--self-test]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

try:
    import yaml
except ImportError:  # PyYAML isteğe bağlı
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
ASSETS = (
    "deploy/grafana/ghostclock.json",
    "deploy/grafana/provisioning.yaml",
    "deploy/prometheus-rules.yml",
    "deploy/otel-collector.yaml",
)
SOURCE_DIRS = ("daemon/src", "correlator/src", "fabric/src")
NAME = re.compile(r"ghostclock_[a-z0-9_]+")
LITERAL = re.compile(r'"(ghostclock_[a-z0-9_]+)"')


def source_names(root: Path) -> set[str]:
    names: set[str] = set()
    for directory in SOURCE_DIRS:
        for path in sorted((root / directory).rglob("*.rs")):
            names.update(LITERAL.findall(path.read_text(encoding="utf-8")))
    return names


def referenced_names(text: str, is_yaml: bool) -> set[str]:
    """YAML yorum satırları (örnekler) metrik başvurusu sayılmaz."""
    if is_yaml:
        lines = (l for l in text.splitlines() if not l.lstrip().startswith("#"))
        text = "\n".join(lines)
    return set(NAME.findall(text))


def parse_error(path: Path, text: str) -> str | None:
    try:
        if path.suffix == ".json":
            json.loads(text)
        elif yaml is not None:
            list(yaml.safe_load_all(text))
    except Exception as error:  # ayrıştırıcıya özgü hata türleri
        return f"ayrıştırılamadı: {error}"
    return None


def check(root: Path) -> list[str]:
    known = source_names(root)
    if not known:
        return [f"kaynaklarda hiç metrik adı bulunamadı: {', '.join(SOURCE_DIRS)}"]
    problems: list[str] = []
    for relative in ASSETS:
        path = root / relative
        if not path.is_file():
            problems.append(f"{relative}: dosya yok")
            continue
        text = path.read_text(encoding="utf-8")
        error = parse_error(path, text)
        if error:
            problems.append(f"{relative}: {error}")
        used = referenced_names(text, is_yaml=path.suffix != ".json")
        for name in sorted(used - known):
            problems.append(f"{relative}: kaynakta olmayan metrik: {name}")
    return problems


def write_fixture(root: Path, rules: str, dashboard: str) -> None:
    files = {
        "daemon/src/export.rs": 'gauge!("ghostclock_known").set(1.0);',
        "deploy/grafana/ghostclock.json": dashboard,
        "deploy/grafana/provisioning.yaml": "apiVersion: 1\n",
        "deploy/prometheus-rules.yml": rules,
        "deploy/otel-collector.yaml": "# ghostclock_comment_only\nreceivers: {}\n",
    }
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def self_test() -> int:
    good_rules = "groups:\n  - expr: ghostclock_known > 0\n"
    cases = [
        ("temiz", good_rules, '{"expr": "ghostclock_known"}', None),
        ("bilinmeyen ad", good_rules, '{"expr": "ghostclock_missing"}', "ghostclock_missing"),
        ("bozuk JSON", good_rules, "{", "ayrıştırılamadı"),
    ]
    if yaml is not None:
        cases.append(("bozuk YAML", "a: [\n", "{}", "ayrıştırılamadı"))
    failed = 0
    for title, rules, dashboard, expected in cases:
        with tempfile.TemporaryDirectory() as directory:
            write_fixture(Path(directory), rules, dashboard)
            problems = check(Path(directory))
        ok = not problems if expected is None else any(expected in p for p in problems)
        print(f"  [{'OK' if ok else 'FAIL'}] {title}: {problems}")
        failed += not ok
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--require-yaml", action="store_true")
    args = parser.parse_args()
    if yaml is None:
        print("uyarı: PyYAML yok, YAML sözdizimi denetlenmiyor", file=sys.stderr)
        if args.require_yaml:
            return 1
    if args.self_test:
        return self_test()
    problems = check(ROOT)
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print(f"metrik denetimi tamam: {len(ASSETS)} dosya")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

"""Reproducible first-party source-file and effective-line audit."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tokenize
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Sequence


CODE_SUFFIXES = {".py", ".js", ".css"}
EXCLUDED_DIRECTORIES = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "vendor",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    "build", "dist", "target", "bin", "obj", "generated", "coverage",
}


@dataclass(frozen=True, slots=True)
class FileCount:
    path: str
    language: str
    effective_lines: int
    qualifies: bool


@dataclass(frozen=True, slots=True)
class AuditResult:
    root: str
    minimum_lines: int
    minimum_files: int
    source_files: int
    qualifying_files: int
    qualifying_lines: int
    below_line_limit: int
    below_lines: int
    scale_requirement_met: bool
    counted: tuple[FileCount, ...]
    below: tuple[FileCount, ...]


def python_effective_lines(path: Path) -> int:
    """Count physical Python lines containing a non-comment syntax token."""
    try:
        with tokenize.open(path) as stream:
            tokens = tokenize.generate_tokens(stream.readline)
            physical: set[int] = set()
            ignored = {
                tokenize.ENCODING, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
                tokenize.DEDENT, tokenize.COMMENT, tokenize.ENDMARKER,
            }
            for token in tokens:
                if token.type not in ignored and token.string.strip():
                    physical.add(token.start[0])
            return len(physical)
    except (OSError, SyntaxError, tokenize.TokenError, UnicodeError):
        return count_generic_effective_lines(path)


def generic_effective_lines(path: Path) -> int:
    """Count nonblank JS/CSS lines after removing line and block comments."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return sum(1 for line in strip_comments(text).splitlines() if line.strip())


def count_generic_effective_lines(path: Path) -> int:
    """Fallback used when Python tokenization cannot produce a token stream."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    return sum(1 for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def strip_comments(text: str) -> str:
    """Remove JavaScript and CSS comments while retaining string literals."""
    output: list[str] = []
    state = "code"
    quote = ""
    index = 0
    while index < len(text):
        current = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if state == "block":
            if current == "*" and following == "/":
                state = "code"
                output.extend((" ", " "))
                index += 2
            else:
                output.append("\n" if current == "\n" else " ")
                index += 1
            continue
        if state == "line":
            if current == "\n":
                output.append(current)
                state = "code"
            else:
                output.append(" ")
            index += 1
            continue
        if state == "string":
            output.append(current)
            if current == "\\" and following:
                output.append(following)
                index += 2
                continue
            if current == quote:
                state = "code"
            index += 1
            continue
        if current in {"'", '"', "`"}:
            state = "string"
            quote = current
            output.append(current)
            index += 1
            continue
        if current == "/" and following == "*":
            state = "block"
            output.extend((" ", " "))
            index += 2
            continue
        if current == "/" and following == "/":
            state = "line"
            output.extend((" ", " "))
            index += 2
            continue
        output.append(current)
        index += 1
    return "".join(output)


def effective_lines(path: Path) -> int:
    """Select a language-aware line counter for a supported source file."""
    if path.suffix.lower() == ".py":
        return python_effective_lines(path)
    return generic_effective_lines(path)


def source_paths(root: Path) -> Iterable[Path]:
    """Yield first-party code files and prune caches, vendors, and build output."""
    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        directories[:] = sorted(
            name for name in directories
            if name not in EXCLUDED_DIRECTORIES and not name.endswith(".egg-info")
        )
        folder = Path(current)
        for filename in sorted(filenames):
            path = folder / filename
            if path.suffix.lower() not in CODE_SUFFIXES or path.is_symlink():
                continue
            yield path


def audit(root: Path, minimum_lines: int = 101, minimum_files: int = 1001) -> AuditResult:
    """Inventory all candidate files and report both threshold classes."""
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError("audit root must be a directory")
    if minimum_lines < 1 or minimum_files < 1:
        raise ValueError("minimum line and file limits must both be positive")
    counts: list[FileCount] = []
    for path in sorted(source_paths(resolved), key=lambda item: item.as_posix().casefold()):
        line_count = effective_lines(path)
        relative = path.relative_to(resolved).as_posix()
        counts.append(FileCount(relative, path.suffix.lower().lstrip("."), line_count,
                                 line_count >= minimum_lines))
    counted = tuple(item for item in counts if item.qualifies)
    below = tuple(item for item in counts if not item.qualifies)
    met = len(counted) >= minimum_files and not below
    return AuditResult(str(resolved), minimum_lines, minimum_files, len(counts), len(counted),
                       sum(item.effective_lines for item in counted), len(below),
                       sum(item.effective_lines for item in below), met, counted, below)


def human_report(result: AuditResult) -> str:
    """List every included and below-threshold path for human inspection."""
    lines = [
        f"Audit root: {result.root}",
        f"Thresholds: {result.minimum_files} files, at least {result.minimum_lines} effective lines each",
        f"Candidate code files: {result.source_files}",
        f"Files counted: {result.qualifying_files}",
        f"Effective lines in counted files: {result.qualifying_lines}",
        f"Files below line limit: {result.below_line_limit}",
        f"Effective lines below the per-file limit: {result.below_lines}",
        f"Scale requirement: {'MET' if result.scale_requirement_met else 'NOT MET'}",
        "",
        "COUNTED FILES",
    ]
    lines.extend(f"{entry.effective_lines:6d}\t{entry.path}" for entry in result.counted)
    lines.extend(("", "BELOW LINE LIMIT"))
    lines.extend(
        f"{entry.effective_lines:6d}\t{entry.path}\tneeds {result.minimum_lines-entry.effective_lines} more"
        for entry in result.below
    )
    return "\n".join(lines)


def json_report(result: AuditResult) -> str:
    """Emit a stable machine-readable version for CI and progress records."""
    return json.dumps(asdict(result), indent=2, ensure_ascii=False)


def parse_arguments(arguments: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--minimum-lines", type=int, default=101)
    parser.add_argument("--minimum-files", type=int, default=1001)
    parser.add_argument("--json", action="store_true", help="print JSON instead of a text table")
    parser.add_argument("--strict", action="store_true", help="exit 1 when a threshold is unmet")
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    args = parse_arguments(arguments)
    try:
        result = audit(args.root, args.minimum_lines, args.minimum_files)
    except (OSError, ValueError) as error:
        print(f"audit_scale: {error}", file=sys.stderr)
        return 2
    output = json_report(result) if args.json else human_report(result)
    print(output)
    return 1 if args.strict and not result.scale_requirement_met else 0


if __name__ == "__main__":
    raise SystemExit(main())

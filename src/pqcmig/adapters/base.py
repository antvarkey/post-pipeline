"""What every adapter shares: the planning context, line edits and version rules."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from .. import lab, target
from ..model import Finding

CERTIFICATE_KINDS = {"issue_cert", "serve_cert", "dual_sign"}


@dataclass
class Context:
    """Read-only facts a plan is made from and checked against."""
    root: Path
    policy: dict
    profile: dict
    mode: str
    versions: dict[str, str]                       # declared for the target
    findings: list[Finding] = field(default_factory=list)

    @classmethod
    def load(cls, root: Path, policy: dict, profile: str, mode: str, findings=()) -> "Context":
        root = Path(root).resolve()
        return cls(root, policy, policy["profiles"][profile], mode, target.declared(root), list(findings))

    @cached_property
    def specs(self) -> dict[str, dict]:
        return {c["name"]: c for c in lab.pki(self.root)}

    def lacking(self, algorithm: str, products: tuple[str, ...]) -> str:
        """Why the target cannot use an algorithm, or an empty string when it can."""
        for product, minimum in self.policy["requires"].get(algorithm, {}).items():
            if product not in products:
                continue
            if product not in self.versions:
                return f"Declare the target's {product} version in pipeline.yaml: {algorithm} needs {product} {minimum} or later"
            if not target.at_least(self.versions[product], minimum):
                return f"{algorithm} needs {product} {minimum} or later; the target runs {self.versions[product]}"
        return ""

    def requires(self, action: dict, products: tuple[str, ...]) -> dict[str, str]:
        """Lowest product versions an action's new values need. Worked out from the values, not from what the planner says."""
        new = action.get("new", "")
        words = set(re.findall(r"[\w@.-]+", "\n".join(new) if isinstance(new, list) else new)) | {action["target"]}
        needed: dict[str, str] = {}
        for word in words:
            for product, minimum in self.policy["requires"].get(word, {}).items():
                if product in products and (product not in needed or target.parse(minimum) > target.parse(needed[product])):
                    needed[product] = minimum
        return needed


def line_of(root: Path, finding: Finding) -> str:
    return (root / finding.file).read_text(encoding="utf-8").splitlines()[finding.line - 1]


def replace_value(line: str, value: str) -> str:
    """Swap a setting's value; keep the indentation, name, separator and trailing semicolon."""
    match = re.match(r"(\s*[^\s=]+(?:\s*=\s*|\s+))(.*?)(;?\s*)$", line)
    return match[1] + value + match[3]


def replace_block(path: Path, old: list[str], new: list[str], line: int) -> bool:
    """Replace the run of lines that equals `old` and is nearest to `line`. False if there is none."""
    lines = path.read_text(encoding="utf-8").split("\n")
    starts = [i for i in range(len(lines) - len(old) + 1) if lines[i:i + len(old)] == old]
    if not starts:
        return False
    at = min(starts, key=lambda i: abs(i + 1 - line))
    lines[at:at + len(old)] = new
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return True


def set_line(root: Path, action: dict) -> set[str]:
    if not replace_block(root / action["file"], [action["old"]], [action["new"]], action["line"]):
        raise ValueError(f"{action['file']}: expected line not found")
    return {action["file"]}

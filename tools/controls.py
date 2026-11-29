#!/usr/bin/env python3
"""Planted-fault controls for terraform-provider-gitbolt (Servil Software Factory Causal Testing).

Verifies that baseline `go test ./...` passes, then plants 6 independent semantic
faults in isolated temp copies and confirms every single fault makes the suite FAIL.
"""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "skip-tree-digest-check",
        "internal/gitbolt/verify.go",
        "if actualTree != pc.ExpectedTree {",
        "if false && actualTree != pc.ExpectedTree {",
        "./internal/gitbolt",
    ),
    (
        "skip-parent-digest-check",
        "internal/gitbolt/verify.go",
        "if actualP != expP {",
        "if false && actualP != expP {",
        "./internal/gitbolt",
    ),
    (
        "accept-uppercase-hex",
        "internal/gitbolt/ref.go",
        "case b >= 'a' && b <= 'f':\n\t\treturn b - 'a' + 10, true",
        "case b >= 'a' && b <= 'f':\n\t\treturn b - 'a' + 10, true\n\tcase b >= 'A' && b <= 'F':\n\t\treturn b - 'A' + 10, true",
        "./internal/gitbolt",
    ),
    (
        "ignore-ref-pin-extraction",
        "internal/gitbolt/ref.go",
        "func ExtractBlake3PinFromRefname(ref string) (*Digest, error) {",
        "func ExtractBlake3PinFromRefname(ref string) (*Digest, error) {\n\treturn nil, nil",
        "./internal/gitbolt",
    ),
    (
        "allow-path-traversal",
        "internal/gitbolt/repo.go",
        'if seg == "" || seg == "." || seg == ".." {',
        "if false {",
        "./internal/gitbolt",
    ),
    (
        "skip-provider-tamper-enforcement",
        "internal/provider/data_commit.go",
        "if rep.Status == gitbolt.StatusDigestMismatch || rep.Status == gitbolt.StatusMalformed {",
        "if false && (rep.Status == gitbolt.StatusDigestMismatch || rep.Status == gitbolt.StatusMalformed) {",
        "./internal/provider",
    ),
]


def run_go_test(cwd, pkg):
    return subprocess.run(
        ["go", "test", "-count=1", pkg],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def main():
    print("=== Baseline: go test -count=1 ./... ===")
    base = run_go_test(ROOT, "./...")
    if base.returncode != 0:
        print(base.stdout)
        print("FAIL: baseline tests did not pass!", file=sys.stderr)
        return 1
    print("PASS: baseline passed.\n")

    failures = []
    for name, rel_path, old, new, pkg in CONTROLS:
        tmp = tempfile.mkdtemp(prefix=f"tf-gitbolt-ctrl-{name}-")
        try:
            work = os.path.join(tmp, "repo")
            shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", "dist", "terraform-provider-gitbolt"))
            target = os.path.join(work, rel_path)
            with open(target, "r", encoding="utf-8") as fh:
                src = fh.read()
            if src.count(old) != 1:
                print(f"FAIL [{name}]: anchor not uniquely matched in {rel_path} (count={src.count(old)})", file=sys.stderr)
                failures.append(name)
                continue
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(src.replace(old, new, 1))
            res = run_go_test(work, pkg)
            if res.returncode == 0:
                print(f"SURVIVED [{name}]: planted fault was NOT caught by {pkg}!", file=sys.stderr)
                failures.append(name)
            else:
                print(f"CAUGHT [{name}]: {pkg} failed as expected.")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    if failures:
        print(f"\nFAIL: {len(failures)} control(s) survived: {failures}", file=sys.stderr)
        return 1
    print(f"\nPASS: all {len(CONTROLS)}/{len(CONTROLS)} planted-fault controls caught.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

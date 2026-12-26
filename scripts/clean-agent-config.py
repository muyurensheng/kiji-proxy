#!/usr/bin/env python3
"""Remove Kiji settings from Codex, Claude Code and DeepSeek Harness.

Usage: scripts/clean-agent-config.py [--dry-run]

Every changed file gets a backup next to it. The Kiji service, its data and its
CA are not touched. Exits with 1 when a setting needs a manual change.
"""
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

HOME = Path.home()
KIJI = re.compile(
    r"(?:127\.0\.0\.1|localhost|\[::1\]):607[89]\b"
    r"|kiji-proxy-(?:regex|onnx)/|/\.kiji-proxy/certs|Kiji Privacy Proxy/certs|\$\{?KIJI"
)
BLOCK = re.compile(r"^# >>> kiji >>>\n.*?^# <<< kiji <<<\n?", re.M | re.S)
# Unindented only: removing a line inside a shell function could break it.
ASSIGNMENT = re.compile(r"^(?:export\s+|alias\s+)?\w+=")


def clean_shell(text):
    lines = BLOCK.sub("", text).splitlines(keepends=True)
    return "".join(x for x in lines if not (ASSIGNMENT.match(x) and KIJI.search(x)))


def clean_toml(text):
    """Drop the custom provider described in docs/09-coding-agents.md."""
    text = re.sub(r'^\s*model_provider\s*=\s*"kiji"[^\n]*\n', "", text, flags=re.M)
    out, skip = [], False
    for line in text.splitlines(keepends=True):
        if re.match(r"\s*\[", line):
            skip = bool(re.match(r"\s*\[model_providers\.kiji[.\]]", line))
        if not skip:
            out.append(line)
    return "".join(out)


def clean_json(text):
    data = json.loads(text)
    env = data.get("env")
    if not isinstance(env, dict):
        return text
    kept = {k: v for k, v in env.items() if not KIJI.search(str(v))}
    if kept == env:
        return text
    if kept:
        data["env"] = kept
    else:
        del data["env"]
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def targets():
    for name in (".codex/.env", ".claude/.env", ".dsh/.env"):
        yield HOME / name, clean_shell
    for name in (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile"):
        yield HOME / name, clean_shell
    yield HOME / ".codex/config.toml", clean_toml
    for name in (".claude/settings.json", ".claude/settings.local.json"):
        yield HOME / name, clean_json
    # Report only: the original provider address is unknown.
    for path in sorted(HOME.glob(".dsh/profiles/*/cordis*.yml")):
        yield path, lambda text: text


def main():
    if sys.argv[1:] not in ([], ["--dry-run"]):
        sys.exit(__doc__)
    dry_run = bool(sys.argv[1:])
    stamp = time.strftime("%Y%m%d-%H%M%S")
    changed = manual = 0
    for path, clean in targets():
        if not path.is_file():
            continue
        path = path.resolve()  # keep a symlinked dotfile a symlink
        text = path.read_text(encoding="utf-8")
        try:
            new = clean(text)
        except ValueError as error:
            print(f"MANUAL  {path}: invalid JSON ({error})")
            manual += 1
            continue
        if new != text:
            changed += 1
            print(f"{'WOULD CLEAN' if dry_run else 'CLEANED'}  {path}")
            if not dry_run:
                shutil.copy2(path, f"{path}.kiji-bak-{stamp}")
                if new.strip():
                    tmp = Path(f"{path}.kiji-tmp")
                    shutil.copy2(path, tmp)
                    tmp.write_text(new, encoding="utf-8")
                    os.replace(tmp, path)
                else:
                    path.unlink()
        for number, line in enumerate(new.splitlines(), 1):
            if KIJI.search(line) and not line.lstrip().startswith("#"):
                print(f"MANUAL  {path}:{number}: still points to Kiji")
                manual += 1
    print(f"{changed} file(s) {'to clean' if dry_run else 'cleaned'}, {manual} manual item(s).")
    if changed and not dry_run:
        print("Restart Codex, Claude Code, DeepSeek Harness and open terminals.")
    return 1 if manual else 0


if __name__ == "__main__":
    sys.exit(main())

"""Additive Codex skill/MCP installation with collision checks and config backups."""

from __future__ import annotations

import json
import shutil
import sys
import tomllib
from pathlib import Path

from .config import Settings
from .db import now
from .security import SafetyError, no_links

REQUIRED = (
    "SKILL.md",
    "agents/openai.yaml",
    "references/retrieval-protocol.md",
    "references/investigation-protocol.md",
    "references/architecture-guidelines.md",
    "references/security-policy.md",
    "scripts/health-check.py",
    "scripts/query-project.py",
)

POLICY = """<!-- JXPI project-intelligence policy -->
Before substantial coding, use the project-intelligence skill to consult local
JXPI, verify index freshness, inspect relevant architecture and prior findings,
and check current source before implementation. After coding, run relevant tests
and update the index. For an explicit quick change or unavailable JXPI, continue
normal source investigation and state the limitation. User instructions prevail.
<!-- End JXPI project-intelligence policy -->
"""


def install(
    settings: Settings, user_home: Path | None = None, *, allow_config_update: bool = False
) -> dict:
    user_home = no_links(user_home or Path.home())
    skill = no_links(user_home / ".agents/skills/project-intelligence")
    config = no_links(user_home / ".codex/config.toml")
    instructions = no_links(user_home / ".codex/AGENTS.md")
    template = Path(__file__).parent / "skill"
    if skill.exists():
        if any(
            not (skill / name).is_file()
            or (skill / name).read_bytes() != (template / name).read_bytes()
            for name in REQUIRED
        ):
            raise SafetyError("Existing project-intelligence skill differs; no files overwritten")
    original = config.read_text("utf-8") if config.exists() else ""
    parsed = tomllib.loads(original)
    command = str(Path(sys.executable).resolve())
    args = ["-m", "jxpi.mcp_server", "--home", str(settings.storage_dir)]
    # Source checkout support is explicit and persists for MCP launches after restart.
    source = str(Path(__file__).resolve().parent.parent)
    existing = parsed.get("mcp_servers", {}).get("jxpi")
    entry = {
        "command": command,
        "args": args,
        "startup_timeout_sec": 30,
        "tool_timeout_sec": 300,
        "env": {"PYTHONPATH": source},
    }
    if existing and existing != entry:
        raise SafetyError("Existing jxpi MCP configuration differs; no configuration overwritten")
    if original and not existing and not allow_config_update:
        raise SafetyError(
            "Adding MCP to an existing config requires --allow-config-update; a backup will be created"
        )
    original_instructions = instructions.read_text("utf-8") if instructions.exists() else ""
    if original_instructions and POLICY not in original_instructions and not allow_config_update:
        raise SafetyError(
            "Adding global JXPI instructions requires --allow-config-update; a backup will be created"
        )
    # Preflight completes before mutation. New skill files never replace existing ones.
    skill.parent.mkdir(parents=True, exist_ok=True)
    if not skill.exists():
        shutil.copytree(template, skill, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    backup = None
    if not existing:
        config.parent.mkdir(parents=True, exist_ok=True)
        if config.exists():
            backup = config.with_name("config.toml.jxpi-" + now().replace(":", "-") + ".bak")
            shutil.copy2(config, backup)
        # TOML quoted strings use JSON escaping, but never enter shell text.
        addition = (
            "\n[mcp_servers.jxpi]\ncommand = "
            + json.dumps(command)
            + "\nargs = "
            + json.dumps(args)
            + "\nstartup_timeout_sec = 30\ntool_timeout_sec = 300\n[mcp_servers.jxpi.env]\nPYTHONPATH = "
            + json.dumps(source)
            + "\n"
        )
        # Avoid replacing the existing config inode; append only a new named section.
        with config.open("a", encoding="utf-8") as stream:
            stream.write(addition)
    instruction_backup = None
    if POLICY not in original_instructions:
        instructions.parent.mkdir(parents=True, exist_ok=True)
        if instructions.exists():
            instruction_backup = instructions.with_name(
                "AGENTS.md.jxpi-" + now().replace(":", "-") + ".bak"
            )
            shutil.copy2(instructions, instruction_backup)
        with instructions.open("a", encoding="utf-8") as stream:
            stream.write("\n" + POLICY)
    return {
        **verify(settings, user_home),
        "config_backup": str(backup) if backup else None,
        "instructions_backup": str(instruction_backup) if instruction_backup else None,
    }


def verify(settings: Settings, user_home: Path | None = None) -> dict:
    user_home = no_links(user_home or Path.home())
    skill = user_home / ".agents/skills/project-intelligence"
    config = user_home / ".codex/config.toml"
    instructions = user_home / ".codex/AGENTS.md"
    policy_ok = instructions.is_file() and POLICY in instructions.read_text("utf-8")
    missing = [name for name in REQUIRED if not (skill / name).is_file()]
    parsed = tomllib.loads(config.read_text("utf-8")) if config.exists() else {}
    entry = parsed.get("mcp_servers", {}).get("jxpi", {})
    mcp_ok = bool(
        entry.get("command")
        and Path(entry["command"]).is_file()
        and entry.get("args") == ["-m", "jxpi.mcp_server", "--home", str(settings.storage_dir)]
        and "url" not in entry
    )
    return {
        "ok": not missing and mcp_ok and policy_ok,
        "skill_path": str(skill),
        "missing_skill_files": missing,
        "mcp_config": str(config),
        "mcp_config_valid": mcp_ok,
        "global_instructions": str(instructions),
        "global_policy_installed": policy_ok,
        "transport": "stdio",
        "note": "File/config validation; live MCP handshake is a separate check. Restart Codex to discover a newly installed skill/server.",
    }

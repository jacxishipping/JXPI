# JX Project Intelligence

JXPI stores local project knowledge outside repositories, provides evidence-based
code and architecture investigation, and exposes it through a stdio MCP server.
Source code is always authoritative. No API keys, cloud services, telemetry or
source uploads are required or supported.

**Current release: 0.1.0.** The working baseline includes Python AST analysis,
conservative multilingual fallbacks, SQLite FTS5, real corpus-trained LSA semantic
retrieval, a relationship graph, investigation/decision memory, incremental scans,
monitoring, backups, 39 MCP tools and a complete Codex skill. Optional Tree-sitter,
Typer, Watchdog and pretrained neural inference depend on locally available packages.
See [limitations](docs/LIMITATIONS.md) and [validation](VALIDATION.md) for what was
actually exercised in this environment.

## Install

Python 3.11+ is required. The normal setup installs into an isolated environment:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[parsers,test]"
.venv\Scripts\jxpi init
.venv\Scripts\jxpi doctor
.venv\Scripts\jxpi register C:\path\to\project
.venv\Scripts\jxpi scan-all
```

On Unix, use `.venv/bin/python` and `.venv/bin/jxpi`. For a restricted environment
with Pydantic, NumPy and the MCP SDK already installed, the source checkout runs
with `PYTHONPATH=src` and `python -m jxpi`. The CLI has an argparse fallback when
Typer is absent, and monitoring falls back to periodic reconciliation when Watchdog
is absent. Missing syntax parsers are reported as partial analysis, never success.

Runtime data defaults to `%LOCALAPPDATA%\JXPI` on Windows and
`$XDG_DATA_HOME/jxpi` or `~/.local/share/jxpi` on Linux. Override it with `JXPI_HOME`
or `jxpi --home <external-directory> ...`; place `--home` before the command.
Storage inside a registered repository, a Git checkout or a detected software
project is rejected. Configuration is created only when absent.

## Use

```text
jxpi discover <parent-directory> --register
jxpi repositories
jxpi scan <repository-ID-or-name>
jxpi search "authentication middleware" --repository <ID>
jxpi semantic "account permission checks"
jxpi symbol authorize
jxpi architecture <ID>
jxpi graph <ID> --limit 50
jxpi impact authorize <ID>
jxpi context <ID> "change account permissions" --max-chars 12000
jxpi freshness <ID>
jxpi investigate "connection failure" <ID> --problem "Connections time out"
jxpi investigations --query connection
jxpi decisions --record decision.json
jxpi save-investigation investigation.json
jxpi sync
jxpi watch
jxpi backup
jxpi restore <backup-path> --confirm
jxpi security-check
```

Commands emit structured JSON, errors go to stderr. Exit codes: 0 success,
1 runtime/I/O error, 2 invalid input or safety rejection, 3 failed verification,
130 interruption. `scan-all`, `reindex`, `reindex-all`, `status`, `doctor`,
`embeddings --retrain`, and `watch --once` support maintenance.

## Codex integration

```text
jxpi codex install
jxpi codex verify
jxpi mcp
```

If a Codex config already exists, use `jxpi codex install --allow-config-update`
to explicitly authorize an additive MCP entry; JXPI creates a timestamped backup.
It refuses conflicting existing `jxpi` MCP entries or changed skill files. It also
adds the requested pre/post-coding policy to `~/.codex/AGENTS.md`, preserving and
backing up existing instructions when authorized. No existing entries are replaced. The skill is installed at
`~/.agents/skills/project-intelligence/`; MCP is configured in
`~/.codex/config.toml` using an absolute Python executable and stdio transport.
Restart Codex after installation. The verifier checks files and configuration;
the test suite separately starts a server and exercises every MCP tool through
the real SDK client.

Skills guide agent behavior; they are not an execution-level security mechanism.
See [installation](docs/INSTALLATION.md) for global instructions, manual setup,
offline packages, Windows sandbox restrictions and neural model configuration.

## Privacy and correctness

Mandatory exclusions cover secret files, credentials, keys, dependency folders,
generated output, databases and logs. Symlinks/junctions, traversal, binary files
and oversized source files are rejected. Stored content and memory are redacted
for common secret patterns. Pattern detection cannot guarantee finding arbitrary
secrets; secret values do not belong in source files or investigation records.

Retrieval hashes the actual source before returning evidence. Stale code hits are
omitted by default; an explicit stale opt-in returns current source lines and marks
indexed symbols as stale. Static graph edges and memory evidence expose freshness.
Architecture distinguishes declarations, inferences and unknowns. Recorded test
results are the saving agent's assertions, not tests executed by JXPI.

Run `python -m pytest -q` for tests. Read [architecture](docs/ARCHITECTURE.md),
[usage examples](docs/USAGE.md), and [limitations](docs/LIMITATIONS.md).

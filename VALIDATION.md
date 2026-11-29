# Executed validation and remaining work

This is a working local JXPI 0.1.0 implementation, with explicitly bounded analysis.
It does not claim complete production language coverage or a completed user-level
installation in this restricted session.

## Environment

Windows build 26100; Python 3.12.7; SQLite 3.45.3 with FTS5; MCP Python SDK 1.30.0;
Codex CLI 0.172.0. About 138 GiB of disk was available at initial inspection.
The original workspace was empty and had no Git repository.

## Executed checks

- `python -m pytest tests -q -p no:cacheprovider --tb=short`: **23 passed, 1 skipped**.
  The skipped fixture requires Windows symlink creation permission. File size,
  traversal, exclusions and external-storage rejection have independent tests.
- `python -m ruff check src tests scripts`: passed; source formatted with Ruff.
- Skill creator `quick_validate.py src/jxpi/skill`: passed.
- A real stdio MCP server was started with the SDK client. Initialize, tool listing,
  all **39 tools**, writes, strict input rejection, limits and forbidden paths were
  exercised. The process was stopped after the test; no background service or
  listener is claimed to remain running.
- Wheel build and local `.venv/Scripts/jxpi.exe` installation succeeded using the
  already available packages and a process-local Windows temporary-mode workaround.
- Actual self-indexing, a separate sample repository, cross-project search, local
  LSA inference, source freshness, architecture evidence and integrity were checked.
- Isolated skill/MCP/global-instruction installation, existing configuration backup,
  idempotency, collision rejection and both skill helper scripts were exercised.
- Secret exclusion/redaction, FTS5, API/ORM/SQL declarations, static graph, file
  changes/renames/deletions, Git branch detection, transactional failure recovery,
  investigation/decision persistence, polling reconciliation and backup/restore pass.

The SQLite online backup connection initially remained open on Windows; explicit
connection closure fixed it. A Git subprocess inherited the MCP input stream and
blocked graph retrieval; using DEVNULL for Git stdin fixed the real protocol test.
Windows log handles are now closed when switching data homes. These findings were
verified through executed tests rather than simulated results.

## Measured performance

Synthetic workload: 250 short Python modules, two parser workers, local disk,
real LSA training/inference. Latest scan **3.188 s**; unchanged scan **1.781 s**
with **zero** embeddings regenerated; one-file modification **1.954 s** with exactly
**one** vector regenerated. Median five-query latency: keyword **317.338 ms**,
semantic **304.265 ms**, hybrid **591.158 ms**. Peak process RSS about **49.1 MiB**;
database **1,249,280 bytes**. Integrity passed. These measurements do not establish
performance for arbitrary large monorepositories.

The machine-readable performance, security, architecture and operational reports
are written under the external validation data home's `exports/` directory.

## Operational paths

- Source: `C:/Users/Administrator/Documents/GitHub/JXPI`.
- Installed local CLI: `.venv/Scripts/jxpi.exe` in that source checkout.
- Actual working validation database:
  `C:/Users/Administrator/AppData/Local/Temp/JXPI-Validation/database/knowledge.db`.
- Reports: `C:/Users/Administrator/AppData/Local/Temp/JXPI-Validation/exports/`.
- Isolated Codex skill/config/global instructions:
  `C:/Users/Administrator/AppData/Local/Temp/JXPI-Codex-Validation/`.

Temporary storage is operational but can be cleared by the OS. It is not the
requested permanent LocalAppData installation. The permanent installation attempts
returned WinError 5 for `%LOCALAPPDATA%/JXPI` and
`~/.agents/skills/project-intelligence`. The user's existing Codex configuration
was not replaced. Package downloads were refused by network restrictions; no
pretrained embedding model was downloaded.

## Acceptance status

| Capability | Implemented and tested here | Remaining limitation |
| --- | --- | --- |
| Initialization, registry, external SQLite, FTS5 | Yes | Permanent data location blocked |
| Multiple repositories and cross-project retrieval | Yes | Validation includes JXPI and an explicit sample fixture |
| Python AST, declarations, static relationships | Yes | Dynamic behavior and full type resolution remain incomplete |
| Requested language classification | Yes | Rich language coverage requires more tested adapters |
| Tree-sitter | Adapter implemented | Dependencies unavailable; not runtime tested here |
| API/database extraction | Tested supported declarations | Comprehensive schemas, middleware, migrations and ORM relations remain partial |
| Architecture reports with evidence | Yes, all 20 topics | Unknowns remain where evidence is insufficient |
| Full-text and real semantic/hybrid search | Yes, LSA | Pretrained neural model not installed or tested |
| Investigation and decision memory | Yes | Test verification is the saving agent's recorded assertion |
| Incremental updates, recovery, polling, freshness | Yes | Watchdog unavailable; syntax-tree edit reuse not implemented |
| Git metadata | Branch and dirty-source tests | Commit hash reading implemented; no user repository commits created |
| MCP | All 39 tools tested over stdio | Data payloads use a validated JSON envelope rather than a distinct typed model for every result row |
| Skill and global instruction policy | Bundle and isolated install verified | Live user installation blocked; Codex restart required afterward |
| Security check and SQLite integrity | Passed on actual validation data | Pattern-based secret detection and process-tree listener audit have stated limits |
| Backups/restoration | Yes | Filesystem protection; no application-level encryption |
| Unix compatibility | Paths/permissions implemented | No Unix host execution in this Windows session |

## Finish the user-level installation

From a normal user terminal with package access or trusted offline wheels:

```powershell
cd C:\Users\Administrator\Documents\GitHub\JXPI
.\scripts\Install-JXPI.ps1 -AllowConfigUpdate
.venv\Scripts\jxpi register C:\Users\Administrator\Documents\GitHub\JXPI
.venv\Scripts\jxpi scan-all
.venv\Scripts\jxpi security-check
.venv\Scripts\jxpi codex verify
```

The installer backs up and appends to existing MCP/global-instruction configuration;
conflicting entries or changed skills are never replaced. Restart Codex afterward.
See [installation](docs/INSTALLATION.md) and [limitations](docs/LIMITATIONS.md).

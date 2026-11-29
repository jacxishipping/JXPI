# Installation and local operation

## Prerequisites

Install Python 3.11+, Git (optional for revision intelligence), and dependencies
from `pyproject.toml` in a virtual environment. Inspect free disk space before
model downloads. Normal dependencies are Pydantic, Typer, NumPy, MCP, Watchdog and psutil;
Tree-sitter grammars and sentence-transformers are extras. sqlite3 is built into
Python; confirm your SQLite includes FTS5 using `jxpi doctor`.

For offline installation, obtain compatible, trusted wheels on a machine with
network access and use `pip install --no-index --find-links <wheel-directory>`.
JXPI does not download packages, grammars or models while indexing.

## Configuration

`jxpi init` creates external directories and `config/settings.toml`. Settings are
validated with Pydantic; unknown keys fail. The database is the transactional
repository registry. `registered_repository_paths` is an informational setting;
use `register`/`unregister` to change the registry. `repositories.toml` documents
this choice. `privacy.toml` documents immutable defaults; editable controls live
in settings.toml. Exclusion patterns add to mandatory security exclusions.

Supported settings include workers (1–16), maximum source bytes (default 1 MiB),
embedding backend/model/device, dimensions, batch size, bounded training sample
and vocabulary, result/context limits, debounce/reconciliation intervals, and log
level. Network, telemetry and MCP transport are locked to safe values. A data home
selected using `--home` or `JXPI_HOME` is authoritative over the storage_dir field.

Windows directories inherit their per-user parent ACL. On Unix, storage directories
are 0700 and database/backups 0600. Administrators can override local permissions.
Use OS volume encryption for encrypted backups; JXPI does not encrypt backups.

## Semantic retrieval

The default **local-lsa-v1** backend trains a real TF-IDF/SVD embedding model from
indexed chunks using NumPy. It requires no pretrained model or network. Training
uses at most 4096 chunks and 4096 terms by default; all chunks are subsequently
embedded in batches. The projection remains frozen during incremental updates;
unchanged vectors are reused. Run `jxpi embeddings --retrain` when vocabulary
changes materially. Retraining necessarily regenerates vectors for a new model
generation. LSA has no pretrained understanding of natural language.

To use pretrained neural embeddings, install the `neural` extra, obtain explicit
approval for the model download, place a trusted sentence-transformers model
under `<data-home>/models/embeddings/<model-name>`, and set:

```toml
embedding_backend = "sentence-transformers"
embedding_model = "C:/external/JXPI/models/embeddings/all-MiniLM-L6-v2"
embedding_device = "cpu"
```

Set a platform-appropriate absolute path. Inference uses `local_files_only=True`
and `trust_remote_code=False`. No automatic model download is supported. An
unavailable model is a real error; it is never replaced with fabricated vectors.

## Codex setup

`jxpi codex install --allow-config-update` copies the full skill and appends a
named MCP entry after backing up an existing config. It never replaces existing
sections. It adds global pre/post-coding instructions to `~/.codex/AGENTS.md` and
backs up existing instructions before an authorized append. Without the flag,
existing configuration and instructions remain untouched. Changed skills
and conflicting MCP entries require manual review. An isolated dry installation
can use `--user-home <temporary-directory>`.

The equivalent MCP configuration is:

```toml
[mcp_servers.jxpi]
command = "C:/absolute/path/to/.venv/Scripts/python.exe"
args = ["-m", "jxpi.mcp_server", "--home", "C:/external/JXPI"]
startup_timeout_sec = 30
tool_timeout_sec = 300

[mcp_servers.jxpi.env]
PYTHONPATH = "C:/absolute/path/to/JXPI/src"
```

Use `.venv/bin/python` on Unix. A packaged install does not need PYTHONPATH; the
installer includes it to support stable source checkouts too.

The installer adds the following universal policy to global Codex instructions.
For manual installation, incorporate it after reviewing any existing rules:

> Before substantial coding, use the project-intelligence skill to consult JXPI,
> check index freshness, retrieve relevant architecture and prior findings, and
> verify current source. After coding, run relevant tests and update the index.
> For an explicit quick change or unavailable JXPI, inspect source normally and
> report the limitation. User instructions take precedence.

Automatic skill selection remains enabled. A skill cannot enforce a hard runtime
gate against a user's override, unavailable tool or a client that has not loaded it.

## Restricted Windows sessions

This build session permits workspace/temporary-directory writes but rejects the
normal LocalAppData JXPI location and user skill/config installation. An external
temporary data home supports actual indexing and protocol tests, but it is not a
durable production installation. Run the installer from an unrestricted user
terminal to finish global integration. Network package downloads may also be
blocked; use trusted offline wheels.

Some restricted Windows tokens cannot create Python's mode-0700 temporary
directories or overlapped named pipes. JXPI inherits Windows parent ACLs. The MCP
integration test uses the SDK's supported selector-loop stdio fallback when
overlapped pipes are restricted; the server itself uses ordinary stdio.

## Backup and recovery

`backup` uses SQLite's online backup API. `restore` accepts only a validated backup
inside this data home's backups directory, requires `--confirm`, and creates a
safety backup before replacing intelligence data. Stop any separate MCP/watch
process before restoration. Never restore databases from an untrusted party.
Writer operations use an OS lock; a crash releases it. An interrupted scan resumes
through content hashes and a full reconciliation; it does not discard committed
file batches. Backup files should remain outside repositories and version control.

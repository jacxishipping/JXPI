CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS repositories(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, root TEXT NOT NULL UNIQUE,
 metadata TEXT NOT NULL DEFAULT '{}', branch TEXT, revision TEXT, last_scan TEXT,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
CREATE TABLE IF NOT EXISTS directories(id INTEGER PRIMARY KEY, repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE, path TEXT NOT NULL, UNIQUE(repository_id,path));
CREATE TABLE IF NOT EXISTS files(
 id INTEGER PRIMARY KEY, repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,
 path TEXT NOT NULL, language TEXT NOT NULL, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
 content_hash TEXT NOT NULL, parser TEXT NOT NULL, parser_version TEXT NOT NULL,
 parse_status TEXT NOT NULL CHECK(parse_status IN ('parsed','partial','failed','text','unsupported','excluded')),
 confidence REAL NOT NULL CHECK(confidence BETWEEN 0 AND 1), errors TEXT NOT NULL DEFAULT '[]',
 indexed_at TEXT NOT NULL, revision TEXT, seen_job INTEGER, UNIQUE(repository_id,path));
CREATE INDEX IF NOT EXISTS files_repository_language ON files(repository_id,language);
CREATE TABLE IF NOT EXISTS file_versions(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,content_hash TEXT NOT NULL,revision TEXT,indexed_at TEXT NOT NULL,UNIQUE(file_id,content_hash));
CREATE TABLE IF NOT EXISTS languages(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,name TEXT NOT NULL,UNIQUE(repository_id,name));
CREATE TABLE IF NOT EXISTS frameworks(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,name TEXT NOT NULL,evidence TEXT NOT NULL,UNIQUE(repository_id,name));
-- Keep in sync with _SYMBOLS_V3_DDL in db.py (run-009 A1); fresh-vs-migrated shape equivalence is tested.
CREATE TABLE IF NOT EXISTS symbols(
 id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,
 name TEXT NOT NULL,qualified_name TEXT NOT NULL,kind TEXT NOT NULL,signature TEXT NOT NULL DEFAULT '',
 documentation TEXT NOT NULL DEFAULT '',start_line INTEGER NOT NULL,end_line INTEGER NOT NULL,
 start_column INTEGER NOT NULL DEFAULT 0,
 confidence REAL NOT NULL,UNIQUE(file_id,qualified_name,start_line,start_column));
CREATE INDEX IF NOT EXISTS symbols_name ON symbols(name);
CREATE TABLE IF NOT EXISTS symbol_locations(id INTEGER PRIMARY KEY,symbol_id INTEGER NOT NULL REFERENCES symbols ON DELETE CASCADE,line INTEGER NOT NULL,end_line INTEGER NOT NULL,column_number INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS imports(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,module TEXT NOT NULL,name TEXT NOT NULL DEFAULT '',alias TEXT NOT NULL DEFAULT '',line INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS exports(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,name TEXT NOT NULL,line INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS calls(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,caller TEXT NOT NULL,callee TEXT NOT NULL,line INTEGER NOT NULL,confidence REAL NOT NULL);
CREATE INDEX IF NOT EXISTS calls_callee ON calls(callee);
CREATE TABLE IF NOT EXISTS inheritance(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,child TEXT NOT NULL,parent TEXT NOT NULL,line INTEGER NOT NULL,confidence REAL NOT NULL);
CREATE TABLE IF NOT EXISTS interfaces(id INTEGER PRIMARY KEY,symbol_id INTEGER NOT NULL REFERENCES symbols ON DELETE CASCADE,name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS api_endpoints(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,method TEXT NOT NULL,path TEXT NOT NULL,handler TEXT NOT NULL,line INTEGER NOT NULL,details TEXT NOT NULL,confidence REAL NOT NULL);
CREATE TABLE IF NOT EXISTS database_models(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,name TEXT NOT NULL,table_name TEXT NOT NULL,line INTEGER NOT NULL,details TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS database_tables(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,name TEXT NOT NULL,line INTEGER NOT NULL,details TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS database_columns(id INTEGER PRIMARY KEY,table_id INTEGER NOT NULL REFERENCES database_tables ON DELETE CASCADE,name TEXT NOT NULL,data_type TEXT NOT NULL,constraints TEXT NOT NULL,line INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS dependencies(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,name TEXT NOT NULL,version TEXT NOT NULL,kind TEXT NOT NULL,line INTEGER NOT NULL,UNIQUE(file_id,name,kind));
CREATE TABLE IF NOT EXISTS architecture_components(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,name TEXT NOT NULL,kind TEXT NOT NULL,summary TEXT NOT NULL,evidence TEXT NOT NULL,confidence REAL NOT NULL,UNIQUE(repository_id,name));
CREATE TABLE IF NOT EXISTS architecture_relationships(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,file_id INTEGER REFERENCES files ON DELETE CASCADE,source TEXT NOT NULL,target TEXT NOT NULL,kind TEXT NOT NULL,line INTEGER NOT NULL,confidence REAL NOT NULL,details TEXT NOT NULL DEFAULT '{}',UNIQUE(repository_id,file_id,source,target,kind,line));
CREATE INDEX IF NOT EXISTS graph_source ON architecture_relationships(repository_id,source);
CREATE INDEX IF NOT EXISTS graph_target ON architecture_relationships(repository_id,target);
CREATE INDEX IF NOT EXISTS graph_kind ON architecture_relationships(repository_id,kind,file_id);
CREATE TABLE IF NOT EXISTS documentation(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL UNIQUE REFERENCES files ON DELETE CASCADE,title TEXT NOT NULL,kind TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS configuration_items(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,name TEXT NOT NULL,kind TEXT NOT NULL,line INTEGER NOT NULL,UNIQUE(file_id,name,line));
CREATE TABLE IF NOT EXISTS tests(id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,symbol_id INTEGER REFERENCES symbols ON DELETE CASCADE,name TEXT NOT NULL,framework TEXT NOT NULL,line INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS git_commits(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,revision TEXT NOT NULL,branch TEXT,observed_at TEXT NOT NULL,UNIQUE(repository_id,revision));
CREATE TABLE IF NOT EXISTS git_file_changes(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,revision TEXT,path TEXT NOT NULL,kind TEXT NOT NULL,previous_path TEXT,observed_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS investigations(id INTEGER PRIMARY KEY,repository_id INTEGER REFERENCES repositories ON DELETE CASCADE,title TEXT NOT NULL,problem TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('OPEN','INVESTIGATING','CONFIRMED','RESOLVED','REJECTED','SUPERSEDED')),details TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS investigation_findings(id INTEGER PRIMARY KEY,investigation_id INTEGER NOT NULL REFERENCES investigations ON DELETE CASCADE,claim TEXT NOT NULL,evidence TEXT NOT NULL,verification TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS bug_reports(id INTEGER PRIMARY KEY,investigation_id INTEGER NOT NULL REFERENCES investigations ON DELETE CASCADE,symptoms TEXT NOT NULL,root_cause TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS solutions(id INTEGER PRIMARY KEY,investigation_id INTEGER NOT NULL REFERENCES investigations ON DELETE CASCADE,approach TEXT NOT NULL,tests TEXT NOT NULL,verified INTEGER NOT NULL CHECK(verified IN (0,1)));
CREATE TABLE IF NOT EXISTS architecture_decisions(id INTEGER PRIMARY KEY,repository_id INTEGER REFERENCES repositories ON DELETE CASCADE,title TEXT NOT NULL,context TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('Proposed','Accepted','Deprecated','Superseded')),details TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS knowledge_documents(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,file_id INTEGER REFERENCES files ON DELETE CASCADE,kind TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,source_hash TEXT,created_at TEXT NOT NULL,UNIQUE(file_id,kind));
CREATE INDEX IF NOT EXISTS docs_repo_kind ON knowledge_documents(repository_id,kind);
CREATE TABLE IF NOT EXISTS knowledge_chunks(id INTEGER PRIMARY KEY,document_id INTEGER NOT NULL REFERENCES knowledge_documents ON DELETE CASCADE,ordinal INTEGER NOT NULL,start_line INTEGER NOT NULL,end_line INTEGER NOT NULL,body TEXT NOT NULL,content_hash TEXT NOT NULL,UNIQUE(document_id,ordinal));
CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(body,content=knowledge_chunks,content_rowid=id,tokenize='unicode61');
CREATE TRIGGER IF NOT EXISTS chunk_insert AFTER INSERT ON knowledge_chunks BEGIN INSERT INTO chunks_fts(rowid,body) VALUES(new.id,new.body); END;
CREATE TRIGGER IF NOT EXISTS chunk_delete AFTER DELETE ON knowledge_chunks BEGIN INSERT INTO chunks_fts(chunks_fts,rowid,body) VALUES('delete',old.id,old.body); END;
CREATE TRIGGER IF NOT EXISTS chunk_update AFTER UPDATE ON knowledge_chunks BEGIN INSERT INTO chunks_fts(chunks_fts,rowid,body) VALUES('delete',old.id,old.body); INSERT INTO chunks_fts(rowid,body) VALUES(new.id,new.body); END;
CREATE TABLE IF NOT EXISTS embeddings_metadata(id INTEGER PRIMARY KEY,chunk_id INTEGER NOT NULL UNIQUE REFERENCES knowledge_chunks ON DELETE CASCADE,model TEXT NOT NULL,content_hash TEXT NOT NULL,dimensions INTEGER NOT NULL,vector BLOB NOT NULL,generation INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS embedding_models(id INTEGER PRIMARY KEY CHECK(id=1),backend TEXT NOT NULL,model TEXT NOT NULL,generation INTEGER NOT NULL,corpus_hash TEXT NOT NULL,vocabulary TEXT NOT NULL,idf BLOB NOT NULL,projection BLOB NOT NULL,dimensions INTEGER NOT NULL,features INTEGER NOT NULL,trained_documents INTEGER NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS index_jobs(id INTEGER PRIMARY KEY,repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,status TEXT NOT NULL CHECK(status IN ('running','complete','failed','interrupted')),started_at TEXT NOT NULL,finished_at TEXT,processed INTEGER NOT NULL DEFAULT 0,errors INTEGER NOT NULL DEFAULT 0,details TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS index_errors(id INTEGER PRIMARY KEY,job_id INTEGER NOT NULL REFERENCES index_jobs ON DELETE CASCADE,path TEXT NOT NULL,error TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS project_tags(repository_id INTEGER NOT NULL REFERENCES repositories ON DELETE CASCADE,tag TEXT NOT NULL,PRIMARY KEY(repository_id,tag));

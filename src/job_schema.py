"""Validate investigation storage and apply explicitly requested schema upgrades."""

import json
from hashlib import sha256


# SHA-256 of each whitespace-normalized CREATE TABLE statement in
# tests/fixtures/legacy_investigation_jobs_schema.sql.
_INVESTIGATIONS_SCHEMA_SHA256 = "081a79c02b545a22b61b5ef6eb65d1a0a16ba20d457bcc16b71beebed995e6db"
_LEGACY_JOBS_SCHEMA_SHA256 = "cecd4082b3a09eea045ecd20003249b9730daeaeaf90fc0a537e8e422700d8e2"
_CREATE_JOBS_TABLE_SQL = """CREATE TABLE investigation_jobs (
    sequence INTEGER PRIMARY KEY,
    job_id TEXT NOT NULL UNIQUE CHECK(length(job_id) = 36),
    investigation_id TEXT NOT NULL UNIQUE CHECK(length(investigation_id) = 36),
    status TEXT NOT NULL CHECK(status IN
        ('queued','running','completed','failed','cancelled')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL CHECK(updated_at >= created_at),
    started_at TEXT,
    completed_at TEXT,
    request TEXT CHECK(length(request) BETWEEN 1 AND 1000),
    fingerprint TEXT CHECK(length(fingerprint) = 64),
    key_hash TEXT UNIQUE CHECK(length(key_hash) = 64),
    attempt_count INTEGER NOT NULL CHECK(attempt_count IN (0,1)),
    owner TEXT CHECK(length(owner) = 36),
    error_code TEXT,
    duration_ms INTEGER CHECK(duration_ms >= 0),
    cancel_requested_at TEXT,
    execution_timeout_seconds INTEGER,
    tool_call_budget INTEGER,
    CHECK((request IS NOT NULL) = (status IN ('queued','running'))),
    CHECK((fingerprint IS NOT NULL) = (request IS NOT NULL OR key_hash IS NOT NULL)),
    CHECK((owner IS NOT NULL) = (status = 'running')),
    CHECK((error_code IS NOT NULL) = (status = 'failed')),
    CHECK((started_at IS NOT NULL) = attempt_count),
    CHECK(attempt_count = (status IN ('running','completed','failed')
        OR (status='cancelled' AND started_at IS NOT NULL))),
    CHECK((completed_at IS NOT NULL) = (status IN ('completed','failed','cancelled'))),
    CHECK((duration_ms IS NOT NULL) = (completed_at IS NOT NULL AND attempt_count=1)),
    CHECK(cancel_requested_at IS NULL OR
          (status IN ('running','cancelled') AND attempt_count=1
           AND cancel_requested_at BETWEEN started_at AND updated_at)),
    CHECK(status!='cancelled' OR attempt_count=0 OR cancel_requested_at IS NOT NULL),
    CHECK((execution_timeout_seconds IS NULL) = (tool_call_budget IS NULL)),
    CHECK(execution_timeout_seconds IS NULL OR
          (attempt_count=1 AND execution_timeout_seconds > 0 AND tool_call_budget > 0))
)"""
_CREATE_JOB_INDEXES_SQL = (
    "CREATE UNIQUE INDEX one_running_job ON investigation_jobs(status) WHERE status='running'",
    "CREATE INDEX jobs_queued_sequence ON investigation_jobs(status, sequence) WHERE status='queued'",
    "CREATE INDEX jobs_fifo ON investigation_jobs(status, created_at, sequence)",
    "CREATE INDEX jobs_created ON investigation_jobs(created_at, sequence)",
)
_LEGACY_JOB_COLUMNS = """sequence, job_id, investigation_id, status, created_at, updated_at,
              started_at, completed_at, request, fingerprint, key_hash, attempt_count,
              owner, error_code, duration_ms"""


def _normalize_sql(sql):
    return " ".join(sql.split())


def _create_indexes(db):
    for statement in _CREATE_JOB_INDEXES_SQL:
        db.execute(statement)


V2 = 2
VERSION = 3

# Only the worker lease is cleared on completion. User identity never follows it.
_SUBMITTER = """submitted_by TEXT CHECK(submitted_by IS NULL OR (
    typeof(submitted_by) = 'text' AND length(submitted_by) = 36
    AND instr(submitted_by, char(0)) = 0
    AND submitted_by GLOB '????????-????-4???-[89ab]???-????????????'
    AND length(replace(submitted_by, '-', '')) = 32
    AND replace(submitted_by, '-', '') NOT GLOB '*[^0-9a-f]*'
    AND key_hash IS NOT NULL AND fingerprint IS NOT NULL
    AND typeof(key_hash) = 'text' AND typeof(fingerprint) = 'text'
    AND instr(key_hash, char(0)) = 0 AND instr(fingerprint, char(0)) = 0
    AND key_hash NOT GLOB '*[^0-9a-f]*' AND fingerprint NOT GLOB '*[^0-9a-f]*'
))"""
_OWNERSHIP_INDEXES = (
    "CREATE INDEX jobs_submitter_created ON investigation_jobs(submitted_by, created_at DESC, sequence DESC)",
    "CREATE INDEX jobs_submitter_status_created ON investigation_jobs(submitted_by, status, created_at DESC, sequence DESC)",
)
_IMMUTABLE_SUBMITTER = """CREATE TRIGGER immutable_job_submitter
BEFORE UPDATE OF submitted_by ON investigation_jobs
WHEN NEW.submitted_by IS NOT OLD.submitted_by
BEGIN SELECT RAISE(ABORT, 'Immutable job submitter'); END"""
_HISTORY_INDEXES = (
    "CREATE INDEX idx_investigation_timestamp ON investigations(timestamp)",
    "CREATE INDEX idx_investigation_verdict ON investigations(verdict)",
)


def _fingerprint(sql):
    return sha256(_normalize_sql(sql).encode()).hexdigest()


def _verify_objects(db, version):
    """Check the complete schema, including indexes, uniqueness and the sole v3 trigger."""
    tables = dict(db.execute("SELECT name, sql FROM sqlite_schema WHERE type='table'"))
    if _fingerprint(tables.pop("investigations", "")) != _INVESTIGATIONS_SCHEMA_SHA256:
        raise ValueError
    indexes = _HISTORY_INDEXES
    automatic = {"sqlite_autoindex_investigations_1"}
    triggers = {}
    if version or "investigation_jobs" in tables:
        table = tables.pop("investigation_jobs", "")
        expected = _CREATE_JOBS_TABLE_SQL
        indexes += _CREATE_JOB_INDEXES_SQL
        automatic.update(f"sqlite_autoindex_investigation_jobs_{i}" for i in range(1, 4))
        if version == VERSION:
            # SQLite appends a column before the first table-level constraint.
            expected = expected.replace("tool_call_budget INTEGER,",
                                        f"tool_call_budget INTEGER, {_SUBMITTER},")
            indexes += _OWNERSHIP_INDEXES
            triggers["immutable_job_submitter"] = _normalize_sql(_IMMUTABLE_SUBMITTER)
        if _fingerprint(table) != (_fingerprint(expected) if version else _LEGACY_JOBS_SCHEMA_SHA256):
            raise ValueError
    if tables:
        raise ValueError
    expected_indexes = {_normalize_sql(sql) for sql in indexes}
    for kind, name, sql in db.execute("SELECT type,name,sql FROM sqlite_schema WHERE type!='table'"):
        if kind == "trigger" and name in triggers and triggers.pop(name) == _normalize_sql(sql):
            continue
        if kind != "index":
            raise ValueError
        if sql is None and name in automatic:
            automatic.remove(name)
        elif sql and _normalize_sql(sql) in expected_indexes:
            expected_indexes.remove(_normalize_sql(sql))
        else:
            raise ValueError
    if automatic or expected_indexes or triggers:
        raise ValueError


def check_demo_history(db):
    """Guard the same read transaction that serves anonymous data."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, V2):
        raise ValueError
    _verify_objects(db, version)


def check_queue(db, *, analyst):
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version != (VERSION if analyst else V2):
        raise ValueError
    _verify_objects(db, version)


def check_integrity(db):
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise ValueError


def _data_digest(db):
    """Compare all original values in stable order without copying prompts to disk."""
    columns = _LEGACY_JOB_COLUMNS + ", cancel_requested_at, execution_timeout_seconds, tool_call_budget"
    digest = sha256()
    for query in (f"SELECT {columns} FROM investigation_jobs ORDER BY sequence",
                  "SELECT * FROM investigations ORDER BY investigation_id"):
        for row in db.execute(query):
            digest.update(json.dumps(tuple(row), allow_nan=False).encode("ascii") + b"\n")
        digest.update(b"\n")
    return digest.digest()


def upgrade_ownership(db, *, exclusive, validate):
    """Caller holds the exclusive worker slot and an immediate transaction."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if not exclusive or not db.in_transaction or version not in (V2, VERSION):
        raise ValueError
    _verify_objects(db, version)
    check_integrity(db)
    validate(db)
    if version == VERSION:
        return

    before = _data_digest(db)
    db.execute(f"ALTER TABLE investigation_jobs ADD COLUMN {_SUBMITTER}")
    for statement in _OWNERSHIP_INDEXES:
        db.execute(statement)
    db.execute(_IMMUTABLE_SUBMITTER)
    _verify_objects(db, VERSION)
    check_integrity(db)
    if db.execute("SELECT 1 FROM investigation_jobs WHERE submitted_by IS NOT NULL").fetchone():
        raise ValueError
    if _data_digest(db) != before:
        raise ValueError
    db.execute(f"PRAGMA user_version = {VERSION}")


def initialize(db, *, exclusive, validate):
    """Called only in BEGIN IMMEDIATE. No executescript or partial schema commits."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if not db.in_transaction or not exclusive or version not in (0, V2):
        raise ValueError
    _verify_objects(db, version)
    if version == V2:
        return
    table = db.execute("SELECT 1 FROM sqlite_schema WHERE name='investigation_jobs'").fetchone()
    if table:
        for row in db.execute(f"SELECT {_LEGACY_JOB_COLUMNS} FROM investigation_jobs"):
            validate(db, row)
        db.execute("ALTER TABLE investigation_jobs RENAME TO legacy_investigation_jobs")
    db.execute(_CREATE_JOBS_TABLE_SQL)
    if table:
        db.execute(f"""INSERT INTO investigation_jobs ({_LEGACY_JOB_COLUMNS})
                       SELECT {_LEGACY_JOB_COLUMNS} FROM legacy_investigation_jobs""")
        for source, target in (("legacy_investigation_jobs", "investigation_jobs"),
                               ("investigation_jobs", "legacy_investigation_jobs")):
            if db.execute(f"""SELECT {_LEGACY_JOB_COLUMNS} FROM {source}
                              EXCEPT SELECT {_LEGACY_JOB_COLUMNS} FROM {target} LIMIT 1""").fetchone():
                raise ValueError
        db.execute("DROP TABLE legacy_investigation_jobs")
    _create_indexes(db)
    _verify_objects(db, V2)
    db.execute(f"PRAGMA user_version = {V2}")

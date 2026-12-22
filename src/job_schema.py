"""Transactional upgrade of the shared investigations database from Phase 5A."""

from hashlib import sha256


VERSION = 2
# SHA-256 of the whitespace-normalized Phase 5A table (tests/phase5a.sql).
_HISTORY = "081a79c02b545a22b61b5ef6eb65d1a0a16ba20d457bcc16b71beebed995e6db"
_LEGACY = "cecd4082b3a09eea045ecd20003249b9730daeaeaf90fc0a537e8e422700d8e2"
_TABLE = """CREATE TABLE investigation_jobs (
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
_INDEXES = (
    "CREATE UNIQUE INDEX one_running_job ON investigation_jobs(status) WHERE status='running'",
    "CREATE INDEX jobs_queued_sequence ON investigation_jobs(status, sequence) WHERE status='queued'",
    "CREATE INDEX jobs_fifo ON investigation_jobs(status, created_at, sequence)",
    "CREATE INDEX jobs_created ON investigation_jobs(created_at, sequence)",
)
_COLUMNS = """sequence, job_id, investigation_id, status, created_at, updated_at,
              started_at, completed_at, request, fingerprint, key_hash, attempt_count,
              owner, error_code, duration_ms"""


def _normalized(sql):
    return " ".join(sql.split())


def _check_indexes(db):
    indexes = db.execute("""SELECT sql FROM sqlite_schema WHERE type='index'
                            AND tbl_name='investigation_jobs' AND sql IS NOT NULL""")
    if {_normalized(row[0]) for row in indexes} != set(_INDEXES):
        raise ValueError


def _create_indexes(db):
    for statement in _INDEXES:
        db.execute(statement)
    _check_indexes(db)


def initialize(db, *, exclusive, validate):
    """Called only in BEGIN IMMEDIATE. No executescript or partial schema commits."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    table = db.execute("""SELECT sql FROM sqlite_schema
                          WHERE type='table' AND name='investigation_jobs'""").fetchone()
    snapshot = db.execute("""SELECT sql FROM sqlite_schema
                            WHERE type='table' AND name='investigations'""").fetchone()
    if not snapshot or sha256(_normalized(snapshot[0]).encode()).hexdigest() != _HISTORY:
        raise ValueError
    if version == VERSION:
        if not table or _normalized(table[0]) != _normalized(_TABLE):
            raise ValueError
        _check_indexes(db)
        return
    if version != 0 or not exclusive:
        raise ValueError
    if db.execute("""SELECT 1 FROM sqlite_schema WHERE type IN ('trigger','view')
                     OR (type='table' AND name NOT IN ('investigations','investigation_jobs')
                         AND name NOT LIKE 'sqlite_%')""").fetchone():
        raise ValueError
    if table:
        if sha256(_normalized(table[0]).encode()).hexdigest() != _LEGACY:
            raise ValueError
        _check_indexes(db)
        for row in db.execute(f"SELECT {_COLUMNS} FROM investigation_jobs"):
            validate(db, row)
        db.execute("ALTER TABLE investigation_jobs RENAME TO jobs_phase5a")
    db.execute(_TABLE)
    if table:
        db.execute(f"""INSERT INTO investigation_jobs ({_COLUMNS})
                       SELECT {_COLUMNS} FROM jobs_phase5a""")
        for source, target in (("jobs_phase5a", "investigation_jobs"),
                               ("investigation_jobs", "jobs_phase5a")):
            if db.execute(f"""SELECT {_COLUMNS} FROM {source}
                              EXCEPT SELECT {_COLUMNS} FROM {target} LIMIT 1""").fetchone():
                raise ValueError
        db.execute("DROP TABLE jobs_phase5a")
    _create_indexes(db)
    db.execute(f"PRAGMA user_version = {VERSION}")

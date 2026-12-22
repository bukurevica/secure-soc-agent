CREATE TABLE investigations (
            investigation_id TEXT PRIMARY KEY NOT NULL,
            timestamp TEXT NOT NULL,

            verdict TEXT NOT NULL CHECK (
                verdict IN (
                    'ESCALATE_TO_TIER_2',
                    'CLOSE_AS_BENIGN',
                    'INSUFFICIENT_EVIDENCE'
                )
            ),

            report TEXT NOT NULL,

            duration_ms INTEGER NOT NULL
                CHECK (duration_ms >= 0),

            event_count INTEGER NOT NULL
                CHECK (event_count >= 0),

            tool_call_count INTEGER NOT NULL
                CHECK (tool_call_count >= 0),

            timeline_json TEXT NOT NULL,
            tools_json TEXT NOT NULL
        );

CREATE INDEX idx_investigation_timestamp
        ON investigations(timestamp)
        ;

CREATE INDEX idx_investigation_verdict
        ON investigations(verdict)
        ;

CREATE TABLE investigation_jobs (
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
);

CREATE UNIQUE INDEX one_running_job ON investigation_jobs(status) WHERE status='running';

CREATE INDEX jobs_queued_sequence ON investigation_jobs(status, sequence) WHERE status='queued';

CREATE INDEX jobs_fifo ON investigation_jobs(status, created_at, sequence);

CREATE INDEX jobs_created ON investigation_jobs(created_at, sequence);

PRAGMA user_version = 2;

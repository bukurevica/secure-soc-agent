"""Temporary job storage and scripted investigation results for queue, worker and agent tests."""

import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from src import audit_logger as audit
from src import investigation_repository as history
from src import job_repository as jobs


def agent_response(verdict="CLOSE_AS_BENIGN"):
    return {"messages": [SimpleNamespace(type="ai", content=f"VERDICT: {verdict}")]}


def investigation_snapshot(job):
    return dict(investigation_id=job["investigation_id"], report="VERDICT: CLOSE_AS_BENIGN",
                verdict="CLOSE_AS_BENIGN", duration_ms=12, timeline=[], audit_entries=[])


class InvestigationJobTestCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.db = self.root / "test jobs.db"
        self.log = self.root / "audit.jsonl"
        self.enterContext(patch.object(history, "INVESTIGATION_DATABASE_PATH", self.db))
        self.enterContext(patch.object(audit, "LOG_DIRECTORY", self.root))
        self.enterContext(patch.object(audit, "AUDIT_LOG_PATH", self.log))
        jobs.initialize_job_database()

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.db)) as connection, connection:
            return connection.execute(statement, args).fetchall()

    def assert_job_error(self, code, func, *args, **kwargs):
        with self.assertRaises(jobs.JobError) as error:
            func(*args, **kwargs)
        self.assertEqual(str(error.exception), code)


def scripted_model(*rounds, verdict="CLOSE_AS_BENIGN"):
    """Use real model binding and graph dispatch, with no external inference."""
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage

    class ScriptedModel(FakeMessagesListChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

    return ScriptedModel(responses=[
        *(AIMessage(content="", tool_calls=calls) for calls in rounds),
        AIMessage(content=f"VERDICT: {verdict}"),
    ])

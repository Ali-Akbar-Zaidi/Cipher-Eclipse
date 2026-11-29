"""CLI-supplied paths stay inside the project / temp folders; log text has no control characters."""

from __future__ import annotations

import sqlite3

import pytest

from eval.common import REPO_ROOT, load_scans, log_safe, safe_path
from ml.train_kev_classifier import _readonly_uri


def test_project_and_temp_paths_are_allowed(tmp_path):
    assert safe_path(REPO_ROOT / "backend" / "eval" / "results") == (REPO_ROOT / "backend" / "eval" / "results").resolve()
    assert safe_path(tmp_path / "out") == (tmp_path / "out").resolve()


def test_paths_outside_are_refused(tmp_path, monkeypatch):
    outside = REPO_ROOT.parent.parent / "somewhere-else"
    monkeypatch.setattr("eval.common.tempfile.gettempdir", lambda: str(tmp_path))
    with pytest.raises(ValueError):
        safe_path(outside)
    with pytest.raises(ValueError):
        safe_path(REPO_ROOT / ".." / ".." / "somewhere-else")  # traversal is resolved first
    with pytest.raises(ValueError):
        load_scans([outside])


def test_extra_roots_can_be_allowed(tmp_path, monkeypatch):
    extra = REPO_ROOT.parent.parent / "shared-results"
    monkeypatch.setattr("eval.common.tempfile.gettempdir", lambda: str(tmp_path))
    monkeypatch.setenv("EVAL_ALLOWED_ROOTS", str(extra))
    assert safe_path(extra / "x.json") == (extra / "x.json").resolve()


def test_log_safe_strips_newlines_and_control_chars():
    assert log_safe("evil.com\n2026-01-01 INFO forged line\x1b[31m") == "evil.com?2026-01-01 INFO forged line?[31m"
    assert len(log_safe("a" * 1000)) == 200


def test_readonly_uri_escapes_query_characters(tmp_path):
    # A crafted name cannot smuggle in "?mode=rwc" (string check: Windows forbids '?' in names).
    uri = _readonly_uri(tmp_path / "odd?mode=rwc.db")
    assert uri.endswith("?mode=ro") and uri.count("?") == 1 and "%3F" in uri

    db = tmp_path / "odd#name.db"
    sqlite3.connect(db).close()
    uri = _readonly_uri(db)
    assert "#" not in uri
    conn = sqlite3.connect(uri, uri=True)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("CREATE TABLE t (x)")  # read-only really applied
    conn.close()

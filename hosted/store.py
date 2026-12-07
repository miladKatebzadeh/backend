"""Account metadata only. Each user's monitoring data stays in their dedicated runtime."""
import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone

DAY = 86400


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


@contextmanager
def database():
    db = sqlite3.connect(os.environ['OPSHUB_ACCOUNT_DB'], timeout=8)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA foreign_keys=ON')
        with db:
            yield db
    finally:
        db.close()


def initialize():
    with database() as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript("""
          CREATE TABLE IF NOT EXISTS workspace (
            id TEXT PRIMARY KEY, github_id TEXT UNIQUE NOT NULL, username TEXT NOT NULL,
            created INTEGER NOT NULL, agent_hash TEXT UNIQUE, customer TEXT UNIQUE,
            paid INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS session (
            hash TEXT PRIMARY KEY, workspace TEXT REFERENCES workspace(id), expires INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS oauth (
            state TEXT PRIMARY KEY, verifier TEXT NOT NULL, expires INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS usage (
            workspace TEXT REFERENCES workspace(id), month TEXT NOT NULL, amount INTEGER NOT NULL,
            PRIMARY KEY(workspace, month));
          CREATE TABLE IF NOT EXISTS report (
            id INTEGER PRIMARY KEY, workspace TEXT REFERENCES workspace(id), incident INTEGER NOT NULL,
            created INTEGER NOT NULL, body TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS reports_workspace ON report(workspace, id);
        """)


def new_session(provider_id, name):
    token = secrets.token_urlsafe(40)
    now = int(time.time())
    with database() as db:
        db.execute('INSERT INTO workspace(id,github_id,username,created) VALUES(?,?,?,?) '
                   'ON CONFLICT(github_id) DO UPDATE SET username=excluded.username',
                   (secrets.token_hex(16), str(provider_id), name, now))
        workspace = db.execute('SELECT id FROM workspace WHERE github_id=?', (str(provider_id),)).fetchone()[0]
        db.execute('DELETE FROM report WHERE created < ?', (now - DAY * int(os.getenv('OPSHUB_REPORT_DAYS', '30')),))
        db.execute('DELETE FROM session WHERE expires<=?', (now,))
        db.execute('INSERT INTO session VALUES(?,?,?)', (digest(token), workspace, now + 7 * DAY))
    return token


def plan(row):
    if row['paid']:
        return 'subscribed', int(os.getenv('OPSHUB_PAID_LIMIT', '500'))
    if time.time() < row['created'] + DAY * int(os.getenv('OPSHUB_TRIAL_DAYS', '14')):
        return 'trial', int(os.getenv('OPSHUB_TRIAL_LIMIT', '20'))
    return 'expired', 0


def month():
    return datetime.now(timezone.utc).strftime('%Y-%m')


def reserve(workspace, period):
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM workspace WHERE id=?', (workspace,)).fetchone()
        _, limit = plan(row)
        db.execute('INSERT OR IGNORE INTO usage VALUES(?,?,0)', (workspace, period))
        return db.execute('UPDATE usage SET amount=amount+1 WHERE workspace=? AND month=? AND amount<?',
                          (workspace, period, limit)).rowcount == 1


def release(workspace, period):
    with database() as db:
        db.execute('UPDATE usage SET amount=MAX(amount-1,0) WHERE workspace=? AND month=?', (workspace, period))

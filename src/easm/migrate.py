"""Apply migrations/*.sql in order, once each, and give the restricted roles their passwords."""
import hashlib, os
from pathlib import Path

from psycopg import sql

DIRECTORY = Path(os.getenv('EASM_MIGRATIONS') or Path(__file__).resolve().parents[2] / 'migrations')
ROLES = {'easm_app': 'EASM_APP_PASSWORD', 'easm_auth': 'EASM_AUTH_PASSWORD', 'easm_worker': 'EASM_WORKER_PASSWORD'}
LOCK = 0x6561736D  # "easm"


def migrate(conn, directory=DIRECTORY):
    """Bring the database up to date in one transaction. Returns the names of the files that were applied."""
    files = sorted(Path(directory).glob('*.sql'))
    if not files:
        raise ValueError(f'no migrations in {directory}. Set EASM_MIGRATIONS to their folder')
    applied = []
    with conn.transaction():
        conn.execute('SELECT pg_advisory_xact_lock(%s)', (LOCK,))
        conn.execute('CREATE SCHEMA IF NOT EXISTS easm')
        conn.execute('CREATE TABLE IF NOT EXISTS easm.schema_migrations('
                     'name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())')
        done = dict(conn.execute('SELECT name, sha256 FROM easm.schema_migrations').fetchall())
        for path in files:
            text = path.read_text()
            sha = hashlib.sha256(text.encode()).hexdigest()
            if path.name in done:
                if done[path.name] != sha:
                    raise ValueError(f'{path.name} was changed after it was applied. Add a new migration instead')
                continue
            conn.execute(text)
            conn.execute('INSERT INTO easm.schema_migrations(name, sha256) VALUES(%s,%s)', (path.name, sha))
            applied.append(path.name)
        conn.execute('RESET search_path')
    return applied


def set_passwords(conn, passwords):
    """Let the restricted roles sign in. `passwords` is {role: password}."""
    for role, password in passwords.items():
        if role not in ROLES:
            raise ValueError(f'unknown role {role}')
        conn.execute(sql.SQL('ALTER ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(role), sql.Literal(password)))

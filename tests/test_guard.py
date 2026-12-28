"""What scripts/guard.py stops before an agent's shell runs it."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import guard  # noqa: E402

STOPPED = """docker run -d -e POSTGRES_PASSWORD=x postgres:16
docker run --name db -p 5433:5432 docker.io/library/postgres
sudo docker container run pgvector/pgvector:pg16
cd /tmp && docker create postgres:16-trixie
docker compose up -d
docker compose up -d --wait postgres
docker compose -f compose.yaml --profile worker start
docker-compose up
pg_dump -h localhost easm > dump.sql
cat x | /usr/lib/postgresql/16/bin/pg_restore -d easm
PGPASSWORD=x createdb copy
docker exec -i easm-test-db-1 pg_dump -U easm easm
if true; then docker compose up; fi
docker run \\
  postgres:16""".replace("\\\n", "\0").splitlines()
FINE = """make test
make up
docker ps -a
docker logs easm-test-db-1
docker compose run --rm admin tenant list
docker compose down
docker compose -p easm-test -f compose.test.yaml up -d --wait db
docker exec -it easm-test-db-1 psql -U easm
docker run --rm python:3.12-slim python -c 1
docker image inspect postgres:16-trixie
grep -rn pg_dump docs
git commit -m "Say why docker compose up is not for agents; pg_dump neither"
echo 'docker run postgres' >> notes.txt
echo "an open quote""".splitlines()


class Guard(unittest.TestCase):
    def test_what_makes_another_database_is_stopped(self):
        for command in STOPPED:
            command = command.replace("\0", "\\\n")
            with self.subTest(command):
                self.assertTrue(guard.refused(command))

    def test_the_rest_runs(self):
        for command in FINE:
            with self.subTest(command):
                self.assertIsNone(guard.refused(command))

    def test_text_in_a_heredoc_is_no_command(self):
        self.assertIsNone(guard.refused("cat > notes.md <<'END'\ndocker compose up\nEND\nmake test"))
        self.assertTrue(guard.refused("cat > notes.md <<END\ntext\nEND\ndocker compose up"))

    def test_as_claude_code_calls_it(self):
        def ask(text):
            return subprocess.run([sys.executable, ROOT / "scripts" / "guard.py"], input=text, capture_output=True, text=True)

        no = ask(json.dumps({"tool_name": "Bash", "tool_input": {"command": "createdb x"}}))
        self.assertEqual((no.returncode, "make test" in no.stderr), (2, True))
        self.assertEqual(ask(json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}})).returncode, 0)
        self.assertEqual(ask("not json").returncode, 0)

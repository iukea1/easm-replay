"""A skill added in one place has to reach both coding agents."""
import re
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / ".agents/skills"


@unittest.skipUnless((ROOT / ".git").exists() or SKILLS.is_dir(), "the test image has no project skills")
class Skills(unittest.TestCase):
    def test_claude_imports_the_shared_project_instructions(self):
        instructions = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertRegex(instructions, r"(?m)^@(?:\./)?AGENTS\.md[ \t]*$")

    def test_project_skill_names_match_the_available_workflows(self):
        instructions = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        names = set(re.findall(r"`(easm-[a-z0-9-]+)`", instructions))
        self.assertTrue(names)
        self.assertEqual(names, {p.name for p in SKILLS.iterdir() if p.is_dir() and not p.name.startswith(".")})
        for name in names:
            path = SKILLS / name / "SKILL.md"
            self.assertTrue(path.is_file(), f"Missing {path.relative_to(ROOT)}")

    def test_links_to_local_skill_files_resolve(self):
        for path in SKILLS.glob("*/SKILL.md"):
            for link in re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8")):
                url = urlsplit(link)
                if url.scheme or url.netloc or not url.path:
                    continue
                with self.subTest(skill=path.parent.name, link=link):
                    self.assertTrue((path.parent / unquote(url.path)).is_file())

    def test_both_agents_see_the_same_directory_in_this_worktree(self):
        claude = ROOT / ".claude/skills"
        self.assertTrue(claude.is_symlink(), "Claude Code needs Git to check out .claude/skills as a symlink")
        self.assertFalse(claude.readlink().is_absolute(), "The link must work in every checkout")
        self.assertTrue(claude.samefile(SKILLS))

    def test_each_skill_has_one_name_and_a_description_both_agents_can_read(self):
        files = list(SKILLS.rglob("SKILL.md"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(skill=path.relative_to(SKILLS)):
                self.assertEqual(path.parent.parent, SKILLS, "Claude Code looks one folder deep")
                text = path.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("---\n"))
                header, body = text[4:].split("\n---\n", 1)
                fields = yaml.safe_load(header)
                self.assertEqual(fields.get("name"), path.parent.name)
                self.assertRegex(path.parent.name, r"^easm-[a-z0-9]+(-[a-z0-9]+)*$")
                self.assertLessEqual(len(path.parent.name), 64)
                description = fields.get("description")
                self.assertIsInstance(description, str)
                self.assertTrue(description.strip())
                self.assertLessEqual(len(description), 1024)
                self.assertTrue(body.strip())

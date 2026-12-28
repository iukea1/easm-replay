"""What a technology is called, which type it has and what it does, from the names that scanners give."""
import unittest

from easm import demo
from easm.recon import bundled, technology

CATEGORIES = set("server proxy cdn cloud language framework library cms shop database analytics security sign-in mail "
                 "operations other".split())


def name(text, cpe=""):
    return technology.about(text, cpe)["name"]


class About(unittest.TestCase):
    def test_the_proper_spelling(self):
        for raw, proper in (("next.js", "Next.js"), ("NextJS", "Next.js"), ("http_server", "Apache HTTP Server"),
                            ("apache", "Apache HTTP Server"), ("httpd", "Apache HTTP Server"), ("nginx", "Nginx"),
                            ("microsoft asp.net", "ASP.NET"), ("Outlook on the web", "Outlook on the web"),
                            ("bunny", "bunny.net"), ("http/3", "HTTP/3"), ("owa", "Outlook on the web"), ("exchange_server", "Microsoft Exchange")):
            self.assertEqual(name(raw), proper, raw)
        self.assertEqual(technology.about("apache"), {
            "name": "Apache HTTP Server", "category": "server", "text": "Serves websites."})

    def test_unknown_is_other_with_its_name(self):
        for raw in ("made up thing", "Made  Up", "", "?!", "\0", "re:guest"):
            self.assertEqual(technology.about(raw), {"name": raw, "category": "other", "text": ""})

    def test_a_name_inside_another_is_not_the_same(self):
        for raw in ("Apache Struts", "PHP Server Monitor", "Oracle HTTP Server", "Windows", "server", "React Admin",
                    "NET", "net", "Spring Data", "Segment Data", "Apache Data", "Spring Platform", "Go Server", "Ghost Software"):
            self.assertEqual(technology.about(raw)["category"], "other", raw)

    def test_the_cpe_helps_where_the_name_does_not(self):
        for cpe in ("cpe:/a:apache:http_server:2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"):
            self.assertEqual(name("web thing", cpe), "Apache HTTP Server")
        self.assertEqual(name("web thing", r"cpe:2.3:a:vercel:next\.js:14:*"), "Next.js")
        self.assertEqual(name("nginx", "cpe:/a:apache:http_server"), "Nginx")  # the name comes first
        for cpe in ("cpe:/a:apache", "cpe:/", "nonsense", "cpe:/a:maker:unheard_of:1"):
            self.assertEqual(name("web thing", cpe), "web thing")

    def test_a_cpe_counts_only_with_its_maker(self):
        for raw, cpe in (("IBM HTTP Server", "cpe:/a:ibm:http_server:8.5"),
                         ("Oracle HTTP Server", "cpe:2.3:a:oracle:http_server:12"),
                         ("OpenBSD httpd", "cpe:/a:openbsd:httpd"),
                         ("Docker plugin", "cpe:2.3:a:jenkins:docker:1"),
                         ("Kubernetes plugin", "cpe:2.3:a:jenkins:kubernetes:1"),
                         ("Symantec Ghost", "cpe:/a:symantec:ghost")):
            self.assertEqual(technology.about(raw, cpe), {"name": raw, "category": "other", "text": ""})
        self.assertEqual(name("http_server"), "Apache HTTP Server")
        self.assertEqual(name("nginx", "cpe:/a:somebody:nginx"), "Nginx")  # then the name decides
        for cpe, proper in (("f5:nginx", "Nginx"), ("microsoft:exchange_server", "Microsoft Exchange"), ("oracle:mysql", "MySQL"),
                            ("rubyonrails:rails", "Ruby on Rails"), ("microsoft:.net_framework", "Microsoft .NET"),
                            ("docker:docker", "Docker"), ("ghost:ghost", "Ghost"), ("openbsd:openssh", "OpenSSH"),
                            ("lodash_project:lodash", "Lodash"), ("litespeedtech:openlitespeed", "OpenLiteSpeed")):
            self.assertEqual(name("thing", f"cpe:/a:{cpe}:1"), proper, cpe)

    def test_editions_and_a_dot_in_front(self):
        self.assertEqual(name("GitLab Enterprise Edition"), "GitLab")
        self.assertEqual(name(".NET"), "Microsoft .NET")
        self.assertEqual(name("Microsoft .NET Framework"), "Microsoft .NET")
        self.assertEqual((name("OpenLiteSpeed"), name("LiteSpeed")), ("OpenLiteSpeed", "LiteSpeed"))

    def test_other_spellings_that_the_exploited_list_knows(self):
        self.assertEqual(name("Confluence Data Center"), "Confluence")
        self.assertEqual(name("weblogic_server"), "WebLogic")
        self.assertEqual(name("k8s"), "Kubernetes")

    def test_names_with_a_maker_in_front_or_a_common_word_behind(self):
        for raw, proper in (("Apache Tomcat Server", "Tomcat"), ("Nginx server", "Nginx"), ("Jenkins server", "Jenkins"),
                            ("Ubuntu Server", "Ubuntu"), ("Atlassian Confluence Server", "Confluence"),
                            ("Atlassian Jira Server", "Jira"), ("IBM WebSphere Application Server", "WebSphere"),
                            ("Red Hat JBoss Enterprise Application Platform", "JBoss"), ("WordPress core", "WordPress"),
                            ("Drupal core", "Drupal"), ("jQuery core", "jQuery"), ("MySQL Community Server", "MySQL")):
            with self.subTest(raw):
                self.assertEqual(name(raw), proper)

    def test_an_answer_can_be_changed_safely(self):
        technology.about("nginx")["name"] = "changed"
        self.assertEqual(name("nginx"), "Nginx")


class TheFile(unittest.TestCase):
    entries = bundled.read(technology.FILE)

    def test_every_entry_is_complete(self):
        self.assertGreater(len(self.entries), 140)
        for entry in self.entries:
            with self.subTest(entry["name"]):
                self.assertLessEqual(entry.keys(), {"name", "also", "maker", "category", "text"})
                self.assertIn(entry["category"], CATEGORIES - {"other"})
                self.assertTrue(entry["text"].endswith("."))
                self.assertLessEqual(len(entry["text"]), 90)

    def test_no_spelling_belongs_to_two(self):
        seen = {}
        for entry in self.entries:
            for spelling in (entry["name"], *entry.get("also", ())):
                words = technology.words(spelling)
                self.assertTrue(words, entry)
                self.assertIsNone(seen.get(words), spelling)
                seen[words] = entry["name"]
                self.assertEqual(name(spelling), entry["name"])
                self.assertEqual(name(spelling.lower()), entry["name"])

    def test_everything_in_the_demo_is_known(self):
        story, found = bundled.read(demo.STORY), set()

        def collect(part):
            if isinstance(part, dict):
                found.update(text.partition(":")[0] for text in part.get("tech", ()))
            for inner in part.values() if isinstance(part, dict) else part if isinstance(part, list) else ():
                collect(inner)

        collect(story)
        self.assertGreater(len(found), 25)
        self.assertEqual({text for text in found if technology.about(text.lower())["category"] == "other"}, set())


if __name__ == "__main__":
    unittest.main()

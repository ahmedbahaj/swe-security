"""Phase 2 behavioral, structural, and generated-input checks."""

from html.parser import HTMLParser
import random
import unittest

from test_app import app, db


class NotesPage(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.csrf = None
        self.text = []
        self.feed(response.get_data(as_text=True))

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "input" and fields.get("name") == "csrf":
            self.csrf = fields.get("value")

    def handle_data(self, data):
        self.text.append(data)


class Phase2Tests(unittest.TestCase):
    def setUp(self):
        with db() as connection:
            connection.executescript("DELETE FROM notes; DELETE FROM users; DELETE FROM attempts;")
        self.alice = app.test_client()
        self.bob = app.test_client()

    def submit(self, client, path, **fields):
        page = NotesPage(client.get("/"))
        self.assertIsNotNone(page.csrf)
        return client.post(path, data={**fields, "csrf": page.csrf})

    def register(self, client, name, password="classroom-test-passphrase"):
        response = self.submit(client, "/", action="register", name=name, password=password)
        self.assertIn("Account created.", response.get_data(as_text=True))

    def login(self, client, name):
        response = self.submit(client, "/", action="login",
                               name=name, password="classroom-test-passphrase")
        self.assertEqual(response.status_code, 302)

    def test_white_box_password_storage(self):
        password = "classroom-test-passphrase"
        self.register(self.alice, "alice", password)
        self.register(self.bob, "bobby", password)
        with db() as connection:
            rows = connection.execute("SELECT password FROM users ORDER BY name").fetchall()

        self.assertEqual(len(rows), 2)
        records = [row["password"].split("$") for row in rows]
        for method, salt, digest in records:
            self.assertEqual(method, "pbkdf2:sha256:1000000")
            self.assertTrue(salt)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertNotEqual(records[0][1], records[1][1])
        self.assertNotEqual(records[0][2], records[1][2])
        self.login(self.alice, "alice")

    def test_black_box_notes_are_private(self):
        self.register(self.alice, "alice")
        self.register(self.bob, "bobby")
        self.login(self.alice, "alice")
        self.login(self.bob, "bobby")
        response = self.submit(self.alice, "/notes", title="Private review",
                               body="Alice's lecture summary")
        self.assertEqual(response.status_code, 302)
        self.assertIn("Alice's lecture summary", NotesPage(self.alice.get("/")).text)
        self.assertNotIn("Alice's lecture summary", NotesPage(self.bob.get("/")).text)

    def test_dynamic_generated_note_inputs(self):
        self.register(self.alice, "alice")
        self.login(self.alice, "alice")
        generator = random.Random(482)
        alphabet = "abcXYZ012 &éع"
        checked = {302: 0, 400: 0}
        for title_length in (0, 1, 119, 120, 121, 130):
            for body_length in (0, 1, 4999, 5000, 5001):
                for padding in ("", "  "):
                    with self.subTest(title=title_length, body=body_length, padding=padding):
                        title = self.sample(generator, alphabet, title_length)
                        body = self.sample(generator, alphabet, body_length)
                        response = self.submit(self.alice, "/notes",
                                               title=padding + title + padding,
                                               body=padding + body + padding)
                        expected = 302 if 1 <= title_length <= 120 and 1 <= body_length <= 5000 else 400
                        self.assertEqual(response.status_code, expected)
                        checked[expected] += 1
                        if expected == 302:
                            self.assertIn(body, NotesPage(self.alice.get("/")).text)
        self.assertEqual(checked, {302: 18, 400: 42})
        with db() as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM notes").fetchone()[0], 18)

    @staticmethod
    def sample(generator, alphabet, length):
        if length <= 1:
            return "x" * length
        return "x" + "".join(generator.choices(alphabet, k=length - 2)) + "x"

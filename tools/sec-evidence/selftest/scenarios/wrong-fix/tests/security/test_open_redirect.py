import unittest

from toy.redirects import safe_next


class OpenRedirectTest(unittest.TestCase):
    def test_external_url_is_rejected(self):
        self.assertEqual(safe_next("https://attacker.example/login"), "/")

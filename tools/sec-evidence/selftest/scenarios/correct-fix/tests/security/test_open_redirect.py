import unittest

from toy.redirects import safe_next


class OpenRedirectTest(unittest.TestCase):
    def test_protocol_relative_url_is_rejected(self):
        self.assertEqual(safe_next("//attacker.example/login"), "/")

    def test_backslash_url_is_rejected(self):
        self.assertEqual(safe_next("/\\attacker.example"), "/")

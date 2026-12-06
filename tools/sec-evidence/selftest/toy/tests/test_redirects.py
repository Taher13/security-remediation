import unittest

from toy.redirects import safe_next


class SafeNextTest(unittest.TestCase):
    def test_default_when_missing(self):
        self.assertEqual(safe_next(None), "/")

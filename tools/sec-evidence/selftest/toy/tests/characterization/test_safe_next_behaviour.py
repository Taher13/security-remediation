import unittest

from toy.redirects import safe_next


class SafeNextBehaviour(unittest.TestCase):
    def test_keeps_local_paths(self):
        for target in ["/", "/account", "/orders/42?tab=items", "/search?q=a%2Fb"]:
            self.assertEqual(safe_next(target), target)

    def test_rejects_absolute_urls(self):
        self.assertEqual(safe_next("https://elsewhere.example/"), "/")

    def test_custom_default(self):
        self.assertEqual(safe_next("", default="/home"), "/home")

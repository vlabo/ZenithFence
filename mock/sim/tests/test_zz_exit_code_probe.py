import unittest

class Probe(unittest.TestCase):
    def test_fails(self):
        self.fail("deliberate failure to check the exit code")

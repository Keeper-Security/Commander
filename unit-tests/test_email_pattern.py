import unittest

from keepercommander import utils


class TestIsEmail(unittest.TestCase):
    def test_accepts_common_addresses(self):
        for email in ('jane@ourdomain.com',
                      'jane.doe@ourdomain.com',
                      'jane_doe+tag@sub.ourdomain.co.uk',
                      'jane-doe@our-domain.com'):
            with self.subTest(email=email):
                self.assertTrue(utils.is_email(email))

    def test_accepts_apostrophe_in_local_part(self):
        """RFC 5322 allows ' in the local part (e.g. O'Brien)."""
        for email in ("jane.o'brien@ourdomain.com",
                      "o'brien@ourdomain.com"):
            with self.subTest(email=email):
                self.assertTrue(utils.is_email(email))

    def test_rejects_invalid_addresses(self):
        for email in ('',
                      'jane',
                      'jane@',
                      '@ourdomain.com',
                      'jane@ourdomain',
                      'jane doe@ourdomain.com',
                      "jane@o'brien.com"):
            with self.subTest(email=email):
                self.assertFalse(utils.is_email(email))


if __name__ == '__main__':
    unittest.main()

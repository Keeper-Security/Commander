"""Unit tests for the recipient key choice in Nested Share Folder shares:
a tenant that forbids RSA gets the recipient's ECC key, and the reported key
type always matches the key that was loaded."""

from unittest import TestCase
from unittest.mock import Mock, patch

from keepercommander import crypto
from keepercommander.nested_share_folder import common
from keepercommander.params import PublicKeys

EMAIL = 'someone@example.com'


def _keys():
    _, rsa_pub = crypto.generate_rsa_key()
    _, ec_pub = crypto.generate_ec_key()
    return crypto.unload_rsa_public_key(rsa_pub), crypto.unload_ec_public_key(ec_pub)


def _make_params(forbid_rsa, keys=None):
    p = Mock()
    p.forbid_rsa = forbid_rsa
    p.key_cache = {EMAIL: keys} if keys else {}
    p.enterprise = None
    p.user_cache = {}
    p.user = 'owner@example.com'
    return p


class RecipientKeyChoiceTest(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa, cls.ec = _keys()

    def _use_ecc(self, forbid_rsa, keys):
        params = _make_params(forbid_rsa, keys)
        _, loaded = common.load_user_public_key(params, EMAIL)
        _, fetched, _, _ = common.get_user_public_key(params, EMAIL, require_uid=False)
        self.assertEqual(loaded, fetched)
        return loaded

    def test_rsa_forbidden_uses_ecc_when_both_keys_exist(self):
        self.assertTrue(self._use_ecc(True, PublicKeys(rsa=self.rsa, ec=self.ec)))

    def test_rsa_allowed_keeps_rsa_when_both_keys_exist(self):
        self.assertFalse(self._use_ecc(False, PublicKeys(rsa=self.rsa, ec=self.ec)))

    def test_rsa_forbidden_with_only_an_rsa_key_still_uses_it(self):
        self.assertFalse(self._use_ecc(True, PublicKeys(rsa=self.rsa)))

    def test_ecc_only_recipient_uses_ecc(self):
        self.assertTrue(self._use_ecc(False, PublicKeys(ec=self.ec)))

    def test_key_fetched_from_api_reports_its_own_type(self):
        # The API fallback returns use_ecc=False whatever key it loaded.
        fetched = (crypto.load_ec_public_key(self.ec), False, None, False)
        with patch.object(common, '_fetch_public_key_from_api', return_value=fetched):
            _, use_ecc, _, _ = common.get_user_public_key(
                _make_params(True), EMAIL, require_uid=False)
        self.assertTrue(use_ecc)

import os
import shutil
import tempfile
from unittest import TestCase

from keepercommander.service.util.verified_command import Verifycommand


def _check(command, temp_dir):
    tokens = Verifycommand.tokenize_service_command(command)
    return Verifycommand.validate_service_mode_restrictions(tokens, temp_dir)


class TestEnterpriseRoleEnforcementFile(TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_host_path_rejected(self):
        for cmd in (
            'enterprise-role 1 --enforcement "generated_password_complexity:$FILE=/tmp/updater.cmd"',
            'enterprise-role 1 --enforcement=generated_password_complexity:$FILE=~/.bash_profile',
            'er 1 --enf generated_password_complexity:$FILE=C:/Startup/a.cmd',
            'enterprise-role 1 --enforcement generated_password_complexity:$file=/tmp/x',
        ):
            self.assertIsNotNone(_check(cmd, self.tmp), cmd)

    def test_filedata_temp_path_allowed(self):
        path = os.path.join(self.tmp, 'filedata.json')
        cmd = 'enterprise-role 1 --enforcement "generated_password_complexity:$FILE=%s"' % path
        self.assertIsNone(_check(cmd, self.tmp))

    def test_other_enforcements_unaffected(self):
        self.assertIsNone(_check('enterprise-role 1 --enforcement require_two_factor:true', self.tmp))

    def test_traversal_rejected(self):
        cmd = 'enterprise-role 1 --enforcement "generated_password_complexity:$FILE=%s/../x"' % self.tmp
        self.assertIsNotNone(_check(cmd, self.tmp))

    def test_empty_path_rejected(self):
        self.assertIsNotNone(_check('enterprise-role 1 --enforcement "generated_password_complexity:$FILE="', self.tmp))

    def test_second_enforcement_checked(self):
        good = os.path.join(self.tmp, 'f.json')
        cmd = ('enterprise-role 1 --enforcement "generated_password_complexity:$FILE=%s" '
               '--enforcement "generated_password_complexity:$FILE=/tmp/x"' % good)
        self.assertIsNotNone(_check(cmd, self.tmp))

    def test_symlinked_dir_rejected(self):
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        link = os.path.join(self.tmp, 'link')
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            self.skipTest('symlinks unavailable')
        cmd = 'enterprise-role 1 --enforcement "generated_password_complexity:$FILE=%s/x.json"' % link
        self.assertIsNotNone(_check(cmd, self.tmp))

    def test_control_chars_rejected(self):
        for ch in ('\x0b', '\x0c', '\x85'):
            with self.assertRaises(ValueError):
                Verifycommand.tokenize_service_command('enterprise-role%s1' % ch)

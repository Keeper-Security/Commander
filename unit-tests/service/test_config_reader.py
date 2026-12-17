"""ConfigReader must not write secret settings to the debug log."""

import unittest
from unittest import mock

from keepercommander.service.decorators.logging import logger
from keepercommander.service.util.config_reader import ConfigReader


class TestConfigReaderLogging(unittest.TestCase):
    CONFIG = {
        'port': 8900,
        'encryption_private_key': 'SECRET-ENCRYPTION-KEY',
        'certpassword': 'SECRET-CERT-PASSWORD',
    }

    def _read(self, name):
        service_config = mock.Mock()
        service_config.load_config.return_value = dict(self.CONFIG)
        with mock.patch.object(ConfigReader, '_service_config', service_config), \
             mock.patch.object(logger, 'debug') as debug:
            value = ConfigReader.read_config(name)
        logged = ' '.join(str(call.args[0]) for call in debug.call_args_list)
        return value, logged

    def test_secret_settings_are_returned_but_not_logged(self):
        for name in ('encryption_private_key', 'certpassword'):
            with self.subTest(name=name):
                value, logged = self._read(name)
                self.assertEqual(value, self.CONFIG[name])
                self.assertNotIn(self.CONFIG[name], logged)
                self.assertIn('[REDACTED]', logged)

    def test_other_settings_are_still_logged(self):
        value, logged = self._read('port')
        self.assertEqual(value, 8900)
        self.assertIn('port: 8900', logged)


if __name__ == '__main__':
    unittest.main()

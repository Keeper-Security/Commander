from unittest import TestCase, mock

from keepercommander.commands.utils import ThisDeviceCommand
from keepercommander.error import CommandError, KeeperApiError
from data_vault import get_connected_params


def _api_error(result_code, message, additional_info=None):
    kae = KeeperApiError(result_code, message)
    kae.additional_info = additional_info
    return kae


class TestThisDeviceMaxIpDistance(TestCase):

    def setUp(self):
        self.params = get_connected_params()
        self.cmd = ThisDeviceCommand()

    def _run(self, *ops):
        return self.cmd.execute(self.params, ops=list(ops), format='text')

    def test_parse_accepts_whole_numbers(self):
        self.assertEqual(ThisDeviceCommand.parse_max_ip_distance('0'), 0)
        self.assertEqual(ThisDeviceCommand.parse_max_ip_distance('500'), 500)
        self.assertEqual(ThisDeviceCommand.parse_max_ip_distance(' 20100 '), 20100)

    def test_parse_default_clears_override(self):
        for value in ('default', 'DEFAULT', 'reset'):
            with self.subTest(value=value):
                self.assertEqual(ThisDeviceCommand.parse_max_ip_distance(value), -1)

    def test_parse_rejects_non_integers(self):
        for value in ('', 'abc', '10.5', '1e3', '500km', '-5', '+5', '1,000', '0x10'):
            with self.subTest(value=value):
                with self.assertRaises(CommandError):
                    ThisDeviceCommand.parse_max_ip_distance(value)

    def test_parse_rejects_values_beyond_backend_int32(self):
        with self.assertRaises(CommandError):
            ThisDeviceCommand.parse_max_ip_distance(str(2 ** 31))

    def test_set_sends_setting(self):
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting') as set_setting:
            self._run('max-ip-distance', '500')
            set_setting.assert_called_once_with(self.params, 'max_ip_distance', '500')

    def test_set_default_sends_negative(self):
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting') as set_setting:
            self._run('max-ip-distance', 'default')
            set_setting.assert_called_once_with(self.params, 'max_ip_distance', '-1')

    def test_invalid_value_does_not_call_backend(self):
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting') as set_setting:
            with self.assertRaises(CommandError):
                self._run('max-ip-distance', '12.5')
            set_setting.assert_not_called()

    def test_backend_rejects_too_high(self):
        kae = _api_error('bad_request', 'Invalid Distance',
                         'invalid value: setting: "max_ip_distance"\nvalue: "900"\n, must not exceed 500')
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting', side_effect=kae):
            with self.assertRaises(CommandError) as ctx:
                self._run('max-ip-distance', '900')
        self.assertIn('too high', str(ctx.exception))
        self.assertIn('500 km', str(ctx.exception))

    def test_backend_rejects_too_low(self):
        kae = _api_error('bad_request', 'Invalid Distance', 'invalid value, must be at least 10')
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting', side_effect=kae):
            with self.assertRaises(CommandError) as ctx:
                self._run('max-ip-distance', '1')
        self.assertIn('too low', str(ctx.exception))
        self.assertIn('10 km', str(ctx.exception))

    def test_backend_rejects_other_bad_request(self):
        kae = _api_error('bad_request', 'Invalid Distance', 'invalid value: setting: "max_ip_distance"')
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting', side_effect=kae):
            with self.assertRaises(CommandError) as ctx:
                self._run('max-ip-distance', '5')
        self.assertIn('Invalid Distance', str(ctx.exception))

    def test_other_api_errors_propagate(self):
        kae = _api_error('throttled', 'Too many requests')
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting', side_effect=kae):
            with self.assertRaises(KeeperApiError):
                self._run('max-ip-distance', '5')

    def test_missing_value_shows_usage(self):
        with mock.patch('keepercommander.loginv3.LoginV3API.set_user_setting') as set_setting, \
                self.assertLogs(level='ERROR') as logs:
            self._run('max-ip-distance')
        set_setting.assert_not_called()
        self.assertTrue(any('max-ip-distance <kilometers|default>' in m for m in logs.output))

    def test_format(self):
        self.assertEqual(ThisDeviceCommand.format_max_ip_distance(-1), 'Default')
        self.assertEqual(ThisDeviceCommand.format_max_ip_distance(0), '0 km')
        self.assertEqual(ThisDeviceCommand.format_max_ip_distance(250), '250 km')

    def _device_info(self, settings):
        summary = {'settings': settings}
        self.params.settings = {}
        with mock.patch.object(ThisDeviceCommand, 'get_account_summary_and_this_device',
                               return_value=(summary, {'deviceName': 'Commander'})):
            return ThisDeviceCommand.get_device_info(self.params)

    def test_device_info_reports_override_and_effective(self):
        info = self._device_info({'maxIpDistance': 300, 'maxIpDistanceEffective': 250})
        self.assertEqual(info['max_ip_distance'], 300)
        self.assertEqual(info['max_ip_distance_effective'], 250)

    def test_device_info_unset_override(self):
        info = self._device_info({'maxIpDistance': -1, 'maxIpDistanceEffective': 1000})
        self.assertEqual(info['max_ip_distance'], -1)
        self.assertEqual(info['max_ip_distance_effective'], 1000)

    def test_device_info_zero_is_omitted_by_protobuf(self):
        info = self._device_info({})
        self.assertEqual(info['max_ip_distance'], 0)
        self.assertEqual(info['max_ip_distance_effective'], 0)

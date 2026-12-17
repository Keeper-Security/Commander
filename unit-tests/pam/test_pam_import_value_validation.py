"""pam project import: invalid enum-like values must fail closed (or warn with --lenient)."""

import unittest
from unittest import mock

from keepercommander.commands.pam_import.base import (
    FEATURE_MODE_CHOICES,
    ROTATION_MODES,
    ROTATION_SCHEDULE_TYPES,
    FeatureMode,
    RotationMode,
    RotationScheduleType,
    find_invalid_import_values,
)
from keepercommander.commands.pam_import.edit import PAMProjectImportCommand
from keepercommander.error import CommandError


def _valid_data():
    return {
        'project': 'P1',
        'pam_configuration': {'connections': 'on', 'rotation': 'default'},
        'pam_data': {
            'rotation_profiles': {'p1': {'rotation': 'general', 'enabled': 'on',
                                         'schedule': {'type': 'on-demand'}}},
            'users': [{'type': 'pamUser', 'rotation_settings': 'p1'}],
            'resources': [{
                'type': 'pamMachine',
                'pam_settings': {'options': {'rotation': 'ON', 'tunneling': 'off'}},
                'users': [{'rotation_settings': {'rotation': ' IAM_User ', 'enabled': 'Default',
                                                 'schedule': {'type': 'CRON', 'cron': '0 0 0 * * ?'}}}],
            }],
        },
    }


class TestEnums(unittest.TestCase):
    def test_tuples_mirror_enums(self):
        self.assertEqual(ROTATION_MODES, ('general', 'iam_user', 'scripts_only', 'saas'))
        self.assertEqual(FEATURE_MODE_CHOICES, ('on', 'off', 'default'))
        self.assertEqual(ROTATION_SCHEDULE_TYPES, ('on-demand', 'cron'))
        self.assertEqual(RotationMode.IAM_USER, 'iam_user')
        self.assertEqual(FeatureMode('off'), FeatureMode.OFF)
        self.assertEqual(RotationScheduleType.CRON.value, 'cron')


class TestFindInvalidValues(unittest.TestCase):
    def test_valid_data_has_no_errors(self):
        self.assertEqual(find_invalid_import_values(_valid_data()), [])

    def test_every_location_is_reported(self):
        data = _valid_data()
        data['pam_configuration']['tunneling'] = 'yes'
        data['pam_data']['rotation_profiles']['p1']['rotation'] = 'genral'
        data['pam_data']['users'].append({'rotation_settings': {'enabled': 'true'}})
        resource = data['pam_data']['resources'][0]
        resource['pam_settings']['options']['connections'] = 'enabled'
        resource['users'][0]['rotation_settings']['schedule']['type'] = 'weekly'
        errors = find_invalid_import_values(data)
        paths = [error.split(':')[0] for error in errors]
        self.assertEqual(paths, [
            'pam_configuration.tunneling',
            'pam_data.rotation_profiles.p1.rotation',
            'pam_data.users[1].rotation_settings.enabled',
            'pam_data.resources[0].pam_settings.options.connections',
            'pam_data.resources[0].users[0].rotation_settings.schedule.type',
        ])

    def test_non_string_value_is_invalid(self):
        data = {'pam_data': {'users': [{'rotation_settings': {'enabled': True}}]}}
        self.assertEqual(len(find_invalid_import_values(data)), 1)

    def test_malformed_input_is_ignored(self):
        for data in (None, [], 'x', {'pam_data': []}, {'pam_data': {'resources': ['x']}}):
            with self.subTest(data=data):
                self.assertEqual(find_invalid_import_values(data), [])


class TestCronValidation(unittest.TestCase):
    def test_cron_schedule_error(self):
        from keepercommander.commands.pam_import.rotation_schedule import cron_schedule_error
        for cron in ('0 0 9 ? * MON', '0 0 0 ? 1/2 FRIL', '0 0 0 ? * MON#2', '0 5 14 */3 * ?', '0 0 0 L * ?'):
            with self.subTest(cron=cron):
                self.assertIsNone(cron_schedule_error(cron))
        for cron in (None, '', '   ', 'garbage', '30 18 * * *', '0 0 25 * * ?'):
            with self.subTest(cron=cron):
                self.assertTrue(cron_schedule_error(cron))

    def test_resolve_rotation_cron_outcomes(self):
        from keepercommander.commands.pam_import.rotation_schedule import EMPTY_CRON_ERROR, resolve_rotation_cron
        converted = resolve_rotation_cron('0 0 9 ? * MON')
        self.assertEqual(converted.keeper_schedules[0]['type'], 'WEEKLY')
        self.assertIsNone(converted.raw_cron)
        self.assertIsNone(converted.error)
        raw = resolve_rotation_cron('0 0 0 L * ?')
        self.assertIsNone(raw.keeper_schedules)
        self.assertEqual(raw.raw_cron, '0 0 0 L * ?')
        self.assertTrue(raw.unsupported_reason)
        bad = resolve_rotation_cron('0 0 25 * * ?')
        self.assertIsNone(bad.keeper_schedules)
        self.assertIsNone(bad.raw_cron)
        self.assertTrue(bad.error)
        self.assertEqual(resolve_rotation_cron('  ').error, EMPTY_CRON_ERROR)

    def test_seven_field_cron_with_year_is_valid_and_sent_as_is(self):
        """The optional Quartz year (1970-2099) is valid: the Web Vault sends it and KRouter stores it (live probe)."""
        from keepercommander.commands.discoveryrotation import validate_cron_expression
        from keepercommander.commands.pam_import.rotation_schedule import resolve_rotation_cron
        for cron in ('0 0 0 L * ? 2030', '0 0 4 * * ? *', '0 0 4 ? * 2 2030-2035'):
            with self.subTest(cron=cron):
                self.assertEqual(validate_cron_expression(cron, for_rotation=True)[0], True)
                resolution = resolve_rotation_cron(cron)
                self.assertIsNone(resolution.keeper_schedules)      # the year cannot become a Keeper schedule
                self.assertIsNone(resolution.error)
                self.assertEqual(resolution.raw_cron, cron)
        named = resolve_rotation_cron('0 0 4 ? * MON 2030')
        self.assertEqual(named.raw_cron, '0 0 4 ? * 2 2030')        # weekday names are normalized with the year too
        for cron in ('0 0 0 L * ? 1969', '0 0 0 L * ? 2100', '0 0 0 L * ? abc', '0 0 0 L * ? 2030 1'):
            with self.subTest(cron=cron):
                self.assertFalse(validate_cron_expression(cron, for_rotation=True)[0])
                self.assertTrue(resolve_rotation_cron(cron).error)

    def test_import_and_validation_agree(self):
        from types import SimpleNamespace

        from keepercommander.commands.pam_import import edit
        from keepercommander.commands.pam_import.base import PamRotationScheduleObject
        from keepercommander.commands.pam_import.rotation_schedule import cron_schedule_error
        for cron in ('0 0 9 ? * MON', '0 0 0 ? 1/2 FRIL', '0 0 0 L * ?', '0 0 25 * * ?', 'garbage'):
            with self.subTest(cron=cron):
                schedule = PamRotationScheduleObject()
                schedule.type, schedule.cron = 'cron', cron
                user = SimpleNamespace(title='u', uid='u', rotation_settings=SimpleNamespace(schedule=schedule))
                args = {}
                with mock.patch('keepercommander.commands.pam_import.edit.logging'):
                    edit._apply_cron_rotation(args, user)
                applied = 'schedule_json_data' in args or 'schedule_cron_data' in args
                self.assertEqual(applied, cron_schedule_error(cron) is None)

    def test_invalid_cron_is_reported(self):
        data = _valid_data()
        schedule = data['pam_data']['resources'][0]['users'][0]['rotation_settings']['schedule']
        schedule['cron'] = '0 0 25 * * ?'
        errors = find_invalid_import_values(data)
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith('pam_data.resources[0].users[0].rotation_settings.schedule.cron:'))

    def test_missing_cron_is_reported(self):
        data = {'pam_data': {'users': [{'rotation_settings': {'schedule': {'type': 'cron'}}}]}}
        self.assertEqual(len(find_invalid_import_values(data)), 1)

    def test_loader_records_error(self):
        from keepercommander.commands.pam_import.base import PamRotationScheduleObject
        with self.assertLogs(level='ERROR'):
            bad = PamRotationScheduleObject.load({'type': 'cron', 'cron': 'garbage'})
        self.assertTrue(bad.error)
        self.assertIsNone(PamRotationScheduleObject.load({'type': 'cron', 'cron': '0 0 0 ? 1/2 FRIL'}).error)

    def test_loader_is_silent_for_a_rotation_without_a_schedule(self):
        """`data.get("schedule") or ""` gives '' (or None) for every rotation without a schedule: no error to log."""
        from keepercommander.commands.pam_import.base import PamRotationScheduleObject
        for empty in ('', '   ', None):
            with self.subTest(empty=empty), self.assertNoLogs(level='ERROR'):
                schedule = PamRotationScheduleObject.load(empty)
            self.assertEqual((schedule.type, schedule.cron, schedule.error), ('', '', None))


class TestImportFailsClosed(unittest.TestCase):
    def _project(self, lenient=False):
        data = _valid_data()
        data['pam_data']['users'][0]['rotation_settings'] = {'rotation': 'bogus'}
        return {'options': {'sample_data': False, 'lenient': lenient}, 'data': data}

    def test_strict_by_default_raises(self):
        with self.assertRaises(CommandError) as ctx:
            PAMProjectImportCommand._check_import_values(self._project())
        self.assertIn('pam_data.users[0].rotation_settings.rotation', str(ctx.exception))
        self.assertIn('--lenient', str(ctx.exception))

    def test_lenient_warns(self):
        with self.assertLogs(level='WARNING') as logs:
            PAMProjectImportCommand._check_import_values(self._project(lenient=True))
        self.assertTrue(any("'bogus'" in line for line in logs.output))

    def test_check_runs_before_any_vault_change(self):
        cmd = PAMProjectImportCommand()
        with mock.patch.object(PAMProjectImportCommand, 'process_folders') as folders, \
                mock.patch('keepercommander.commands.pam_import.edit.api.sync_down') as sync:
            with self.assertRaises(CommandError):
                cmd.run_import(mock.Mock(), data=self._project()['data'])
        folders.assert_not_called()
        sync.assert_not_called()


if __name__ == '__main__':
    unittest.main()

"""Dry-run pre-flight of the rotation schedules: what the real run would hit, found without a request."""
import logging
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from keepercommander.commands.pam_import.batch_pipeline import BatchPamImportEngine
from keepercommander.commands.pam_import.import_items import load_items
from keepercommander.commands.pam_import.preflight import rotation_schedule_checks


def user(title, cron=None, rotation='general', tag='new', on_demand=False):
    schedule = SimpleNamespace(type='cron' if cron else ('on-demand' if on_demand else ''), cron=cron or '', tz='')
    rs = SimpleNamespace(rotation=rotation, schedule=schedule)
    return SimpleNamespace(title=title, rotation_settings=rs, _extend_tag=tag, users=[])


def machine(title, users, tag='new'):
    return SimpleNamespace(title=title, users=users, _extend_tag=tag)


class TestRotationScheduleChecks(unittest.TestCase):
    def test_an_unknown_day_name_and_a_five_field_cron_are_errors(self):
        users = [user('bad names', '0 15 10 ? * FUNDAY'), user('five fields', '30 18 * * *')]
        errors, warnings = rotation_schedule_checks(users, [])
        self.assertEqual(len(errors), 2)
        self.assertIn('User "bad names": rotation cron "0 15 10 ? * FUNDAY" is invalid', errors[0])
        self.assertIn('set without a schedule', errors[0])
        self.assertNotIn('2-6', errors[0])          # a UTC cron is converted: no advice to use numbers
        self.assertEqual(warnings, [])

    def test_named_days_are_fine_because_the_import_converts_them(self):
        """The real import applies these (F2 run u03, u04, u05, u09, u15 + a day range): no false error."""
        crons = ('0 0 9 ? * MON', '0 0 9 ? * MON,WED,FRI', '0 0 9 ? * mon', '0 0 4 ? * FRIL', '0 0 4 ? * MON#2',
                 '0 15 10 ? * MON-FRI', '0 0 0 L * ? 2030', '0 0 1 31 1/2 ?')
        users = [user(f'u{n}', cron) for n, cron in enumerate(crons)]
        self.assertEqual(rotation_schedule_checks(users, []), ([], []))

    def test_a_time_zone_cron_is_checked_like_the_import_sends_it(self):
        named = user('own tz', '0 0 9 ? * MON')
        named.rotation_settings.schedule.tz = 'America/Chicago'
        numbers = user('own tz numbers', '0 0 9 ? * 2')
        numbers.rotation_settings.schedule.tz = 'America/Chicago'
        errors, _ = rotation_schedule_checks([named, numbers], [])
        self.assertEqual(len(errors), 1)
        self.assertIn('User "own tz"', errors[0])
        self.assertIn('2-6', errors[0])             # sent as it is: only numbers work there

    def test_valid_crons_and_on_demand_are_clean(self):
        users = [user('numeric days', '0 15 10 ? * 2-6'), user('daily', '0 30 18 * * ?'), user('od', on_demand=True)]
        self.assertEqual(rotation_schedule_checks(users, []), ([], []))

    def test_nested_users_are_named_with_their_machine_and_existing_ones_are_skipped(self):
        res = [machine('M1', [user('nested bad', 'x y z')]),
               machine('M2', [user('old bad', 'x y z', tag='existing')])]
        errors, _ = rotation_schedule_checks([], res)
        self.assertEqual(len(errors), 1)
        self.assertIn('User "nested bad" (on "M1")', errors[0])

    def test_a_cron_default_schedule_of_the_configuration_is_a_warning_with_the_count(self):
        users = [user('own', on_demand=True), user('none 1'), user('none 2')]
        config = SimpleNamespace(default_rotation_schedule={'type': 'CRON', 'cron': '0 30 18 * * ?'})
        errors, warnings = rotation_schedule_checks(users, [], config)
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn('default_rotation_schedule is a CRON ("0 30 18 * * ?")', warnings[0])
        self.assertIn('(2 rotation(s) here have no schedule of their own)', warnings[0])
        ok = SimpleNamespace(default_rotation_schedule={'type': 'ON_DEMAND'})
        self.assertEqual(rotation_schedule_checks(users, [], ok)[1], [])


class TestSimulateReportsThem(unittest.TestCase):
    def test_the_dry_run_logs_the_errors_as_errors(self):
        pam_data = {'resources': [{'type': 'pamMachine', 'title': 'M1', 'host': 'h', 'pam_settings': {
            'connection': {'protocol': 'ssh', 'port': '22', 'administrative_credentials': 'a'}},
            'users': [{'type': 'pamUser', 'title': 'a', 'login': 'a', 'password': 'p', 'rotation_settings': {
                'rotation': 'general', 'enabled': 'on', 'schedule': {'type': 'CRON', 'cron': '0 15 10 ? * FUNDAY', 'tz': 'UTC'}}}]}]}
        logging.disable(logging.CRITICAL)
        try:
            items, _ = load_items(pam_data, 'CFG')
        finally:
            logging.disable(logging.NOTSET)
        resources = [i.obj for i in items if i.kind == 'resource']
        nested = [u for r in resources for u in r.users]
        params = MagicMock()
        params.record_cache = {}
        engine = BatchPamImportEngine(params, {'pam_config': {}}, [], resources, users_folder_uid='sfu',
                                      resources_folder_uid='sfr', pam_cfg_uid='cfg')
        self.assertTrue(nested)
        with self.assertLogs(level='ERROR') as logs:
            plan = engine.simulate()
        self.assertTrue(any('Dry-run preflight: User "a" (on "M1"): rotation cron' in line for line in logs.output))
        self.assertEqual(len(plan['preflight_errors']), 1)


if __name__ == '__main__':
    unittest.main()

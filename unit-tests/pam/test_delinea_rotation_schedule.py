"""Delinea rotation schedules: Secret Server AutoChangeSchedule -> Quartz cron -> Keeper schedule JSON."""

import unittest

from keepercommander.commands.pam_import.rotation_schedule import (
    UnsupportedCronError,
    quartz_cron_to_keeper_schedules,
)
from keepercommander.importer.thycotic.pam.rotation_mapper import RotationMapper


def _schedule(schedule_type, time, interval=1, **extra):
    return {'type': schedule_type, 'utcTime': time, 'intervalCount': interval, 'tz': 'Etc/UTC', **extra}


class TestQuartzCronToKeeperSchedules(unittest.TestCase):
    def test_mapped_shapes(self):
        cases = [
            ('0 30 2 * * ?', [_schedule('DAILY', '02:30')]),
            ('1 30 2 * * ?', [_schedule('DAILY', '02:30')]),
            ('0 30 2 * * *', [_schedule('DAILY', '02:30')]),
            ('0 5 14 */3 * ?', [_schedule('DAILY', '14:05', 3)]),
            ('0 0 12 1/5 * ?', [_schedule('DAILY', '12:00', 5)]),
            ('0 0 9 ? * MON', [_schedule('WEEKLY', '09:00', weekday='MONDAY')]),
            ('0 0 9 * * SAT', [_schedule('WEEKLY', '09:00', weekday='SATURDAY')]),
            ('0 45 23 15 * ?', [_schedule('MONTHLY_BY_DAY', '23:45', monthDay=15)]),
            ('0 0 0 28 */6 ?', [_schedule('MONTHLY_BY_DAY', '00:00', 6, monthDay=28)]),
            ('0 0 0 28 * ?', [_schedule('MONTHLY_BY_DAY', '00:00', monthDay=28)]),
            ('0 0 0 1 1/5 ?', [_schedule('MONTHLY_BY_DAY', '00:00', 5, monthDay=1)]),
            ('  0  30   2 * * ?  ', [_schedule('DAILY', '02:30')]),
        ]
        for cron, expected in cases:
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), expected)

    def test_weekday_case_and_full_name(self):
        monday = [_schedule('WEEKLY', '09:00', weekday='MONDAY')]
        for cron in ('0 0 9 ? * mon', '0 0 9 ? * MON', '0 0 9 ? * Monday', '0 0 9 ? * MONDAY'):
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), monday)

    def test_several_weekdays(self):
        monday = _schedule('WEEKLY', '09:00', weekday='MONDAY')
        tuesday = _schedule('WEEKLY', '09:00', weekday='TUESDAY')
        wednesday = _schedule('WEEKLY', '09:00', weekday='WEDNESDAY')
        cases = (
            ('0 0 9 ? * 2,3', [monday, tuesday]),
            ('0 0 9 ? * MON,WED', [monday, wednesday]),
            ('0 0 9 ? * mon,wed', [monday, wednesday]),
        )
        for cron, expected in cases:
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), expected)

    def test_every_weekday_name(self):
        for day_abbreviation, name in (
            ('SUN', 'SUNDAY'), ('MON', 'MONDAY'), ('TUE', 'TUESDAY'), ('WED', 'WEDNESDAY'),
            ('THU', 'THURSDAY'), ('FRI', 'FRIDAY'), ('SAT', 'SATURDAY'),
        ):
            with self.subTest(day_abbreviation=day_abbreviation):
                self.assertEqual(quartz_cron_to_keeper_schedules(f'0 0 9 ? * {day_abbreviation}')[0]['weekday'], name)

    def test_unmapped_shapes_return_empty_and_raise_when_requested(self):
        for cron in (
            None, 12345, '', '0 0 * * *', '0 0 0 * * ? 2025',       # not six fields
            '0 */5 * * * ?', '0 0 */2 * * ?', '0 0,30 2 * * ?',     # non-numeric clock
            '0 0 1 */0 * ?', '0 0 1 */x * ?',                       # bad day step
            '0 0 9 ? * MON#5', '0 0 9 ? * FRI#0',                   # weekday occurrence outside 1-4
            '0 0 0 0 * ?', '0 0 0 32 * ?', '0 0 0 1 */0 ?',         # bad month day / step
            '0 0 0 29 * ?', '0 0 0 30 * ?', '0 0 0 31 * ?',         # KRouter takes monthDay 1-28 only (31 = last day)
            '0 0 0 29 1/2 ?', '0 0 0 31 */6 ?',                     # ... and 1-28 whatever the month step
            '0 0 0 1 3 ?', '0 0 0 * 3 ?',                           # fixed month
            '0 0 2,14 * * ?', '0 0 2 ? * 2-6', '0 0 2 L * ?', '0 0 2 3/5 * ?',
        ):
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), [])
                with self.assertRaises(UnsupportedCronError):
                    quartz_cron_to_keeper_schedules(cron, raise_on_unsupported=True)

    def test_month_day_above_28_falls_back_to_the_raw_cron(self):
        """KRouter rejects MONTHLY_BY_DAY 29-30 (and 29-31 with a month step); 31 would mean "last day" - keep the cron."""
        from keepercommander.commands.pam_import.rotation_schedule import resolve_rotation_cron
        for cron in ('0 0 1 31 1/2 ? ', '0 0 1 30 * ?', '0 0 1 31 * ?'):
            with self.subTest(cron=cron):
                resolution = resolve_rotation_cron(cron)
                self.assertIsNone(resolution.keeper_schedules)
                self.assertEqual(resolution.raw_cron, cron.strip())
                self.assertIsNone(resolution.error)

    def test_every_single_day_rotation_mapper_cron_maps(self):
        for schedule in (
            {'scheduleType': 'Daily', 'startingOn': '2024-01-01T02:30:00'},
            {'scheduleType': 'Days', 'days': 4},
            {'scheduleType': 'Weekly', 'friday': True},
            {'scheduleType': 'Monthly', 'changeEveryMonthsDayNumber': 10, 'changeEveryMonths': 2},
            {'scheduleType': 'Monthly', 'monthScheduleType': 'Day', 'changeEveryMonthsDayNumber': 15},
            {'scheduleType': 'Monthly', 'monthScheduleType': 'WeekDay',
             'changeEveryMonthsInstance': 'Second', 'changeEveryMonthsInstanceTarget': 'Tuesday'},
        ):
            with self.subTest(schedule=schedule):
                self.assertTrue(
                    quartz_cron_to_keeper_schedules(RotationMapper.convert_schedule_to_cron(schedule))
                )

    def test_out_of_range_clock_is_rejected(self):
        self.assertEqual(quartz_cron_to_keeper_schedules('0 0 24 * * ?'), [])
        self.assertEqual(quartz_cron_to_keeper_schedules('0 60 2 * * ?'), [])
        self.assertEqual(quartz_cron_to_keeper_schedules('0 0 25 * * ?'), [])
        self.assertEqual(quartz_cron_to_keeper_schedules('0 99 2 * * ?'), [])

    def test_bare_l_maps_to_saturday(self):
        saturday = [_schedule('WEEKLY', '09:00', weekday='SATURDAY')]
        for cron in ('0 0 9 ? * L', '0 0 9 ? * l'):
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), saturday)

    def test_malformed_dow_field_rejected(self):
        for cron in (
            '0 0 9 ? * MON,,FRI',
            '0 0 9 ? * ,MON,FRI',
            '0 0 9 ? * MON,FRI,',
            '0 0 9 ? * MON,,FRI,',
        ):
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), [])

    def test_numeric_and_named_weekday_mix(self):
        monday = _schedule('WEEKLY', '09:00', weekday='MONDAY')
        tuesday = _schedule('WEEKLY', '09:00', weekday='TUESDAY')
        cases = (
            ('0 0 9 ? * 2', [monday]),
            ('0 0 9 ? * 2,3', [monday, tuesday]),
            ('0 0 9 ? * MON,2', [monday]),
        )
        for cron, expected in cases:
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), expected)

    def test_quartz_special_characters_rejected(self):
        """Quartz W and ranges are not Keeper schedule types."""
        unsupported = (
            '0 0 9 15W * ?',      # W: nearest weekday
            '0 0 9 1-15 * ?',     # -: range in day field
            '0 0 9 ? * 1-5',      # -: range in DOW field
        )
        for cron in unsupported:
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), [])

    def test_nth_weekday_maps_to_monthly_by_weekday(self):
        second_monday = [_schedule(
            'MONTHLY_BY_WEEKDAY', '09:00', weekday='MONDAY', occurrence='SECOND',
        )]
        last_friday = [_schedule(
            'MONTHLY_BY_WEEKDAY', '00:00', 2, weekday='FRIDAY', occurrence='LAST',
        )]
        last_thursday = [_schedule(
            'MONTHLY_BY_WEEKDAY', '09:00', weekday='THURSDAY', occurrence='LAST',
        )]
        cases = (
            ('0 0 9 ? * MON#2', second_monday),
            ('0 0 9 ? * 2#2', second_monday),
            ('0 0 9 ? * mon#2', second_monday),
            ('0 0 0 ? */2 FRIL', last_friday),
            ('0 0 0 ? 1/2 FRIL', last_friday),
            ('0 0 0 ? */2 6L', last_friday),
            ('0 0 9 ? * 5L', last_thursday),
            ('0 0 9 ? * MON#3', [_schedule(
                'MONTHLY_BY_WEEKDAY', '09:00', weekday='MONDAY', occurrence='THIRD',
            )]),
        )
        for cron, expected in cases:
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), expected)

    def test_keeper_supported_special_characters(self):
        """Keeper cron spec supports *, ?, comma-separated values, and step values in specific fields."""
        cases = (
            ('0 30 2 * * ?', [_schedule('DAILY', '02:30')]),
            ('0 5 14 */3 * ?', [_schedule('DAILY', '14:05', 3)]),
            ('0 0 9 ? * MON,WED', [
                _schedule('WEEKLY', '09:00', weekday='MONDAY'),
                _schedule('WEEKLY', '09:00', weekday='WEDNESDAY'),
            ]),
        )
        for cron, expected in cases:
            with self.subTest(cron=cron):
                self.assertEqual(quartz_cron_to_keeper_schedules(cron), expected)


class TestConvertScheduleToCron(unittest.TestCase):
    def assertCron(self, cases):
        for schedule, expected in cases:
            with self.subTest(schedule=schedule):
                self.assertEqual(RotationMapper.convert_schedule_to_cron(schedule), expected)

    def test_invalid_input(self):
        self.assertCron([(value, None) for value in (None, [], 'Daily', 7, {}, {'scheduleType': 'Hourly'})])

    def test_days(self):
        self.assertCron([
            ({'scheduleType': 'Daily'}, '0 0 0 * * ?'),
            ({'scheduleType': '  DAILY '}, '0 0 0 * * ?'),
            ({'changeType': 'Days', 'days': 2}, '0 0 0 1/2 * ?'),
            ({'scheduleType': 'Days', 'days': '7'}, '0 0 0 1/7 * ?'),
            ({'scheduleType': 'Days', 'days': ''}, '0 0 0 * * ?'),
            ({'scheduleType': 'Days', 'days': 0}, None),
            ({'scheduleType': 'Days', 'days': -3}, None),
            ({'scheduleType': 'Days', 'days': 'abc'}, None),
        ])

    def test_schedule_type_wins_over_change_type(self):
        self.assertCron([({'scheduleType': 'Weekly', 'changeType': 'Days', 'monday': True}, '0 0 0 ? * MON')])

    def test_starting_on(self):
        self.assertCron([
            ({'scheduleType': 'Daily', 'startingOn': '2024-05-01T13:07:00'}, '0 7 13 * * ?'),
            ({'scheduleType': 'Daily', 'startingOn': '2024-05-01T13:07:00Z'}, '0 7 13 * * ?'),
            ({'scheduleType': 'Daily', 'startingOn': 'tomorrow'}, '0 0 0 * * ?'),
        ])

    def test_starting_on_offset_is_converted_to_utc(self):
        self.assertCron([
            ({'scheduleType': 'Daily', 'startingOn': '2024-01-01T02:30:00-05:00'}, '0 30 7 * * ?'),
            ({'scheduleType': 'Daily', 'startingOn': '2024-01-01T23:15:00+05:30'}, '0 45 17 * * ?'),
        ])

    def test_utc_day_shift_moves_weekday_and_day_of_month(self):
        """Hour converts to UTC, and the calendar day moves with it across midnight."""
        late = '2024-01-01T23:00:00-05:00'   # 04:00 UTC next day
        early = '2024-01-01T01:00:00+05:00'  # 20:00 UTC previous day
        monthly = {'scheduleType': 'Monthly', 'monthScheduleType': 'Week_Day'}
        self.assertCron([
            ({'scheduleType': 'Daily', 'startingOn': late}, '0 0 4 * * ?'),
            ({'scheduleType': 'Weekly', 'monday': True, 'saturday': True, 'startingOn': late}, '0 0 4 ? * SUN,TUE'),
            ({'scheduleType': 'Weekly', 'sunday': True, 'startingOn': early}, '0 0 20 ? * SAT'),
            ({'scheduleType': 'Monthly', 'day': 15, 'startingOn': late}, '0 0 4 16 * ?'),
            # Day 32 wraps to the 1st. Day 0 is Quartz ``L`` (last day of month).
            ({'scheduleType': 'Monthly', 'day': 31, 'startingOn': late}, '0 0 4 1 * ?'),
            ({'scheduleType': 'Monthly', 'day': 1, 'startingOn': early}, '0 0 20 L * ?'),
            ({**monthly, 'weekNumber': 'second', 'weekDay': 'tue', 'startingOn': late}, '0 0 4 ? * WED#2'),
            ({**monthly, 'weekNumber': 'first', 'weekDay': 'sun', 'startingOn': early}, '0 0 20 ? * SAT#1'),
        ])

    def test_weekly(self):
        self.assertCron([
            ({'scheduleType': 'Weekly', 'saturday': True, 'monday': True, 'sunday': True}, '0 0 0 ? * SUN,MON,SAT'),
            ({'scheduleType': 'Weekly', 'Tuesday': 'True', 'Wednesday': 'false', 'THURSDAY': 1}, '0 0 0 ? * TUE,THU'),
            ({'scheduleType': 'Weekly', 'weeklyDays': ['Friday', 'mon']}, '0 0 0 ? * MON,FRI'),
            ({'scheduleType': 'Weekly', 'daysOfWeek': ['WED']}, '0 0 0 ? * WED'),
            ({'scheduleType': 'Weekly', 'weeklyDays': 'Monday'}, None),
            ({'scheduleType': 'Weekly', 'monday': False}, None),
            ({'scheduleType': 'Weekly', 'monday': True, 'weeks': 2}, '0 0 0 ? * MON'),
            ({'scheduleType': {'value': 'Weekly', 'readOnly': False, 'label': 'Schedule', 'sortOrder': 1},
              'monday': {'value': True, 'readOnly': False, 'label': 'Monday', 'hidden': False}},
             '0 0 0 ? * MON'),
        ])

    def test_monthly_day_of_month(self):
        self.assertCron([
            ({'scheduleType': 'Monthly'}, '0 0 0 1 * ?'),
            ({'scheduleType': 'Monthly', 'monthScheduleType': 'DayOfMonth', 'changeEveryMonthsDayNumber': 15,
              'changeEveryMonths': 3, 'startingOn': '2024-01-01T04:00:00'}, '0 0 4 15 1/3 ?'),
            ({'scheduleType': 'Monthly', 'dayOfMonth': 20}, '0 0 0 20 * ?'),
            ({'scheduleType': 'Monthly', 'day': 5}, '0 0 0 5 * ?'),
            ({'scheduleType': 'Monthly', 'changeEveryMonthsDayNumber': 0}, None),
            ({'scheduleType': 'Monthly', 'changeEveryMonthsDayNumber': 32}, None),
            ({'scheduleType': 'Monthly', 'changeEveryMonths': 0}, None),
            ({'scheduleType': 'Monthly', 'monthScheduleType': 'Quarterly'}, None),
            ({'scheduleType': 'Monthly', 'monthScheduleType': 'Day', 'changeEveryMonthsDayNumber': 15,
              'changeEveryMonths': 1}, '0 0 0 15 * ?'),
            ({'scheduleType': 'Monthly', 'monthScheduleType': 'Day', 'changeEveryMonthsDayNumber': 0,
              'numberMonthlyDay': 12, 'changeEveryMonths': 1}, '0 0 0 12 * ?'),
            ({'scheduleType': 'Monthly', 'monthlyScheduleType': 'Day of Month', 'monthlyDayOfMonth': 8},
             '0 0 0 8 * ?'),
            # Policy schedules use 0 as "every month" when changeEveryMonths is absent.
            ({'changeType': 'Monthly', 'monthlyScheduleType': 'DayOfMonth', 'monthlyDayOfMonth': 8,
              'monthlyDayRecurrence': 0}, '0 0 0 8 * ?'),
        ])

    def test_monthly_nth_weekday(self):
        monthly = {'scheduleType': 'Monthly', 'monthScheduleType': 'Week_Day'}
        self.assertCron([
            ({**monthly, 'changeEveryMonthsInstance': 'Second', 'changeEveryMonthsInstanceTarget': 'Tuesday'},
             '0 0 0 ? * TUE#2'),
            ({**monthly, 'changeEveryMonths': 2, 'weekNumber': 'last', 'weekDay': 'fri'}, '0 0 0 ? 1/2 FRIL'),
            ({**monthly, 'monthScheduleType': 'WeekOfMonth', 'weekOfMonth': 4, 'dayOfWeek': 'SUN'},
             '0 0 0 ? * SUN#4'),
            ({**monthly, 'weekNumber': 'first'}, None),
            ({**monthly, 'weekDay': 'mon'}, None),
            ({**monthly, 'weekNumber': 'fifth', 'weekDay': 'mon'}, None),
            ({**monthly, 'weekNumber': 'first', 'weekDay': 'funday'}, None),
            ({'scheduleType': 'Monthly', 'monthScheduleType': 'WeekDay', 'changeEveryMonthsInstance': 'Second',
              'changeEveryMonthsInstanceTarget': 'Tuesday'}, '0 0 0 ? * TUE#2'),
            ({'scheduleType': 'Monthly', 'monthlyScheduleType': 'DayOfWeekMonth', 'monthlyDay': 'Monday',
              'monthlyDayOrder': 'Third'}, '0 0 0 ? * MON#3'),
            ({'scheduleType': 'Monthly', 'monthlyScheduleType': 'Day of Week Month', 'weekDay': 'fri',
              'weekNumber': 'last', 'changeEveryMonths': 2}, '0 0 0 ? 1/2 FRIL'),
        ])

    def test_json_string_schedule_is_parsed(self):
        raw = '{"changeType":"Daily","days":7,"startingOn":"2026-01-01T02:00:00Z"}'
        self.assertEqual(RotationMapper.convert_schedule_to_cron(raw), '0 0 2 1/7 * ?')

    def test_weekly_repeat_interval_is_kept_beside_the_cron(self):
        from unittest import mock

        from keepercommander.importer.thycotic.pam.models import FindingCollector

        mapper = RotationMapper(mock.Mock(), mock.Mock(), mock.Mock(), FindingCollector())
        schedule = mapper._resolve_schedule(
            1,
            'unix',
            {'autoChangeSchedule': {'scheduleType': 'Weekly', 'monday': True, 'weeks': 3}},
            {},
            None,
        )
        self.assertEqual(schedule, {'type': 'cron', 'cron': '0 0 0 ? * MON', 'intervalCount': 3})
        once = mapper._resolve_schedule(
            1,
            'unix',
            {'autoChangeSchedule': {'scheduleType': 'Weekly', 'monday': True, 'weeks': 1}},
            {},
            None,
        )
        self.assertEqual(once, {'type': 'cron', 'cron': '0 0 0 ? * MON'})

    def test_general_tab_schedule_is_used_when_rpc_has_none(self):
        from unittest import mock

        from keepercommander.importer.thycotic.pam.models import FindingCollector

        client = mock.Mock()
        client.get_secret_rpc.return_value = {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'autoChangeEnabled': True,
        }
        client.get_secret_detail_general.return_value = {
            'autoChangeSchedule': {'scheduleType': 'Weekly', 'monday': True},
        }
        client.get_secret_template.return_value = None
        client.get_password_type.return_value = None
        mapper = RotationMapper(client, mock.Mock(), mock.Mock(), FindingCollector())
        mapper._resolver.resolve_policy_for_secret.return_value = None
        found = mapper.resolve_policy({'id': 4}, None)
        self.assertEqual(found.schedule, {'type': 'cron', 'cron': '0 0 0 ? * MON'})

    def test_general_tab_schedule_overrides_the_rpc_schedule(self):
        from unittest import mock

        from keepercommander.importer.thycotic.pam.models import FindingCollector

        client = mock.Mock()
        client.get_secret_rpc.return_value = {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'autoChangeEnabled': True,
            'autoChangeSchedule': {'scheduleType': 'Days', 'days': 2},
        }
        client.get_secret_detail_general.return_value = {
            'autoChangeSchedule': {'scheduleType': 'Weekly', 'friday': True},
        }
        client.get_secret_template.return_value = None
        client.get_password_type.return_value = None
        mapper = RotationMapper(client, mock.Mock(), mock.Mock(), FindingCollector())
        mapper._resolver.resolve_policy_for_secret.return_value = None
        found = mapper.resolve_policy({'id': 4}, None)
        self.assertEqual(found.schedule['cron'], '0 0 0 ? * FRI')


if __name__ == '__main__':
    unittest.main()


class TestWeeklyIntervalPreservation(unittest.TestCase):
    """Secret Server "every N weeks" must be kept, or warned about when it can't be."""

    def _user(self, cron, interval):
        from types import SimpleNamespace

        from keepercommander.commands.pam_import.base import PamRotationScheduleObject

        schedule = PamRotationScheduleObject.load({'type': 'cron', 'cron': cron, 'intervalCount': interval})
        return SimpleNamespace(title='svc-user', uid='uid1',
                               rotation_settings=SimpleNamespace(schedule=schedule))

    def test_weekly_interval_is_stamped(self):
        from keepercommander.commands.pam_import import edit

        args = {}
        edit._apply_cron_rotation(args, self._user('0 0 9 ? * MON', 3))
        import json
        self.assertEqual(json.loads(args['schedule_json_data'][0])['intervalCount'], 3)

    def test_non_weekly_conversion_warns(self):
        from keepercommander.commands.pam_import import edit

        with self.assertLogs(level='WARNING') as logs:
            edit._apply_cron_rotation({}, self._user('0 30 2 * * ?', 3))
        self.assertTrue(any('every 3 weeks' in line for line in logs.output))

    def test_raw_cron_fallback_warns(self):
        from keepercommander.commands.pam_import import edit

        args = {}
        with self.assertLogs(level='WARNING') as logs:
            edit._apply_cron_rotation(args, self._user('0 0 0 L * ?', 3))
        self.assertEqual(args['schedule_cron_data'], ['0 0 0 L * ?'])
        self.assertTrue(any('every 3 weeks' in line and 'raw cron fallback' in line for line in logs.output))

    def test_interval_one_does_not_warn(self):
        from keepercommander.commands.pam_import import edit

        with mock_no_warnings(self):
            edit._apply_weekly_interval([{'type': 'DAILY'}], self._user('0 30 2 * * ?', 1).rotation_settings.schedule,
                                        self._user('0 30 2 * * ?', 1))


class mock_no_warnings:
    def __init__(self, test):
        self.test = test

    def __enter__(self):
        self.ctx = self.test.assertNoLogs(level='WARNING') if hasattr(self.test, 'assertNoLogs') else None
        return self.ctx.__enter__() if self.ctx else None

    def __exit__(self, *exc):
        return self.ctx.__exit__(*exc) if self.ctx else False

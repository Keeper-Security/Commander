"""Time-left estimate and the stage duration lines of the batch import / extend."""
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from keepercommander.commands.pam_import import eta as E
from keepercommander.commands.pam_import.batch_pipeline import _RecordAddProgress, _Step2DotProgress
from keepercommander.commands.pam_import.dry_run_log import estimate_line, plan_lines


def user(rotation=None):
    return SimpleNamespace(rotation_settings=SimpleNamespace(rotation=rotation) if rotation else None, _extend_tag='new')


def machine(rotations=0, tag='new', users=None):
    return SimpleNamespace(users=users if users is not None else [user('general') for _ in range(rotations)], _extend_tag=tag)


class TestFormats(unittest.TestCase):
    def test_left_and_took(self):
        self.assertEqual(E.format_left(45), 'ETA 45s')
        self.assertEqual(E.format_left(125 * 60), 'ETA 2h5m')
        self.assertEqual(E.format_left(7200), 'ETA 2h')
        self.assertEqual(E.format_took(0), '0s')
        self.assertEqual(E.format_took(45), '45s')
        self.assertEqual(E.format_took(60), '1m')
        self.assertEqual(E.format_took(300), '5m')
        self.assertEqual(E.format_took(3932), '1h5m32s')
        self.assertEqual(E.format_took(3600), '1h')
        self.assertEqual(E.format_duration(125 * 60), '2h5m')


class TestModel(unittest.TestCase):
    def test_counts_come_from_the_objects(self):
        machines = [machine(2), machine(0), machine(1, tag='existing', users=[user('general'), SimpleNamespace(
            rotation_settings=SimpleNamespace(rotation='general'), _extend_tag='existing')])]
        model = E.EtaModel.from_engine([user('scripts_only')], machines, 10)
        self.assertEqual(model.resource_rotations, [2, 0, 1])        # existing machine: only its NEW users
        self.assertEqual(model.global_rotations, 1)
        self.assertEqual(model.rotation_calls, 4)

    def test_dry_run_estimate_uses_the_fixed_rates(self):
        model = E.EtaModel(records=1000, resource_rotations=[1] * 100)
        parts = model.breakdown()
        self.assertAlmostEqual(parts['records'], 1000 * E.DEFAULT_RECORD_SECONDS)
        self.assertAlmostEqual(parts['graph'], 100 * E.DEFAULT_RESOURCE_SECONDS)
        self.assertAlmostEqual(parts['rotations'], 100 * E.ROTATION_CALL_SECONDS)
        summary = model.estimate_summary()
        self.assertEqual((summary['resources'], summary['rotation_calls']), (100, 100))
        self.assertAlmostEqual(summary['seconds'], sum(parts.values()))

    def test_record_batch_speed_replaces_the_placeholder(self):
        model = E.EtaModel(records=3000, resource_rotations=[])
        before = model.seconds_left_records()
        model.records_batch_done(999, 99.9)                      # 0.1 s per record, slower than the placeholder
        self.assertAlmostEqual(model.record_rate, 0.1)
        self.assertEqual(model.records_done, 999)
        self.assertGreater(model.seconds_left_records(), before)
        self.assertAlmostEqual(model.seconds_left_records(), (3000 - 999) * 0.1)

    def test_rotations_are_counted_apart_from_the_resource_speed(self):
        model = E.EtaModel(records=0, resource_rotations=[0] * 100 + [10] * 100)
        # the first window: 100 resources without rotation took 200 s -> 2 s per resource
        model.resources_window_done(100, 0, 200.0)
        self.assertAlmostEqual(model.resource_rate, 2.0)
        left = model.seconds_left_resources(100)                 # 100 resources with 10 rotation calls each
        self.assertAlmostEqual(left, 100 * 2.0 + 1000 * E.ROTATION_CALL_SECONDS)
        # a window that had rotations: the rotation part is taken out of its time
        model.resources_window_done(100, 1000, 100 * 2.0 + 1000 * E.ROTATION_CALL_SECONDS)
        self.assertAlmostEqual(model.resource_rate, 2.0)

    def test_disabled_model_prints_nothing_and_has_no_estimate(self):
        model = E.EtaModel(records=5000, resource_rotations=[1] * 50, enabled=False)
        self.assertEqual((model.label_after_records(), model.label_after_resources(10)), ('', ''))
        self.assertEqual(model.estimate_summary(), {})
        self.assertEqual(estimate_line({'estimate': model.estimate_summary()}), '')


class TestProgressLines(unittest.TestCase):
    def test_records_print_time_left_after_each_batch_but_not_after_the_last(self):
        model = E.EtaModel(records=2000, resource_rotations=[0] * 10)
        buf = io.StringIO()
        with patch('sys.stderr', buf):
            p = _RecordAddProgress('Resource records', total=2000, eta=model)
            p.start()
            p.tick_n(999)
            p.tick_n(999)
            p.tick_n(2)
            p.finish(ok=True)
        text = buf.getvalue()
        self.assertRegex(text, r'^Resource records \(2000\)\.\.\.999 \[ETA \d+\w*\]\.\.\.1998 \[ETA \d+\w*\]\.\.\.2000\n')
        self.assertRegex(text, r'Resource records creation took \d+')

    def test_a_single_batch_has_no_estimate_but_still_the_duration(self):
        buf = io.StringIO()
        with patch('sys.stderr', buf):
            p = _RecordAddProgress('User records', total=400, eta=E.EtaModel(records=400))
            p.tick_n(400)
            p.finish(ok=True)
        self.assertNotIn('ETA', buf.getvalue())
        self.assertIn('User records creation took', buf.getvalue())

    def test_service_mode_prints_no_estimate_and_no_duration(self):
        model = E.EtaModel(records=2000, enabled=False)
        buf = io.StringIO()
        with patch('sys.stderr', buf):
            p = _RecordAddProgress('User records', total=2000, eta=model)
            p.tick_n(999)
            p.tick_n(999)
            p.tick_n(2)
            p.finish(ok=True)
        self.assertNotIn('ETA', buf.getvalue())
        self.assertNotIn('took', buf.getvalue())

    def test_dag_progress_uses_the_rotation_aware_estimate(self):
        # 100 resources without rotation took 100 s; the next 100 have 10 rotation calls each
        model = E.EtaModel(records=0, resource_rotations=[0] * 100 + [10] * 100)
        times = iter([0.0, 100.0, 300.0])
        buf = io.StringIO()
        with patch('sys.stderr', buf), patch('keepercommander.commands.pam_import.batch_pipeline.time.monotonic',
                                              side_effect=lambda: next(times)):
            p = _Step2DotProgress(total=200, milestone=100, eta=model)
            for _ in range(200):
                p.tick()
            p.finish(ok=True)
        first = buf.getvalue().splitlines()[0]
        expected = E.format_left(100 * 1.0 + 1000 * E.ROTATION_CALL_SECONDS)       # 1 s per resource measured
        self.assertTrue(first.endswith('100 ' + expected), first)
        self.assertIn('DAG creation took 5m', buf.getvalue())


class TestRotationHeartbeat(unittest.TestCase):
    """3 resources with 750 rotation calls: no milestone for half an hour, so a line every 5 minutes."""

    def run_calls(self, clock, calls=750, step=2.8, model=None):
        model = model or E.EtaModel(records=0, resource_rotations=[250, 250, 250])
        buf = io.StringIO()
        now = [0.0]
        with patch('sys.stderr', buf), patch('keepercommander.commands.pam_import.batch_pipeline.time.monotonic',
                                              side_effect=lambda: now[0]):
            p = _Step2DotProgress(total=3, milestone=100, eta=model)
            p.tick()
            for n in range(1, calls + 1):
                now[0] += step
                p.rotation_tick(n)
            return buf.getvalue(), model

    def test_a_line_every_five_minutes_with_the_measured_rate(self):
        text, model = self.run_calls(None)
        beats = [line for line in text.splitlines() if line.startswith('  Rotations ')]
        self.assertEqual(len(beats), 6)                       # 750 calls x 2.8 s = 35 min: at 5, 10 ... 30 min
        self.assertRegex(beats[0], r'^  Rotations 108/750, resource 1/3 ETA \d+m$')   # 300 s / 2.8 s
        self.assertAlmostEqual(model.rotation_rate, 2.8, delta=0.05)
        self.assertRegex(beats[-1], r'ETA \d+m$')

    def test_service_mode_prints_nothing(self):
        text, _ = self.run_calls(None, model=E.EtaModel(resource_rotations=[250] * 3, enabled=False))
        self.assertNotIn('Rotations', text)

    def test_no_rotations_no_line(self):
        text, _ = self.run_calls(None, model=E.EtaModel(resource_rotations=[0, 0, 0]))
        self.assertNotIn('Rotations', text)

    def test_the_throttle_calls_the_callback(self):
        from keepercommander.commands.pam_import.rotation_throttle import RotationThrottle
        seen = []
        throttle = RotationThrottle(batch_size=100, pause_seconds=0)
        throttle.on_call = seen.append
        throttle.before_call()
        throttle.before_call()
        self.assertEqual(seen, [1, 2])
        throttle.on_call = lambda n: 1 / 0                    # a failing progress line does not stop the import
        throttle.before_call()


class TestDryRunEstimateLine(unittest.TestCase):
    def test_line_and_plan(self):
        plan = {'estimate': E.EtaModel(records=1000, resource_rotations=[1] * 100).estimate_summary(), 'tiers': []}
        line = estimate_line(plan)
        self.assertIn('Estimated run time: ~', line)
        self.assertIn('100 rotation call(s)', line)
        self.assertEqual(estimate_line({}), '')
        self.assertIn('[DRY RUN] Plan - creation tiers (0): none', plan_lines(plan)[0])


if __name__ == '__main__':
    unittest.main()

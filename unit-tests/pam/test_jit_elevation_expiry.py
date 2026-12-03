"""KC-1559: JIT elevation expiry ("Expire privilege after") helpers and ``pam connection jit`` wiring."""
import importlib
import json
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
# Pre-warm the import chain (pre-existing circular import router_helper -> gateway_helper -> ...).
importlib.import_module('keepercommander.commands.pam_import.keeper_ai_settings')

from keepercommander.commands.pam import jit_utils as ju  # noqa: E402
from keepercommander.commands.pam._layer_b import RouterResponseError, clear_layer_b_feature_cache  # noqa: E402
from keepercommander.commands.pam_import import keeper_ai_settings as ai_mod  # noqa: E402
from keepercommander.error import KeeperApiError  # noqa: E402
from keepercommander.proto import pam_pb2  # noqa: E402

MIN = 5 * 60 * 1000
HOUR = 3600 * 1000
DAY = 24 * HOUR


class TestParseElevationExpiry(unittest.TestCase):

    def test_single_units(self):
        self.assertEqual(ju.parse_elevation_expiry('5m'), MIN)
        self.assertEqual(ju.parse_elevation_expiry('30m'), 30 * 60 * 1000)
        self.assertEqual(ju.parse_elevation_expiry('2h'), 2 * HOUR)
        self.assertEqual(ju.parse_elevation_expiry('1d'), DAY)
        self.assertEqual(ju.parse_elevation_expiry('365d'), 365 * DAY)

    def test_single_unit_may_exceed_next_unit(self):
        self.assertEqual(ju.parse_elevation_expiry('36h'), 36 * HOUR)
        self.assertEqual(ju.parse_elevation_expiry('90m'), 90 * 60 * 1000)
        self.assertEqual(ju.parse_elevation_expiry('100h'), 100 * HOUR)

    def test_compound(self):
        self.assertEqual(ju.parse_elevation_expiry('1h30m'), HOUR + 30 * 60 * 1000)
        self.assertEqual(ju.parse_elevation_expiry('1d12h30m'), DAY + 12 * HOUR + 30 * 60 * 1000)
        self.assertEqual(ju.parse_elevation_expiry('1d12h'), DAY + 12 * HOUR)
        self.assertEqual(ju.parse_elevation_expiry('1d30m'), DAY + 30 * 60 * 1000)

    def test_leading_unit_is_unrestricted_in_compound(self):
        self.assertEqual(ju.parse_elevation_expiry('36h36m'), 36 * HOUR + 36 * 60 * 1000)
        self.assertEqual(ju.parse_elevation_expiry('100h59m'), 100 * HOUR + 59 * 60 * 1000)
        # stored as plain ms: identical to the normalized spelling
        self.assertEqual(ju.parse_elevation_expiry('36h36m'), ju.parse_elevation_expiry('1d12h36m'))

    def test_non_leading_units_are_bounded(self):
        for bad in ('36h60m', '36h69m', '1h90m', '1d25h', '1d36h', '1d1h60m', '2d24h'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ju.parse_elevation_expiry(bad)

    def test_bounds(self):
        for bad in ('4m', '0m', '0h', '0d', '366d', '8761h', '525601m'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ju.parse_elevation_expiry(bad)
        self.assertEqual(ju.parse_elevation_expiry('8760h'), 365 * DAY)

    def test_whole_number_is_minutes(self):
        for value, minutes in (('30', 30), (' 30 ', 30), (30, 30), ('5', 5), (5, 5), ('90', 90), (90, 90),
                               ('525600', 525600), (525600, 525600)):
            with self.subTest(value=value):
                self.assertEqual(ju.parse_elevation_expiry(value), minutes * 60 * 1000)
        self.assertEqual(ju.parse_elevation_expiry('525600'), 365 * DAY)  # inclusive upper bound

    def test_whole_number_bounds(self):
        for bad in ('4', 4, '0', 0, '00', '525601', 525601, -30, '-30', '+30', '3 0'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ju.parse_elevation_expiry(bad)

    def test_longest_valid_compound_form(self):
        self.assertEqual(ju.parse_elevation_expiry('364d23h59m'), 364 * DAY + 23 * HOUR + 59 * 60 * 1000)
        with self.assertRaises(ValueError):
            ju.parse_elevation_expiry('365d1m')  # over 365d

    def test_invalid_format(self):
        for bad in ('', ' ', 'abc', '1x', '90s', '1h 30m', '30m1h', '1d1d', '-1h', '1.5h', '1.5', 'h', '1h30',
                    '1h60m', None, 1.5, True, False, [], {}, ['1d']):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ju.parse_elevation_expiry(bad)

    def test_case_and_surrounding_whitespace_tolerated(self):
        self.assertEqual(ju.parse_elevation_expiry(' 1D '), DAY)
        self.assertEqual(ju.parse_elevation_expiry(' 2H '), 2 * HOUR)
        self.assertEqual(ju.parse_elevation_expiry('1H30M'), HOUR + 30 * 60 * 1000)

    def test_note_is_about_workflow_precedence_only(self):
        # The expiry is documented as a privilege-elevation setting; no wording about connections or sessions.
        self.assertIn('workflow access time takes precedence for privilege elevation', ju.ELEVATION_EXPIRY_NOTE)
        self.assertNotIn('session', ju.ELEVATION_EXPIRY_NOTE.lower())
        self.assertNotIn('connection', ju.ELEVATION_EXPIRY_NOTE.lower())

    def test_help_mentions_whole_number_of_minutes(self):
        self.assertIn('whole number of minutes', ju.ELEVATION_EXPIRY_FORMAT_HELP)
        self.assertIn('364d23h59m', ju.ELEVATION_EXPIRY_FORMAT_HELP)

    def test_module_is_self_contained(self):
        """jit_utils.py must stay self-contained so it can be reused unchanged elsewhere: stdlib imports only."""
        import ast
        import inspect
        tree = ast.parse(inspect.getsource(ju))
        imported = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split('.')[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom) and node.module}
        self.assertFalse([n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level],
                         'relative imports are not allowed in jit_utils.py')
        # Extend this set only with standard-library modules (sys.stdlib_module_names needs Python 3.10+).
        self.assertTrue(imported <= {'re', 'typing'}, f'non-stdlib or new imports: {imported - {"re", "typing"}}')

    def test_error_message_explains_format(self):
        with self.assertRaises(ValueError) as cm:
            ju.parse_elevation_expiry('36h60m')
        self.assertIn('36h60m', str(cm.exception))
        self.assertIn('minutes', str(cm.exception))


class TestFormatElevationExpiry(unittest.TestCase):

    def test_normalized(self):
        self.assertEqual(ju.format_elevation_expiry(DAY), '1 day')
        self.assertEqual(ju.format_elevation_expiry(2 * HOUR), '2 hours')
        self.assertEqual(ju.format_elevation_expiry(36 * HOUR + 36 * 60 * 1000), '1 day 12 hours 36 minutes')
        self.assertEqual(ju.format_elevation_expiry(90 * 60 * 1000), '1 hour 30 minutes')
        self.assertEqual(ju.format_elevation_expiry(5 * 60 * 1000), '5 minutes')
        self.assertEqual(ju.format_elevation_expiry(60 * 1000), '1 minute')

    def test_values_written_by_others(self):
        self.assertEqual(ju.format_elevation_expiry(90 * 1000), '1 minute 30 seconds')
        self.assertEqual(ju.format_elevation_expiry(500), '500 ms')
        self.assertEqual(ju.format_elevation_expiry(7200000.0), '2 hours')

    def test_non_positive_or_non_numeric_is_echoed(self):
        self.assertEqual(ju.format_elevation_expiry(0), '0')
        self.assertEqual(ju.format_elevation_expiry(None), 'None')
        self.assertEqual(ju.format_elevation_expiry('x'), 'x')

    def test_round_trip(self):
        for text in ('5m', '1h30m', '36h36m', '1d12h30m', '365d'):
            with self.subTest(text=text):
                ms = ju.parse_elevation_expiry(text)
                shown = ju.format_elevation_expiry(ms)  # e.g. "1 day 12 hours 36 minutes"
                compact = re.sub(r'(\d+) (day|hour|minute)s?', lambda m: m.group(1) + m.group(2)[0], shown)
                self.assertEqual(ju.parse_elevation_expiry(compact.replace(' ', '')), ms)


class TestGetElevationExpiryMs(unittest.TestCase):

    def test_set(self):
        self.assertEqual(ju.get_elevation_expiry_ms({'defaultElevationTime': 7200000}), 7200000)
        self.assertEqual(ju.get_elevation_expiry_ms({'defaultElevationTime': 7200000.0}), 7200000)

    def test_unset_variants(self):
        for meta in (None, {}, [], {'defaultElevationTime': None}, {'defaultElevationTime': 0},
                     {'defaultElevationTime': -5}, {'defaultElevationTime': 'x'}, {'defaultElevationTime': True}):
            with self.subTest(meta=meta):
                self.assertIsNone(ju.get_elevation_expiry_ms(meta))


RESOURCE_UID = 'AAAAAAAAAAAAAAAAAAAAAA'
CONFIG_UID = 'BBBBBBBBBBBBBBBBBBBBBB'
RECORD_KEY = b'\x01' * 32
ROUTER_URL = 'http://test-krouter'
CONFIGURE = 'keepercommander.commands.pam.router_helper.router_configure_resource'


class _MetaWriterBase(unittest.TestCase):
    def setUp(self):
        clear_layer_b_feature_cache()
        patcher = mock.patch('keepercommander.commands.pam.router_helper.get_router_url', return_value=ROUTER_URL)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(clear_layer_b_feature_cache)

    def inputs(self):
        return mock.patch.object(ai_mod, '_resolve_resource_settings_inputs', return_value=(RECORD_KEY, CONFIG_UID))

    def current_meta(self, meta):
        return mock.patch.object(ai_mod, 'get_resource_meta', return_value=meta)


class TestBuildMetaPatch(unittest.TestCase):

    def test_v1_meta_echoes_version_and_adds_only_the_key(self):
        current = {'version': 1, 'allowedSettings': {'connections': True}, 'rotateOnTermination': True, 'locked': False}
        patch = ai_mod.build_elevation_expiry_meta_patch(current, 7200000)
        # Only a patch: other keys are preserved by the router merge, not re-sent.
        self.assertEqual(patch, {'allowedSettings': {}, 'version': 1, 'defaultElevationTime': 7200000})

    def test_legacy_v0_meta_sends_no_version(self):
        patch = ai_mod.build_elevation_expiry_meta_patch({'allowedSettings': {'connections': True}}, 300000)
        self.assertEqual(patch, {'allowedSettings': {}, 'defaultElevationTime': 300000})

    def test_no_meta_bootstraps_v1(self):
        for current in (None, [], 'x'):
            patch = ai_mod.build_elevation_expiry_meta_patch(current, 300000)
            self.assertEqual(patch, {'version': 1, 'allowedSettings': {}, 'rotateOnTermination': False,
                                     'defaultElevationTime': 300000})

    def test_boolean_version_is_ignored(self):
        patch = ai_mod.build_elevation_expiry_meta_patch({'version': True}, 300000)
        self.assertNotIn('version', patch)


class TestSetResourceElevationExpiry(_MetaWriterBase):

    def test_happy_path_sends_meta_patch_only(self):
        captured = {}
        with self.inputs(), self.current_meta({'version': 1, 'allowedSettings': {'connections': True}}), \
                mock.patch(CONFIGURE, side_effect=lambda params, rq: captured.update(rq=rq)):
            ok = ai_mod.set_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, 7200000, CONFIG_UID)
        self.assertTrue(ok)
        rq = captured['rq']
        self.assertIsInstance(rq, pam_pb2.PAMResourceConfig)
        self.assertEqual(json.loads(rq.meta.decode()),
                         {'allowedSettings': {}, 'version': 1, 'defaultElevationTime': 7200000})
        # The encrypted jit_settings / ai_settings blobs are untouched.
        self.assertEqual(rq.jitSettings, b'')
        self.assertEqual(rq.keeperAiSettings, b'')

    def test_invalid_values_never_reach_the_router(self):
        for bad in (0, -1, None, '1h', True, 1.5):
            with self.subTest(bad=bad), mock.patch(CONFIGURE) as configure:
                self.assertFalse(ai_mod.set_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, bad, CONFIG_UID))
                configure.assert_not_called()

    def test_unresolvable_record_returns_false(self):
        with mock.patch.object(ai_mod, '_resolve_resource_settings_inputs', return_value=None), \
                mock.patch(CONFIGURE) as configure:
            self.assertFalse(ai_mod.set_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, 300000, CONFIG_UID))
            configure.assert_not_called()

    def test_router_without_support_gives_false_and_no_legacy_write(self):
        # A router that does not know a meta key (as an old router does not know defaultElevationTime)
        # decodes meta strictly and answers a bare HTTP 500 without the key name.
        err = KeeperApiError(500, 'Internal server error')
        for fallback in ('1', None):  # the fallback opt-in must not turn a 500 into a legacy DAG write
            env = {k: v for k, v in os.environ.items() if k != 'KEEPER_DAG_LB_FALLBACK'}
            if fallback:
                env['KEEPER_DAG_LB_FALLBACK'] = fallback
            with self.subTest(KEEPER_DAG_LB_FALLBACK=fallback), mock.patch.dict(os.environ, env, clear=True), \
                    self.inputs(), self.current_meta({}), \
                    mock.patch(CONFIGURE, side_effect=err) as configure, \
                    mock.patch.object(ai_mod, '_set_resource_elevation_expiry_legacy') as legacy:
                self.assertFalse(ai_mod.set_resource_elevation_expiry(
                    mock.MagicMock(), RESOURCE_UID, 300000, CONFIG_UID))
                configure.assert_called_once()
                legacy.assert_not_called()

    def test_permission_denied_strict_mode_returns_false(self):
        err = RouterResponseError(13, 'RRC_NOT_ALLOWED', 'denied')
        env = {k: v for k, v in os.environ.items() if k != 'KEEPER_DAG_LB_FALLBACK'}
        with mock.patch.dict(os.environ, env, clear=True), self.inputs(), self.current_meta({'version': 1}), \
                mock.patch(CONFIGURE, side_effect=err), \
                mock.patch.object(ai_mod, '_set_resource_elevation_expiry_legacy') as legacy:
            self.assertFalse(ai_mod.set_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, 300000, CONFIG_UID))
            legacy.assert_not_called()

    def test_permission_denied_with_fallback_uses_legacy_with_current_meta(self):
        err = RouterResponseError(13, 'RRC_NOT_ALLOWED', 'denied')
        current = {'version': 1, 'allowedSettings': {'connections': True}}
        with mock.patch.dict(os.environ, {'KEEPER_DAG_LB_FALLBACK': '1'}), self.inputs(), self.current_meta(current), \
                mock.patch(CONFIGURE, side_effect=err), \
                mock.patch.object(ai_mod, '_set_resource_elevation_expiry_legacy', return_value=True) as legacy:
            ok = ai_mod.set_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, 300000, CONFIG_UID)
        self.assertTrue(ok)
        args = legacy.call_args[0]
        self.assertEqual(args[1:], (RESOURCE_UID, CONFIG_UID, RECORD_KEY, current, 300000))


class TestIsJitElevationActive(unittest.TestCase):
    """KC-1568: one rule for the command and the import: elevate OR IdP elevation."""

    def test_stored_settings_dict(self):
        active = ju.is_jit_elevation_active
        self.assertTrue(active({'elevate': True}))
        self.assertTrue(active({'useIDPElevation': True}))
        self.assertTrue(active({'elevate': False, 'useIDPElevation': True}))
        self.assertFalse(active({'elevate': False, 'useIDPElevation': False}))
        for empty in ({}, None, [], 'x'):
            self.assertFalse(active(empty))

    def test_parsed_import_object(self):
        active = ju.is_jit_elevation_active
        ns = lambda **kw: type('Jit', (), kw)()  # noqa: E731
        self.assertTrue(active(ns(elevate=True)))
        self.assertTrue(active(ns(elevate=False, use_idp_elevation=True)))
        self.assertFalse(active(ns(elevate=False, use_idp_elevation=False)))
        self.assertFalse(active(ns()))  # an object that cannot carry IdP elevation yet


class TestClearResourceElevationExpiry(_MetaWriterBase):
    """KC-1568: switching elevation off must overwrite defaultElevationTime with 0 (an omitted key is kept by KRouter)."""

    def test_sends_zero_in_a_minimal_meta_patch(self):
        captured = {}
        current = {'version': 1, 'allowedSettings': {'connections': True}, 'defaultElevationTime': 7200000}
        with self.inputs(), self.current_meta(current), \
                mock.patch(CONFIGURE, side_effect=lambda params, rq: captured.update(rq=rq)):
            ok = ai_mod.clear_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID)
        self.assertTrue(ok)
        meta = json.loads(captured['rq'].meta.decode())
        self.assertEqual(meta, {'allowedSettings': {}, 'version': 1, 'defaultElevationTime': 0})
        self.assertIn('defaultElevationTime', meta)  # never omitted and never null
        self.assertEqual(captured['rq'].jitSettings, b'')
        self.assertEqual(captured['rq'].keeperAiSettings, b'')

    def test_nothing_stored_writes_nothing(self):
        for meta in (None, {}, {'version': 1}, {'defaultElevationTime': 0}, {'defaultElevationTime': None}):
            with self.subTest(meta=meta), self.inputs(), self.current_meta(meta), mock.patch(CONFIGURE) as configure, \
                    mock.patch.object(ai_mod, '_set_resource_elevation_expiry_legacy') as legacy:
                self.assertTrue(ai_mod.clear_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID))
                configure.assert_not_called()
                legacy.assert_not_called()

    def test_patch_builder_accepts_zero_and_keeps_the_key(self):
        for current, expected in (
                ({'version': 1, 'defaultElevationTime': 300000}, {'allowedSettings': {}, 'version': 1}),
                ({'allowedSettings': {'connections': True}}, {'allowedSettings': {}}),
                (None, {'version': 1, 'allowedSettings': {}, 'rotateOnTermination': False})):
            with self.subTest(current=current):
                patch = ai_mod.build_elevation_expiry_meta_patch(current, 0)
                self.assertIn('defaultElevationTime', patch)
                self.assertIs(type(patch['defaultElevationTime']), int)
                self.assertEqual(patch, {**expected, 'defaultElevationTime': 0})

    def test_fallback_end_to_end_writes_zero_through_the_legacy_dag_path(self):
        err = RouterResponseError(13, 'RRC_NOT_ALLOWED', 'denied')
        current = {'version': 1, 'allowedSettings': {'connections': True}, 'rotateOnTermination': True,
                   'defaultElevationTime': 7200000}
        vertex = mock.MagicMock()
        dag = mock.MagicMock()
        dag.get_vertex_by_uid.return_value = vertex
        with mock.patch.dict(os.environ, {'KEEPER_DAG_LB_FALLBACK': '1'}), self.inputs(), self.current_meta(current), \
                mock.patch(CONFIGURE, side_effect=err), \
                mock.patch.object(ai_mod, 'get_keeper_tokens', return_value=(b'a', b'b', b'c')), \
                mock.patch.object(ai_mod, 'Connection'), mock.patch.object(ai_mod, 'DAG', return_value=dag):
            self.assertTrue(ai_mod.clear_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID))
        kwargs = vertex.add_data.call_args.kwargs
        self.assertEqual(kwargs['path'], 'meta')
        self.assertEqual(kwargs['content'], {**current, 'defaultElevationTime': 0})
        dag.save.assert_called_once()

    def test_unresolvable_record_returns_false(self):
        with mock.patch.object(ai_mod, '_resolve_resource_settings_inputs', return_value=None), \
                mock.patch(CONFIGURE) as configure:
            self.assertFalse(ai_mod.clear_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID))
            configure.assert_not_called()

    def test_router_error_returns_false(self):
        with self.inputs(), self.current_meta({'version': 1, 'defaultElevationTime': 300000}), \
                mock.patch(CONFIGURE, side_effect=KeeperApiError(500, 'Internal server error')), \
                mock.patch.object(ai_mod, '_set_resource_elevation_expiry_legacy') as legacy:
            self.assertFalse(ai_mod.clear_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID))
            legacy.assert_not_called()

    def test_permission_denied_with_fallback_uses_legacy_with_zero(self):
        err = RouterResponseError(13, 'RRC_NOT_ALLOWED', 'denied')
        current = {'version': 1, 'allowedSettings': {'connections': True}, 'defaultElevationTime': 300000}
        with mock.patch.dict(os.environ, {'KEEPER_DAG_LB_FALLBACK': '1'}), self.inputs(), self.current_meta(current), \
                mock.patch(CONFIGURE, side_effect=err), \
                mock.patch.object(ai_mod, '_set_resource_elevation_expiry_legacy', return_value=True) as legacy:
            self.assertTrue(ai_mod.clear_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID))
        self.assertEqual(legacy.call_args[0][1:], (RESOURCE_UID, CONFIG_UID, RECORD_KEY, current, 0))

    def test_set_still_rejects_zero(self):
        # Clearing has its own entry point; the setter must not turn into a silent clear.
        with mock.patch(CONFIGURE) as configure:
            self.assertFalse(ai_mod.set_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, 0, CONFIG_UID))
            configure.assert_not_called()


class TestLegacyElevationExpiryWrite(unittest.TestCase):

    def _run(self, current_meta):
        vertex = mock.MagicMock()
        dag = mock.MagicMock()
        dag.get_vertex_by_uid.return_value = vertex
        with mock.patch.object(ai_mod, 'get_keeper_tokens', return_value=(b'a', b'b', b'c')), \
                mock.patch.object(ai_mod, 'Connection'), mock.patch.object(ai_mod, 'DAG', return_value=dag):
            ok = ai_mod._set_resource_elevation_expiry_legacy(
                mock.MagicMock(), RESOURCE_UID, CONFIG_UID, RECORD_KEY, current_meta, 3600000)
        return ok, vertex, dag

    def test_replaces_meta_keeping_every_existing_key(self):
        current = {'version': 1, 'allowedSettings': {'connections': True}, 'rotateOnTermination': True,
                   'locked': False, 'no_update_services': True, 'idpConfigUid': 'X'}
        ok, vertex, dag = self._run(current)
        self.assertTrue(ok)
        vertex.add_data.assert_called_once()
        kwargs = vertex.add_data.call_args.kwargs
        self.assertEqual(kwargs['path'], 'meta')
        self.assertFalse(kwargs['needs_encryption'])
        self.assertEqual(kwargs['content'], {**current, 'defaultElevationTime': 3600000})
        dag.save.assert_called_once()
        self.assertNotIn('defaultElevationTime', current)  # input not mutated

    def test_zero_clears_the_value_and_keeps_every_other_key(self):
        current = {'version': 1, 'allowedSettings': {'connections': True}, 'defaultElevationTime': 3600000}
        vertex = mock.MagicMock()
        dag = mock.MagicMock()
        dag.get_vertex_by_uid.return_value = vertex
        with mock.patch.object(ai_mod, 'get_keeper_tokens', return_value=(b'a', b'b', b'c')), \
                mock.patch.object(ai_mod, 'Connection'), mock.patch.object(ai_mod, 'DAG', return_value=dag):
            ok = ai_mod._set_resource_elevation_expiry_legacy(
                mock.MagicMock(), RESOURCE_UID, CONFIG_UID, RECORD_KEY, current, 0)
        self.assertTrue(ok)
        self.assertEqual(vertex.add_data.call_args.kwargs['content'],
                         {'version': 1, 'allowedSettings': {'connections': True}, 'defaultElevationTime': 0})
        self.assertEqual(current['defaultElevationTime'], 3600000)  # input not mutated

    def test_no_meta_bootstraps_v1(self):
        ok, vertex, _ = self._run(None)
        self.assertTrue(ok)
        self.assertEqual(vertex.add_data.call_args.kwargs['content'],
                         {'version': 1, 'allowedSettings': {}, 'rotateOnTermination': False,
                          'defaultElevationTime': 3600000})

    def test_missing_vertex_returns_false(self):
        dag = mock.MagicMock()
        dag.get_vertex_by_uid.return_value = None
        with mock.patch.object(ai_mod, 'get_keeper_tokens', return_value=(b'a', b'b', b'c')), \
                mock.patch.object(ai_mod, 'Connection'), mock.patch.object(ai_mod, 'DAG', return_value=dag):
            self.assertFalse(ai_mod._set_resource_elevation_expiry_legacy(
                mock.MagicMock(), RESOURCE_UID, CONFIG_UID, RECORD_KEY, {}, 3600000))
        dag.save.assert_not_called()


class TestGetElevationExpiry(unittest.TestCase):

    def test_reads_from_meta(self):
        with mock.patch.object(ai_mod, 'get_resource_settings', return_value={'defaultElevationTime': 7200000}) as g:
            self.assertEqual(ai_mod.get_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID), 7200000)
        self.assertEqual(g.call_args[0][2], 'meta')

    def test_unset(self):
        for meta in (None, {}, {'defaultElevationTime': None}, {'defaultElevationTime': 0}, ['x']):
            with self.subTest(meta=meta), mock.patch.object(ai_mod, 'get_resource_settings', return_value=meta):
                self.assertIsNone(ai_mod.get_resource_elevation_expiry(mock.MagicMock(), RESOURCE_UID, CONFIG_UID))


class TestTunnelGraphLegacyKeepsElevationExpiry(unittest.TestCase):
    """set_resource_allowed(meta_version=1) legacy write rebuilds meta; it must keep defaultElevationTime."""

    def _tdag(self, meta):
        from keepercommander.keeper_dag import DAG
        from keepercommander.keeper_dag.types import EdgeType, RefType
        from keepercommander.commands.tunnel.port_forward import TunnelGraph as tg
        dag = DAG(conn=mock.MagicMock(use_read_protobuf=False, use_write_protobuf=False),
                  key_bytes=os.urandom(32), graph_id=0)
        vertex = dag.add_vertex(uid='B' * 22, vertex_type=RefType.PAM_MACHINE)
        vertex.belongs_to(dag.get_root, EdgeType.LINK)
        vertex.add_data(content=meta, path='meta', needs_encryption=False)
        dag.save = mock.MagicMock()
        tdag = tg.TunnelDAG.__new__(tg.TunnelDAG)
        tdag.params = mock.MagicMock()
        tdag.record = mock.MagicMock(record_uid='C' * 22)
        tdag.linking_dag = dag
        return tdag, vertex, tg

    def _edit(self, meta):
        tdag, vertex, tg = self._tdag(meta)
        err = RouterResponseError(13, 'RRC_NOT_ALLOWED', 'denied')
        with mock.patch.dict(os.environ, {'KEEPER_DAG_LB_FALLBACK': '1'}), \
                mock.patch(CONFIGURE, side_effect=err) as configure, \
                mock.patch('keepercommander.commands.pam.router_helper.get_router_url', return_value=ROUTER_URL), \
                mock.patch('keepercommander.commands.pam._layer_b.is_layer_b_feature_disabled', return_value=False):
            tdag.set_resource_allowed(resource_uid='B' * 22, tunneling=False, meta_version=1)
        return tg.get_vertex_content(vertex), configure

    def test_legacy_write_keeps_expiry(self):
        meta = {'version': 1, 'allowedSettings': {'connections': True, 'portForwards': True},
                'rotateOnTermination': False, 'defaultElevationTime': 7200000}
        written, configure = self._edit(meta)
        self.assertEqual(written['defaultElevationTime'], 7200000)
        self.assertFalse(written['allowedSettings']['portForwards'])
        # The Layer-B attempt itself does not re-send the key (router merge keeps it).
        sent = json.loads(configure.call_args[0][1].meta.decode())
        self.assertNotIn('defaultElevationTime', sent)

    def test_legacy_write_without_expiry_adds_none(self):
        meta = {'version': 1, 'allowedSettings': {'connections': True, 'portForwards': True},
                'rotateOnTermination': False}
        written, _ = self._edit(meta)
        self.assertNotIn('defaultElevationTime', written)


if __name__ == '__main__':
    unittest.main()

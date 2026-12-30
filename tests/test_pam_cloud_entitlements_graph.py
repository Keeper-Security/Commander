"""Entitlement definitions on a PAM Cloud record, read and written through the PAM graph.

Graphs go through the local fake GraphSync engine (save, sync, load), like unit-tests/pam/test_vault_reader.py.
"""

import json
import logging
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from keeper_secrets_manager_core.crypto import CryptoUtils

from keepercommander import vault
from keepercommander.commands.pam_cloud import entitlement_definitions as ed
from keepercommander.error import CommandError
from keepercommander.keeper_dag import DAG, EdgeType
from keepercommander.keeper_dag.connection.local import Connection as LocalConnection
from keepercommander.keeper_dag.crypto import decrypt_aes, encrypt_aes
from keepercommander.keeper_dag.types import RefType
from keepercommander.vault import PasswordRecord

LOGGER = logging.getLogger('pam-cloud-entitlements-graph-test')
MODULE = 'keepercommander.commands.pam_cloud.entitlement_definitions'

S3 = {'id': 's3-builds', 'name': 'Build bucket', 'service': 's3', 'accessLevel': 'write',
      'resourceSelector': {'tags': [{'key': 'env', 'values': ['dev']}], 'names': ['builds', 'arn:aws:s3:::logs-*'],
                           'exclude': ['builds-secret']},
      'aiContext': 'CI artifacts'}
EC2 = {'id': 'ec2-read', 'service': 'ec2', 'accessLevel': 'read', 'resourceSelector': {'allResources': True}}


def gateway_read(content, record_key):
    """What the Gateway does with the edge content (RmUtils.get_graph_entitlements + TunnelGraph)."""
    decrypted = json.loads(CryptoUtils.decrypt_aes(content, record_key))
    if isinstance(decrypted, dict):
        decrypted = decrypted.get('entitlements')
    return [item for item in decrypted if isinstance(item, dict)] if isinstance(decrypted, list) else []


def _cloud_record(uid, key):
    record = vault.TypedRecord()
    record.record_uid = uid
    record.type_name = 'pamCloudResource'
    record.title = 'AWS Prod'
    record.record_key = key
    return record


class Graph:
    """config (root) <- PAM Cloud resource (LINK) <- user (ACL), with meta / jit_settings / ai_settings on the resource."""

    def __init__(self, tmpdir, key_edge=True):
        self.config_key = os.urandom(32)
        self.record_key = os.urandom(32)
        self.conn = LocalConnection(db_dir=tmpdir, logger=LOGGER, use_read_protobuf=False, use_write_protobuf=False)
        self.dag = DAG(conn=self.conn, key_bytes=self.config_key, graph_id=0, auto_save=False, logger=LOGGER)
        self.config_uid = self.dag.uid
        self.dag.add_vertex(name='cfg', uid=self.config_uid, vertex_type=RefType.PAM_NETWORK)
        self.resource = self.dag.add_vertex(name='cloud', vertex_type=RefType.PAM_BROWSER)
        self.resource.belongs_to_root(EdgeType.LINK)
        # A KEY edge the record key cannot open: the graph is read without its own keys.
        if key_edge:
            self.resource.belongs_to_root(EdgeType.KEY)
        self.user = self.dag.add_vertex(name='user', vertex_type=RefType.PAM_USER)
        self.user.belongs_to(self.resource, EdgeType.ACL, content={'belongs_to': False, 'is_admin': True})
        self.resource_uid = self.resource.uid
        self.meta = {'version': 1, 'allowedSettings': {'connections': True}}
        self.resource.add_data(content=self.meta, path='meta', needs_encryption=False)
        self.jit = encrypt_aes(json.dumps({'elevate': True}).encode(), self.record_key)
        self.ai = encrypt_aes(json.dumps({'version': 'v1.0.0'}).encode(), self.record_key)
        self._raw(self.resource, 'jit_settings', self.jit)
        self._raw(self.resource, 'ai_settings', self.ai)
        self.dag.save()

    @staticmethod
    def _raw(vertex, path, content):
        vertex.add_data(content=content, path=path, needs_encryption=False, is_encrypted=True)

    def put_entitlements(self, content):
        dag = self.load()
        self._raw(dag.get_vertex(self.resource_uid), 'entitlements', encrypt_aes(content, self.record_key))
        dag.save()

    def load(self):
        """The graph as entitlement_definitions loads it: the configuration UID with the resource record key."""
        record = PasswordRecord()
        record.record_uid = self.config_uid
        record.record_key = self.record_key
        dag = DAG(conn=self.conn, record=record, graph_id=0, decrypt=False, logger=LOGGER)
        dag.load()
        return dag

    def current(self, path):
        """The content of the newest edge of *path* on the resource, from a fresh load (raw, not decrypted)."""
        dag = DAG(conn=self.conn, key_bytes=self.config_key, graph_id=0, decrypt=False, logger=LOGGER)
        dag.load()
        vertex = dag.get_vertex(self.resource_uid)
        edges = [e for e in vertex.edges if e.path == path]
        return max(edges, key=lambda e: e.version) if edges else None


class GraphTestCase(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.graph = Graph(self._tmp.name)
        self.record = _cloud_record(self.graph.resource_uid, self.graph.record_key)
        self.params = SimpleNamespace(record_cache={}, nested_share_records={}, nested_share_record_accesses={},
                                      meta_data_cache={}, shared_folder_cache={})
        for target, kwargs in (
                ('load_pam_record', {'return_value': self.record}),
                ('get_keeper_tokens', {'return_value': (b'', b'', b'')}),
                ('get_config_uid', {'return_value': self.graph.config_uid}),
                ('_load_graph', {'side_effect': lambda *_: self.graph.load()}),
                ('_can_edit', {'return_value': None})):
            patcher = patch(f'{MODULE}.{target}', **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def sent_edges(self):
        """Capture what the next saves send to the graph."""
        sent = []
        original = self.graph.conn.add_data

        def add_data(payload, **kwargs):
            sent.extend(payload.dataList)
            return original(payload, **kwargs)

        patcher = patch.object(self.graph.conn, 'add_data', side_effect=add_data)
        patcher.start()
        self.addCleanup(patcher.stop)
        return sent


class TestLoad(GraphTestCase):

    def test_no_edge_means_no_definitions(self):
        self.assertEqual([], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))

    def test_reads_the_list_and_the_object_form(self):
        self.graph.put_entitlements(json.dumps([S3, EC2]).encode())
        self.assertEqual([S3, EC2], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))
        self.graph.put_entitlements(json.dumps({'entitlements': [EC2]}).encode())
        self.assertEqual([EC2], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))

    def test_other_shapes_read_as_none_like_the_gateway(self):
        self.graph.put_entitlements(json.dumps({'something': 'else'}).encode())
        self.assertEqual([], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))
        self.graph.put_entitlements(json.dumps([EC2, 'junk', 3]).encode())
        self.assertEqual([EC2], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))

    def test_content_that_does_not_decrypt_is_an_error_not_an_empty_list(self):
        dag = self.graph.load()
        Graph._raw(dag.get_vertex(self.graph.resource_uid), 'entitlements', encrypt_aes(b'[]', os.urandom(32)))
        dag.save()
        with self.assertRaises(CommandError):
            ed.load_entitlement_definitions(self.params, self.graph.resource_uid)

    def test_a_record_without_a_pam_configuration_has_none(self):
        with patch(f'{MODULE}.get_config_uid', return_value=None):
            self.assertEqual([], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))

    def test_a_graph_that_cannot_be_read_is_an_error(self):
        with patch(f'{MODULE}._load_graph', side_effect=RuntimeError('boom')):
            with self.assertRaisesRegex(CommandError, 'could not be read'):
                ed.load_entitlement_definitions(self.params, self.graph.resource_uid)

    def test_refuses_a_record_that_is_not_pam_cloud(self):
        machine = vault.TypedRecord()
        machine.record_uid = self.graph.resource_uid
        machine.type_name = 'pamMachine'
        machine.title = 'Web 1'
        with patch(f'{MODULE}.load_pam_record', return_value=machine):
            with self.assertRaisesRegex(CommandError, 'only on PAM Cloud'):
                ed.load_entitlement_definitions(self.params, self.graph.resource_uid)


class TestSave(GraphTestCase):

    def test_the_gateway_reads_what_is_saved(self):
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [S3, EC2])

        edge = self.graph.current('entitlements')
        self.assertEqual(EdgeType.DATA, edge.edge_type)
        self.assertEqual([S3, EC2], gateway_read(edge.content, self.graph.record_key))
        self.assertEqual([S3, EC2], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))

    def test_only_the_entitlements_edge_and_meta_are_sent(self):
        sent = self.sent_edges()
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [EC2])

        data = EdgeType.DATA.value
        self.assertEqual([(data, 'entitlements'), (data, 'meta')],
                         [(getattr(d.type, 'value', d.type), d.path) for d in sent])
        self.assertTrue(all(d.ref.value == self.graph.resource_uid for d in sent))

    def test_other_edges_survive(self):
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [S3])
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [EC2])

        self.assertEqual(self.graph.jit, self.graph.current('jit_settings').content)
        self.assertEqual(self.graph.ai, self.graph.current('ai_settings').content)
        self.assertEqual(self.graph.meta, json.loads(self.graph.current('meta').content))
        dag = self.graph.load()
        resource = dag.get_vertex(self.graph.resource_uid)
        self.assertIn(dag.get_vertex(self.graph.config_uid), resource.belongs_to_vertices())
        user = dag.get_vertex(self.graph.user.uid)
        self.assertEqual(EdgeType.ACL, user.get_edge(resource, EdgeType.ACL).edge_type)
        self.assertEqual([EC2], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))

    def test_meta_stays_the_newest_data_edge(self):
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [EC2])
        dag = DAG(conn=self.graph.conn, key_bytes=self.graph.config_key, graph_id=0, decrypt=False, logger=LOGGER)
        dag.load()
        data = [e for e in dag.get_vertex(self.graph.resource_uid).edges if e.edge_type == EdgeType.DATA]
        self.assertEqual('meta', max(data, key=lambda e: e.version).path)

    def test_both_edges_are_sent_when_the_graph_drops_repeated_data(self):
        sent = self.sent_edges()
        with patch.dict(os.environ, {'GS_DEDUP_EDGES': '1'}):
            ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [EC2])
        self.assertEqual(['entitlements', 'meta'], [d.path for d in sent])

    def test_an_empty_list_clears_them(self):
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [S3])
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [])
        self.assertEqual([], gateway_read(self.graph.current('entitlements').content, self.graph.record_key))

    def test_invalid_definitions_are_not_written(self):
        sent = self.sent_edges()
        with self.assertRaises(CommandError):
            ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [dict(EC2, accessLevel='owner')])
        self.assertEqual([], sent)

    def test_a_record_without_a_pam_configuration_is_refused(self):
        with patch(f'{MODULE}.get_config_uid', return_value=None):
            with self.assertRaisesRegex(CommandError, 'not linked to a PAM Configuration'):
                ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [EC2])

    def test_a_record_that_is_not_in_the_graph_is_refused(self):
        other = _cloud_record('X' * 22, self.graph.record_key)
        with patch(f'{MODULE}.load_pam_record', return_value=other):
            with self.assertRaisesRegex(CommandError, 'not in the PAM graph'):
                ed.save_entitlement_definitions(self.params, other.record_uid, [EC2])

    def test_a_record_the_user_cannot_edit_is_refused(self):
        sent = self.sent_edges()
        with patch(f'{MODULE}._can_edit', return_value=False):
            with self.assertRaisesRegex(CommandError, 'permission to edit'):
                ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [EC2])
        self.assertEqual([], sent)

    def test_a_failed_save_is_an_error(self):
        with patch.object(self.graph.conn, 'add_data', side_effect=RuntimeError('denied')):
            with self.assertRaisesRegex(CommandError, 'could not be saved: denied'):
                ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [EC2])


class TestUpdate(GraphTestCase):

    def test_reads_changes_and_writes_in_one_session(self):
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [S3])
        result = ed.update_entitlement_definitions(self.params, self.graph.resource_uid, lambda cur: cur + [EC2])
        self.assertEqual([S3, EC2], result)
        self.assertEqual([S3, EC2], ed.load_entitlement_definitions(self.params, self.graph.resource_uid))

    def test_a_change_that_raises_writes_nothing(self):
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [S3])
        sent = self.sent_edges()

        def change(_):
            raise CommandError('test', 'no')

        with self.assertRaises(CommandError):
            ed.update_entitlement_definitions(self.params, self.graph.resource_uid, change)
        self.assertEqual([], sent)

    def test_the_change_gets_a_copy(self):
        ed.save_entitlement_definitions(self.params, self.graph.resource_uid, [S3])
        seen = []

        def change(current):
            seen.append(current)
            current[0]['name'] = 'Renamed'
            return current

        ed.update_entitlement_definitions(self.params, self.graph.resource_uid, change)
        self.assertEqual('Renamed', ed.load_entitlement_definitions(self.params, self.graph.resource_uid)[0]['name'])
        self.assertEqual('Build bucket', S3['name'])


class TestImportGraphWrite(unittest.TestCase):
    """`pam project import/extend` writes the definitions onto its deferred graph."""

    def test_writes_onto_the_callers_graph_without_saving(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = Graph(tmp)
            dag = graph.load()
            with patch(f'{MODULE}._resolve_resource_settings_inputs', return_value=(graph.record_key, 'cfg')), \
                    patch.object(graph.conn, 'add_data') as add_data:
                self.assertTrue(ed.write_entitlement_definitions_to_graph(
                    SimpleNamespace(), graph.resource_uid, [EC2], dag, 'cfg'))
                add_data.assert_not_called()
            dag.save()
            self.assertEqual([EC2], gateway_read(graph.current('entitlements').content, graph.record_key))

    def test_invalid_definitions_are_not_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = Graph(tmp)
            dag = graph.load()
            self.assertFalse(ed.write_entitlement_definitions_to_graph(
                SimpleNamespace(), graph.resource_uid, [dict(EC2, service='iam')], dag))
            self.assertFalse(any(e.path == 'entitlements' for e in dag.get_vertex(graph.resource_uid).edges))


class TestOtherWritersKeepEntitlements(unittest.TestCase):
    """The direct graph writers of `pam connection jit|ai` and `pam project import` leave the entitlements edge alone.

    Their graphs are loaded decrypted with the record key as the graph key, so this graph has no KEY edge."""

    KAS = 'keepercommander.commands.pam_import.keeper_ai_settings'

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.graph = Graph(self._tmp.name, key_edge=False)
        self.graph.put_entitlements(json.dumps([S3, EC2]).encode())
        self.params = SimpleNamespace(record_cache={self.graph.resource_uid: {
            'record_key_unencrypted': self.graph.record_key}})
        record = _cloud_record(self.graph.resource_uid, self.graph.record_key)
        for target, kwargs in ((f'{self.KAS}.Connection', {'return_value': self.graph.conn}),
                               (f'{self.KAS}.get_keeper_tokens', {'return_value': (b'', b'', b'')}),
                               (f'{self.KAS}.vault.KeeperRecord.load', {'return_value': record})):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def assertKept(self):
        self.assertEqual([S3, EC2], gateway_read(self.graph.current('entitlements').content, self.graph.record_key))

    def test_jit_settings_write(self):
        from keepercommander.commands.pam_import import keeper_ai_settings as kas
        blob = encrypt_aes(json.dumps({'elevate': False}).encode(), self.graph.record_key)
        self.assertTrue(kas._set_resource_jit_settings_legacy(
            self.params, self.graph.resource_uid, self.graph.config_uid, self.graph.record_key, blob))
        self.assertEqual(blob, self.graph.current('jit_settings').content)
        self.assertKept()

    def test_ai_settings_write_and_removal(self):
        from keepercommander.commands.pam_import import keeper_ai_settings as kas
        blob = encrypt_aes(json.dumps({'version': 'v1.0.0', 'riskLevels': {}}).encode(), self.graph.record_key)
        self.assertTrue(kas._set_resource_keeper_ai_settings_legacy(
            self.params, self.graph.resource_uid, {}, self.graph.config_uid, self.graph.record_key, blob))
        self.assertKept()
        self.assertTrue(kas._delete_resource_data_edge_legacy(
            self.params, self.graph.resource_uid, self.graph.config_uid, self.graph.record_key, 'ai_settings'))
        dag = self.graph.load()
        self.assertTrue(any(e.edge_type == EdgeType.DELETION and e.path == 'ai_settings'
                            for e in dag.get_vertex(self.graph.resource_uid).edges))
        self.assertFalse(any(e.edge_type == EdgeType.DELETION and e.path == 'entitlements'
                             for e in dag.get_vertex(self.graph.resource_uid).edges))
        self.assertKept()

    def test_meta_and_link_refresh(self):
        from keepercommander.commands.pam_import import keeper_ai_settings as kas
        self.assertTrue(kas.refresh_meta_to_latest(self.params, self.graph.resource_uid, self.graph.config_uid))
        self.assertTrue(kas.refresh_link_to_config_to_latest(self.params, self.graph.resource_uid,
                                                             self.graph.config_uid))
        self.assertKept()

    def test_import_settings_on_a_deferred_graph(self):
        from keepercommander.commands.pam_import import keeper_ai_settings as kas
        dag = self.graph.load()
        kas._write_resource_data_edge(dag, self.graph.resource_uid, 'jit_settings', self.graph.jit)
        kas._write_resource_data_edge(dag, self.graph.resource_uid, 'ai_settings', self.graph.ai)
        dag.get_vertex(self.graph.resource_uid).add_data(content={'version': 1}, path='meta', needs_encryption=False)
        dag.save()
        self.assertKept()


class TestDecode(unittest.TestCase):

    def test_decrypts_with_the_record_key_or_accepts_decrypted_json(self):
        key = os.urandom(32)
        self.assertEqual([EC2], ed._decode_content(encrypt_aes(json.dumps([EC2]).encode(), key), key))
        self.assertEqual([EC2], ed._decode_content(json.dumps([EC2]).encode(), key))
        self.assertEqual([EC2], ed._decode_content(json.dumps([EC2]), key))

    def test_encryption_matches_the_gateway_and_jit_settings(self):
        key = os.urandom(32)
        blob = encrypt_aes(ed.serialize_entitlement_definitions([S3]), key)
        self.assertEqual([S3], json.loads(CryptoUtils.decrypt_aes(blob, key)))
        self.assertEqual([S3], json.loads(decrypt_aes(blob, key)))


if __name__ == '__main__':
    unittest.main()

"""LauncherMapper: SSH command restrictions must not become unrestricted connections."""

from dataclasses import replace
import os
import sys
import unittest

from keepercommander.importer.thycotic.pam import FindingCollector, LauncherMapper
from keepercommander.importer.thycotic.pam.models import ChangerMapping

sys.path.insert(0, os.path.dirname(__file__))
from _delinea_fixtures import ssh_restriction_findings, ssh_restriction_policy  # noqa: E402


SSH_MAPPING = ChangerMapping(
    changer_name='Unix Account (SSH)',
    record_type='pamMachine',
    rotation='general',
    protocol='ssh',
    port='22',
)
RDP_MAPPING = ChangerMapping(
    changer_name='Windows Account',
    record_type='pamMachine',
    rotation='general',
    protocol='rdp',
    port='5986',
    connection_port='3389',
)


class TestSshCommandRestrictions(unittest.TestCase):
    def _settings(self, secret=None, settings=None, policy=None, mapping=SSH_MAPPING):
        findings = FindingCollector()
        mapper = LauncherMapper(findings)
        pam_settings = mapper.build_pam_settings(
            secret or {},
            settings,
            policy,
            mapping,
            False,
            'root',
            '',
        )
        return pam_settings, findings

    def test_unrestricted_ssh_enables_connections(self):
        pam_settings, findings = self._settings(secret={'id': 1})
        self.assertEqual(pam_settings['options']['connections'], 'on')
        self.assertEqual(pam_settings['connection']['protocol'], 'ssh')
        self.assertEqual(ssh_restriction_findings(findings), [])

    def test_secret_restrict_ssh_commands_disables_connections(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': True},
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(pam_settings['connection']['protocol'], 'ssh')
        recorded = ssh_restriction_findings(findings)
        self.assertEqual([f.item for f in recorded], ['1'])

    def test_yes_string_on_secret_is_restricted(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'enableSshCommandRestrictions': 'Yes'},
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_settings_payload_restriction_is_honored(self):
        pam_settings, findings = self._settings(
            secret={'id': 1},
            settings={'restrictSshCommands': True},
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_enforced_policy_disables_connections(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': False},
            policy=ssh_restriction_policy('Enforced', True),
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_policy_default_applies_when_secret_is_unset(self):
        pam_settings, findings = self._settings(
            secret={'id': 1},
            policy=ssh_restriction_policy('Default', True),
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_secret_false_overrides_policy_default(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': False},
            policy=ssh_restriction_policy('Default', True),
        )
        self.assertEqual(pam_settings['options']['connections'], 'on')
        self.assertEqual(ssh_restriction_findings(findings), [])

    def test_rdp_ignores_ssh_command_restrictions(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': True},
            mapping=RDP_MAPPING,
        )
        self.assertEqual(pam_settings['options']['connections'], 'on')
        self.assertEqual(pam_settings['connection']['protocol'], 'rdp')
        self.assertEqual(ssh_restriction_findings(findings), [])

    def test_rdp_ignores_enforced_ssh_restriction_policy(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': False},
            policy=ssh_restriction_policy('Enforced', True),
            mapping=RDP_MAPPING,
        )
        self.assertEqual(pam_settings['options']['connections'], 'on')
        self.assertEqual(pam_settings['connection']['protocol'], 'rdp')
        self.assertEqual(ssh_restriction_findings(findings), [])

    def test_debug_log_names_only_secret_id_and_source(self):
        with self.assertLogs(level='DEBUG') as logs:
            self._settings(
                secret={'id': 7, 'name': 'prod-db-host', 'restrictSshCommands': True},
            )
        output = '\n'.join(logs.output)
        self.assertIn('secret 7: command restrictions from secret', output)
        self.assertNotIn('prod-db-host', output)

    def test_disabled_secret_restriction_leaves_ssh_connections_on(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': False},
        )
        self.assertEqual(pam_settings['options']['connections'], 'on')
        self.assertEqual(ssh_restriction_findings(findings), [])

    def test_blank_and_unset_strings_fall_through_to_alias_and_settings(self):
        for raw_value in ('', '   ', 'NotSet', 'Default', 'invalid'):
            with self.subTest(raw_value=raw_value, fallback='secret_alias'):
                pam_settings, findings = self._settings(
                    secret={
                        'id': 1,
                        'restrictSshCommands': raw_value,
                        'enableSshCommandRestrictions': 'Yes',
                    },
                )
                self.assertEqual(pam_settings['options']['connections'], 'off')
                self.assertEqual(len(ssh_restriction_findings(findings)), 1)
            with self.subTest(raw_value=raw_value, fallback='settings_alias'):
                pam_settings, findings = self._settings(
                    secret={'id': 1, 'restrictSshCommands': raw_value},
                    settings={'enableSshCommandRestrictions': 'Yes'},
                )
                self.assertEqual(pam_settings['options']['connections'], 'off')
                self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_uppercase_ssh_protocol_is_enforced(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': True},
            mapping=replace(SSH_MAPPING, protocol='SSH'),
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_whitespace_ssh_protocol_is_enforced(self):
        pam_settings, findings = self._settings(
            secret={'id': 1, 'restrictSshCommands': True},
            mapping=replace(SSH_MAPPING, protocol='  ssh  '),
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_conflicting_ssh_restriction_aliases_fail_closed(self):
        pam_settings, findings = self._settings(
            secret={
                'id': 1,
                'restrictSshCommands': False,
                'enableSshCommandRestrictions': True,
            },
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

        pam_settings, findings = self._settings(
            secret={'id': 2, 'restrictSshCommands': False},
            settings={'restrictSshCommands': True},
        )
        self.assertEqual(pam_settings['options']['connections'], 'off')
        self.assertEqual(len(ssh_restriction_findings(findings)), 1)

    def test_duplicate_ssh_secret_names_record_separate_findings(self):
        findings = FindingCollector()
        mapper = LauncherMapper(findings)
        for secret_id in (10, 20):
            mapper.build_pam_settings(
                {'id': secret_id, 'name': 'web-ssh', 'restrictSshCommands': True},
                None,
                None,
                SSH_MAPPING,
                False,
                'root',
                '',
            )
        self.assertEqual(
            [f.item for f in ssh_restriction_findings(findings)],
            ['web-ssh (#10)', 'web-ssh (#20)'],
        )

    def test_malformed_enforced_policy_value_fails_closed(self):
        for bad_value in (None, 'invalid'):
            with self.subTest(bad_value=bad_value):
                pam_settings, findings = self._settings(
                    secret={'id': 1, 'restrictSshCommands': True},
                    policy=ssh_restriction_policy('Enforced', bad_value),
                )
                self.assertEqual(pam_settings['options']['connections'], 'off')
                self.assertEqual(len(ssh_restriction_findings(findings)), 1)


if __name__ == '__main__':
    unittest.main()

import base64
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from keepercommander.service.docker.models import DockerSetupConstants


class TestDockerEntrypointFederatedLogin(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.keeper_dir = self.root / '.keeper'
        self.keeper_dir.mkdir()
        self.bin_dir = self.root / 'bin'
        self.bin_dir.mkdir()
        self.call_log = self.root / 'calls.log'
        self._write_command_stubs()

        repo_root = Path(__file__).resolve().parents[2]
        entrypoint = (repo_root / 'docker-entrypoint.sh').read_text()
        entrypoint = entrypoint.replace(
            'readonly KEEPER_DIR="/home/commander/.keeper"',
            'readonly KEEPER_DIR="${TEST_KEEPER_DIR}"',
        )
        self.entrypoint = self.root / 'docker-entrypoint.sh'
        self.entrypoint.write_text(entrypoint)
        self.entrypoint.chmod(0o755)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _write_command_stubs(self):
        python_stub = self.bin_dir / 'python3'
        python_stub.write_text(
            """#!/bin/bash
printf '%s|fed=%s|token=%s|config=%s|mode=%s\\n' "$*" \\
    "${KEEPER_FEDERATED_CONFIG:-}" "${KEEPER_OIDC_TOKEN_FILE:-}" \\
    "${KEEPER_CONFIG_FILE:-}" "${KEEPER_LOGIN_MODE:-}" >> "${ENTRYPOINT_CALL_LOG}"

if [[ "$1" == "docker_ksm_utility.py" ]]; then
    command="$2"
    shift 2
    case "${command}" in
        process-config)
            config_path=""
            while [[ $# -gt 0 ]]; do
                case "$1" in
                    --ksm-config) config_path="$2"; shift 2 ;;
                    *) shift ;;
                esac
            done
            if [[ ! -f "${config_path}" ]]; then
                printf '%s\\n' '{"clientId":"demo"}' > "${config_path}"
            fi
            printf '%s\\n' "${config_path}"
            ;;
        download-attachment)
            file_name=""
            output_file=""
            while [[ $# -gt 0 ]]; do
                case "$1" in
                    --file-name) file_name="$2"; shift 2 ;;
                    --output-file) output_file="$2"; shift 2 ;;
                    *) shift ;;
                esac
            done
            if [[ "${file_name}" == "${FAIL_ATTACHMENT_NAME:-}" ]]; then
                exit 1
            fi
            mkdir -p "$(dirname "${output_file}")"
            if [[ "${file_name}" == "federated-config.json" ]]; then
                printf '%s\\n' '{"authType":"oauth","hostname":"keepersecurity.com","clientId":"demo","dataKey":"ZGF0YQ=="}' > "${output_file}"
            else
                printf '%s\\n' 'header.payload.signature' > "${output_file}"
            fi
            ;;
        download)
            output_file=""
            while [[ $# -gt 0 ]]; do
                case "$1" in
                    --config-file) output_file="$2"; shift 2 ;;
                    *) shift ;;
                esac
            done
            printf '%s\\n' '{"user":"demo@example.com"}' > "${output_file}"
            ;;
    esac
elif [[ "$1" == "keeper.py" && " $* " == *" service-status "* ]]; then
    printf '%s\\n' 'No service status'
elif [[ "$1" == "keeper.py" ]]; then
    config_dir="$(dirname "${KEEPER_CONFIG_FILE:-/nonexistent/config.json}")"
    if [[ -d "${config_dir}" && ! -w "${config_dir}" ]]; then
        printf '%s\\n' 'runtime-config-directory-read-only' >> "${ENTRYPOINT_CALL_LOG}"
    fi
fi
"""
        )
        python_stub.chmod(0o755)

        for command in ('sleep', 'pkill'):
            stub = self.bin_dir / command
            stub.write_text('#!/bin/bash\nexit 0\n')
            stub.chmod(0o755)

    def _run_entrypoint(self, *args, **extra_env):
        env = os.environ.copy()
        env.update({
            'PATH': f'{self.bin_dir}{os.pathsep}{env.get("PATH", "")}',
            'TEST_KEEPER_DIR': str(self.keeper_dir),
            'ENTRYPOINT_CALL_LOG': str(self.call_log),
            'KEEPER_KEEP_ALIVE': 'false',
        })
        env.update(extra_env)
        return subprocess.run(
            ['bash', str(self.entrypoint), *args],
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
        )

    def _calls(self):
        return self.call_log.read_text().splitlines() if self.call_log.exists() else []

    def test_explicit_oidc_removes_local_config_and_wins_over_it(self):
        config = self.keeper_dir / 'config.json'
        config.write_text('{"user":"local@example.com"}')
        federated_config = self.root / 'federated-config.json'
        token = self.root / 'provider.jwt'
        federated_config.write_text('{"authType":"oauth"}')
        token.write_text('header.payload.signature')
        result = self._run_entrypoint(
            'service-create', '-p', '8900',
            KEEPER_LOGIN_MODE='oidc',
            KEEPER_FEDERATED_CONFIG=str(federated_config),
            KEEPER_OIDC_TOKEN_FILE=str(token),
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertFalse(config.exists())
        keeper_calls = [call for call in self._calls() if call.startswith('keeper.py ')]
        self.assertTrue(any(
            'service-create -p 8900' in call and '--config' not in call
            for call in keeper_calls
        ))
        self.assertTrue(all(
            f'fed={federated_config}|token={token}' in call and 'mode=oidc' in call
            for call in keeper_calls
        ))
        self.assertFalse(any('download-attachment' in call for call in self._calls()))

    def test_explicit_ksm_ignores_stale_oidc_environment(self):
        config = self.keeper_dir / 'config.json'
        config.write_text('{"user":"local@example.com"}')
        token = self.root / 'provider.jwt'
        token.write_text('header.payload.signature')

        result = self._run_entrypoint(
            'service-create', '-p', '8900',
            KEEPER_LOGIN_MODE='ksm',
            KEEPER_FEDERATED_CONFIG='/stale/federated-config.json',
            KEEPER_OIDC_TOKEN_FILE=str(token),
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(config.is_file())
        keeper_calls = [call for call in self._calls() if call.startswith('keeper.py ')]
        self.assertTrue(any(f'--config {config}' in call for call in keeper_calls))
        self.assertTrue(all(
            'fed=|token=|config=|mode=ksm' in call for call in keeper_calls
        ))

    def test_explicit_oidc_cleans_stale_and_runtime_config_paths(self):
        stale_config = self.keeper_dir / 'config.json'
        stale_config.write_text('{"user":"stale@example.com"}')
        stale_runtime_config = self.keeper_dir / 'oidc-runtime-config.stale'
        stale_runtime_config.write_text('stale')
        federated_config = self.root / 'federated-config.json'
        token = self.root / 'provider.jwt'
        federated_config.write_text('{"authType":"oauth"}')
        token.write_text('header.payload.signature')

        result = self._run_entrypoint(
            'service-create', '-p', '8900',
            KEEPER_LOGIN_MODE='oidc',
            KEEPER_FEDERATED_CONFIG=str(federated_config),
            KEEPER_OIDC_TOKEN_FILE=str(token),
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertFalse(stale_config.exists())
        self.assertFalse(stale_runtime_config.exists())
        self.assertFalse(any(self.keeper_dir.glob('oidc-runtime-config.*')))
        keeper_calls = [call for call in self._calls() if call.startswith('keeper.py ')]
        self.assertTrue(any(
            'oidc-runtime-config.' in call and call.endswith('/config.json|mode=oidc')
            for call in keeper_calls
        ))
        self.assertIn('runtime-config-directory-read-only', self._calls())

    def test_ksm_bootstrap_resyncs_config_and_restarts_monitor_after_container_restart(self):
        args = (
            '--ksm-token', 'bootstrap-token',
            '--record', 'record-uid',
            'service-create', '-p', '8900',
        )

        results = [self._run_entrypoint(*args) for _ in range(2)]

        for result in results:
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn('KSM authentication detected', result.stderr)
            self.assertIn('Starting config.json monitoring', result.stderr)

        config_downloads = [
            call for call in self._calls()
            if 'docker_ksm_utility.py download ' in call
        ]
        self.assertEqual(len(config_downloads), 2)
        self.assertTrue((self.keeper_dir / 'config.json').is_file())

    def test_direct_federated_environment_does_not_require_ksm_bootstrap(self):
        config = self.root / 'mounted-federated-config.json'
        token = self.root / 'mounted-token.jwt'
        config.write_text('{"authType":"oauth"}')
        token.write_text('header.payload.signature')
        result = self._run_entrypoint(
            'service-create', '-p', '8900',
            KEEPER_FEDERATED_CONFIG=str(config),
            KEEPER_OIDC_TOKEN_FILE=str(token),
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        keeper_calls = [call for call in self._calls() if call.startswith('keeper.py ')]
        self.assertTrue(any('service-create -p 8900' in call and '--config' not in call
                            for call in keeper_calls))
        self.assertTrue(all('fed=|token=' not in call for call in keeper_calls))
        self.assertFalse(any('download-attachment' in call for call in self._calls()))

    def test_inline_federated_config_and_projected_token_need_no_ksm(self):
        config = base64.b64encode(
            json.dumps({
                'authType': 'oauth',
                'hostname': 'keepersecurity.com',
                'clientId': 'demo',
                'dataKey': 'ZGF0YQ==',
            }).encode()
        ).decode()
        token = self.root / 'projected-token.jwt'
        token.write_text('header.payload.signature')
        result = self._run_entrypoint(
            'service-create', '-p', '8900',
            KEEPER_FEDERATED_CONFIG=config,
            KEEPER_OIDC_TOKEN_FILE=str(token),
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        keeper_calls = [call for call in self._calls() if call.startswith('keeper.py ')]
        self.assertTrue(any('service-create -p 8900' in call and '--config' not in call
                            for call in keeper_calls))
        self.assertFalse(any('download-attachment' in call for call in self._calls()))

    def test_managed_oidc_downloads_config_and_jwt_attachments(self):
        managed_config = self.keeper_dir / 'federated-config.json'
        managed_token = self.keeper_dir / Path(
            DockerSetupConstants.OIDC_TOKEN_CONTAINER_PATH
        ).relative_to('/home/commander/.keeper')
        result = self._run_entrypoint(
            '--ksm-token', 'bootstrap-token',
            '--record', 'record-uid',
            'service-create', '-p', '8900',
            KEEPER_FEDERATED_CONFIG=str(managed_config),
            KEEPER_OIDC_TOKEN_FILE=str(managed_token),
            KEEPER_OIDC_TOKEN_SOURCE='record',
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        calls = self._calls()
        downloads = [call for call in calls if 'download-attachment' in call]
        self.assertEqual(len(downloads), 2)
        self.assertTrue(any('federated-config.json' in call for call in downloads))
        self.assertTrue(any('oidc-token.jwt' in call for call in downloads))
        self.assertFalse(any(
            'docker_ksm_utility.py download|' in call for call in calls
        ))
        keeper_calls = [call for call in calls if call.startswith('keeper.py ')]
        self.assertTrue(any('service-create -p 8900' in call for call in keeper_calls))
        self.assertTrue(managed_config.is_file())
        self.assertTrue(managed_token.is_file())
        self.assertFalse(any(self.keeper_dir.glob('oidc-runtime-config.*')))

    def test_managed_oidc_downloads_config_but_uses_mounted_token(self):
        managed_config = self.keeper_dir / 'federated-config.json'
        mounted_token = self.keeper_dir / Path(
            DockerSetupConstants.OIDC_TOKEN_CONTAINER_PATH
        ).relative_to('/home/commander/.keeper')
        mounted_token.parent.mkdir()
        mounted_token.write_text('runtime token')
        result = self._run_entrypoint(
            '--ksm-token', 'bootstrap-token',
            '--record', 'record-uid',
            'service-create', '-p', '8900',
            KEEPER_FEDERATED_CONFIG=str(managed_config),
            KEEPER_OIDC_TOKEN_FILE=str(mounted_token),
            KEEPER_OIDC_TOKEN_SOURCE='mounted',
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        downloads = [
            call for call in self._calls()
            if 'download-attachment' in call
        ]
        self.assertEqual(len(downloads), 1)
        self.assertIn('federated-config.json', downloads[0])
        self.assertNotIn('oidc-token.jwt', downloads[0])
        self.assertTrue(managed_config.is_file())
        self.assertTrue(mounted_token.is_file())
        self.assertIn(
            f'using the runtime-mounted OIDC token file: {mounted_token}',
            result.stderr,
        )

    def test_managed_oidc_reads_ksm_config_from_environment(self):
        managed_config = self.keeper_dir / 'federated-config.json'
        mounted_token = self.keeper_dir / Path(
            DockerSetupConstants.OIDC_TOKEN_CONTAINER_PATH
        ).relative_to('/home/commander/.keeper')
        bootstrap_config = self.root / 'ksm-config'
        bootstrap_config.write_text('bootstrap-config-secret')
        result = self._run_entrypoint(
            '--record', 'record-uid',
            'service-create', '-p', '8900',
            KSM_CONFIG=str(bootstrap_config),
            KEEPER_FEDERATED_CONFIG=str(managed_config),
            KEEPER_OIDC_TOKEN_FILE=str(mounted_token),
            KEEPER_OIDC_TOKEN_SOURCE='mounted',
        )

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        calls = self._calls()
        self.assertTrue(any(
            f'process-config --ksm-config {bootstrap_config}' in call
            for call in calls
        ))
        self.assertTrue(any(
            'federated-config.json' in call and 'download-attachment' in call
            for call in calls
        ))
        keeper_calls = [call for call in calls if call.startswith('keeper.py ')]
        self.assertTrue(any(
            'service-create -p 8900' in call and '--ksm-config' not in call
            for call in keeper_calls
        ))
        self.assertNotIn('bootstrap-config-secret', result.stdout + result.stderr)

    def test_failed_config_download_does_not_delete_mounted_token(self):
        managed_config = self.keeper_dir / 'federated-config.json'
        mounted_token = self.keeper_dir / Path(
            DockerSetupConstants.OIDC_TOKEN_CONTAINER_PATH
        ).relative_to('/home/commander/.keeper')
        mounted_token.parent.mkdir()
        mounted_token.write_text('runtime token')
        result = self._run_entrypoint(
            '--ksm-token', 'bootstrap-token',
            '--record', 'record-uid',
            'service-create', '-p', '8900',
            KEEPER_FEDERATED_CONFIG=str(managed_config),
            KEEPER_OIDC_TOKEN_FILE=str(mounted_token),
            KEEPER_OIDC_TOKEN_SOURCE='mounted',
            FAIL_ATTACHMENT_NAME='federated-config.json',
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(mounted_token.is_file())
        self.assertEqual(mounted_token.read_text(), 'runtime token')


if __name__ == '__main__':
    unittest.main()

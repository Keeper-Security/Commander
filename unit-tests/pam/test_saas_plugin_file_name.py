"""End-to-end regression coverage for the Gateway SaaS plugin path-traversal issue.

A Gateway saas-list reply controls the plugin `file` URL, and on Windows a
backslash is a path separator too, so `file.split("/")[-1]` used to let values
like the POC_URL below escape the temporary download directory via
os.path.join. The helper-level tests live in test_saas_file_utils.py; this
module covers the command paths that consume them.
"""
import io
import json
import logging
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

from keepercommander.commands.pam_saas import SaasCatalog, safe_temp_file
from keepercommander.commands.pam_saas import update as saas_update

# The exact payload form from the report: a Gateway-controlled URL whose path
# walks up out of the temp directory with Windows separators.
POC_URL = ("http://gateway.local/p"
           "..\\..\\..\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
           "\\keeper-sync.bat")


class Quiet(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)


class TestPoCFileName(Quiet):

    def test_catalog_property_sanitizes_poc_url(self):
        plugin = SaasCatalog(name="p", type="catalog", file=POC_URL)
        self.assertEqual(plugin.file_name, "keeper-sync.bat")

    def test_poc_url_never_leaves_temp_dir(self):
        # Even for a name that sanitizes cleanly, the write target must be a
        # direct child of the temp directory.
        with tempfile.TemporaryDirectory() as temp_dir:
            plugin = SaasCatalog(name="keeper-sync", type="catalog", file=POC_URL)
            temp_file = safe_temp_file(temp_dir, plugin.file_name)
            self.assertEqual(os.path.basename(temp_file), "keeper-sync.bat")
            self.assertEqual(os.path.dirname(os.path.realpath(temp_file)),
                             os.path.realpath(temp_dir))

    def test_pure_traversal_is_rejected_by_the_model(self):
        plugin = SaasCatalog(name="p", type="catalog", file="..\\..\\..")
        self.assertIsNone(plugin.file_name)


class TestUpdateScriptGuard(Quiet):
    """_update_script must refuse a plugin with no usable file name before any network I/O."""

    def _plugin(self, file_value):
        return SaasCatalog(name="keeper-sync", type="catalog", file=file_value,
                           file_sig=None)

    def test_rejects_unusable_name_without_downloading(self):
        with patch.object(saas_update.requests, "get") as mock_get:
            with self.assertRaises(ValueError):
                saas_update.PAMActionSaasUpdateCommand._update_script(
                    params=MagicMock(),
                    config_record=MagicMock(),
                    plugin=self._plugin("..\\..\\"),
                )
            mock_get.assert_not_called()

    def test_refuses_to_write_outside_temp_dir(self):
        # A drive-qualified name would make os.path.join discard temp_dir on
        # Windows; safe_temp_file must raise instead of writing anywhere else.
        with tempfile.TemporaryDirectory() as temp_dir:
            other = tempfile.mkdtemp()
            self.addCleanup(lambda: shutil.rmtree(other, ignore_errors=True))
            with self.assertRaises(ValueError):
                safe_temp_file(temp_dir, os.path.join(other, "evil.bat"))


class TestGatewayShadowWarning(Quiet):
    """A Gateway plugin colliding with a catalog plugin name must be visible, not debug-only."""

    def test_collision_prints_warning(self):
        from keepercommander.commands.pam_saas import get_plugins_map

        gateway_plugin = {"name": "aws", "type": "custom", "file": None, "fields": []}
        catalog = [{"name": "aws", "type": "catalog",
                    "file": "https://github.com/org/repo/releases/download/v1/aws.py",
                    "file_sig": "deadbeef", "fields": []}]
        release_data = {"assets": [{"name": "catalog.zip",
                                    "browser_download_url": "https://example.com/catalog.zip"}]}

        release_response = MagicMock(ok=True)
        release_response.json.return_value = release_data
        catalog_response = MagicMock(ok=True)
        catalog_response.content = json.dumps(catalog).encode()

        stdout = io.StringIO()
        with patch("keepercommander.commands.pam_saas.get_gateway_saas_schema",
                   return_value=[gateway_plugin]), \
                patch("keepercommander.commands.pam_saas.find_user_saas_configurations",
                      return_value={}), \
                patch("keepercommander.commands.pam_saas.requests.get",
                      side_effect=[release_response, catalog_response]), \
                redirect_stdout(stdout):
            plugins = get_plugins_map(params=MagicMock(), gateway_context=MagicMock())

        output = stdout.getvalue()
        self.assertIn("aws", output)
        self.assertTrue("Gateway" in output and "catalog" in output,
                        f"warning not shown to the user: {output!r}")
        self.assertIsNotNone(plugins)
        self.assertEqual(plugins["aws"].type, "custom")  # Gateway entry kept, but announced


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the SaaS plugin file-name helpers.

Covers `sanitize_file_name` (bare, separator-free file name extraction from an
untrusted URL/path value) and `safe_temp_file` (confines a joined path to the
temporary download directory). Both guard against a Gateway-controlled
`SaasCatalog.file` value escaping the temp dir on Windows, where "\\" is also a
path separator.
"""
import logging
import os
import shutil
import sys
import tempfile
import unittest

from keepercommander.commands.pam_saas import safe_temp_file, sanitize_file_name


class Quiet(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)


class TestSanitizeFileName(Quiet):

    # -- happy path ----------------------------------------------------------

    def test_plain_file_name(self):
        self.assertEqual(sanitize_file_name("plugin.py"), "plugin.py")

    def test_url_with_path(self):
        self.assertEqual(
            sanitize_file_name("https://github.com/org/repo/releases/download/v1.0/aws.py"),
            "aws.py")

    def test_forward_slash_path(self):
        self.assertEqual(sanitize_file_name("/some/dir/plugin.py"), "plugin.py")

    def test_backslash_path(self):
        self.assertEqual(sanitize_file_name("C:\\Users\\me\\Downloads\\plugin.py"), "plugin.py")

    def test_mixed_separators(self):
        self.assertEqual(sanitize_file_name("..\\..\\tmp\\plugin.py"), "plugin.py")

    def test_repeated_separators_collapse(self):
        self.assertEqual(sanitize_file_name("https://x//a///b//plugin.py"), "plugin.py")

    def test_url_query_is_dropped(self):
        self.assertEqual(sanitize_file_name("https://x/plugin.py?token=abc&exp=1"), "plugin.py")

    def test_url_fragment_is_dropped(self):
        self.assertEqual(sanitize_file_name("https://x/plugin.py#section"), "plugin.py")

    def test_query_without_path_has_no_usable_name(self):
        # After dropping the query only the directory remains; there is no
        # file name to use, so the value is refused.
        self.assertIsNone(sanitize_file_name("https://x/?download=plugin.py"))

    def test_unicode_file_name(self):
        self.assertEqual(sanitize_file_name("https://x/plügin-日本.py"), "plügin-日本.py")

    def test_spaces_in_file_name_are_kept(self):
        self.assertEqual(sanitize_file_name("https://x/my plugin.py"), "my plugin.py")

    # -- rejection -----------------------------------------------------------

    def test_none(self):
        self.assertIsNone(sanitize_file_name(None))

    def test_empty_string(self):
        self.assertIsNone(sanitize_file_name(""))

    def test_dot(self):
        self.assertIsNone(sanitize_file_name("."))

    def test_dot_dot(self):
        self.assertIsNone(sanitize_file_name(".."))

    def test_forward_slash_traversal_reduces_to_inert_name(self):
        # Traversal segments are stripped with the path; what remains is a
        # bare name that os.path.join keeps inside the temp directory.
        self.assertEqual(sanitize_file_name("../../../../etc/passwd"), "passwd")

    def test_backslash_traversal(self):
        self.assertIsNone(sanitize_file_name("..\\..\\" ".."))

    def test_trailing_separator(self):
        self.assertIsNone(sanitize_file_name("https://x/dir/"))
        self.assertIsNone(sanitize_file_name("..\\..\\"))

    def test_only_separators(self):
        self.assertIsNone(sanitize_file_name("/"))
        self.assertIsNone(sanitize_file_name("\\\\"))

    def test_drive_letter_artifact_rejected(self):
        # A value whose *last* segment still carries a colon (e.g. an NTFS
        # alternate data stream) is refused rather than passed through.
        self.assertIsNone(sanitize_file_name("evil.bat:payload"))

    def test_nul_byte(self):
        self.assertIsNone(sanitize_file_name("evil\x00.bat"))

    def test_newline(self):
        self.assertIsNone(sanitize_file_name("evil\n.bat"))

    def test_control_characters(self):
        for ch in ("\x01", "\x1f", "\x7f"):
            with self.subTest(ch=repr(ch)):
                self.assertIsNone(sanitize_file_name(f"evil{ch}.bat"))

    # -- invariants ----------------------------------------------------------

    def test_result_never_contains_separators(self):
        for value in ("a/b/c.py", "a\\b\\c.py", "..\\..\\x.py", "https://x/..\\y.py",
                      "C:\\a\\b.py", "\\\\server\\share\\x.py"):
            with self.subTest(value=value):
                name = sanitize_file_name(value)
                if name is not None:
                    self.assertNotIn("/", name)
                    self.assertNotIn("\\", name)
                    self.assertNotIn(":", name)

    def test_percent_encoding_is_not_decoded(self):
        # Encoded separators stay literal, inert characters in the file name.
        self.assertEqual(sanitize_file_name("https://x/%2e%2e%2fevil.bat"), "%2e%2e%2fevil.bat")

    def test_idempotent(self):
        once = sanitize_file_name("https://x/..\\..\\plugin.py")
        self.assertEqual(sanitize_file_name(once), once)


class TestSafeTempFile(Quiet):

    def setUp(self):
        super().setUp()
        self.temp_dir = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.temp_dir, ignore_errors=True))

    # -- happy path ----------------------------------------------------------

    def test_plain_name_stays_inside(self):
        temp_file = safe_temp_file(self.temp_dir, "keeper-sync.bat")
        self.assertEqual(os.path.dirname(os.path.realpath(temp_file)),
                         os.path.realpath(self.temp_dir))

    def test_returns_absolute_path_under_dir(self):
        temp_file = safe_temp_file(self.temp_dir, "plugin.py")
        self.assertTrue(os.path.isabs(temp_file))
        self.assertEqual(os.path.realpath(os.path.dirname(temp_file)),
                         os.path.realpath(self.temp_dir))

    def test_missing_file_is_fine(self):
        # The name need not exist yet; we are about to write it.
        temp_file = safe_temp_file(self.temp_dir, "not-yet-created.py")
        self.assertFalse(os.path.exists(temp_file))
        self.assertEqual(os.path.dirname(os.path.realpath(temp_file)),
                         os.path.realpath(self.temp_dir))

    def test_traversal_naming_is_inert_on_posix(self):
        # On POSIX the backslashes are literal filename characters, so the join
        # stays inside the directory and the containment check passes.
        temp_file = safe_temp_file(self.temp_dir, "..\\..\\..\\evil.bat")
        self.assertEqual(os.path.dirname(os.path.realpath(temp_file)),
                         os.path.realpath(self.temp_dir))

    # -- refusal -------------------------------------------------------------

    def test_absolute_name_is_refused(self):
        other = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(other, ignore_errors=True))
        with self.assertRaises(ValueError):
            safe_temp_file(self.temp_dir, os.path.join(other, "evil.bat"))

    def test_root_relative_name_is_refused(self):
        # os.path.join discards the base for a leading-separator name on POSIX.
        with self.assertRaises(ValueError):
            safe_temp_file(self.temp_dir, "/etc/evil.sh")

    def test_subdirectory_name_is_refused(self):
        # Even without escaping the filesystem root, a nested path is not a
        # direct child of temp_dir.
        with self.assertRaises(ValueError):
            safe_temp_file(self.temp_dir, os.path.join("sub", "evil.py"))

    def test_dot_dot_name_is_refused(self):
        with self.assertRaises(ValueError):
            safe_temp_file(self.temp_dir, "..")

    def test_symlink_escape_is_refused(self):
        other = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(other, ignore_errors=True))
        link = os.path.join(self.temp_dir, "link")
        try:
            os.symlink(other, link)
        except (OSError, NotImplementedError):  # pragma: no cover
            self.skipTest("symlinks not supported")
        with self.assertRaises(ValueError):
            safe_temp_file(self.temp_dir, os.path.join("link", "evil.bat"))

    def test_symlink_to_outside_file_is_refused(self):
        # A symlinked *file* pointing outside must also be caught, since
        # realpath resolves the final component.
        outside = os.path.join(tempfile.gettempdir(), "saas_outside_target.py")
        try:
            link = os.path.join(self.temp_dir, "innocent.py")
            try:
                os.symlink(outside, link)
            except (OSError, NotImplementedError):  # pragma: no cover
                self.skipTest("symlinks not supported")
            with self.assertRaises(ValueError):
                safe_temp_file(self.temp_dir, "innocent.py")
        finally:
            if os.path.lexists(outside):
                os.unlink(outside)

    @unittest.skipIf(sys.platform != "win32", "Windows-only join semantics")
    def test_drive_qualified_name_would_be_refused_on_windows(self):  # pragma: no cover
        # On Windows os.path.join("C:\\temp", "D:\\evil.bat") discards the base;
        # safe_temp_file must refuse it rather than write to D:\.
        with self.assertRaises(ValueError):
            safe_temp_file("C:\\temp", "D:\\evil.bat")


if __name__ == "__main__":
    unittest.main()

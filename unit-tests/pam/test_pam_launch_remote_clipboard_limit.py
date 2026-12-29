"""Inbound (remote -> local) Guacamole clipboard stream is size-bounded."""
import base64
import sys
import types
import unittest
from unittest import mock

from keepercommander.commands.pam_launch import python_handler
from keepercommander.commands.pam_launch.python_handler import GuacamoleHandler


def _b64(n):
    return base64.b64encode(b'a' * n).decode()


class TestRemoteClipboardLimit(unittest.TestCase):
    def setUp(self):
        self.copied = []
        fake = types.SimpleNamespace(copy=self.copied.append)
        p = mock.patch.dict(sys.modules, {'pyperclip': fake})
        p.start()
        self.addCleanup(p.stop)
        lim = mock.patch.object(python_handler, 'MAX_REMOTE_CLIPBOARD_BYTES', 10)
        lim.start()
        self.addCleanup(lim.stop)
        lo = mock.patch.object(python_handler, 'MIN_REMOTE_CLIPBOARD_BYTES', 2)
        lo.start()
        self.addCleanup(lo.stop)
        self.h = self._handler()

    def _handler(self, buffer_size=None):
        clip = {} if buffer_size is None else {'bufferSize': buffer_size}
        h = GuacamoleHandler(mock.Mock(), 'conv', connection_settings={'clipboard': clip})
        h._send_ack = mock.Mock()
        return h

    def _open(self, idx='5'):
        self.h._on_remote_clipboard_instruction([idx, 'text/plain'])

    def test_under_limit_is_copied(self):
        self._open()
        self.h.handle_remote_clipboard_blob('5', _b64(6))
        self.h.handle_remote_clipboard_blob('5', _b64(4))
        self.h.handle_remote_clipboard_end('5')
        self.assertEqual(self.copied, ['a' * 10])

    def test_over_limit_is_dropped_not_partial_and_still_acked(self):
        self._open()
        for _ in range(5):
            self.assertTrue(self.h.handle_remote_clipboard_blob('5', _b64(6)))
            self.assertLessEqual(len(self.h._remote_clipboard_acc), 10)
        self.assertEqual(self.h._send_ack.call_count, 1 + 5)  # open + 5 blobs
        self.assertTrue(self.h.handle_remote_clipboard_end('5'))
        self.assertEqual(self.copied, [])
        self.assertEqual(self.h.remote_clipboard_stream_index, -1)
        self.assertFalse(self.h._remote_clipboard_overflow)

    def test_next_stream_works_after_overflow(self):
        self._open()
        self.h.handle_remote_clipboard_blob('5', _b64(11))
        self.h.handle_remote_clipboard_end('5')
        self._open('6')
        self.h.handle_remote_clipboard_blob('6', _b64(3))
        self.h.handle_remote_clipboard_end('6')
        self.assertEqual(self.copied, ['aaa'])

    def test_overflow_flag_reset_when_new_stream_opens_mid_overflow(self):
        self._open()
        self.h.handle_remote_clipboard_blob('5', _b64(11))
        self._open('6')
        self.assertFalse(self.h._remote_clipboard_overflow)

    def test_configured_buffer_size_lowers_the_cap(self):
        self.assertEqual(self._handler(4)._remote_clipboard_max, 4)
        self.h = self._handler(4)
        self._open()
        self.h.handle_remote_clipboard_blob('5', _b64(5))
        self.h.handle_remote_clipboard_end('5')
        self.assertEqual(self.copied, [])

    def test_configured_buffer_size_is_capped_at_hard_max(self):
        self.assertEqual(self._handler(10 ** 9)._remote_clipboard_max, 10)

    def test_invalid_buffer_size_falls_back_to_hard_max(self):
        for bad in (None, 0, -1, True, '1048576', 1.5):
            self.assertEqual(self._handler(bad)._remote_clipboard_max, 10, bad)


class TestRemoteClipboardLimitUnits(unittest.TestCase):
    """Real constants: clipboardBufferSize (bytes, as stored by Vault/Commander) vs the hard bounds."""

    def test_vault_sizes_pass_through_unchanged(self):
        from keepercommander.commands.pam_import.base import CLIPBOARD_BUFFER_SIZES
        for size in CLIPBOARD_BUFFER_SIZES.values():
            self.assertEqual(python_handler._remote_clipboard_limit(size), size)

    def test_bounds_are_256kb_and_50mb_in_bytes(self):
        self.assertEqual(python_handler.MIN_REMOTE_CLIPBOARD_BYTES, 262144)
        self.assertEqual(python_handler.MAX_REMOTE_CLIPBOARD_BYTES, 52428800)

    def test_out_of_range_is_clamped(self):
        self.assertEqual(python_handler._remote_clipboard_limit(1000), 262144)
        self.assertEqual(python_handler._remote_clipboard_limit(10 ** 12), 52428800)


if __name__ == '__main__':
    unittest.main()

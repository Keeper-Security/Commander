"""execute_rest() sends every API call through one requests.Session per thread,
so calls reuse the open HTTPS connection instead of opening a new one each time."""

import os
import sys
import threading
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from keepercommander import rest_api
from keepercommander.params import RestApiContext
from keepercommander.proto import APIRequest_pb2 as proto


def make_context():
    ctx = RestApiContext(server='https://keepersecurity.com', locale='en_US')
    ctx.transmission_key = os.urandom(32)
    ctx.server_key_id = 7
    ctx.disable_qrc()
    return ctx


def ok_response():
    resp = MagicMock()
    resp.status_code = 200
    resp.headers = {'Content-Type': 'application/octet-stream'}
    resp.content = b''
    return resp


class TestHttpSession(unittest.TestCase):

    def test_same_thread_gets_the_same_session(self):
        self.assertIs(rest_api._http_session(), rest_api._http_session())

    def test_each_thread_gets_its_own_session(self):
        main = rest_api._http_session()
        other = []
        t = threading.Thread(target=lambda: other.append(rest_api._http_session()))
        t.start()
        t.join()
        self.assertIsNot(main, other[0])

    def test_execute_rest_calls_reuse_one_session(self):
        sessions = []

        def post(session, url, **kwargs):
            sessions.append(session)
            return ok_response()

        with patch.object(rest_api.requests.Session, 'post', autospec=True, side_effect=post):
            ctx = make_context()
            rest_api.execute_rest(ctx, 'vault/sync_down', proto.ApiRequestPayload())
            rest_api.execute_rest(ctx, 'vault/get_records_details', proto.ApiRequestPayload())

        self.assertEqual(len(sessions), 2)
        self.assertIs(sessions[0], sessions[1])

    def test_per_call_settings_are_still_passed(self):
        with patch.object(rest_api.requests.Session, 'post', return_value=ok_response()) as post:
            ctx = make_context()
            ctx.proxies = {'https': 'http://proxy.example:3128'}
            rest_api.execute_rest(ctx, 'vault/sync_down', proto.ApiRequestPayload(), timeout=(5, 10))

        kwargs = post.call_args.kwargs
        self.assertEqual(kwargs['proxies'], {'https': 'http://proxy.example:3128'})
        self.assertEqual(kwargs['verify'], ctx.certificate_check)
        self.assertEqual(kwargs['timeout'], (5, 10))


if __name__ == '__main__':
    unittest.main()

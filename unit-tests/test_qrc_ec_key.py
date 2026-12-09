"""The EC key sent with QRC encryption matches the one the server pairs with the ML-KEM key,
so the first request is not rejected with a "key" error and resent."""

import os
import sys
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from keepercommander import rest_api
from keepercommander.params import RestApiContext
from keepercommander.proto import APIRequest_pb2 as proto

QRC_SUPPORTED = sys.version_info >= (3, 11) and 136 in rest_api.SERVER_PUBLIC_KEYS


def ok_response():
    resp = MagicMock()
    resp.status_code = 200
    resp.headers = {'Content-Type': 'application/octet-stream'}
    resp.content = b''
    return resp


@unittest.skipUnless(QRC_SUPPORTED, 'QRC needs Python 3.11+ and the ML-KEM key 136')
class TestQrcEcKey(unittest.TestCase):

    def test_production_starts_with_the_ec_key_paired_with_ml_kem_136(self):
        context = RestApiContext(server='https://keepersecurity.com/api/v2/')

        self.assertEqual(context.qrc_key_id, 136)
        self.assertEqual(context.server_key_id, 10)

    def test_ec_key_set_by_the_server_is_kept(self):
        context = RestApiContext(server='https://keepersecurity.com/api/v2/')
        context.server_key_id = 12

        self.assertEqual(context.qrc_key_id, 136)
        self.assertEqual(context.server_key_id, 12)

    def test_other_servers_keep_the_default_ec_key(self):
        context = RestApiContext(server='https://qa.keepersecurity.com/api/v2/')

        self.assertEqual(context.qrc_key_id, 107)
        self.assertEqual(context.server_key_id, 7)

    def test_first_request_uses_ec_key_10_and_is_sent_once(self):
        context = RestApiContext(server='https://keepersecurity.com/api/v2/')
        context.transmission_key = os.urandom(32)

        with patch.object(rest_api.requests.Session, 'post', return_value=ok_response()) as post:
            rest_api.execute_rest(context, 'authentication/start_login', proto.ApiRequestPayload())

        self.assertEqual(post.call_count, 1)
        sent = proto.ApiRequest()
        sent.ParseFromString(post.call_args.kwargs['data'])
        self.assertEqual(sent.publicKeyId, 136)
        self.assertEqual(sent.qrcMessageKey.ecKeyId, 10)


if __name__ == '__main__':
    unittest.main()

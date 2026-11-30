from __future__ import annotations
import logging
from ..__version__ import __version__
from ..exceptions import DAGException, DAGConnectionException
from ..types import SyncQuery, DataPayload
from ..utils import value_to_boolean, kotlin_bytes
from ..crypto import encrypt_aes, decrypt_aes
import csv
import os
import time
import sys
import json
from enum import Enum
from pydantic import BaseModel
from typing import Optional, Union, Any, Dict, Tuple, List, TYPE_CHECKING
if TYPE_CHECKING:  # pragma: no cover
    Logger = Union[logging.RootLogger, logging.Logger]
    from ..types import JitSettings, ConnectionSettingsBase, AiSettings, Meta

# What is this?
# If used with Commander, router_abbr_pb2 will interfere with router_pb2.
#   `TypeError: Couldn't build proto file into descriptor pool: duplicate symbol 'Router.RouterResponseCode'`
# Try to import the Commander first, then fallback to router_abbr_pb2.
try:
    # noinspection PyUnresolvedReferences
    from ...proto import GraphSync_pb2 as gs_pb2   # type: ignore[import]
    from ...proto import router_pb2 as router_pb2  # type: ignore[import]
except (Exception,):
    from ..proto import GraphSync_pb2 as gs_pb2
    from ..proto import router_abbr_pb2 as router_pb2


class ConnectionBase:

    ADD_DATA = "/add_data"
    SYNC = "/sync"
    MULTI_SYNC = "/multi_sync"
    GET_LEAFS = "/get_leafs"

    TIMEOUT = 30

    def __init__(self,
                 is_device: bool,
                 logger: Optional[Logger] = None,
                 log_transactions: Optional[bool] = None,
                 log_transactions_dir: Optional[str] = None,
                 use_read_protobuf: bool = False,
                 use_write_protobuf: bool = False):

        # device is a gateway device if is_device is False then we use user authentication flow
        self.is_device = is_device

        if logger is None:
            logger = logging.getLogger()
        self.logger = logger

        # Debug tool; log transaction to the file
        if log_transactions is not None:
            self.log_transactions = value_to_boolean(log_transactions)
        else:
            self.log_transactions: bool = value_to_boolean(os.environ.get("GS_LOG_TRANS", False))

        self.log_transactions_dir = os.environ.get("GS_LOG_TRANS_DIR", log_transactions_dir)
        if self.log_transactions_dir is None:
            self.log_transactions_dir = "."

        if self.log_transactions:
            self.logger.info("keeper-dag transaction logging is ENABLED; "
                             f"write directory at {self.log_transactions_dir}")

        self.use_read_protobuf = use_read_protobuf
        self.use_write_protobuf = use_write_protobuf

        # This should stay none for KSM
        self.transmission_key = None

    def close(self):
        if hasattr(self, "logger"):
            self.logger = None
            del self.logger

    def __del__(self):
        self.close()

    def log_transaction_path(self, file: str):
        return os.path.join(self.log_transactions_dir, f"graph_{file}.csv")

    @staticmethod
    def get_record_uid(record: object) -> str:
        pass

    @staticmethod
    def get_key_bytes(record: object) -> bytes:
        pass

    @staticmethod
    def get_encrypted_payload_data(encrypted_payload_data: bytes) -> bytes:
        try:
            router_response = router_pb2.RouterResponse()
            router_response.ParseFromString(encrypted_payload_data)
            return router_response.encryptedPayload
        except Exception as err:
            raise Exception(f"Could not parse router response: {err}")

    @staticmethod
    def get_router_host(server_hostname: str):
        # Defensive: accept URL-formatted inputs (e.g. "https://keepersecurity.com")
        # and extract the bare hostname before the GovCloud subdomain check.
        if server_hostname and '://' in server_hostname:
            server_hostname = server_hostname.split('://', 1)[1].split('/', 1)[0]

        from ...constants import get_router_override
        override = get_router_override()
        if override:
            return override[1]

        # Only PROD GovCloud strips the subdomain (workaround for prod infrastructure).
        # DEV/QA GOV (govcloud.dev.keepersecurity.us, govcloud.qa.keepersecurity.us) keep govcloud.
        if server_hostname == 'govcloud.keepersecurity.us':
            configured_host = 'connect.keepersecurity.us'
        else:
            configured_host = f'connect.{server_hostname}'

        return os.environ.get("ROUTER_HOST", configured_host)

    def rest_call_to_router(self,
                            http_method: str,
                            endpoint: str,
                            agent: str,
                            payload: Optional[Union[str, bytes]] = None,
                            retry: int = 5,
                            retry_wait: float = 10,
                            throttle_inc_factor: float = 1.5,
                            timeout: Optional[int] = None,
                            headers: Optional[Dict] = None) -> Optional[bytes]:
        return b""

    def _endpoint(self, action: str, endpoint: Optional[str] = None) -> str:

        """
        Build the endpoint on the remote site.

        This method will attempt to fix slashes.

        :param action:
        :param endpoint:
        :return:
        """

        # Make sure endpoint is /path/to/endpoint; starting / and no ending /
        if endpoint is not None and endpoint != "":
            if isinstance(endpoint, Enum):
                endpoint = endpoint.value

            while endpoint.startswith("/"):
                endpoint = endpoint[1:]
            while endpoint.endswith("/"):
                endpoint = endpoint[:-1]
            endpoint = "/" + endpoint
        else:
            endpoint = ""

        while action.startswith("/"):
            action = action[1:]
        while action.endswith("/"):
            action = action[:-1]
        action = "/" + action

        base = "/api/device"
        if not self.is_device:
            base = "/api/user"

        return base + endpoint + action

    def write_transaction_log(self,
                              agent: str,
                              endpoint: str,
                              graph_id: Optional[int] = None,
                              request: Optional[Any] = None,
                              response: Optional[Any] = None,
                              error: Optional[str] = None):
        # If log transaction is True, we want to append to the log file.

        if self.log_transactions is True:

            file_name = graph_id
            if file_name is None:
                file_name = endpoint.replace("/", "_")

            timestamp = time.time()

            if isinstance(request, BaseModel):
                request = request.model_dump_json()
            elif hasattr(request, "SerializeToString"):
                request = request.SerializeToString()

            if isinstance(response, BaseModel):
                response = request.model_dump_json()
            elif hasattr(response, "SerializeToString"):
                response = request.SerializeToString()

            self.logger.info(f"TRANSACTION TIMESTAMP: {timestamp}")
            filename = self.log_transaction_path(str(file_name))
            self.logger.debug(f"write to {filename}")
            with open(filename, mode='a', newline='') as file:
                self.logger.debug("write add_data to transaction log")
                writer = csv.writer(file)
                writer.writerow([
                    timestamp,
                    sys.argv[0],
                    endpoint,
                    agent,
                    request,
                    response,
                    error
                ])
                file.close()

    def payload_and_headers(self, payload: Any) -> Tuple[Union[str, bytes], Dict]:

        headers = {}
        if isinstance(payload, BaseModel):
            self.logger.debug("payload is pydantic")
            payload = payload.model_dump_json()
        elif hasattr(payload, "SerializeToString"):
            self.logger.debug("payload is protobuf")
            headers = {'Content-Type': 'application/octet-stream'}
            payload = encrypt_aes(payload.SerializeToString(), self.transmission_key)
        elif isinstance(payload, dict):
            payload = json.dumps(payload)
        else:
            raise Exception("Cannot determine if the model is pydantic or protobuf.")

        return payload, headers

    def sync(self,
             sync_query: Union[SyncQuery, gs_pb2.GraphSyncQuery],
             graph_id: Optional[int] = None,
             endpoint: Optional[str] = None,
             agent: Optional[str] = None) -> Optional[bytes]:

        if agent is None:
            agent = f"keeper-dag/{__version__}"

        endpoint = self._endpoint(ConnectionBase.SYNC, endpoint)
        self.logger.debug(f"endpoint {endpoint}")

        try:
            sync_query, headers = self.payload_and_headers(sync_query)
            payload = self.rest_call_to_router(http_method="POST",
                                               endpoint=endpoint,
                                               agent=agent,
                                               headers=headers,
                                               payload=sync_query)

            if payload is not None and self.use_read_protobuf:
                try:
                    self.logger.debug(f"decrypt payload with transmission key {kotlin_bytes(self.transmission_key)}")
                    payload = self.get_encrypted_payload_data(payload)
                    payload = decrypt_aes(payload, self.transmission_key)
                except Exception as err:
                    self.logger.error(f"Could not decrypt protobuf graph sync response: {err}")

            self.write_transaction_log(
                graph_id=graph_id,
                request=sync_query,
                response=payload,
                agent=agent,
                endpoint=endpoint,
                error=None
            )

            return payload

        except DAGConnectionException as err:

            self.write_transaction_log(
                graph_id=graph_id,
                request=sync_query,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise err
        except Exception as err:
            self.write_transaction_log(
                graph_id=graph_id,
                request=sync_query,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise DAGException(f"Could not load the DAG structure: {err}")

    def debug_dump(self) -> str:
        return "Connection does not allow debug dump."

    def add_data(self,
                 payload: Union[DataPayload, gs_pb2.GraphSyncAddDataRequest],
                 graph_id: Optional[int] = None,
                 endpoint: Optional[str] = None,
                 use_protobuf: bool = False,
                 agent: Optional[str] = None):

        if agent is None:
            agent = f"keeper-dag/{__version__}"

        endpoint = self._endpoint(ConnectionBase.ADD_DATA, endpoint)
        self.logger.debug(f"endpoint {endpoint}")

        try:
            payload, headers = self.payload_and_headers(payload)
            self.rest_call_to_router(http_method="POST",
                                     endpoint=endpoint,
                                     payload=payload,
                                     headers=headers,
                                     agent=agent)

            self.write_transaction_log(
                graph_id=graph_id,
                request=payload,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=None
            )
        except DAGConnectionException as err:
            self.write_transaction_log(
                graph_id=graph_id,
                request=payload,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise err
        except Exception as err:
            self.write_transaction_log(
                graph_id=graph_id,
                request=payload,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise DAGException(f"Could not create a new DAG structure: {err}")

    def multi_sync(self,
                   multi_query: Union[BaseModel, gs_pb2.GraphSyncMultiQuery],
                   graph_id: Optional[int] = None,
                   endpoint: Optional[str] = None,
                   agent: Optional[str] = None) -> bytes:
        """POST a GraphSyncMultiQuery to <endpoint>/multi_sync.

        Used by per-graph reads: after `get_leafs` discovers the stream refs
        rooted at the graph's origin, `multi_sync` fetches sync data for all
        those streams in one round-trip. Mirrors `sync()` in transport shape
        (encrypt/headers, decrypt-on-read, transaction log, error handling).
        """
        if agent is None:
            agent = f"keeper-dag/{__version__}"

        endpoint = self._endpoint(ConnectionBase.MULTI_SYNC, endpoint)
        self.logger.debug(f"endpoint {endpoint}")

        try:
            multi_query, headers = self.payload_and_headers(multi_query)
            payload = self.rest_call_to_router(http_method="POST",
                                               endpoint=endpoint,
                                               agent=agent,
                                               headers=headers,
                                               payload=multi_query)

            if self.use_read_protobuf:
                try:
                    self.logger.debug(f"decrypt payload with transmission key {kotlin_bytes(self.transmission_key)}")
                    payload = self.get_encrypted_payload_data(payload)
                    payload = decrypt_aes(payload, self.transmission_key)
                except Exception as err:
                    self.logger.error(f"Could not decrypt protobuf graph multi-sync response: {type(err)}, {err}")

            self.write_transaction_log(
                graph_id=graph_id,
                request=multi_query,
                response=payload,
                agent=agent,
                endpoint=endpoint,
                error=None
            )

            return payload

        except DAGConnectionException as err:
            self.write_transaction_log(
                graph_id=graph_id,
                request=multi_query,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise err
        except Exception as err:
            self.write_transaction_log(
                graph_id=graph_id,
                request=multi_query,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise DAGException(f"Could not load the DAG structure (multi_sync): {err}")

    def get_leafs(self,
                  leafs_query: Union[BaseModel, gs_pb2.GraphSyncLeafsQuery],
                  graph_id: Optional[int] = None,
                  endpoint: Optional[str] = None,
                  agent: Optional[str] = None) -> bytes:
        """POST a GraphSyncLeafsQuery to <endpoint>/get_leafs.

        Returns the serialized GraphSyncRefsResult — the list of stream refs
        rooted at the queried vertices. Used as the discovery step before a
        `multi_sync` call (per the per-graph read pattern that Web Vault
        already uses).
        """
        if agent is None:
            agent = f"keeper-dag/{__version__}"

        endpoint = self._endpoint(ConnectionBase.GET_LEAFS, endpoint)
        self.logger.debug(f"endpoint {endpoint}")

        try:
            leafs_query, headers = self.payload_and_headers(leafs_query)
            payload = self.rest_call_to_router(http_method="POST",
                                               endpoint=endpoint,
                                               agent=agent,
                                               headers=headers,
                                               payload=leafs_query)

            if self.use_read_protobuf:
                try:
                    self.logger.debug(f"decrypt payload with transmission key {kotlin_bytes(self.transmission_key)}")
                    payload = self.get_encrypted_payload_data(payload)
                    payload = decrypt_aes(payload, self.transmission_key)
                except Exception as err:
                    self.logger.error(f"Could not decrypt protobuf get_leafs response: {type(err)}, {err}")

            self.write_transaction_log(
                graph_id=graph_id,
                request=leafs_query,
                response=payload,
                agent=agent,
                endpoint=endpoint,
                error=None
            )

            return payload

        except DAGConnectionException as err:
            self.write_transaction_log(
                graph_id=graph_id,
                request=leafs_query,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise err
        except Exception as err:
            self.write_transaction_log(
                graph_id=graph_id,
                request=leafs_query,
                response=None,
                agent=agent,
                endpoint=endpoint,
                error=str(err)
            )
            raise DAGException(f"Could not get leafs: {err}")

    def configure_resource(self,
                           record: Any,
                           configuration_record_uid: str,
                           connection_user_uids: List[str] = [],
                           admin_user_record_uid: Optional[str] = None,
                           connection_settings: Optional[ConnectionSettingsBase] = None,
                           jit_settings: Optional[JitSettings] = None,
                           ai_settings: Optional[AiSettings] = None,
                           domain_uid: Optional[str] = None,
                           meta: Optional[Dict] = None,
                           update_services: Optional[Meta] = None,
                           agent: Optional[str] = None):

        raise Exception(f"configure_resource does not exists for {self.__class__.__name__}")

import enterprise_pb2 as _enterprise_pb2
import record_pb2 as _record_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class WebRtcConnectionType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CONNECTION: _ClassVar[WebRtcConnectionType]
    TUNNEL: _ClassVar[WebRtcConnectionType]
    SSH: _ClassVar[WebRtcConnectionType]
    RDP: _ClassVar[WebRtcConnectionType]
    HTTP: _ClassVar[WebRtcConnectionType]
    VNC: _ClassVar[WebRtcConnectionType]
    TELNET: _ClassVar[WebRtcConnectionType]
    MYSQL: _ClassVar[WebRtcConnectionType]
    SQL_SERVER: _ClassVar[WebRtcConnectionType]
    POSTGRESQL: _ClassVar[WebRtcConnectionType]
    KUBERNETES: _ClassVar[WebRtcConnectionType]

class PAMOperationType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ADD: _ClassVar[PAMOperationType]
    UPDATE: _ClassVar[PAMOperationType]
    REPLACE: _ClassVar[PAMOperationType]
    DELETE: _ClassVar[PAMOperationType]

class PAMOperationResultType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    POT_SUCCESS: _ClassVar[PAMOperationResultType]
    POT_UNKNOWN_ERROR: _ClassVar[PAMOperationResultType]
    POT_ALREADY_EXISTS: _ClassVar[PAMOperationResultType]
    POT_DOES_NOT_EXIST: _ClassVar[PAMOperationResultType]

class ControllerMessageType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CMT_GENERAL: _ClassVar[ControllerMessageType]
    CMT_ROTATE: _ClassVar[ControllerMessageType]
    CMT_DISCOVERY: _ClassVar[ControllerMessageType]
    CMT_CONNECT: _ClassVar[ControllerMessageType]
    CMT_ANALYZE_RECORDING: _ClassVar[ControllerMessageType]
    CMT_WORKFLOW_ACCESS_ELEVATION: _ClassVar[ControllerMessageType]
    CMT_USS: _ClassVar[ControllerMessageType]
    CMT_INFO: _ClassVar[ControllerMessageType]
    CMT_AUTOMATION: _ClassVar[ControllerMessageType]

class PAMRecordingType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PRT_SESSION: _ClassVar[PAMRecordingType]
    PRT_TYPESCRIPT: _ClassVar[PAMRecordingType]
    PRT_TIME: _ClassVar[PAMRecordingType]
    PRT_SUMMARY: _ClassVar[PAMRecordingType]

class PAMRecordingRiskLevel(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PRR_UNSPECIFIED: _ClassVar[PAMRecordingRiskLevel]
    PRR_LOW: _ClassVar[PAMRecordingRiskLevel]
    PRR_MEDIUM: _ClassVar[PAMRecordingRiskLevel]
    PRR_HIGH: _ClassVar[PAMRecordingRiskLevel]
    PRR_CRITICAL: _ClassVar[PAMRecordingRiskLevel]

class GitHubScope(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    REPOSITORY: _ClassVar[GitHubScope]
    ORGANIZATION: _ClassVar[GitHubScope]

class GitHubOrganizationVisibility(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ALL: _ClassVar[GitHubOrganizationVisibility]
    PRIVATE: _ClassVar[GitHubOrganizationVisibility]
    SELECTED: _ClassVar[GitHubOrganizationVisibility]

class PAMProfileLinkStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PLS_OK: _ClassVar[PAMProfileLinkStatus]
    PLS_NO_RECORD_ACCESS: _ClassVar[PAMProfileLinkStatus]
    PLS_NO_PROFILE_ACCESS: _ClassVar[PAMProfileLinkStatus]
    PLS_PROFILE_NOT_CONFIGURED: _ClassVar[PAMProfileLinkStatus]
    PLS_RECORD_IS_PROFILE: _ClassVar[PAMProfileLinkStatus]
    PLS_ENFORCEMENT: _ClassVar[PAMProfileLinkStatus]
    PLS_ERROR: _ClassVar[PAMProfileLinkStatus]

class NhiCategory(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    NHI_CATEGORY_UNKNOWN: _ClassVar[NhiCategory]
    PAM_USER: _ClassVar[NhiCategory]
    PAM_RESOURCE: _ClassVar[NhiCategory]
    GATEWAY: _ClassVar[NhiCategory]
    DEVICE: _ClassVar[NhiCategory]
CONNECTION: WebRtcConnectionType
TUNNEL: WebRtcConnectionType
SSH: WebRtcConnectionType
RDP: WebRtcConnectionType
HTTP: WebRtcConnectionType
VNC: WebRtcConnectionType
TELNET: WebRtcConnectionType
MYSQL: WebRtcConnectionType
SQL_SERVER: WebRtcConnectionType
POSTGRESQL: WebRtcConnectionType
KUBERNETES: WebRtcConnectionType
ADD: PAMOperationType
UPDATE: PAMOperationType
REPLACE: PAMOperationType
DELETE: PAMOperationType
POT_SUCCESS: PAMOperationResultType
POT_UNKNOWN_ERROR: PAMOperationResultType
POT_ALREADY_EXISTS: PAMOperationResultType
POT_DOES_NOT_EXIST: PAMOperationResultType
CMT_GENERAL: ControllerMessageType
CMT_ROTATE: ControllerMessageType
CMT_DISCOVERY: ControllerMessageType
CMT_CONNECT: ControllerMessageType
CMT_ANALYZE_RECORDING: ControllerMessageType
CMT_WORKFLOW_ACCESS_ELEVATION: ControllerMessageType
CMT_USS: ControllerMessageType
CMT_INFO: ControllerMessageType
CMT_AUTOMATION: ControllerMessageType
PRT_SESSION: PAMRecordingType
PRT_TYPESCRIPT: PAMRecordingType
PRT_TIME: PAMRecordingType
PRT_SUMMARY: PAMRecordingType
PRR_UNSPECIFIED: PAMRecordingRiskLevel
PRR_LOW: PAMRecordingRiskLevel
PRR_MEDIUM: PAMRecordingRiskLevel
PRR_HIGH: PAMRecordingRiskLevel
PRR_CRITICAL: PAMRecordingRiskLevel
REPOSITORY: GitHubScope
ORGANIZATION: GitHubScope
ALL: GitHubOrganizationVisibility
PRIVATE: GitHubOrganizationVisibility
SELECTED: GitHubOrganizationVisibility
PLS_OK: PAMProfileLinkStatus
PLS_NO_RECORD_ACCESS: PAMProfileLinkStatus
PLS_NO_PROFILE_ACCESS: PAMProfileLinkStatus
PLS_PROFILE_NOT_CONFIGURED: PAMProfileLinkStatus
PLS_RECORD_IS_PROFILE: PAMProfileLinkStatus
PLS_ENFORCEMENT: PAMProfileLinkStatus
PLS_ERROR: PAMProfileLinkStatus
NHI_CATEGORY_UNKNOWN: NhiCategory
PAM_USER: NhiCategory
PAM_RESOURCE: NhiCategory
GATEWAY: NhiCategory
DEVICE: NhiCategory

class PAMRotationSchedule(_message.Message):
    __slots__ = ("recordUid", "configurationUid", "controllerUid", "scheduleData", "noSchedule")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    CONFIGURATIONUID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    SCHEDULEDATA_FIELD_NUMBER: _ClassVar[int]
    NOSCHEDULE_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    configurationUid: bytes
    controllerUid: bytes
    scheduleData: str
    noSchedule: bool
    def __init__(self, recordUid: _Optional[bytes] = ..., configurationUid: _Optional[bytes] = ..., controllerUid: _Optional[bytes] = ..., scheduleData: _Optional[str] = ..., noSchedule: _Optional[bool] = ...) -> None: ...

class PAMRotationSchedulesResponse(_message.Message):
    __slots__ = ("schedules",)
    SCHEDULES_FIELD_NUMBER: _ClassVar[int]
    schedules: _containers.RepeatedCompositeFieldContainer[PAMRotationSchedule]
    def __init__(self, schedules: _Optional[_Iterable[_Union[PAMRotationSchedule, _Mapping]]] = ...) -> None: ...

class PAMOnlineController(_message.Message):
    __slots__ = ("controllerUid", "connectedOn", "ipAddress", "version", "connections")
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    CONNECTEDON_FIELD_NUMBER: _ClassVar[int]
    IPADDRESS_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONS_FIELD_NUMBER: _ClassVar[int]
    controllerUid: bytes
    connectedOn: int
    ipAddress: str
    version: str
    connections: _containers.RepeatedCompositeFieldContainer[PAMWebRtcConnection]
    def __init__(self, controllerUid: _Optional[bytes] = ..., connectedOn: _Optional[int] = ..., ipAddress: _Optional[str] = ..., version: _Optional[str] = ..., connections: _Optional[_Iterable[_Union[PAMWebRtcConnection, _Mapping]]] = ...) -> None: ...

class PAMWebRtcConnection(_message.Message):
    __slots__ = ("connectionUid", "type", "recordUid", "userName", "startedOn", "configurationUid")
    CONNECTIONUID_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    STARTEDON_FIELD_NUMBER: _ClassVar[int]
    CONFIGURATIONUID_FIELD_NUMBER: _ClassVar[int]
    connectionUid: bytes
    type: WebRtcConnectionType
    recordUid: bytes
    userName: str
    startedOn: int
    configurationUid: bytes
    def __init__(self, connectionUid: _Optional[bytes] = ..., type: _Optional[_Union[WebRtcConnectionType, str]] = ..., recordUid: _Optional[bytes] = ..., userName: _Optional[str] = ..., startedOn: _Optional[int] = ..., configurationUid: _Optional[bytes] = ...) -> None: ...

class PAMOnlineControllers(_message.Message):
    __slots__ = ("deprecated", "controllers")
    DEPRECATED_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERS_FIELD_NUMBER: _ClassVar[int]
    deprecated: _containers.RepeatedScalarFieldContainer[bytes]
    controllers: _containers.RepeatedCompositeFieldContainer[PAMOnlineController]
    def __init__(self, deprecated: _Optional[_Iterable[bytes]] = ..., controllers: _Optional[_Iterable[_Union[PAMOnlineController, _Mapping]]] = ...) -> None: ...

class PAMRotateRequest(_message.Message):
    __slots__ = ("requestUid", "recordUid")
    REQUESTUID_FIELD_NUMBER: _ClassVar[int]
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    requestUid: bytes
    recordUid: bytes
    def __init__(self, requestUid: _Optional[bytes] = ..., recordUid: _Optional[bytes] = ...) -> None: ...

class PAMControllersResponse(_message.Message):
    __slots__ = ("controllers",)
    CONTROLLERS_FIELD_NUMBER: _ClassVar[int]
    controllers: _containers.RepeatedCompositeFieldContainer[PAMController]
    def __init__(self, controllers: _Optional[_Iterable[_Union[PAMController, _Mapping]]] = ...) -> None: ...

class PAMRemoveController(_message.Message):
    __slots__ = ("controllerUid", "message")
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    controllerUid: bytes
    message: str
    def __init__(self, controllerUid: _Optional[bytes] = ..., message: _Optional[str] = ...) -> None: ...

class PAMRemoveControllerResponse(_message.Message):
    __slots__ = ("controllers",)
    CONTROLLERS_FIELD_NUMBER: _ClassVar[int]
    controllers: _containers.RepeatedCompositeFieldContainer[PAMRemoveController]
    def __init__(self, controllers: _Optional[_Iterable[_Union[PAMRemoveController, _Mapping]]] = ...) -> None: ...

class PAMModifyRequest(_message.Message):
    __slots__ = ("operations",)
    OPERATIONS_FIELD_NUMBER: _ClassVar[int]
    operations: _containers.RepeatedCompositeFieldContainer[PAMDataOperation]
    def __init__(self, operations: _Optional[_Iterable[_Union[PAMDataOperation, _Mapping]]] = ...) -> None: ...

class PAMDataOperation(_message.Message):
    __slots__ = ("operationType", "configuration", "element")
    OPERATIONTYPE_FIELD_NUMBER: _ClassVar[int]
    CONFIGURATION_FIELD_NUMBER: _ClassVar[int]
    ELEMENT_FIELD_NUMBER: _ClassVar[int]
    operationType: PAMOperationType
    configuration: PAMConfigurationData
    element: PAMElementData
    def __init__(self, operationType: _Optional[_Union[PAMOperationType, str]] = ..., configuration: _Optional[_Union[PAMConfigurationData, _Mapping]] = ..., element: _Optional[_Union[PAMElementData, _Mapping]] = ...) -> None: ...

class PAMConfigurationData(_message.Message):
    __slots__ = ("configurationUid", "nodeId", "controllerUid", "data")
    CONFIGURATIONUID_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    configurationUid: bytes
    nodeId: int
    controllerUid: bytes
    data: bytes
    def __init__(self, configurationUid: _Optional[bytes] = ..., nodeId: _Optional[int] = ..., controllerUid: _Optional[bytes] = ..., data: _Optional[bytes] = ...) -> None: ...

class PAMElementData(_message.Message):
    __slots__ = ("elementUid", "parentUid", "data")
    ELEMENTUID_FIELD_NUMBER: _ClassVar[int]
    PARENTUID_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    elementUid: bytes
    parentUid: bytes
    data: bytes
    def __init__(self, elementUid: _Optional[bytes] = ..., parentUid: _Optional[bytes] = ..., data: _Optional[bytes] = ...) -> None: ...

class PAMElementOperationResult(_message.Message):
    __slots__ = ("elementUid", "result", "message")
    ELEMENTUID_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    elementUid: bytes
    result: PAMOperationResultType
    message: str
    def __init__(self, elementUid: _Optional[bytes] = ..., result: _Optional[_Union[PAMOperationResultType, str]] = ..., message: _Optional[str] = ...) -> None: ...

class PAMModifyResult(_message.Message):
    __slots__ = ("results",)
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    results: _containers.RepeatedCompositeFieldContainer[PAMElementOperationResult]
    def __init__(self, results: _Optional[_Iterable[_Union[PAMElementOperationResult, _Mapping]]] = ...) -> None: ...

class PAMElement(_message.Message):
    __slots__ = ("elementUid", "data", "created", "lastModified", "children")
    ELEMENTUID_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    LASTMODIFIED_FIELD_NUMBER: _ClassVar[int]
    CHILDREN_FIELD_NUMBER: _ClassVar[int]
    elementUid: bytes
    data: bytes
    created: int
    lastModified: int
    children: _containers.RepeatedCompositeFieldContainer[PAMElement]
    def __init__(self, elementUid: _Optional[bytes] = ..., data: _Optional[bytes] = ..., created: _Optional[int] = ..., lastModified: _Optional[int] = ..., children: _Optional[_Iterable[_Union[PAMElement, _Mapping]]] = ...) -> None: ...

class PAMGenericUidRequest(_message.Message):
    __slots__ = ("uid",)
    UID_FIELD_NUMBER: _ClassVar[int]
    uid: bytes
    def __init__(self, uid: _Optional[bytes] = ...) -> None: ...

class PAMGenericUidsRequest(_message.Message):
    __slots__ = ("uids",)
    UIDS_FIELD_NUMBER: _ClassVar[int]
    uids: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, uids: _Optional[_Iterable[bytes]] = ...) -> None: ...

class PAMConfiguration(_message.Message):
    __slots__ = ("configurationUid", "nodeId", "controllerUid", "data", "created", "lastModified", "children")
    CONFIGURATIONUID_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    LASTMODIFIED_FIELD_NUMBER: _ClassVar[int]
    CHILDREN_FIELD_NUMBER: _ClassVar[int]
    configurationUid: bytes
    nodeId: int
    controllerUid: bytes
    data: bytes
    created: int
    lastModified: int
    children: _containers.RepeatedCompositeFieldContainer[PAMElement]
    def __init__(self, configurationUid: _Optional[bytes] = ..., nodeId: _Optional[int] = ..., controllerUid: _Optional[bytes] = ..., data: _Optional[bytes] = ..., created: _Optional[int] = ..., lastModified: _Optional[int] = ..., children: _Optional[_Iterable[_Union[PAMElement, _Mapping]]] = ...) -> None: ...

class PAMConfigurations(_message.Message):
    __slots__ = ("configurations",)
    CONFIGURATIONS_FIELD_NUMBER: _ClassVar[int]
    configurations: _containers.RepeatedCompositeFieldContainer[PAMConfiguration]
    def __init__(self, configurations: _Optional[_Iterable[_Union[PAMConfiguration, _Mapping]]] = ...) -> None: ...

class PAMController(_message.Message):
    __slots__ = ("controllerUid", "controllerName", "deviceToken", "deviceName", "nodeId", "created", "lastModified", "applicationUid", "appClientType", "isInitialized", "maxInstanceCount", "lastSeen")
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERNAME_FIELD_NUMBER: _ClassVar[int]
    DEVICETOKEN_FIELD_NUMBER: _ClassVar[int]
    DEVICENAME_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    LASTMODIFIED_FIELD_NUMBER: _ClassVar[int]
    APPLICATIONUID_FIELD_NUMBER: _ClassVar[int]
    APPCLIENTTYPE_FIELD_NUMBER: _ClassVar[int]
    ISINITIALIZED_FIELD_NUMBER: _ClassVar[int]
    MAXINSTANCECOUNT_FIELD_NUMBER: _ClassVar[int]
    LASTSEEN_FIELD_NUMBER: _ClassVar[int]
    controllerUid: bytes
    controllerName: str
    deviceToken: str
    deviceName: str
    nodeId: int
    created: int
    lastModified: int
    applicationUid: bytes
    appClientType: _enterprise_pb2.AppClientType
    isInitialized: bool
    maxInstanceCount: int
    lastSeen: int
    def __init__(self, controllerUid: _Optional[bytes] = ..., controllerName: _Optional[str] = ..., deviceToken: _Optional[str] = ..., deviceName: _Optional[str] = ..., nodeId: _Optional[int] = ..., created: _Optional[int] = ..., lastModified: _Optional[int] = ..., applicationUid: _Optional[bytes] = ..., appClientType: _Optional[_Union[_enterprise_pb2.AppClientType, str]] = ..., isInitialized: _Optional[bool] = ..., maxInstanceCount: _Optional[int] = ..., lastSeen: _Optional[int] = ...) -> None: ...

class PAMSetMaxInstanceCountRequest(_message.Message):
    __slots__ = ("controllerUid", "maxInstanceCount")
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    MAXINSTANCECOUNT_FIELD_NUMBER: _ClassVar[int]
    controllerUid: bytes
    maxInstanceCount: int
    def __init__(self, controllerUid: _Optional[bytes] = ..., maxInstanceCount: _Optional[int] = ...) -> None: ...

class ControllerResponse(_message.Message):
    __slots__ = ("payload",)
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    payload: str
    def __init__(self, payload: _Optional[str] = ...) -> None: ...

class PAMConfigurationController(_message.Message):
    __slots__ = ("configurationUid", "controllerUid")
    CONFIGURATIONUID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    configurationUid: bytes
    controllerUid: bytes
    def __init__(self, configurationUid: _Optional[bytes] = ..., controllerUid: _Optional[bytes] = ...) -> None: ...

class PAMConfigurationControllerInfo(_message.Message):
    __slots__ = ("configurationUid", "controller")
    CONFIGURATIONUID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLER_FIELD_NUMBER: _ClassVar[int]
    configurationUid: bytes
    controller: PAMController
    def __init__(self, configurationUid: _Optional[bytes] = ..., controller: _Optional[_Union[PAMController, _Mapping]] = ...) -> None: ...

class PAMConfigurationControllersResponse(_message.Message):
    __slots__ = ("configurationControllers",)
    CONFIGURATIONCONTROLLERS_FIELD_NUMBER: _ClassVar[int]
    configurationControllers: _containers.RepeatedCompositeFieldContainer[PAMConfigurationControllerInfo]
    def __init__(self, configurationControllers: _Optional[_Iterable[_Union[PAMConfigurationControllerInfo, _Mapping]]] = ...) -> None: ...

class ConfigurationAddRequest(_message.Message):
    __slots__ = ("configurationUid", "recordKey", "data", "recordLinks", "audit")
    CONFIGURATIONUID_FIELD_NUMBER: _ClassVar[int]
    RECORDKEY_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    RECORDLINKS_FIELD_NUMBER: _ClassVar[int]
    AUDIT_FIELD_NUMBER: _ClassVar[int]
    configurationUid: bytes
    recordKey: bytes
    data: bytes
    recordLinks: _containers.RepeatedCompositeFieldContainer[_record_pb2.RecordLink]
    audit: _record_pb2.RecordAudit
    def __init__(self, configurationUid: _Optional[bytes] = ..., recordKey: _Optional[bytes] = ..., data: _Optional[bytes] = ..., recordLinks: _Optional[_Iterable[_Union[_record_pb2.RecordLink, _Mapping]]] = ..., audit: _Optional[_Union[_record_pb2.RecordAudit, _Mapping]] = ...) -> None: ...

class RelayAccessCreds(_message.Message):
    __slots__ = ("username", "password", "serverTime")
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    PASSWORD_FIELD_NUMBER: _ClassVar[int]
    SERVERTIME_FIELD_NUMBER: _ClassVar[int]
    username: str
    password: str
    serverTime: int
    def __init__(self, username: _Optional[str] = ..., password: _Optional[str] = ..., serverTime: _Optional[int] = ...) -> None: ...

class KturnAccessCreds(_message.Message):
    __slots__ = ("url", "token", "cert_fingerprint", "expires_at")
    URL_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    CERT_FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    url: str
    token: bytes
    cert_fingerprint: str
    expires_at: int
    def __init__(self, url: _Optional[str] = ..., token: _Optional[bytes] = ..., cert_fingerprint: _Optional[str] = ..., expires_at: _Optional[int] = ...) -> None: ...

class PAMRecordingsRequest(_message.Message):
    __slots__ = ("recordUid", "maxCount", "rangeStart", "rangeEnd", "types", "risks", "protocols", "closeReasons")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    MAXCOUNT_FIELD_NUMBER: _ClassVar[int]
    RANGESTART_FIELD_NUMBER: _ClassVar[int]
    RANGEEND_FIELD_NUMBER: _ClassVar[int]
    TYPES_FIELD_NUMBER: _ClassVar[int]
    RISKS_FIELD_NUMBER: _ClassVar[int]
    PROTOCOLS_FIELD_NUMBER: _ClassVar[int]
    CLOSEREASONS_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    maxCount: int
    rangeStart: int
    rangeEnd: int
    types: _containers.RepeatedScalarFieldContainer[PAMRecordingType]
    risks: _containers.RepeatedScalarFieldContainer[PAMRecordingRiskLevel]
    protocols: _containers.RepeatedScalarFieldContainer[str]
    closeReasons: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, recordUid: _Optional[bytes] = ..., maxCount: _Optional[int] = ..., rangeStart: _Optional[int] = ..., rangeEnd: _Optional[int] = ..., types: _Optional[_Iterable[_Union[PAMRecordingType, str]]] = ..., risks: _Optional[_Iterable[_Union[PAMRecordingRiskLevel, str]]] = ..., protocols: _Optional[_Iterable[str]] = ..., closeReasons: _Optional[_Iterable[int]] = ...) -> None: ...

class PAMRecordingsForUsersRequest(_message.Message):
    __slots__ = ("usernames", "maxCount", "rangeStart", "rangeEnd", "types", "risks", "protocols", "closeReasons")
    USERNAMES_FIELD_NUMBER: _ClassVar[int]
    MAXCOUNT_FIELD_NUMBER: _ClassVar[int]
    RANGESTART_FIELD_NUMBER: _ClassVar[int]
    RANGEEND_FIELD_NUMBER: _ClassVar[int]
    TYPES_FIELD_NUMBER: _ClassVar[int]
    RISKS_FIELD_NUMBER: _ClassVar[int]
    PROTOCOLS_FIELD_NUMBER: _ClassVar[int]
    CLOSEREASONS_FIELD_NUMBER: _ClassVar[int]
    usernames: _containers.RepeatedScalarFieldContainer[str]
    maxCount: int
    rangeStart: int
    rangeEnd: int
    types: _containers.RepeatedScalarFieldContainer[PAMRecordingType]
    risks: _containers.RepeatedScalarFieldContainer[PAMRecordingRiskLevel]
    protocols: _containers.RepeatedScalarFieldContainer[str]
    closeReasons: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, usernames: _Optional[_Iterable[str]] = ..., maxCount: _Optional[int] = ..., rangeStart: _Optional[int] = ..., rangeEnd: _Optional[int] = ..., types: _Optional[_Iterable[_Union[PAMRecordingType, str]]] = ..., risks: _Optional[_Iterable[_Union[PAMRecordingRiskLevel, str]]] = ..., protocols: _Optional[_Iterable[str]] = ..., closeReasons: _Optional[_Iterable[int]] = ...) -> None: ...

class PAMRecording(_message.Message):
    __slots__ = ("connectionUid", "recordingType", "recordUid", "userName", "startedOn", "length", "fileSize", "createdOn", "protocol", "closeReason", "recordingDuration", "aiOverallRiskLevel", "aiOverallSummary")
    CONNECTIONUID_FIELD_NUMBER: _ClassVar[int]
    RECORDINGTYPE_FIELD_NUMBER: _ClassVar[int]
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    STARTEDON_FIELD_NUMBER: _ClassVar[int]
    LENGTH_FIELD_NUMBER: _ClassVar[int]
    FILESIZE_FIELD_NUMBER: _ClassVar[int]
    CREATEDON_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    CLOSEREASON_FIELD_NUMBER: _ClassVar[int]
    RECORDINGDURATION_FIELD_NUMBER: _ClassVar[int]
    AIOVERALLRISKLEVEL_FIELD_NUMBER: _ClassVar[int]
    AIOVERALLSUMMARY_FIELD_NUMBER: _ClassVar[int]
    connectionUid: bytes
    recordingType: PAMRecordingType
    recordUid: bytes
    userName: str
    startedOn: int
    length: int
    fileSize: int
    createdOn: int
    protocol: str
    closeReason: int
    recordingDuration: int
    aiOverallRiskLevel: PAMRecordingRiskLevel
    aiOverallSummary: bytes
    def __init__(self, connectionUid: _Optional[bytes] = ..., recordingType: _Optional[_Union[PAMRecordingType, str]] = ..., recordUid: _Optional[bytes] = ..., userName: _Optional[str] = ..., startedOn: _Optional[int] = ..., length: _Optional[int] = ..., fileSize: _Optional[int] = ..., createdOn: _Optional[int] = ..., protocol: _Optional[str] = ..., closeReason: _Optional[int] = ..., recordingDuration: _Optional[int] = ..., aiOverallRiskLevel: _Optional[_Union[PAMRecordingRiskLevel, str]] = ..., aiOverallSummary: _Optional[bytes] = ...) -> None: ...

class PAMRecordingsResponse(_message.Message):
    __slots__ = ("recordings", "hasMore")
    RECORDINGS_FIELD_NUMBER: _ClassVar[int]
    HASMORE_FIELD_NUMBER: _ClassVar[int]
    recordings: _containers.RepeatedCompositeFieldContainer[PAMRecording]
    hasMore: bool
    def __init__(self, recordings: _Optional[_Iterable[_Union[PAMRecording, _Mapping]]] = ..., hasMore: _Optional[bool] = ...) -> None: ...

class PAMData(_message.Message):
    __slots__ = ("vertex", "content")
    VERTEX_FIELD_NUMBER: _ClassVar[int]
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    vertex: bytes
    content: bytes
    def __init__(self, vertex: _Optional[bytes] = ..., content: _Optional[bytes] = ...) -> None: ...

class UidList(_message.Message):
    __slots__ = ("uids",)
    UIDS_FIELD_NUMBER: _ClassVar[int]
    uids: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, uids: _Optional[_Iterable[bytes]] = ...) -> None: ...

class PAMServiceNames(_message.Message):
    __slots__ = ("resourceUid", "names")
    RESOURCEUID_FIELD_NUMBER: _ClassVar[int]
    NAMES_FIELD_NUMBER: _ClassVar[int]
    resourceUid: bytes
    names: bytes
    def __init__(self, resourceUid: _Optional[bytes] = ..., names: _Optional[bytes] = ...) -> None: ...

class PAMResourceConfig(_message.Message):
    __slots__ = ("recordUid", "networkUid", "adminUid", "meta", "connectionSettings", "connectUsers", "domainUid", "jitSettings", "keeperAiSettings", "updateServices", "sftpUser", "administrativeSettings", "portForwardSettings", "pamProfile")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    ADMINUID_FIELD_NUMBER: _ClassVar[int]
    META_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONSETTINGS_FIELD_NUMBER: _ClassVar[int]
    CONNECTUSERS_FIELD_NUMBER: _ClassVar[int]
    DOMAINUID_FIELD_NUMBER: _ClassVar[int]
    JITSETTINGS_FIELD_NUMBER: _ClassVar[int]
    KEEPERAISETTINGS_FIELD_NUMBER: _ClassVar[int]
    UPDATESERVICES_FIELD_NUMBER: _ClassVar[int]
    SFTPUSER_FIELD_NUMBER: _ClassVar[int]
    ADMINISTRATIVESETTINGS_FIELD_NUMBER: _ClassVar[int]
    PORTFORWARDSETTINGS_FIELD_NUMBER: _ClassVar[int]
    PAMPROFILE_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    networkUid: bytes
    adminUid: bytes
    meta: bytes
    connectionSettings: bytes
    connectUsers: UidList
    domainUid: bytes
    jitSettings: bytes
    keeperAiSettings: bytes
    updateServices: bool
    sftpUser: UidList
    administrativeSettings: bytes
    portForwardSettings: bytes
    pamProfile: bool
    def __init__(self, recordUid: _Optional[bytes] = ..., networkUid: _Optional[bytes] = ..., adminUid: _Optional[bytes] = ..., meta: _Optional[bytes] = ..., connectionSettings: _Optional[bytes] = ..., connectUsers: _Optional[_Union[UidList, _Mapping]] = ..., domainUid: _Optional[bytes] = ..., jitSettings: _Optional[bytes] = ..., keeperAiSettings: _Optional[bytes] = ..., updateServices: _Optional[bool] = ..., sftpUser: _Optional[_Union[UidList, _Mapping]] = ..., administrativeSettings: _Optional[bytes] = ..., portForwardSettings: _Optional[bytes] = ..., pamProfile: _Optional[bool] = ...) -> None: ...

class PAMUniversalSyncFolder(_message.Message):
    __slots__ = ("uid",)
    UID_FIELD_NUMBER: _ClassVar[int]
    uid: bytes
    def __init__(self, uid: _Optional[bytes] = ...) -> None: ...

class GitHubRepository(_message.Message):
    __slots__ = ("name",)
    NAME_FIELD_NUMBER: _ClassVar[int]
    name: bytes
    def __init__(self, name: _Optional[bytes] = ...) -> None: ...

class GitHubConfig(_message.Message):
    __slots__ = ("scope", "owner", "organizationVisibility", "repos")
    SCOPE_FIELD_NUMBER: _ClassVar[int]
    OWNER_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATIONVISIBILITY_FIELD_NUMBER: _ClassVar[int]
    REPOS_FIELD_NUMBER: _ClassVar[int]
    scope: GitHubScope
    owner: bytes
    organizationVisibility: GitHubOrganizationVisibility
    repos: _containers.RepeatedCompositeFieldContainer[GitHubRepository]
    def __init__(self, scope: _Optional[_Union[GitHubScope, str]] = ..., owner: _Optional[bytes] = ..., organizationVisibility: _Optional[_Union[GitHubOrganizationVisibility, str]] = ..., repos: _Optional[_Iterable[_Union[GitHubRepository, _Mapping]]] = ...) -> None: ...

class PAMUniversalSyncConfig(_message.Message):
    __slots__ = ("networkUid", "enabled", "dryRunEnabled", "folders", "syncIdentity", "vaultName", "github", "objectStorageBucket")
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    DRYRUNENABLED_FIELD_NUMBER: _ClassVar[int]
    FOLDERS_FIELD_NUMBER: _ClassVar[int]
    SYNCIDENTITY_FIELD_NUMBER: _ClassVar[int]
    VAULTNAME_FIELD_NUMBER: _ClassVar[int]
    GITHUB_FIELD_NUMBER: _ClassVar[int]
    OBJECTSTORAGEBUCKET_FIELD_NUMBER: _ClassVar[int]
    networkUid: bytes
    enabled: bool
    dryRunEnabled: bool
    folders: _containers.RepeatedCompositeFieldContainer[PAMUniversalSyncFolder]
    syncIdentity: bytes
    vaultName: bytes
    github: GitHubConfig
    objectStorageBucket: bytes
    def __init__(self, networkUid: _Optional[bytes] = ..., enabled: _Optional[bool] = ..., dryRunEnabled: _Optional[bool] = ..., folders: _Optional[_Iterable[_Union[PAMUniversalSyncFolder, _Mapping]]] = ..., syncIdentity: _Optional[bytes] = ..., vaultName: _Optional[bytes] = ..., github: _Optional[_Union[GitHubConfig, _Mapping]] = ..., objectStorageBucket: _Optional[bytes] = ...) -> None: ...

class PAMUniversalSyncPreCheckRequest(_message.Message):
    __slots__ = ("networkUid", "folderUids")
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    FOLDERUIDS_FIELD_NUMBER: _ClassVar[int]
    networkUid: bytes
    folderUids: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, networkUid: _Optional[bytes] = ..., folderUids: _Optional[_Iterable[bytes]] = ...) -> None: ...

class PAMUniversalSyncPreCheckResult(_message.Message):
    __slots__ = ("folderUid", "isUsed")
    FOLDERUID_FIELD_NUMBER: _ClassVar[int]
    ISUSED_FIELD_NUMBER: _ClassVar[int]
    folderUid: bytes
    isUsed: bool
    def __init__(self, folderUid: _Optional[bytes] = ..., isUsed: _Optional[bool] = ...) -> None: ...

class PAMUniversalSyncPreCheckResponse(_message.Message):
    __slots__ = ("results",)
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    results: _containers.RepeatedCompositeFieldContainer[PAMUniversalSyncPreCheckResult]
    def __init__(self, results: _Optional[_Iterable[_Union[PAMUniversalSyncPreCheckResult, _Mapping]]] = ...) -> None: ...

class PAMProfileLinkItem(_message.Message):
    __slots__ = ("recordUid", "profileUid")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    PROFILEUID_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    profileUid: bytes
    def __init__(self, recordUid: _Optional[bytes] = ..., profileUid: _Optional[bytes] = ...) -> None: ...

class PAMProfileLinksRequest(_message.Message):
    __slots__ = ("items",)
    ITEMS_FIELD_NUMBER: _ClassVar[int]
    items: _containers.RepeatedCompositeFieldContainer[PAMProfileLinkItem]
    def __init__(self, items: _Optional[_Iterable[_Union[PAMProfileLinkItem, _Mapping]]] = ...) -> None: ...

class PAMProfileLinkResult(_message.Message):
    __slots__ = ("recordUid", "status", "message")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    status: PAMProfileLinkStatus
    message: str
    def __init__(self, recordUid: _Optional[bytes] = ..., status: _Optional[_Union[PAMProfileLinkStatus, str]] = ..., message: _Optional[str] = ...) -> None: ...

class PAMProfileLinksResponse(_message.Message):
    __slots__ = ("results",)
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    results: _containers.RepeatedCompositeFieldContainer[PAMProfileLinkResult]
    def __init__(self, results: _Optional[_Iterable[_Union[PAMProfileLinkResult, _Mapping]]] = ...) -> None: ...

class CnappWebhookRequest(_message.Message):
    __slots__ = ("networkUid", "provider", "clientId", "clientSecret", "apiEndpointUrl", "authUrl", "encryptionRecordKeyId", "controllerUid", "webhookId")
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CLIENTID_FIELD_NUMBER: _ClassVar[int]
    CLIENTSECRET_FIELD_NUMBER: _ClassVar[int]
    APIENDPOINTURL_FIELD_NUMBER: _ClassVar[int]
    AUTHURL_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTIONRECORDKEYID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    WEBHOOKID_FIELD_NUMBER: _ClassVar[int]
    networkUid: bytes
    provider: str
    clientId: str
    clientSecret: str
    apiEndpointUrl: str
    authUrl: str
    encryptionRecordKeyId: bytes
    controllerUid: bytes
    webhookId: str
    def __init__(self, networkUid: _Optional[bytes] = ..., provider: _Optional[str] = ..., clientId: _Optional[str] = ..., clientSecret: _Optional[str] = ..., apiEndpointUrl: _Optional[str] = ..., authUrl: _Optional[str] = ..., encryptionRecordKeyId: _Optional[bytes] = ..., controllerUid: _Optional[bytes] = ..., webhookId: _Optional[str] = ...) -> None: ...

class CnappWebhookResponse(_message.Message):
    __slots__ = ("webhookId", "webhookUrl", "webhookToken")
    WEBHOOKID_FIELD_NUMBER: _ClassVar[int]
    WEBHOOKURL_FIELD_NUMBER: _ClassVar[int]
    WEBHOOKTOKEN_FIELD_NUMBER: _ClassVar[int]
    webhookId: str
    webhookUrl: str
    webhookToken: str
    def __init__(self, webhookId: _Optional[str] = ..., webhookUrl: _Optional[str] = ..., webhookToken: _Optional[str] = ...) -> None: ...

class CnappDeleteWebhookRequest(_message.Message):
    __slots__ = ("networkUid",)
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    networkUid: bytes
    def __init__(self, networkUid: _Optional[bytes] = ...) -> None: ...

class CnappTestCredentialsRequest(_message.Message):
    __slots__ = ("provider", "clientId", "clientSecret", "apiEndpointUrl", "authUrl")
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CLIENTID_FIELD_NUMBER: _ClassVar[int]
    CLIENTSECRET_FIELD_NUMBER: _ClassVar[int]
    APIENDPOINTURL_FIELD_NUMBER: _ClassVar[int]
    AUTHURL_FIELD_NUMBER: _ClassVar[int]
    provider: str
    clientId: str
    clientSecret: str
    apiEndpointUrl: str
    authUrl: str
    def __init__(self, provider: _Optional[str] = ..., clientId: _Optional[str] = ..., clientSecret: _Optional[str] = ..., apiEndpointUrl: _Optional[str] = ..., authUrl: _Optional[str] = ...) -> None: ...

class CnappTestCredentialsResponse(_message.Message):
    __slots__ = ("valid", "error", "message")
    VALID_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    valid: bool
    error: str
    message: str
    def __init__(self, valid: _Optional[bool] = ..., error: _Optional[str] = ..., message: _Optional[str] = ...) -> None: ...

class CnappQueueListRequest(_message.Message):
    __slots__ = ("networkUid", "statusFilter", "limit", "offset")
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    STATUSFILTER_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    OFFSET_FIELD_NUMBER: _ClassVar[int]
    networkUid: bytes
    statusFilter: int
    limit: int
    offset: int
    def __init__(self, networkUid: _Optional[bytes] = ..., statusFilter: _Optional[int] = ..., limit: _Optional[int] = ..., offset: _Optional[int] = ...) -> None: ...

class CnappQueueItem(_message.Message):
    __slots__ = ("cnappQueueId", "controlKey", "cnappProviderId", "cnappQueueStatusId", "receivedAt", "resolvedAt", "recordUid", "payload")
    CNAPPQUEUEID_FIELD_NUMBER: _ClassVar[int]
    CONTROLKEY_FIELD_NUMBER: _ClassVar[int]
    CNAPPPROVIDERID_FIELD_NUMBER: _ClassVar[int]
    CNAPPQUEUESTATUSID_FIELD_NUMBER: _ClassVar[int]
    RECEIVEDAT_FIELD_NUMBER: _ClassVar[int]
    RESOLVEDAT_FIELD_NUMBER: _ClassVar[int]
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    cnappQueueId: str
    controlKey: str
    cnappProviderId: int
    cnappQueueStatusId: int
    receivedAt: int
    resolvedAt: int
    recordUid: bytes
    payload: bytes
    def __init__(self, cnappQueueId: _Optional[str] = ..., controlKey: _Optional[str] = ..., cnappProviderId: _Optional[int] = ..., cnappQueueStatusId: _Optional[int] = ..., receivedAt: _Optional[int] = ..., resolvedAt: _Optional[int] = ..., recordUid: _Optional[bytes] = ..., payload: _Optional[bytes] = ...) -> None: ...

class CnappQueueListResponse(_message.Message):
    __slots__ = ("items", "total", "encryptionRecordKeyId")
    ITEMS_FIELD_NUMBER: _ClassVar[int]
    TOTAL_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTIONRECORDKEYID_FIELD_NUMBER: _ClassVar[int]
    items: _containers.RepeatedCompositeFieldContainer[CnappQueueItem]
    total: int
    encryptionRecordKeyId: bytes
    def __init__(self, items: _Optional[_Iterable[_Union[CnappQueueItem, _Mapping]]] = ..., total: _Optional[int] = ..., encryptionRecordKeyId: _Optional[bytes] = ...) -> None: ...

class CnappQueueItemResponse(_message.Message):
    __slots__ = ("cnappQueueId", "controlKey", "cnappProviderId", "cnappQueueStatusId", "receivedAt", "resolvedAt", "recordUid", "payload", "controllerUid", "networkId", "encryptionRecordKeyId")
    CNAPPQUEUEID_FIELD_NUMBER: _ClassVar[int]
    CONTROLKEY_FIELD_NUMBER: _ClassVar[int]
    CNAPPPROVIDERID_FIELD_NUMBER: _ClassVar[int]
    CNAPPQUEUESTATUSID_FIELD_NUMBER: _ClassVar[int]
    RECEIVEDAT_FIELD_NUMBER: _ClassVar[int]
    RESOLVEDAT_FIELD_NUMBER: _ClassVar[int]
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    NETWORKID_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTIONRECORDKEYID_FIELD_NUMBER: _ClassVar[int]
    cnappQueueId: str
    controlKey: str
    cnappProviderId: int
    cnappQueueStatusId: int
    receivedAt: int
    resolvedAt: int
    recordUid: bytes
    payload: bytes
    controllerUid: bytes
    networkId: bytes
    encryptionRecordKeyId: bytes
    def __init__(self, cnappQueueId: _Optional[str] = ..., controlKey: _Optional[str] = ..., cnappProviderId: _Optional[int] = ..., cnappQueueStatusId: _Optional[int] = ..., receivedAt: _Optional[int] = ..., resolvedAt: _Optional[int] = ..., recordUid: _Optional[bytes] = ..., payload: _Optional[bytes] = ..., controllerUid: _Optional[bytes] = ..., networkId: _Optional[bytes] = ..., encryptionRecordKeyId: _Optional[bytes] = ...) -> None: ...

class CnappAssociateRequest(_message.Message):
    __slots__ = ("recordUid", "executeAfterSetup")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    EXECUTEAFTERSETUP_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    executeAfterSetup: bool
    def __init__(self, recordUid: _Optional[bytes] = ..., executeAfterSetup: _Optional[bool] = ...) -> None: ...

class CnappAssociateResponse(_message.Message):
    __slots__ = ("status", "remediationTriggered")
    STATUS_FIELD_NUMBER: _ClassVar[int]
    REMEDIATIONTRIGGERED_FIELD_NUMBER: _ClassVar[int]
    status: str
    remediationTriggered: bool
    def __init__(self, status: _Optional[str] = ..., remediationTriggered: _Optional[bool] = ...) -> None: ...

class CnappResolveRequest(_message.Message):
    __slots__ = ("resolutionNotes",)
    RESOLUTIONNOTES_FIELD_NUMBER: _ClassVar[int]
    resolutionNotes: str
    def __init__(self, resolutionNotes: _Optional[str] = ...) -> None: ...

class CnappRemediateRequest(_message.Message):
    __slots__ = ("actionType",)
    ACTIONTYPE_FIELD_NUMBER: _ClassVar[int]
    actionType: str
    def __init__(self, actionType: _Optional[str] = ...) -> None: ...

class CnappRemediateResponse(_message.Message):
    __slots__ = ("status", "actionType", "result", "executionTimeMs")
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ACTIONTYPE_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    EXECUTIONTIMEMS_FIELD_NUMBER: _ClassVar[int]
    status: str
    actionType: str
    result: str
    executionTimeMs: int
    def __init__(self, status: _Optional[str] = ..., actionType: _Optional[str] = ..., result: _Optional[str] = ..., executionTimeMs: _Optional[int] = ...) -> None: ...

class CnappIgnoreRequest(_message.Message):
    __slots__ = ("reason",)
    REASON_FIELD_NUMBER: _ClassVar[int]
    reason: str
    def __init__(self, reason: _Optional[str] = ...) -> None: ...

class CnappDefaultBehaviorRequest(_message.Message):
    __slots__ = ("networkId", "cnappProviderId", "controlKey", "cnappActionTypeId", "autoExecute")
    NETWORKID_FIELD_NUMBER: _ClassVar[int]
    CNAPPPROVIDERID_FIELD_NUMBER: _ClassVar[int]
    CONTROLKEY_FIELD_NUMBER: _ClassVar[int]
    CNAPPACTIONTYPEID_FIELD_NUMBER: _ClassVar[int]
    AUTOEXECUTE_FIELD_NUMBER: _ClassVar[int]
    networkId: bytes
    cnappProviderId: int
    controlKey: str
    cnappActionTypeId: int
    autoExecute: bool
    def __init__(self, networkId: _Optional[bytes] = ..., cnappProviderId: _Optional[int] = ..., controlKey: _Optional[str] = ..., cnappActionTypeId: _Optional[int] = ..., autoExecute: _Optional[bool] = ...) -> None: ...

class CnappDefaultBehaviorResponse(_message.Message):
    __slots__ = ("cnappDefaultBehaviorId",)
    CNAPPDEFAULTBEHAVIORID_FIELD_NUMBER: _ClassVar[int]
    cnappDefaultBehaviorId: int
    def __init__(self, cnappDefaultBehaviorId: _Optional[int] = ...) -> None: ...

class CnappBehaviorListRequest(_message.Message):
    __slots__ = ("networkUid",)
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    networkUid: bytes
    def __init__(self, networkUid: _Optional[bytes] = ...) -> None: ...

class CnappBehaviorListResponse(_message.Message):
    __slots__ = ("items",)
    ITEMS_FIELD_NUMBER: _ClassVar[int]
    items: _containers.RepeatedCompositeFieldContainer[CnappDefaultBehaviorItem]
    def __init__(self, items: _Optional[_Iterable[_Union[CnappDefaultBehaviorItem, _Mapping]]] = ...) -> None: ...

class CnappDefaultBehaviorItem(_message.Message):
    __slots__ = ("id", "networkId", "cnappProviderId", "controlKey", "cnappActionTypeId", "autoExecute", "enabled")
    ID_FIELD_NUMBER: _ClassVar[int]
    NETWORKID_FIELD_NUMBER: _ClassVar[int]
    CNAPPPROVIDERID_FIELD_NUMBER: _ClassVar[int]
    CONTROLKEY_FIELD_NUMBER: _ClassVar[int]
    CNAPPACTIONTYPEID_FIELD_NUMBER: _ClassVar[int]
    AUTOEXECUTE_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    id: int
    networkId: bytes
    cnappProviderId: int
    controlKey: str
    cnappActionTypeId: int
    autoExecute: bool
    enabled: bool
    def __init__(self, id: _Optional[int] = ..., networkId: _Optional[bytes] = ..., cnappProviderId: _Optional[int] = ..., controlKey: _Optional[str] = ..., cnappActionTypeId: _Optional[int] = ..., autoExecute: _Optional[bool] = ..., enabled: _Optional[bool] = ...) -> None: ...

class CnappBehaviorUpdateRequest(_message.Message):
    __slots__ = ("cnappDefaultBehaviorId", "controlKey", "cnappActionTypeId", "autoExecute", "enabled")
    CNAPPDEFAULTBEHAVIORID_FIELD_NUMBER: _ClassVar[int]
    CONTROLKEY_FIELD_NUMBER: _ClassVar[int]
    CNAPPACTIONTYPEID_FIELD_NUMBER: _ClassVar[int]
    AUTOEXECUTE_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    cnappDefaultBehaviorId: int
    controlKey: str
    cnappActionTypeId: int
    autoExecute: bool
    enabled: bool
    def __init__(self, cnappDefaultBehaviorId: _Optional[int] = ..., controlKey: _Optional[str] = ..., cnappActionTypeId: _Optional[int] = ..., autoExecute: _Optional[bool] = ..., enabled: _Optional[bool] = ...) -> None: ...

class CnappBehaviorDeleteRequest(_message.Message):
    __slots__ = ("cnappDefaultBehaviorId",)
    CNAPPDEFAULTBEHAVIORID_FIELD_NUMBER: _ClassVar[int]
    cnappDefaultBehaviorId: int
    def __init__(self, cnappDefaultBehaviorId: _Optional[int] = ...) -> None: ...

class NhiMetricsRequest(_message.Message):
    __slots__ = ("startTime", "endTime")
    STARTTIME_FIELD_NUMBER: _ClassVar[int]
    ENDTIME_FIELD_NUMBER: _ClassVar[int]
    startTime: int
    endTime: int
    def __init__(self, startTime: _Optional[int] = ..., endTime: _Optional[int] = ...) -> None: ...

class PamUsageByUser(_message.Message):
    __slots__ = ("userId", "recordRotationScheduledOk", "pamConnectionStarted", "pamTunnelStarted", "discoveryJobStarted", "recordRotationOnDemandOk", "pamSessionRecordingStarted", "pamRbiStarted", "pamSessionRbiRecordingStarted")
    USERID_FIELD_NUMBER: _ClassVar[int]
    RECORDROTATIONSCHEDULEDOK_FIELD_NUMBER: _ClassVar[int]
    PAMCONNECTIONSTARTED_FIELD_NUMBER: _ClassVar[int]
    PAMTUNNELSTARTED_FIELD_NUMBER: _ClassVar[int]
    DISCOVERYJOBSTARTED_FIELD_NUMBER: _ClassVar[int]
    RECORDROTATIONONDEMANDOK_FIELD_NUMBER: _ClassVar[int]
    PAMSESSIONRECORDINGSTARTED_FIELD_NUMBER: _ClassVar[int]
    PAMRBISTARTED_FIELD_NUMBER: _ClassVar[int]
    PAMSESSIONRBIRECORDINGSTARTED_FIELD_NUMBER: _ClassVar[int]
    userId: int
    recordRotationScheduledOk: int
    pamConnectionStarted: int
    pamTunnelStarted: int
    discoveryJobStarted: int
    recordRotationOnDemandOk: int
    pamSessionRecordingStarted: int
    pamRbiStarted: int
    pamSessionRbiRecordingStarted: int
    def __init__(self, userId: _Optional[int] = ..., recordRotationScheduledOk: _Optional[int] = ..., pamConnectionStarted: _Optional[int] = ..., pamTunnelStarted: _Optional[int] = ..., discoveryJobStarted: _Optional[int] = ..., recordRotationOnDemandOk: _Optional[int] = ..., pamSessionRecordingStarted: _Optional[int] = ..., pamRbiStarted: _Optional[int] = ..., pamSessionRbiRecordingStarted: _Optional[int] = ...) -> None: ...

class NhiUsageByUser(_message.Message):
    __slots__ = ("userId", "rotations", "tunnels", "connections", "discoveryJobs")
    USERID_FIELD_NUMBER: _ClassVar[int]
    ROTATIONS_FIELD_NUMBER: _ClassVar[int]
    TUNNELS_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONS_FIELD_NUMBER: _ClassVar[int]
    DISCOVERYJOBS_FIELD_NUMBER: _ClassVar[int]
    userId: int
    rotations: int
    tunnels: int
    connections: int
    discoveryJobs: int
    def __init__(self, userId: _Optional[int] = ..., rotations: _Optional[int] = ..., tunnels: _Optional[int] = ..., connections: _Optional[int] = ..., discoveryJobs: _Optional[int] = ...) -> None: ...

class NhiMetricsResponse(_message.Message):
    __slots__ = ("enterpriseId", "startTime", "endTime", "uniqueKsmDevices", "pamGatewayOnline", "pamUsageByUser", "nhiCount", "ksmNhiCount", "usageByUser")
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    STARTTIME_FIELD_NUMBER: _ClassVar[int]
    ENDTIME_FIELD_NUMBER: _ClassVar[int]
    UNIQUEKSMDEVICES_FIELD_NUMBER: _ClassVar[int]
    PAMGATEWAYONLINE_FIELD_NUMBER: _ClassVar[int]
    PAMUSAGEBYUSER_FIELD_NUMBER: _ClassVar[int]
    NHICOUNT_FIELD_NUMBER: _ClassVar[int]
    KSMNHICOUNT_FIELD_NUMBER: _ClassVar[int]
    USAGEBYUSER_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: int
    startTime: int
    endTime: int
    uniqueKsmDevices: int
    pamGatewayOnline: int
    pamUsageByUser: _containers.RepeatedCompositeFieldContainer[PamUsageByUser]
    nhiCount: int
    ksmNhiCount: int
    usageByUser: _containers.RepeatedCompositeFieldContainer[NhiUsageByUser]
    def __init__(self, enterpriseId: _Optional[int] = ..., startTime: _Optional[int] = ..., endTime: _Optional[int] = ..., uniqueKsmDevices: _Optional[int] = ..., pamGatewayOnline: _Optional[int] = ..., pamUsageByUser: _Optional[_Iterable[_Union[PamUsageByUser, _Mapping]]] = ..., nhiCount: _Optional[int] = ..., ksmNhiCount: _Optional[int] = ..., usageByUser: _Optional[_Iterable[_Union[NhiUsageByUser, _Mapping]]] = ...) -> None: ...

class NhiBulkMetricsResponse(_message.Message):
    __slots__ = ("responses",)
    RESPONSES_FIELD_NUMBER: _ClassVar[int]
    responses: _containers.RepeatedCompositeFieldContainer[NhiMetricsResponse]
    def __init__(self, responses: _Optional[_Iterable[_Union[NhiMetricsResponse, _Mapping]]] = ...) -> None: ...

class NhiUidEntry(_message.Message):
    __slots__ = ("uid", "category", "ksmNhi", "appUid")
    UID_FIELD_NUMBER: _ClassVar[int]
    CATEGORY_FIELD_NUMBER: _ClassVar[int]
    KSMNHI_FIELD_NUMBER: _ClassVar[int]
    APPUID_FIELD_NUMBER: _ClassVar[int]
    uid: str
    category: NhiCategory
    ksmNhi: bool
    appUid: str
    def __init__(self, uid: _Optional[str] = ..., category: _Optional[_Union[NhiCategory, str]] = ..., ksmNhi: _Optional[bool] = ..., appUid: _Optional[str] = ...) -> None: ...

class GetNhiUidsRequest(_message.Message):
    __slots__ = ("startTime", "endTime")
    STARTTIME_FIELD_NUMBER: _ClassVar[int]
    ENDTIME_FIELD_NUMBER: _ClassVar[int]
    startTime: int
    endTime: int
    def __init__(self, startTime: _Optional[int] = ..., endTime: _Optional[int] = ...) -> None: ...

class GetNhiUidsResponse(_message.Message):
    __slots__ = ("uids",)
    UIDS_FIELD_NUMBER: _ClassVar[int]
    uids: _containers.RepeatedCompositeFieldContainer[NhiUidEntry]
    def __init__(self, uids: _Optional[_Iterable[_Union[NhiUidEntry, _Mapping]]] = ...) -> None: ...

class SetNhiKsmEffectiveDateRequest(_message.Message):
    __slots__ = ("effectiveDate",)
    EFFECTIVEDATE_FIELD_NUMBER: _ClassVar[int]
    effectiveDate: int
    def __init__(self, effectiveDate: _Optional[int] = ...) -> None: ...

class GetNhiKsmEffectiveDateResponse(_message.Message):
    __slots__ = ("effectiveDate", "defaultDate")
    EFFECTIVEDATE_FIELD_NUMBER: _ClassVar[int]
    DEFAULTDATE_FIELD_NUMBER: _ClassVar[int]
    effectiveDate: int
    defaultDate: int
    def __init__(self, effectiveDate: _Optional[int] = ..., defaultDate: _Optional[int] = ...) -> None: ...

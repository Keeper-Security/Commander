import ssocloud_pb2 as _ssocloud_pb2
import enterprise_pb2 as _enterprise_pb2
import version_pb2 as _version_pb2
import record_pb2 as _record_pb2
import workflow_pb2 as _workflow_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class SsoAuthenticationProtocolType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_PROTOCOL: _ClassVar[SsoAuthenticationProtocolType]
    SAML2: _ClassVar[SsoAuthenticationProtocolType]
    JWT: _ClassVar[SsoAuthenticationProtocolType]

class CertificateFormat(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_FORMAT: _ClassVar[CertificateFormat]
    PKCS12: _ClassVar[CertificateFormat]
    JKS: _ClassVar[CertificateFormat]

class SkillType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_SKILL_TYPE: _ClassVar[SkillType]
    DEVICE_APPROVAL: _ClassVar[SkillType]
    TEAM_APPROVAL: _ClassVar[SkillType]
    TEAM_FOR_USER_APPROVAL: _ClassVar[SkillType]
    REPORTING: _ClassVar[SkillType]

class AutomatorState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_STATE: _ClassVar[AutomatorState]
    RUNNING: _ClassVar[AutomatorState]
    ERROR: _ClassVar[AutomatorState]
    NEEDS_INITIALIZATION: _ClassVar[AutomatorState]
    NEEDS_CRYPTO_STEP_1: _ClassVar[AutomatorState]
    NEEDS_CRYPTO_STEP_2: _ClassVar[AutomatorState]

class PasswordStrength(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_PASSWORD_STRENGTH: _ClassVar[PasswordStrength]
    LOW: _ClassVar[PasswordStrength]
    FAIR: _ClassVar[PasswordStrength]
    MEDIUM: _ClassVar[PasswordStrength]
    STRONG: _ClassVar[PasswordStrength]

class ReportType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_REPORT_TYPE: _ClassVar[ReportType]
    RECORDS: _ClassVar[ReportType]
    USERS: _ClassVar[ReportType]

class IdentityType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_IDENTITY_TYPE: _ClassVar[IdentityType]
    PERSON: _ClassVar[IdentityType]
    NHI: _ClassVar[IdentityType]

class SuggestionField(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_SUGGESTION_FIELD: _ClassVar[SuggestionField]
    TITLE: _ClassVar[SuggestionField]
    URL: _ClassVar[SuggestionField]
    HOSTNAME: _ClassVar[SuggestionField]
    KSM_APP_NAME: _ClassVar[SuggestionField]
    RECORD_USERNAME: _ClassVar[SuggestionField]

class AdHocReportRequestType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_REPORT_REQUEST_TYPE: _ClassVar[AdHocReportRequestType]
    VIEW: _ClassVar[AdHocReportRequestType]
    EXPORT: _ClassVar[AdHocReportRequestType]

class EntityType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNKNOWN_ENTITY_TYPE: _ClassVar[EntityType]
    RECORD: _ClassVar[EntityType]
    USER: _ClassVar[EntityType]
    NODE: _ClassVar[EntityType]
    FOLDER: _ClassVar[EntityType]
    TEAM: _ClassVar[EntityType]
    RECORD_SHARING_EDGE: _ClassVar[EntityType]
    TEAM_SHARING_EDGE: _ClassVar[EntityType]
    KSM_APP: _ClassVar[EntityType]
    PAM_CONFIG: _ClassVar[EntityType]
    PAM_WORKFLOW: _ClassVar[EntityType]
UNKNOWN_PROTOCOL: SsoAuthenticationProtocolType
SAML2: SsoAuthenticationProtocolType
JWT: SsoAuthenticationProtocolType
UNKNOWN_FORMAT: CertificateFormat
PKCS12: CertificateFormat
JKS: CertificateFormat
UNKNOWN_SKILL_TYPE: SkillType
DEVICE_APPROVAL: SkillType
TEAM_APPROVAL: SkillType
TEAM_FOR_USER_APPROVAL: SkillType
REPORTING: SkillType
UNKNOWN_STATE: AutomatorState
RUNNING: AutomatorState
ERROR: AutomatorState
NEEDS_INITIALIZATION: AutomatorState
NEEDS_CRYPTO_STEP_1: AutomatorState
NEEDS_CRYPTO_STEP_2: AutomatorState
UNKNOWN_PASSWORD_STRENGTH: PasswordStrength
LOW: PasswordStrength
FAIR: PasswordStrength
MEDIUM: PasswordStrength
STRONG: PasswordStrength
UNKNOWN_REPORT_TYPE: ReportType
RECORDS: ReportType
USERS: ReportType
UNKNOWN_IDENTITY_TYPE: IdentityType
PERSON: IdentityType
NHI: IdentityType
UNKNOWN_SUGGESTION_FIELD: SuggestionField
TITLE: SuggestionField
URL: SuggestionField
HOSTNAME: SuggestionField
KSM_APP_NAME: SuggestionField
RECORD_USERNAME: SuggestionField
UNKNOWN_REPORT_REQUEST_TYPE: AdHocReportRequestType
VIEW: AdHocReportRequestType
EXPORT: AdHocReportRequestType
UNKNOWN_ENTITY_TYPE: EntityType
RECORD: EntityType
USER: EntityType
NODE: EntityType
FOLDER: EntityType
TEAM: EntityType
RECORD_SHARING_EDGE: EntityType
TEAM_SHARING_EDGE: EntityType
KSM_APP: EntityType
PAM_CONFIG: EntityType
PAM_WORKFLOW: EntityType

class AutomatorSettingValue(_message.Message):
    __slots__ = ("settingId", "settingTypeId", "settingTag", "settingName", "settingValue", "dataType", "lastModified", "fromFile", "encrypted", "encoded", "editable", "translated", "userVisible", "required")
    SETTINGID_FIELD_NUMBER: _ClassVar[int]
    SETTINGTYPEID_FIELD_NUMBER: _ClassVar[int]
    SETTINGTAG_FIELD_NUMBER: _ClassVar[int]
    SETTINGNAME_FIELD_NUMBER: _ClassVar[int]
    SETTINGVALUE_FIELD_NUMBER: _ClassVar[int]
    DATATYPE_FIELD_NUMBER: _ClassVar[int]
    LASTMODIFIED_FIELD_NUMBER: _ClassVar[int]
    FROMFILE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTED_FIELD_NUMBER: _ClassVar[int]
    ENCODED_FIELD_NUMBER: _ClassVar[int]
    EDITABLE_FIELD_NUMBER: _ClassVar[int]
    TRANSLATED_FIELD_NUMBER: _ClassVar[int]
    USERVISIBLE_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_FIELD_NUMBER: _ClassVar[int]
    settingId: int
    settingTypeId: int
    settingTag: str
    settingName: str
    settingValue: str
    dataType: _ssocloud_pb2.DataType
    lastModified: str
    fromFile: bool
    encrypted: bool
    encoded: bool
    editable: bool
    translated: bool
    userVisible: bool
    required: bool
    def __init__(self, settingId: _Optional[int] = ..., settingTypeId: _Optional[int] = ..., settingTag: _Optional[str] = ..., settingName: _Optional[str] = ..., settingValue: _Optional[str] = ..., dataType: _Optional[_Union[_ssocloud_pb2.DataType, str]] = ..., lastModified: _Optional[str] = ..., fromFile: _Optional[bool] = ..., encrypted: _Optional[bool] = ..., encoded: _Optional[bool] = ..., editable: _Optional[bool] = ..., translated: _Optional[bool] = ..., userVisible: _Optional[bool] = ..., required: _Optional[bool] = ...) -> None: ...

class ApproveDeviceRequest(_message.Message):
    __slots__ = ("automatorId", "ssoAuthenticationProtocolType", "authMessage", "email", "devicePublicKey", "serverEccPublicKeyId", "userEncryptedDataKey", "userEncryptedDataKeyType", "ipAddress", "isTesting", "isEccOnly")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    SSOAUTHENTICATIONPROTOCOLTYPE_FIELD_NUMBER: _ClassVar[int]
    AUTHMESSAGE_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    DEVICEPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    SERVERECCPUBLICKEYID_FIELD_NUMBER: _ClassVar[int]
    USERENCRYPTEDDATAKEY_FIELD_NUMBER: _ClassVar[int]
    USERENCRYPTEDDATAKEYTYPE_FIELD_NUMBER: _ClassVar[int]
    IPADDRESS_FIELD_NUMBER: _ClassVar[int]
    ISTESTING_FIELD_NUMBER: _ClassVar[int]
    ISECCONLY_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    ssoAuthenticationProtocolType: SsoAuthenticationProtocolType
    authMessage: str
    email: str
    devicePublicKey: bytes
    serverEccPublicKeyId: int
    userEncryptedDataKey: bytes
    userEncryptedDataKeyType: _enterprise_pb2.EncryptedKeyType
    ipAddress: str
    isTesting: bool
    isEccOnly: bool
    def __init__(self, automatorId: _Optional[int] = ..., ssoAuthenticationProtocolType: _Optional[_Union[SsoAuthenticationProtocolType, str]] = ..., authMessage: _Optional[str] = ..., email: _Optional[str] = ..., devicePublicKey: _Optional[bytes] = ..., serverEccPublicKeyId: _Optional[int] = ..., userEncryptedDataKey: _Optional[bytes] = ..., userEncryptedDataKeyType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ..., ipAddress: _Optional[str] = ..., isTesting: _Optional[bool] = ..., isEccOnly: _Optional[bool] = ...) -> None: ...

class SetupRequest(_message.Message):
    __slots__ = ("automatorId", "serverEccPublicKeyId", "automatorState", "encryptedEnterprisePrivateEccKey", "encryptedEnterprisePrivateRsaKey", "automatorSkills", "encryptedTreeKey", "isEccOnly")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    SERVERECCPUBLICKEYID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSTATE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDENTERPRISEPRIVATEECCKEY_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDENTERPRISEPRIVATERSAKEY_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSKILLS_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTREEKEY_FIELD_NUMBER: _ClassVar[int]
    ISECCONLY_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    serverEccPublicKeyId: int
    automatorState: AutomatorState
    encryptedEnterprisePrivateEccKey: bytes
    encryptedEnterprisePrivateRsaKey: bytes
    automatorSkills: _containers.RepeatedCompositeFieldContainer[AutomatorSkill]
    encryptedTreeKey: bytes
    isEccOnly: bool
    def __init__(self, automatorId: _Optional[int] = ..., serverEccPublicKeyId: _Optional[int] = ..., automatorState: _Optional[_Union[AutomatorState, str]] = ..., encryptedEnterprisePrivateEccKey: _Optional[bytes] = ..., encryptedEnterprisePrivateRsaKey: _Optional[bytes] = ..., automatorSkills: _Optional[_Iterable[_Union[AutomatorSkill, _Mapping]]] = ..., encryptedTreeKey: _Optional[bytes] = ..., isEccOnly: _Optional[bool] = ...) -> None: ...

class StatusRequest(_message.Message):
    __slots__ = ("automatorId", "serverEccPublicKeyId", "isEccOnly")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    SERVERECCPUBLICKEYID_FIELD_NUMBER: _ClassVar[int]
    ISECCONLY_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    serverEccPublicKeyId: int
    isEccOnly: bool
    def __init__(self, automatorId: _Optional[int] = ..., serverEccPublicKeyId: _Optional[int] = ..., isEccOnly: _Optional[bool] = ...) -> None: ...

class InitializeRequest(_message.Message):
    __slots__ = ("automatorId", "idpMetadata", "idpSigningCertificate", "ssoEntityId", "emailMapping", "firstnameMapping", "lastnameMapping", "disabled", "serverEccPublicKeyId", "config", "sslMode", "persistState", "disableSniCheck", "sslCertificateFilename", "sslCertificateFilePassword", "sslCertificateKeyPassword", "sslCertificateContents", "automatorHost", "automatorPort", "ipAllow", "ipDeny", "isEccOnly")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    IDPMETADATA_FIELD_NUMBER: _ClassVar[int]
    IDPSIGNINGCERTIFICATE_FIELD_NUMBER: _ClassVar[int]
    SSOENTITYID_FIELD_NUMBER: _ClassVar[int]
    EMAILMAPPING_FIELD_NUMBER: _ClassVar[int]
    FIRSTNAMEMAPPING_FIELD_NUMBER: _ClassVar[int]
    LASTNAMEMAPPING_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    SERVERECCPUBLICKEYID_FIELD_NUMBER: _ClassVar[int]
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    SSLMODE_FIELD_NUMBER: _ClassVar[int]
    PERSISTSTATE_FIELD_NUMBER: _ClassVar[int]
    DISABLESNICHECK_FIELD_NUMBER: _ClassVar[int]
    SSLCERTIFICATEFILENAME_FIELD_NUMBER: _ClassVar[int]
    SSLCERTIFICATEFILEPASSWORD_FIELD_NUMBER: _ClassVar[int]
    SSLCERTIFICATEKEYPASSWORD_FIELD_NUMBER: _ClassVar[int]
    SSLCERTIFICATECONTENTS_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORHOST_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORPORT_FIELD_NUMBER: _ClassVar[int]
    IPALLOW_FIELD_NUMBER: _ClassVar[int]
    IPDENY_FIELD_NUMBER: _ClassVar[int]
    ISECCONLY_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    idpMetadata: str
    idpSigningCertificate: bytes
    ssoEntityId: str
    emailMapping: str
    firstnameMapping: str
    lastnameMapping: str
    disabled: bool
    serverEccPublicKeyId: int
    config: bytes
    sslMode: str
    persistState: bool
    disableSniCheck: bool
    sslCertificateFilename: str
    sslCertificateFilePassword: str
    sslCertificateKeyPassword: str
    sslCertificateContents: bytes
    automatorHost: str
    automatorPort: str
    ipAllow: str
    ipDeny: str
    isEccOnly: bool
    def __init__(self, automatorId: _Optional[int] = ..., idpMetadata: _Optional[str] = ..., idpSigningCertificate: _Optional[bytes] = ..., ssoEntityId: _Optional[str] = ..., emailMapping: _Optional[str] = ..., firstnameMapping: _Optional[str] = ..., lastnameMapping: _Optional[str] = ..., disabled: _Optional[bool] = ..., serverEccPublicKeyId: _Optional[int] = ..., config: _Optional[bytes] = ..., sslMode: _Optional[str] = ..., persistState: _Optional[bool] = ..., disableSniCheck: _Optional[bool] = ..., sslCertificateFilename: _Optional[str] = ..., sslCertificateFilePassword: _Optional[str] = ..., sslCertificateKeyPassword: _Optional[str] = ..., sslCertificateContents: _Optional[bytes] = ..., automatorHost: _Optional[str] = ..., automatorPort: _Optional[str] = ..., ipAllow: _Optional[str] = ..., ipDeny: _Optional[str] = ..., isEccOnly: _Optional[bool] = ...) -> None: ...

class NotInitializedResponse(_message.Message):
    __slots__ = ("automatorTransmissionKey", "signingCertificate", "signingCertificateFilename", "signingCertificatePassword", "signingKeyPassword", "signingCertificateFormat", "automatorPublicKey", "config")
    AUTOMATORTRANSMISSIONKEY_FIELD_NUMBER: _ClassVar[int]
    SIGNINGCERTIFICATE_FIELD_NUMBER: _ClassVar[int]
    SIGNINGCERTIFICATEFILENAME_FIELD_NUMBER: _ClassVar[int]
    SIGNINGCERTIFICATEPASSWORD_FIELD_NUMBER: _ClassVar[int]
    SIGNINGKEYPASSWORD_FIELD_NUMBER: _ClassVar[int]
    SIGNINGCERTIFICATEFORMAT_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    automatorTransmissionKey: bytes
    signingCertificate: bytes
    signingCertificateFilename: str
    signingCertificatePassword: str
    signingKeyPassword: str
    signingCertificateFormat: CertificateFormat
    automatorPublicKey: bytes
    config: bytes
    def __init__(self, automatorTransmissionKey: _Optional[bytes] = ..., signingCertificate: _Optional[bytes] = ..., signingCertificateFilename: _Optional[str] = ..., signingCertificatePassword: _Optional[str] = ..., signingKeyPassword: _Optional[str] = ..., signingCertificateFormat: _Optional[_Union[CertificateFormat, str]] = ..., automatorPublicKey: _Optional[bytes] = ..., config: _Optional[bytes] = ...) -> None: ...

class AutomatorResponse(_message.Message):
    __slots__ = ("automatorId", "enabled", "timestamp", "approveDevice", "status", "notInitialized", "error", "approveTeamsForUser", "approveTeams", "reportResponse", "automatorSyncDown", "automatorState", "automatorPublicEccKey", "version")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    APPROVEDEVICE_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    NOTINITIALIZED_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    APPROVETEAMSFORUSER_FIELD_NUMBER: _ClassVar[int]
    APPROVETEAMS_FIELD_NUMBER: _ClassVar[int]
    REPORTRESPONSE_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSYNCDOWN_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSTATE_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORPUBLICECCKEY_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    enabled: bool
    timestamp: int
    approveDevice: ApproveDeviceResponse
    status: StatusResponse
    notInitialized: NotInitializedResponse
    error: ErrorResponse
    approveTeamsForUser: ApproveTeamsForUserResponse
    approveTeams: ApproveTeamsResponse
    reportResponse: SignedResponse
    automatorSyncDown: AutomatorSyncDownResponse
    automatorState: AutomatorState
    automatorPublicEccKey: bytes
    version: _version_pb2.Version
    def __init__(self, automatorId: _Optional[int] = ..., enabled: _Optional[bool] = ..., timestamp: _Optional[int] = ..., approveDevice: _Optional[_Union[ApproveDeviceResponse, _Mapping]] = ..., status: _Optional[_Union[StatusResponse, _Mapping]] = ..., notInitialized: _Optional[_Union[NotInitializedResponse, _Mapping]] = ..., error: _Optional[_Union[ErrorResponse, _Mapping]] = ..., approveTeamsForUser: _Optional[_Union[ApproveTeamsForUserResponse, _Mapping]] = ..., approveTeams: _Optional[_Union[ApproveTeamsResponse, _Mapping]] = ..., reportResponse: _Optional[_Union[SignedResponse, _Mapping]] = ..., automatorSyncDown: _Optional[_Union[AutomatorSyncDownResponse, _Mapping]] = ..., automatorState: _Optional[_Union[AutomatorState, str]] = ..., automatorPublicEccKey: _Optional[bytes] = ..., version: _Optional[_Union[_version_pb2.Version, _Mapping]] = ...) -> None: ...

class ApproveDeviceResponse(_message.Message):
    __slots__ = ("approved", "encryptedUserDataKey", "message", "encryptedUserDataKeyType")
    APPROVED_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDUSERDATAKEY_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDUSERDATAKEYTYPE_FIELD_NUMBER: _ClassVar[int]
    approved: bool
    encryptedUserDataKey: bytes
    message: str
    encryptedUserDataKeyType: _enterprise_pb2.EncryptedKeyType
    def __init__(self, approved: _Optional[bool] = ..., encryptedUserDataKey: _Optional[bytes] = ..., message: _Optional[str] = ..., encryptedUserDataKeyType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ...) -> None: ...

class StatusResponse(_message.Message):
    __slots__ = ("initialized", "enabledTimestamp", "initializedTimestamp", "updatedTimestamp", "numberOfDevicesApproved", "numberOfDevicesDenied", "numberOfErrors", "sslCertificateExpiration", "notInitializedResponse", "config", "numberOfTeamMembershipsApproved", "numberOfTeamMembershipsDenied", "numberOfTeamsApproved", "numberOfTeamsDenied", "sslCertificateInfo")
    INITIALIZED_FIELD_NUMBER: _ClassVar[int]
    ENABLEDTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    INITIALIZEDTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    UPDATEDTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    NUMBEROFDEVICESAPPROVED_FIELD_NUMBER: _ClassVar[int]
    NUMBEROFDEVICESDENIED_FIELD_NUMBER: _ClassVar[int]
    NUMBEROFERRORS_FIELD_NUMBER: _ClassVar[int]
    SSLCERTIFICATEEXPIRATION_FIELD_NUMBER: _ClassVar[int]
    NOTINITIALIZEDRESPONSE_FIELD_NUMBER: _ClassVar[int]
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    NUMBEROFTEAMMEMBERSHIPSAPPROVED_FIELD_NUMBER: _ClassVar[int]
    NUMBEROFTEAMMEMBERSHIPSDENIED_FIELD_NUMBER: _ClassVar[int]
    NUMBEROFTEAMSAPPROVED_FIELD_NUMBER: _ClassVar[int]
    NUMBEROFTEAMSDENIED_FIELD_NUMBER: _ClassVar[int]
    SSLCERTIFICATEINFO_FIELD_NUMBER: _ClassVar[int]
    initialized: bool
    enabledTimestamp: int
    initializedTimestamp: int
    updatedTimestamp: int
    numberOfDevicesApproved: int
    numberOfDevicesDenied: int
    numberOfErrors: int
    sslCertificateExpiration: int
    notInitializedResponse: NotInitializedResponse
    config: bytes
    numberOfTeamMembershipsApproved: int
    numberOfTeamMembershipsDenied: int
    numberOfTeamsApproved: int
    numberOfTeamsDenied: int
    sslCertificateInfo: _containers.RepeatedCompositeFieldContainer[SSLCertificateInfo]
    def __init__(self, initialized: _Optional[bool] = ..., enabledTimestamp: _Optional[int] = ..., initializedTimestamp: _Optional[int] = ..., updatedTimestamp: _Optional[int] = ..., numberOfDevicesApproved: _Optional[int] = ..., numberOfDevicesDenied: _Optional[int] = ..., numberOfErrors: _Optional[int] = ..., sslCertificateExpiration: _Optional[int] = ..., notInitializedResponse: _Optional[_Union[NotInitializedResponse, _Mapping]] = ..., config: _Optional[bytes] = ..., numberOfTeamMembershipsApproved: _Optional[int] = ..., numberOfTeamMembershipsDenied: _Optional[int] = ..., numberOfTeamsApproved: _Optional[int] = ..., numberOfTeamsDenied: _Optional[int] = ..., sslCertificateInfo: _Optional[_Iterable[_Union[SSLCertificateInfo, _Mapping]]] = ...) -> None: ...

class ErrorResponse(_message.Message):
    __slots__ = ("message", "error", "additionalInfo", "correlationId")
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    ADDITIONALINFO_FIELD_NUMBER: _ClassVar[int]
    CORRELATIONID_FIELD_NUMBER: _ClassVar[int]
    message: str
    error: str
    additionalInfo: str
    correlationId: str
    def __init__(self, message: _Optional[str] = ..., error: _Optional[str] = ..., additionalInfo: _Optional[str] = ..., correlationId: _Optional[str] = ...) -> None: ...

class LogEntry(_message.Message):
    __slots__ = ("serverTime", "messageLevel", "component", "message")
    SERVERTIME_FIELD_NUMBER: _ClassVar[int]
    MESSAGELEVEL_FIELD_NUMBER: _ClassVar[int]
    COMPONENT_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    serverTime: str
    messageLevel: str
    component: str
    message: str
    def __init__(self, serverTime: _Optional[str] = ..., messageLevel: _Optional[str] = ..., component: _Optional[str] = ..., message: _Optional[str] = ...) -> None: ...

class AdminResponse(_message.Message):
    __slots__ = ("success", "message", "automatorInfo")
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORINFO_FIELD_NUMBER: _ClassVar[int]
    success: bool
    message: str
    automatorInfo: _containers.RepeatedCompositeFieldContainer[AutomatorInfo]
    def __init__(self, success: _Optional[bool] = ..., message: _Optional[str] = ..., automatorInfo: _Optional[_Iterable[_Union[AutomatorInfo, _Mapping]]] = ...) -> None: ...

class AutomatorInfo(_message.Message):
    __slots__ = ("automatorId", "nodeId", "name", "enabled", "url", "automatorSkills", "automatorSettingValues", "status", "logEntries", "automatorState", "version", "sslCertificateExpirationDate", "automatorIdentityData", "automatorIdentitySignature", "reportLastSyncCompleted")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    URL_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSKILLS_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSETTINGVALUES_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    LOGENTRIES_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSTATE_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    SSLCERTIFICATEEXPIRATIONDATE_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORIDENTITYDATA_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORIDENTITYSIGNATURE_FIELD_NUMBER: _ClassVar[int]
    REPORTLASTSYNCCOMPLETED_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    nodeId: int
    name: str
    enabled: bool
    url: str
    automatorSkills: _containers.RepeatedCompositeFieldContainer[AutomatorSkill]
    automatorSettingValues: _containers.RepeatedCompositeFieldContainer[AutomatorSettingValue]
    status: StatusResponse
    logEntries: _containers.RepeatedCompositeFieldContainer[LogEntry]
    automatorState: AutomatorState
    version: str
    sslCertificateExpirationDate: str
    automatorIdentityData: bytes
    automatorIdentitySignature: bytes
    reportLastSyncCompleted: int
    def __init__(self, automatorId: _Optional[int] = ..., nodeId: _Optional[int] = ..., name: _Optional[str] = ..., enabled: _Optional[bool] = ..., url: _Optional[str] = ..., automatorSkills: _Optional[_Iterable[_Union[AutomatorSkill, _Mapping]]] = ..., automatorSettingValues: _Optional[_Iterable[_Union[AutomatorSettingValue, _Mapping]]] = ..., status: _Optional[_Union[StatusResponse, _Mapping]] = ..., logEntries: _Optional[_Iterable[_Union[LogEntry, _Mapping]]] = ..., automatorState: _Optional[_Union[AutomatorState, str]] = ..., version: _Optional[str] = ..., sslCertificateExpirationDate: _Optional[str] = ..., automatorIdentityData: _Optional[bytes] = ..., automatorIdentitySignature: _Optional[bytes] = ..., reportLastSyncCompleted: _Optional[int] = ...) -> None: ...

class AdminCreateAutomatorRequest(_message.Message):
    __slots__ = ("nodeId", "name", "skill")
    NODEID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    SKILL_FIELD_NUMBER: _ClassVar[int]
    nodeId: int
    name: str
    skill: AutomatorSkill
    def __init__(self, nodeId: _Optional[int] = ..., name: _Optional[str] = ..., skill: _Optional[_Union[AutomatorSkill, _Mapping]] = ...) -> None: ...

class AdminDeleteAutomatorRequest(_message.Message):
    __slots__ = ("automatorId",)
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    def __init__(self, automatorId: _Optional[int] = ...) -> None: ...

class AdminGetAutomatorsOnNodeRequest(_message.Message):
    __slots__ = ("nodeId",)
    NODEID_FIELD_NUMBER: _ClassVar[int]
    nodeId: int
    def __init__(self, nodeId: _Optional[int] = ...) -> None: ...

class AdminGetAutomatorsForEnterpriseRequest(_message.Message):
    __slots__ = ("enterpriseId",)
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: int
    def __init__(self, enterpriseId: _Optional[int] = ...) -> None: ...

class AdminGetAutomatorRequest(_message.Message):
    __slots__ = ("automatorId",)
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    def __init__(self, automatorId: _Optional[int] = ...) -> None: ...

class AdminEnableAutomatorRequest(_message.Message):
    __slots__ = ("automatorId", "enabled")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    enabled: bool
    def __init__(self, automatorId: _Optional[int] = ..., enabled: _Optional[bool] = ...) -> None: ...

class AdminEditAutomatorRequest(_message.Message):
    __slots__ = ("automatorId", "name", "enabled", "url", "skillTypes", "automatorSettingValues")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    URL_FIELD_NUMBER: _ClassVar[int]
    SKILLTYPES_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSETTINGVALUES_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    name: str
    enabled: bool
    url: str
    skillTypes: _containers.RepeatedScalarFieldContainer[SkillType]
    automatorSettingValues: _containers.RepeatedCompositeFieldContainer[AutomatorSettingValue]
    def __init__(self, automatorId: _Optional[int] = ..., name: _Optional[str] = ..., enabled: _Optional[bool] = ..., url: _Optional[str] = ..., skillTypes: _Optional[_Iterable[_Union[SkillType, str]]] = ..., automatorSettingValues: _Optional[_Iterable[_Union[AutomatorSettingValue, _Mapping]]] = ...) -> None: ...

class AutomatorIdentityData(_message.Message):
    __slots__ = ("url", "automatorEcPublicKey")
    URL_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORECPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    url: str
    automatorEcPublicKey: bytes
    def __init__(self, url: _Optional[str] = ..., automatorEcPublicKey: _Optional[bytes] = ...) -> None: ...

class AdminSetupAutomatorRequest(_message.Message):
    __slots__ = ("automatorId", "automatorState", "encryptedEccEnterprisePrivateKey", "encryptedRsaEnterprisePrivateKey", "skillTypes", "encryptedTreeKey", "automatorIdentityData", "automatorIdentitySignature", "enrollmentSecret")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSTATE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDECCENTERPRISEPRIVATEKEY_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDRSAENTERPRISEPRIVATEKEY_FIELD_NUMBER: _ClassVar[int]
    SKILLTYPES_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTREEKEY_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORIDENTITYDATA_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORIDENTITYSIGNATURE_FIELD_NUMBER: _ClassVar[int]
    ENROLLMENTSECRET_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    automatorState: AutomatorState
    encryptedEccEnterprisePrivateKey: bytes
    encryptedRsaEnterprisePrivateKey: bytes
    skillTypes: _containers.RepeatedScalarFieldContainer[SkillType]
    encryptedTreeKey: bytes
    automatorIdentityData: bytes
    automatorIdentitySignature: bytes
    enrollmentSecret: str
    def __init__(self, automatorId: _Optional[int] = ..., automatorState: _Optional[_Union[AutomatorState, str]] = ..., encryptedEccEnterprisePrivateKey: _Optional[bytes] = ..., encryptedRsaEnterprisePrivateKey: _Optional[bytes] = ..., skillTypes: _Optional[_Iterable[_Union[SkillType, str]]] = ..., encryptedTreeKey: _Optional[bytes] = ..., automatorIdentityData: _Optional[bytes] = ..., automatorIdentitySignature: _Optional[bytes] = ..., enrollmentSecret: _Optional[str] = ...) -> None: ...

class AdminSetupAutomatorResponse(_message.Message):
    __slots__ = ("success", "message", "automatorId", "automatorState", "automatorEccPublicKey")
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSTATE_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORECCPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    success: bool
    message: str
    automatorId: int
    automatorState: AutomatorState
    automatorEccPublicKey: bytes
    def __init__(self, success: _Optional[bool] = ..., message: _Optional[str] = ..., automatorId: _Optional[int] = ..., automatorState: _Optional[_Union[AutomatorState, str]] = ..., automatorEccPublicKey: _Optional[bytes] = ...) -> None: ...

class AdminAutomatorSkillsRequest(_message.Message):
    __slots__ = ("automatorId",)
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    def __init__(self, automatorId: _Optional[int] = ...) -> None: ...

class AutomatorSkill(_message.Message):
    __slots__ = ("skillType", "name", "translatedName")
    SKILLTYPE_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    TRANSLATEDNAME_FIELD_NUMBER: _ClassVar[int]
    skillType: SkillType
    name: str
    translatedName: str
    def __init__(self, skillType: _Optional[_Union[SkillType, str]] = ..., name: _Optional[str] = ..., translatedName: _Optional[str] = ...) -> None: ...

class AdminAutomatorSkillsResponse(_message.Message):
    __slots__ = ("success", "message", "automatorSkills")
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORSKILLS_FIELD_NUMBER: _ClassVar[int]
    success: bool
    message: str
    automatorSkills: _containers.RepeatedCompositeFieldContainer[AutomatorSkill]
    def __init__(self, success: _Optional[bool] = ..., message: _Optional[str] = ..., automatorSkills: _Optional[_Iterable[_Union[AutomatorSkill, _Mapping]]] = ...) -> None: ...

class AdminResetAutomatorRequest(_message.Message):
    __slots__ = ("automatorId",)
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    def __init__(self, automatorId: _Optional[int] = ...) -> None: ...

class AdminInitializeAutomatorRequest(_message.Message):
    __slots__ = ("automatorId",)
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    def __init__(self, automatorId: _Optional[int] = ...) -> None: ...

class AdminAutomatorLogRequest(_message.Message):
    __slots__ = ("automatorId",)
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    def __init__(self, automatorId: _Optional[int] = ...) -> None: ...

class AdminAutomatorLogClearRequest(_message.Message):
    __slots__ = ("automatorId",)
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    def __init__(self, automatorId: _Optional[int] = ...) -> None: ...

class ApproveTeamsForUserRequest(_message.Message):
    __slots__ = ("automatorId", "ssoAuthenticationProtocolType", "authMessage", "email", "serverEccPublicKeyId", "ipAddress", "userPublicKey", "teamDescription", "isTesting", "isEccOnly", "userPublicKeyEcc")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    SSOAUTHENTICATIONPROTOCOLTYPE_FIELD_NUMBER: _ClassVar[int]
    AUTHMESSAGE_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    SERVERECCPUBLICKEYID_FIELD_NUMBER: _ClassVar[int]
    IPADDRESS_FIELD_NUMBER: _ClassVar[int]
    USERPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    TEAMDESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    ISTESTING_FIELD_NUMBER: _ClassVar[int]
    ISECCONLY_FIELD_NUMBER: _ClassVar[int]
    USERPUBLICKEYECC_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    ssoAuthenticationProtocolType: SsoAuthenticationProtocolType
    authMessage: str
    email: str
    serverEccPublicKeyId: int
    ipAddress: str
    userPublicKey: bytes
    teamDescription: _containers.RepeatedCompositeFieldContainer[TeamDescription]
    isTesting: bool
    isEccOnly: bool
    userPublicKeyEcc: bytes
    def __init__(self, automatorId: _Optional[int] = ..., ssoAuthenticationProtocolType: _Optional[_Union[SsoAuthenticationProtocolType, str]] = ..., authMessage: _Optional[str] = ..., email: _Optional[str] = ..., serverEccPublicKeyId: _Optional[int] = ..., ipAddress: _Optional[str] = ..., userPublicKey: _Optional[bytes] = ..., teamDescription: _Optional[_Iterable[_Union[TeamDescription, _Mapping]]] = ..., isTesting: _Optional[bool] = ..., isEccOnly: _Optional[bool] = ..., userPublicKeyEcc: _Optional[bytes] = ...) -> None: ...

class TeamDescription(_message.Message):
    __slots__ = ("teamUid", "teamName", "encryptedTeamKey", "encryptedTeamKeyType")
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    TEAMNAME_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMKEY_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMKEYTYPE_FIELD_NUMBER: _ClassVar[int]
    teamUid: bytes
    teamName: str
    encryptedTeamKey: bytes
    encryptedTeamKeyType: _enterprise_pb2.EncryptedKeyType
    def __init__(self, teamUid: _Optional[bytes] = ..., teamName: _Optional[str] = ..., encryptedTeamKey: _Optional[bytes] = ..., encryptedTeamKeyType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ...) -> None: ...

class ApproveTeamsForUserResponse(_message.Message):
    __slots__ = ("automatorId", "email", "message", "approveTeamResponse")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    APPROVETEAMRESPONSE_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    email: str
    message: str
    approveTeamResponse: _containers.RepeatedCompositeFieldContainer[ApproveOneTeamForUserResponse]
    def __init__(self, automatorId: _Optional[int] = ..., email: _Optional[str] = ..., message: _Optional[str] = ..., approveTeamResponse: _Optional[_Iterable[_Union[ApproveOneTeamForUserResponse, _Mapping]]] = ...) -> None: ...

class ApproveOneTeamForUserResponse(_message.Message):
    __slots__ = ("approved", "message", "teamUid", "teamName", "userEncryptedTeamKey", "userEncryptedTeamKeyType", "userEncryptedTeamKeyByEcc", "userEncryptedTeamKeyByEccType")
    APPROVED_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    TEAMNAME_FIELD_NUMBER: _ClassVar[int]
    USERENCRYPTEDTEAMKEY_FIELD_NUMBER: _ClassVar[int]
    USERENCRYPTEDTEAMKEYTYPE_FIELD_NUMBER: _ClassVar[int]
    USERENCRYPTEDTEAMKEYBYECC_FIELD_NUMBER: _ClassVar[int]
    USERENCRYPTEDTEAMKEYBYECCTYPE_FIELD_NUMBER: _ClassVar[int]
    approved: bool
    message: str
    teamUid: bytes
    teamName: str
    userEncryptedTeamKey: bytes
    userEncryptedTeamKeyType: _enterprise_pb2.EncryptedKeyType
    userEncryptedTeamKeyByEcc: bytes
    userEncryptedTeamKeyByEccType: _enterprise_pb2.EncryptedKeyType
    def __init__(self, approved: _Optional[bool] = ..., message: _Optional[str] = ..., teamUid: _Optional[bytes] = ..., teamName: _Optional[str] = ..., userEncryptedTeamKey: _Optional[bytes] = ..., userEncryptedTeamKeyType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ..., userEncryptedTeamKeyByEcc: _Optional[bytes] = ..., userEncryptedTeamKeyByEccType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ...) -> None: ...

class ApproveTeamsRequest(_message.Message):
    __slots__ = ("automatorId", "ssoAuthenticationProtocolType", "authMessage", "email", "serverEccPublicKeyId", "ipAddress", "teamDescription", "isEccOnly", "isTesting")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    SSOAUTHENTICATIONPROTOCOLTYPE_FIELD_NUMBER: _ClassVar[int]
    AUTHMESSAGE_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    SERVERECCPUBLICKEYID_FIELD_NUMBER: _ClassVar[int]
    IPADDRESS_FIELD_NUMBER: _ClassVar[int]
    TEAMDESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    ISECCONLY_FIELD_NUMBER: _ClassVar[int]
    ISTESTING_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    ssoAuthenticationProtocolType: SsoAuthenticationProtocolType
    authMessage: str
    email: str
    serverEccPublicKeyId: int
    ipAddress: str
    teamDescription: _containers.RepeatedCompositeFieldContainer[TeamDescription]
    isEccOnly: bool
    isTesting: bool
    def __init__(self, automatorId: _Optional[int] = ..., ssoAuthenticationProtocolType: _Optional[_Union[SsoAuthenticationProtocolType, str]] = ..., authMessage: _Optional[str] = ..., email: _Optional[str] = ..., serverEccPublicKeyId: _Optional[int] = ..., ipAddress: _Optional[str] = ..., teamDescription: _Optional[_Iterable[_Union[TeamDescription, _Mapping]]] = ..., isEccOnly: _Optional[bool] = ..., isTesting: _Optional[bool] = ...) -> None: ...

class ApproveTeamsResponse(_message.Message):
    __slots__ = ("automatorId", "message", "approveTeamResponse")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    APPROVETEAMRESPONSE_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    message: str
    approveTeamResponse: _containers.RepeatedCompositeFieldContainer[ApproveOneTeamResponse]
    def __init__(self, automatorId: _Optional[int] = ..., message: _Optional[str] = ..., approveTeamResponse: _Optional[_Iterable[_Union[ApproveOneTeamResponse, _Mapping]]] = ...) -> None: ...

class ApproveOneTeamResponse(_message.Message):
    __slots__ = ("approved", "message", "teamUid", "teamName", "encryptedTeamKeyCbc", "encryptedTeamKeyCbcType", "encryptedTeamKeyGcm", "encryptedTeamKeyGcmType", "teamPublicKeyRsa", "encryptedTeamPrivateKeyRsa", "encryptedTeamPrivateKeyRsaType", "teamPublicKeyEcc", "encryptedTeamPrivateKeyEcc", "encryptedTeamPrivateKeyEccType")
    APPROVED_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    TEAMNAME_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMKEYCBC_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMKEYCBCTYPE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMKEYGCM_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMKEYGCMTYPE_FIELD_NUMBER: _ClassVar[int]
    TEAMPUBLICKEYRSA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMPRIVATEKEYRSA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMPRIVATEKEYRSATYPE_FIELD_NUMBER: _ClassVar[int]
    TEAMPUBLICKEYECC_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMPRIVATEKEYECC_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTEAMPRIVATEKEYECCTYPE_FIELD_NUMBER: _ClassVar[int]
    approved: bool
    message: str
    teamUid: bytes
    teamName: str
    encryptedTeamKeyCbc: bytes
    encryptedTeamKeyCbcType: _enterprise_pb2.EncryptedKeyType
    encryptedTeamKeyGcm: bytes
    encryptedTeamKeyGcmType: _enterprise_pb2.EncryptedKeyType
    teamPublicKeyRsa: bytes
    encryptedTeamPrivateKeyRsa: bytes
    encryptedTeamPrivateKeyRsaType: _enterprise_pb2.EncryptedKeyType
    teamPublicKeyEcc: bytes
    encryptedTeamPrivateKeyEcc: bytes
    encryptedTeamPrivateKeyEccType: _enterprise_pb2.EncryptedKeyType
    def __init__(self, approved: _Optional[bool] = ..., message: _Optional[str] = ..., teamUid: _Optional[bytes] = ..., teamName: _Optional[str] = ..., encryptedTeamKeyCbc: _Optional[bytes] = ..., encryptedTeamKeyCbcType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ..., encryptedTeamKeyGcm: _Optional[bytes] = ..., encryptedTeamKeyGcmType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ..., teamPublicKeyRsa: _Optional[bytes] = ..., encryptedTeamPrivateKeyRsa: _Optional[bytes] = ..., encryptedTeamPrivateKeyRsaType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ..., teamPublicKeyEcc: _Optional[bytes] = ..., encryptedTeamPrivateKeyEcc: _Optional[bytes] = ..., encryptedTeamPrivateKeyEccType: _Optional[_Union[_enterprise_pb2.EncryptedKeyType, str]] = ...) -> None: ...

class SSLCertificateInfo(_message.Message):
    __slots__ = ("automatorId", "hostUrl", "subject", "issuer", "issuedOn", "expiresOn", "checkedOn")
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    HOSTURL_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_FIELD_NUMBER: _ClassVar[int]
    ISSUER_FIELD_NUMBER: _ClassVar[int]
    ISSUEDON_FIELD_NUMBER: _ClassVar[int]
    EXPIRESON_FIELD_NUMBER: _ClassVar[int]
    CHECKEDON_FIELD_NUMBER: _ClassVar[int]
    automatorId: int
    hostUrl: str
    subject: str
    issuer: str
    issuedOn: int
    expiresOn: int
    checkedOn: int
    def __init__(self, automatorId: _Optional[int] = ..., hostUrl: _Optional[str] = ..., subject: _Optional[str] = ..., issuer: _Optional[str] = ..., issuedOn: _Optional[int] = ..., expiresOn: _Optional[int] = ..., checkedOn: _Optional[int] = ...) -> None: ...

class SignedRequest(_message.Message):
    __slots__ = ("payload", "signature")
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    payload: bytes
    signature: bytes
    def __init__(self, payload: _Optional[bytes] = ..., signature: _Optional[bytes] = ...) -> None: ...

class SignedResponse(_message.Message):
    __slots__ = ("payload", "signature")
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    payload: bytes
    signature: bytes
    def __init__(self, payload: _Optional[bytes] = ..., signature: _Optional[bytes] = ...) -> None: ...

class ReportResponse(_message.Message):
    __slots__ = ("reportSessionId", "preliminaryReport", "reportPage", "filterSuggestions", "error")
    REPORTSESSIONID_FIELD_NUMBER: _ClassVar[int]
    PRELIMINARYREPORT_FIELD_NUMBER: _ClassVar[int]
    REPORTPAGE_FIELD_NUMBER: _ClassVar[int]
    FILTERSUGGESTIONS_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    reportSessionId: str
    preliminaryReport: PreliminaryAdHocReportResponse
    reportPage: AdHocReportPageResponse
    filterSuggestions: AdHocFilterSuggestionsResponse
    error: ErrorResponse
    def __init__(self, reportSessionId: _Optional[str] = ..., preliminaryReport: _Optional[_Union[PreliminaryAdHocReportResponse, _Mapping]] = ..., reportPage: _Optional[_Union[AdHocReportPageResponse, _Mapping]] = ..., filterSuggestions: _Optional[_Union[AdHocFilterSuggestionsResponse, _Mapping]] = ..., error: _Optional[_Union[ErrorResponse, _Mapping]] = ...) -> None: ...

class ReportRequestHeader(_message.Message):
    __slots__ = ("reportSessionId", "timestamp", "encryptedTransmissionKey")
    REPORTSESSIONID_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTRANSMISSIONKEY_FIELD_NUMBER: _ClassVar[int]
    reportSessionId: str
    timestamp: int
    encryptedTransmissionKey: bytes
    def __init__(self, reportSessionId: _Optional[str] = ..., timestamp: _Optional[int] = ..., encryptedTransmissionKey: _Optional[bytes] = ...) -> None: ...

class PreliminaryAdHocReportRequest(_message.Message):
    __slots__ = ("header", "criteria", "encryptedFilters")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    CRITERIA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDFILTERS_FIELD_NUMBER: _ClassVar[int]
    header: ReportRequestHeader
    criteria: AdHocReportCriteria
    encryptedFilters: bytes
    def __init__(self, header: _Optional[_Union[ReportRequestHeader, _Mapping]] = ..., criteria: _Optional[_Union[AdHocReportCriteria, _Mapping]] = ..., encryptedFilters: _Optional[bytes] = ...) -> None: ...

class PreliminaryAdHocReportResponse(_message.Message):
    __slots__ = ("reportSessionId", "counts")
    REPORTSESSIONID_FIELD_NUMBER: _ClassVar[int]
    COUNTS_FIELD_NUMBER: _ClassVar[int]
    reportSessionId: str
    counts: CategoricalCounts
    def __init__(self, reportSessionId: _Optional[str] = ..., counts: _Optional[_Union[CategoricalCounts, _Mapping]] = ...) -> None: ...

class AdHocFilterSuggestionsRequest(_message.Message):
    __slots__ = ("header", "encryptedPayload", "nodeIds")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDPAYLOAD_FIELD_NUMBER: _ClassVar[int]
    NODEIDS_FIELD_NUMBER: _ClassVar[int]
    header: ReportRequestHeader
    encryptedPayload: bytes
    nodeIds: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, header: _Optional[_Union[ReportRequestHeader, _Mapping]] = ..., encryptedPayload: _Optional[bytes] = ..., nodeIds: _Optional[_Iterable[int]] = ...) -> None: ...

class AdHocFilterSuggestionsResponse(_message.Message):
    __slots__ = ("reportSessionId", "suggestions")
    REPORTSESSIONID_FIELD_NUMBER: _ClassVar[int]
    SUGGESTIONS_FIELD_NUMBER: _ClassVar[int]
    reportSessionId: str
    suggestions: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, reportSessionId: _Optional[str] = ..., suggestions: _Optional[_Iterable[str]] = ...) -> None: ...

class FieldSuggestionsPayload(_message.Message):
    __slots__ = ("field", "prefix", "maxResults")
    FIELD_FIELD_NUMBER: _ClassVar[int]
    PREFIX_FIELD_NUMBER: _ClassVar[int]
    MAXRESULTS_FIELD_NUMBER: _ClassVar[int]
    field: SuggestionField
    prefix: str
    maxResults: int
    def __init__(self, field: _Optional[_Union[SuggestionField, str]] = ..., prefix: _Optional[str] = ..., maxResults: _Optional[int] = ...) -> None: ...

class AdHocReportPageRequest(_message.Message):
    __slots__ = ("header", "criteria", "encryptedFilters", "requestType", "pageNumber", "pageSize", "continuationToken")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    CRITERIA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDFILTERS_FIELD_NUMBER: _ClassVar[int]
    REQUESTTYPE_FIELD_NUMBER: _ClassVar[int]
    PAGENUMBER_FIELD_NUMBER: _ClassVar[int]
    PAGESIZE_FIELD_NUMBER: _ClassVar[int]
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    header: ReportRequestHeader
    criteria: AdHocReportCriteria
    encryptedFilters: bytes
    requestType: AdHocReportRequestType
    pageNumber: int
    pageSize: int
    continuationToken: bytes
    def __init__(self, header: _Optional[_Union[ReportRequestHeader, _Mapping]] = ..., criteria: _Optional[_Union[AdHocReportCriteria, _Mapping]] = ..., encryptedFilters: _Optional[bytes] = ..., requestType: _Optional[_Union[AdHocReportRequestType, str]] = ..., pageNumber: _Optional[int] = ..., pageSize: _Optional[int] = ..., continuationToken: _Optional[bytes] = ...) -> None: ...

class AdHocReportPageResponse(_message.Message):
    __slots__ = ("reportSessionId", "payload", "pageNumber")
    REPORTSESSIONID_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    PAGENUMBER_FIELD_NUMBER: _ClassVar[int]
    reportSessionId: str
    payload: AdHocReportPagePayload
    pageNumber: int
    def __init__(self, reportSessionId: _Optional[str] = ..., payload: _Optional[_Union[AdHocReportPagePayload, _Mapping]] = ..., pageNumber: _Optional[int] = ...) -> None: ...

class AutomatorSyncDownRequest(_message.Message):
    __slots__ = ("header", "automatorId", "enterpriseId", "records", "users", "nodes", "folders", "teams", "recordSharingEdges", "teamSharingEdges", "ksmApps", "pamConfigs", "pamResourceWorkflows", "removedEntities", "continuationToken", "isFullSync", "hasMore")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    AUTOMATORID_FIELD_NUMBER: _ClassVar[int]
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    RECORDS_FIELD_NUMBER: _ClassVar[int]
    USERS_FIELD_NUMBER: _ClassVar[int]
    NODES_FIELD_NUMBER: _ClassVar[int]
    FOLDERS_FIELD_NUMBER: _ClassVar[int]
    TEAMS_FIELD_NUMBER: _ClassVar[int]
    RECORDSHARINGEDGES_FIELD_NUMBER: _ClassVar[int]
    TEAMSHARINGEDGES_FIELD_NUMBER: _ClassVar[int]
    KSMAPPS_FIELD_NUMBER: _ClassVar[int]
    PAMCONFIGS_FIELD_NUMBER: _ClassVar[int]
    PAMRESOURCEWORKFLOWS_FIELD_NUMBER: _ClassVar[int]
    REMOVEDENTITIES_FIELD_NUMBER: _ClassVar[int]
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    ISFULLSYNC_FIELD_NUMBER: _ClassVar[int]
    HASMORE_FIELD_NUMBER: _ClassVar[int]
    header: ReportRequestHeader
    automatorId: int
    enterpriseId: int
    records: _containers.RepeatedCompositeFieldContainer[RecordSyncData]
    users: _containers.RepeatedCompositeFieldContainer[UserSyncData]
    nodes: _containers.RepeatedCompositeFieldContainer[NodeSyncData]
    folders: _containers.RepeatedCompositeFieldContainer[FolderSyncData]
    teams: _containers.RepeatedCompositeFieldContainer[TeamSyncData]
    recordSharingEdges: _containers.RepeatedCompositeFieldContainer[RecordSharingEdge]
    teamSharingEdges: _containers.RepeatedCompositeFieldContainer[TeamSharingEdge]
    ksmApps: _containers.RepeatedCompositeFieldContainer[KsmAppSyncData]
    pamConfigs: _containers.RepeatedCompositeFieldContainer[PamConfigSyncData]
    pamResourceWorkflows: _containers.RepeatedCompositeFieldContainer[PamWorkflowSyncData]
    removedEntities: _containers.RepeatedCompositeFieldContainer[RemovedEntity]
    continuationToken: bytes
    isFullSync: bool
    hasMore: bool
    def __init__(self, header: _Optional[_Union[ReportRequestHeader, _Mapping]] = ..., automatorId: _Optional[int] = ..., enterpriseId: _Optional[int] = ..., records: _Optional[_Iterable[_Union[RecordSyncData, _Mapping]]] = ..., users: _Optional[_Iterable[_Union[UserSyncData, _Mapping]]] = ..., nodes: _Optional[_Iterable[_Union[NodeSyncData, _Mapping]]] = ..., folders: _Optional[_Iterable[_Union[FolderSyncData, _Mapping]]] = ..., teams: _Optional[_Iterable[_Union[TeamSyncData, _Mapping]]] = ..., recordSharingEdges: _Optional[_Iterable[_Union[RecordSharingEdge, _Mapping]]] = ..., teamSharingEdges: _Optional[_Iterable[_Union[TeamSharingEdge, _Mapping]]] = ..., ksmApps: _Optional[_Iterable[_Union[KsmAppSyncData, _Mapping]]] = ..., pamConfigs: _Optional[_Iterable[_Union[PamConfigSyncData, _Mapping]]] = ..., pamResourceWorkflows: _Optional[_Iterable[_Union[PamWorkflowSyncData, _Mapping]]] = ..., removedEntities: _Optional[_Iterable[_Union[RemovedEntity, _Mapping]]] = ..., continuationToken: _Optional[bytes] = ..., isFullSync: _Optional[bool] = ..., hasMore: _Optional[bool] = ...) -> None: ...

class AutomatorSyncDownResponse(_message.Message):
    __slots__ = ("continuationToken",)
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    continuationToken: bytes
    def __init__(self, continuationToken: _Optional[bytes] = ...) -> None: ...

class RecordSharingInfoRequest(_message.Message):
    __slots__ = ("recordUid",)
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    def __init__(self, recordUid: _Optional[bytes] = ...) -> None: ...

class RecordSharingInfoResponse(_message.Message):
    __slots__ = ("sharedUsers", "sharedTeams")
    SHAREDUSERS_FIELD_NUMBER: _ClassVar[int]
    SHAREDTEAMS_FIELD_NUMBER: _ClassVar[int]
    sharedUsers: _containers.RepeatedCompositeFieldContainer[SharedUser]
    sharedTeams: _containers.RepeatedCompositeFieldContainer[SharedTeam]
    def __init__(self, sharedUsers: _Optional[_Iterable[_Union[SharedUser, _Mapping]]] = ..., sharedTeams: _Optional[_Iterable[_Union[SharedTeam, _Mapping]]] = ...) -> None: ...

class AdHocReportCriteria(_message.Message):
    __slots__ = ("nodeIds", "reportType", "enterpriseUserIds", "teamUids", "identityTypes")
    NODEIDS_FIELD_NUMBER: _ClassVar[int]
    REPORTTYPE_FIELD_NUMBER: _ClassVar[int]
    ENTERPRISEUSERIDS_FIELD_NUMBER: _ClassVar[int]
    TEAMUIDS_FIELD_NUMBER: _ClassVar[int]
    IDENTITYTYPES_FIELD_NUMBER: _ClassVar[int]
    nodeIds: _containers.RepeatedScalarFieldContainer[int]
    reportType: ReportType
    enterpriseUserIds: _containers.RepeatedScalarFieldContainer[int]
    teamUids: _containers.RepeatedScalarFieldContainer[bytes]
    identityTypes: _containers.RepeatedScalarFieldContainer[IdentityType]
    def __init__(self, nodeIds: _Optional[_Iterable[int]] = ..., reportType: _Optional[_Union[ReportType, str]] = ..., enterpriseUserIds: _Optional[_Iterable[int]] = ..., teamUids: _Optional[_Iterable[bytes]] = ..., identityTypes: _Optional[_Iterable[_Union[IdentityType, str]]] = ...) -> None: ...

class AdHocReportFilters(_message.Message):
    __slots__ = ("recordTypes", "hasBreachWatch", "passwordStrengths", "hasAttachments", "inTrash", "hasPasskey", "hasTotp", "lastPasswordChangeRange", "lastUnsharedRange", "titleContains", "urlContains", "hostnameContains", "usernameContains")
    RECORDTYPES_FIELD_NUMBER: _ClassVar[int]
    HASBREACHWATCH_FIELD_NUMBER: _ClassVar[int]
    PASSWORDSTRENGTHS_FIELD_NUMBER: _ClassVar[int]
    HASATTACHMENTS_FIELD_NUMBER: _ClassVar[int]
    INTRASH_FIELD_NUMBER: _ClassVar[int]
    HASPASSKEY_FIELD_NUMBER: _ClassVar[int]
    HASTOTP_FIELD_NUMBER: _ClassVar[int]
    LASTPASSWORDCHANGERANGE_FIELD_NUMBER: _ClassVar[int]
    LASTUNSHAREDRANGE_FIELD_NUMBER: _ClassVar[int]
    TITLECONTAINS_FIELD_NUMBER: _ClassVar[int]
    URLCONTAINS_FIELD_NUMBER: _ClassVar[int]
    HOSTNAMECONTAINS_FIELD_NUMBER: _ClassVar[int]
    USERNAMECONTAINS_FIELD_NUMBER: _ClassVar[int]
    recordTypes: _containers.RepeatedScalarFieldContainer[str]
    hasBreachWatch: bool
    passwordStrengths: _containers.RepeatedScalarFieldContainer[PasswordStrength]
    hasAttachments: bool
    inTrash: bool
    hasPasskey: bool
    hasTotp: bool
    lastPasswordChangeRange: DateRange
    lastUnsharedRange: DateRange
    titleContains: str
    urlContains: str
    hostnameContains: str
    usernameContains: str
    def __init__(self, recordTypes: _Optional[_Iterable[str]] = ..., hasBreachWatch: _Optional[bool] = ..., passwordStrengths: _Optional[_Iterable[_Union[PasswordStrength, str]]] = ..., hasAttachments: _Optional[bool] = ..., inTrash: _Optional[bool] = ..., hasPasskey: _Optional[bool] = ..., hasTotp: _Optional[bool] = ..., lastPasswordChangeRange: _Optional[_Union[DateRange, _Mapping]] = ..., lastUnsharedRange: _Optional[_Union[DateRange, _Mapping]] = ..., titleContains: _Optional[str] = ..., urlContains: _Optional[str] = ..., hostnameContains: _Optional[str] = ..., usernameContains: _Optional[str] = ...) -> None: ...

class DateRange(_message.Message):
    __slots__ = ("startTimestamp", "endTimestamp")
    STARTTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    ENDTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    startTimestamp: int
    endTimestamp: int
    def __init__(self, startTimestamp: _Optional[int] = ..., endTimestamp: _Optional[int] = ...) -> None: ...

class CategoricalCounts(_message.Message):
    __slots__ = ("totalRecords", "recordTypeCounts", "passwordStrengthCounts", "hasBreachWatchCount", "hasPasskeyCount", "hasTotpCount", "hasAttachmentsCount", "inTrashCount", "identityTypeCounts", "totalUsers")
    class RecordTypeCountsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: int
        def __init__(self, key: _Optional[str] = ..., value: _Optional[int] = ...) -> None: ...
    class PasswordStrengthCountsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: int
        def __init__(self, key: _Optional[str] = ..., value: _Optional[int] = ...) -> None: ...
    class IdentityTypeCountsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: int
        def __init__(self, key: _Optional[str] = ..., value: _Optional[int] = ...) -> None: ...
    TOTALRECORDS_FIELD_NUMBER: _ClassVar[int]
    RECORDTYPECOUNTS_FIELD_NUMBER: _ClassVar[int]
    PASSWORDSTRENGTHCOUNTS_FIELD_NUMBER: _ClassVar[int]
    HASBREACHWATCHCOUNT_FIELD_NUMBER: _ClassVar[int]
    HASPASSKEYCOUNT_FIELD_NUMBER: _ClassVar[int]
    HASTOTPCOUNT_FIELD_NUMBER: _ClassVar[int]
    HASATTACHMENTSCOUNT_FIELD_NUMBER: _ClassVar[int]
    INTRASHCOUNT_FIELD_NUMBER: _ClassVar[int]
    IDENTITYTYPECOUNTS_FIELD_NUMBER: _ClassVar[int]
    TOTALUSERS_FIELD_NUMBER: _ClassVar[int]
    totalRecords: int
    recordTypeCounts: _containers.ScalarMap[str, int]
    passwordStrengthCounts: _containers.ScalarMap[str, int]
    hasBreachWatchCount: int
    hasPasskeyCount: int
    hasTotpCount: int
    hasAttachmentsCount: int
    inTrashCount: int
    identityTypeCounts: _containers.ScalarMap[str, int]
    totalUsers: int
    def __init__(self, totalRecords: _Optional[int] = ..., recordTypeCounts: _Optional[_Mapping[str, int]] = ..., passwordStrengthCounts: _Optional[_Mapping[str, int]] = ..., hasBreachWatchCount: _Optional[int] = ..., hasPasskeyCount: _Optional[int] = ..., hasTotpCount: _Optional[int] = ..., hasAttachmentsCount: _Optional[int] = ..., inTrashCount: _Optional[int] = ..., identityTypeCounts: _Optional[_Mapping[str, int]] = ..., totalUsers: _Optional[int] = ...) -> None: ...

class AdHocReportPagePayload(_message.Message):
    __slots__ = ("records", "continuationToken", "hasMore", "pageNumber", "users")
    RECORDS_FIELD_NUMBER: _ClassVar[int]
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    HASMORE_FIELD_NUMBER: _ClassVar[int]
    PAGENUMBER_FIELD_NUMBER: _ClassVar[int]
    USERS_FIELD_NUMBER: _ClassVar[int]
    records: _containers.RepeatedCompositeFieldContainer[AdHocReportRecord]
    continuationToken: bytes
    hasMore: bool
    pageNumber: int
    users: _containers.RepeatedCompositeFieldContainer[UserReportRow]
    def __init__(self, records: _Optional[_Iterable[_Union[AdHocReportRecord, _Mapping]]] = ..., continuationToken: _Optional[bytes] = ..., hasMore: _Optional[bool] = ..., pageNumber: _Optional[int] = ..., users: _Optional[_Iterable[_Union[UserReportRow, _Mapping]]] = ...) -> None: ...

class AdHocReportRecord(_message.Message):
    __slots__ = ("recordUid", "nodeName", "nodeId", "title", "recordType", "url", "hasAttachments", "inTrash", "hasBreachWatch", "passwordStrength", "ownerUsername", "ownerFullName", "ownerJobTitle", "ownerIdentityType", "linkedRecordUids", "recordUsername", "hasPasskey", "hasTotp", "ksmApplications", "secretsLastUpdate", "lastChangedUsername", "lastChangedAccountUid", "hostname", "rotationPort", "connectionPort", "tunnelingPort", "parentFolderNames", "lastUnsharedTimestamp", "trashcanOwnerAccountUids")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    NODENAME_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    TITLE_FIELD_NUMBER: _ClassVar[int]
    RECORDTYPE_FIELD_NUMBER: _ClassVar[int]
    URL_FIELD_NUMBER: _ClassVar[int]
    HASATTACHMENTS_FIELD_NUMBER: _ClassVar[int]
    INTRASH_FIELD_NUMBER: _ClassVar[int]
    HASBREACHWATCH_FIELD_NUMBER: _ClassVar[int]
    PASSWORDSTRENGTH_FIELD_NUMBER: _ClassVar[int]
    OWNERUSERNAME_FIELD_NUMBER: _ClassVar[int]
    OWNERFULLNAME_FIELD_NUMBER: _ClassVar[int]
    OWNERJOBTITLE_FIELD_NUMBER: _ClassVar[int]
    OWNERIDENTITYTYPE_FIELD_NUMBER: _ClassVar[int]
    LINKEDRECORDUIDS_FIELD_NUMBER: _ClassVar[int]
    RECORDUSERNAME_FIELD_NUMBER: _ClassVar[int]
    HASPASSKEY_FIELD_NUMBER: _ClassVar[int]
    HASTOTP_FIELD_NUMBER: _ClassVar[int]
    KSMAPPLICATIONS_FIELD_NUMBER: _ClassVar[int]
    SECRETSLASTUPDATE_FIELD_NUMBER: _ClassVar[int]
    LASTCHANGEDUSERNAME_FIELD_NUMBER: _ClassVar[int]
    LASTCHANGEDACCOUNTUID_FIELD_NUMBER: _ClassVar[int]
    HOSTNAME_FIELD_NUMBER: _ClassVar[int]
    ROTATIONPORT_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONPORT_FIELD_NUMBER: _ClassVar[int]
    TUNNELINGPORT_FIELD_NUMBER: _ClassVar[int]
    PARENTFOLDERNAMES_FIELD_NUMBER: _ClassVar[int]
    LASTUNSHAREDTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    TRASHCANOWNERACCOUNTUIDS_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    nodeName: str
    nodeId: int
    title: str
    recordType: str
    url: str
    hasAttachments: bool
    inTrash: bool
    hasBreachWatch: bool
    passwordStrength: PasswordStrength
    ownerUsername: str
    ownerFullName: str
    ownerJobTitle: str
    ownerIdentityType: IdentityType
    linkedRecordUids: _containers.RepeatedScalarFieldContainer[bytes]
    recordUsername: str
    hasPasskey: bool
    hasTotp: bool
    ksmApplications: _containers.RepeatedCompositeFieldContainer[KsmApplication]
    secretsLastUpdate: _containers.RepeatedCompositeFieldContainer[SecretUpdate]
    lastChangedUsername: str
    lastChangedAccountUid: bytes
    hostname: str
    rotationPort: str
    connectionPort: str
    tunnelingPort: str
    parentFolderNames: _containers.RepeatedCompositeFieldContainer[FolderInfo]
    lastUnsharedTimestamp: int
    trashcanOwnerAccountUids: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, recordUid: _Optional[bytes] = ..., nodeName: _Optional[str] = ..., nodeId: _Optional[int] = ..., title: _Optional[str] = ..., recordType: _Optional[str] = ..., url: _Optional[str] = ..., hasAttachments: _Optional[bool] = ..., inTrash: _Optional[bool] = ..., hasBreachWatch: _Optional[bool] = ..., passwordStrength: _Optional[_Union[PasswordStrength, str]] = ..., ownerUsername: _Optional[str] = ..., ownerFullName: _Optional[str] = ..., ownerJobTitle: _Optional[str] = ..., ownerIdentityType: _Optional[_Union[IdentityType, str]] = ..., linkedRecordUids: _Optional[_Iterable[bytes]] = ..., recordUsername: _Optional[str] = ..., hasPasskey: _Optional[bool] = ..., hasTotp: _Optional[bool] = ..., ksmApplications: _Optional[_Iterable[_Union[KsmApplication, _Mapping]]] = ..., secretsLastUpdate: _Optional[_Iterable[_Union[SecretUpdate, _Mapping]]] = ..., lastChangedUsername: _Optional[str] = ..., lastChangedAccountUid: _Optional[bytes] = ..., hostname: _Optional[str] = ..., rotationPort: _Optional[str] = ..., connectionPort: _Optional[str] = ..., tunnelingPort: _Optional[str] = ..., parentFolderNames: _Optional[_Iterable[_Union[FolderInfo, _Mapping]]] = ..., lastUnsharedTimestamp: _Optional[int] = ..., trashcanOwnerAccountUids: _Optional[_Iterable[bytes]] = ...) -> None: ...

class UserReportRow(_message.Message):
    __slots__ = ("enterpriseUserId", "fullName", "email", "jobTitle", "accessibleRecordCount", "identityType")
    ENTERPRISEUSERID_FIELD_NUMBER: _ClassVar[int]
    FULLNAME_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    JOBTITLE_FIELD_NUMBER: _ClassVar[int]
    ACCESSIBLERECORDCOUNT_FIELD_NUMBER: _ClassVar[int]
    IDENTITYTYPE_FIELD_NUMBER: _ClassVar[int]
    enterpriseUserId: int
    fullName: str
    email: str
    jobTitle: str
    accessibleRecordCount: int
    identityType: IdentityType
    def __init__(self, enterpriseUserId: _Optional[int] = ..., fullName: _Optional[str] = ..., email: _Optional[str] = ..., jobTitle: _Optional[str] = ..., accessibleRecordCount: _Optional[int] = ..., identityType: _Optional[_Union[IdentityType, str]] = ...) -> None: ...

class KsmApplication(_message.Message):
    __slots__ = ("uid", "name")
    UID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    uid: bytes
    name: str
    def __init__(self, uid: _Optional[bytes] = ..., name: _Optional[str] = ...) -> None: ...

class SecretUpdate(_message.Message):
    __slots__ = ("secretName", "lastUpdatedTimestamp")
    SECRETNAME_FIELD_NUMBER: _ClassVar[int]
    LASTUPDATEDTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    secretName: str
    lastUpdatedTimestamp: int
    def __init__(self, secretName: _Optional[str] = ..., lastUpdatedTimestamp: _Optional[int] = ...) -> None: ...

class FolderInfo(_message.Message):
    __slots__ = ("encryptedName", "level")
    ENCRYPTEDNAME_FIELD_NUMBER: _ClassVar[int]
    LEVEL_FIELD_NUMBER: _ClassVar[int]
    encryptedName: bytes
    level: int
    def __init__(self, encryptedName: _Optional[bytes] = ..., level: _Optional[int] = ...) -> None: ...

class RecordSyncData(_message.Message):
    __slots__ = ("recordUid", "nodeId", "recordKeyType", "encryptedAuditData", "encryptedSecurityData", "ownerEnterpriseUserId", "hasAttachments", "inTrash", "lastUnsharedTimestamp", "trashcanOwnerAccountUids")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    RECORDKEYTYPE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDAUDITDATA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDSECURITYDATA_FIELD_NUMBER: _ClassVar[int]
    OWNERENTERPRISEUSERID_FIELD_NUMBER: _ClassVar[int]
    HASATTACHMENTS_FIELD_NUMBER: _ClassVar[int]
    INTRASH_FIELD_NUMBER: _ClassVar[int]
    LASTUNSHAREDTIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    TRASHCANOWNERACCOUNTUIDS_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    nodeId: int
    recordKeyType: _record_pb2.RecordKeyType
    encryptedAuditData: bytes
    encryptedSecurityData: bytes
    ownerEnterpriseUserId: int
    hasAttachments: bool
    inTrash: bool
    lastUnsharedTimestamp: int
    trashcanOwnerAccountUids: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, recordUid: _Optional[bytes] = ..., nodeId: _Optional[int] = ..., recordKeyType: _Optional[_Union[_record_pb2.RecordKeyType, str]] = ..., encryptedAuditData: _Optional[bytes] = ..., encryptedSecurityData: _Optional[bytes] = ..., ownerEnterpriseUserId: _Optional[int] = ..., hasAttachments: _Optional[bool] = ..., inTrash: _Optional[bool] = ..., lastUnsharedTimestamp: _Optional[int] = ..., trashcanOwnerAccountUids: _Optional[_Iterable[bytes]] = ...) -> None: ...

class UserSyncData(_message.Message):
    __slots__ = ("enterpriseUserId", "accountUid", "email", "nodeId", "fullName", "jobTitle", "identityType")
    ENTERPRISEUSERID_FIELD_NUMBER: _ClassVar[int]
    ACCOUNTUID_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    FULLNAME_FIELD_NUMBER: _ClassVar[int]
    JOBTITLE_FIELD_NUMBER: _ClassVar[int]
    IDENTITYTYPE_FIELD_NUMBER: _ClassVar[int]
    enterpriseUserId: int
    accountUid: bytes
    email: str
    nodeId: int
    fullName: str
    jobTitle: str
    identityType: IdentityType
    def __init__(self, enterpriseUserId: _Optional[int] = ..., accountUid: _Optional[bytes] = ..., email: _Optional[str] = ..., nodeId: _Optional[int] = ..., fullName: _Optional[str] = ..., jobTitle: _Optional[str] = ..., identityType: _Optional[_Union[IdentityType, str]] = ...) -> None: ...

class NodeSyncData(_message.Message):
    __slots__ = ("nodeId", "parentNodeId", "encryptedName")
    NODEID_FIELD_NUMBER: _ClassVar[int]
    PARENTNODEID_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDNAME_FIELD_NUMBER: _ClassVar[int]
    nodeId: int
    parentNodeId: int
    encryptedName: bytes
    def __init__(self, nodeId: _Optional[int] = ..., parentNodeId: _Optional[int] = ..., encryptedName: _Optional[bytes] = ...) -> None: ...

class FolderSyncData(_message.Message):
    __slots__ = ("folderUid", "parentFolderUid", "nodeId", "encryptedName")
    FOLDERUID_FIELD_NUMBER: _ClassVar[int]
    PARENTFOLDERUID_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDNAME_FIELD_NUMBER: _ClassVar[int]
    folderUid: bytes
    parentFolderUid: bytes
    nodeId: int
    encryptedName: bytes
    def __init__(self, folderUid: _Optional[bytes] = ..., parentFolderUid: _Optional[bytes] = ..., nodeId: _Optional[int] = ..., encryptedName: _Optional[bytes] = ...) -> None: ...

class TeamSyncData(_message.Message):
    __slots__ = ("teamUid", "nodeId", "encryptedName")
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDNAME_FIELD_NUMBER: _ClassVar[int]
    teamUid: bytes
    nodeId: int
    encryptedName: bytes
    def __init__(self, teamUid: _Optional[bytes] = ..., nodeId: _Optional[int] = ..., encryptedName: _Optional[bytes] = ...) -> None: ...

class RecordSharingEdge(_message.Message):
    __slots__ = ("recordUid", "granteeUid", "granteeIsTeam", "permissions")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    GRANTEEUID_FIELD_NUMBER: _ClassVar[int]
    GRANTEEISTEAM_FIELD_NUMBER: _ClassVar[int]
    PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    granteeUid: bytes
    granteeIsTeam: bool
    permissions: int
    def __init__(self, recordUid: _Optional[bytes] = ..., granteeUid: _Optional[bytes] = ..., granteeIsTeam: _Optional[bool] = ..., permissions: _Optional[int] = ...) -> None: ...

class TeamSharingEdge(_message.Message):
    __slots__ = ("teamUid", "accountUid")
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    ACCOUNTUID_FIELD_NUMBER: _ClassVar[int]
    teamUid: bytes
    accountUid: bytes
    def __init__(self, teamUid: _Optional[bytes] = ..., accountUid: _Optional[bytes] = ...) -> None: ...

class KsmAppSyncData(_message.Message):
    __slots__ = ("appUid", "recordUid", "name")
    APPUID_FIELD_NUMBER: _ClassVar[int]
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    appUid: bytes
    recordUid: bytes
    name: str
    def __init__(self, appUid: _Optional[bytes] = ..., recordUid: _Optional[bytes] = ..., name: _Optional[str] = ...) -> None: ...

class PamConfigSyncData(_message.Message):
    __slots__ = ("configUid", "name", "nodeId", "controllerUid", "networkUid", "connections", "portForwards", "remoteBrowserIsolation", "sessionRecording", "typescriptRecording", "aiEnabled", "aiSessionTerminate", "rotation")
    CONFIGUID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    NODEID_FIELD_NUMBER: _ClassVar[int]
    CONTROLLERUID_FIELD_NUMBER: _ClassVar[int]
    NETWORKUID_FIELD_NUMBER: _ClassVar[int]
    CONNECTIONS_FIELD_NUMBER: _ClassVar[int]
    PORTFORWARDS_FIELD_NUMBER: _ClassVar[int]
    REMOTEBROWSERISOLATION_FIELD_NUMBER: _ClassVar[int]
    SESSIONRECORDING_FIELD_NUMBER: _ClassVar[int]
    TYPESCRIPTRECORDING_FIELD_NUMBER: _ClassVar[int]
    AIENABLED_FIELD_NUMBER: _ClassVar[int]
    AISESSIONTERMINATE_FIELD_NUMBER: _ClassVar[int]
    ROTATION_FIELD_NUMBER: _ClassVar[int]
    configUid: bytes
    name: str
    nodeId: int
    controllerUid: bytes
    networkUid: bytes
    connections: bool
    portForwards: bool
    remoteBrowserIsolation: bool
    sessionRecording: bool
    typescriptRecording: bool
    aiEnabled: bool
    aiSessionTerminate: bool
    rotation: bool
    def __init__(self, configUid: _Optional[bytes] = ..., name: _Optional[str] = ..., nodeId: _Optional[int] = ..., controllerUid: _Optional[bytes] = ..., networkUid: _Optional[bytes] = ..., connections: _Optional[bool] = ..., portForwards: _Optional[bool] = ..., remoteBrowserIsolation: _Optional[bool] = ..., sessionRecording: _Optional[bool] = ..., typescriptRecording: _Optional[bool] = ..., aiEnabled: _Optional[bool] = ..., aiSessionTerminate: _Optional[bool] = ..., rotation: _Optional[bool] = ...) -> None: ...

class PamWorkflowSyncData(_message.Message):
    __slots__ = ("recordUid", "config")
    RECORDUID_FIELD_NUMBER: _ClassVar[int]
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    recordUid: bytes
    config: _workflow_pb2.WorkflowConfig
    def __init__(self, recordUid: _Optional[bytes] = ..., config: _Optional[_Union[_workflow_pb2.WorkflowConfig, _Mapping]] = ...) -> None: ...

class RemovedEntity(_message.Message):
    __slots__ = ("entityType", "entityUid")
    ENTITYTYPE_FIELD_NUMBER: _ClassVar[int]
    ENTITYUID_FIELD_NUMBER: _ClassVar[int]
    entityType: EntityType
    entityUid: bytes
    def __init__(self, entityType: _Optional[_Union[EntityType, str]] = ..., entityUid: _Optional[bytes] = ...) -> None: ...

class SharedUser(_message.Message):
    __slots__ = ("accountUid", "email", "fullName", "jobTitle", "permissions", "identityType")
    ACCOUNTUID_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    FULLNAME_FIELD_NUMBER: _ClassVar[int]
    JOBTITLE_FIELD_NUMBER: _ClassVar[int]
    PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    IDENTITYTYPE_FIELD_NUMBER: _ClassVar[int]
    accountUid: bytes
    email: str
    fullName: str
    jobTitle: str
    permissions: int
    identityType: IdentityType
    def __init__(self, accountUid: _Optional[bytes] = ..., email: _Optional[str] = ..., fullName: _Optional[str] = ..., jobTitle: _Optional[str] = ..., permissions: _Optional[int] = ..., identityType: _Optional[_Union[IdentityType, str]] = ...) -> None: ...

class SharedTeam(_message.Message):
    __slots__ = ("teamUid", "name", "permissions")
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    teamUid: bytes
    name: str
    permissions: int
    def __init__(self, teamUid: _Optional[bytes] = ..., name: _Optional[str] = ..., permissions: _Optional[int] = ...) -> None: ...

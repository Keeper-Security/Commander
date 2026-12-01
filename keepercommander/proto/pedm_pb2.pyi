import folder_pb2 as _folder_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CollectionLinkType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CLT_OTHER: _ClassVar[CollectionLinkType]
    CLT_AGENT: _ClassVar[CollectionLinkType]
    CLT_POLICY: _ClassVar[CollectionLinkType]
    CLT_COLLECTION: _ClassVar[CollectionLinkType]
    CLT_DEPLOYMENT: _ClassVar[CollectionLinkType]

class ApprovalStatusType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    AST_UNSPECIFIED: _ClassVar[ApprovalStatusType]
    AST_APPROVED: _ClassVar[ApprovalStatusType]
    AST_DENIED: _ClassVar[ApprovalStatusType]
    AST_EXPIRED: _ClassVar[ApprovalStatusType]
    AST_ESCALATED: _ClassVar[ApprovalStatusType]

class AudienceType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    AUT_UNSPECIFIED: _ClassVar[AudienceType]
    AUT_TEAM: _ClassVar[AudienceType]

class NavigationDirection(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    NAVIGATION_DIRECTION_UNSPECIFIED: _ClassVar[NavigationDirection]
    NAVIGATION_DIRECTION_BACKWARD: _ClassVar[NavigationDirection]
    NAVIGATION_DIRECTION_FORWARD: _ClassVar[NavigationDirection]
CLT_OTHER: CollectionLinkType
CLT_AGENT: CollectionLinkType
CLT_POLICY: CollectionLinkType
CLT_COLLECTION: CollectionLinkType
CLT_DEPLOYMENT: CollectionLinkType
AST_UNSPECIFIED: ApprovalStatusType
AST_APPROVED: ApprovalStatusType
AST_DENIED: ApprovalStatusType
AST_EXPIRED: ApprovalStatusType
AST_ESCALATED: ApprovalStatusType
AUT_UNSPECIFIED: AudienceType
AUT_TEAM: AudienceType
NAVIGATION_DIRECTION_UNSPECIFIED: NavigationDirection
NAVIGATION_DIRECTION_BACKWARD: NavigationDirection
NAVIGATION_DIRECTION_FORWARD: NavigationDirection

class PEDMTOTPValidateRequest(_message.Message):
    __slots__ = ("username", "enterpriseId", "code")
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    username: str
    enterpriseId: int
    code: int
    def __init__(self, username: _Optional[str] = ..., enterpriseId: _Optional[int] = ..., code: _Optional[int] = ...) -> None: ...

class PedmStatus(_message.Message):
    __slots__ = ("key", "success", "message")
    KEY_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    key: _containers.RepeatedScalarFieldContainer[bytes]
    success: bool
    message: str
    def __init__(self, key: _Optional[_Iterable[bytes]] = ..., success: _Optional[bool] = ..., message: _Optional[str] = ...) -> None: ...

class PedmStatusResponse(_message.Message):
    __slots__ = ("addStatus", "updateStatus", "removeStatus")
    ADDSTATUS_FIELD_NUMBER: _ClassVar[int]
    UPDATESTATUS_FIELD_NUMBER: _ClassVar[int]
    REMOVESTATUS_FIELD_NUMBER: _ClassVar[int]
    addStatus: _containers.RepeatedCompositeFieldContainer[PedmStatus]
    updateStatus: _containers.RepeatedCompositeFieldContainer[PedmStatus]
    removeStatus: _containers.RepeatedCompositeFieldContainer[PedmStatus]
    def __init__(self, addStatus: _Optional[_Iterable[_Union[PedmStatus, _Mapping]]] = ..., updateStatus: _Optional[_Iterable[_Union[PedmStatus, _Mapping]]] = ..., removeStatus: _Optional[_Iterable[_Union[PedmStatus, _Mapping]]] = ...) -> None: ...

class DeploymentData(_message.Message):
    __slots__ = ("name", "ecPrivateKey")
    NAME_FIELD_NUMBER: _ClassVar[int]
    ECPRIVATEKEY_FIELD_NUMBER: _ClassVar[int]
    name: str
    ecPrivateKey: bytes
    def __init__(self, name: _Optional[str] = ..., ecPrivateKey: _Optional[bytes] = ...) -> None: ...

class DeploymentCreateRequest(_message.Message):
    __slots__ = ("deploymentUid", "aesKey", "ecPublicKey", "spiffeCertificate", "encryptedData", "agentData")
    DEPLOYMENTUID_FIELD_NUMBER: _ClassVar[int]
    AESKEY_FIELD_NUMBER: _ClassVar[int]
    ECPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    SPIFFECERTIFICATE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    AGENTDATA_FIELD_NUMBER: _ClassVar[int]
    deploymentUid: bytes
    aesKey: bytes
    ecPublicKey: bytes
    spiffeCertificate: bytes
    encryptedData: bytes
    agentData: bytes
    def __init__(self, deploymentUid: _Optional[bytes] = ..., aesKey: _Optional[bytes] = ..., ecPublicKey: _Optional[bytes] = ..., spiffeCertificate: _Optional[bytes] = ..., encryptedData: _Optional[bytes] = ..., agentData: _Optional[bytes] = ...) -> None: ...

class DeploymentUpdateRequest(_message.Message):
    __slots__ = ("deploymentUid", "encryptedData", "disabled", "spiffeCertificate")
    DEPLOYMENTUID_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    SPIFFECERTIFICATE_FIELD_NUMBER: _ClassVar[int]
    deploymentUid: bytes
    encryptedData: bytes
    disabled: _folder_pb2.SetBooleanValue
    spiffeCertificate: bytes
    def __init__(self, deploymentUid: _Optional[bytes] = ..., encryptedData: _Optional[bytes] = ..., disabled: _Optional[_Union[_folder_pb2.SetBooleanValue, str]] = ..., spiffeCertificate: _Optional[bytes] = ...) -> None: ...

class ModifyDeploymentRequest(_message.Message):
    __slots__ = ("addDeployment", "updateDeployment", "removeDeployment")
    ADDDEPLOYMENT_FIELD_NUMBER: _ClassVar[int]
    UPDATEDEPLOYMENT_FIELD_NUMBER: _ClassVar[int]
    REMOVEDEPLOYMENT_FIELD_NUMBER: _ClassVar[int]
    addDeployment: _containers.RepeatedCompositeFieldContainer[DeploymentCreateRequest]
    updateDeployment: _containers.RepeatedCompositeFieldContainer[DeploymentUpdateRequest]
    removeDeployment: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, addDeployment: _Optional[_Iterable[_Union[DeploymentCreateRequest, _Mapping]]] = ..., updateDeployment: _Optional[_Iterable[_Union[DeploymentUpdateRequest, _Mapping]]] = ..., removeDeployment: _Optional[_Iterable[bytes]] = ...) -> None: ...

class AgentUpdate(_message.Message):
    __slots__ = ("agentUid", "disabled", "deploymentUid")
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    DEPLOYMENTUID_FIELD_NUMBER: _ClassVar[int]
    agentUid: bytes
    disabled: _folder_pb2.SetBooleanValue
    deploymentUid: bytes
    def __init__(self, agentUid: _Optional[bytes] = ..., disabled: _Optional[_Union[_folder_pb2.SetBooleanValue, str]] = ..., deploymentUid: _Optional[bytes] = ...) -> None: ...

class ModifyAgentRequest(_message.Message):
    __slots__ = ("updateAgent", "removeAgent")
    UPDATEAGENT_FIELD_NUMBER: _ClassVar[int]
    REMOVEAGENT_FIELD_NUMBER: _ClassVar[int]
    updateAgent: _containers.RepeatedCompositeFieldContainer[AgentUpdate]
    removeAgent: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, updateAgent: _Optional[_Iterable[_Union[AgentUpdate, _Mapping]]] = ..., removeAgent: _Optional[_Iterable[bytes]] = ...) -> None: ...

class PolicyAdd(_message.Message):
    __slots__ = ("policyUid", "plainData", "encryptedData", "encryptedKey", "disabled")
    POLICYUID_FIELD_NUMBER: _ClassVar[int]
    PLAINDATA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDKEY_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    policyUid: bytes
    plainData: bytes
    encryptedData: bytes
    encryptedKey: bytes
    disabled: bool
    def __init__(self, policyUid: _Optional[bytes] = ..., plainData: _Optional[bytes] = ..., encryptedData: _Optional[bytes] = ..., encryptedKey: _Optional[bytes] = ..., disabled: _Optional[bool] = ...) -> None: ...

class PolicyUpdate(_message.Message):
    __slots__ = ("policyUid", "plainData", "encryptedData", "disabled")
    POLICYUID_FIELD_NUMBER: _ClassVar[int]
    PLAINDATA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    policyUid: bytes
    plainData: bytes
    encryptedData: bytes
    disabled: _folder_pb2.SetBooleanValue
    def __init__(self, policyUid: _Optional[bytes] = ..., plainData: _Optional[bytes] = ..., encryptedData: _Optional[bytes] = ..., disabled: _Optional[_Union[_folder_pb2.SetBooleanValue, str]] = ...) -> None: ...

class PolicyRequest(_message.Message):
    __slots__ = ("addPolicy", "updatePolicy", "removePolicy")
    ADDPOLICY_FIELD_NUMBER: _ClassVar[int]
    UPDATEPOLICY_FIELD_NUMBER: _ClassVar[int]
    REMOVEPOLICY_FIELD_NUMBER: _ClassVar[int]
    addPolicy: _containers.RepeatedCompositeFieldContainer[PolicyAdd]
    updatePolicy: _containers.RepeatedCompositeFieldContainer[PolicyUpdate]
    removePolicy: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, addPolicy: _Optional[_Iterable[_Union[PolicyAdd, _Mapping]]] = ..., updatePolicy: _Optional[_Iterable[_Union[PolicyUpdate, _Mapping]]] = ..., removePolicy: _Optional[_Iterable[bytes]] = ...) -> None: ...

class PolicyLink(_message.Message):
    __slots__ = ("policyUid", "collectionUid")
    POLICYUID_FIELD_NUMBER: _ClassVar[int]
    COLLECTIONUID_FIELD_NUMBER: _ClassVar[int]
    policyUid: bytes
    collectionUid: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, policyUid: _Optional[bytes] = ..., collectionUid: _Optional[_Iterable[bytes]] = ...) -> None: ...

class SetPolicyCollectionRequest(_message.Message):
    __slots__ = ("setCollection",)
    SETCOLLECTION_FIELD_NUMBER: _ClassVar[int]
    setCollection: _containers.RepeatedCompositeFieldContainer[PolicyLink]
    def __init__(self, setCollection: _Optional[_Iterable[_Union[PolicyLink, _Mapping]]] = ...) -> None: ...

class CollectionValue(_message.Message):
    __slots__ = ("collectionUid", "collectionType", "encryptedData")
    COLLECTIONUID_FIELD_NUMBER: _ClassVar[int]
    COLLECTIONTYPE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    collectionUid: bytes
    collectionType: int
    encryptedData: bytes
    def __init__(self, collectionUid: _Optional[bytes] = ..., collectionType: _Optional[int] = ..., encryptedData: _Optional[bytes] = ...) -> None: ...

class CollectionLinkData(_message.Message):
    __slots__ = ("collectionUid", "linkUid", "linkType", "linkData")
    COLLECTIONUID_FIELD_NUMBER: _ClassVar[int]
    LINKUID_FIELD_NUMBER: _ClassVar[int]
    LINKTYPE_FIELD_NUMBER: _ClassVar[int]
    LINKDATA_FIELD_NUMBER: _ClassVar[int]
    collectionUid: bytes
    linkUid: bytes
    linkType: CollectionLinkType
    linkData: bytes
    def __init__(self, collectionUid: _Optional[bytes] = ..., linkUid: _Optional[bytes] = ..., linkType: _Optional[_Union[CollectionLinkType, str]] = ..., linkData: _Optional[bytes] = ...) -> None: ...

class CollectionRequest(_message.Message):
    __slots__ = ("addCollection", "updateCollection", "removeCollection")
    ADDCOLLECTION_FIELD_NUMBER: _ClassVar[int]
    UPDATECOLLECTION_FIELD_NUMBER: _ClassVar[int]
    REMOVECOLLECTION_FIELD_NUMBER: _ClassVar[int]
    addCollection: _containers.RepeatedCompositeFieldContainer[CollectionValue]
    updateCollection: _containers.RepeatedCompositeFieldContainer[CollectionValue]
    removeCollection: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, addCollection: _Optional[_Iterable[_Union[CollectionValue, _Mapping]]] = ..., updateCollection: _Optional[_Iterable[_Union[CollectionValue, _Mapping]]] = ..., removeCollection: _Optional[_Iterable[bytes]] = ...) -> None: ...

class SetCollectionLinkRequest(_message.Message):
    __slots__ = ("addCollection", "removeCollection")
    ADDCOLLECTION_FIELD_NUMBER: _ClassVar[int]
    REMOVECOLLECTION_FIELD_NUMBER: _ClassVar[int]
    addCollection: _containers.RepeatedCompositeFieldContainer[CollectionLinkData]
    removeCollection: _containers.RepeatedCompositeFieldContainer[CollectionLink]
    def __init__(self, addCollection: _Optional[_Iterable[_Union[CollectionLinkData, _Mapping]]] = ..., removeCollection: _Optional[_Iterable[_Union[CollectionLink, _Mapping]]] = ...) -> None: ...

class ApprovalExtendData(_message.Message):
    __slots__ = ("approvalUid", "expireIn")
    APPROVALUID_FIELD_NUMBER: _ClassVar[int]
    EXPIREIN_FIELD_NUMBER: _ClassVar[int]
    approvalUid: bytes
    expireIn: int
    def __init__(self, approvalUid: _Optional[bytes] = ..., expireIn: _Optional[int] = ...) -> None: ...

class ModifyApprovalRequest(_message.Message):
    __slots__ = ("extendApproval",)
    EXTENDAPPROVAL_FIELD_NUMBER: _ClassVar[int]
    extendApproval: _containers.RepeatedCompositeFieldContainer[ApprovalExtendData]
    def __init__(self, extendApproval: _Optional[_Iterable[_Union[ApprovalExtendData, _Mapping]]] = ...) -> None: ...

class ApprovalActionRequest(_message.Message):
    __slots__ = ("approve", "deny", "remove")
    APPROVE_FIELD_NUMBER: _ClassVar[int]
    DENY_FIELD_NUMBER: _ClassVar[int]
    REMOVE_FIELD_NUMBER: _ClassVar[int]
    approve: _containers.RepeatedScalarFieldContainer[bytes]
    deny: _containers.RepeatedScalarFieldContainer[bytes]
    remove: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, approve: _Optional[_Iterable[bytes]] = ..., deny: _Optional[_Iterable[bytes]] = ..., remove: _Optional[_Iterable[bytes]] = ...) -> None: ...

class DeploymentNode(_message.Message):
    __slots__ = ("deploymentUid", "disabled", "aesKey", "ecPublicKey", "encryptedData", "agentData", "created", "modified")
    DEPLOYMENTUID_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    AESKEY_FIELD_NUMBER: _ClassVar[int]
    ECPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    AGENTDATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    MODIFIED_FIELD_NUMBER: _ClassVar[int]
    deploymentUid: bytes
    disabled: bool
    aesKey: bytes
    ecPublicKey: bytes
    encryptedData: bytes
    agentData: bytes
    created: int
    modified: int
    def __init__(self, deploymentUid: _Optional[bytes] = ..., disabled: _Optional[bool] = ..., aesKey: _Optional[bytes] = ..., ecPublicKey: _Optional[bytes] = ..., encryptedData: _Optional[bytes] = ..., agentData: _Optional[bytes] = ..., created: _Optional[int] = ..., modified: _Optional[int] = ...) -> None: ...

class AgentNode(_message.Message):
    __slots__ = ("agentUid", "machineId", "deploymentUid", "ecPublicKey", "disabled", "encryptedData", "created", "modified")
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    MACHINEID_FIELD_NUMBER: _ClassVar[int]
    DEPLOYMENTUID_FIELD_NUMBER: _ClassVar[int]
    ECPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    MODIFIED_FIELD_NUMBER: _ClassVar[int]
    agentUid: bytes
    machineId: str
    deploymentUid: bytes
    ecPublicKey: bytes
    disabled: bool
    encryptedData: bytes
    created: int
    modified: int
    def __init__(self, agentUid: _Optional[bytes] = ..., machineId: _Optional[str] = ..., deploymentUid: _Optional[bytes] = ..., ecPublicKey: _Optional[bytes] = ..., disabled: _Optional[bool] = ..., encryptedData: _Optional[bytes] = ..., created: _Optional[int] = ..., modified: _Optional[int] = ...) -> None: ...

class PolicyNode(_message.Message):
    __slots__ = ("policyUid", "plainData", "encryptedData", "encryptedKey", "created", "modified", "disabled")
    POLICYUID_FIELD_NUMBER: _ClassVar[int]
    PLAINDATA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDKEY_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    MODIFIED_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    policyUid: bytes
    plainData: bytes
    encryptedData: bytes
    encryptedKey: bytes
    created: int
    modified: int
    disabled: bool
    def __init__(self, policyUid: _Optional[bytes] = ..., plainData: _Optional[bytes] = ..., encryptedData: _Optional[bytes] = ..., encryptedKey: _Optional[bytes] = ..., created: _Optional[int] = ..., modified: _Optional[int] = ..., disabled: _Optional[bool] = ...) -> None: ...

class CollectionNode(_message.Message):
    __slots__ = ("collectionUid", "collectionType", "encryptedData", "created")
    COLLECTIONUID_FIELD_NUMBER: _ClassVar[int]
    COLLECTIONTYPE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    collectionUid: bytes
    collectionType: int
    encryptedData: bytes
    created: int
    def __init__(self, collectionUid: _Optional[bytes] = ..., collectionType: _Optional[int] = ..., encryptedData: _Optional[bytes] = ..., created: _Optional[int] = ...) -> None: ...

class CollectionLink(_message.Message):
    __slots__ = ("collectionUid", "linkUid", "linkType")
    COLLECTIONUID_FIELD_NUMBER: _ClassVar[int]
    LINKUID_FIELD_NUMBER: _ClassVar[int]
    LINKTYPE_FIELD_NUMBER: _ClassVar[int]
    collectionUid: bytes
    linkUid: bytes
    linkType: CollectionLinkType
    def __init__(self, collectionUid: _Optional[bytes] = ..., linkUid: _Optional[bytes] = ..., linkType: _Optional[_Union[CollectionLinkType, str]] = ...) -> None: ...

class ApprovalStatusNode(_message.Message):
    __slots__ = ("approvalUid", "approvalStatus", "enterpriseUserId", "expireIn", "modified")
    APPROVALUID_FIELD_NUMBER: _ClassVar[int]
    APPROVALSTATUS_FIELD_NUMBER: _ClassVar[int]
    ENTERPRISEUSERID_FIELD_NUMBER: _ClassVar[int]
    EXPIREIN_FIELD_NUMBER: _ClassVar[int]
    MODIFIED_FIELD_NUMBER: _ClassVar[int]
    approvalUid: bytes
    approvalStatus: ApprovalStatusType
    enterpriseUserId: int
    expireIn: int
    modified: int
    def __init__(self, approvalUid: _Optional[bytes] = ..., approvalStatus: _Optional[_Union[ApprovalStatusType, str]] = ..., enterpriseUserId: _Optional[int] = ..., expireIn: _Optional[int] = ..., modified: _Optional[int] = ...) -> None: ...

class ApprovalNode(_message.Message):
    __slots__ = ("approvalUid", "approvalType", "agentUid", "accountInfo", "applicationInfo", "justification", "expireIn", "created")
    APPROVALUID_FIELD_NUMBER: _ClassVar[int]
    APPROVALTYPE_FIELD_NUMBER: _ClassVar[int]
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    ACCOUNTINFO_FIELD_NUMBER: _ClassVar[int]
    APPLICATIONINFO_FIELD_NUMBER: _ClassVar[int]
    JUSTIFICATION_FIELD_NUMBER: _ClassVar[int]
    EXPIREIN_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    approvalUid: bytes
    approvalType: int
    agentUid: bytes
    accountInfo: bytes
    applicationInfo: bytes
    justification: bytes
    expireIn: int
    created: int
    def __init__(self, approvalUid: _Optional[bytes] = ..., approvalType: _Optional[int] = ..., agentUid: _Optional[bytes] = ..., accountInfo: _Optional[bytes] = ..., applicationInfo: _Optional[bytes] = ..., justification: _Optional[bytes] = ..., expireIn: _Optional[int] = ..., created: _Optional[int] = ...) -> None: ...

class AudienceRef(_message.Message):
    __slots__ = ("audienceType", "audienceUid")
    AUDIENCETYPE_FIELD_NUMBER: _ClassVar[int]
    AUDIENCEUID_FIELD_NUMBER: _ClassVar[int]
    audienceType: AudienceType
    audienceUid: bytes
    def __init__(self, audienceType: _Optional[_Union[AudienceType, str]] = ..., audienceUid: _Optional[bytes] = ...) -> None: ...

class AudienceApprovalRef(_message.Message):
    __slots__ = ("approvalUid", "audience")
    APPROVALUID_FIELD_NUMBER: _ClassVar[int]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    approvalUid: bytes
    audience: AudienceRef
    def __init__(self, approvalUid: _Optional[bytes] = ..., audience: _Optional[_Union[AudienceRef, _Mapping]] = ...) -> None: ...

class GetAudienceApprovalsRequest(_message.Message):
    __slots__ = ("refs",)
    REFS_FIELD_NUMBER: _ClassVar[int]
    refs: _containers.RepeatedCompositeFieldContainer[AudienceApprovalRef]
    def __init__(self, refs: _Optional[_Iterable[_Union[AudienceApprovalRef, _Mapping]]] = ...) -> None: ...

class AudienceAccess(_message.Message):
    __slots__ = ("audience", "encryptedKey", "encryptedToken")
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDKEY_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDTOKEN_FIELD_NUMBER: _ClassVar[int]
    audience: AudienceRef
    encryptedKey: bytes
    encryptedToken: bytes
    def __init__(self, audience: _Optional[_Union[AudienceRef, _Mapping]] = ..., encryptedKey: _Optional[bytes] = ..., encryptedToken: _Optional[bytes] = ...) -> None: ...

class AudienceApprovalNode(_message.Message):
    __slots__ = ("approvalUid", "approvalType", "approvalStatus", "expireIn", "created", "encryptedData", "access")
    APPROVALUID_FIELD_NUMBER: _ClassVar[int]
    APPROVALTYPE_FIELD_NUMBER: _ClassVar[int]
    APPROVALSTATUS_FIELD_NUMBER: _ClassVar[int]
    EXPIREIN_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    ACCESS_FIELD_NUMBER: _ClassVar[int]
    approvalUid: bytes
    approvalType: int
    approvalStatus: ApprovalStatusType
    expireIn: int
    created: int
    encryptedData: bytes
    access: _containers.RepeatedCompositeFieldContainer[AudienceAccess]
    def __init__(self, approvalUid: _Optional[bytes] = ..., approvalType: _Optional[int] = ..., approvalStatus: _Optional[_Union[ApprovalStatusType, str]] = ..., expireIn: _Optional[int] = ..., created: _Optional[int] = ..., encryptedData: _Optional[bytes] = ..., access: _Optional[_Iterable[_Union[AudienceAccess, _Mapping]]] = ...) -> None: ...

class GetAudienceApprovalsResponse(_message.Message):
    __slots__ = ("approvals",)
    APPROVALS_FIELD_NUMBER: _ClassVar[int]
    approvals: _containers.RepeatedCompositeFieldContainer[AudienceApprovalNode]
    def __init__(self, approvals: _Optional[_Iterable[_Union[AudienceApprovalNode, _Mapping]]] = ...) -> None: ...

class GetTeamPublicKeysRequest(_message.Message):
    __slots__ = ("teamUid",)
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    teamUid: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, teamUid: _Optional[_Iterable[bytes]] = ...) -> None: ...

class TeamPublicKey(_message.Message):
    __slots__ = ("teamUid", "eccPublicKey")
    TEAMUID_FIELD_NUMBER: _ClassVar[int]
    ECCPUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    teamUid: bytes
    eccPublicKey: bytes
    def __init__(self, teamUid: _Optional[bytes] = ..., eccPublicKey: _Optional[bytes] = ...) -> None: ...

class GetTeamPublicKeysResponse(_message.Message):
    __slots__ = ("teamKeys",)
    TEAMKEYS_FIELD_NUMBER: _ClassVar[int]
    teamKeys: _containers.RepeatedCompositeFieldContainer[TeamPublicKey]
    def __init__(self, teamKeys: _Optional[_Iterable[_Union[TeamPublicKey, _Mapping]]] = ...) -> None: ...

class AudienceApprovalAction(_message.Message):
    __slots__ = ("approvalUid", "audience", "token", "approvalStatus")
    APPROVALUID_FIELD_NUMBER: _ClassVar[int]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    APPROVALSTATUS_FIELD_NUMBER: _ClassVar[int]
    approvalUid: bytes
    audience: AudienceRef
    token: bytes
    approvalStatus: ApprovalStatusType
    def __init__(self, approvalUid: _Optional[bytes] = ..., audience: _Optional[_Union[AudienceRef, _Mapping]] = ..., token: _Optional[bytes] = ..., approvalStatus: _Optional[_Union[ApprovalStatusType, str]] = ...) -> None: ...

class AudienceApprovalActionRequest(_message.Message):
    __slots__ = ("actions",)
    ACTIONS_FIELD_NUMBER: _ClassVar[int]
    actions: _containers.RepeatedCompositeFieldContainer[AudienceApprovalAction]
    def __init__(self, actions: _Optional[_Iterable[_Union[AudienceApprovalAction, _Mapping]]] = ...) -> None: ...

class FullSyncToken(_message.Message):
    __slots__ = ("startRevision", "entity", "key")
    STARTREVISION_FIELD_NUMBER: _ClassVar[int]
    ENTITY_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    startRevision: int
    entity: int
    key: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, startRevision: _Optional[int] = ..., entity: _Optional[int] = ..., key: _Optional[_Iterable[bytes]] = ...) -> None: ...

class IncSyncToken(_message.Message):
    __slots__ = ("lastRevision",)
    LASTREVISION_FIELD_NUMBER: _ClassVar[int]
    lastRevision: int
    def __init__(self, lastRevision: _Optional[int] = ...) -> None: ...

class PedmSyncToken(_message.Message):
    __slots__ = ("fullSync", "incSync")
    FULLSYNC_FIELD_NUMBER: _ClassVar[int]
    INCSYNC_FIELD_NUMBER: _ClassVar[int]
    fullSync: FullSyncToken
    incSync: IncSyncToken
    def __init__(self, fullSync: _Optional[_Union[FullSyncToken, _Mapping]] = ..., incSync: _Optional[_Union[IncSyncToken, _Mapping]] = ...) -> None: ...

class GetPedmDataRequest(_message.Message):
    __slots__ = ("continuationToken",)
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    continuationToken: bytes
    def __init__(self, continuationToken: _Optional[bytes] = ...) -> None: ...

class GetPedmDataResponse(_message.Message):
    __slots__ = ("continuationToken", "resetCache", "hasMore", "removedDeployments", "removedAgents", "removedPolicies", "removedCollection", "removedCollectionLink", "removedApprovals", "deployments", "agents", "policies", "collections", "collectionLink", "approvals", "approvalStatus")
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    RESETCACHE_FIELD_NUMBER: _ClassVar[int]
    HASMORE_FIELD_NUMBER: _ClassVar[int]
    REMOVEDDEPLOYMENTS_FIELD_NUMBER: _ClassVar[int]
    REMOVEDAGENTS_FIELD_NUMBER: _ClassVar[int]
    REMOVEDPOLICIES_FIELD_NUMBER: _ClassVar[int]
    REMOVEDCOLLECTION_FIELD_NUMBER: _ClassVar[int]
    REMOVEDCOLLECTIONLINK_FIELD_NUMBER: _ClassVar[int]
    REMOVEDAPPROVALS_FIELD_NUMBER: _ClassVar[int]
    DEPLOYMENTS_FIELD_NUMBER: _ClassVar[int]
    AGENTS_FIELD_NUMBER: _ClassVar[int]
    POLICIES_FIELD_NUMBER: _ClassVar[int]
    COLLECTIONS_FIELD_NUMBER: _ClassVar[int]
    COLLECTIONLINK_FIELD_NUMBER: _ClassVar[int]
    APPROVALS_FIELD_NUMBER: _ClassVar[int]
    APPROVALSTATUS_FIELD_NUMBER: _ClassVar[int]
    continuationToken: bytes
    resetCache: bool
    hasMore: bool
    removedDeployments: _containers.RepeatedScalarFieldContainer[bytes]
    removedAgents: _containers.RepeatedScalarFieldContainer[bytes]
    removedPolicies: _containers.RepeatedScalarFieldContainer[bytes]
    removedCollection: _containers.RepeatedScalarFieldContainer[bytes]
    removedCollectionLink: _containers.RepeatedCompositeFieldContainer[CollectionLink]
    removedApprovals: _containers.RepeatedScalarFieldContainer[bytes]
    deployments: _containers.RepeatedCompositeFieldContainer[DeploymentNode]
    agents: _containers.RepeatedCompositeFieldContainer[AgentNode]
    policies: _containers.RepeatedCompositeFieldContainer[PolicyNode]
    collections: _containers.RepeatedCompositeFieldContainer[CollectionNode]
    collectionLink: _containers.RepeatedCompositeFieldContainer[CollectionLink]
    approvals: _containers.RepeatedCompositeFieldContainer[ApprovalNode]
    approvalStatus: _containers.RepeatedCompositeFieldContainer[ApprovalStatusNode]
    def __init__(self, continuationToken: _Optional[bytes] = ..., resetCache: _Optional[bool] = ..., hasMore: _Optional[bool] = ..., removedDeployments: _Optional[_Iterable[bytes]] = ..., removedAgents: _Optional[_Iterable[bytes]] = ..., removedPolicies: _Optional[_Iterable[bytes]] = ..., removedCollection: _Optional[_Iterable[bytes]] = ..., removedCollectionLink: _Optional[_Iterable[_Union[CollectionLink, _Mapping]]] = ..., removedApprovals: _Optional[_Iterable[bytes]] = ..., deployments: _Optional[_Iterable[_Union[DeploymentNode, _Mapping]]] = ..., agents: _Optional[_Iterable[_Union[AgentNode, _Mapping]]] = ..., policies: _Optional[_Iterable[_Union[PolicyNode, _Mapping]]] = ..., collections: _Optional[_Iterable[_Union[CollectionNode, _Mapping]]] = ..., collectionLink: _Optional[_Iterable[_Union[CollectionLink, _Mapping]]] = ..., approvals: _Optional[_Iterable[_Union[ApprovalNode, _Mapping]]] = ..., approvalStatus: _Optional[_Iterable[_Union[ApprovalStatusNode, _Mapping]]] = ...) -> None: ...

class PolicyAgentRequest(_message.Message):
    __slots__ = ("policyUid", "summaryOnly")
    POLICYUID_FIELD_NUMBER: _ClassVar[int]
    SUMMARYONLY_FIELD_NUMBER: _ClassVar[int]
    policyUid: _containers.RepeatedScalarFieldContainer[bytes]
    summaryOnly: bool
    def __init__(self, policyUid: _Optional[_Iterable[bytes]] = ..., summaryOnly: _Optional[bool] = ...) -> None: ...

class PolicyAgentResponse(_message.Message):
    __slots__ = ("agentCount", "agentUid")
    AGENTCOUNT_FIELD_NUMBER: _ClassVar[int]
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    agentCount: int
    agentUid: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, agentCount: _Optional[int] = ..., agentUid: _Optional[_Iterable[bytes]] = ...) -> None: ...

class AuditCollectionRequest(_message.Message):
    __slots__ = ("continuationToken", "valueUid", "collectionName")
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    VALUEUID_FIELD_NUMBER: _ClassVar[int]
    COLLECTIONNAME_FIELD_NUMBER: _ClassVar[int]
    continuationToken: bytes
    valueUid: _containers.RepeatedScalarFieldContainer[bytes]
    collectionName: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, continuationToken: _Optional[bytes] = ..., valueUid: _Optional[_Iterable[bytes]] = ..., collectionName: _Optional[_Iterable[str]] = ...) -> None: ...

class AuditCollectionValue(_message.Message):
    __slots__ = ("collectionName", "valueUid", "encryptedData", "created")
    COLLECTIONNAME_FIELD_NUMBER: _ClassVar[int]
    VALUEUID_FIELD_NUMBER: _ClassVar[int]
    ENCRYPTEDDATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    collectionName: str
    valueUid: bytes
    encryptedData: bytes
    created: int
    def __init__(self, collectionName: _Optional[str] = ..., valueUid: _Optional[bytes] = ..., encryptedData: _Optional[bytes] = ..., created: _Optional[int] = ...) -> None: ...

class AuditCollectionResponse(_message.Message):
    __slots__ = ("values", "hasMore", "continuationToken")
    VALUES_FIELD_NUMBER: _ClassVar[int]
    HASMORE_FIELD_NUMBER: _ClassVar[int]
    CONTINUATIONTOKEN_FIELD_NUMBER: _ClassVar[int]
    values: _containers.RepeatedCompositeFieldContainer[AuditCollectionValue]
    hasMore: bool
    continuationToken: bytes
    def __init__(self, values: _Optional[_Iterable[_Union[AuditCollectionValue, _Mapping]]] = ..., hasMore: _Optional[bool] = ..., continuationToken: _Optional[bytes] = ...) -> None: ...

class GetCollectionLinkRequest(_message.Message):
    __slots__ = ("collectionLink",)
    COLLECTIONLINK_FIELD_NUMBER: _ClassVar[int]
    collectionLink: _containers.RepeatedCompositeFieldContainer[CollectionLink]
    def __init__(self, collectionLink: _Optional[_Iterable[_Union[CollectionLink, _Mapping]]] = ...) -> None: ...

class GetCollectionLinkResponse(_message.Message):
    __slots__ = ("collectionLinkData",)
    COLLECTIONLINKDATA_FIELD_NUMBER: _ClassVar[int]
    collectionLinkData: _containers.RepeatedCompositeFieldContainer[CollectionLinkData]
    def __init__(self, collectionLinkData: _Optional[_Iterable[_Union[CollectionLinkData, _Mapping]]] = ...) -> None: ...

class OfflineAgentRegisterRequest(_message.Message):
    __slots__ = ("agentUid", "deploymentUid", "publicKey", "machineId", "collection", "agentData")
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    DEPLOYMENTUID_FIELD_NUMBER: _ClassVar[int]
    PUBLICKEY_FIELD_NUMBER: _ClassVar[int]
    MACHINEID_FIELD_NUMBER: _ClassVar[int]
    COLLECTION_FIELD_NUMBER: _ClassVar[int]
    AGENTDATA_FIELD_NUMBER: _ClassVar[int]
    agentUid: bytes
    deploymentUid: bytes
    publicKey: bytes
    machineId: str
    collection: _containers.RepeatedCompositeFieldContainer[CollectionValue]
    agentData: bytes
    def __init__(self, agentUid: _Optional[bytes] = ..., deploymentUid: _Optional[bytes] = ..., publicKey: _Optional[bytes] = ..., machineId: _Optional[str] = ..., collection: _Optional[_Iterable[_Union[CollectionValue, _Mapping]]] = ..., agentData: _Optional[bytes] = ...) -> None: ...

class OfflineAgentRegisterResponse(_message.Message):
    __slots__ = ("agentUid",)
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    agentUid: bytes
    def __init__(self, agentUid: _Optional[bytes] = ...) -> None: ...

class OfflineAgentSyncDownRequest(_message.Message):
    __slots__ = ("agentUid",)
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    agentUid: bytes
    def __init__(self, agentUid: _Optional[bytes] = ...) -> None: ...

class OfflineAgentSyncDownResponse(_message.Message):
    __slots__ = ("encryptedSyncData",)
    ENCRYPTEDSYNCDATA_FIELD_NUMBER: _ClassVar[int]
    encryptedSyncData: bytes
    def __init__(self, encryptedSyncData: _Optional[bytes] = ...) -> None: ...

class GetAgentLastSeenRequest(_message.Message):
    __slots__ = ("activeOnly", "agentUid")
    ACTIVEONLY_FIELD_NUMBER: _ClassVar[int]
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    activeOnly: bool
    agentUid: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, activeOnly: _Optional[bool] = ..., agentUid: _Optional[_Iterable[bytes]] = ...) -> None: ...

class AgentLastSeen(_message.Message):
    __slots__ = ("agentUid", "lastSeen")
    AGENTUID_FIELD_NUMBER: _ClassVar[int]
    LASTSEEN_FIELD_NUMBER: _ClassVar[int]
    agentUid: bytes
    lastSeen: int
    def __init__(self, agentUid: _Optional[bytes] = ..., lastSeen: _Optional[int] = ...) -> None: ...

class GetAgentLastSeenResponse(_message.Message):
    __slots__ = ("lastSeen",)
    LASTSEEN_FIELD_NUMBER: _ClassVar[int]
    lastSeen: _containers.RepeatedCompositeFieldContainer[AgentLastSeen]
    def __init__(self, lastSeen: _Optional[_Iterable[_Union[AgentLastSeen, _Mapping]]] = ...) -> None: ...

class GetActiveAgentCountRequest(_message.Message):
    __slots__ = ("enterpriseId",)
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, enterpriseId: _Optional[_Iterable[int]] = ...) -> None: ...

class ActiveAgentCount(_message.Message):
    __slots__ = ("enterpriseId", "activeAgents")
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    ACTIVEAGENTS_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: int
    activeAgents: int
    def __init__(self, enterpriseId: _Optional[int] = ..., activeAgents: _Optional[int] = ...) -> None: ...

class ActiveAgentFailure(_message.Message):
    __slots__ = ("enterpriseId", "message")
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: int
    message: str
    def __init__(self, enterpriseId: _Optional[int] = ..., message: _Optional[str] = ...) -> None: ...

class GetActiveAgentCountResponse(_message.Message):
    __slots__ = ("agentCount", "failedCount")
    AGENTCOUNT_FIELD_NUMBER: _ClassVar[int]
    FAILEDCOUNT_FIELD_NUMBER: _ClassVar[int]
    agentCount: _containers.RepeatedCompositeFieldContainer[ActiveAgentCount]
    failedCount: _containers.RepeatedCompositeFieldContainer[ActiveAgentFailure]
    def __init__(self, agentCount: _Optional[_Iterable[_Union[ActiveAgentCount, _Mapping]]] = ..., failedCount: _Optional[_Iterable[_Union[ActiveAgentFailure, _Mapping]]] = ...) -> None: ...

class GetAgentDailyCountRequest(_message.Message):
    __slots__ = ("enterpriseId", "monthYear", "dateRange")
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    MONTHYEAR_FIELD_NUMBER: _ClassVar[int]
    DATERANGE_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: _containers.RepeatedScalarFieldContainer[int]
    monthYear: MonthYear
    dateRange: DateRange
    def __init__(self, enterpriseId: _Optional[_Iterable[int]] = ..., monthYear: _Optional[_Union[MonthYear, _Mapping]] = ..., dateRange: _Optional[_Union[DateRange, _Mapping]] = ...) -> None: ...

class MonthYear(_message.Message):
    __slots__ = ("month", "year")
    MONTH_FIELD_NUMBER: _ClassVar[int]
    YEAR_FIELD_NUMBER: _ClassVar[int]
    month: int
    year: int
    def __init__(self, month: _Optional[int] = ..., year: _Optional[int] = ...) -> None: ...

class DateRange(_message.Message):
    __slots__ = ("start", "end")
    START_FIELD_NUMBER: _ClassVar[int]
    END_FIELD_NUMBER: _ClassVar[int]
    start: int
    end: int
    def __init__(self, start: _Optional[int] = ..., end: _Optional[int] = ...) -> None: ...

class AgentDailyCount(_message.Message):
    __slots__ = ("date", "agentCount")
    DATE_FIELD_NUMBER: _ClassVar[int]
    AGENTCOUNT_FIELD_NUMBER: _ClassVar[int]
    date: int
    agentCount: int
    def __init__(self, date: _Optional[int] = ..., agentCount: _Optional[int] = ...) -> None: ...

class AgentCountForEnterprise(_message.Message):
    __slots__ = ("enterpriseId", "counts")
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    COUNTS_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: int
    counts: _containers.RepeatedCompositeFieldContainer[AgentDailyCount]
    def __init__(self, enterpriseId: _Optional[int] = ..., counts: _Optional[_Iterable[_Union[AgentDailyCount, _Mapping]]] = ...) -> None: ...

class GetAgentDailyCountResponse(_message.Message):
    __slots__ = ("enterpriseCounts",)
    ENTERPRISECOUNTS_FIELD_NUMBER: _ClassVar[int]
    enterpriseCounts: _containers.RepeatedCompositeFieldContainer[AgentCountForEnterprise]
    def __init__(self, enterpriseCounts: _Optional[_Iterable[_Union[AgentCountForEnterprise, _Mapping]]] = ...) -> None: ...

class GetAgenticWorkloadCountRequest(_message.Message):
    __slots__ = ("enterpriseId", "preset", "range")
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    PRESET_FIELD_NUMBER: _ClassVar[int]
    RANGE_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: _containers.RepeatedScalarFieldContainer[int]
    preset: str
    range: DateRange
    def __init__(self, enterpriseId: _Optional[_Iterable[int]] = ..., preset: _Optional[str] = ..., range: _Optional[_Union[DateRange, _Mapping]] = ...) -> None: ...

class EnterpriseWorkloadCount(_message.Message):
    __slots__ = ("enterpriseId", "workloadCount")
    ENTERPRISEID_FIELD_NUMBER: _ClassVar[int]
    WORKLOADCOUNT_FIELD_NUMBER: _ClassVar[int]
    enterpriseId: int
    workloadCount: int
    def __init__(self, enterpriseId: _Optional[int] = ..., workloadCount: _Optional[int] = ...) -> None: ...

class GetAgenticWorkloadCountResponse(_message.Message):
    __slots__ = ("counts",)
    COUNTS_FIELD_NUMBER: _ClassVar[int]
    counts: _containers.RepeatedCompositeFieldContainer[EnterpriseWorkloadCount]
    def __init__(self, counts: _Optional[_Iterable[_Union[EnterpriseWorkloadCount, _Mapping]]] = ...) -> None: ...

class GetApprovalNavigationTokenRequest(_message.Message):
    __slots__ = ("enterprise_id",)
    ENTERPRISE_ID_FIELD_NUMBER: _ClassVar[int]
    enterprise_id: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, enterprise_id: _Optional[_Iterable[int]] = ...) -> None: ...

class GetApprovalNavigationTokenResponse(_message.Message):
    __slots__ = ("navigation_token",)
    NAVIGATION_TOKEN_FIELD_NUMBER: _ClassVar[int]
    navigation_token: bytes
    def __init__(self, navigation_token: _Optional[bytes] = ...) -> None: ...

class ApprovalNavigationPosition(_message.Message):
    __slots__ = ("created", "enterprise_id", "approval_uid")
    CREATED_FIELD_NUMBER: _ClassVar[int]
    ENTERPRISE_ID_FIELD_NUMBER: _ClassVar[int]
    APPROVAL_UID_FIELD_NUMBER: _ClassVar[int]
    created: int
    enterprise_id: int
    approval_uid: bytes
    def __init__(self, created: _Optional[int] = ..., enterprise_id: _Optional[int] = ..., approval_uid: _Optional[bytes] = ...) -> None: ...

class ApprovalNavigationToken(_message.Message):
    __slots__ = ("version", "enterprise_id", "user_id", "session_hash", "issued_at", "anchor", "position")
    VERSION_FIELD_NUMBER: _ClassVar[int]
    ENTERPRISE_ID_FIELD_NUMBER: _ClassVar[int]
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_HASH_FIELD_NUMBER: _ClassVar[int]
    ISSUED_AT_FIELD_NUMBER: _ClassVar[int]
    ANCHOR_FIELD_NUMBER: _ClassVar[int]
    POSITION_FIELD_NUMBER: _ClassVar[int]
    version: int
    enterprise_id: _containers.RepeatedScalarFieldContainer[int]
    user_id: int
    session_hash: bytes
    issued_at: int
    anchor: int
    position: ApprovalNavigationPosition
    def __init__(self, version: _Optional[int] = ..., enterprise_id: _Optional[_Iterable[int]] = ..., user_id: _Optional[int] = ..., session_hash: _Optional[bytes] = ..., issued_at: _Optional[int] = ..., anchor: _Optional[int] = ..., position: _Optional[_Union[ApprovalNavigationPosition, _Mapping]] = ...) -> None: ...

class ApprovalNavigationRequest(_message.Message):
    __slots__ = ("navigation_token", "direction", "limit")
    NAVIGATION_TOKEN_FIELD_NUMBER: _ClassVar[int]
    DIRECTION_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    navigation_token: bytes
    direction: NavigationDirection
    limit: int
    def __init__(self, navigation_token: _Optional[bytes] = ..., direction: _Optional[_Union[NavigationDirection, str]] = ..., limit: _Optional[int] = ...) -> None: ...

class ApprovalEnvelope(_message.Message):
    __slots__ = ("enterprise_id", "is_escalated", "approval", "status")
    ENTERPRISE_ID_FIELD_NUMBER: _ClassVar[int]
    IS_ESCALATED_FIELD_NUMBER: _ClassVar[int]
    APPROVAL_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    enterprise_id: int
    is_escalated: bool
    approval: ApprovalNode
    status: ApprovalStatusNode
    def __init__(self, enterprise_id: _Optional[int] = ..., is_escalated: _Optional[bool] = ..., approval: _Optional[_Union[ApprovalNode, _Mapping]] = ..., status: _Optional[_Union[ApprovalStatusNode, _Mapping]] = ...) -> None: ...

class ApprovalNavigationResponse(_message.Message):
    __slots__ = ("next_navigation_token", "has_more", "approvals")
    NEXT_NAVIGATION_TOKEN_FIELD_NUMBER: _ClassVar[int]
    HAS_MORE_FIELD_NUMBER: _ClassVar[int]
    APPROVALS_FIELD_NUMBER: _ClassVar[int]
    next_navigation_token: bytes
    has_more: bool
    approvals: _containers.RepeatedCompositeFieldContainer[ApprovalEnvelope]
    def __init__(self, next_navigation_token: _Optional[bytes] = ..., has_more: _Optional[bool] = ..., approvals: _Optional[_Iterable[_Union[ApprovalEnvelope, _Mapping]]] = ...) -> None: ...

class EnterpriseApprovalRef(_message.Message):
    __slots__ = ("enterprise_id", "approval_uid")
    ENTERPRISE_ID_FIELD_NUMBER: _ClassVar[int]
    APPROVAL_UID_FIELD_NUMBER: _ClassVar[int]
    enterprise_id: int
    approval_uid: bytes
    def __init__(self, enterprise_id: _Optional[int] = ..., approval_uid: _Optional[bytes] = ...) -> None: ...

class MspApprovalActionRequest(_message.Message):
    __slots__ = ("approve", "deny", "remove")
    APPROVE_FIELD_NUMBER: _ClassVar[int]
    DENY_FIELD_NUMBER: _ClassVar[int]
    REMOVE_FIELD_NUMBER: _ClassVar[int]
    approve: _containers.RepeatedCompositeFieldContainer[EnterpriseApprovalRef]
    deny: _containers.RepeatedCompositeFieldContainer[EnterpriseApprovalRef]
    remove: _containers.RepeatedCompositeFieldContainer[EnterpriseApprovalRef]
    def __init__(self, approve: _Optional[_Iterable[_Union[EnterpriseApprovalRef, _Mapping]]] = ..., deny: _Optional[_Iterable[_Union[EnterpriseApprovalRef, _Mapping]]] = ..., remove: _Optional[_Iterable[_Union[EnterpriseApprovalRef, _Mapping]]] = ...) -> None: ...

class GetApprovalsRequest(_message.Message):
    __slots__ = ("approvals",)
    APPROVALS_FIELD_NUMBER: _ClassVar[int]
    approvals: _containers.RepeatedCompositeFieldContainer[EnterpriseApprovalRef]
    def __init__(self, approvals: _Optional[_Iterable[_Union[EnterpriseApprovalRef, _Mapping]]] = ...) -> None: ...

class GetApprovalsResponse(_message.Message):
    __slots__ = ("approvals",)
    APPROVALS_FIELD_NUMBER: _ClassVar[int]
    approvals: _containers.RepeatedCompositeFieldContainer[ApprovalEnvelope]
    def __init__(self, approvals: _Optional[_Iterable[_Union[ApprovalEnvelope, _Mapping]]] = ...) -> None: ...

class EnterpriseAgentRef(_message.Message):
    __slots__ = ("enterprise_id", "agent_uid")
    ENTERPRISE_ID_FIELD_NUMBER: _ClassVar[int]
    AGENT_UID_FIELD_NUMBER: _ClassVar[int]
    enterprise_id: int
    agent_uid: bytes
    def __init__(self, enterprise_id: _Optional[int] = ..., agent_uid: _Optional[bytes] = ...) -> None: ...

class GetAgentsRequest(_message.Message):
    __slots__ = ("agents",)
    AGENTS_FIELD_NUMBER: _ClassVar[int]
    agents: _containers.RepeatedCompositeFieldContainer[EnterpriseAgentRef]
    def __init__(self, agents: _Optional[_Iterable[_Union[EnterpriseAgentRef, _Mapping]]] = ...) -> None: ...

class AgentEnvelope(_message.Message):
    __slots__ = ("enterprise_id", "agent")
    ENTERPRISE_ID_FIELD_NUMBER: _ClassVar[int]
    AGENT_FIELD_NUMBER: _ClassVar[int]
    enterprise_id: int
    agent: AgentNode
    def __init__(self, enterprise_id: _Optional[int] = ..., agent: _Optional[_Union[AgentNode, _Mapping]] = ...) -> None: ...

class GetAgentsResponse(_message.Message):
    __slots__ = ("agents",)
    AGENTS_FIELD_NUMBER: _ClassVar[int]
    agents: _containers.RepeatedCompositeFieldContainer[AgentEnvelope]
    def __init__(self, agents: _Optional[_Iterable[_Union[AgentEnvelope, _Mapping]]] = ...) -> None: ...

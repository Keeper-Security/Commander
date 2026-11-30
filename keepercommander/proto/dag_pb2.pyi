from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class DebugData(_message.Message):
    __slots__ = ("dataType", "path", "ref", "parentRef")
    DATATYPE_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    REF_FIELD_NUMBER: _ClassVar[int]
    PARENTREF_FIELD_NUMBER: _ClassVar[int]
    dataType: str
    path: str
    ref: DebugRefInfo
    parentRef: DebugRefInfo
    def __init__(self, dataType: _Optional[str] = ..., path: _Optional[str] = ..., ref: _Optional[_Union[DebugRefInfo, _Mapping]] = ..., parentRef: _Optional[_Union[DebugRefInfo, _Mapping]] = ...) -> None: ...

class DebugRefInfo(_message.Message):
    __slots__ = ("refType", "value")
    REFTYPE_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    refType: str
    value: bytes
    def __init__(self, refType: _Optional[str] = ..., value: _Optional[bytes] = ...) -> None: ...

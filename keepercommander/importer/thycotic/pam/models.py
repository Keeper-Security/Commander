#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#
"""Domain models for Delinea Secret Server PAM import."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from .constants import (
    PolicySource,
    PrincipalKind,
    RotationState,
    ScheduleType,
)


@dataclass(frozen=True)
class Principal:
    """A Delinea user or group mapped to a Keeper matching identity."""

    kind: PrincipalKind
    source_id: int
    name: str
    email: str = ''


@dataclass(frozen=True)
class AccessGrant:
    """Single principal access grant expressed as a Keeper NSF role name."""

    principal: Principal
    role: str


@dataclass(frozen=True)
class PasswordComplexity:
    """Keeper password complexity rules derived from a Delinea requirement."""

    length: int
    upper: int = 0
    lower: int = 0
    digits: int = 0
    symbols: int = 0

    def to_keeper_string(self) -> str:
        """Format complexity as Keeper's 5-integer CSV string."""
        return (
            f'{self.length},{self.upper},{self.lower},'
            f'{self.digits},{self.symbols}'
        )


@dataclass(frozen=True)
class ChangerMapping:
    """Crosswalk row mapping a Delinea password changer to a Keeper PAM type."""

    changer_name: str
    record_type: str
    rotation: Optional[str]
    protocol: Optional[str]
    port: str = ''
    connection_port: str = ''
    database_type: str = ''
    directory_type: str = ''
    operating_system: str = ''


@dataclass
class CrosswalkRow:
    """Password changer discovered on a tenant along with its mapping."""

    changer_id: int
    changer_name: str
    templates: List[str] = field(default_factory=list)
    secret_count: int = 0
    mapping: Optional[ChangerMapping] = None


@dataclass(frozen=True)
class CrosswalkCheck:
    """Validation result for one sampled secret against a crosswalk row."""

    changer_name: str
    secret_id: int
    secret_name: str
    problems: Tuple[str, ...] = ()

    @property
    def is_valid(self) -> bool:
        """Whether the sampled secret passed all crosswalk checks."""
        return not self.problems


@dataclass
class RotationPolicy:
    """Effective Delinea RPC policy resolved for a single secret."""

    secret_id: int
    state: RotationState
    source: PolicySource
    changer_id: Optional[int] = None
    changer_name: str = ''
    mapping: Optional[ChangerMapping] = None
    schedule: Dict[str, Any] = field(
        default_factory=lambda: {'type': ScheduleType.ON_DEMAND.value}
    )
    complexity: Optional[PasswordComplexity] = None
    site_id: Optional[int] = None
    site_name: str = ''
    admin_secret_id: Optional[int] = None

    @property
    def is_inherited(self) -> bool:
        """Whether the auto-change setting came from a policy or template."""
        return self.source.is_inherited


@dataclass
class SecretGrantTarget:
    """Post-import secret-level permission overrides for an imported record."""

    secret_id: int
    record_title: str
    folder_name: str
    grants: List[AccessGrant] = field(default_factory=list)
    resource_title: str = ''
    folder_uid: str = ''
    record_uid: str = ''
    resource_uid: str = ''


@dataclass(frozen=True)
class Finding:
    """Manual-action item surfaced in dry-run output and the final report."""

    category: str
    item: str
    action: str

    def to_dict(self) -> Dict[str, str]:
        """Serialize to the dictionary shape expected by report formatters."""
        return {
            'category': self.category,
            'item': self.item,
            'action': self.action,
        }


class FindingCollector:
    """Insertion-ordered, deduplicated collection of migration findings."""

    def __init__(self) -> None:
        self._items: Dict[Tuple[str, str], Finding] = {}

    def add(self, category: str, item: str, action: str) -> None:
        """Record a finding if (category, item) has not been recorded yet."""
        self._items.setdefault((category, item), Finding(category, item, action))

    def replace(self, category: str, item: str, action: str) -> None:
        """Record or update the finding for (category, item)."""
        self._items[(category, item)] = Finding(category, item, action)

    def extend(self, findings: Iterable[Finding]) -> None:
        """Add multiple findings, preserving first-seen deduplication."""
        for finding in findings:
            self._items.setdefault((finding.category, finding.item), finding)

    def __iter__(self) -> Iterator[Finding]:
        return iter(self._items.values())

    def __len__(self) -> int:
        return len(self._items)


@dataclass
class MappedSecret:
    """Result of mapping a single Delinea secret into Keeper PAM structures."""

    secret_id: int
    title: str
    rotation: RotationPolicy
    mapping: Optional[ChangerMapping]
    resource: Optional[Dict[str, Any]] = None
    login_record: Optional[Dict[str, Any]] = None
    reference_secret_ids: Set[int] = field(default_factory=set)


@dataclass
class DelineaImportPlan:
    """Complete read-only migration plan produced before any vault writes."""

    resources: List[Dict[str, Any]] = field(default_factory=list)
    users: List[Dict[str, Any]] = field(default_factory=list)
    folder_grants: Dict[str, List[AccessGrant]] = field(default_factory=dict)
    secret_grants: List[SecretGrantTarget] = field(default_factory=list)
    rotations: List[RotationPolicy] = field(default_factory=list)
    isolated_count: int = 0

    def all_users(self) -> List[Dict[str, Any]]:
        """Return top-level users plus users nested under every resource."""
        nested = [
            user
            for resource in self.resources
            for user in resource.get('users') or []
        ]
        return list(self.users) + nested

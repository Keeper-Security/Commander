"""
Nested Share Folder — shared utilities used across all API modules.

DRY: centralises every repeated lookup pattern so no other module
in this package ever needs to inline key/user/response logic.
"""

import logging
import re
from typing import Optional, Dict, Any, Tuple

from cryptography.hazmat.primitives.asymmetric import ec

from .. import utils, crypto, api
from ..proto import folder_pb2, record_sharing_pb2

logger = logging.getLogger(__name__)

# Shared Nested Share Folder limits and identifiers.
ROOT_FOLDER_UID = 'AAAAAAAAAAAAAAAAAPmtNA'
MAX_NESTED_SHARE_FOLDER_DEPTH = 5
PAM_RECORD_TYPE_PREFIX = 'pam'
NSF_FOLDER_BATCH_SIZE = 100
NSF_FOLDER_ACCESS_BATCH_SIZE = 100
NSF_FOLDER_ACCESS_UPDATE_BATCH_SIZE = 500
NSF_FOLDER_RECORD_BATCH_SIZE = 500
NSF_FOLDER_REMOVE_BATCH_SIZE = 100
NSF_RECORD_BATCH_SIZE = 1000
NSF_RECORD_REMOVE_BATCH_SIZE = 500
NSF_RECORD_PAGE_SIZE = 500
NSF_FOLDER_ACCESS_PAGE_SIZE = 1000
NSF_APP_INFO_BATCH_SIZE = 100
NSF_IMPORT_THROTTLE_BASE_WAIT = 10.0
NSF_IMPORT_THROTTLE_BACKOFF_MULTIPLIER = 1.5
NSF_IMPORT_THROTTLE_MAX_RETRIES = 5

# Keeper UIDs are 16 random bytes encoded as unpadded base64url (22 chars).
_KEEPER_UID_RE = re.compile(r'^[A-Za-z0-9_-]{22}$')


def is_keeper_uid(value: str) -> bool:
    """True when *value* looks like a Keeper UID (not a display name)."""
    return bool(value and _KEEPER_UID_RE.match(value))


def normalize_parent_uid(uid: Optional[str]) -> str:
    """Normalize root folder UIDs to a consistent ``'root'`` or empty string."""
    if not isinstance(uid, str):
        uid = str(uid) if uid else ''
    if uid == ROOT_FOLDER_UID or uid == 'root':
        return 'root'
    return uid or ''


def normalize_nsf_user_message(message):
    """Replace legacy server terminology in user-facing error text."""
    if not message:
        return message
    return (message
            .replace('Keeper Drive', 'Nested Share Folder')
            .replace('keeper drive', 'nested share folder'))


# ═══════════════════════════════════════════════════════════════════════════
# Key lookup helpers  (previously copy-pasted 9+ / 3+ times)
# ═══════════════════════════════════════════════════════════════════════════

def get_folder_key(params, folder_uid: str, raise_on_missing: bool = True) -> Optional[bytes]:
    """Retrieve the unencrypted folder key from nested_share_folders or subfolder_cache."""
    for cache in (getattr(params, 'nested_share_folders', {}),
                  getattr(params, 'subfolder_cache', {})):
        obj = cache.get(folder_uid)
        if obj and 'folder_key_unencrypted' in obj:
            return obj['folder_key_unencrypted']
    if raise_on_missing:
        raise ValueError(
            f"Folder key not found for folder {folder_uid}. "
            f"Try running 'sync-down' first.")
    return None


def get_record_key(params, record_uid: str, raise_on_missing: bool = True) -> Optional[bytes]:
    """Retrieve the unencrypted record key from nested_share_records or record_cache."""
    for cache in (getattr(params, 'nested_share_records', {}),
                  getattr(params, 'record_cache', {})):
        obj = cache.get(record_uid)
        if obj and 'record_key_unencrypted' in obj:
            return obj['record_key_unencrypted']
    if raise_on_missing:
        raise ValueError(
            f"Record key not found for record {record_uid}. "
            f"Record may not exist or is not accessible.")
    return None


def get_record_from_cache(params, record_uid: str) -> Optional[dict]:
    """Get a record dict from nested_share_records or record_cache."""
    for attr in ('nested_share_records', 'record_cache'):
        cache = getattr(params, attr, {})
        if record_uid in cache:
            return cache[record_uid]
    return None


def get_record_revision(params, record_uid: str, default: int = 0) -> int:
    """Return the highest known revision across NSF and classic caches.

    NSF metadata and classic vault sync can diverge; always prefer the
    freshest revision when sending optimistic-concurrency updates.
    """
    revisions = []
    for attr in ('nested_share_records', 'record_cache'):
        cache = getattr(params, attr, None) or {}
        if record_uid in cache:
            rev = cache[record_uid].get('revision')
            if rev is None:
                continue
            try:
                revisions.append(int(rev))
            except (TypeError, ValueError):
                continue
    return max(revisions) if revisions else default


def patch_record_revision(params, record_uid: str, revision: int) -> None:
    """Write *revision* into both NSF and classic caches when the UID is present."""
    if not revision:
        return
    for attr in ('nested_share_records', 'record_cache'):
        cache = getattr(params, attr, None)
        if cache and record_uid in cache:
            cache[record_uid]['revision'] = revision


def get_record_key_type(params, record_uid: str) -> Optional[int]:
    """Return the record key type if available (legacy AES-CBC vs AES-GCM)."""
    meta = getattr(params, 'meta_data_cache', {}).get(record_uid)
    if meta and 'record_key_type' in meta:
        return meta['record_key_type']
    return None


def encrypt_record_key_for_folder(
    record_key: bytes,
    encryption_key: bytes,
    record_key_type: Optional[int]
) -> Tuple[bytes, int]:
    """Encrypt record_key with encryption_key; returns (ciphertext, key_type)."""
    if record_key_type == folder_pb2.encrypted_by_data_key:
        return crypto.encrypt_aes_v1(record_key, encryption_key), folder_pb2.encrypted_by_data_key
    if record_key_type == folder_pb2.encrypted_by_data_key_gcm:
        return crypto.encrypt_aes_v2(record_key, encryption_key), folder_pb2.encrypted_by_data_key_gcm
    return crypto.encrypt_aes_v2(record_key, encryption_key), folder_pb2.encrypted_by_data_key_gcm


# ═══════════════════════════════════════════════════════════════════════════
# Asymmetric encryption helper  (previously inlined 5+ times)
# ═══════════════════════════════════════════════════════════════════════════

def encrypt_for_recipient(plaintext_key: bytes, public_key, use_ecc: bool) -> bytes:
    """Encrypt *plaintext_key* with the recipient's public key."""
    if use_ecc:
        return crypto.encrypt_ec(plaintext_key, public_key)
    return crypto.encrypt_rsa(plaintext_key, public_key)


# ═══════════════════════════════════════════════════════════════════════════
# User resolution  (previously copy-pasted 4+ times)
# ═══════════════════════════════════════════════════════════════════════════

def resolve_user_uid_bytes(params, user_identifier: str) -> Optional[bytes]:
    """Resolve a user email or account UID to raw account UID bytes.

    Only UID-shaped strings are decoded — never display names.
    """
    is_email = '@' in user_identifier

    if is_email:
        lower = user_identifier.lower()
        if hasattr(params, 'user_cache'):
            for uid_str, username in params.user_cache.items():
                if username.lower() == lower:
                    return utils.base64_url_decode(uid_str)
        if hasattr(params, 'enterprise') and params.enterprise:
            for user in params.enterprise.get('users', []):
                if user.get('username', '').lower() == lower:
                    if user.get('user_account_uid'):
                        return utils.base64_url_decode(user['user_account_uid'])
                    break
        return None

    # Only treat UID-shaped strings as account UIDs — never decode display names.
    if is_keeper_uid(user_identifier):
        try:
            return utils.base64_url_decode(user_identifier)
        except Exception:
            return None
    return None


def resolve_team_uid_bytes(params, team_identifier: str) -> Optional[bytes]:
    """Resolve team UID or display name to team UID bytes.

    Matches classic share-folder: look up shareable
    teams by UID or exact name. Does **not** base64-decode arbitrary strings —
    that produced garbage UIDs (e.g. truncated names) and
    ``bad_inputs_invalid_uid_string`` on ``team_get_keys``.
    """
    identifier = (team_identifier or '').strip()
    if not identifier:
        return None

    team_cache = getattr(params, 'team_cache', None) or {}
    if identifier in team_cache:
        return utils.base64_url_decode(identifier)
    lower = identifier.casefold()
    for uid, t in team_cache.items():
        name = t.get('name') if isinstance(t, dict) else getattr(t, 'name', None)
        if name and name.casefold() == lower:
            return utils.base64_url_decode(uid)

    try:
        share_objects = api.get_share_objects(params).get('teams', {}) or {}
    except Exception:
        share_objects = {}
    if identifier in share_objects:
        return utils.base64_url_decode(identifier)
    for uid, t in share_objects.items():
        name = (t.get('name') if isinstance(t, dict) else None) or ''
        if name and name.casefold() == lower:
            return utils.base64_url_decode(uid)

    # Enterprise teams not always present in get_share_objects — same as classic
    # share-folder when the share-objects list is large / incomplete.
    available = getattr(params, 'available_team_cache', None)
    if len(share_objects) >= 500 or available is None:
        try:
            api.load_available_teams(params)
            available = getattr(params, 'available_team_cache', None)
        except Exception:
            pass
    if not isinstance(available, (list, tuple)):
        available = []
    for t in available:
        uid = t.get('team_uid')
        name = t.get('team_name', '')
        if uid and (uid == identifier or (name and name.casefold() == lower)):
            return utils.base64_url_decode(uid)

    if is_keeper_uid(identifier):
        try:
            return utils.base64_url_decode(identifier)
        except Exception:
            return None
    return None

def resolve_team_identifier(params, team_identifier: str) -> Optional[Tuple[str, bytes]]:
    """Resolve a team name/UID to ``(team_uid_b64, team_uid_bytes)`` or ``None``."""
    uid_bytes = resolve_team_uid_bytes(params, team_identifier)
    if not uid_bytes:
        return None
    return utils.base64_url_encode(uid_bytes), uid_bytes


def get_team_keys(params, team_uid_b64: str):
    """Return the cached ``PublicKeys`` for a team, loading them if needed.
    """
    from ..params import PublicKeys

    if not is_keeper_uid(team_uid_b64):
        raise ValueError(f'Invalid team UID: {team_uid_b64}')

    cached = params.key_cache.get(team_uid_b64)
    has_asym = bool(cached and (getattr(cached, 'rsa', None) or getattr(cached, 'ec', None)))
    if cached and has_asym:
        return cached

    api.load_team_keys(params, [team_uid_b64])
    keys = params.key_cache.get(team_uid_b64)

    has_asym = bool(keys and (getattr(keys, 'rsa', None) or getattr(keys, 'ec', None)))
    if not has_asym:
        try:
            rq = {'command': 'team_get_keys', 'teams': [team_uid_b64]}
            rs = api.communicate(params, rq)
            merged = {
                'aes': getattr(keys, 'aes', b'') or b'' if keys else b'',
                'rsa': getattr(keys, 'rsa', b'') or b'' if keys else b'',
                'ec': getattr(keys, 'ec', b'') or b'' if keys else b'',
            }
            for tk in (rs or {}).get('keys', []):
                if tk.get('team_uid') != team_uid_b64:
                    continue
                # Symmetric/wrapped key in 'key' field
                if 'key' in tk:
                    try:
                        key_type = tk.get('type')
                        encrypted_key = utils.base64_url_decode(tk['key'])
                        if key_type == 1:
                            merged['aes'] = crypto.decrypt_aes_v1(encrypted_key, params.data_key)
                        elif key_type == 2:
                            merged['aes'] = crypto.decrypt_rsa(encrypted_key, params.rsa_key2)
                        elif key_type == 3:
                            merged['aes'] = crypto.decrypt_aes_v2(encrypted_key, params.data_key)
                        elif key_type == 4:
                            merged['aes'] = crypto.decrypt_ec(encrypted_key, params.ecc_key)
                        elif key_type == -1:
                            merged['ec'] = encrypted_key
                        elif key_type == -3:
                            merged['rsa'] = encrypted_key
                    except Exception as e:
                        logger.debug('team_get_keys key decode failed: %s', e)
                # Raw public key in 'team_public_key' field (separate from 'key')
                if 'team_public_key' in tk:
                    try:
                        pub_key_bytes = utils.base64_url_decode(tk['team_public_key'])
                        pub_key_type = tk.get('team_public_key_type')
                        if pub_key_type == -3:
                            merged['rsa'] = pub_key_bytes
                        elif pub_key_type == -1:
                            merged['ec'] = pub_key_bytes
                    except Exception as e:
                        logger.debug('team_get_keys public key decode failed: %s', e)
            if any(merged.values()):
                params.key_cache[team_uid_b64] = PublicKeys(
                    aes=merged['aes'], rsa=merged['rsa'], ec=merged['ec'])
                keys = params.key_cache[team_uid_b64]
        except Exception as exc:
            logger.debug("team_get_keys fallback failed for %s: %s",
                         team_uid_b64, exc)

    if not keys:
        raise ValueError(f"Team key not found for team {team_uid_b64}")
    return keys


def encrypt_for_team(plaintext_key: bytes, team_keys,
                     prefer_aes: bool = False,
                     forbid_rsa: bool = False) -> Tuple[bytes, int]:
    """Encrypt *plaintext_key* using the best available team key.

    Mirrors legacy ``share-folder``: prefer the team AES key when
    *prefer_aes* is set, otherwise try asymmetric keys first, then fall
    back to AES when no public key is available (common for enterprise teams).
    """
    aes = getattr(team_keys, 'aes', None)
    ec_bytes = getattr(team_keys, 'ec', None)
    rsa_bytes = getattr(team_keys, 'rsa', None)

    if prefer_aes and aes:
        if forbid_rsa:
            return (crypto.encrypt_aes_v2(plaintext_key, aes),
                    folder_pb2.encrypted_by_data_key_gcm)
        return (crypto.encrypt_aes_v1(plaintext_key, aes),
                folder_pb2.encrypted_by_data_key)

    if rsa_bytes and not forbid_rsa:
        rsa_key = crypto.load_rsa_public_key(rsa_bytes)
        return (crypto.encrypt_rsa(plaintext_key, rsa_key),
                folder_pb2.encrypted_by_public_key)

    if ec_bytes:
        ec_key = crypto.load_ec_public_key(ec_bytes)
        return (crypto.encrypt_ec(plaintext_key, ec_key),
                folder_pb2.encrypted_by_public_key_ecc)

    raise ValueError(
        "No public key found for team; NSF folder sharing requires the "
        "team's RSA or ECC public key (server requires key type 2)")


def resolve_uid_email(params, user_identifier: str) -> Tuple[Optional[bytes], str]:
    """Resolve user identifier and return (uid_bytes, email_str).

    If *user_identifier* is a UID, tries to find its email.
    """
    uid_bytes = resolve_user_uid_bytes(params, user_identifier)
    is_email = '@' in user_identifier

    if is_email:
        return uid_bytes, user_identifier

    email = user_identifier
    if uid_bytes and hasattr(params, 'user_cache'):
        for uid_str, username in params.user_cache.items():
            if utils.base64_url_decode(uid_str) == uid_bytes:
                email = username
                break
    return uid_bytes, email


# ═══════════════════════════════════════════════════════════════════════════
# Public key resolution  (the 175-line function, kept as single source)
# ═══════════════════════════════════════════════════════════════════════════

def get_user_public_key(params, recipient_email, require_uid=True):
    """Get user's public key from cache / enterprise / API.

    Returns: (public_key_object, use_ecc, user_uid_bytes, needs_invite)
    """
    from ..proto import APIRequest_pb2
    from ..proto.record_pb2 import GetShareObjectsRequest, GetShareObjectsResponse
    from ..params import PublicKeys

    recipient_public_key = None
    use_ecc = False
    needs_invite = False
    recipient_uid_bytes = None

    def _load_pk(rsa_bytes, ec_bytes):
        nonlocal use_ecc
        # A tenant that forbids RSA rejects an RSA-wrapped key
        # ("key type 2 forbidden"), so use the ECC key when there is one.
        if rsa_bytes and not (ec_bytes and getattr(params, 'forbid_rsa', False)):
            use_ecc = False
            return crypto.load_rsa_public_key(rsa_bytes)
        if ec_bytes:
            use_ecc = True
            return crypto.load_ec_public_key(ec_bytes)
        return None

    cache_key = recipient_email.lower()
    cached = params.key_cache.get(recipient_email) or params.key_cache.get(cache_key)
    if cached:
        recipient_public_key = _load_pk(cached.rsa, cached.ec)

    if not recipient_public_key and hasattr(params, 'enterprise') and params.enterprise:
        for user in params.enterprise.get('users', []):
            if user.get('username', '').lower() == recipient_email.lower():
                rsa_b = utils.base64_url_decode(user['public_key']) if user.get('public_key') else None
                ec_b = utils.base64_url_decode(user['public_key_ecc']) if user.get('public_key_ecc') else None
                recipient_public_key = _load_pk(rsa_b, ec_b)
                break

    if not recipient_public_key:
        recipient_public_key, use_ecc, recipient_uid_bytes, needs_invite = \
            _fetch_public_key_from_api(params, recipient_email, _load_pk,
                                       APIRequest_pb2, GetShareObjectsRequest,
                                       GetShareObjectsResponse, PublicKeys)

    if recipient_public_key is not None:
        # The API fallback returns its own use_ecc, which is always False.
        use_ecc = isinstance(recipient_public_key, ec.EllipticCurvePublicKey)

    if not recipient_uid_bytes:
        recipient_uid_bytes = resolve_user_uid_bytes(params, recipient_email)

    if not recipient_uid_bytes and require_uid:
        try:
            rq = GetShareObjectsRequest()
            rs = api.communicate_rest(params, rq, 'vault/get_share_objects',
                                      rs_type=GetShareObjectsResponse)
            if not hasattr(params, 'user_cache'):
                params.user_cache = {}
            for ul in (rs.shareRelationships, rs.shareFamilyUsers,
                       rs.shareEnterpriseUsers, rs.shareMCEnterpriseUsers):
                for su in ul:
                    if su.userAccountUid and su.username:
                        su_uid_b64 = utils.base64_url_encode(su.userAccountUid)
                        params.user_cache[su_uid_b64] = su.username
                        if su.username.lower() == recipient_email.lower():
                            recipient_uid_bytes = (su.userAccountUid if isinstance(su.userAccountUid, bytes)
                                                   else utils.base64_url_decode(su.userAccountUid))
        except Exception as e:
            logger.debug('Failed to resolve user UID for %s: %s',
                         recipient_email, e)

    return recipient_public_key, use_ecc, recipient_uid_bytes, needs_invite


def _fetch_public_key_from_api(params, recipient_email, _load_pk,
                                APIRequest_pb2, GetShareObjectsRequest,
                                GetShareObjectsResponse, PublicKeys):
    """Internal helper for the get_public_keys + share-objects fallback chain."""
    recipient_public_key = None
    use_ecc = False
    recipient_uid_bytes = None
    needs_invite = False

    try:
        lookup_email = recipient_email.lower()
        rq = APIRequest_pb2.GetPublicKeysRequest()
        rq.usernames.append(lookup_email)
        rs = api.communicate_rest(params, rq, 'vault/get_public_keys',
                                  rs_type=APIRequest_pb2.GetPublicKeysResponse)
        for pk in rs.keyResponses:
            if pk.username.lower() == recipient_email.lower():
                if pk.errorCode in ('', 'success'):
                    recipient_public_key = _load_pk(pk.publicKey or None, pk.publicEccKey or None)
                    if recipient_public_key:
                        params.key_cache[recipient_email] = PublicKeys(
                            aes=None, rsa=pk.publicKey or None, ec=pk.publicEccKey or None)
                elif pk.errorCode == 'no_active_share_exist':
                    recipient_public_key, use_ecc, recipient_uid_bytes, needs_invite = \
                        _retry_with_canonical_email(
                            params, recipient_email, _load_pk,
                            APIRequest_pb2, GetShareObjectsRequest,
                            GetShareObjectsResponse, PublicKeys)
                break
    except Exception as e:
        logger.debug('Failed to get the user for %s: %s',
                     recipient_email, e)

    return recipient_public_key, use_ecc, recipient_uid_bytes, needs_invite


def _retry_with_canonical_email(params, recipient_email, _load_pk,
                                 APIRequest_pb2, GetShareObjectsRequest,
                                 GetShareObjectsResponse, PublicKeys):
    """Retry get_public_keys with the server-stored canonical email."""
    recipient_public_key = None
    use_ecc = False
    recipient_uid_bytes = None
    needs_invite = False

    try:
        rq2 = GetShareObjectsRequest()
        rs2 = api.communicate_rest(params, rq2, 'vault/get_share_objects',
                                   rs_type=GetShareObjectsResponse)
        canonical_email = None
        for ul in (rs2.shareRelationships, rs2.shareFamilyUsers,
                   rs2.shareEnterpriseUsers, rs2.shareMCEnterpriseUsers):
            for su in ul:
                if su.username.lower() == recipient_email.lower():
                    canonical_email = su.username
                    if su.userAccountUid:
                        uid = su.userAccountUid
                        recipient_uid_bytes = uid if isinstance(uid, bytes) else utils.base64_url_decode(uid)
                    break
            if canonical_email:
                break

        if canonical_email and canonical_email != recipient_email.lower():
            rq3 = APIRequest_pb2.GetPublicKeysRequest()
            rq3.usernames.append(canonical_email)
            rs3 = api.communicate_rest(params, rq3, 'vault/get_public_keys',
                                       rs_type=APIRequest_pb2.GetPublicKeysResponse)
            for pk3 in rs3.keyResponses:
                if pk3.username.lower() == recipient_email.lower():
                    if pk3.errorCode in ('', 'success'):
                        recipient_public_key = _load_pk(pk3.publicKey or None, pk3.publicEccKey or None)
                        if recipient_public_key:
                            params.key_cache[recipient_email] = PublicKeys(
                                aes=None, rsa=pk3.publicKey or None, ec=pk3.publicEccKey or None)
                    else:
                        needs_invite = True
                    break
        else:
            needs_invite = True
    except Exception:
        needs_invite = True

    return recipient_public_key, use_ecc, recipient_uid_bytes, needs_invite


# ═══════════════════════════════════════════════════════════════════════════
# Share invite helper  (previously duplicated in share + update_share)
# ═══════════════════════════════════════════════════════════════════════════

class ShareInviteSentError(ValueError):
    """Invite was sent; caller should treat as success-with-notice."""


def handle_share_invite(params, recipient_email, needs_invite):
    """Send a share invite if *needs_invite* is True.

    Raises ShareInviteSentError after a successful invite (subclass of ValueError).
    Raises ValueError when the invite could not be sent.
    """
    if not needs_invite:
        return
    try:
        from ..proto import APIRequest_pb2
        rq = APIRequest_pb2.SendShareInviteRequest()
        rq.email = recipient_email
        api.communicate_rest(params, rq, 'vault/send_share_invite')
        raise ShareInviteSentError(
            f"Share invitation has been sent to '{recipient_email}'. "
            f"Please repeat this command once the invitation is accepted.")
    except ShareInviteSentError:
        raise
    except Exception:
        raise ValueError(
            f"No sharing relationship with '{recipient_email}'. "
            f"Please invite them to share first, then repeat this command.")


# ═══════════════════════════════════════════════════════════════════════════
# Folder access response parsing  (previously duplicated 3 times)
# ═══════════════════════════════════════════════════════════════════════════

def parse_folder_access_result(response, folder_uid, user_uid, default_message):
    """Parse a FolderAccessResponse into a standard result dict."""
    if response.folderAccessResults:
        result = response.folderAccessResults[0]
        status_value = result.status
        is_failure = status_value != folder_pb2.SUCCESS
        status_name = folder_pb2.FolderModifyStatus.Name(status_value)
        return {
            'folder_uid': folder_uid,
            'user_uid': user_uid,
            'status': status_name,
            'message': result.message if result.message else default_message,
            'success': not is_failure,
        }
    return {
        'folder_uid': folder_uid,
        'user_uid': user_uid,
        'status': 'SUCCESS',
        'message': default_message,
        'success': True,
    }


# ═══════════════════════════════════════════════════════════════════════════
# Sharing status parsing  (used by record sharing functions)
# ═══════════════════════════════════════════════════════════════════════════

def parse_sharing_status(status) -> Dict[str, Any]:
    """Parse a RecordSharing.Status protobuf into a result dict."""
    try:
        status_name = record_sharing_pb2.SharingStatus.Name(status.status)
    except Exception:
        status_name = str(status.status)

    is_success = status.status == record_sharing_pb2.SUCCESS
    is_pending = status.status == record_sharing_pb2.PENDING_ACCEPT

    return {
        'record_uid': utils.base64_url_encode(status.recordUid),
        'recipient_uid': utils.base64_url_encode(status.recipientUid),
        'status': status_name,
        'message': status.message,
        'success': is_success or is_pending,
        'pending': is_pending,
    }


# ═══════════════════════════════════════════════════════════════════════════
# User public-key loading for folder access  (used by grant/batch)
# ═══════════════════════════════════════════════════════════════════════════

def load_user_public_key(params, user_email):
    """Load a user's public key from key_cache or the server.

    Returns (public_key_object, use_ecc) or raises ValueError.
    """
    user_keys = params.key_cache.get(user_email)
    if not user_keys:
        api.load_user_public_keys(params, [user_email])
        user_keys = params.key_cache.get(user_email)
    if not user_keys:
        raise ValueError(f"Public key not found for user {user_email}")

    if user_keys.rsa and not (user_keys.ec and getattr(params, 'forbid_rsa', False)):
        return crypto.load_rsa_public_key(user_keys.rsa), False
    if user_keys.ec:
        return crypto.load_ec_public_key(user_keys.ec), True
    raise ValueError(f"No valid public key (RSA or ECC) found for user {user_email}")

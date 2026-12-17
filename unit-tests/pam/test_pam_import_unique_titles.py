"""`pam project import` rejects two records with the same title in the same scope (as `extend` / `update` do)."""
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from keepercommander import utils
from keepercommander.commands.pam_import.edit import PAMProjectImportCommand

check = PAMProjectImportCommand._check_unique_titles


def _machine(title, **extra):
    return dict({'type': 'pamMachine', 'title': title, 'host': 'h', 'operating_system': 'linux'}, **extra)


def _errors(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


def test_unique_titles_pass(caplog):
    with caplog.at_level(logging.DEBUG):
        assert check({'resources': [_machine('a'), _machine('b')], 'users': []}) is True
    assert _errors(caplog) == []


def test_same_title_in_the_same_scope_is_rejected(caplog):
    with caplog.at_level(logging.DEBUG):
        assert check({'resources': [_machine('a'), _machine('a')]}) is False
    errors = _errors(caplog)
    assert any('Duplicate import records with same title "a" in same scope (global)' in e for e in errors)
    assert errors[-1] == '1 duplicate title error(s); import aborted. No changes made to vault.'


def test_titles_compare_trimmed_and_case_insensitive(caplog):
    with caplog.at_level(logging.DEBUG):
        assert check({'resources': [_machine('Web 1'), _machine('  web 1 ')]}) is False


def test_same_title_in_different_folders_is_fine(caplog):
    resources = [_machine('a', folder_path='One'), _machine('a', folder_path='Two')]
    with caplog.at_level(logging.DEBUG):
        assert check({'resources': resources}) is True


def test_nested_and_global_users_count_as_records(caplog):
    user = {'type': 'pamUser', 'title': 'svc', 'login': 'svc', 'password': 'p'}
    data = {'resources': [_machine('m', users=[dict(user)])], 'users': [dict(user)]}
    with caplog.at_level(logging.DEBUG):
        assert check(data) is False


def test_explicit_uid_disambiguates(caplog):
    with caplog.at_level(logging.DEBUG):
        assert check({'resources': [_machine('a', uid=utils.generate_uid()), _machine('a', uid=utils.generate_uid())]}) is True


def test_parser_warnings_are_muted_and_logging_is_restored(caplog):
    bad = _machine('a', pam_settings={'connection': {'protocol': 'ssh', 'font_size': '16'}})
    before = logging.root.manager.disable
    with caplog.at_level(logging.DEBUG):
        assert check({'resources': [bad]}) is True
    assert logging.root.manager.disable == before
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_not_a_dict_is_left_to_the_import():
    assert check(None) is True
    assert check([]) is True


# ---------------------------------------------------------------------------
# resolve_domain_admin: a dom_administrative_credential that cannot be resolved is reported
# ---------------------------------------------------------------------------
from types import SimpleNamespace

from keepercommander.commands.pam_import.base import resolve_domain_admin


def _pce(admin='admin1'):
    return SimpleNamespace(dom_administrative_credential=admin, admin_credential_ref='')


def _usr(uid, title='', login=''):
    return SimpleNamespace(uid=uid, title=title, login=login)


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


def test_domain_admin_resolved_by_title_or_login_is_quiet(caplog):
    pce = _pce()
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [_usr('U1', title='other'), _usr('U2', title='admin1')])
    assert pce.admin_credential_ref == 'U2' and _warnings(caplog) == []
    pce = _pce()
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [_usr('U3', login='admin1')])
    assert pce.admin_credential_ref == 'U3' and _warnings(caplog) == []


def test_domain_admin_not_found_is_a_warning(caplog):
    pce = _pce()
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [_usr('U1', title='someone else')])
    assert pce.admin_credential_ref == ''
    assert len(_warnings(caplog)) == 1
    assert 'dom_administrative_credential "admin1" does not match' in _warnings(caplog)[0]
    assert 'global users[] list' in _warnings(caplog)[0] and 'will NOT be set' in _warnings(caplog)[0]


def test_domain_admin_with_no_users_at_all_is_a_warning(caplog):
    for users in ([], None):
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            resolve_domain_admin(_pce(), users, where='the vault records')
        assert len(_warnings(caplog)) == 1 and 'the vault records' in _warnings(caplog)[0]


def test_domain_admin_ambiguous_is_a_warning(caplog):
    pce = _pce()
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [_usr('U1', title='admin1'), _usr('U2', title='admin1')])
    assert pce.admin_credential_ref in ('U1', 'U2')
    assert 'matches 2 pamUser records' in _warnings(caplog)[0]


def test_no_domain_admin_configured_is_quiet(caplog):
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(_pce(''), [])
        resolve_domain_admin(None, [])
    assert _warnings(caplog) == []


# ---- resources: global users[] first, then "Resource.User", then pamDirectory users, then any resource's users ----
def _res(title, rtype, *users):
    return SimpleNamespace(title=title, type=rtype, users=list(users))


def test_global_user_wins_over_nested_ones(caplog):
    pce = _pce()
    resources = [_res('AD1', 'pamDirectory', _usr('N1', title='admin1'))]
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [_usr('G1', title='admin1')], resources=resources)
    assert pce.admin_credential_ref == 'G1' and _warnings(caplog) == []


def test_nested_pamdirectory_user_is_found_before_other_resources(caplog):
    pce = _pce('admin')
    resources = [_res('M1', 'pamMachine', _usr('M-ADMIN', title='admin')),
                 _res('AD1', 'pamDirectory', _usr('AD-ADMIN', title='admin'))]
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [], resources=resources)
    assert pce.admin_credential_ref == 'AD-ADMIN' and _warnings(caplog) == []


def test_resource_dot_user_picks_one_of_many_same_names(caplog):
    resources = [_res('M1', 'pamMachine', _usr('M1-ROOT', title='root')),
                 _res('M2', 'pamMachine', _usr('M2-ROOT', title='root')),
                 _res('AD1', 'pamDirectory', _usr('AD-ROOT', title='root'))]
    for ref, expected in (('M2.root', 'M2-ROOT'), ('M1.root', 'M1-ROOT'), ('AD1.root', 'AD-ROOT')):
        pce = _pce(ref)
        with caplog.at_level(logging.WARNING):
            resolve_domain_admin(pce, [], resources=resources)
        assert pce.admin_credential_ref == expected, ref
    assert _warnings(caplog) == []


def test_resource_dot_user_by_login_and_dots_in_titles(caplog):
    resources = [_res('dc.example.com', 'pamDirectory', _usr('U1', title='Domain Admin', login='dadmin'))]
    for ref in ('dc.example.com.Domain Admin', 'dc.example.com.dadmin'):
        pce = _pce(ref)
        with caplog.at_level(logging.WARNING):
            resolve_domain_admin(pce, [], resources=resources)
        assert pce.admin_credential_ref == 'U1', ref
    assert _warnings(caplog) == []


def test_same_name_on_two_directories_is_ambiguous_without_the_dot_form(caplog):
    pce = _pce('admin')
    resources = [_res('AD1', 'pamDirectory', _usr('A1', title='admin')), _res('AD2', 'pamDirectory', _usr('A2', title='admin'))]
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [], resources=resources)
    assert pce.admin_credential_ref == 'A1'
    assert 'matches 2 pamUser records' in _warnings(caplog)[0] and 'Resource.User' in _warnings(caplog)[0]


def test_not_found_with_resources_mentions_the_dot_form(caplog):
    pce = _pce('nobody')
    with caplog.at_level(logging.WARNING):
        resolve_domain_admin(pce, [_usr('G1', title='x')], resources=[_res('AD1', 'pamDirectory', _usr('A1', title='y'))])
    assert pce.admin_credential_ref == ''
    assert 'under its resources' in _warnings(caplog)[0] and '"Resource.User"' in _warnings(caplog)[0]

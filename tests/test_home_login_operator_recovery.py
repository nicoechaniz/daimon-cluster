"""Operator-assisted recovery: exact operator, exact paired human, same browser."""
from contextlib import closing
from http.client import HTTPConnection
from urllib.parse import urlencode, urlsplit

import pytest

from clusterctl.homes import operator_recovery as recovery
from clusterctl.homes.policy import Actor
from clusterctl.homes.service import handler
from tests.test_home_gateway import serving
from tests.test_home_login import login_system, master  # noqa: F401
from tests.test_home_passkeys import system  # noqa: F401


def grant(app, operator='human', home='two', **extra):
    return recovery.issue(app, home=home, operator=operator, reason='paired human cannot reach their daimon',
                          authorization='paired human decision (fixture)', **extra)['grant']


def browser(app):
    request, proof = app.sessions.request(home=app.sso.context, origin=app.sso.origin)
    return request['code'], proof


def claim(app, code, proof):
    return app.sessions.claim(home=app.sso.context, origin=app.sso.origin, code=code, proof=proof,
                              current_actor=app.policy.current)


@pytest.fixture
def third(login_system, monkeypatch):
    app, clock = login_system
    monkeypatch.setitem(app.authority.people, 'third', Actor('third', 'human', 'v1', 'Third'))
    return app, clock


def test_named_operator_recovers_exact_paired_human_in_requesting_browser_only(login_system):
    app, _ = login_system
    token, _ = master(app)
    identifier = grant(app)
    code, proof = browser(app)
    assert claim(app, code, proof) == ({'status': 'pending'}, None)
    result = recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code.lower())
    assert result['beneficiary'] == 'Other' and result['device_sign_in'] == 'pending-requesting-browser'
    with pytest.raises(ValueError, match='home_pairing_unavailable'):
        claim(app, code, 'another-browser-proof')
    status, session = claim(app, code, proof)
    assert status['status'] == 'approved'
    assert app.sso.identity(session).ref == 'other'
    # Pairing, the operator's own identity and audiences are unchanged.
    assert app.authority.paired_human('two') == 'other' and app.authority.paired_human('one') == 'human'
    assert app.sso.identity(token).ref == 'human'
    actor = app.sso.identity(session)
    assert not app.policy.allows({'visibility': 'human'}, home='one', subject=actor)
    receipt = recovery.report(app, identifier)['grants'][0]
    assert (receipt['state'], receipt['device_sign_in']) == ('approved', 'claimed-by-requesting-browser')
    assert (receipt['operator'], receipt['beneficiary']) == ('human', 'other')
    assert [h['event'] for h in receipt['history']] == ['granted', 'approved']
    with closing(app.sessions.connect()) as db:
        stored = db.execute('SELECT request FROM operator_recovery_history WHERE event=?', ('approved',)).fetchone()
    assert stored['request'] != code and len(stored['request']) == 64


def test_wrong_operator_cannot_use_another_operators_grant(third):
    app, _ = third
    token, _ = master(app)
    identifier = grant(app, operator='third')
    code, proof = browser(app)
    with pytest.raises(ValueError, match='wrong_operator'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    assert claim(app, code, proof) == ({'status': 'pending'}, None)
    assert recovery.report(app, identifier)['grants'][0]['state'] == 'open'


def test_unauthenticated_or_stale_operator_sign_in_is_refused(login_system):
    app, clock = login_system
    token, _ = master(app)
    identifier = grant(app)
    code, _ = browser(app)
    with pytest.raises(ValueError, match='fresh_browser'):
        recovery.approve(app, token='not-a-session', browser_proof='', grant_id=identifier, code=code)
    clock[0] += 901
    code, _ = browser(app)
    with pytest.raises(ValueError, match='fresh_browser'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)


def test_operator_cannot_select_or_overwrite_another_account(login_system, monkeypatch):
    app, _ = login_system
    token, _ = master(app)
    identifier = grant(app)
    # A request already approved for a different identity is not reassigned.
    code, proof = browser(app)
    app.sessions.approve(home=app.sso.context, code=code, subject=app.authority.actor('human'))
    with pytest.raises(ValueError, match='request_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    assert app.sso.identity(claim(app, code, proof)[1]).ref == 'human'
    # The grant pins the pairing observed when it was issued.
    monkeypatch.setattr(type(app.authority), 'paired_human', lambda self, home: 'human')
    code, _ = browser(app)
    with pytest.raises(ValueError, match='beneficiary_changed'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)


def test_changed_beneficiary_revision_invalidates_grant(login_system, monkeypatch):
    app, _ = login_system
    token, _ = master(app)
    identifier = grant(app)
    monkeypatch.setitem(app.authority.people, 'other', Actor('other', 'human', 'v2', 'Other'))
    code, _ = browser(app)
    with pytest.raises(ValueError, match='beneficiary_changed'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)


def test_codes_from_before_the_grant_are_never_accepted(login_system):
    app, clock = login_system
    token, _ = master(app)
    code, proof = browser(app)
    clock[0] += 1
    identifier = grant(app)
    with pytest.raises(ValueError, match='request_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    assert claim(app, code, proof) == ({'status': 'pending'}, None)


def test_expired_grant_and_expired_request_are_refused(login_system):
    app, clock = login_system
    token, _ = master(app)
    identifier = grant(app, ttl=60)
    code, proof = browser(app)
    clock[0] += 61
    with pytest.raises(ValueError, match='fresh_browser|grant_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    token, _ = master(app)
    with pytest.raises(ValueError, match='grant_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    identifier = grant(app)
    code, proof = browser(app)
    clock[0] += 901
    token, _ = master(app)
    with pytest.raises(ValueError, match='request_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    with pytest.raises(ValueError, match='home_pairing_unavailable'):
        claim(app, code, proof)


def test_grant_and_code_are_single_use(login_system):
    app, _ = login_system
    token, _ = master(app)
    identifier = grant(app)
    code, proof = browser(app)
    recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    second, _ = browser(app)
    with pytest.raises(ValueError, match='grant_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=second)
    claim(app, code, proof)
    another = grant(app)
    with pytest.raises(ValueError, match='request_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=another, code=code)
    recovery.revoke(app, another)
    with pytest.raises(ValueError, match='grant_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=another, code=second)


def test_standing_grant_approves_each_fresh_code_until_revoked(login_system, monkeypatch):
    app, clock = login_system
    token, _ = master(app)
    identifier = grant(app, standing=True)
    with pytest.raises(ValueError, match='standing_grant_exists'):
        grant(app, standing=True)
    stale, _ = browser(app)  # codes are still never older than the grant... nor reused
    for _ in range(2):
        code, proof = browser(app)
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
        assert claim(app, code, proof)[0]['status'] == 'approved'
        with pytest.raises(ValueError, match='request_unavailable'):
            recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    receipt = recovery.report(app, identifier)['grants'][0]
    assert (receipt['state'], receipt['standing'], receipt['expires_at']) == ('standing', True, None)
    assert [h['event'] for h in receipt['history']] == ['granted', 'approved', 'approved']
    operator = app.sso.identity(token)
    assert [g['id'] for g in recovery.pending(app, operator)] == [identifier]
    recovery.revoke(app, identifier)
    code, _ = browser(app)
    with pytest.raises(ValueError, match='grant_unavailable'):
        recovery.approve(app, token=token, browser_proof='', grant_id=identifier, code=code)
    assert recovery.pending(app, operator) == []


def test_used_sessions_slide_and_unused_ones_end_after_idle(login_system):
    from clusterctl.homes.sessions import IDLE_SECONDS
    app, clock = login_system
    token, _ = master(app)
    for _ in range(4):  # a year of use, one visit every 80 days
        clock[0] += 80 * 86400
        assert app.sso.identity(token) is not None
    clock[0] += IDLE_SECONDS + 1  # then 90 days without use
    assert app.sso.identity(token) is None


def test_signed_in_human_without_passkey_is_offered_one_while_fresh(login_system):
    from clusterctl.homes.login import passkey_offer
    app, clock = login_system
    token, _ = master(app)
    actor = app.sso.identity(token)
    assert not passkey_offer(app, actor, token)  # already has one
    with closing(app.sessions.connect()) as db:
        db.execute('UPDATE passkeys SET revoked=1')
        db.commit()
    assert passkey_offer(app, actor, token)
    clock[0] += 901  # registration needs a sign-in under 15 minutes
    assert not passkey_offer(app, actor, token)


def test_grant_issue_is_narrow(login_system):
    app, _ = login_system
    with pytest.raises(ValueError, match='another_human'):
        grant(app, operator='other')
    with pytest.raises(ValueError, match='operator_unavailable'):
        grant(app, operator='owner')
    with pytest.raises(ValueError, match='lifetime'):
        grant(app, ttl=7200)
    with pytest.raises(ValueError, match='unknown'):
        grant(app, home='missing')
    with pytest.raises(ValueError, match='reason'):
        recovery.issue(app, home='two', operator='human', reason=' ', authorization='x')


def test_http_operator_page_requires_login_origin_and_exact_form(login_system):
    app, _ = login_system
    token, _ = master(app)
    identifier = grant(app)
    code, proof = browser(app)
    with serving(handler(app)) as base:
        conn = HTTPConnection(urlsplit(base).netloc)
        def call(method, path, headers, body=None):
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            return response.status, response.read()
        status, _ = call('GET', '/access/operator-recovery', {'Host': 'auth.example.test'})
        assert status in (401, 403, 404)  # same as /access/keys without a session
        status, page = call('GET', '/access/operator-recovery', {'Host': 'auth.example.test', 'Cookie': '__Host-home=' + token})
        assert status == 200 and identifier.encode() in page and b'Other' in page
        assert b'/login.js' in page and b'passkey-status' in page  # approval asks for the passkey in place
        form = urlencode({'grant': identifier, 'code': code})
        for origin in ('https://two.example.test', 'null'):
            status, _ = call('POST', '/access/operator-recovery',
                {'Host': 'auth.example.test', 'Origin': origin, 'Cookie': '__Host-home=' + token}, form)
            assert status == 403
        status, _ = call('POST', '/access/operator-recovery', {'Host': 'auth.example.test',
            'Origin': app.sso.origin, 'Cookie': '__Host-home=' + token}, urlencode({'grant': identifier, 'code': code, 'actor': 'human'}))
        assert status >= 400
        stale = urlencode({'grant': identifier, 'code': 'AAAAAAAAAA'})
        status, body = call('POST', '/access/operator-recovery', {'Host': 'auth.example.test',
            'Origin': app.sso.origin, 'Cookie': '__Host-home=' + token}, stale)
        assert status == 403 and 'recargue su página'.encode() in body  # plain reason, grant kept
        status, body = call('POST', '/access/operator-recovery', {'Host': 'auth.example.test',
            'Origin': app.sso.origin, 'Cookie': '__Host-home=' + token}, form)
        assert status == 200 and b'Other' in body
        conn.close()
    assert app.sso.identity(claim(app, code, proof)[1]).ref == 'other'

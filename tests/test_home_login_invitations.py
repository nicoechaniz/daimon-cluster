"""The operator hands over a code; the newcomer has nobody to hand one to."""
from contextlib import closing
from http.client import HTTPConnection
import re
from urllib.parse import urlencode, urlsplit

import pytest

from clusterctl.homes import invitations, operator_recovery as recovery
from clusterctl.homes.login import passkey_offer
from clusterctl.homes.policy import Actor
from clusterctl.homes.service import handler
from tests.test_home_gateway import serving
from tests.test_home_login import login_system, master  # noqa: F401
from tests.test_home_passkeys import system  # noqa: F401


def invite(app, home='two', **extra):
    return invitations.invite(app, home=home, operator='human', authorization='fixture decision', **extra)


def test_the_invited_person_enters_with_only_the_code(login_system):
    app, _ = login_system
    made = invite(app)
    assert made['person'] == 'Other' and re.fullmatch(r'[A-Z2-9]{5}-[A-Z2-9]{5}', made['code'])
    session, proof = invitations.accept(app, ' ' + made['code'].lower().replace('-', ' ') + ' ')
    person = app.sso.identity(session)
    assert person.ref == 'other' and app.authority.paired_human('two') == 'other'
    assert not app.policy.allows({'visibility': 'human'}, home='one', subject=person)
    assert passkey_offer(app, person, session)
    with closing(app.sessions.connect()) as db:  # fresh enough to keep a passkey, in this browser only
        assert app.passkeys.elevated(db, app.sso.context, app.sso.origin, session, proof).ref == 'other'
        with pytest.raises(ValueError, match='fresh_browser'):
            app.passkeys.elevated(db, app.sso.context, app.sso.origin, session, 'another')
        stored = ' '.join(str(v) for r in db.execute('SELECT * FROM login_invitations') for v in r)
    assert made['code'] not in stored and made['code'].replace('-', '') not in stored
    assert made['code'] not in str(invitations.report(app))


@pytest.mark.parametrize('code', ['', 'AAAAA', 'AAAAA-AAAAA', 'A' * 500, None])
def test_another_code_opens_nothing(login_system, code):
    app, _ = login_system
    invite(app)
    with pytest.raises(ValueError, match='login_invitation_unavailable'):
        invitations.accept(app, code)
    assert invitations.report(app)['invitations'][0]['browsers'] == 0


def test_it_ends_by_time_uses_replacement_and_revocation(login_system):
    app, clock = login_system
    def refused(code):
        with pytest.raises(ValueError, match='login_invitation_unavailable'):
            invitations.accept(app, code)
    first = invite(app)
    for _ in range(invitations.MAX_USES):
        invitations.accept(app, first['code'])
    refused(first['code'])
    second, other_home = invite(app), invite(app, home='one')
    third = invite(app)
    refused(second['code'])
    assert app.sso.identity(invitations.accept(app, other_home['code'])[0]).ref == 'human'
    invitations.revoke(app, third['invitation'])
    refused(third['code'])
    last = invite(app, ttl=60)
    clock[0] += 60
    refused(last['code'])
    assert [i['state'] for i in invitations.report(app)['invitations']].count('open') == 1


def test_it_follows_the_pairing_and_not_the_person_it_was(login_system, monkeypatch):
    app, _ = login_system
    made = invite(app)
    monkeypatch.setitem(app.authority.people, 'other', Actor('other', 'human', 'v2', 'Other'))
    assert app.sso.identity(invitations.accept(app, made['code'])[0]).revision == 'v2'
    monkeypatch.setattr(type(app.authority), 'paired_human', lambda self, home: 'human')
    with pytest.raises(ValueError, match='login_invitation_unavailable'):
        invitations.accept(app, made['code'])


def test_who_may_invite(login_system):
    app, _ = login_system
    for wrong in (dict(home='missing'), dict(operator='owner'), dict(authorization=' '), dict(ttl=8 * 86400), dict(ttl=True)):
        with pytest.raises(ValueError):
            invitations.invite(app, **{**dict(home='two', operator='human', authorization='x'), **wrong})
    token, _ = master(app)
    once = recovery.issue(app, home='two', operator='human', reason='r', authorization='a')['grant']
    standing = recovery.issue(app, home='two', operator='human', reason='r', authorization='a', standing=True)['grant']
    by = lambda grant, token: invitations.invite_by_grant(app, token=token, browser_proof='', grant_id=grant)
    with pytest.raises(ValueError, match='grant_unavailable'):
        by(once, token)
    with pytest.raises(ValueError, match='fresh_browser'):
        by(standing, 'nobody')
    stranger, _ = invitations.accept(app, by(standing, token)['code'])
    with pytest.raises(ValueError, match='fresh_browser|wrong_operator'):
        by(standing, stranger)
    recovery.revoke(app, standing)
    with pytest.raises(ValueError, match='grant_unavailable'):
        by(standing, token)


def test_host_approves_the_code_on_the_screen_once(login_system):
    app, clock = login_system
    def approve(code, home='two'):
        return invitations.approve(app, context=app.sso.context, home=home, operator='human', authorization='x', code=code)
    request, proof = app.sessions.request(home=app.sso.context, origin=app.sso.origin)
    where = dict(home=app.sso.context, origin=app.sso.origin, code=request['code'])
    assert not app.sessions.approved(**where, proof=proof)
    assert approve(request['code'].lower())['person'] == 'Other'
    assert app.sessions.approved(**where, proof=proof) and not app.sessions.approved(**where, proof='another')
    with pytest.raises(ValueError, match='login_request_unavailable'):
        approve(request['code'], 'one')  # never given to somebody else afterwards
    assert app.sso.identity(app.sessions.claim(**where, proof=proof, current_actor=app.policy.current)[1]).ref == 'other'
    old, _ = app.sessions.request(home=app.sso.context, origin=app.sso.origin)
    elsewhere, _ = app.sessions.request(home='two', origin=app.homes['two']['public_url'])
    clock[0] += 901
    for code in (old['code'], elsewhere['code'], ''):
        with pytest.raises(ValueError, match='login_request_unavailable'):
            approve(code)


def test_http_from_the_home_to_the_home_with_only_the_code(login_system):
    app, _ = login_system
    made = invite(app)
    two = app.homes['two']['public_url']
    with serving(handler(app)) as base:
        conn = HTTPConnection(urlsplit(base).netloc)
        def call(method, path, cookie='', form=None, origin=app.sso.origin, host='auth.example.test'):
            conn.request(method, path, urlencode(form) if form else None,
                         {'Host': host, 'Cookie': cookie, **({'Origin': origin} if form else {})})
            answer = conn.getresponse()
            return answer.status, answer.read().decode(), '; '.join(
                v.split(';')[0] for k, v in answer.getheaders() if k.lower() == 'set-cookie')
        request, target_proof = app.sso.begin('two', two, '/interaction/pair')
        status, page, _ = call('GET', '/signin?request=' + request)
        assert status == 200 and page.index('action="/access/invitation"') < page.index('passkey-action')
        form = {'code': made['code'], 'request': request}
        assert call('POST', '/access/invitation', form=form, origin='https://two.example.test')[0] == 403
        status, page, cookies = call('POST', '/access/invitation', form={**form, 'code': 'AAAAA-AAAAA'})
        assert status == 403 and 'no funcionó' in page and request in page and not cookies
        status, page, cookies = call('POST', '/access/invitation', form=form)
        assert status == 200 and '/signin?request=' + request in page and '__Host-home-proof=' in cookies
        status, page, _ = call('GET', '/signin?request=' + request + '&later=1', cookies)
        secret = re.search(r'name="response" value="([^"]+)"', page)[1]
        session, destination = app.sso.redeem('two', two, request, secret, target_proof)
        assert destination == '/interaction/pair' and app.identity(session, 'two', two).ref == 'other'
        # A code on the screen: the page can ask only about its own.
        status, page, proof = call('GET', '/access')
        code = re.search(r'<strong>([0-9A-F]{10})</strong>', page)[1]
        assert 'claim-status' in page and call('GET', '/access/claim?code=' + code, proof)[1] == '{"approved": false}'
        again, other = (re.search(r'<strong>([0-9A-F]{10})</strong>', call('GET', '/access', who)[1])[1] for who in (proof, ''))
        assert again == code != other  # loading it again keeps the code; another browser has its own
        invitations.approve(app, context=app.sso.context, home='two', operator='human', authorization='x', code=code)
        assert call('GET', '/access/claim?code=' + code, proof)[1] == '{"approved": true}'
        assert call('GET', '/access/claim?code=' + code)[1] == '{"approved": false}'
        # The operator makes one on their page.
        token, _ = master(app)
        standing = recovery.issue(app, home='two', operator='human', reason='r', authorization='a', standing=True)['grant']
        assert 'name="invite"' in call('GET', '/access/operator-recovery', '__Host-home=' + token)[1]
        status, page, _ = call('POST', '/access/operator-recovery', '__Host-home=' + token, {'invite': standing})
        made = re.search(r'<h1>([A-Z2-9-]{11})</h1>', page)[1]
        assert status == 200 and app.sso.identity(invitations.accept(app, made)[0]).ref == 'other'
        conn.close()


def test_naming_the_person_is_enough_when_one_browser_waits(login_system):
    app, _ = login_system
    def screen(home):
        request, _ = app.sso.begin(home, app.homes[home]['public_url'], '/')
        made, proof = app.sessions.request(home=app.sso.context, origin=app.sso.origin)
        invitations.heading(app, made['code'], request)
        return made['code'], proof
    def approve(code=None):
        return invitations.approve(app, context=app.sso.context, home='two', operator='human', authorization='x', code=code)
    with pytest.raises(ValueError, match='nobody_waits'):
        approve()
    other, _ = screen('one')
    nowhere, _ = app.sessions.request(home=app.sso.context, origin=app.sso.origin)
    code, proof = screen('two')
    assert {w['code']: w['home'] for w in invitations.waiting(app, app.sso.context)} == {code: 'two', other: 'one', nowhere['code']: None}
    approve()
    assert app.sessions.approved(home=app.sso.context, origin=app.sso.origin, code=code, proof=proof)
    first, second = screen('two')[0], screen('two')[0]
    with pytest.raises(ValueError, match='several_browsers_wait'):
        approve()
    approve(second)
    assert {w['code'] for w in invitations.waiting(app, app.sso.context)} == {other, nowhere['code'], first}

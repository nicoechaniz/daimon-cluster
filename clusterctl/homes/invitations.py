"""Sign-in invitations: the operator hands a person a code, and nobody has to hand one back.

The ordinary code is shown to the newcomer, who has to send it to someone. A
newcomer whose only way to talk is the application they are entering cannot. An
invitation goes the other way: the operator gives it, and the person types it.

It proves one thing, that this browser is of the current paired human of one
home. It ends in the same approved request and claim as the ordinary code, so
sessions, passkey enrolment, pairings and audiences stay as they are. Only a
digest is kept. It serves once, and only together with the session it opens; a
later invitation for that person ends the earlier ones. A wrong code costs
nothing to anybody: a limit of attempts would let a stranger's mistakes close
the door to a family, and the length already makes guessing useless. Who is the
current paired human is asked when it is used, not when it is given.
"""
from contextlib import closing
import hashlib
import json
import secrets
import unicodedata

from .operator_recovery import _digest as _recovery_digest, _history, _text, ensure as ensure_recovery
from .sessions import hash_token

SCHEMA = 'dm.home-login-invitation/v1'
ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'  # none that reads as another
LENGTH = 10  # 49 bits for at most a week, always answered by the same refusal
DAY = 86400
MAX_TTL = 7 * DAY
REQUEST_TTL = 900


def ensure(db):
    ensure_recovery(db)
    db.execute('''CREATE TABLE IF NOT EXISTS login_invitations(
        id TEXT PRIMARY KEY, digest TEXT UNIQUE, home TEXT NOT NULL, beneficiary TEXT NOT NULL,
        operator TEXT NOT NULL, authorization TEXT NOT NULL, created INTEGER NOT NULL,
        expires INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0)''')
    # Which home the browser that shows a code was going to: so a person can be named instead of a code.
    db.execute('CREATE TABLE IF NOT EXISTS login_code_homes(code TEXT PRIMARY KEY, home TEXT NOT NULL)')


def heading(app, code, request):
    """Keeps where the browser that now shows this code was going, if it came from a home."""
    def act(db, now):
        db.execute('DELETE FROM login_code_homes WHERE code NOT IN (SELECT code FROM requests)')
        db.execute('INSERT OR REPLACE INTO login_code_homes SELECT ?,home FROM login_requests WHERE id=?', (code, request))
    _transaction(app, act)


def _waiting(app, db, now, context):
    return [
        {'code': r['code'], 'home': r['home'], 'home_name': app.homes.get(r['home'], {}).get('name'),
         'asked': r['expires'] - REQUEST_TTL, 'expires_at': r['expires']}
        for r in db.execute('SELECT r.code,r.expires,h.home FROM requests r LEFT JOIN login_code_homes h ON h.code=r.code '
                            'WHERE r.home=? AND r.actor IS NULL AND r.claimed=0 AND r.expires>? ORDER BY r.expires DESC',
                            (context, now))]


def waiting(app, context):
    """The codes on a screen now, newest first, with the home each browser was going to."""
    return _transaction(app, lambda db, now: _waiting(app, db, now, context))


def entered(db, now, code):
    """Kept with the session itself: the person whom an operator let in has entered."""
    ensure(db)
    row = db.execute('SELECT * FROM operator_recovery_history WHERE request IN (?,?) ORDER BY id DESC LIMIT 1',
                     (_digest(code), _recovery_digest(code))).fetchone()
    if row and row['event'] != 'signed-in':
        _history(db, {**dict(row), 'id': row['grant_id']}, 'signed-in', now, row['request'])


def entries(app, home, person=None):
    """Who was let into this home, by whom and when they entered: for its daimon and its person."""
    def name(reference):
        actor = app.authority.actor(reference)
        return actor.name if actor else reference
    return _transaction(app, lambda db, now: [
        {'person': name(r['beneficiary']), 'let_in_by': name(r['operator']), 'signed_in': r['observed']}
        for r in db.execute("SELECT * FROM operator_recovery_history WHERE event='signed-in' AND home=? "
                            'AND (? IS NULL OR beneficiary=?) ORDER BY id DESC LIMIT 50', (home, person, person))])


def normal(code):
    return ''.join(c for c in code.upper() if c in ALPHABET) if isinstance(code, str) and len(code) <= 64 else ''


def plain(name):
    return ''.join(c for c in unicodedata.normalize('NFKD', name) if not unicodedata.combining(c)).casefold().strip()


def _digest(code):
    return hashlib.sha256(b'dm.home-login-invitation/v1\0' + code.encode()).hexdigest()


def _people(app, home, operator):
    if home not in app.homes:
        raise ValueError('unknown_login_invitation_home')
    person = app.authority.actor(app.authority.paired_human(home) or '')
    actor = app.authority.actor(operator) if isinstance(operator, str) else None
    if not person or person.kind != 'human' or not person.enabled:
        raise ValueError('home_pairing_unavailable')
    if not actor or actor.kind != 'human' or not actor.enabled:
        raise ValueError('login_invitation_operator_unavailable')
    return person, actor


def _transaction(app, act):
    with closing(app.sessions.connect()) as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            ensure(db)
            result = act(db, app.sessions.now(db))
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise


def _invite(app, db, now, home, person, actor, authorization, ttl):
    code = ''.join(secrets.choice(ALPHABET) for _ in range(LENGTH))
    for old in db.execute('SELECT * FROM login_invitations WHERE home=? AND beneficiary=? AND digest IS NOT NULL '
                          'AND revoked=0 AND uses=0 AND expires>?', (home, person.ref, now)).fetchall():
        db.execute('UPDATE login_invitations SET revoked=1 WHERE id=?', (old['id'],))
        _history(db, old, 'invitation-replaced', now)
    row = dict(id=secrets.token_urlsafe(18), digest=_digest(code), home=home, beneficiary=person.ref,
               operator=actor.ref, authorization=authorization, created=now, expires=now + ttl)
    db.execute('INSERT INTO login_invitations(id,digest,home,beneficiary,operator,authorization,created,expires)'
               ' VALUES(?,?,?,?,?,?,?,?)', tuple(row.values()))
    _history(db, row, 'invited', now)
    return {'schema': SCHEMA, 'invitation': row['id'], 'code': code[:5] + '-' + code[5:], 'home': home,
            'home_name': app.homes[home]['name'], 'person': person.name, 'expires_at': row['expires'],
            }


def invite(app, *, home, operator, authorization, ttl=MAX_TTL):
    """By the host operator. The code is in this answer and nowhere else."""
    if type(ttl) is not int or not 60 <= ttl <= MAX_TTL:
        raise ValueError('invalid_login_invitation_lifetime')
    authorization = _text(authorization, 'authorization')
    person, actor = _people(app, home, operator)
    return _transaction(app, lambda db, now: _invite(app, db, now, home, person, actor, authorization, ttl))


def invite_by_grant(app, *, token, browser_proof, grant_id):
    """By the named operator of a standing recovery grant, freshly signed in."""
    def act(db, now):
        signed = app.passkeys.elevated(db, app.sso.context, app.sso.origin, token, browser_proof)
        grant = db.execute('SELECT * FROM operator_recovery_grants WHERE id=? AND standing=1 AND revoked=0',
                           (grant_id,)).fetchone()
        if not grant or grant['home'] not in app.homes:
            raise ValueError('operator_recovery_grant_unavailable')
        if signed.ref != grant['operator']:
            raise ValueError('operator_recovery_wrong_operator')
        person, actor = _people(app, grant['home'], signed.ref)
        if person.ref != grant['beneficiary']:
            raise ValueError('operator_recovery_beneficiary_changed')
        return _invite(app, db, now, grant['home'], person, actor, 'standing grant ' + grant['id'], MAX_TTL)
    return _transaction(app, act)


def accept(app, code):
    """This browser becomes the invited person's: (session, proof of this browser)."""
    code = normal(code)
    proof = app.sessions.secret()

    def act(db, now):
        row = db.execute('SELECT * FROM login_invitations WHERE digest=?',
                         (_digest(code),)).fetchone() if len(code) == LENGTH else None
        person = app.authority.actor(row['beneficiary']) if row else None
        if (not row or row['revoked'] or row['expires'] <= now or row['uses']
                or row['home'] not in app.homes or not person or person.kind != 'human' or not person.enabled
                or app.authority.paired_human(row['home']) != person.ref):
            raise ValueError('login_invitation_unavailable')
        request = secrets.token_hex(5).upper()
        subject = app.policy.current(person.ref, person.revision)
        if not subject:
            raise ValueError('login_invitation_unavailable')
        db.execute('INSERT INTO requests VALUES(?,?,?,?,?,?,?,0)',
                   (request, hash_token(proof), app.sso.context, app.sso.origin, now + REQUEST_TTL,
                    person.ref, person.revision))
        db.execute('UPDATE login_invitations SET uses=1 WHERE id=?', (row['id'],))
        _history(db, row, 'invitation-accepted', now, _digest(request))
        made = db.execute('SELECT * FROM requests WHERE code=?', (request,)).fetchone()
        return app.sessions.deliver(db, row=made, proof=proof, subject=subject, entered=entered)
    return _transaction(app, act), proof


def approve(app, *, context, home, operator, authorization, code=None):
    """By the host operator: what the person has on the screen now, as the paired human of that home.

    Without a code it is the one browser that was going to that home. If there
    are several it is not guessed: whoever opens that address asks for one too.
    """
    authorization = _text(authorization, 'authorization')
    person, actor = _people(app, home, operator)
    named = code

    def act(db, now):
        code = named.strip().upper() if isinstance(named, str) else ''
        if named is None:  # seen and approved in this one transaction
            seen = [w['code'] for w in _waiting(app, db, now, context) if w['home'] == home]
            if len(seen) != 1:
                raise ValueError('several_browsers_wait_name_the_code' if seen else 'nobody_waits_for_that_home')
            code = seen[0]
        if db.execute('UPDATE requests SET actor=?,revision=? WHERE code=? AND home=? AND actor IS NULL AND '
                      'claimed=0 AND expires>?', (person.ref, person.revision, code, context, now)).rowcount != 1:
            raise ValueError('login_request_unavailable')
        row = dict(id=secrets.token_urlsafe(18), home=home, beneficiary=person.ref, operator=actor.ref)
        db.execute('INSERT INTO login_invitations(id,digest,home,beneficiary,operator,authorization,created,expires,'
                   'uses) VALUES(?,NULL,?,?,?,?,?,?,1)', (*row.values(), authorization, now, now))
        _history(db, row, 'host-approved', now, _digest(code))
        return {'schema': SCHEMA, 'status': 'approved', 'person': person.name, 'home_name': app.homes[home]['name']}
    return _transaction(app, act)


def revoke(app, identifier):
    def act(db, now):
        row = db.execute('SELECT * FROM login_invitations WHERE id=? AND digest IS NOT NULL', (identifier,)).fetchone()
        if not row:
            raise ValueError('login_invitation_unavailable')
        if not row['revoked']:
            db.execute('UPDATE login_invitations SET revoked=1 WHERE id=?', (identifier,))
            _history(db, row, 'invitation-revoked', now)
        return {'schema': SCHEMA, 'invitation': identifier, 'state': 'revoked'}
    return _transaction(app, act)


def report(app):
    """Receipts, never a code."""
    def act(db, now):
        done = dict(db.execute("SELECT grant_id,max(observed) FROM operator_recovery_history WHERE event='signed-in' "
                               'GROUP BY grant_id').fetchall())
        return {'schema': SCHEMA, 'invitations': [
            {'invitation': r['id'], 'home_name': app.homes.get(r['home'], {}).get('name'),
             'beneficiary': r['beneficiary'], 'operator': r['operator'], 'authorization': r['authorization'],
             'created': r['created'], 'expires_at': r['expires'], 'signed_in': done.get(r['id']),
             'state': ('approved-on-screen' if r['digest'] is None else 'revoked' if r['revoked'] else
                       'used' if r['uses'] else 'expired' if r['expires'] <= now else 'open')}
            for r in db.execute('SELECT * FROM login_invitations ORDER BY created')]}
    return _transaction(app, act)


def main(argv=None):
    import argparse
    from .login import Login
    from .operator_recovery import host_application
    parser = argparse.ArgumentParser(description='Sign-in of a person, by the host operator')
    parser.add_argument('--config', required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('invite', 'approve'):
        command = sub.add_parser(name)
        command.add_argument('--home', required=True, help='its id, its name, or the name of its person')
        command.add_argument('--operator', required=True)
        command.add_argument('--authorization', required=True)
    sub.choices['invite'].add_argument('--ttl', type=int, default=MAX_TTL)
    sub.choices['approve'].add_argument('--code', help='without it, the one browser that was going to that home')
    sub.add_parser('waiting')
    sub.add_parser('report')
    sub.add_parser('revoke').add_argument('--invitation', required=True)
    args = parser.parse_args(argv)
    app = host_application(args.config)
    if args.command in ('invite', 'approve'):
        def names(home, entry):  # the home's, or its person's
            person = app.authority.actor(app.authority.paired_human(home) or '')
            return {plain(home), plain(entry['name']), *((plain(person.name),) if person else ())}
        named = [k for k, v in app.homes.items() if plain(args.home) in names(k, v)]
        if len(named) > 1:
            parser.error('that name is of several homes: ' + ', '.join(app.homes[k]['name'] for k in named))
        who = dict(home=named[0] if named else args.home, operator=args.operator,
                   authorization=args.authorization)
        result = (invite(app, **who, ttl=args.ttl) if args.command == 'invite' else
                  approve(app, context=Login.context, **who, code=args.code))
    else:
        result = (report(app) if args.command == 'report' else waiting(app, Login.context) if args.command == 'waiting'
                  else revoke(app, args.invitation))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

"""Operator-assisted shared-login recovery for a paired human.

When a human cannot reach their own daimon to approve a central sign-in code,
a host operator may issue one narrowly scoped grant naming an exact operator
human and the exact current paired human of one home. The named operator then
approves one fresh browser request after a fresh sign-in of their own. The
beneficiary still redeems it only in the browser holding the request proof.

Nothing here creates identities, pairings, passkeys, audiences or roles, and
nobody uses the home owner's credential. Ordinary grants are single-use and
short-lived. A standing grant, issued only on the host operator's explicit
decision, names the same exact operator and paired human but stays open until
revoked: each approval still needs a fresh code from the beneficiary's own
browser and a fresh passkey confirmation by the operator, and every approval
is recorded. Codes that existed before the grant are refused. Grant and outcome history is
private operational state.
"""
from contextlib import closing
import hashlib
import json
import re
import secrets

SCHEMA = 'dm.home-login-operator-recovery/v1'
MAX_TTL = 3600
# Central /access requests always use the default Sessions.request lifetime.
REQUEST_TTL = 900
CODE = re.compile(r'[0-9A-F]{10}')
GRANT = re.compile(r'[A-Za-z0-9_-]{16,64}')


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def ensure(db):
    # One by one: executescript would commit the transaction it is called in.
    db.execute('''CREATE TABLE IF NOT EXISTS operator_recovery_grants(
        id TEXT PRIMARY KEY, home TEXT NOT NULL,
        beneficiary TEXT NOT NULL, beneficiary_revision TEXT NOT NULL,
        operator TEXT NOT NULL, operator_revision TEXT NOT NULL,
        reason TEXT NOT NULL, authorization TEXT NOT NULL,
        created INTEGER NOT NULL, expires INTEGER NOT NULL,
        used INTEGER, request TEXT, revoked INTEGER NOT NULL DEFAULT 0)''')
    db.execute('''CREATE TABLE IF NOT EXISTS operator_recovery_history(
        id INTEGER PRIMARY KEY, grant_id TEXT NOT NULL, event TEXT NOT NULL,
        operator TEXT NOT NULL, beneficiary TEXT NOT NULL, home TEXT NOT NULL,
        observed INTEGER NOT NULL, request TEXT)''')
    columns = {row[1] for row in db.execute('PRAGMA table_info(operator_recovery_grants)')}
    if 'standing' not in columns:
        db.execute('ALTER TABLE operator_recovery_grants ADD COLUMN standing INTEGER NOT NULL DEFAULT 0')


def _history(db, grant, event, now, request=None):
    db.execute('INSERT INTO operator_recovery_history(grant_id,event,operator,beneficiary,home,observed,request)'
               ' VALUES(?,?,?,?,?,?,?)', (grant['id'], event, grant['operator'], grant['beneficiary'],
                                          grant['home'], now, request))


def _text(value, name, limit=500):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 for c in value):
        raise ValueError('invalid_operator_recovery_' + name)
    return value.strip()


STANDING_EXPIRES = 2 ** 62  # sorts after any clock value; revocation ends it


def issue(app, *, home, operator, reason, authorization, ttl=MAX_TTL, standing=False):
    """Host-operator selection: one operator, one current paired human; one use
    unless the host operator explicitly made it standing."""
    if home not in app.homes:
        raise ValueError('unknown_operator_recovery_home')
    if type(standing) is not bool:
        raise ValueError('invalid_operator_recovery_standing')
    if not standing and (type(ttl) is not int or not 60 <= ttl <= MAX_TTL):
        raise ValueError('invalid_operator_recovery_lifetime')
    reason, authorization = _text(reason, 'reason'), _text(authorization, 'authorization')
    beneficiary = app.authority.actor(app.authority.paired_human(home) or '')
    actor = app.authority.actor(operator) if isinstance(operator, str) else None
    if not beneficiary or beneficiary.kind != 'human' or not beneficiary.enabled:
        raise ValueError('home_pairing_unavailable')
    if not actor or actor.kind != 'human' or not actor.enabled:
        raise ValueError('operator_recovery_operator_unavailable')
    if actor.ref == beneficiary.ref:
        raise ValueError('operator_recovery_requires_another_human')
    identifier = secrets.token_urlsafe(18)
    with closing(app.sessions.connect()) as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            ensure(db)
            now = app.sessions.now(db)
            if standing and db.execute(
                    'SELECT 1 FROM operator_recovery_grants WHERE standing=1 AND revoked=0 AND home=? AND '
                    'beneficiary=? AND operator=?', (home, beneficiary.ref, actor.ref)).fetchone():
                raise ValueError('operator_recovery_standing_grant_exists')
            grant = dict(id=identifier, home=home, beneficiary=beneficiary.ref,
                         beneficiary_revision=beneficiary.revision, operator=actor.ref,
                         operator_revision=actor.revision, reason=reason, authorization=authorization,
                         created=now, expires=STANDING_EXPIRES if standing else now + ttl,
                         standing=int(standing))
            db.execute('INSERT INTO operator_recovery_grants(id,home,beneficiary,beneficiary_revision,operator,'
                       'operator_revision,reason,authorization,created,expires,standing)'
                       ' VALUES(?,?,?,?,?,?,?,?,?,?,?)', tuple(grant.values()))
            _history(db, grant, 'granted', now)
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return {'schema': SCHEMA, 'grant': identifier, 'home': home, 'home_name': app.homes[home]['name'],
            'beneficiary': {'ref': beneficiary.ref, 'name': beneficiary.name},
            'operator': {'ref': actor.ref, 'name': actor.name},
            'expires_at': None if standing else now + ttl, 'standing': standing,
            'approval': 'pending-fresh-browser-request', 'device_sign_in': 'not-observed'}


def revoke(app, grant_id):
    with closing(app.sessions.connect()) as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            ensure(db)
            row = db.execute('SELECT * FROM operator_recovery_grants WHERE id=?', (grant_id,)).fetchone()
            if not row:
                raise ValueError('operator_recovery_grant_unavailable')
            if not row['revoked'] and (row['used'] is None or row['standing']):
                db.execute('UPDATE operator_recovery_grants SET revoked=1 WHERE id=?', (grant_id,))
                _history(db, row, 'revoked', app.sessions.now(db))
            db.commit()
        except BaseException:
            db.rollback()
            raise


def report(app, grant_id=None):
    """Private receipts: grant, approval and whether that browser claimed it."""
    with closing(app.sessions.connect()) as db:
        ensure(db)
        now = app.sessions.now(db)
        rows = db.execute('SELECT * FROM operator_recovery_grants' + (' WHERE id=?' if grant_id else '') +
                          ' ORDER BY created', (grant_id,) if grant_id else ()).fetchall()
        result = []
        for row in rows:
            claimed = None
            if row['request']:
                request = db.execute('SELECT claimed FROM requests WHERE code=?', (row['request'],)).fetchone()
                claimed = bool(request and request['claimed'])
            history = db.execute('SELECT event,observed FROM operator_recovery_history WHERE grant_id=? ORDER BY id',
                                 (row['id'],)).fetchall()
            result.append({'grant': row['id'], 'home': row['home'], 'beneficiary': row['beneficiary'],
                           'operator': row['operator'], 'reason': row['reason'],
                           'authorization': row['authorization'], 'created': row['created'],
                           'expires_at': None if row['standing'] else row['expires'],
                           'standing': bool(row['standing']),
                           'state': ('revoked' if row['revoked'] else 'standing' if row['standing']
                                     else 'approved' if row['used'] is not None
                                     else 'expired' if row['expires'] <= now else 'open'),
                           'device_sign_in': ('claimed-by-requesting-browser' if claimed else
                                              'not-claimed' if claimed is False else 'not-applicable'),
                           'history': [dict(event=h['event'], observed=h['observed']) for h in history]})
        return {'schema': SCHEMA, 'grants': result}


def pending(app, operator):
    """Open grants naming this signed-in operator (standing ones follow its current revision)."""
    with closing(app.sessions.connect()) as db:
        ensure(db)
        now = app.sessions.now(db)
        return [dict(row) for row in db.execute(
            'SELECT id,home,beneficiary,expires,standing FROM operator_recovery_grants WHERE operator=? AND '
            'revoked=0 AND ((standing=0 AND operator_revision=? AND used IS NULL AND expires>?) OR standing=1)'
            ' ORDER BY standing, created', (operator.ref, operator.revision, now))]


def approve(app, *, token, browser_proof, grant_id, code):
    """The named operator, freshly signed in, approves one fresh request."""
    sso = app.sso
    if not isinstance(grant_id, str) or not GRANT.fullmatch(grant_id):
        raise ValueError('operator_recovery_grant_unavailable')
    code = code.strip().upper() if isinstance(code, str) else ''
    if not CODE.fullmatch(code):
        raise ValueError('operator_recovery_request_unavailable')
    with closing(app.sessions.connect()) as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            ensure(db)
            # Existing identity verification: a fresh shared-login ceremony.
            operator = app.passkeys.elevated(db, sso.context, sso.origin, token, browser_proof)
            now = app.sessions.now(db)
            grant = db.execute('SELECT * FROM operator_recovery_grants WHERE id=?', (grant_id,)).fetchone()
            standing = bool(grant and grant['standing'])
            if (not grant or grant['revoked'] or (not standing and (grant['used'] is not None
                    or grant['expires'] <= now)) or grant['home'] not in app.homes):
                raise ValueError('operator_recovery_grant_unavailable')
            if operator.ref != grant['operator'] or (not standing and operator.revision != grant['operator_revision']):
                raise ValueError('operator_recovery_wrong_operator')
            # A standing grant follows the same person's current revision while
            # they remain the home's paired human; an ordinary one is exact.
            beneficiary = (app.authority.actor(grant['beneficiary']) if standing else
                           app.policy.current(grant['beneficiary'], grant['beneficiary_revision']))
            if (not beneficiary or beneficiary.kind != 'human' or not beneficiary.enabled
                    or app.authority.paired_human(grant['home']) != beneficiary.ref):
                raise ValueError('operator_recovery_beneficiary_changed')
            request = db.execute('SELECT * FROM requests WHERE code=?', (code,)).fetchone()
            if (not request or request['home'] != sso.context or request['origin'] != sso.origin
                    or request['claimed'] or request['actor'] or request['expires'] <= now
                    or request['expires'] - REQUEST_TTL < grant['created']):
                raise ValueError('operator_recovery_request_unavailable')
            db.execute('UPDATE requests SET actor=?,revision=? WHERE code=? AND actor IS NULL AND claimed=0',
                       (beneficiary.ref, beneficiary.revision, code))
            if db.execute('UPDATE operator_recovery_grants SET used=?,request=? WHERE id=? AND '
                          '(used IS NULL OR standing=1)', (now, code, grant_id)).rowcount != 1:
                raise ValueError('operator_recovery_grant_unavailable')
            _history(db, grant, 'approved', now, _digest(code))
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return {'status': 'approved', 'beneficiary': beneficiary.name, 'home': app.homes[grant['home']]['name'],
            'device_sign_in': 'pending-requesting-browser'}


def host_application(path):
    """The live homes, people and sessions for a command of the host operator."""
    from pathlib import Path
    from types import SimpleNamespace
    from .authority import NativeAuthority
    from .registry import Registry
    from .service import validate_config
    from .sessions import Sessions
    try:
        from daimon_matrix.messaging_config import protected_read
        config = validate_config(json.loads(protected_read(Path(path))))
    except ImportError:
        from .service import private_text
        config = validate_config(json.loads(private_text(path)))
    sessions = Sessions(Path(config['state']))
    authority = NativeAuthority(Path(config['binding_source']), Path(config['relationship_store']), config['homes'],
                                authority_source=Path(config['authority_source']),
                                human_rosters=Registry(sessions).rosters)
    # No Application: such a command must not register owners or bind homes.
    return SimpleNamespace(homes=config['homes'], authority=authority, sessions=sessions)


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Host-operator shared-login recovery grants')
    parser.add_argument('--config', required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    grant = sub.add_parser('grant')
    grant.add_argument('--home', required=True)
    grant.add_argument('--operator', required=True)
    grant.add_argument('--reason', required=True)
    grant.add_argument('--authorization', required=True)
    grant.add_argument('--ttl', type=int, default=MAX_TTL)
    grant.add_argument('--standing', action='store_true',
                       help='stay open until revoked (explicit host-operator decision)')
    sub.add_parser('report').add_argument('--grant')
    sub.add_parser('revoke').add_argument('--grant', required=True)
    args = parser.parse_args(argv)
    app = host_application(args.config)
    if args.command == 'grant':
        result = issue(app, home=args.home, operator=args.operator, reason=args.reason,
                       authorization=args.authorization, ttl=args.ttl, standing=args.standing)
    elif args.command == 'revoke':
        revoke(app, args.grant)
        result = report(app, args.grant)
    else:
        result = report(app, args.grant)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

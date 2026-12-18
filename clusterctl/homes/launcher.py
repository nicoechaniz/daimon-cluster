"""A read-only Mini App client of existing publication and style authorities.

Public app links published through any selected home's ordinary owner
workflow become shared navigation. Only this home may contribute private links
through its current authorized reader. No launch is a permission grant.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import hashlib
import html
from pathlib import Path
import re
import threading
from urllib.parse import parse_qsl, parse_qs, urlencode, urlsplit
from .applications import application, current_launch_url, launch_target_key, paired_receiver

ASSETS = Path(__file__).parent / 'launcher'
CAPACITY = threading.BoundedSemaphore(4)


def validate_launch_routes(value):
    """Operator-selected same-origin paths; selectors are never access grants."""
    if value is None:
        return {'schema':'dm.miniapp-routes/v1','origins':{}}
    if (not isinstance(value,dict) or set(value)!={'schema','origins'} or
            value['schema']!='dm.miniapp-routes/v1' or not isinstance(value['origins'],dict) or
            len(value['origins'])>16):
        raise ValueError('invalid_miniapp_routes')
    for origin, routes in value['origins'].items():
        u=urlsplit(origin)
        if (u.scheme!='https' or not u.netloc or u.path or u.query or u.fragment or
                u.username or u.password or any(c.isspace() or c in '\\"\'<> ' for c in origin) or
                not isinstance(routes,list) or not 1<=len(routes)<=16):
            raise ValueError('invalid_miniapp_route_origin')
        prefixes=[]
        for route in routes:
            if (not isinstance(route,dict) or set(route)!={'prefix','path'} or
                    not isinstance(route['prefix'],str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',route['prefix']) or
                    not isinstance(route['path'],str) or not re.fullmatch(r'/[a-zA-Z0-9_-]+/',route['path']) or
                    route['path']=='/apps/' or any(route['prefix'].startswith(p) or p.startswith(route['prefix']) for p in prefixes)):
                raise ValueError('invalid_miniapp_route')
            prefixes.append(route['prefix'])
    return value


def app_url(value):
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 33 for c in value):
        return False
    try:
        u = urlsplit(value)
        query = parse_qsl(u.query, keep_blank_values=True, strict_parsing=False)
        if (u.scheme != 'https' or u.netloc != 't.me' or u.fragment
                or len({k for k, _ in query}) != len(query)
                or any(k not in ('startapp', 'mode') for k, _ in query)):
            return False
        parts = u.path.strip('/').split('/')
        if not 1 <= len(parts) <= 2 or not re.fullmatch(r'[A-Za-z0-9_]{5,32}', parts[0]):
            return False
        if len(parts) == 2 and not re.fullmatch(r'[A-Za-z0-9_]{3,30}', parts[1]):
            return False
        return (len(parts) == 2 or 'startapp' in dict(query)) and all(
            (v in ('compact', 'fullscreen') if k == 'mode'
             else bool(re.fullmatch(r'[A-Za-z0-9_-]{0,512}', v)))
            for k, v in query)
    except ValueError:
        return False


def owner_app_url(app):
    """Only the configured, qualified owner application is a web launch target."""
    home = app.homemaker_home
    if home and app.designs and app.designs.owner_application:
        return app.homes[home]['public_url'] + '/homemaker/miniapp.html'
    return None


def launch_alias(entry, origin):
    name = entry.get('id', '')
    if not isinstance(name, str) or not re.fullmatch('[a-z0-9][a-z0-9-]{0,63}', name):
        name = entry['artifact_ref']
    return origin.rstrip('/') + '/apps/open/' + name


def catalog(app, home, subject, vpn, *, local_only=False, include_duplicate_aliases=False):
    # Aggregate only registered members of this home's already-selected public
    # ring. Do not invent membership from labels or forward its private session.
    origins = {peer['url'].rstrip('/') for peer in app.homes[home]['ring']}
    homes = [home] + [ref for ref, row in app.homes.items()
                     if ref != home and row['public_url'].rstrip('/') in origins]
    # Bound fan-out; larger rings retain an explicit partial result.
    selected = homes[:1] if local_only else homes[:16]

    def read(ref):
        try:
            entries = app.entries(ref, subject if ref == home else None,
                                  vpn if ref == home else False, timeout=2)
            return ref, entries, True
        except (ValueError, OSError, TimeoutError, json.JSONDecodeError):
            return ref, [], False

    if local_only:
        results = [read(home)]
    else:
        snapshot = getattr(app.authority, 'read_snapshot', nullcontext)

        def read_in_snapshot(ref):
            # A worker does not inherit the handler's context-local proof reads.
            with snapshot():
                return read(ref)

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(read_in_snapshot, selected))
    apps, seen, unavailable = [], set(), 0 if local_only else len(homes) - len(selected)
    home_origins = {row['public_url'].rstrip('/') for row in app.homes.values()}
    owner_url = owner_app_url(app)
    receivers = getattr(app, 'miniapp_receivers', {})
    receiver = paired_receiver(app, home, subject)
    def receiver_bot(ref):
        try:
            value = app.authority.bot(ref) if ref and hasattr(app.authority, 'bot') else None
            return value['username'] if value else None
        except (ValueError, OSError):
            return None

    for ref, entries, available in results:
        unavailable += not available
        # The public card wins when the same visitor can see two links to the
        # same app. Aliases themselves remain independently audience-checked.
        for entry in sorted(entries, key=lambda item: item.get('visibility') != 'public'):
            url = entry.get('url')
            owner_app = owner_url is not None and url == owner_url
            published_app = application(entry)
            if entry.get('kind') != 'link' or not (published_app or owner_app or app_url(url)):
                continue
            mode = published_app['mode'] if published_app else 'shared' if owner_app else 'legacy-author'
            if mode in ('shared', 'author'):
                url = current_launch_url(url, home_origins)
                if url is None:
                    continue
            key = (ref, mode, published_app.get('capability') if published_app else None,
                   launch_target_key(url) if mode == 'shared' else url)
            if not include_duplicate_aliases and key in seen:
                continue
            seen.add(key)
            available = True
            if mode == 'paired':
                selected_url = receivers.get(receiver, {}).get(published_app['capability'])
                available = selected_url is not None
                url = selected_url or url
            launch = 'telegram' if urlsplit(url).hostname == 't.me' else 'web'
            apps.append({'id': ref + ':' + entry['artifact_ref'],
                         'title': entry['title'], 'summary': entry.get('summary', ''),
                         'url': launch_alias(entry, app.homes[ref]['public_url']) if mode in ('shared','author') and launch == 'web' else url,
                         'target_url': url, 'author': app.homes[ref]['name'],
                         'launch': launch, 'application_mode': mode, 'available': available,
                         'capability':published_app.get('capability') if published_app else None,
                         'dependency': published_app.get('dependency', '') if published_app else '',
                         'receiver_bot':receiver_bot(receiver) if mode == 'paired' else None,
                         'receivers': [{'home': r, 'name': app.homes[r]['name'], 'bot':receiver_bot(r), 'url': receivers[r][published_app['capability']]}
                                       for r in selected if mode == 'paired' and published_app['capability'] in receivers.get(r, {})] if mode == 'paired' and receiver is None else [],
                         'source': app.homes[ref]['public_url'] + '/view/' + entry['artifact_ref'],
                         'version_ref': entry['version_ref']})
            if len(apps) == 256:
                break
        if len(apps) == 256:
            unavailable += 1
            break
    return {'schema': 'dm.miniapp-navigation/v1', 'apps': apps,
            'partial': bool(unavailable), 'unavailable_sources': unavailable}


def page(app, home, subject, vpn):
    from .styles import appearance_css
    source = (ASSETS / 'index.html').read_text()
    if subject is None and not vpn and getattr(app, 'sso', None):
        destination = app.homes[home]['public_url'].rstrip('/') + '/access/sso/start?' + urlencode({'return': '/apps/'})
        access = '<p class="notice"><a data-apps-sign-in href="' + html.escape(destination, quote=True) + '">Entrar para ver tus aplicaciones compartidas</a></p>'
        source = source.replace('<main>', '<main>' + access, 1)
    routes=json.dumps(getattr(app,'miniapp_routes',validate_launch_routes(None))).replace('&','\\u0026').replace('<','\\u003c').replace('>','\\u003e')
    source=source.replace('</body>','<script id="miniapp-routes" type="application/json">'+routes+'</script></body>')
    value = app.styles.resolved(home, 'apps', subject) if app.styles else {}
    css = appearance_css(value)
    fonts = '<link id="homemaker-font-assets" rel="stylesheet" href="/design-assets/styles/fonts.css">' if css and value.get('font_assets') is True else ''
    source = source.replace('</head>', fonts+'<style>'+css+'</style></head>')
    # Show the current local publications in the first response. Foreign homes
    # are reconciled separately, so one slow peer cannot hold the first screen.
    initial = catalog(app, home, subject, vpn, local_only=True)
    cards = []
    esc = html.escape
    for e in initial['apps']:
        target = ' href="'+esc(e['url'],quote=True)+'"' if e['available'] else ' aria-disabled="true"'
        cards.append('<li class="app"><a class="app-link"'+target+'>'
                     '<span class="app-icon" aria-hidden="true">↗</span>'
                     '<span class="app-title">'+esc(e['title'])+'</span>'
                     '<span class="app-summary">'+esc(e['summary'] if e['available'] else 'Todavía no disponible para tu pareja.')+'</span>'
                     + ('<span class="app-author">Depende del daimon autor: '+esc(e['dependency'])+'</span>' if e['application_mode'] == 'author' else '<span class="app-author">Enlace al bot del autor</span>' if e['application_mode'] == 'legacy-author' else '') +
                     '<span class="app-author">'+esc(e['author'])+' ↗</span></a></li>')
    source = source.replace('<ul id="apps" class="apps" aria-label="Aplicaciones"></ul>',
                            '<ul id="apps" class="apps" aria-label="Aplicaciones">'+''.join(cards)+'</ul>')
    source = source.replace('<span id="count" aria-live="polite"></span>',
                            '<span id="count" aria-live="polite">'+str(len(cards))+'</span>')
    initial_json = json.dumps(initial).replace('&','\\u0026').replace('<','\\u003c').replace('>','\\u003e')
    source = source.replace('</body>', '<script id="initial-apps" type="application/json">'+initial_json+'</script></body>')
    for url, path in (('/apps/launcher.css',ASSETS/'launcher.css'),
                      ('/apps/launcher.js',ASSETS/'launcher.js'),
                      ('/apps/launch.js',ASSETS/'launch.js'),
                      ('/home-style.js',ASSETS.parent/'assets/home-style.js')):
        source = source.replace('"'+url+'"', '"'+url+'?v='+hashlib.sha256(path.read_bytes()).hexdigest()[:16]+'"')
    from .build_label import digest, stamp
    files = [p for p in ASSETS.iterdir() if p.is_file()] + [Path(__file__)]
    return stamp(source.encode(), digest(files))


def routes(handler, app, path, home, subject, vpn):
    if path.startswith('/apps/open/'):
        name = path.removeprefix('/apps/open/')
        if not re.fullmatch('[a-z0-9][a-z0-9-]{0,63}', name):
            raise ValueError('unknown_app_alias')
        entries = catalog(app, home, subject, vpn, local_only=True, include_duplicate_aliases=True)['apps']
        matches = [e for e in entries if urlsplit(e['url']).path == path and e['available']]
        if len(matches) != 1 or matches[0]['target_url'] == matches[0]['url']:
            raise ValueError('unknown_app_alias')
        target = matches[0]['target_url']
        selected = urlsplit(target)
        if subject and selected.scheme + '://' + selected.netloc == app.homes[home]['public_url'].rstrip('/') and selected.path == '/access/sso/start':
            returns = parse_qs(selected.query).get('return', [])
            if len(returns) == 1 and re.fullmatch(r'/view/[a-f0-9]{32}\?display=work', returns[0]):
                target = returns[0]
        handler.respond(302, b'', headers=(('Location', target),))
        return True
    if path == '/apps/':
        if not CAPACITY.acquire(blocking=False):
            handler.respond(503, b'Please retry shortly', 'text/plain', headers=(('Retry-After','1'),))
            return True
        try:
            body = page(app, home, subject, vpn)
        finally:
            CAPACITY.release()
        handler.respond(200,body,'text/html; charset=utf-8',telegram_sdk=True,style_inline=True)
        return True
    if path == '/apps/catalog.json':
        if not CAPACITY.acquire(blocking=False):
            handler.respond(503, {'error': 'catalog_busy'}, headers=(('Retry-After', '3'),))
            return True
        try:
            handler.respond(200, catalog(app, home, subject, vpn))
        finally:
            CAPACITY.release()
        return True
    files = {'/apps/': ('index.html', 'text/html; charset=utf-8'),
             '/apps/launcher.js': ('launcher.js', 'text/javascript; charset=utf-8'),
             '/apps/launch.js': ('launch.js','text/javascript; charset=utf-8'),
             '/apps/launcher.css': ('launcher.css', 'text/css; charset=utf-8')}
    if path not in files:
        return False
    name, kind = files[path]
    body = (ASSETS / name).read_bytes()
    version = hashlib.sha256(body).hexdigest()[:16]
    immutable = parse_qs(urlsplit(handler.path).query) == {'v':[version]}
    handler.respond(200, body, kind,
                    cache_control='public, max-age=31536000, immutable' if immutable else 'public, max-age=0, must-revalidate')
    return True

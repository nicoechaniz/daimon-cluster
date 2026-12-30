"""Shared sign-in with an approved code, in a real browser; synthetic humans.

Runs where Playwright and a Chromium binary are available; skipped elsewhere.
`HOME_TEST_WEBVIEW_CDP` also takes the DevTools address of a real Android
WebView (adb forward) that resolves *.example.test to this machine.
"""
from contextlib import closing
import os
import shutil

import pytest

sync_playwright = pytest.importorskip('playwright.sync_api').sync_playwright
from tools.qualify_home_login_browser import gateway

CHROMIUM = os.environ.get('HOME_TEST_CHROMIUM') or shutil.which('chromium') or shutil.which('chromium-browser')
WEBVIEW = os.environ.get('HOME_TEST_WEBVIEW_CDP')
PORT = int(os.environ.get('HOME_TEST_PORT', '0'))
AGENT = ('Mozilla/5.0 (Linux; Android 14; Pixel 7; wv) AppleWebKit/537.36 (KHTML, like Gecko) '
         'Version/4.0 Chrome/156.0.0.0 Mobile Safari/537.36')


@pytest.fixture(params=['chromium', 'no-passkeys', 'android-webview'])
def signing_in(request, tmp_path):
    real = request.param == 'android-webview'
    if real and not WEBVIEW: pytest.skip('no Android WebView')
    if not real and not CHROMIUM: pytest.skip('no Chromium binary')
    with gateway(tmp_path, PORT if real else 0) as app, sync_playwright() as pw:
        if real:
            browser = pw.chromium.connect_over_cdp(WEBVIEW); context = browser.contexts[0]; page = context.pages[0]
            context.clear_cookies()
        else:
            browser = pw.chromium.launch(executable_path=CHROMIUM, args=[
                '--no-sandbox', '--no-proxy-server', '--host-resolver-rules=MAP *.example.test 127.0.0.1'])
            context = browser.new_context(ignore_https_errors=True, viewport={'width': 390, 'height': 844},
                                          **({'user_agent': AGENT} if request.param == 'no-passkeys' else {}))
            if request.param == 'no-passkeys': context.add_init_script('delete window.PublicKeyCredential')
            page = context.new_page()
        page.set_default_timeout(15000)
        yield app, page
        if not real: browser.close()


@pytest.mark.parametrize('expired', [False, True])
def test_approved_code_ends_in_the_home_that_was_asked_for(signing_in, expired):
    app, page = signing_in
    home = app.homes['two']['public_url']
    page.goto(home + '/access/sso/start?return=%2F%3Forigin%3Dapp')
    page.get_by_role('link', name='Primera vez').click()
    code = page.locator('strong').inner_text()
    advance = page.get_by_role('button', name='Continuar después de aprobar')
    advance.click()
    page.get_by_role('heading', name='Todavía falta la aprobación').wait_for()
    app.sessions.approve(home=app.sso.context, code=code, subject=app.authority.actor('human'))
    if expired:
        with closing(app.sessions.connect()) as db:
            db.execute('UPDATE login_requests SET expires=1'); db.commit()
    advance.click()
    page.get_by_role('link', name='Ahora no, seguir').click()
    page.wait_for_url(home + '/?origin=app')
    status = page.evaluate('fetch("/access/status").then(r => r.json())')
    assert status['signed_in'] and status['visitor']['name'] == 'Human'

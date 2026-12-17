"""Browser check of the live microphone channel: Home viewer, opaque work, fake device.

Runs where Playwright and a Chromium binary are available; skipped elsewhere.
The work files are copies of the daimon-home skill templates
(skills/daimon-home/templates/home-audio*.js in AlterMundi/Skills).
"""
import io
import os
import pathlib
import shutil
import threading
from http.server import ThreadingHTTPServer

import pytest

from clusterctl.homes.service import Application, handler
from clusterctl.homes.sessions import Sessions

from test_home_gateway import Authority, key, selected

playwright = pytest.importorskip("playwright.sync_api")
CHROMIUM = os.environ.get("HOME_TEST_CHROMIUM") or shutil.which("chromium") or shutil.which("chromium-browser")
pytestmark = pytest.mark.skipif(not CHROMIUM, reason="no Chromium binary")
T = pathlib.Path(__file__).parent / "fixtures" / "home-audio"

WORK = b'''<!doctype html><meta charset="utf-8"><script src="home-audio.js"></script><button id="go">start</button><script>
window.S={states:[],blocks:0,seqGap:0,last:-1,peak:0,ended:null,recording:null,error:null};
async function run(mode,maxSeconds){
  const ctx=new AudioContext({latencyHint:'interactive'}); await ctx.audioWorklet.addModule('home-audio-worklet.js');
  const node=new AudioWorkletNode(ctx,'home-audio-filter'); node.connect(ctx.destination); window.node=node; window.ctx=ctx;
  node.port.onmessage=e=>S.stats=e.data;
  try{
    const ch=await HomeAudio.open({mode,maxSeconds,onState:s=>S.states.push(s)}); S.info={mode:ch.mode,sampleRate:ch.sampleRate,blockSize:ch.blockSize};
    await ctx.resume(); S.ctx=ctx.state;
    if(mode==='live'){ node.port.postMessage({homeAudio:ch.port},[ch.port]); return }
    ch.port.onmessage=e=>{const d=e.data;
      if(d.type==='recording'){let peak=0; for(const v of d.samples)peak=Math.max(peak,Math.abs(v)); S.recording={sampleRate:d.sampleRate,length:d.samples.length,peak}}
      else if(d.type==='end'){S.ended=d.reason}};
  }catch(e){S.error=e.message}
}
</script>'''
files = {'index.html': (WORK, 'text/html; charset=utf-8'),
         'home-audio.js': (pathlib.Path(T, 'home-audio.js').read_bytes(), 'text/javascript'),
         'home-audio-worklet.js': (pathlib.Path(T, 'home-audio-worklet.js').read_bytes(), 'text/javascript')}
declared = selected('a' * 32, 'human', files=list(files), title='Mic work', permissions=['microphone'])
plain = selected('b' * 32, 'human', files=list(files), title='Plain work')


def _ports():
    import socket
    ports = []
    for _ in range(2):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); ports.append(s.getsockname()[1])
    return ports


def test_live_microphone_channel_end_to_end(tmp_path):
    tmp = tmp_path
    class R:
        status = 200
        def __init__(s, body, kind, v): s.headers = {'Content-Length': str(len(body)), 'Content-Type': kind, 'X-Home-Version': v}; s.read = io.BytesIO(body).read
        def __enter__(s): return s
        def __exit__(s, *a): pass
    class B:
        def state(s, **k): return {'schema': 1, 'entries': [declared, plain]}
        def open(s, p, **k):
            body, kind = files[p.rsplit('/', 1)[1]]; return R(body, kind, p.split('/')[-2])
    a, b = _ports(); o = f'http://127.0.0.1:{a}'; c = f'http://localhost:{b}'
    homes = {'one': dict(name='Home', owner_being_ref='owner-one', owner_revision='v1', public_url=o, vpn_url='https://v.test', backend='http://127.0.0.1:1',
                         gateway_token_file=key(tmp, 'g', 'g' * 43), owner_token_file=key(tmp, 'o', 'o' * 43))}
    au, se = Authority(), Sessions(tmp / 'state')
    app = Application(dict(homes=homes, content_public_url=c, content_vpn_url='https://vc.test'), au, se, backends={'one': B()})
    app.registry.register(home='one', owner='owner-one', state=B().state(), expected_revision=0, known_actor=lambda _: True, known_tribe=lambda _: True)
    tok = se.issue(home='one', origin=o, subject=au.actor('human-one'))
    for p in (a, b): threading.Thread(target=ThreadingHTTPServer(('127.0.0.1', p), handler(app)).serve_forever, daemon=True).start()
    ok = []
    def check(name, value): ok.append((name, bool(value))); print(('PASS ' if value else 'FAIL ') + name)
    with playwright.sync_playwright() as pw:
        br = pw.chromium.launch(executable_path=CHROMIUM, args=['--no-sandbox', '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'])
        cx = br.new_context(viewport=dict(width=390, height=844), locale='es-AR', extra_http_headers={'Authorization': 'Bearer ' + tok})
        cx.grant_permissions(['microphone'], origin=o)
        pg = cx.new_page(); logs = []; pg.on('pageerror', lambda m: logs.append('ERR ' + str(m))); pg.on('console', lambda m: m.type == 'error' and logs.append(m.text)); pg.on('response', lambda r: r.status >= 400 and logs.append(f'{r.status} {r.url}'))
        work = lambda: pg.frames[1]
        S = lambda: work().evaluate('S')
        pg.goto(o + '/view/' + 'a' * 32 + '?display=work'); pg.wait_for_selector('.work-mic'); pg.wait_for_timeout(500)
        check('declared work shows the button', pg.is_visible('.work-mic-allow') and 'Activar' in pg.inner_text('.work-mic'))
        check('iframe keeps sandbox and gets only autoplay', pg.evaluate("[document.querySelector('iframe.preview').getAttribute('sandbox'),document.querySelector('iframe.preview').getAttribute('allow')]") == ['allow-scripts', 'autoplay'])
        work().evaluate("void run('live')"); pg.wait_for_timeout(400)
        check('work waits for approval', S()['states'] == ['needs-approval'] and S()['blocks'] == 0)
        pg.click('.work-mic-allow'); pg.wait_for_timeout(3000)
        stats = lambda: (work().evaluate("node.port.postMessage({stats:1})"), pg.wait_for_timeout(150), S().get('stats'))[2]
        first = stats(); pg.wait_for_timeout(4000); second = stats(); s = S()
        print(' ', {k: s[k] for k in ('states', 'info', 'ctx', 'error')}, first, second)
        got = second['received'] - first['received']
        check('live blocks reach the work worklet (≈375/s at 48 kHz, no gaps)', 4.3 * 375 > got > 3.7 * 375 and second['gaps'] == 0 and s['info']['blockSize'] == 128)
        check('work worklet settles: few underruns after warm-up', second['underruns'] - first['underruns'] <= 3)
        check('indicator on with stop', pg.get_attribute('.work-mic', 'data-state') == 'live' and pg.is_visible('.work-mic-stop'))
        pg.click('.work-mic-stop'); pg.wait_for_timeout(500); n = stats(); pg.wait_for_timeout(500)
        check('Stop closes the channel and releases the device', stats()['received'] == n['received'] and pg.get_attribute('.work-mic', 'data-state') == 'off' and 'stopped' in S()['states'])
        check('approval remembered per work', pg.evaluate("localStorage.getItem('home-mic:" + 'a' * 32 + "')") == '["microphone"]')
        # Reload: remembered approval starts without the button when the browser allows audio.
        pg.reload(); pg.wait_for_selector('.work-mic'); pg.wait_for_timeout(500)
        work().evaluate("void run('record',1)"); pg.wait_for_timeout(600)
        state = pg.get_attribute('.work-mic', 'data-state'); print('  after reload', state, S()['states'])
        check('remembered approval starts without another click', state == 'recording')
        pg.wait_for_timeout(2000); s = S(); print(' ', {k: s[k] for k in ('states', 'recording', 'ended', 'error')})
        check('record mode delivers ~1 s and ends', s['recording'] and s['recording']['length'] == 48000 and s['recording']['peak'] > 0.01 and s['ended'] == 'limit')
        check('no approval asked again', 'needs-approval' not in s['states'])
        check('the limit releases the device', pg.get_attribute('.work-mic', 'data-state') == 'off')
        pg.goto(o + '/view/' + 'b' * 32 + '?display=work'); pg.wait_for_timeout(800)
        check('undeclared work has no button', pg.query_selector('.work-mic') is None)
        work().evaluate("void run('live')"); pg.wait_for_timeout(2600)
        check('undeclared work gets unavailable', S()['error'] == 'unavailable')
        cx2 = br.new_context(locale='es-AR', extra_http_headers={'Authorization': 'Bearer ' + tok})
        pg2 = cx2.new_page(); pg2.goto(o + '/view/' + 'a' * 32 + '?display=work'); pg2.wait_for_selector('.work-mic')
        pg2.evaluate("() => { navigator.mediaDevices.getUserMedia = () => Promise.reject(new DOMException('blocked', 'NotAllowedError')); }")
        pg2.click('.work-mic-allow'); pg2.wait_for_timeout(300)
        check('a refusal names its cause and the way out', pg2.get_attribute('.work-mic', 'data-state') == 'denied' and 'NotAllowedError' in pg2.inner_text('.work-mic') and 'candado' in pg2.inner_text('.work-mic'))
        # A multichannel interface: the first request fails, the microphone is on input 2 of 4.
        pg3 = cx2.new_page(); pg3.goto(o + '/view/' + 'a' * 32 + '?display=work'); pg3.wait_for_selector('.work-mic')
        pg3.evaluate("""() => {
          window.asked = [];
          navigator.mediaDevices.getUserMedia = async constraints => {
            window.asked.push(JSON.stringify(constraints));
            if (window.asked.length === 1) throw new DOMException('no such device', 'NotFoundError');
            const ctx = new AudioContext(), merge = ctx.createChannelMerger(4), osc = ctx.createOscillator();
            const out = ctx.createMediaStreamDestination(); out.channelCount = 4;
            osc.connect(merge, 0, 1); merge.connect(out); osc.start(); return out.stream;
          };
        }""")
        w3 = pg3.frames[1]; w3.evaluate("void run('record', 2)"); pg3.wait_for_timeout(300)
        pg3.click('.work-mic-allow'); pg3.wait_for_timeout(1000)
        check('channel choice visible while capturing', pg3.is_visible('.work-mic-channel'))
        pg3.wait_for_timeout(2000)
        s3 = w3.evaluate('S'); asked = pg3.evaluate('window.asked')
        print('  multichannel', asked, s3.get('recording'), pg3.evaluate("[...document.querySelectorAll('.work-mic-channel option')].map(o => o.text)"))
        check('falls back after NotFoundError without exact constraints', len(asked) == 2 and 'exact' not in ''.join(asked) and 'channelCount' not in ''.join(asked))
        check('the microphone on input 2 of 4 is heard', s3.get('recording') and s3['recording']['peak'] > 0.1)
        check('channel choice offered for a multichannel input, hidden once released', pg3.evaluate("document.querySelectorAll('.work-mic-channel option').length") >= 3 and not pg3.is_visible('.work-mic-channel'))
        print('  logs', logs); br.close()
    assert [n for n, v in ok if not v] == []

// Live microphone for works published with `--permission microphone`.
// Works may call getUserMedia themselves (they run on their own origin). This
// bridge serves works built on HomeAudio: the viewer opens the microphone and
// the work receives only a MessagePort carrying 128-frame Float32 blocks (live)
// or one finished recording, and only while the person sees the indicator.
// Nothing is stored or sent to the server.
'use strict';
(() => {
  const frame = document.querySelector('iframe[data-permissions]');
  if (!frame) return;
const workFrameOrigin = f => { const dom = typeof f.getAttribute === 'function'; const s = dom ? f.getAttribute('sandbox') : (f.sandbox ?? null); if (s !== null && !String(s).split(/\s+/).includes('allow-same-origin')) return 'null'; try { return new URL((dom ? f.getAttribute('src') : f.src) || f.dataset.src || '', location.href).origin; } catch { return ''; } };
const workFrameTarget = f => { const o = workFrameOrigin(f); return o === 'null' ? '*' : o; };
  const needed = frame.dataset.permissions.split(' ').filter(Boolean).sort();
  const work = frame.dataset.resource;
  if (!needed.includes('microphone') || !/^[a-f0-9]{32}$/.test(work || '')) return;
  const es = (navigator.language || '').toLowerCase().startsWith('es');
  const text = es ? {
    ask: 'Este trabajo puede usar tu micrófono.', allow: 'Activar micrófono', waiting: 'Micrófono listo',
    live: 'Micrófono encendido', recording: 'Grabando', stop: 'Detener',
    denied: 'El navegador no dio acceso al micrófono. Revisá el permiso de micrófono de este sitio (el candado junto a la dirección); dentro de Telegram, abrí el link en Chrome o Safari.',
    missing: 'El navegador no encontró ninguna entrada de audio.', input: 'Entrada', channel: 'Canal', auto: 'Automático (el más fuerte)', busy: 'El micrófono está en uso por otra app o no responde.',
    off: 'Micrófono apagado', unavailable: 'Este navegador no permite el micrófono aquí.',
  } : {
    ask: 'This work can use your microphone.', allow: 'Turn on microphone', waiting: 'Microphone ready',
    live: 'Microphone on', recording: 'Recording', stop: 'Stop',
    denied: 'The browser did not allow the microphone. Check this site\'s microphone permission (the lock next to the address); inside Telegram, open the link in Chrome or Safari.',
    missing: 'The browser found no audio input.', input: 'Input', channel: 'Channel', auto: 'Automatic (loudest)', busy: 'The microphone is in use by another app or not responding.',
    off: 'Microphone off', unavailable: 'This browser does not allow the microphone here.',
  };
  const key = 'home-mic:' + work;
  const approved = () => { try { return JSON.parse(localStorage.getItem(key) || '[]'); } catch { return []; } };
  const remembered = () => needed.every(p => approved().includes(p));
  const remember = () => { try { localStorage.setItem(key, JSON.stringify(needed)); } catch {} };

  const bar = document.createElement('section');
  bar.className = 'work-mic'; bar.setAttribute('aria-live', 'polite');
  const dot = document.createElement('i'); dot.className = 'work-mic-dot';
  const label = document.createElement('span'); label.className = 'work-mic-label';
  const allow = document.createElement('button'); allow.type = 'button'; allow.className = 'work-mic-allow'; allow.textContent = text.allow;
  const stop = document.createElement('button'); stop.type = 'button'; stop.className = 'work-mic-stop'; stop.textContent = text.stop; stop.hidden = true;
  const picker = (name) => {
    const select = document.createElement('select');
    select.className = 'work-mic-' + name; select.hidden = true; select.setAttribute('aria-label', text[name]);
    return select;
  };
  const inputs = picker('input'), channels = picker('channel');
  bar.append(dot, label, inputs, channels, allow, stop);
  // The bar appears only once the work asks for the HomeAudio channel. Works
  // that call getUserMedia themselves get the browser's own prompt instead.
  bar.hidden = true;
  frame.before(bar);
  const reveal = () => { if (bar.hidden) { bar.hidden = false; document.body.classList.add('has-work-mic'); } };

  let stream = null, context = null, tap = null, source = null, request = null, active = null, loads = 0;
  const chosen = () => { try { return localStorage.getItem('home-mic-input') || ''; } catch { return ''; } };
  // No channelCount, sampleRate or exact value: multichannel interfaces such
  // as a Zoom R24 are refused by some systems when asked for mono.
  const flags = {echoCancellation: false, noiseSuppression: false, autoGainControl: false};
  async function open(device) {
    const attempts = device ? [{audio: {...flags, deviceId: {exact: device}}}] : [];
    attempts.push({audio: flags}, {audio: true});
    let failure;
    for (const constraints of attempts) {
      try { return await navigator.mediaDevices.getUserMedia(constraints); } catch (error) {
        failure = error;
        if (!['NotFoundError', 'OverconstrainedError', 'NotReadableError', 'AbortError'].includes(error.name)) break;
      }
    }
    throw failure;
  }
  async function listInputs() {
    let devices = [];
    try { devices = (await navigator.mediaDevices.enumerateDevices()).filter(d => d.kind === 'audioinput' && d.deviceId); } catch {}
    const current = stream?.getAudioTracks()[0]?.getSettings().deviceId || '';
    inputs.replaceChildren(...devices.map((d, i) => new Option(d.label || text.input + ' ' + (i + 1), d.deviceId, false, d.deviceId === current)));
    inputs.hidden = devices.length < 2;
  }
  function listChannels(count, index) {
    const value = channels.value;
    channels.replaceChildren(new Option(text.auto, '-1'),
      ...Array.from({length: count}, (_, c) => new Option(text.channel + ' ' + (c + 1), String(c))));
    channels.value = value && Number(value) < count ? value : '-1';
    channels.hidden = count < 2;
    channels.title = text.channel + ' ' + (index + 1);
  }
  inputs.addEventListener('change', async () => {
    try { localStorage.setItem('home-mic-input', inputs.value); } catch {}
    if (!stream) return;
    try {
      const next = await open(inputs.value);
      for (const track of stream.getTracks()) track.stop();
      stream = next; source.disconnect();
      source = context.createMediaStreamSource(stream); source.connect(tap);
      for (const track of stream.getAudioTracks()) track.addEventListener('ended', () => release('ended'));
    } catch (error) { show('denied', text.busy + ' (' + error.name + ')'); }
  });
  channels.addEventListener('change', () => tap?.port.postMessage({type: 'channel', value: Number(channels.value)}));
  const show = (state, message) => {
    bar.dataset.state = state;
    label.textContent = message;
    allow.hidden = !['ask', 'off', 'denied'].includes(state);
    stop.hidden = !['ready', 'live', 'recording'].includes(state);
  };
  const tell = (state, extra) => frame.contentWindow?.postMessage({type: 'home-artifact:audio-state', state, ...extra}, workFrameTarget(frame));
  show('ask', text.ask);

  async function capture() {
    if (stream) return true;
    if (!navigator.mediaDevices?.getUserMedia || !window.AudioWorkletNode) { show('denied', text.unavailable); tell('unavailable'); return false; }
    try {
      stream = await open(chosen());
    } catch (error) {
      const message = {NotFoundError: text.missing, OverconstrainedError: text.missing,
                       NotReadableError: text.busy, AbortError: text.busy}[error.name] || text.denied;
      show('denied', message + ' (' + error.name + ')'); tell('denied', {reason: error.name});
      listInputs();
      return false;
    }
    context = new AudioContext({latencyHint: 'interactive'});
    await context.audioWorklet.addModule('/work-mic-worklet.js');
    // Every input channel reaches the tap, which follows the loudest or the chosen one.
    tap = new AudioWorkletNode(context, 'home-mic-tap', {numberOfOutputs: 0, channelCount: 32, channelCountMode: 'max',
                                                        channelInterpretation: 'discrete'});
    tap.port.onmessage = ({data}) => {
      if (data.type === 'full') release('limit');
      if (data.type === 'channels') listChannels(data.count, data.index);
    };
    source = context.createMediaStreamSource(stream); source.connect(tap);
    listInputs();
    for (const track of stream.getAudioTracks()) track.addEventListener('ended', () => release('ended'));
    remember();
    show('ready', text.waiting);
    return true;
  }
  async function start() {
    if (!request || active || !(await capture())) return;
    if (context.state !== 'running') { try { await context.resume(); } catch {} }
    if (context.state !== 'running') { show('off', text.ask); return; }
    const {mode, maxSeconds} = request; request = null;
    const channel = new MessageChannel();
    tap.port.postMessage({type: 'connect', port: channel.port1, mode, maxSeconds}, [channel.port1]);
    active = mode;
    frame.contentWindow.postMessage({type: 'home-artifact:audio-port', mode, sampleRate: context.sampleRate,
      blockSize: 128, channels: 1, baseLatency: context.baseLatency || 0}, workFrameTarget(frame), [channel.port2]);
    show(mode === 'live' ? 'live' : 'recording', mode === 'live' ? text.live : text.recording);
    tell(mode === 'live' ? 'live' : 'recording');
  }
  function finish(reason) {
    if (!active) return;
    tap.port.postMessage({type: 'finish', reason});
    active = null;
  }
  // The microphone is open only while a channel is: closing it, from either
  // side, releases the device and turns the browser's own indicator off.
  function release(reason) {
    if (!stream && !active) return;
    finish(reason);
    request = null;
    for (const track of stream?.getTracks() || []) track.stop();
    stream = null; tap = null; source = null; channels.hidden = true;
    context?.close(); context = null;
    show('off', text.off);
    tell('stopped', {reason});
  }
  allow.addEventListener('click', async () => {
    if (await capture()) {
      if (context.state !== 'running') await context.resume();
      start();
    }
  });
  stop.addEventListener('click', () => release('stopped'));
  // A reload or navigation inside the frame is a new document: close its channel.
  frame.addEventListener('load', () => { if (loads++) release('reloaded'); });
  window.addEventListener('pagehide', () => release('closed'));
  window.addEventListener('message', event => {
    if (event.source !== frame.contentWindow || event.origin !== workFrameOrigin(frame)) return;
    const data = event.data;
    if (data?.type === 'home-artifact:audio-open') {
      reveal();
      const mode = data.mode === 'record' ? 'record' : 'live';
      const seconds = Number(data.maxSeconds);
      if (active) { finish('replaced'); tell('stopped', {reason: 'replaced'}); }
      request = {mode, maxSeconds: Number.isFinite(seconds) ? Math.min(Math.max(seconds, 1), 600) : 300};
      if (stream || remembered()) start(); else { show('ask', text.ask); tell('needs-approval'); }
    } else if (data?.type === 'home-artifact:audio-close') {
      release('closed-by-work');
    }
  });
})();

// Live microphone for works published with `--permission microphone`.
// The viewer owns the microphone; the opaque sandboxed work never gets it.
// It receives only a MessagePort carrying 128-frame Float32 blocks (live) or
// one finished recording, and only while the person sees the indicator.
// Nothing is stored or sent to the server.
'use strict';
(() => {
  const frame = document.querySelector('iframe[data-permissions]');
  if (!frame) return;
  const needed = frame.dataset.permissions.split(' ').filter(Boolean).sort();
  const work = frame.dataset.resource;
  if (!needed.includes('microphone') || !/^[a-f0-9]{32}$/.test(work || '')) return;
  const es = (navigator.language || '').toLowerCase().startsWith('es');
  const text = es ? {
    ask: 'Este trabajo puede usar tu micrófono.', allow: 'Activar micrófono', waiting: 'Micrófono listo',
    live: 'Micrófono encendido', recording: 'Grabando', stop: 'Detener',
    denied: 'El navegador no dio acceso al micrófono. Revisá el permiso de micrófono de este sitio (el candado junto a la dirección); dentro de Telegram, abrí el link en Chrome o Safari.',
    missing: 'No se encontró un micrófono en este dispositivo.', busy: 'El micrófono está en uso por otra app o no responde.',
    off: 'Micrófono apagado', unavailable: 'Este navegador no permite el micrófono aquí.',
  } : {
    ask: 'This work can use your microphone.', allow: 'Turn on microphone', waiting: 'Microphone ready',
    live: 'Microphone on', recording: 'Recording', stop: 'Stop',
    denied: 'The browser did not allow the microphone. Check this site\'s microphone permission (the lock next to the address); inside Telegram, open the link in Chrome or Safari.',
    missing: 'No microphone was found on this device.', busy: 'The microphone is in use by another app or not responding.',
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
  bar.append(dot, label, allow, stop);
  frame.before(bar);
  document.body.classList.add('has-work-mic');

  let stream = null, context = null, tap = null, request = null, active = null, loads = 0;
  const show = (state, message) => {
    bar.dataset.state = state;
    label.textContent = message;
    allow.hidden = !['ask', 'off', 'denied'].includes(state);
    stop.hidden = !['ready', 'live', 'recording'].includes(state);
  };
  const tell = (state, extra) => frame.contentWindow?.postMessage({type: 'home-artifact:audio-state', state, ...extra}, '*');
  show('ask', text.ask);

  async function capture() {
    if (stream) return true;
    if (!navigator.mediaDevices?.getUserMedia || !window.AudioWorkletNode) { show('denied', text.unavailable); tell('unavailable'); return false; }
    try {
      stream = await navigator.mediaDevices.getUserMedia({audio: {channelCount: 1, echoCancellation: false, noiseSuppression: false, autoGainControl: false}});
    } catch (error) {
      const message = {NotFoundError: text.missing, OverconstrainedError: text.missing,
                       NotReadableError: text.busy, AbortError: text.busy}[error.name] || text.denied;
      show('denied', message + ' (' + error.name + ')'); tell('denied', {reason: error.name}); return false;
    }
    context = new AudioContext({latencyHint: 'interactive'});
    await context.audioWorklet.addModule('/work-mic-worklet.js');
    tap = new AudioWorkletNode(context, 'home-mic-tap', {numberOfOutputs: 0, channelCount: 1, channelCountMode: 'explicit'});
    tap.port.onmessage = ({data}) => { if (data.type === 'full') release('limit'); };
    context.createMediaStreamSource(stream).connect(tap);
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
      blockSize: 128, channels: 1, baseLatency: context.baseLatency || 0}, '*', [channel.port2]);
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
    stream = null; tap = null;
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
    if (event.source !== frame.contentWindow || event.origin !== 'null') return;
    const data = event.data;
    if (data?.type === 'home-artifact:audio-open') {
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

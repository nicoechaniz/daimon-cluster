// Read-aloud bar of the trusted viewer. The sandboxed work neither sees nor
// controls it. One <audio> element is reused so that playback keeps going with
// the phone locked; the browser's own media controls follow it.
'use strict';
(() => {
  const bar = document.getElementById('narration');
  if (!bar) return;
  const source = bar.dataset.source;
  const es = (navigator.language || '').toLowerCase().startsWith('es');
  const say = es ? {
    play: 'Leer en voz alta', pause: 'Pausar', resume: 'Seguir', back: 'Sección anterior', next: 'Sección siguiente',
    section: 'Sección', speed: 'Velocidad', start: 'Inicio', preparing: 'Preparando el audio…',
    sign: 'Entrá con tu cuenta para generar el audio de este trabajo.', long: 'Este trabajo es demasiado largo para leerlo en voz alta.',
    daily_limit: 'Se alcanzó el límite de audio nuevo de hoy. Probá mañana.', failed: 'No se pudo generar el audio. Tocá para reintentar.',
    provider_account: 'El servicio de voz no está disponible ahora.', offline: 'Se cortó la conexión. Tocá para seguir.'
  } : {
    play: 'Read aloud', pause: 'Pause', resume: 'Resume', back: 'Previous section', next: 'Next section',
    section: 'Section', speed: 'Speed', start: 'Start', preparing: 'Preparing audio…',
    sign: 'Sign in to generate audio for this work.', long: 'This work is too long to read aloud.',
    daily_limit: "Today's limit for new audio was reached. Try again tomorrow.", failed: 'The audio could not be generated. Tap to retry.',
    provider_account: 'The voice service is unavailable right now.', offline: 'The connection was lost. Tap to continue.'
  };
  const icons = {
    play: 'M6 4l14 8-14 8z', pause: 'M6 4h4v16H6zM14 4h4v16h-4z', back: 'M5 4h3v16H5zM20 4v16L9 12z', next: 'M16 4h3v16h-3zM4 4l11 8-11 8z'
  };
  const speeds = [0.9, 1, 1.15, 1.25, 1.5, 1.75];
  const silence = '/work-narration-silence.mp3';
  const audio = new Audio();
  audio.preload = 'auto';
  let plan, piece = 0, whole = false, waiting = false, started = false, wanted = false, timer, rate = 1, seekTo = null;
  try { const saved = Number(localStorage.getItem('narration-speed')); if (speeds.includes(saved)) rate = saved; } catch {}

  function icon(name) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), path = document.createElementNS(svg.namespaceURI, 'path');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    path.setAttribute('d', icons[name]);
    svg.append(path);
    return svg;
  }
  function button(name, action) {
    const node = document.createElement('button');
    node.type = 'button';
    node.className = 'narration-' + name;
    node.append(icon(name));
    node.setAttribute('aria-label', say[name]);
    node.title = say[name];
    node.addEventListener('click', action);
    return node;
  }
  const play = button('play', toggle), back = button('back', () => jump(-1)), next = button('next', () => jump(1));
  const label = document.createElement('span'), sections = document.createElement('select'), speed = document.createElement('select');
  const status = document.createElement('span'), track = document.createElement('div'), fill = document.createElement('i');
  play.append(label);
  sections.className = 'narration-section';
  sections.setAttribute('aria-label', say.section);
  sections.addEventListener('change', () => go(plan.sections[Number(sections.value)].piece));
  speed.className = 'narration-speed';
  speed.setAttribute('aria-label', say.speed);
  for (const value of speeds) speed.add(new Option((es ? String(value).replace('.', ',') : value) + '×', value, value === rate, value === rate));
  speed.addEventListener('change', () => {
    rate = Number(speed.value);
    applyRate();
    try { localStorage.setItem('narration-speed', rate); } catch {}
  });
  status.className = 'narration-status';
  status.setAttribute('role', 'status');
  track.className = 'narration-track';
  track.append(fill);
  bar.setAttribute('aria-label', say.play);
  bar.append(play, back, sections, next, speed, status, track);

  async function ask(method) {
    const response = await fetch(source, {method, credentials: 'same-origin', cache: 'no-store'});
    if (response.status === 401) throw new Error('sign');
    if (!response.ok) throw new Error('failed');
    return response.json();
  }
  const offset = index => plan.pieces.slice(0, index).reduce((sum, seconds) => sum + (seconds || 0), 0);
  const sectionAt = index => plan.sections.reduce((found, section, i) => section.piece <= index ? i : found, 0);
  const clock = seconds => Math.floor(seconds / 60) + ':' + String(Math.floor(seconds % 60)).padStart(2, '0');

  function applyRate() {
    const value = waiting ? 1 : rate;
    audio.defaultPlaybackRate = value;
    audio.playbackRate = value;
  }
  function position() {
    return whole ? audio.currentTime : offset(piece) + (waiting ? 0 : audio.currentTime);
  }
  function draw(message) {
    const complete = plan.state === 'ready';
    const playing = wanted && !audio.paused;
    for (const node of [back, next, sections, speed, track]) node.hidden = !started;
    if (plan.sections.length < 2) for (const node of [back, next, sections]) node.hidden = true;
    play.replaceChild(icon(playing ? 'pause' : 'play'), play.firstChild);
    const name = playing ? say.pause : started ? say.resume : say.play;
    label.textContent = started ? '' : say.play;
    label.hidden = started;
    play.setAttribute('aria-label', name);
    play.title = name;
    if (document.activeElement !== sections) sections.value = sectionAt(piece);
    const total = offset(plan.pieces.length);
    status.textContent = message || (waiting && wanted ? say.preparing
      : started ? clock(position()) + (complete ? ' / ' + clock(total) : '')
      : complete ? Math.max(1, Math.round(total / 60)) + ' min' : '');
    fill.style.width = complete && total ? Math.min(100, position() / total * 100) + '%' : '0';
    if ('mediaSession' in navigator) navigator.mediaSession.playbackState = playing ? 'playing' : 'paused';
  }
  function run() {
    applyRate();
    return audio.play().catch(error => {
      // Replacing the source interrupts an earlier play() without stopping.
      if (error.name === 'AbortError') return;
      wanted = false;
      draw();
    });
  }
  function load(index) {
    // Seekable whole file once everything exists; single pieces until then.
    piece = index;
    if (plan.state === 'ready') {
      waiting = false;
      audio.loop = false;
      const at = offset(index) + (index ? .01 : 0);
      if (!whole) {
        whole = true;
        seekTo = at;
        audio.src = source + '/all.mp3';
      } else if (audio.readyState) audio.currentTime = at;
      else seekTo = at;
    } else if (plan.pieces[index] !== null) {
      waiting = whole = false;
      audio.loop = false;
      audio.src = source + '/' + index + '.mp3';
    } else if (!waiting) {
      // Keeps the tapped element (and a locked phone) playing meanwhile.
      waiting = true;
      whole = false;
      audio.loop = true;
      audio.src = silence;
    }
    if (wanted) run();
  }
  function go(index) {
    wanted = started = true;
    load(index);
    if (plan.state !== 'ready') generate();
    draw();
  }
  function jump(step) {
    const here = sectionAt(piece), begin = plan.sections[here].piece;
    const inside = position() - offset(begin);
    const target = step < 0 && inside > 4 ? here : here + step;
    if (target >= plan.sections.length) return;
    go(plan.sections[Math.max(0, target)].piece);
  }
  function toggle() {
    if (wanted && !audio.paused) {
      wanted = false;
      audio.pause();
      draw();
      return;
    }
    if (plan.too_long && plan.state !== 'ready') return draw(say.long);
    if (plan.state !== 'ready' && !plan.may_generate && plan.pieces[piece] === null) return draw(say.sign);
    if (!started || audio.error || !audio.src) { whole = false; go(piece); return; }
    wanted = true;
    if (plan.state !== 'ready') generate();
    run().then(() => draw());
  }
  function stop(message) {
    clearTimeout(timer);
    timer = undefined;
    if (waiting) {
      wanted = started = waiting = false;
      audio.pause();
      audio.removeAttribute('src');
    }
    draw(message);
  }
  async function generate() {
    if (timer || !plan.may_generate) return;
    timer = setTimeout(() => {}, 0);
    await update('POST');
  }
  async function update(method) {
    let failures = 0;
    for (;;) {
      try {
        plan = await ask(method);
        failures = 0;
        method = 'GET';
      } catch (error) {
        if (error.message === 'sign') return stop(say.sign);
        if (++failures > 5) return stop(say.offline);
      }
      if (plan.state === 'failed') return stop(say[plan.error] || say.failed);
      if (waiting && plan.pieces[piece] !== null) load(piece);
      draw();
      if (plan.state !== 'generating' && !failures) { timer = undefined; return; }
      await new Promise(resolve => { timer = setTimeout(resolve, 1500); });
    }
  }
  audio.addEventListener('loadedmetadata', () => {
    applyRate();
    if (whole && seekTo !== null) { audio.currentTime = seekTo; seekTo = null; }
  });
  audio.addEventListener('timeupdate', () => {
    if (whole && seekTo === null) {
      let index = 0, end = plan.pieces[0];
      while (index < plan.pieces.length - 1 && audio.currentTime >= end) end += plan.pieces[++index];
      piece = index;
    }
    draw();
  });
  audio.addEventListener('ended', () => {
    if (!whole && piece + 1 < plan.pieces.length) { load(piece + 1); draw(); return; }
    wanted = started = whole = false;
    piece = 0;
    draw();
  });
  audio.addEventListener('error', () => {
    if (!audio.getAttribute('src')) return;
    wanted = false;
    draw(say.offline);
  });
  for (const name of ['play', 'pause']) audio.addEventListener(name, () => {
    // The lock screen and headphones also reach this element.
    if (name === 'play') wanted = true;
    else if (!audio.ended && audio.readyState > 2) wanted = false;
    draw();
  });
  if ('mediaSession' in navigator) {
    const controls = {play: toggle, pause: toggle, previoustrack: () => jump(-1), nexttrack: () => jump(1)};
    for (const [name, action] of Object.entries(controls)) try { navigator.mediaSession.setActionHandler(name, action); } catch {}
    if (typeof MediaMetadata === 'function') navigator.mediaSession.metadata = new MediaMetadata({title: bar.dataset.title, artist: document.title.split(' · ').pop()});
  }
  ask('GET').then(value => {
    if (value.state === 'none') return;
    plan = value;
    plan.sections.forEach((section, index) => sections.add(new Option(section.title || say.start, index)));
    bar.hidden = false;
    document.body.classList.add('has-narration');
    draw();
  }).catch(() => {});
})();

// Home audio channel, work side. Include this file in a work published with
// `daimon-home publish ... --permission microphone`. The Home viewer owns the
// microphone and hands the work a MessagePort; the work never opens the
// device itself. Without the declaration, or on another host, open() rejects
// with Error('unavailable'): fall back to <input type="file" accept="audio/*">.
//
//   const channel = await HomeAudio.open({mode: 'live', onState: s => ...});
//   // channel: {port, mode, sampleRate, blockSize: 128, channels: 1, baseLatency}
//   node.port.postMessage({homeAudio: channel.port}, [channel.port]);
//   HomeAudio.close();
//
// States sent to onState: needs-approval (the person must press the viewer's
// button), live, recording, stopped {reason}, denied {reason}, unavailable.
'use strict';
const HomeAudio = (() => {
  const listeners = new Set();
  window.addEventListener('message', event => {
    const data = event.data;
    if (event.source !== window.parent || typeof data?.type !== 'string' || !data.type.startsWith('home-artifact:audio-')) return;
    for (const listener of [...listeners]) listener(data, event.ports);
  });
  function open({mode = 'live', maxSeconds, onState, timeoutMs = 2000} = {}) {
    return new Promise((resolve, reject) => {
      let timer = setTimeout(() => done(new Error('unavailable')), timeoutMs);
      function done(error, value) {
        clearTimeout(timer);
        if (error) { listeners.delete(listen); reject(error); } else resolve(value);
      }
      function listen(data, ports) {
        if (data.type === 'home-artifact:audio-state') {
          clearTimeout(timer);  // the viewer answered; the person decides
          onState?.(data.state, data);
          if (data.state === 'denied' || data.state === 'unavailable') done(new Error(data.state));
        } else if (data.type === 'home-artifact:audio-port' && ports[0]) {
          const {type, ...info} = data;
          done(null, {port: ports[0], ...info});
        }
      }
      listeners.add(listen);
      window.parent.postMessage({type: 'home-artifact:audio-open', mode, maxSeconds}, '*');
    });
  }
  function close() {
    window.parent.postMessage({type: 'home-artifact:audio-close'}, '*');
  }
  return {open, close};
})();

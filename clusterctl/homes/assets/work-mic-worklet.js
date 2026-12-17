// Viewer side of the Home audio channel. Runs in the trusted viewer's audio
// thread; the work only ever receives the MessagePort handed to it.
'use strict';
class HomeMicTap extends AudioWorkletProcessor {
  constructor() {
    super();
    this.out = null; this.mode = 'live'; this.seq = 0; this.chunks = []; this.frames = 0; this.limit = 0;
    this.port.onmessage = ({data}) => {
      if (data.type === 'connect') {
        this.out = data.port; this.mode = data.mode; this.seq = 0; this.chunks = []; this.frames = 0;
        this.limit = Math.round(data.maxSeconds * sampleRate);
      } else if (data.type === 'finish' && this.out) {
        if (this.mode === 'record') this.deliver();
        this.out.postMessage({type: 'end', reason: data.reason});
        this.out.close(); this.out = null;
      }
    };
  }
  deliver() {
    const samples = new Float32Array(this.frames);
    let at = 0;
    for (const chunk of this.chunks) { samples.set(chunk, at); at += chunk.length; }
    this.chunks = [];
    this.out.postMessage({type: 'recording', sampleRate, samples}, [samples.buffer]);
  }
  process(inputs) {
    const input = inputs[0] && inputs[0][0];
    if (!this.out || !input) return true;
    if (this.mode === 'live') {
      const samples = new Float32Array(input);
      this.out.postMessage({type: 'block', seq: this.seq++, frame: currentFrame, samples}, [samples.buffer]);
    } else if (this.frames < this.limit) {
      const chunk = input.slice(0, Math.min(input.length, this.limit - this.frames));
      this.chunks.push(chunk); this.frames += chunk.length;
      if (this.frames >= this.limit) this.port.postMessage({type: 'full'});
    }
    return true;
  }
}
registerProcessor('home-mic-tap', HomeMicTap);

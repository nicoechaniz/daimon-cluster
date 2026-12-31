// Viewer side of the Home audio channel. Runs in the trusted viewer's audio
// thread; the work only ever receives the MessagePort handed to it.
'use strict';
class HomeMicTap extends AudioWorkletProcessor {
  constructor() {
    super();
    this.out = null; this.mode = 'live'; this.seq = 0; this.chunks = []; this.frames = 0; this.limit = 0;
    // channel: -1 follows the loudest input (a multichannel interface often
    // carries the microphone on input 2 or later); 0..n picks one.
    this.channel = -1; this.level = []; this.picked = 0; this.reported = '';
    this.port.onmessage = ({data}) => {
      if (data.type === 'channel') { this.channel = data.value; return; }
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
  pick(channels) {
    if (this.channel >= 0 && this.channel < channels.length) return this.channel;
    for (let c = 0; c < channels.length; c++) {
      let sum = 0;
      for (const v of channels[c]) sum += v * v;
      this.level[c] = 0.98 * (this.level[c] || 0) + 0.02 * Math.sqrt(sum / channels[c].length);
    }
    const loudest = this.level.slice(0, channels.length).reduce((b, v, c, all) => v > all[b] ? c : b, 0);
    // Change only for a clearly louder input, never back and forth on noise.
    if (this.picked >= channels.length || this.level[loudest] > 2 * (this.level[this.picked] || 0) + 1e-4) this.picked = loudest;
    return this.picked;
  }
  process(inputs) {
    const channels = inputs[0] || [];
    if (!channels.length) return true;
    const index = this.pick(channels), input = channels[index];
    const seen = channels.length + ':' + index;
    if (seen !== this.reported) { this.reported = seen; this.port.postMessage({type: 'channels', count: channels.length, index}); }
    if (!this.out) return true;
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

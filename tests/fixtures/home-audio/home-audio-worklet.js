// Home audio channel, AudioWorklet side. Load it with
// `audioContext.audioWorklet.addModule('home-audio-worklet.js')` from a work
// published with `--permission microphone`, then hand it the port:
//   node.port.postMessage({homeAudio: channel.port}, [channel.port]);
// Create the work's AudioContext with {latencyHint: 'interactive',
// sampleRate: channel.sampleRate} so blocks need no resampling.
//
// Port messages from the viewer:
//   {type: 'block', seq, frame, samples: Float32Array(128)}   live mode
//   {type: 'recording', sampleRate, samples: Float32Array}    record mode
//   {type: 'end', reason}                                     channel closed
'use strict';
class HomeAudioInput {
  // Blocks arrive in bursts of the device's audio callback (often 2-8 blocks),
  // so the hold adapts: it grows after an underrun and, once per second,
  // trims blocks that were never needed. `latency` is the current hold in
  // blocks (1 block = 2.67 ms at 48 kHz).
  constructor(port, {latencyBlocks = 1, maxBlocks = 64} = {}) {
    this.queue = []; this.latency = latencyBlocks; this.max = maxBlocks;
    this.started = false; this.ended = false; this.reads = 0; this.spare = Infinity;
    this.underruns = 0; this.dropped = 0; this.received = 0; this.gaps = 0; this.seq = -1;
    port.onmessage = ({data}) => {
      if (data.type === 'block') {
        if (this.seq >= 0 && data.seq !== this.seq + 1) this.gaps++;
        this.seq = data.seq; this.received++;
        this.queue.push(data.samples);
        while (this.queue.length > this.max) { this.queue.shift(); this.dropped++; }
      } else if (data.type === 'recording') {
        this.recording = data;
      } else if (data.type === 'end') {
        this.ended = true;
      }
    };
  }
  // Fill `out` (Float32Array(128)) with the next microphone block.
  read(out) {
    if (!this.started) {
      if (this.queue.length < this.latency) { out.fill(0); return false; }
      this.started = true;
    }
    const block = this.queue.shift();
    if (!block) {
      out.fill(0);
      if (!this.ended) { this.underruns++; this.latency = Math.min(this.latency + 1, this.max >> 1); }
      this.started = false;
      return false;
    }
    out.set(block);
    this.spare = Math.min(this.spare, this.queue.length);
    if (++this.reads % 375 === 0) {
      const extra = this.spare - 1;
      if (extra > 0) { this.queue.splice(0, extra); this.dropped += extra; }
      this.spare = Infinity;
    }
    return true;
  }
}

// Each addModule() file is its own module: share the class with the work's
// own processor file.
globalThis.HomeAudioInput = HomeAudioInput;

// Example: the microphone through a one-pole low-pass filter. Replace
// `filter` with the work's own processing.
class HomeAudioFilter extends AudioWorkletProcessor {
  constructor() {
    super();
    this.input = null; this.state = 0;
    this.port.onmessage = ({data}) => {
      if (data.homeAudio) this.input = new HomeAudioInput(data.homeAudio, data.options);
      if (data.stats) {
        const {received = 0, gaps = 0, underruns = 0, dropped = 0, latency = 0} = this.input || {};
        this.port.postMessage({received, gaps, underruns, dropped, latency, queued: this.input?.queue.length || 0});
      }
    };
  }
  filter(samples) {
    for (let i = 0; i < samples.length; i++) samples[i] = this.state += 0.2 * (samples[i] - this.state);
  }
  process(_, outputs) {
    const out = outputs[0][0];
    if (this.input && this.input.read(out)) this.filter(out);
    for (let c = 1; c < outputs[0].length; c++) outputs[0][c].set(out);
    return true;
  }
}
registerProcessor('home-audio-filter', HomeAudioFilter);

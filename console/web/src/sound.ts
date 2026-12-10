/* 위험 알림: 두 음을 번갈아 내는 소리. 브라우저 규칙 때문에 한 번 누른 뒤에만 난다 */
import { recall, remember } from './i18n';

const KEY = 'rg.mute';
let ctx: AudioContext | null = null;
let tone: AudioBufferSourceNode | null = null;
let muted = recall(KEY) === '1';
let wanted = false;

export type SoundState = 'locked' | 'on' | 'off';
export const soundState = (): SoundState => (muted ? 'off' : ctx?.state === 'running' ? 'on' : 'locked');

/* 2초짜리를 만들어 되풀이한다. 뒤에 가려진 탭에서도 타이머 없이 이어진다 */
function pattern(c: AudioContext): AudioBuffer {
  const rate = c.sampleRate, buf = c.createBuffer(1, rate * 2, rate), d = buf.getChannelData(0);
  for (let i = 0; i < d.length; i++) {
    const at = i / rate, slot = Math.floor(at / 0.25), in_ = at % 0.25;
    if (slot > 5) break;
    const wave = Math.sin(2 * Math.PI * (slot % 2 ? 660 : 880) * at);
    d[i] = Math.max(-0.85, Math.min(0.85, wave * 2.2)) * Math.min(1, in_ / 0.01, (0.25 - in_) / 0.01);
  }
  return buf;
}

function play(): void {
  if (!ctx || ctx.state !== 'running' || tone || !wanted || muted) return;
  tone = ctx.createBufferSource();
  tone.buffer = pattern(ctx);
  tone.loop = true;
  tone.connect(ctx.destination);
  tone.start();
}
function hush(): void {
  tone?.stop();
  tone?.disconnect();
  tone = null;
}

export function ring(on: boolean): void {
  wanted = on;
  if (on) play(); else hush();
}

/** 누른 순간에 불러야 한다 */
export async function unlock(): Promise<void> {
  try {
    ctx ??= new AudioContext();
    if (ctx.state !== 'running') await ctx.resume();
    play();
  } catch { /* 소리 장치가 없어도 화면 알림은 그대로다 */ }
}

export function setMuted(m: boolean): void {
  muted = m;
  remember(KEY, m ? '1' : '0');
  if (m) hush(); else play();
}

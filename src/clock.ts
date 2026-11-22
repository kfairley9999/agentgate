import type { Clock } from './types.js';

export class SystemClock implements Clock {
  now(): number {
    return Date.now();
  }

  nowIso(): string {
    return new Date(this.now()).toISOString();
  }
}

export class FrozenClock implements Clock {
  constructor(private millis: number) {}

  now(): number {
    return this.millis;
  }

  nowIso(): string {
    return new Date(this.millis).toISOString();
  }

  advance(ms: number): void {
    this.millis += ms;
  }

  set(millis: number): void {
    this.millis = millis;
  }
}

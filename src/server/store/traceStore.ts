import type { WiretapTrace } from '../../shared/types.js';

const MAX_TRACES = 50;

export class TraceStore {
  private traces: WiretapTrace[] = [];

  public add(trace: WiretapTrace): void {
    this.traces.unshift(trace);
    if (this.traces.length > MAX_TRACES) {
      this.traces.length = MAX_TRACES;
    }
  }

  public list(): WiretapTrace[] {
    return this.traces.map((t) => ({ ...t, hits: t.hits.map((h) => ({ ...h })) }));
  }

  public clear(): void {
    this.traces = [];
  }
}

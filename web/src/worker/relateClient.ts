import type {
  AuditResult,
  CaKillSwitchResult,
  CustomCypherResult,
  ExplorerData,
  GlobalBlastRadiusStats,
  ParsedBundlePayload,
  SpkiDiamondGraph,
  WhatIfDistrustRule,
} from '../types/pki';

type PendingRequest = {
  resolve: (value: unknown) => void;
  reject: (reason: unknown) => void;
};

export class RelateWorkerClient {
  private worker: Worker;
  private nextId = 1;
  private pending = new Map<number, PendingRequest>();
  private onProgress?: (percent: number, message: string) => void;

  constructor(onProgress?: (percent: number, message: string) => void) {
    this.onProgress = onProgress;
    this.worker = new Worker(new URL('./relateWorker.ts', import.meta.url), {
      type: 'module',
    });
    this.worker.onmessage = (event: MessageEvent) => {
      const data = event.data as {
        type?: string;
        percent?: number;
        message?: string;
        id?: number;
        ok?: boolean;
        result?: unknown;
        error?: string;
      };
      if (data.type === 'PROGRESS') {
        this.onProgress?.(data.percent ?? 0, data.message ?? '');
        return;
      }
      if (typeof data.id === 'number') {
        const req = this.pending.get(data.id);
        if (!req) return;
        this.pending.delete(data.id);
        if (data.ok) req.resolve(data.result);
        else req.reject(new Error(data.error || 'Worker error'));
      }
    };
    this.worker.onerror = (err) => {
      for (const [, req] of this.pending) {
        req.reject(new Error(err.message || 'Web Worker crashed'));
      }
      this.pending.clear();
    };
  }

  private call<T>(type: string, payload: Record<string, unknown>): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      this.worker.postMessage({ id, type, payload });
    });
  }

  init(): Promise<GlobalBlastRadiusStats> {
    const baseUrl = new URL('./', window.location.href).href;
    return this.call<GlobalBlastRadiusStats>('INIT', { baseUrl });
  }

  audit(params: {
    bundle: ParsedBundlePayload;
    hostname: string | null;
    simDate: string;
    caaDomains: string[];
    whatIfRules: WhatIfDistrustRule[];
    caaSource?: 'live_dns' | 'preset_example' | 'user_supplied';
    strictLeafExpiry?: boolean | null;
  }): Promise<AuditResult> {
    return this.call<AuditResult>('AUDIT', params);
  }

  getExplorerData(): Promise<ExplorerData> {
    return this.call<ExplorerData>('GET_EXPLORER_DATA', {});
  }

  getSpkiDiamond(spkiSha256: string): Promise<SpkiDiamondGraph> {
    return this.call<SpkiDiamondGraph>('GET_SPKI_DIAMOND', { spkiSha256 });
  }

  simulateCaKillSwitch(caOwner: string): Promise<CaKillSwitchResult> {
    return this.call<CaKillSwitchResult>('SIMULATE_CA_KILL_SWITCH', { caOwner });
  }

  runCypher(query: string, paramsJson: string | null = null): Promise<CustomCypherResult> {
    return this.call<CustomCypherResult>('CYPHER', { query, paramsJson });
  }

  terminate() {
    for (const [, req] of this.pending) {
      req.reject(new Error('Relate Web Worker terminated'));
    }
    this.pending.clear();
    this.worker.terminate();
  }
}

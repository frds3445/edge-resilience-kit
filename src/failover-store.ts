// Generic primary-to-KV read/write failover store with half-open circuit breaker.
// Mirrors write mutations to KV and falls back cleanly when primary SQL quota or transient errors occur.

export interface SqlPreparedQuery {
  bind(...values: unknown[]): SqlPreparedQuery;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean }>;
}

export interface SqlPrimaryDatabase {
  prepare(query: string): SqlPreparedQuery;
}

export interface KvMirrorStore {
  get<T = unknown>(key: string, type: "json"): Promise<T | null>;
  put(key: string, value: string): Promise<void>;
}

export interface FailoverStoreOptions {
  sql: SqlPrimaryDatabase;
  kv?: KvMirrorStore;
  cooldownMs?: number;
  now?: () => number;
}

export interface FailoverReadInput<T> {
  sqlQuery: string;
  args?: unknown[];
  kvKey: string;
  filterFromKv?: (rows: T[]) => T[];
}

export interface FailoverWriteInput<T> {
  sqlQuery: string;
  args?: unknown[];
  kvKey: string;
  mutateKv: (existing: T[]) => T[];
}

export class EdgeFailoverStore<T = Record<string, unknown>> {
  private readonly sql: SqlPrimaryDatabase;
  private readonly kv?: KvMirrorStore;
  private readonly cooldownMs: number;
  private readonly now: () => number;
  private openUntilEpochMs = 0;

  constructor(options: FailoverStoreOptions) {
    this.sql = options.sql;
    this.kv = options.kv;
    this.cooldownMs = options.cooldownMs ?? 30_000;
    this.now = options.now ?? (() => Date.now());
  }

  public isCircuitOpen(): boolean {
    return this.now() < this.openUntilEpochMs;
  }

  private tripCircuit(): void {
    this.openUntilEpochMs = this.now() + this.cooldownMs;
  }

  private resetCircuit(): void {
    this.openUntilEpochMs = 0;
  }

  private async readKvRows(key: string): Promise<T[]> {
    if (!this.kv) return [];
    const stored = await this.kv.get<T[]>(key, "json");
    return Array.isArray(stored) ? stored : [];
  }

  public async readAll(input: FailoverReadInput<T>): Promise<{ source: "sql" | "kv"; rows: T[] }> {
    if (this.isCircuitOpen() && this.kv) {
      return this.readFromKvFallback(input);
    }
    try {
      const stmt = this.bindStatement(input.sqlQuery, input.args ?? []);
      const res = await stmt.all<T>();
      this.resetCircuit();
      return { source: "sql", rows: res.results ?? [] };
    } catch (err) {
      if (!this.kv) throw err;
      this.tripCircuit();
      return this.readFromKvFallback(input);
    }
  }

  public async writeThrough(input: FailoverWriteInput<T>): Promise<{ source: "sql" | "kv" }> {
    await this.mirrorToKv(input);
    if (this.isCircuitOpen() && this.kv) {
      return { source: "kv" };
    }
    try {
      const stmt = this.bindStatement(input.sqlQuery, input.args ?? []);
      await stmt.run();
      this.resetCircuit();
      return { source: "sql" };
    } catch (err) {
      if (!this.kv) throw err;
      this.tripCircuit();
      return { source: "kv" };
    }
  }

  private bindStatement(query: string, args: unknown[]): SqlPreparedQuery {
    const prepared = this.sql.prepare(query);
    return args.length > 0 ? prepared.bind(...args) : prepared;
  }

  private async readFromKvFallback(
    input: FailoverReadInput<T>,
  ): Promise<{ source: "kv"; rows: T[] }> {
    const raw = await this.readKvRows(input.kvKey);
    const rows = input.filterFromKv ? input.filterFromKv(raw) : raw;
    return { source: "kv", rows };
  }

  private async mirrorToKv(input: FailoverWriteInput<T>): Promise<void> {
    if (!this.kv) return;
    const current = await this.readKvRows(input.kvKey);
    const updated = input.mutateKv(current);
    await this.kv.put(input.kvKey, JSON.stringify(updated));
  }
}

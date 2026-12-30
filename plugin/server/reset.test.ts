import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'fs';
import os from 'os';
import path from 'path';
import { startLiveness, stopLiveness } from './liveness';
import { BACKUPS_KEEP, resetBody, resetRefusal, resetScanData } from './reset';
import { defineRoutes } from './routes';
import { getScan, runExclusive, startScan } from './scan';

const SCAN_FILES = ['graph.json', 'vulnerabilities.json', 'attack_paths.json', 'liveness.json', 'recommendations.json'];
const KEPT = [
  'targets.json', 'placements.json', 'schedule.json', 'nvd-key', 'nvd-cache.json', 'cve-records.json', 'kev.json',
  'epss_scores-current.csv.gz', 'osv-cache.json', 'nmap-cache.json',
];
const idle = { status: 'idle' as const, message: null, startedAt: null, finishedAt: null };

function dataFolder() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'vm-reset-'));
  for (const f of [...SCAN_FILES, ...KEPT]) writeFileSync(path.join(dir, f), `{"was":"${f}"}`);
  mkdirSync(path.join(dir, 'history', 'x'), { recursive: true });
  writeFileSync(path.join(dir, 'history', 'index.json'), '[]');
  return dir;
}
const reset = (dir: string, opts: Partial<Parameters<typeof resetScanData>[0]> = {}) =>
  resetScanData({ graphPath: path.join(dir, 'graph.json'), livenessFile: path.join(dir, 'liveness.json'), history: false, backup: true, ...opts });

describe('resetScanData', () => {
  it('moves exactly the scan files into a backup folder', async () => {
    const dir = dataFolder();
    const { removed, backup } = await reset(dir);
    expect([...removed].sort()).toEqual([...SCAN_FILES].sort());
    expect(readdirSync(dir).sort()).toEqual([...KEPT, 'backups', 'history'].sort());
    expect(path.dirname(backup!)).toBe(path.join(dir, 'backups'));
    expect(readdirSync(backup!).sort()).toEqual([...SCAN_FILES].sort());
    expect(readFileSync(path.join(backup!, 'graph.json'), 'utf-8')).toBe('{"was":"graph.json"}');
  });

  it('takes the history only when asked, and leaves no copy without a backup', async () => {
    const dir = dataFolder();
    expect(await reset(dir, { history: true, backup: false })).toEqual({ removed: [...SCAN_FILES, 'history'], backup: null });
    expect(readdirSync(dir).sort()).toEqual([...KEPT].sort());
  });

  it('keeps the newest backups only, and nothing else in backups/ is touched', async () => {
    const dir = dataFolder();
    mkdirSync(path.join(dir, 'backups', 'mine'), { recursive: true });
    for (let day = 1; day <= BACKUPS_KEEP + 2; day++) {
      writeFileSync(path.join(dir, 'graph.json'), '{}');
      await reset(dir, { now: new Date(Date.UTC(2026, 11, day)) });
    }
    expect(readdirSync(path.join(dir, 'backups')).sort()).toEqual([
      'mine', 'reset-2026-12-03T00-00-00-000Z', 'reset-2026-12-04T00-00-00-000Z', 'reset-2026-12-05T00-00-00-000Z',
    ]);
  });

  it('with nothing to reset makes no backup', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'vm-reset-'));
    expect(await reset(dir)).toEqual({ removed: [], backup: null });
    expect(readdirSync(dir)).toEqual([]);
  });

  it('puts everything back when one file cannot be moved', async () => {
    const dir = dataFolder();
    const before = readdirSync(dir).sort();
    // "a file/liveness.json" cannot exist: ENOTDIR
    await expect(reset(dir, { livenessFile: path.join(dir, 'targets.json', 'liveness.json') })).rejects.toThrow();
    expect(readdirSync(dir).filter((f) => f !== 'backups').sort()).toEqual(before);
    expect(readFileSync(path.join(dir, 'graph.json'), 'utf-8')).toBe('{"was":"graph.json"}');
  });
});

describe('when a reset is refused', () => {
  it('without the word RESET', () => {
    expect(resetBody.validate({ confirm: 'RESET' })).toEqual({ confirm: 'RESET', history: false, backup: true });
    for (const body of [{}, { confirm: 'reset' }, { confirm: '' }, { confirm: true, history: true }]) {
      expect(() => resetBody.validate(body)).toThrow();
    }
  });

  it('while something writes the files, saying what', () => {
    expect(resetRefusal(idle, false)).toBeNull();
    expect(resetRefusal({ ...idle, status: 'running' }, false)).toMatch(/scan is running/);
    expect(resetRefusal({ ...idle, refining: true }, false)).toMatch(/CVE records .* still arriving/);
    expect(resetRefusal(idle, true)).toMatch(/being recomputed/);
  });
});

describe('POST /api/vulnmapper/reset', () => {
  const setup = (dir: string, user?: string) => {
    const handlers: Record<string, any> = {};
    const add = (method: string) => (cfg: { path: string }, h: any) => (handlers[`${method} ${cfg.path}`] = h);
    const logger = { info: jest.fn(), warn: jest.fn(), debug: jest.fn() } as any;
    const config = { backendDir: dir, graphPath: path.join(dir, 'graph.json'), pythonBin: process.execPath, liveness: {}, seeds: [] } as any;
    const auth = { get: () => ({ status: 'authenticated', state: user ? { authInfo: { user_name: user } } : null }) } as any;
    defineRoutes({ get: add('GET'), post: add('POST'), delete: add('DELETE') } as any, config, logger, null, undefined, auth);
    const response = {
      ok: ({ body }: any) => ({ status: 200, body }),
      conflict: ({ body }: any) => ({ status: 409, body }),
      customError: ({ statusCode, body }: any) => ({ status: statusCode, body }),
    };
    const call = (body: any = {}) =>
      handlers['POST /api/vulnmapper/reset']({}, { body: resetBody.validate({ confirm: 'RESET', ...body }) }, response);
    return { call, logger, config };
  };

  it('resets, logs one line with the user, and forgets the last scan', async () => {
    const dir = dataFolder();
    const { call, logger } = setup(dir, 'ana\nfake line');
    const { status, body } = await call({ history: true });
    expect([status, body.removed]).toEqual([200, [...SCAN_FILES, 'history']]);
    expect(logger.info.mock.calls).toEqual([[`scan data reset (history: yes, backup: ${body.backup}) by ana?fake line`]]);
    expect(getScan()).toEqual(idle);
  });

  it('is refused while a scan or a recompute runs, and touches nothing', async () => {
    const dir = dataFolder();
    const { call, config, logger } = setup(dir);
    let free: () => void = () => undefined;
    const task = runExclusive(() => new Promise<void>((resolve) => (free = resolve)));
    expect(await call()).toMatchObject({ status: 409, body: { message: expect.stringMatching(/being recomputed/) } });
    free();
    await task;
    // node rejects "-m vulnmapper": the scan fails after a moment
    await new Promise<void>((resolve) => {
      startScan({ ...config, onDone: () => resolve(), logger });
      call().then((r: any) => expect(r).toMatchObject({ status: 409, body: { message: expect.stringMatching(/scan is running/) } }));
    });
    expect(readdirSync(dir).sort()).toEqual([...SCAN_FILES, ...KEPT, 'history'].sort());
  });
});

describe('liveness after a reset', () => {
  it('saves nothing from a pass the reset overtook, and waits for a new graph', async () => {
    const dir = dataFolder();
    const file = (name: string) => path.join(dir, name);
    // a pass: note the start, take a while, answer
    writeFileSync(file('pass.sh'), `#!/bin/sh\necho x >> "${file('passes')}"\nsleep 0.3\necho '{"nodes":{}}'\n`, { mode: 0o755 });
    const passes = () => (existsSync(file('passes')) ? readFileSync(file('passes'), 'utf-8').trim().split('\n').length : 0);
    const until = async (done: () => boolean) => {
      for (let i = 0; i < 100 && !done(); i++) await new Promise((r) => setTimeout(r, 50));
      expect(done()).toBe(true);
    };
    const logger = { info: jest.fn(), warn: jest.fn(), debug: jest.fn() } as any;
    const liveness = { enabled: true, intervalSeconds: 1, missThreshold: 2, agentMaxAgeSeconds: 30, autoRescan: false, minRescanIntervalSeconds: 60 };
    startLiveness({ backendDir: dir, graphPath: file('graph.json'), pythonBin: file('pass.sh'), liveness } as any, logger);
    try {
      await until(() => passes() === 1);
      await reset(dir);
      await new Promise((r) => setTimeout(r, 1500)); // past the end of that pass, and the next tick
      expect(existsSync(file('liveness.json'))).toBe(false);
      expect(passes()).toBe(1);
      writeFileSync(file('graph.json'), '{}');
      await until(() => existsSync(file('liveness.json')));
      expect(logger.warn).not.toHaveBeenCalled();
    } finally {
      stopLiveness();
      if (existsSync(file('graph.json'))) unlinkSync(file('graph.json'));
      await new Promise((r) => setTimeout(r, 400)); // let a last pass end
    }
  }, 20000);
});

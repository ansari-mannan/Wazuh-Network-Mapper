import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import os from 'os';
import path from 'path';
import { defineRoutes } from './routes';

const GRAPH = {
  nodes: [
    { node_id: 'endpoint:006', kind: 'endpoint', hostname: 'Laptop-1', placement: 'unplaced' },
    { node_id: 'endpoint:007', kind: 'endpoint', hostname: 'Other', placement: 'unplaced' },
    { node_id: 'host:fw', kind: 'endpoint', hostname: null, ip: '172.20.10.21' },
    { node_id: 'device:sw', kind: 'device', hostname: 'sw' },
  ],
};

function setup(graph: unknown = GRAPH) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'vm-place-'));
  const file = path.join(dir, 'placements.json');
  if (graph) writeFileSync(path.join(dir, 'graph.json'), JSON.stringify(graph));
  const handlers: Record<string, any> = {};
  const schemas: Record<string, any> = {};
  const add = (method: string) => (cfg: any, h: any) => {
    handlers[`${method} ${cfg.path}`] = h;
    schemas[`${method} ${cfg.path}`] = cfg.validate;
  };
  const config = { graphPath: path.join(dir, 'graph.json'), liveness: {}, seeds: [] } as any;
  defineRoutes({ get: add('GET'), post: add('POST'), delete: add('DELETE') } as any, config, { info: jest.fn() } as any);
  const response = {
    ok: ({ body }: any) => ({ status: 200, body }),
    badRequest: ({ body }: any) => ({ status: 400, body }),
    customError: ({ statusCode, body }: any) => ({ status: statusCode, body }),
  };
  const URL = '/api/vulnmapper/placements';
  return {
    file,
    get: () => handlers[`GET ${URL}`]({}, {}, response),
    post: (body: any) => handlers[`POST ${URL}`]({}, { body: schemas[`POST ${URL}`].body.validate(body) }, response),
  };
}

it('saves a choice with the node\'s name beside the graph, and clears it', async () => {
  const { file, get, post } = setup();
  expect(await get()).toEqual({ status: 200, body: {} });
  const saved = { 'endpoint:006': { through: 'host:fw', name: '172.20.10.21' } };
  expect(await post({ id: 'endpoint:006', through: 'host:fw' })).toEqual({ status: 200, body: saved });
  expect(JSON.parse(readFileSync(file, 'utf-8'))).toEqual(saved);
  expect(await get()).toEqual({ status: 200, body: saved });
  expect(await post({ id: 'endpoint:006', through: null })).toEqual({ status: 200, body: {} });
});

it('keeps both of two saves at once', async () => {
  const { get, post } = setup();
  await Promise.all([post({ id: 'endpoint:006', through: 'host:fw' }), post({ id: 'endpoint:007', through: 'device:sw' })]);
  expect(Object.keys((await get()).body).sort()).toEqual(['endpoint:006', 'endpoint:007']);
});

it('refuses a device, a missing node, itself and another unplaced host', async () => {
  const { file, post } = setup();
  for (const [id, through] of [
    ['device:sw', 'host:fw'], ['endpoint:none', 'host:fw'], ['endpoint:006', 'host:none'], ['endpoint:006', 'endpoint:006'], ['endpoint:006', 'endpoint:007'],
  ]) {
    expect((await post({ id, through })).status).toBe(400);
  }
  expect(existsSync(file)).toBe(false);
  await expect(async () => post({ id: '', through: null })).rejects.toThrow();
});

it('never writes over a file it cannot read, and can clear without a graph', async () => {
  const { file, post } = setup();
  writeFileSync(file, '{ broken');
  expect((await post({ id: 'endpoint:006', through: 'host:fw' })).status).toBe(500);
  expect(readFileSync(file, 'utf-8')).toBe('{ broken');
  expect((await setup(null).post({ id: 'endpoint:006', through: null })).status).toBe(200);
});

import { GraphResponse } from '../../../common';
import labGraph from '../../../test/fixtures/lab.graph.json';
import { CORE_BOX, layoutGraph, Rect } from './layout';
import { Crowded, crowdedSwitches, Placed, placedLinks, treeBase, UNPLACED_LABEL, vlanBase, vlanBoxes } from './placement';

jest.mock('./elk', () => jest.requireActual('./elk.mock'));
// eslint-disable-next-line @typescript-eslint/no-var-requires
const v8 = require('v8');
(global as any).structuredClone ??= (value: unknown) => v8.deserialize(v8.serialize(value));

const host = (id: string, extra: Record<string, unknown> = {}): any => ({ node_id: id, kind: 'endpoint', role: 'host', ip: null, ...extra });
const device = (id: string, extra: Record<string, unknown> = {}): any => ({ node_id: id, kind: 'device', role: 'l2-switch', ip: null, ...extra });
const link = (source: string, target: string, extra: Record<string, unknown> = {}): any => ({ source, target, type: 'endpoint_link', ...extra });
const none = new Set<string>();
// every host taken as placed: the unplaced ones are tested below
const lab = { ...labGraph, nodes: labGraph.nodes.map((n) => ({ ...n, placement: undefined })) } as unknown as GraphResponse;

const nodes = [
  device('sw', { ip: '172.20.20.1' }),
  host('a', { vlan: 20, ip: '172.20.20.5' }),
  host('b', { vlan: 20, ip: '172.20.20.6' }),
  host('c', { vlan: 20, ip: '10.0.0.1' }),
  host('v3', { vlan: 3 }),
  host('w1', { wifi: { ssid: 'OFFICE', vlan: 80 }, ip: '172.20.80.1' }),
  host('w2', { wifi: { ssid: 'GUEST' }, ip: '172.20.81.1' }),
  host('s', { ip: '172.20.40.9' }),
  host('u'),
];

describe('VLAN boxes', () => {
  it('groups hosts by VLAN, SSID, /24 or nothing, and never a device', () => {
    expect(vlanBoxes(nodes).map((b) => [b.title, b.hosts.map((h) => h.node_id)])).toEqual([
      ['VLAN 3', ['v3']],
      ['VLAN 20, 172.20.20.0/24', ['a', 'b', 'c']],
      ['VLAN 80, 172.20.80.0/24', ['w1']],
      ['Wireless, GUEST', ['w2']],
      ['Subnet 172.20.40.0/24', ['s']],
      ['Unknown VLAN', ['u']],
    ]);
  });

  it('places every device in Core and every host inside its box', async () => {
    const graph = { nodes, edges: [link('a', 'sw')], metadata: {} } as GraphResponse;
    const placed = (await vlanBase(graph, new Map())).place(none, none);
    const at = new Map(placed.map((p) => [p.id, p]));
    expect(at.get('sw')!.parent).toBe(CORE_BOX);
    expect(at.get('w1')!.parent).toBe('box:vlan:80');
    for (const p of placed.filter((n) => n.parent)) expect(inside(p, at.get(p.parent!)!)).toBe(true);
    expect(overlaps(placed)).toEqual([]);
  });
});

const inside = (a: Rect, b: Rect) => a.x >= b.x && a.y >= b.y && a.x + a.width <= b.x + b.width && a.y + a.height <= b.y + b.height;
const overlaps = (placed: Placed[]) => {
  const boxes = placed.filter((p) => p.type === 'box');
  const rest = placed.filter((p) => p.type !== 'box');
  const bad: string[] = [];
  for (const set of [boxes, rest])
    set.forEach((a, i) =>
      set.slice(i + 1).forEach((b) => {
        if (a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height) bad.push(`${a.id}/${b.id}`);
      })
    );
  return bad;
};

describe('tree', () => {
  it('is exactly the dagre layout when nothing is offline or crowded', () => {
    const base = treeBase(lab, none, new Map());
    const today = layoutGraph(lab);
    expect(base.place(none, none).map((p) => [p.id, { x: p.x, y: p.y }])).toEqual(today.nodes.map((n) => [n.id, n.position]));
    expect(placedLinks(lab, base.place(none, none), base.inferred)).toEqual(today.edges);
  });

  it('stands offline hosts to the right without moving anything else', () => {
    const offline = new Set(['endpoint:102']);
    const placed = treeBase(lab, offline, new Map()).place(none, offline);
    const online = layoutGraph({ nodes: lab.nodes.filter((n) => n.node_id !== 'endpoint:102'), edges: lab.edges }).nodes;
    expect(placed.slice(0, -1).map((p) => [p.id, p.x, p.y])).toEqual(online.map((n) => [n.id, n.position.x, n.position.y]));
    expect(placed[placed.length - 1].id).toBe('endpoint:102');
    expect(overlaps(placed)).toEqual([]);
  });
});

describe('hosts with no place, and hosts behind NAT', () => {
  const lost = { placement: 'unplaced', placement_reason: 'outside' };
  const graph = {
    nodes: [...nodes, host('x', { ip: '172.20.20.9', ...lost }), host('y', { vlan: 20, ...lost }), host('off', { ip: '10.0.0.9', ...lost })],
    edges: [link('a', 'sw')],
    metadata: {},
  } as GraphResponse;
  const offline = new Set(['off']);

  const lone = graph.nodes.filter((n) => ['x', 'y', 'off'].includes(n.node_id));

  it.each(['tree', 'vlan'])('%s: drawn only when asked for, in a row under the rest, with no link', async (mode) => {
    const base = mode === 'tree' ? treeBase(graph, offline, new Map()) : await vlanBase(graph, new Map());
    const without = base.place(none, offline);
    const isLost = (p: Placed) => ['x', 'y', 'off', UNPLACED_LABEL].includes(p.id);
    expect(without.some(isLost)).toBe(false);
    for (const p of without) expect((p.hosts || []).some((h) => ['x', 'y', 'off'].includes(h.node_id))).toBe(false);

    const placed = base.place(none, offline, lone);
    expect(placed.filter((p) => !isLost(p))).toEqual(without); // nothing else moves
    const [label, ...row] = placed.filter(isLost);
    expect([label.type, label.title]).toEqual(['label', 'Not placed']);
    expect(row.map((p) => p.id)).toEqual(['x', 'y', 'off']);
    expect(new Set(row.map((p) => p.y)).size).toBe(1);
    expect(label.y).toBeGreaterThan(Math.max(...without.map((p) => p.y + p.height)));
    expect(label.y + label.height).toBeLessThan(row[0].y);
    expect(overlaps(placed)).toEqual([]);
    // not even the dashed guess for x, in the switch's /24
    expect(placedLinks(graph, placed, base.inferred).some((l) => ['x', 'y', 'off'].includes(l.source) || ['x', 'y', 'off'].includes(l.target))).toBe(false);
  });

  it('one host takes one node of room, and many wrap clear of the offline columns', () => {
    const one = treeBase(graph, none, new Map()).place(none, none, lone.slice(0, 1));
    const [label, only] = one.slice(-2);
    expect([only.x, only.y - label.y - label.height]).toEqual([label.x, 12]);
    const many = Array.from({ length: 40 }, (_, i) => host(`m${i}`, lost));
    const gone = [...Array(12)].map((_, i) => host(`g${i}`));
    const g = { ...graph, nodes: [...graph.nodes, ...many, ...gone] } as GraphResponse;
    const away = new Set(gone.map((h) => h.node_id));
    expect(overlaps(treeBase(g, away, new Map()).place(none, away, many))).toEqual([]);
  });

  it('a node with a host behind it is never folded into a bubble', () => {
    const many = Array.from({ length: 14 }, (_, i) => host(`h${i}`));
    const g = { nodes: [device('sw'), ...many, host('laptop')], edges: [...many.map((h) => link(h.node_id, 'sw')), link('laptop', 'h3', { type: 'nat' })], metadata: {} } as GraphResponse;
    const folded = crowdedSwitches(g).get('sw')!.map((h) => h.node_id);
    expect(folded).toHaveLength(13);
    expect(folded).not.toContain('h3');
  });
});

describe('bubbles', () => {
  const hosts = (sw: string, n: number) => Array.from({ length: n }, (_, i) => host(`${sw}-${i}`, { vlan: 10 * (1 + (i % 3)) }));
  const crowds: Crowded = new Map([['s1', hosts('s1', 15)], ['s2', hosts('s2', 30)], ['s4', hosts('s4', 13)]]);
  const all = [...crowds].flatMap(([, h]) => h);
  const graph = {
    nodes: [device('r', { role: 'router' }), device('s1'), device('s2'), device('s3'), device('s4'), host('x', { vlan: 10 }), ...all],
    edges: [
      ...['s1', 's2', 's3'].map((s) => link('r', s, { type: 'lldp' })),
      link('s1', 's4', { type: 'lldp' }),
      link('x', 's3'),
      ...[...crowds].flatMap(([s, h]) => h.map((n) => link(n.node_id, s, { confidence: 'fdb' }))),
    ],
    metadata: {},
  } as GraphResponse;

  it.each(['tree', 'vlan'])('%s: one per switch (and box), opened without overlaps', async (mode) => {
    const base = mode === 'tree' ? treeBase(graph, none, crowds) : await vlanBase(graph, crowds);
    const closed = base.place(none, none);
    const bubbles = closed.filter((p) => p.type === 'bubble');
    expect(bubbles).toHaveLength(mode === 'tree' ? 3 : 9);
    expect(bubbles.reduce((sum, b) => sum + b.hosts!.length, 0)).toBe(58);
    expect(overlaps(closed)).toEqual([]);
    expect(placedLinks(graph, closed, base.inferred).filter((e) => e.confidence === 'fdb')).toHaveLength(bubbles.length);
    for (const open of [['s2'], ['s1', 's4'], ['s1', 's2', 's4']]) {
      const placed = base.place(new Set(open), none);
      expect(overlaps(placed)).toEqual([]);
      const ids = placed.map((p) => p.id);
      for (const s of open) for (const h of crowds.get(s)!) expect(ids).toContain(h.node_id);
      const at = new Map(placed.map((p) => [p.id, p]));
      for (const p of placed.filter((n) => n.parent)) expect(inside(p, at.get(p.parent!)!)).toBe(true);
    }
  });
});

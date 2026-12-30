// What stands where on the canvas, for both views: the tree (layout.ts, dagre)
// and the VLAN view (a Core box of devices above one box per VLAN, ELK). The
// layout engine places a crowded switch's hosts as one bubble; opening a bubble
// only moves things aside (place), so it never runs the engine again.
import { GraphEdge, GraphNode, GraphResponse } from '../../../common';
import { vlanOf } from '../../lib/mapFilters';
import { isUnplaced } from '../../lib/placement';
import { TIERS } from '../../lib/riskRule';
import { isWireless } from '../../lib/wireless';
import {
  BOX_PAD, confirmedLinks, CORE_BOX, inferLinks, LayoutEdge, layoutGraph, layoutVlan, NODE_H, NODE_W, Rect, subnet24,
} from './layout';

export type MapMode = 'tree' | 'vlan';

/** Crowded switch (or access point) node_id -> the hosts its bubble stands for. */
export type Crowded = Map<string, GraphNode[]>;

/** A switch or access point with more hosts attached than this shows them as one bubble. */
export const MAX_HOSTS = 12;

export function crowdedSwitches(graph: GraphResponse): Crowded {
  const byId = new Map(graph.nodes.map((n) => [n.node_id, n]));
  const hosts: Crowded = new Map();
  // a node with a host behind it stands on its own, or that host's link would end nowhere
  const hiding = new Set(graph.edges.filter((e) => e.type === 'nat').map((e) => e.target));
  for (const e of graph.edges) {
    const host = byId.get(e.source);
    if (e.type !== 'endpoint_link' || host?.kind !== 'endpoint' || byId.get(e.target)?.kind !== 'device' || hiding.has(e.source)) continue;
    if (!hosts.has(e.target)) hosts.set(e.target, []);
    hosts.get(e.target)!.push(host);
  }
  return new Map([...hosts].filter(([, h]) => h.length > MAX_HOSTS));
}

/** "3 P1, 2 offline": what a bubble's hosts hold, the worst first. */
export function breakdown(hosts: GraphNode[], offline: Set<string>): string {
  const tiers = TIERS.map((t) => [hosts.filter((h) => h.node_tier === t).length, t] as const);
  const off = hosts.filter((h) => offline.has(h.node_id)).length;
  return [...tiers, [off, 'offline'] as const].filter(([n]) => n > 0).map(([n, what]) => `${n} ${what}`).join(', ');
}

export const UNPLACED_LABEL = 'label:unplaced';

export type VlanBox = { id: string; title: string; hosts: GraphNode[] };

export type Placed = Rect & {
  id: string;
  type: 'device' | 'bubble' | 'box' | 'label';
  /** the box it sits in (VLAN view) */
  parent?: string;
  /** the graph node of a 'device' */
  node?: GraphNode;
  /** the hosts a 'bubble' stands for, or a VLAN 'box' holds */
  hosts?: GraphNode[];
  /** a bubble's switch */
  switchId?: string;
  title?: string;
};

/** `unplaced`: the hosts to draw in the "Not placed" row, if any. */
type Place = (expanded: Set<string>, offline: Set<string>, unplaced?: GraphNode[]) => Placed[];

export type BaseLayout = { inferred: LayoutEdge[]; place: Place };

const mostCommon = (values: string[]): string | null => {
  const count = new Map<string, number>();
  for (const v of values) count.set(v, (count.get(v) || 0) + 1);
  return [...count].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], 'en', { numeric: true }))[0]?.[0] ?? null;
};

/**
 * One box per VLAN; a host without one goes to its SSID's box (Wi-Fi) or its
 * /24's, and with neither to "Unknown VLAN". VLANs first, by number.
 * The hosts the scan could not place are in none (unplacedRow).
 */
export function vlanBoxes(nodes: GraphNode[]): VlanBox[] {
  const boxes = new Map<string, VlanBox & { order: number }>();
  const add = (order: number, id: string, title: string, host: GraphNode) => {
    if (!boxes.has(id)) boxes.set(id, { id, title, hosts: [], order });
    boxes.get(id)!.hosts.push(host);
  };
  for (const n of nodes) {
    if (n.kind !== 'endpoint' || isUnplaced(n)) continue;
    const vlan = vlanOf(n);
    const subnet = subnet24(n.ip);
    if (vlan !== null) add(0, `box:vlan:${vlan}`, `VLAN ${vlan}`, n);
    else if (n.wifi) add(1, `box:wifi:${n.wifi.ssid || ''}`, `Wireless, ${n.wifi.ssid || 'unknown SSID'}`, n);
    else if (subnet) add(2, `box:subnet:${subnet}`, `Subnet ${subnet}.0/24`, n);
    else add(3, 'box:unknown', 'Unknown VLAN', n);
  }
  return [...boxes.values()]
    .sort((a, b) => a.order - b.order || a.id.localeCompare(b.id, 'en', { numeric: true }))
    .map(({ order, ...box }) => {
      const subnet = order === 0 && mostCommon(box.hosts.map((h) => subnet24(h.ip)).filter((s): s is string => !!s));
      return subnet ? { ...box, title: `${box.title}, ${subnet}.0/24` } : box;
    });
}

// a grid of nodes: opened bubbles, and the hosts in a VLAN box
const CELL = { dx: NODE_W + 32, dy: NODE_H + 44 };
const gridWidth = (cols: number) => cols * CELL.dx - (CELL.dx - NODE_W);
const gridHeight = (rows: number) => Math.max(rows, 1) * CELL.dy - (CELL.dy - NODE_H);
const rowsOf = (count: number, cols: number) => Math.ceil(count / cols);
const cellAt = (i: number, cols: number, x: number, y: number): Rect => ({
  x: x + (i % cols) * CELL.dx,
  y: y + Math.floor(i / cols) * CELL.dy,
  width: NODE_W,
  height: NODE_H,
});

/**
 * How far something with its top at `top` moves down once the `grown` areas
 * are taller by `extra`: past every one above it, so what did not overlap
 * before does not after.
 */
function pushDown(grown: Array<{ top: number; bottom: number; extra: number }>): (top: number) => number {
  const above: Array<{ bottom: number; push: number }> = [];
  const shift = (top: number) => above.reduce((most, g) => (g.bottom <= top ? Math.max(most, g.push) : most), 0);
  for (const g of [...grown].sort((a, b) => a.top - b.top)) above.push({ bottom: g.bottom, push: shift(g.top) + g.extra });
  return shift;
}

const bubbleId = (switchId: string, box = '') => `bubble:${switchId}${box && `:${box}`}`;
const deviceAt = (node: GraphNode, rect: Rect, parent?: string): Placed => ({ ...rect, id: node.node_id, type: 'device', node, parent });
/** Offline hosts last, otherwise in graph order. */
const offlineLast = (hosts: GraphNode[], offline: Set<string>) => [
  ...hosts.filter((h) => !offline.has(h.node_id)),
  ...hosts.filter((h) => offline.has(h.node_id)),
];

const OFFLINE_ROWS = 10;
const LABEL_H = 24;
const ROW_MIN = 4;

/**
 * The hosts with no place, in a row under what is `above`, with a small label.
 * It wraps at the map's width, or, where nothing stands beside it, at
 * ROW_MIN hosts when the map is narrower.
 */
function unplacedRow(hosts: GraphNode[], above: Rect[], offline: Set<string>, beside: boolean): Placed[] {
  if (!hosts.length) return [];
  const x = above.length ? Math.min(...above.map((p) => p.x)) : 0;
  const right = Math.max(x, ...above.map((p) => p.x + p.width));
  const top = above.length ? Math.max(...above.map((p) => p.y + p.height)) + CELL.dy - NODE_H : 0;
  const cols = Math.max(beside ? 1 : ROW_MIN, Math.floor((right - x + CELL.dx - NODE_W) / CELL.dx));
  return [
    { x, y: top, width: NODE_W, height: LABEL_H, id: UNPLACED_LABEL, type: 'label', title: 'Not placed' },
    ...offlineLast(hosts, offline).map((n, i) => deviceAt(n, cellAt(i, cols, x, top + LABEL_H + 12))),
  ];
}

/**
 * The tree, laid out without the offline hosts (they stand in columns to its
 * right) and with each crowded switch's hosts as one node.
 */
export function treeBase(graph: GraphResponse, offline: Set<string>, crowded: Crowded): BaseLayout {
  const folded = new Set([...crowded.values()].flat().map((h) => h.node_id));
  const kept = graph.nodes.filter((n) => !folded.has(n.node_id) && !offline.has(n.node_id) && !isUnplaced(n));
  const bubbles = [...crowded].map(([switchId]) => ({ id: bubbleId(switchId), switchId }));
  const laid = layoutGraph({
    nodes: [...kept, ...bubbles.map((b) => ({ node_id: b.id, kind: 'endpoint', role: 'host', ip: null, parent_id: b.switchId } as GraphNode))],
    edges: [...graph.edges, ...bubbles.map((b): GraphEdge => ({ source: b.id, target: b.switchId, type: 'endpoint_link' }))],
  });
  const at = new Map(laid.nodes.map((n) => [n.id, n.position]));

  const place: Place = (expanded, offlineNow, unplaced = []) => {
    const open = bubbles.filter((b) => expanded.has(b.switchId)).map((b) => {
      const hosts = offlineLast(crowded.get(b.switchId)!, offlineNow);
      const cols = Math.max(4, Math.ceil(Math.sqrt(hosts.length)));
      const { x, y } = at.get(b.id)!;
      return { ...b, hosts, cols, x, y, wider: gridWidth(cols) - NODE_W };
    });
    const down = pushDown(open.map((o) => ({ top: o.y, bottom: o.y + NODE_H, extra: gridHeight(rowsOf(o.hosts.length, o.cols)) - NODE_H })));
    // each open grid is centred where its bubble was: its two sides move apart
    const aside = (x: number) => open.reduce((sum, o) => sum + (Math.sign(x - o.x) * o.wider) / 2, 0);
    const rect = (id: string): Rect => {
      const { x, y } = at.get(id)!;
      return open.length ? { x: x + aside(x), y: y + down(y), width: NODE_W, height: NODE_H } : { x, y, width: NODE_W, height: NODE_H };
    };
    const out = kept.map((n) => deviceAt(n, rect(n.node_id)));
    for (const b of bubbles) {
      const o = open.find((v) => v.id === b.id);
      const r = rect(b.id);
      if (!o) out.push({ ...r, id: b.id, type: 'bubble', switchId: b.switchId, hosts: crowded.get(b.switchId) });
      else o.hosts.forEach((h, i) => out.push(deviceAt(h, cellAt(i, o.cols, r.x - o.wider / 2, r.y))));
    }
    const right = Math.max(0, ...out.map((p) => p.x + p.width)) + 2 * CELL.dx - NODE_W;
    const top = Math.min(...out.map((p) => p.y), Infinity);
    const gone = graph.nodes.filter((n) => offline.has(n.node_id) && !folded.has(n.node_id) && !isUnplaced(n));
    const row = unplacedRow(unplaced, out, offlineNow, gone.length > 0);
    gone.forEach((n, i) =>
      out.push(deviceAt(n, {
        x: right + Math.floor(i / OFFLINE_ROWS) * CELL.dx,
        y: (Number.isFinite(top) ? top : 0) + (i % OFFLINE_ROWS) * CELL.dy,
        width: NODE_W,
        height: NODE_H,
      }))
    );
    return [...out, ...row];
  };
  return { inferred: laid.edges.filter((e) => e.inferred), place };
}

/** The VLAN view: the devices in a Core box on top, the hosts in their VLANs' boxes. */
export async function vlanBase(graph: GraphResponse, crowded: Crowded): Promise<BaseLayout> {
  const devices = graph.nodes.filter((n) => n.kind === 'device');
  const isDevice = new Set(devices.map((d) => d.node_id));
  const switchOf = new Map([...crowded].flatMap(([sw, hosts]) => hosts.map((h) => [h.node_id, sw] as [string, string])));

  // a box's nodes in order: each host, or the one bubble of its crowded switch
  type Item = { host: GraphNode } | { bubble: string; hosts: GraphNode[] };
  const itemsOf = (box: VlanBox, expanded: Set<string>, offline: Set<string>): Item[] => {
    const items: Item[] = [];
    const folded = new Map<string, GraphNode[]>();
    for (const host of offlineLast(box.hosts, offline)) {
      const sw = switchOf.get(host.node_id);
      if (!sw || expanded.has(sw)) items.push({ host });
      else if (folded.has(sw)) folded.get(sw)!.push(host);
      else {
        folded.set(sw, [host]);
        items.push({ bubble: sw, hosts: folded.get(sw)! });
      }
    }
    return items;
  };
  const none = new Set<string>();
  const boxes = vlanBoxes(graph.nodes).map((box) => {
    const count = itemsOf(box, none, none).length;
    // wide enough for its title, and to stay a block once its bubbles open
    const cols = Math.max(2, Math.ceil(Math.sqrt(count * 1.3)), Math.min(6, Math.ceil(Math.sqrt(box.hosts.length))));
    return { ...box, cols, rows: rowsOf(count, cols) };
  });
  const at = await layoutVlan(
    devices.map((d) => d.node_id),
    graph.edges.filter((e) => e.source !== e.target && isDevice.has(e.source) && isDevice.has(e.target)),
    boxes.map((b) => ({
      id: b.id,
      width: gridWidth(b.cols) + 2 * BOX_PAD.side,
      height: BOX_PAD.top + gridHeight(b.rows) + BOX_PAD.bottom,
    }))
  );

  const place: Place = (expanded, offline, unplaced = []) => {
    const now = boxes.map((b) => {
      const items = itemsOf(b, expanded, offline);
      const rect = at.get(b.id)!;
      const extra = gridHeight(rowsOf(items.length, b.cols)) - gridHeight(b.rows);
      return { ...b, items, rect, extra };
    });
    const down = pushDown(now.map((b) => ({ top: b.rect.y, bottom: b.rect.y + b.rect.height, extra: b.extra })));
    const out: Placed[] = [];
    if (devices.length) {
      out.push({ ...at.get(CORE_BOX)!, id: CORE_BOX, type: 'box', title: 'Core' });
      for (const d of devices) out.push(deviceAt(d, at.get(d.node_id)!, CORE_BOX));
    }
    for (const b of now) {
      const box = { ...b.rect, y: b.rect.y + down(b.rect.y), height: b.rect.height + b.extra };
      out.push({ ...box, id: b.id, type: 'box', title: b.title, hosts: b.hosts });
      b.items.forEach((item, i) => {
        const cell = cellAt(i, b.cols, box.x + BOX_PAD.side, box.y + BOX_PAD.top);
        if ('host' in item) out.push(deviceAt(item.host, cell, b.id));
        else out.push({ ...cell, id: bubbleId(item.bubble, b.id), type: 'bubble', parent: b.id, switchId: item.bubble, hosts: item.hosts });
      });
    }
    return [...out, ...unplacedRow(unplaced, out.filter((p) => p.type === 'box'), offline, false)];
  };
  return { inferred: inferLinks(graph), place };
}

/** The links between what is placed; a bubble has one, drawn as its first host's. */
export function placedLinks(graph: GraphResponse, placed: Placed[], inferred: LayoutEdge[]): LayoutEdge[] {
  const ids = new Set(placed.filter((p) => p.type === 'device').map((p) => p.id));
  const hostLink = new Map(graph.edges.filter((e) => e.type === 'endpoint_link').map((e) => [e.source, e]));
  const bubbles = placed.filter((p) => p.type === 'bubble').map((p): LayoutEdge => {
    const first = hostLink.get(p.hosts![0].node_id);
    return {
      id: `link:${p.id}`,
      source: p.id,
      target: p.switchId!,
      label: undefined,
      type: 'endpoint_link',
      confidence: first && isWireless(first) ? 'wifi' : first?.confidence,
      inferred: false,
    };
  });
  return [
    ...confirmedLinks(graph.edges, ids),
    ...inferred.filter((e) => ids.has(e.source) && ids.has(e.target)),
    ...bubbles,
  ];
}

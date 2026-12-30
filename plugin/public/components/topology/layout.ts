// Where every node goes on the map: a top-down layered layout from dagre, and
// for the VLAN view a band of devices above the VLAN boxes, from ELK.
import * as dagre from "@dagrejs/dagre";
import { GraphNode, GraphEdge, GraphResponse } from "../../../common";
import { elkLayout, ElkNode } from "./elk";

// React Flow does NOT auto-layout — it renders whatever x/y you hand it. So we
// run dagre over the graph to compute a top-down hierarchy before rendering.
//
// CORE PRINCIPLE: ROOT SELECTION is separate from DEPTH ASSIGNMENT.
//   - ROLE only picks the root (the viewing origin) and the node icon. It is
//     NEVER used to decide a node's depth/tier.
//   - DEPTH is the hop distance from the root over the ACTUAL edges, so the
//     diagram reflects real cabling instead of an assumed firewall→L3→L2→host
//     textbook order. A firewall wired below an L2 switch will be drawn below it.
export const NODE_W = 184;
export const NODE_H = 84;
const MAX_ANCHOR_LINKS = 400;

type Adjacency = Map<string, Set<string>>;

export type LayoutNode = {
  id: string;
  type: "device";
  position: { x: number; y: number };
  tier: number;
  data: GraphNode;
};

export type LayoutEdge = {
  id: string;
  source: string;
  target: string;
  label: string | undefined;
  /** remote_port of the recorded target (lldp links); label is local_port */
  remotePort?: string;
  type: GraphEdge["type"] | "inferred";
  confidence?: string;
  inferred: boolean;
};

export type LayoutResult = { nodes: LayoutNode[]; edges: LayoutEdge[] };

/**
 * UNDIRECTED adjacency from graph.edges. A physical link is bidirectional; the
 * source/target direction in the JSON only records who-discovered-whom, so we
 * ignore it here. Dangling edges (endpoint missing from nodes) are skipped.
 */
function buildAdjacency(nodes: GraphNode[], edges: GraphEdge[] | undefined): Adjacency {
  const ids = new Set(nodes.map((n) => n.node_id));
  const adj: Adjacency = new Map();
  for (const n of nodes) adj.set(n.node_id, new Set());
  for (const e of edges || []) {
    if (!ids.has(e.source) || !ids.has(e.target)) continue;
    adj.get(e.source)!.add(e.target);
    adj.get(e.target)!.add(e.source);
  }
  return adj;
}

/**
 * ROOT SELECTION — picks ONLY the viewing origin. Role is used here (and for
 * icons) but never for depth. Generic / blackbox-safe: no hardcoded names.
 * Priority: firewall → router → l3-switch → an unparented device → highest-degree
 * device → any node.
 */
export function pickRoot(nodes: GraphNode[], adj: Adjacency): string | null {
  if (!nodes.length) return null;

  const byRole = (role: string) =>
    nodes.find((n) => (n.role || "").toLowerCase() === role);
  const byRoleHit = byRole("firewall") || byRole("router") || byRole("l3-switch");
  if (byRoleHit) return byRoleHit.node_id;

  const unparentedDevice = nodes.find(
    (n) => n.parent_id == null && n.kind === "device"
  );
  if (unparentedDevice) return unparentedDevice.node_id;

  const pool = nodes.filter((n) => n.kind === "device");
  const candidates = pool.length ? pool : nodes;
  const degree = (n: GraphNode) => adj.get(n.node_id)?.size || 0;
  return candidates.reduce((a, b) => (degree(b) > degree(a) ? b : a)).node_id;
}

/**
 * DEPTH ASSIGNMENT — BFS over the UNDIRECTED graph from the root. Each reached
 * node's depth = hop count from the root. First-seen (shortest hop) wins, so
 * redundant links don't inflate depth; the `depth.has` check also guards against
 * cycles. Role plays no part here. Returns Map<node_id, depth>; nodes not in the
 * map were never reached (handled later as disconnected).
 */
export function bfsDepths(rootId: string | null, adj: Adjacency): Map<string, number> {
  const depth = new Map<string, number>();
  if (rootId == null) return depth;
  depth.set(rootId, 0);
  const queue = [rootId];
  for (let head = 0; head < queue.length; head++) {
    const cur = queue[head];
    const d = depth.get(cur)!;
    for (const nb of adj.get(cur) || []) {
      if (depth.has(nb)) continue; // shortest-hop wins; also breaks cycles
      depth.set(nb, d + 1);
      queue.push(nb);
    }
  }
  return depth;
}

/**
 * EDGE ORIENTATION — a dagre ranking edge points from the SHALLOWER endpoint to
 * the DEEPER one, so layout flows root → leaves regardless of how the link was
 * recorded. Returns null when:
 *   - either endpoint has no depth (disconnected; handled separately), or
 *   - the endpoints are at EQUAL depth (e.g. two core switches): the link is
 *     still drawn, but it must NOT rank one peer under the other — leaving it out
 *     of the ranking set keeps them side-by-side on the same rank.
 */
export function orientEdge(
  source: string,
  target: string,
  depth: Map<string, number>
): { from: string; to: string } | null {
  const ds = depth.get(source);
  const dt = depth.get(target);
  if (ds == null || dt == null) return null;
  if (ds === dt) return null; // same rank: render, but don't use for ranking
  return ds < dt ? { from: source, to: target } : { from: target, to: source };
}

// /24 of an IPv4 address, e.g. "172.20.40.1" -> "172.20.40". Used to infer which
// switch an unparented host probably hangs off when there's no confirmed link.
export function subnet24(ip: unknown): string | null {
  if (typeof ip !== "string") return null;
  const parts = ip.split(".");
  return parts.length === 4 ? parts.slice(0, 3).join(".") : null;
}

type Ranking = {
  root: string | null;
  tier: Map<string, number>;
  inferredEdges: { from: string; to: string }[]; // device -> host — dashed/tentative
  bottomLane: string[]; // node_ids with no link and no subnet match
  maxTier: number;
};

/** The rank of every node, and the inferred links that place unlinked ones. */
function rankNodes(nodes: GraphNode[], rawEdges: GraphEdge[]): Ranking {
  const adj = buildAdjacency(nodes, rawEdges);
  const root = pickRoot(nodes, adj);
  const depth = bfsDepths(root, adj);

  // tier = the rank each node lands on. Starts as BFS depth, then we place the
  // disconnected nodes: by subnet inference if possible, else a bottom lane.
  const tier = new Map(depth);
  const placedDevices = nodes.filter(
    (n) => n.kind === "device" && depth.has(n.node_id)
  );
  const inferredEdges: { from: string; to: string }[] = []; // device -> host — dashed/tentative
  const bottomLane: string[] = []; // node_ids with no link and no subnet match

  for (const n of nodes) {
    if (tier.has(n.node_id)) continue; // reached by BFS
    const sub = subnet24(n.ip);
    const host = sub
      ? placedDevices.find((d) => subnet24(d.ip) === sub)
      : null;
    if (host) {
      // Inherits depth = device.depth + 1 via the same orientation rule.
      tier.set(n.node_id, tier.get(host.node_id)! + 1);
      inferredEdges.push({ from: host.node_id, to: n.node_id });
    } else {
      bottomLane.push(n.node_id);
    }
  }

  // Disconnected-with-no-inference nodes sink to a dedicated bottom rank so they
  // never float to the top.
  let maxTier = 0;
  for (const v of tier.values()) maxTier = Math.max(maxTier, v);
  return { root, tier, inferredEdges, bottomLane, maxTier };
}

/** The node the tree hangs from. */
export function mapRoot(graph: Pick<GraphResponse, "nodes" | "edges">): string | null {
  return pickRoot(graph.nodes, buildAdjacency(graph.nodes, graph.edges));
}

/** A host the scan could not place: it goes in a box of its own, with no link. */
export const isUnplaced = (n: GraphNode): boolean => n.kind === "endpoint" && n.placement === "unplaced";

/** Links drawn dashed as "inferred": an unlinked host under the device of its /24. */
export function inferLinks(graph: Pick<GraphResponse, "nodes" | "edges">): LayoutEdge[] {
  return inferredLinks(rankNodes(graph.nodes.filter((n) => !isUnplaced(n)), graph.edges).inferredEdges);
}

const inferredLinks = (edges: Ranking["inferredEdges"]): LayoutEdge[] =>
  edges.map((ie, i) => ({
    id: `inf${i}`,
    source: ie.from,
    target: ie.to,
    label: undefined,
    type: "inferred",
    inferred: true,
  }));

/** Every recorded link whose two ends are in `ids`, as the map draws it. */
export function confirmedLinks(rawEdges: GraphEdge[], ids: Set<string>): LayoutEdge[] {
  return rawEdges
    .filter((e) => ids.has(e.source) && ids.has(e.target))
    .map((e, i) => ({
      id: `e${i}`,
      source: e.source,
      target: e.target,
      label: e.local_port || undefined,
      remotePort: e.remote_port || undefined,
      type: e.type,
      confidence: e.confidence,
      inferred: false,
    }));
}

/**
 * Pure layout-prep. Input: the raw graph.json ({ nodes, edges }). Output:
 *   {
 *     nodes: [{ id, type, position:{x,y}, tier, data }],
 *     edges: [{ id, source, target, label, type, inferred }],
 *   }
 * No side effects; the input objects are passed through untouched on `data`.
 * `parent_id` is intentionally NOT used for layout — it's discovery provenance,
 * not display hierarchy (it stays on `data` for the detail panel).
 */
export function layoutGraph(
  graph: Pick<GraphResponse, "nodes" | "edges"> | null | undefined
): LayoutResult {
  const nodes = (graph && graph.nodes) || [];
  const rawEdges = (graph && graph.edges) || [];
  if (!nodes.length) return { nodes: [], edges: [] };

  const { root, tier, inferredEdges, bottomLane, maxTier } = rankNodes(nodes, rawEdges);
  const bottomRank = maxTier + 1;
  for (const id of bottomLane) tier.set(id, bottomRank);

  // Build the oriented DAG edge set fed to dagre (these only drive ranking; the
  // rendered edge set is built separately below).
  const ranking: [string, string][] = [];
  for (const e of rawEdges) {
    const o = orientEdge(e.source, e.target, tier);
    if (o) ranking.push([o.from, o.to]);
  }
  for (const ie of inferredEdges) ranking.push([ie.from, ie.to]);
  // Anchor each bottom-lane node beneath the deepest placed rank so dagre ranks
  // them strictly last. Layout-only edges — not rendered.
  if (bottomLane.length) {
    const onBottom = new Set(bottomLane);
    const anchors = nodes
      .filter((n) => tier.get(n.node_id) === maxTier && !onBottom.has(n.node_id))
      .map((n) => n.node_id);
    // each of these links costs dagre time: hosts times leaves is seconds on a
    // big network, and a few anchors rank a host last just as well
    const most = Math.max(1, Math.floor(MAX_ANCHOR_LINKS / bottomLane.length));
    const sources = anchors.length ? anchors.slice(0, most) : root != null ? [root] : [];
    for (const id of bottomLane) for (const a of sources) ranking.push([a, id]);
  }

  // Run dagre, then map its node centres back to React Flow top-left corners.
  const g = new dagre.graphlib.Graph();
  g.setGraph({ rankdir: "TB", nodesep: 64, ranksep: 96, marginx: 48, marginy: 48 });
  g.setDefaultEdgeLabel(() => ({}));
  for (const n of nodes) g.setNode(n.node_id, { width: NODE_W, height: NODE_H });
  for (const [from, to] of ranking) g.setEdge(from, to);
  dagre.layout(g);

  const outNodes: LayoutNode[] = nodes.map((n) => {
    const { x, y } = g.node(n.node_id);
    return {
      id: n.node_id,
      type: "device",
      position: { x: x - NODE_W / 2, y: y - NODE_H / 2 },
      tier: tier.get(n.node_id) ?? bottomRank,
      data: n,
    };
  });

  // Rendered edges: every confirmed link (inferred:false) plus the dashed
  // inferred links so the UI can style them as tentative.
  const ids = new Set(nodes.map((n) => n.node_id));
  return { nodes: outNodes, edges: [...confirmedLinks(rawEdges, ids), ...inferredLinks(inferredEdges)] };
}

export type Rect = { x: number; y: number; width: number; height: number };
export type Size = { id: string; width: number; height: number };

/** Room inside a VLAN view box: its title on top, a margin around its nodes. */
export const BOX_PAD = { top: 52, side: 28, bottom: 28 };
export const CORE_BOX = "box:core";
const BOX_GAP = 56;

/**
 * The VLAN view. Input: the network devices with the links between them, and the
 * size of each VLAN box. Output (absolute): the Core box on top with every device
 * placed in it, and the boxes packed in rows below, in the order given.
 * The same input always gives the same output (ELK's own seed is fixed).
 */
export async function layoutVlan(
  devices: string[],
  links: Array<{ source: string; target: string }>,
  boxes: Size[]
): Promise<Map<string, Rect>> {
  const padding = `[top=${BOX_PAD.top},left=${BOX_PAD.side},bottom=${BOX_PAD.bottom},right=${BOX_PAD.side}]`;
  const core: ElkNode = {
    id: CORE_BOX,
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "DOWN",
      "elk.padding": padding,
      "elk.spacing.nodeNode": "40",
      "elk.layered.spacing.nodeNodeBetweenLayers": "72",
      // wrap a wide row of access switches instead of one very long band
      "elk.layered.layering.strategy": "COFFMAN_GRAHAM",
      "elk.layered.layering.coffmanGraham.layerBound": String(Math.max(6, Math.ceil(Math.sqrt(devices.length) * 1.6))),
      // the map draws its own links, so ELK need not leave room to route them
      "elk.layered.nodePlacement.strategy": "SIMPLE",
      "elk.spacing.edgeNode": "0",
      "elk.spacing.edgeEdge": "0",
    },
    children: devices.map((id) => ({ id, width: NODE_W, height: NODE_H })),
    edges: links.map((l, i) => ({ id: `l${i}`, sources: [l.source], targets: [l.target] })),
  };
  const area: ElkNode = {
    id: "boxes",
    layoutOptions: {
      "elk.algorithm": "rectpacking",
      "elk.aspectRatio": "2",
      "elk.spacing.nodeNode": String(BOX_GAP),
      "elk.padding": "[top=0,left=0,bottom=0,right=0]",
    },
    children: boxes.map(({ id, width, height }) => ({ id, width, height })),
  };
  const both = devices.length > 0 && boxes.length > 0;
  const result = await elkLayout({
    id: "map",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "DOWN",
      "elk.layered.spacing.nodeNodeBetweenLayers": "96",
    },
    children: [...(devices.length ? [core] : []), ...(boxes.length ? [area] : [])],
    edges: both ? [{ id: "down", sources: [CORE_BOX], targets: ["boxes"] }] : [],
  });

  const out = new Map<string, Rect>();
  for (const top of result.children || []) {
    const rect = { x: top.x || 0, y: top.y || 0, width: top.width || 0, height: top.height || 0 };
    if (top.id === CORE_BOX) out.set(CORE_BOX, rect);
    for (const n of top.children || []) {
      out.set(n.id, { x: rect.x + (n.x || 0), y: rect.y + (n.y || 0), width: n.width || 0, height: n.height || 0 });
    }
  }
  return out;
}

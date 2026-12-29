// The map's filters: what each one offers, reading and writing them in the URL
// (?vlan=20,30&os=windows), and which nodes they leave on the map. They only
// change what is shown. No theme imports: unit tested.
import { GraphNode, GraphResponse, LivenessResponse } from '../../common';
import { isOfflineHost } from '../components/topology/inactive';
import { isWireless } from './wireless';

export type FilterId = 'vlan' | 'device' | 'conn' | 'role' | 'os' | 'status' | 'tier' | 'agent' | 'state' | 'finding';
/** The chosen values per filter; a filter left out shows everything (status: its default). */
export type MapFilters = Partial<Record<FilterId, string[]>>;

export interface FilterOption {
  value: string;
  label: string;
  count: number;
}
export interface FilterGroup {
  id: FilterId;
  title: string;
  options: FilterOption[];
  /** listed in the panel only once chosen (the Overview's links set these) */
  onlyWhenSet?: boolean;
}

const VLAN_NONE = 'none';
/** What Status shows until the user changes it: offline hosts stay off the map. */
export const DEFAULT_STATUS = ['up', 'discovered'];

type Context = { liveness: LivenessResponse | null | undefined; wireless: Set<string> };

export const roleOf = (n: GraphNode): string => {
  if (n.kind === 'endpoint') return 'host';
  const role = (n.role || '').toLowerCase();
  if (role === 'firewall') return 'router';
  return ['l2-switch', 'l3-switch', 'router', 'access-point'].includes(role) ? role : 'other';
};

/** A host's VLAN: where its switch learned it, or what its access point reports. */
export function vlanOf(n: GraphNode): number | null {
  return n.kind === 'endpoint' ? n.vlan ?? n.wifi?.vlan ?? null : null;
}

/** up, offline or discovered (seen, not confirmed up); an offline host by the shared rule. */
export function statusOf(n: GraphNode, liveness: LivenessResponse | null | undefined): 'up' | 'offline' | 'discovered' {
  if (isOfflineHost(n, liveness)) return 'offline';
  const live = liveness?.enabled ? liveness.nodes[n.node_id]?.state : undefined;
  if (live === 'inactive') return 'offline';
  if (live === 'active') return 'up';
  const status = (n.status || '').toLowerCase();
  if (['disconnected', 'unreachable', 'down'].includes(status)) return 'offline';
  return status === 'discovered' ? 'discovered' : 'up';
}

/** An endpoint's status as the Overview counts it: "stale" for an old agent on a reused IP. */
export const endpointState = (n: GraphNode): string => (n.stale ? 'stale' : (n.status || 'unknown').toLowerCase());

const FINDINGS = ['high', 'medium', 'low', 'advisory'] as const;

// Each filter's values for one node; none when the filter is not about it.
const VALUES: Record<FilterId, (n: GraphNode, c: Context) => string[]> = {
  vlan: (n) => (n.kind === 'endpoint' ? [String(vlanOf(n) ?? VLAN_NONE)] : []),
  device: (n) => [n.kind === 'device' ? 'network' : 'pc'],
  conn: (n, c) => (n.kind === 'endpoint' ? [c.wireless.has(n.node_id) ? 'wireless' : 'wired'] : []),
  role: (n) => [roleOf(n)],
  os: (n) => [n.os?.family || (n.kind === 'device' ? 'network' : 'unknown')],
  status: (n, c) => [statusOf(n, c.liveness)],
  tier: (n) => (n.node_tier ? [n.node_tier.toLowerCase()] : n.ovss_status === 'Unassessed' ? ['unassessed'] : []),
  agent: (n) => (n.kind === 'endpoint' ? [n.agent_id === null || n.agent_id === undefined ? 'unmanaged' : 'managed'] : []),
  state: (n) => (n.kind === 'endpoint' ? [endpointState(n)] : []),
  finding: (n) => (n.kind === 'device' ? FINDINGS.filter((k) => (n.config_summary?.findings[k] || 0) > 0) : []),
};

type Fixed = { title: string; labels: Record<string, string>; onlyWhenSet?: boolean };
// In panel order. A value found in the graph but not listed here (a VLAN, an
// agent state) is labelled by `label`.
const GROUPS: Array<Fixed & { id: FilterId; label?: (value: string) => string }> = [
  { id: 'vlan', title: 'VLAN', labels: {}, label: (v) => (v === VLAN_NONE ? 'Unknown VLAN' : `VLAN ${v}`) },
  { id: 'device', title: 'Device', labels: { pc: 'PCs', network: 'Network devices' } },
  { id: 'conn', title: 'Connection', labels: { wired: 'Wired', wireless: 'Wireless' } },
  {
    id: 'role',
    title: 'Role',
    labels: { 'l2-switch': 'L2 switch', 'l3-switch': 'L3 switch', router: 'Router / firewall', 'access-point': 'Access point', host: 'Host' },
    label: () => 'Other',
  },
  { id: 'os', title: 'OS family', labels: { windows: 'Windows', linux: 'Linux', macos: 'macOS', network: 'Network', other: 'Other', unknown: 'Unknown' } },
  { id: 'status', title: 'Status', labels: { up: 'Up', offline: 'Offline', discovered: 'Discovered' } },
  { id: 'tier', title: 'Risk tier', labels: { p0: 'P0', p1: 'P1', p2: 'P2', p3: 'P3', unassessed: 'Unassessed' }, onlyWhenSet: true },
  { id: 'agent', title: 'Wazuh agent', labels: { managed: 'Managed', unmanaged: 'Unmanaged' }, onlyWhenSet: true },
  { id: 'state', title: 'Endpoint status', labels: {}, label: (v) => v.replace(/_/g, ' '), onlyWhenSet: true },
  { id: 'finding', title: 'Configuration finding', labels: { high: 'High', medium: 'Medium', low: 'Low', advisory: 'Advisory' }, onlyWhenSet: true },
];

/** The Wi-Fi clients: by their own record, or by their link. */
export function wirelessHosts(graph: GraphResponse): Set<string> {
  return new Set([
    ...graph.nodes.filter((n) => n.kind === 'endpoint' && n.wifi).map((n) => n.node_id),
    ...graph.edges.filter(isWireless).map((e) => e.source),
  ]);
}

/** Every filter with its values in this graph and how many nodes have each. */
export function filterGroups(graph: GraphResponse, liveness: LivenessResponse | null | undefined): FilterGroup[] {
  const context = { liveness, wireless: wirelessHosts(graph) };
  return GROUPS.map(({ id, title, labels, label, onlyWhenSet }) => {
    const count = new Map(Object.keys(labels).map((v) => [v, 0]));
    const extra = new Map<string, number>();
    for (const n of graph.nodes)
      for (const v of VALUES[id](n, context)) {
        const into = count.has(v) ? count : extra;
        into.set(v, (into.get(v) || 0) + 1);
      }
    const found = [...extra].sort(
      ([a], [b]) => Number(a === VLAN_NONE) - Number(b === VLAN_NONE) || a.localeCompare(b, 'en', { numeric: true })
    );
    const options = [...count, ...found].map(([value, n]) => ({ value, label: labels[value] ?? label?.(value) ?? value, count: n }));
    return { id, title, options, onlyWhenSet };
  });
}

const same = (a: string[], b: string[]) => a.length === b.length && a.every((v) => b.includes(v));

/** One filter's chosen values set; none, or Status back at its default, leaves it out. */
export function withFilter(filters: MapFilters, id: FilterId, values: string[]): MapFilters {
  const { [id]: _, ...rest } = filters;
  return values.length === 0 || (id === 'status' && same(values, DEFAULT_STATUS)) ? rest : { ...rest, [id]: values };
}

export function toggled(filters: MapFilters, id: FilterId, value: string): MapFilters {
  const now = filters[id] ?? (id === 'status' ? DEFAULT_STATUS : []);
  return withFilter(filters, id, now.includes(value) ? now.filter((v) => v !== value) : [...now, value]);
}

// A link from before the filters named the VLAN of a route's entry ports "vlan".
const isEntryVlan = (id: FilterId, params: URLSearchParams) => id === 'vlan' && params.has('entry') && !params.has('entryVlan');

/** The filters in a URL query; values this graph does not have are ignored. */
export function readFilters(search: string, groups: FilterGroup[]): MapFilters {
  const params = new URLSearchParams(search);
  let out: MapFilters = {};
  for (const { id, options } of groups) {
    if (isEntryVlan(id, params)) continue;
    const asked = (params.get(id) || '').toLowerCase().split(',');
    out = withFilter(out, id, options.map((o) => o.value).filter((v) => asked.includes(v)));
  }
  return out;
}

/** `search` with the filters replaced; everything else in it (a route) is kept. */
export function writeFilters(search: string, filters: MapFilters): string {
  const params = new URLSearchParams(search);
  if (isEntryVlan('vlan', params)) params.set('entryVlan', params.get('vlan') || '');
  for (const { id } of GROUPS) {
    params.delete(id);
    if (filters[id]?.length) params.set(id, filters[id]!.join(','));
  }
  const text = params.toString().replace(/%2C/g, ',');
  return text && `?${text}`;
}

/** The map, showing the nodes the filters choose, offline hosts included. */
export function mapUrl(filters: MapFilters): string {
  return `/topology${writeFilters('', { ...filters, status: filters.status ?? ['up', 'offline', 'discovered'] })}`;
}

/** Every node's next node on its way to the rest of the network (none for a root). */
export function uplinks(graph: GraphResponse, root: string | null, links: Array<{ source: string; target: string }>): Map<string, string> {
  const next = new Map<string, string[]>();
  const join = (a: string, b: string) => next.get(a)?.push(b) ?? next.set(a, [b]);
  for (const { source, target } of links) {
    join(source, target);
    join(target, source);
  }
  const up = new Map<string, string>();
  const seen = new Set<string>();
  const devices = graph.nodes.filter((n) => n.kind === 'device').map((n) => n.node_id);
  for (const start of root ? [root, ...devices] : devices) {
    if (seen.has(start)) continue;
    seen.add(start);
    const queue = [start];
    for (let i = 0; i < queue.length; i++)
      for (const n of next.get(queue[i]) || [])
        if (!seen.has(n)) {
          seen.add(n);
          up.set(n, queue[i]);
          queue.push(n);
        }
  }
  return up;
}

/** Why a node is on the map: it matches; it links a match to the rest (faded);
 *  or only a highlighted route keeps it ("hidden by filter"). */
export type Shown = 'match' | 'context' | 'route';

/**
 * The nodes left on the map. A node matches when every set filter has one of
 * its values. The devices between a match and the rest of the network stay,
 * so nothing floats alone, and so does every node of a highlighted route.
 */
export function shownNodes(
  graph: GraphResponse,
  filters: MapFilters,
  liveness: LivenessResponse | null | undefined,
  up: Map<string, string>,
  route: Set<string>,
  revealed: Set<string>
): Map<string, Shown> {
  const context = { liveness, wireless: wirelessHosts(graph) };
  const set = GROUPS.map((g) => g.id).filter((id) => filters[id]);
  const matches = (n: GraphNode) =>
    revealed.has(n.node_id) ||
    ((filters.status || !isOfflineHost(n, liveness)) &&
      set.every((id) => VALUES[id](n, context).some((v) => filters[id]!.includes(v))));
  const out = new Map<string, Shown>();
  for (const n of graph.nodes) if (matches(n)) out.set(n.node_id, 'match');
  for (const id of route) if (!out.has(id)) out.set(id, 'route');
  // only a filter that leaves devices out needs them brought back
  if (set.length || revealed.size)
    for (const [id, why] of [...out])
      if (why === 'match')
        for (let at = up.get(id); at && (!out.has(at) || out.get(at) === 'route'); at = up.get(at))
          if (!out.has(at)) out.set(at, 'context');
  return out;
}

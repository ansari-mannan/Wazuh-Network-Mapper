// The map's filters: what each one offers, reading and writing them in the URL
// (?vlan=20,30&os=windows), and which nodes they leave on the map. They only
// change what is shown. No theme imports: unit tested.
import { GraphNode, GraphResponse, LivenessResponse } from '../../common';
import { isOfflineHost } from '../components/topology/inactive';
import { isUnplaced } from './placement';
import { wifiSkipped } from './graphWarnings';
import { isWireless } from './wireless';

export type FilterId = 'vlan' | 'device' | 'conn' | 'role' | 'os' | 'status' | 'placement' | 'tier' | 'agent' | 'state' | 'finding';
/** The chosen values per filter; a filter left out shows everything, except
 *  Status, whose default leaves offline hosts out (every status: no filter), and
 *  Placement, which adds the hosts with no place on the map instead of choosing. */
export type MapFilters = Partial<Record<FilterId, string[]>>;

export interface FilterOption {
  value: string;
  label: string;
  count: number;
  /** in place of the count: why it can match nothing */
  note?: string;
}
export interface FilterGroup {
  id: FilterId;
  title: string;
  options: FilterOption[];
  /** listed in the panel only once chosen (the Overview's links set these) */
  onlyWhenSet?: boolean;
}

const VLAN_NONE = 'none';
export const UNPLACED = 'unplaced';
/** What Status shows until the user changes it: offline hosts stay off the map. */
export const DEFAULT_STATUS = ['up', 'discovered'];
export const ANY_STATUS = ['up', 'offline', 'discovered'];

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

// Filters about hosts: the network devices stay whatever they say.
const HOST_ONLY = new Set<FilterId>(['vlan', 'conn', 'os', 'status', 'placement', 'agent', 'state']);

const VALUES: Record<FilterId, (n: GraphNode, c: Context) => string[]> = {
  vlan: (n) => [String(vlanOf(n) ?? VLAN_NONE)],
  device: (n) => [n.kind === 'device' ? 'network' : 'pc'],
  conn: (n, c) => [c.wireless.has(n.node_id) ? 'wireless' : 'wired'],
  role: (n) => [roleOf(n)],
  // a host running a network vendor's system (an nmap guess) is an "Other" host
  os: (n) => [n.os?.family === 'network' ? 'other' : n.os?.family || 'unknown'],
  status: (n, c) => [statusOf(n, c.liveness)],
  placement: (n) => (isUnplaced(n) ? [UNPLACED] : []),
  tier: (n) => (n.node_tier ? [n.node_tier.toLowerCase()] : n.ovss_status === 'Unassessed' ? ['unassessed'] : []),
  agent: (n) => [n.kind === 'endpoint' && n.agent_id ? 'managed' : 'unmanaged'],
  state: (n) => [endpointState(n)],
  finding: (n) => (n.kind === 'device' ? FINDINGS.filter((k) => (n.config_summary?.findings[k] || 0) > 0) : []),
};

/** A node's values for one filter; none when the filter is not about it. */
const valuesOf = (id: FilterId, n: GraphNode, c: Context): string[] =>
  HOST_ONLY.has(id) && n.kind !== 'endpoint' ? [] : VALUES[id](n, c);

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
  { id: 'os', title: 'OS family', labels: { windows: 'Windows', linux: 'Linux', macos: 'macOS', other: 'Other', unknown: 'Unknown' } },
  { id: 'status', title: 'Status', labels: { up: 'Up', offline: 'Offline', discovered: 'Discovered' } },
  { id: 'placement', title: 'Placement', labels: { [UNPLACED]: 'Not placed' } },
  { id: 'tier', title: 'Risk tier', labels: { p0: 'P0', p1: 'P1', p2: 'P2', p3: 'P3', unassessed: 'No CVE data' }, onlyWhenSet: true },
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

/** Every filter with its values in this graph and how many nodes (hosts, for a
 *  filter about hosts) have each. */
export function filterGroups(graph: GraphResponse, liveness: LivenessResponse | null | undefined): FilterGroup[] {
  const context = { liveness, wireless: wirelessHosts(graph) };
  return GROUPS.map(({ id, title, labels, label, onlyWhenSet }) => {
    const count = new Map(Object.keys(labels).map((v) => [v, 0]));
    const extra = new Map<string, number>();
    for (const n of graph.nodes)
      for (const v of valuesOf(id, n, context)) {
        const into = count.has(v) ? count : extra;
        into.set(v, (into.get(v) || 0) + 1);
      }
    const found = [...extra].sort(
      ([a], [b]) => Number(a === VLAN_NONE) - Number(b === VLAN_NONE) || a.localeCompare(b, 'en', { numeric: true })
    );
    const options: FilterOption[] = [...count, ...found].map(([value, n]) => ({ value, label: labels[value] ?? label?.(value) ?? value, count: n }));
    if (id === 'conn' && wifiSkipped(graph.metadata?.warnings)) options.find((o) => o.value === 'wireless')!.note = 'skipped in this scan';
    return { id, title, options, onlyWhenSet };
  });
}

const same = (a: string[], b: string[]) => a.length === b.length && a.every((v) => b.includes(v));

/** One filter's chosen values set; none is no filter, and Status at its default is left out. */
export function withFilter(filters: MapFilters, id: FilterId, values: string[]): MapFilters {
  const { [id]: _, ...rest } = filters;
  if (id === 'status' && values.length === 0) return { ...rest, status: ANY_STATUS };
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
    const known = options.map((o) => o.value).filter((v) => asked.includes(v));
    if (known.length) out = withFilter(out, id, known);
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

/** The map, showing the nodes the filters choose, offline and unplaced hosts included. */
export function mapUrl(filters: MapFilters): string {
  return `/topology${writeFilters('', { ...filters, status: filters.status ?? ANY_STATUS, placement: [UNPLACED] })}`;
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

/**
 * Whether the filters (but `except`) leave a node on the map. A host needs one
 * of its values in every set filter. The network devices are the map's
 * skeleton: only a Role naming device roles, a risk tier or a configuration
 * finding (the Overview's links) hides one.
 */
function passes(n: GraphNode, filters: MapFilters, c: Context, except?: FilterId): boolean {
  const chosen = (id: FilterId) => (id === except ? undefined : filters[id]);
  const has = (id: FilterId) => {
    const values = chosen(id);
    return !values || valuesOf(id, n, c).some((v) => values.includes(v));
  };
  if (n.kind === 'device') {
    const onlyHosts = chosen('role')?.every((role) => role === 'host');
    return (onlyHosts || has('role')) && has('tier') && has('finding');
  }
  return (
    (chosen('status') || except === 'status' || !isOfflineHost(n, c.liveness)) &&
    (chosen('placement') || except === 'placement' || !isUnplaced(n)) &&
    GROUPS.every((g) => g.id === 'placement' || has(g.id))
  );
}

/** Per filter and value, how many of its nodes the other filters leave on the map. */
export function shownCounts(
  graph: GraphResponse,
  filters: MapFilters,
  liveness: LivenessResponse | null | undefined
): Record<FilterId, Record<string, number>> {
  const context = { liveness, wireless: wirelessHosts(graph) };
  const out = {} as Record<FilterId, Record<string, number>>;
  for (const { id } of GROUPS) {
    out[id] = {};
    for (const n of graph.nodes)
      if (passes(n, filters, context, id)) for (const v of valuesOf(id, n, context)) out[id][v] = (out[id][v] || 0) + 1;
  }
  return out;
}

/** How many hosts are off the map only because Placement leaves them out. */
export function hiddenUnplaced(
  graph: GraphResponse,
  filters: MapFilters,
  liveness: LivenessResponse | null | undefined,
  shown: Map<string, Shown>
): number {
  const context = { liveness, wireless: wirelessHosts(graph) };
  return graph.nodes.filter((n) => isUnplaced(n) && !shown.has(n.node_id) && passes(n, filters, context, 'placement')).length;
}

/** Why a node is on the map: the filters leave it there; it is a device off
 *  the chosen VLANs (faded); a device of another tier that links a match to the
 *  rest (faded, not counted); or only a highlighted route keeps it ("hidden by filter"). */
export type Shown = 'match' | 'faded' | 'link' | 'route';

/**
 * The nodes left on the map (see `passes`), with every node of a highlighted
 * route. With a VLAN chosen, the devices none of its hosts reach the network
 * through fade; with a tier chosen, those between a match and the rest stay, faded.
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
  const carrying = new Set<string>();
  for (const n of graph.nodes)
    if (filters.vlan && valuesOf('vlan', n, context).some((v) => filters.vlan!.includes(v)))
      for (let at = up.get(n.node_id); at && !carrying.has(at); at = up.get(at)) carrying.add(at);
  const out = new Map<string, Shown>();
  for (const n of graph.nodes) {
    if (!revealed.has(n.node_id) && !passes(n, filters, context)) continue;
    out.set(n.node_id, filters.vlan && n.kind === 'device' && !carrying.has(n.node_id) ? 'faded' : 'match');
  }
  if (filters.tier) {
    const others = new Set(graph.nodes.filter((n) => n.kind === 'device' && passes(n, filters, context, 'tier')).map((n) => n.node_id));
    const walked = new Set<string>();
    for (const id of [...out.keys()])
      for (let at = up.get(id); at && !walked.has(at); at = up.get(at)) {
        walked.add(at);
        if (!out.has(at) && others.has(at)) out.set(at, 'link');
      }
  }
  for (const id of route) if (!out.has(id)) out.set(id, 'route');
  return out;
}

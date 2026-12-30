import { GraphResponse } from '../../common';
import { filterGroups, MapFilters, mapUrl, readFilters, shownCounts, shownNodes, statusOf, toggled, uplinks, writeFilters } from './mapFilters';

const host = (id: string, extra: Record<string, unknown> = {}): any => ({ node_id: id, kind: 'endpoint', role: 'host', status: 'active', agent_id: '1', ...extra });
const device = (id: string, role: string, extra: Record<string, unknown> = {}): any => ({ node_id: id, kind: 'device', role, status: 'online', os: { family: 'network' }, ...extra });
const link = (source: string, target: string, extra: Record<string, unknown> = {}): any => ({ source, target, type: 'endpoint_link', ...extra });
const finding = (high: number, low = 0) => ({ config_summary: { findings: { high, medium: 0, low, advisory: 0 } } });

// fw - core - acc - win (VLAN 20), lin (VLAN 30, offline); core - ap - mac (VLAN 80, Wi-Fi); lone
const graph = {
  nodes: [
    device('fw', 'router'),
    device('core', 'l3-switch', { node_tier: 'P1', ...finding(2) }),
    device('acc', 'l2-switch', finding(0, 1)),
    device('ap', 'access-point', { status: 'unreachable' }),
    host('win', { vlan: 20, os: { family: 'windows' }, node_tier: 'P0' }),
    host('lin', { vlan: 30, os: { family: 'linux' }, status: 'disconnected', ovss_status: 'Unassessed' }),
    host('mac', { os: { family: 'macos' }, wifi: { ssid: 'X', vlan: 80 }, agent_id: null, status: 'discovered' }),
    host('lone', { agent_id: null, status: 'discovered', stale: true }),
  ],
  edges: [
    link('fw', 'core', { type: 'lldp' }), link('core', 'acc', { type: 'lldp' }), link('core', 'ap', { type: 'lldp' }),
    link('win', 'acc'), link('lin', 'acc'), link('mac', 'ap', { confidence: 'wifi' }),
  ],
  metadata: {},
} as GraphResponse;
const groups = filterGroups(graph, null);
const up = uplinks(graph, 'fw', graph.edges);
const show = (filters: MapFilters, route: string[] = [], revealed: string[] = []) =>
  shownNodes(graph, filters, null, up, new Set(route), new Set(revealed));
const matched = (filters: MapFilters) => [...show(filters)].filter(([, why]) => why === 'match').map(([id]) => id);
const ANY = ['up', 'offline', 'discovered'];
const DEVICES = ['fw', 'core', 'acc', 'ap'];
const matchedHosts = (filters: MapFilters) => matched(filters).filter((id) => !DEVICES.includes(id));

describe('filters', () => {
  it('offers the values of the graph, with counts', () => {
    expect(groups.find((g) => g.id === 'vlan')!.options).toEqual([
      { value: '20', label: 'VLAN 20', count: 1 },
      { value: '30', label: 'VLAN 30', count: 1 },
      { value: '80', label: 'VLAN 80', count: 1 },
      { value: 'none', label: 'Unknown VLAN', count: 1 },
    ]);
    expect(groups.find((g) => g.id === 'conn')!.options.map((o) => o.count)).toEqual([3, 1]);
  });

  it('by default leaves out only the offline hosts, never a device', () => {
    expect(matched({})).toEqual(['fw', 'core', 'acc', 'ap', 'win', 'mac', 'lone']);
  });

  it.each([
    [{ device: ['pc'] }, ['win', 'mac', 'lone']],
    [{ conn: ['wired'] }, ['win', 'lone']],
    [{ conn: ['wireless'] }, ['mac']],
    [{ os: ['windows', 'macos'] }, ['win', 'mac']],
    [{ os: ['unknown'] }, ['lone']],
    [{ status: ['offline'] }, ['lin']],
    [{ status: ['discovered'] }, ['mac', 'lone']],
    [{ agent: ['managed'], status: ANY }, ['win', 'lin']],
    [{ state: ['stale'] }, ['lone']],
    [{ role: ['host'] }, ['win', 'mac', 'lone']],
    [{ vlan: ['20'], os: ['linux'] }, []],
  ] as Array<[MapFilters, string[]]>)('%j is about hosts: every device stays', (filters, ids) => {
    const shown = show(filters);
    expect(matchedHosts(filters)).toEqual(ids);
    expect(DEVICES.every((id) => shown.has(id))).toBe(true);
    if (!filters.vlan) expect([...shown.values()]).not.toContain('faded');
  });

  it.each([
    [{ device: ['network'] }, DEVICES],
    [{ device: ['network'], status: ANY, os: ['windows'] }, DEVICES],
    [{ role: ['l2-switch'] }, ['acc']],
    [{ role: ['router', 'access-point'] }, ['fw', 'ap']],
    [{ role: ['l2-switch', 'host'] }, ['acc', 'win', 'mac', 'lone']],
    [{ finding: ['high'] }, ['core']],
    [{ tier: ['p0', 'p1'] }, ['core', 'win']],
    [{ tier: ['unassessed'], status: ANY }, ['lin']],
  ] as Array<[MapFilters, string[]]>)('%j is about devices too', (filters, ids) => expect(matched(filters)).toEqual(ids));

  it('a VLAN fades the devices none of its hosts is behind', () => {
    expect(Object.fromEntries(show({ vlan: ['20'] }))).toEqual({ win: 'match', acc: 'match', core: 'match', fw: 'match', ap: 'faded' });
    expect(show({ vlan: ['20', '80'] }).get('ap')).toBe('match');
  });

  it('a tier keeps the devices that link its nodes to the rest, faded, and no others', () => {
    expect(Object.fromEntries(show({ tier: ['p0'] }))).toEqual({ win: 'match', acc: 'link', core: 'link', fw: 'link' });
    expect(Object.fromEntries(show({ tier: ['p1'] }))).toEqual({ core: 'match', fw: 'link' });
    expect(show({ tier: ['p0'], role: ['host', 'l2-switch'] }).has('core')).toBe(false); // Role hides it
    expect(shownCounts(graph, { tier: ['p1'] }, null).device).toEqual({ network: 1 });
  });

  it('offers no Network OS: a host on one is Other', () => {
    expect(groups.find((g) => g.id === 'os')!.options.map((o) => o.value)).toEqual(['windows', 'linux', 'macos', 'other', 'unknown']);
    const odd = filterGroups({ ...graph, nodes: [host('x', { os: { family: 'network' } })] } as GraphResponse, null);
    expect(odd.find((g) => g.id === 'os')!.options.filter((o) => o.count)).toEqual([{ value: 'other', label: 'Other', count: 1 }]);
    expect(readFilters('?os=network', groups)).toEqual({});
  });

  it('counts how many of each value the other filters leave', () => {
    const counts = (filters: MapFilters) => shownCounts(graph, filters, null);
    expect(counts({}).device).toEqual({ network: 4, pc: 3 }); // of 4 hosts, one is offline
    expect(counts({}).status).toEqual({ up: 1, offline: 1, discovered: 2 }); // its own choice does not count
    expect(counts({ status: ANY }).device.pc).toBe(4);
    expect(counts({ vlan: ['20'] }).os).toEqual({ windows: 1 });
  });

  it('an offline Wi-Fi client is still Wireless', () => {
    const offline = { ...graph, nodes: graph.nodes.map((n) => (n.node_id === 'mac' ? { ...n, agent_id: '9', status: 'disconnected' } : n)) } as GraphResponse;
    const wireless = filterGroups(offline, null).find((g) => g.id === 'conn')!.options.find((o) => o.value === 'wireless');
    expect(wireless!.count).toBe(1);
    expect(shownCounts(offline, {}, null).conn.wireless).toBeUndefined();
    const seen = (filters: MapFilters) => shownNodes(offline, filters, null, up, new Set(), new Set()).has('mac');
    expect([seen({ conn: ['wireless'] }), seen({ conn: ['wireless'], status: ANY })]).toEqual([false, true]);
  });

  it('keeps a route whatever the filters, and says it is only the route', () => {
    const shown = show({ role: ['l3-switch'] }, ['mac', 'ap', 'core']);
    expect(['mac', 'ap', 'core'].map((id) => shown.get(id))).toEqual(['route', 'route', 'match']);
  });

  it('shows a revealed node', () => {
    expect(show({ os: ['windows'] }, [], ['mac']).get('mac')).toBe('match');
  });

  it('takes the status from liveness when it is on', () => {
    const live = (state: string): any => ({ enabled: true, nodes: { win: { state }, mac: { state } } });
    expect([statusOf(graph.nodes[4], live('inactive')), statusOf(graph.nodes[6], live('active'))]).toEqual(['offline', 'up']);
  });
});

describe('filters in the URL', () => {
  it('round-trips, keeping a highlighted route', () => {
    const filters = { vlan: ['20', '30'], conn: ['wired'], os: ['windows'], status: ['up'] };
    const search = writeFilters('?highlight=win&route=win', filters);
    expect(search).toBe('?highlight=win&route=win&vlan=20,30&conn=wired&os=windows&status=up');
    expect(readFilters(search, groups)).toEqual(filters);
    expect(writeFilters('?vlan=20', {})).toBe('');
  });

  it('ignores values it does not know', () => {
    expect(readFilters('?vlan=20,999,x&os=beos&conn=&foo=1&status=sideways', groups)).toEqual({ vlan: ['20'] });
  });

  it('reads "vlan" in an old route link as its entry ports, not as a filter', () => {
    const old = '?route=acc&entry=acc&vlan=20&ports=Fa0/1';
    expect(readFilters(old, groups)).toEqual({});
    const next = new URLSearchParams(writeFilters(old, { vlan: ['30'] }));
    expect([next.get('entryVlan'), next.get('vlan')]).toEqual(['20', '30']);
    expect(readFilters(`?${next}`, groups)).toEqual({ vlan: ['30'] });
  });

  it('leaves the default status out of it', () => {
    expect(toggled({}, 'status', 'offline')).toEqual({ status: ['up', 'discovered', 'offline'] });
    expect(toggled({ status: ['up', 'discovered', 'offline'] }, 'status', 'offline')).toEqual({});
    expect(toggled({ vlan: ['20'] }, 'vlan', '20')).toEqual({});
    expect(toggled({ status: ['up'] }, 'status', 'up')).toEqual({ status: ANY }); // none ticked: no filter
  });

  it('links to the map with offline hosts included', () => {
    expect(mapUrl({ tier: ['p0'] })).toBe('/topology?status=up,offline,discovered&placement=unplaced&tier=p0');
  });
});

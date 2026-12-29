import { GraphResponse } from '../../common';
import { filterGroups, MapFilters, mapUrl, readFilters, shownNodes, statusOf, toggled, uplinks, writeFilters } from './mapFilters';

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
    expect([...show({}).values()]).not.toContain('context');
  });

  it.each([
    [{ vlan: ['20', '80'] }, ['win', 'mac']],
    [{ device: ['network'] }, ['fw', 'core', 'acc', 'ap']],
    [{ device: ['pc'] }, ['win', 'mac', 'lone']],
    [{ conn: ['wireless'] }, ['mac']],
    [{ role: ['router', 'access-point'] }, ['fw', 'ap']],
    [{ os: ['windows', 'macos'] }, ['win', 'mac']],
    [{ os: ['unknown'] }, ['lone']],
    [{ status: ['offline'] }, ['ap', 'lin']],
    [{ status: ['discovered'] }, ['mac', 'lone']],
    [{ tier: ['p0', 'p1'] }, ['core', 'win']],
    [{ tier: ['unassessed'], status: ANY }, ['lin']],
    [{ agent: ['managed'], status: ANY }, ['win', 'lin']],
    [{ state: ['stale'] }, ['lone']],
    [{ finding: ['high'] }, ['core']],
    [{ vlan: ['20'], os: ['linux'] }, []],
  ] as Array<[MapFilters, string[]]>)('%j', (filters, ids) => expect(matched(filters)).toEqual(ids));

  it('keeps the devices that link a match to the rest, as context', () => {
    expect(Object.fromEntries(show({ vlan: ['20'] }))).toEqual({ win: 'match', acc: 'context', core: 'context', fw: 'context' });
  });

  it('keeps a route whatever the filters, and says it is only the route', () => {
    const shown = show({ vlan: ['20'] }, ['mac', 'ap', 'core']);
    expect(['mac', 'ap', 'core'].map((id) => shown.get(id))).toEqual(['route', 'route', 'route']);
    expect(shown.get('fw')).toBe('context'); // past the route's own nodes
  });

  it('shows a revealed node, linked', () => {
    expect(show({ os: ['windows'] }, [], ['mac']).get('mac')).toBe('match');
    expect(show({ os: ['windows'] }, [], ['mac']).get('ap')).toBe('context');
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
  });

  it('links to the map with offline hosts included', () => {
    expect(mapUrl({ tier: ['p0'] })).toBe('/topology?status=up,offline,discovered&tier=p0');
  });
});

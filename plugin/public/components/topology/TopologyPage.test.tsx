/**
 * @jest-environment jsdom
 */
// The map page around a stub of ReactFlow, which records the nodes and links it
// is given: jsdom cannot measure or draw them.
import React from 'react';
import ReactDOM from 'react-dom';
import { act, Simulate } from 'react-dom/test-utils';
import { Router } from 'react-router-dom';
import { createMemoryHistory, MemoryHistory } from 'history';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const v8 = require('v8');
(global as any).structuredClone ??= (value: unknown) => v8.deserialize(v8.serialize(value));

// many full renders per test: slow on a loaded machine
jest.setTimeout(30000);

const mockFlow: any = {};
jest.mock('react-flow-renderer', () => {
  const actual = jest.requireActual('react-flow-renderer');
  const Stub = (props: any) => {
    Object.assign(mockFlow, props);
    return null;
  };
  return { __esModule: true, ...actual, default: Stub };
});
const mockImage = { toBlob: jest.fn(), toSvg: jest.fn() };
jest.mock('html-to-image', () => mockImage);
jest.mock('./elk', () => jest.requireActual('./elk.mock'));
const mockData: any = {};
jest.mock('../../lib/graph', () => ({ useGraph: () => mockData.graph }));
jest.mock('../../lib/liveness', () => ({ useLiveness: () => ({ liveness: mockData.liveness }) }));
jest.mock('../../lib/services', () => ({ useServices: () => ({ history: mockData.history }) }));
jest.mock('./DeviceDetail', () => ({
  DeviceDetail: ({ node, tab, onTab }: any) => (
    <div data-test-subj="vmDrawer" data-tab={tab} onClick={() => onTab('configuration')}>
      {node.node_id}
    </div>
  ),
}));

import { nodeUrl } from '../../lib/drawer';
import * as layout from './layout';
import { TopologyPage } from './TopologyPage';

const host = (id: string, extra: Record<string, unknown> = {}): any => ({
  node_id: id, kind: 'endpoint', role: 'host', hostname: id, ip: null, status: 'discovered', agent_id: null, ...extra,
});
const device = (id: string, extra: Record<string, unknown> = {}): any => ({
  node_id: id, kind: 'device', role: 'l2-switch', hostname: id, ip: null, status: 'online', os: { family: 'network' }, ...extra,
});
const link = (source: string, target: string, extra: Record<string, unknown> = {}): any => ({ source, target, type: 'endpoint_link', ...extra });

// core - acc - pc1 (VLAN 20, Windows), pc2 (VLAN 30, Linux, offline); core - ap - phone (VLAN 80, Wi-Fi)
const graph = (extra: any = {}) => ({
  nodes: [
    device('core', { role: 'l3-switch', node_tier: 'P1', config_summary: { findings: { high: 2, medium: 0, low: 0, advisory: 0 } } }),
    device('acc'),
    device('ap', { role: 'access-point' }),
    host('pc1', { vlan: 20, ip: '172.20.20.5', mac: 'e4:a7:a0:25:ce:ad', agent_id: '001', status: 'active', os: { family: 'windows' }, node_tier: 'P0' }),
    host('pc2', { vlan: 30, ip: '172.20.30.5', agent_id: '002', status: 'disconnected', os: { family: 'linux' }, ovss_status: 'Unassessed' }),
    host('phone', { ip: '172.20.80.1', wifi: { ssid: 'OFFICE', access_point: 'ap', radio: 'Dot11Radio0', vlan: 80 } }),
  ],
  edges: [
    link('core', 'acc', { type: 'lldp' }), link('core', 'ap', { type: 'lldp' }),
    link('pc1', 'acc', { confidence: 'resolved' }), link('pc2', 'acc', { confidence: 'resolved' }),
    link('phone', 'ap', { confidence: 'wifi' }),
  ],
  metadata: { scan_time: '2026-12-30T09:00:00+00:00' },
  ...extra,
});

let root: HTMLDivElement;
let history: MemoryHistory;
const flush = () => act(async () => {
  for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 0));
});
const render = () => act(() => {
  ReactDOM.render(<Router history={history as any}><TopologyPage /></Router>, root);
});
const unmount = () => act(() => {
  ReactDOM.unmountComponentAtNode(root);
});
async function open(url = '/topology') {
  history = createMemoryHistory({ initialEntries: [url] });
  mockData.history = history;
  render();
  await flush();
}
beforeEach(() => {
  window.localStorage.clear();
  for (const k of Object.keys(mockFlow)) delete mockFlow[k];
  mockData.graph = { graph: graph(), loading: false, error: null, noGraph: false, reload: jest.fn(async () => {}) };
  mockData.liveness = null;
  root = document.createElement('div');
  document.body.appendChild(root);
});
afterEach(() => {
  unmount();
  document.body.innerHTML = '';
  jest.restoreAllMocks();
});

const q = (subj: string) => document.querySelector(`[data-test-subj="${subj}"]`) as HTMLElement | null;
const click = (el: Element | null) => act(() => {
  (el as HTMLElement).click();
});
const node = (id: string) => mockFlow.nodes.find((n: any) => n.id === id);
const ids = () => mockFlow.nodes.filter((n: any) => n.type === 'device').map((n: any) => n.id).sort();
const drag = (id: string, x: number, y: number) => act(() => {
  mockFlow.onNodesChange([{ id, type: 'position', dragging: true, position: { x, y } }]);
  mockFlow.onNodesChange([{ id, type: 'position', dragging: false }]);
});

describe('VLAN view', () => {
  it('is off at first, and remembered in this browser once chosen', async () => {
    await open();
    expect(mockFlow.nodes.some((n: any) => n.type === 'box')).toBe(false);
    click(q('vmVlanView'));
    expect(q('vmLayingOut')!.textContent).toContain('Laying out…');
    await flush();
    expect(node('core').parentNode).toBe('box:core');
    expect(node('pc1').parentNode).toBe('box:vlan:20');
    expect(node('phone').parentNode).toBe('box:vlan:80');
    unmount();
    await open();
    expect(node('pc1').parentNode).toBe('box:vlan:20');
  });

  it('keeps positions per view and scan; Re-arrange clears only the view shown, after a confirm', async () => {
    await open();
    const computed = node('pc1').position;
    click(q('vmRearrange'));
    expect(q('vmRearrangeConfirm')).toBeNull(); // nothing dragged: nothing to confirm
    drag('pc1', 1, 2);
    click(q('vmVlanView'));
    await flush();
    expect(node('pc1').position).not.toEqual({ x: 1, y: 2 });
    drag('pc1', 3, 4);
    unmount();
    await open();
    expect(node('pc1').position).toEqual({ x: 3, y: 4 });
    click(q('vmRearrange'));
    click(document.querySelector('[data-test-subj="confirmModalConfirmButton"]'));
    expect(node('pc1').position).not.toEqual({ x: 3, y: 4 });
    click(q('vmVlanView'));
    expect(node('pc1').position).toEqual({ x: 1, y: 2 }); // the tree's own
    unmount();
    mockData.graph.graph = graph({ metadata: { scan_time: '2026-12-31T09:00:00+00:00' } });
    await open();
    expect(node('pc1').position).toEqual(computed); // another scan
  });

  it('works when storage throws', async () => {
    jest.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('blocked'); });
    jest.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('blocked'); });
    await open();
    click(q('vmVlanView'));
    await flush();
    expect(node('pc1').parentNode).toBe('box:vlan:20');
  });
});

const check = (id: string) => act(() => {
  (document.getElementById(id) as HTMLInputElement).click();
});
const links = () => mockFlow.edges.map((e: any) => [e.source, e.target].sort().join('-')).sort();

describe('filters', () => {
  it('leaves offline hosts out by default, as a filter to see and remove', async () => {
    await open();
    expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1', 'phone']);
    expect(q('vmCounts')!.textContent).toBe('Showing 2 of 3 hosts and 3 devices');
    expect(q('vmFilter-tier')).toBeNull();
    const ticked = (v: string) => (document.getElementById(`vmFilter-status-${v}`) as HTMLInputElement).checked;
    expect(['up', 'offline', 'discovered'].map(ticked)).toEqual([true, false, true]);
    expect(q('vmFilter-device')!.textContent).toContain('PCs (3, 2 shown)');
    click(document.querySelector('[aria-label="Remove filter: Status: Up, Discovered"]'));
    expect(ids()).toContain('pc2');
    expect(q('vmCounts')!.textContent).toBe('Showing 3 of 3 hosts and 3 devices');
    expect(q('vmFilter-device')!.textContent).toContain('PCs (3)');
    expect(history.location.search).toBe('?status=up,offline,discovered');
    expect(document.querySelector('[aria-label^="Remove filter"]')).toBeNull();
  });

  // the lab's CYFOR-1 and Laptop-1: agents that are gone, with no link, which the tree stands at its top right
  it.each([['off', null], ['not sure', { enabled: true, nodes: { cyfor: { state: 'unknown' }, laptop: { state: 'unknown' } } }]])(
    'hides unlinked inactive agents until the Status chip is removed, liveness %s', async (_, liveness) => {
      mockData.liveness = liveness;
      const g = graph();
      g.nodes.push(
        host('cyfor', { hostname: 'CYFOR-1', agent_id: '004', status: 'disconnected' }),
        host('laptop', { hostname: 'Laptop-1', agent_id: '006', status: 'never_connected' })
      );
      mockData.graph.graph = g;
      await open();
      expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1', 'phone']);
      expect(q('vmCounts')!.textContent).toBe('Showing 2 of 5 hosts and 3 devices');
      expect(q('vmFilter-status')!.textContent).toContain('Offline (3)');
      expect(q('vmFilter-device')!.textContent).toContain('PCs (5, 2 shown)');
      click(document.querySelector('[aria-label="Remove filter: Status: Up, Discovered"]'));
      expect(ids()).toEqual(['acc', 'ap', 'core', 'cyfor', 'laptop', 'pc1', 'pc2', 'phone']);
      expect(q('vmCounts')!.textContent).toBe('Showing 5 of 5 hosts and 3 devices');
      expect(q('vmFilter-device')!.textContent).toContain('PCs (5)');
    }
  );

  it('a VLAN filter fades the devices off it, hides other hosts and goes in the URL', async () => {
    await open();
    check('vmFilter-vlan-20');
    expect(history.location.search).toBe('?vlan=20');
    expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1']);
    expect(['acc', 'core', 'pc1', 'ap'].map((id) => node(id).className)).toEqual(['', '', '', 'vmFaded']);
    expect(links()).toEqual(['acc-core', 'acc-pc1', 'ap-core']);
    expect(mockFlow.edges.find((e: any) => e.target === 'ap' || e.source === 'ap').style.opacity).toBe(0.55);
    expect(q('vmCounts')!.textContent).toBe('Showing 1 of 3 hosts and 3 devices');
    expect(q('vmFilters')!.textContent).toContain('Filters (2)');
  });

  it.each(['vmFilter-device-pc', 'vmFilter-conn-wired', 'vmFilter-os-windows', 'vmFilter-status-discovered'])('%s leaves every device as it was', async (id) => {
    await open();
    const look = () => ['core', 'acc', 'ap'].map((d) => [node(d).className, node(d).data]);
    const before = look();
    check(id);
    expect(ids()).toContain('pc1');
    expect(look()).toEqual(before);
  });

  it('a tier shows its nodes clearly and what links them faded, which the count leaves out', async () => {
    await open('/topology?tier=p0');
    expect(['pc1', 'acc', 'core'].map((id) => node(id).className)).toEqual(['', 'vmFaded', 'vmFaded']);
    expect(node('ap')).toBeUndefined();
    expect(mockFlow.edges.every((e: any) => e.style.opacity === 0.55)).toBe(true);
    expect(q('vmCounts')!.textContent).toBe('Showing 1 of 3 hosts and 0 devices');
  });

  it('says under Connection when the scan skipped Wi-Fi clients', async () => {
    const g = graph();
    mockData.graph.graph = {
      ...g,
      nodes: g.nodes.filter((n: any) => n.node_id !== 'phone'),
      metadata: { ...g.metadata, warnings: [{ type: 'wifi_skipped', access_points: ['ap'] }] },
    };
    await open();
    expect(q('vmFilter-conn')!.textContent).toContain('Wireless: skipped in this scan');
    expect((document.getElementById('vmFilter-conn-wireless') as HTMLInputElement).disabled).toBe(true);
  });

  it('Role: L2 switch hides the other devices', async () => {
    await open();
    check('vmFilter-role-l2-switch');
    expect(ids()).toEqual(['acc']);
  });

  it('the Showing line ends the toolbar when it fits, else starts the chips', async () => {
    await open(); // jsdom measures nothing: no room
    expect(q('vmFilterChips')!.firstElementChild!.contains(q('vmCounts'))).toBe(true);
    jest.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(1600);
    jest.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockReturnValue(100);
    render();
    expect(document.querySelectorAll('[data-test-subj="vmCounts"]')).toHaveLength(1);
    expect(document.querySelector('.vmMapToolbar')!.lastElementChild!.contains(q('vmCounts'))).toBe(true);
  });

  it('reads the URL; chips remove one filter or all', async () => {
    await open('/topology?vlan=20,99&os=windows,beos&tier=p0');
    const chips = () => q('vmFilterChips')?.textContent;
    expect(chips()).toMatch(/devicesVLAN 20OS family: WindowsStatus: Up, DiscoveredRisk tier: P0Clear all$/);
    expect(q('vmFilter-tier')).not.toBeNull(); // in the panel once set
    click(document.querySelector('[aria-label="Remove filter: VLAN 20"]'));
    expect(history.location.search).toBe('?os=windows&tier=p0');
    click(q('vmClearFilters'));
    expect(history.location.search).toBe('?status=up,offline,discovered'); // nothing left out
    expect(chips()).toBe('Showing 3 of 3 hosts and 3 devices');
  });

  it('Status takes over "Hide inactive hosts"', async () => {
    await open();
    check('vmFilter-status-offline');
    expect(ids()).toContain('pc2');
  });

  it('never runs the layout again', async () => {
    const run = jest.spyOn(layout, 'layoutGraph');
    await open();
    expect(run).toHaveBeenCalledTimes(1);
    check('vmFilter-vlan-20');
    check('vmFilter-status-offline');
    check('vmFilter-os-windows');
    expect(run).toHaveBeenCalledTimes(1);
  });

  it('a highlighted route shows through filters, marked, and Clear highlight keeps the filters', async () => {
    await open('/topology?highlight=phone,pc1&pass=ap,core,acc&route=phone,ap,core,acc,pc1&vlan=20');
    expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1', 'phone']);
    expect(node('phone').className).toBe('vmOnRoute vmFilteredOut');
    expect(node('phone').data.filteredOut).toBe(true);
    expect(node('pc1').className).toBe('vmOnRoute');
    expect(links()).toHaveLength(4);
    click(q('vmClearHighlight'));
    expect(history.location.search).toBe('?vlan=20');
    expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1']);
  });

  it('counts what a VLAN box shows', async () => {
    window.localStorage.setItem('vulnmapper.map.vlanView', 'true');
    await open('/topology?vlan=20');
    expect(mockFlow.nodes.filter((n: any) => n.type === 'box').map((n: any) => [n.id, n.data.showing])).toEqual([
      ['box:core', 3],
      ['box:vlan:20', 1],
    ]);
  });

  it('remembers a closed panel, slides over on a narrow screen and makes way for the drawer', async () => {
    await open();
    expect(q('vmMapLegend')!.closest('.vmFilterPanel')).not.toBeNull();
    click(q('vmCloseFilters'));
    unmount();
    await open();
    expect(q('vmFilterPanel')).toBeNull();
    const width = window.innerWidth;
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 600 });
    act(() => { window.dispatchEvent(new Event('resize')); });
    click(q('vmFilters'));
    expect(q('vmFilterPanel')!.className).toContain('vmFilterPanel--over');
    act(() => mockFlow.onNodeClick({}, node('pc1')));
    expect(q('vmDrawer')!.textContent).toBe('pc1');
    expect(q('vmFilterPanel')).toBeNull();
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: width });
  });
});

describe('search', () => {
  const box = () => q('vmMapSearch') as HTMLInputElement;
  const type = (value: string) => act(() => {
    box().focus();
    Simulate.change(box(), { target: { value } } as any);
  });
  const key = (k: string) => act(() => Simulate.keyDown(box(), { key: k }));
  const results = () => Array.from(document.querySelectorAll('.vmMapSearch__result')).map((r) => r.textContent);

  it('"/" goes to it; arrows and Enter pick a result, which opens its drawer; Esc clears', async () => {
    await open();
    act(() => { document.body.dispatchEvent(new KeyboardEvent('keydown', { key: '/', bubbles: true })); });
    expect(document.activeElement).toBe(box());
    type('p');
    expect(results().map((r) => r!.slice(0, 3))).toEqual(['pc1', 'pc2', 'pho', 'ap']);
    key('ArrowUp');
    expect(document.querySelector('[aria-selected="true"]')!.textContent).toBe('ap');
    key('ArrowDown');
    key('Enter');
    expect(q('vmDrawer')!.textContent).toBe('pc1');
    expect(results()).toEqual([]);
    key('Escape');
    expect(box().value).toBe('');
  });

  it('says when a filter hides the match, and shows it once picked, keeping the filter', async () => {
    await open('/topology?os=windows');
    type('172.20.30');
    expect(results()[0]).toContain('hidden by filter: show');
    click(document.querySelector('.vmMapSearch__result'));
    expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1', 'pc2']);
    expect(node('pc2').className).toBe('');
    expect(q('vmDrawer')!.textContent).toBe('pc2');
    expect(history.location.search).toBe('?os=windows');
  });

  it('moves to the node and pulses it', async () => {
    await open();
    const setCenter = jest.fn();
    act(() => mockFlow.onInit({ getNode: (id: string) => ({ ...node(id), width: 184 }), setCenter, fitView: jest.fn() }));
    type('E4-A7-A0-25-CE-AD');
    key('Enter');
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(setCenter).toHaveBeenCalledTimes(1);
    expect(node('pc1').className).toBe('vmPulse');
  });
});

describe('Colour by', () => {
  it('changes only the outlines and the legend, without a new layout, and is remembered', async () => {
    const run = jest.spyOn(layout, 'layoutGraph');
    await open('/topology?highlight=pc1&route=pc1,acc');
    const before = node('pc1');
    act(() => {
      Simulate.change(q('vmColourBy')!, { target: { value: 'status' } } as any);
    });
    const after = node('pc1');
    expect(after.data.colour).toEqual({ color: '#22c55e', width: 2 });
    expect({ ...after, data: { ...after.data, colour: null } }).toEqual({ ...before, data: { ...before.data, colour: null } });
    expect(q('vmMapLegend')!.textContent).toContain('StatusUpOfflineDiscovered');
    expect(run).toHaveBeenCalledTimes(1);
    unmount();
    await open();
    expect((q('vmColourBy') as HTMLSelectElement).value).toBe('status');
  });
});

describe('crowded switches', () => {
  // 14 hosts on acc besides pc1 and pc2 (offline): 16; the access point's phone stays as it is
  const crowd = () => {
    const g = graph();
    const more = Array.from({ length: 14 }, (_, i) => host(`h${i}`, { vlan: i < 7 ? 20 : 40, ip: `172.20.20.${100 + i}`, node_tier: i < 3 ? 'P1' : null }));
    return { ...g, nodes: [...g.nodes, ...more], edges: [...g.edges, ...more.map((h) => link(h.node_id, 'acc'))] };
  };
  const bubbles = () => mockFlow.nodes.filter((n: any) => n.type === 'bubble').map((n: any) => [n.data.count, n.data.breakdown]);
  beforeEach(() => { mockData.graph.graph = crowd(); });
  const BubbleNode = () => mockFlow.nodeTypes.bubble;

  it('folds more than 12 hosts into one bubble, counted as shown', async () => {
    await open();
    expect(ids()).toEqual(['acc', 'ap', 'core', 'phone']);
    expect(bubbles()).toEqual([[15, '1 P0, 3 P1']]);
    expect(links()).toContain('acc-bubble:acc');
    expect(q('vmCounts')!.textContent).toBe('Showing 16 of 17 hosts and 3 devices');
    check('vmFilter-status-offline'); // lets one more in, chooses none
    expect(bubbles()).toEqual([[16, '1 P0, 3 P1, 1 offline']]);
  });

  it('leaves exactly 12 alone', async () => {
    const g = crowd();
    mockData.graph.graph = { ...g, nodes: g.nodes.slice(0, -4), edges: g.edges.slice(0, -4) };
    await open();
    expect(bubbles()).toEqual([]);
  });

  it('opens on a click and folds again from the switch, with no new layout', async () => {
    const run = jest.spyOn(layout, 'layoutGraph');
    await open();
    const at = document.body.appendChild(document.createElement('div'));
    const bubble = mockFlow.nodes.find((n: any) => n.type === 'bubble');
    const { ReactFlowProvider } = jest.requireActual('react-flow-renderer');
    const Bubble = BubbleNode();
    act(() => { ReactDOM.render(<ReactFlowProvider><Bubble data={bubble.data} /></ReactFlowProvider>, at); });
    expect(at.textContent).toBe('+15 hosts1 P0, 3 P1');
    click(at.querySelector('button'));
    ReactDOM.unmountComponentAtNode(at);
    expect(bubbles()).toEqual([]);
    expect(ids()).toHaveLength(19);
    expect(node('acc').data.fold.hosts).toBe(16);
    act(() => node('acc').data.fold.onToggle());
    expect(bubbles()).toHaveLength(1);
    expect(run).toHaveBeenCalledTimes(1);
  });

  it('opens by itself for a route, a filter and a search', async () => {
    await open('/topology?highlight=h1&route=h1,acc');
    expect(bubbles()).toEqual([]);
    unmount();
    await open('/topology?vlan=40');
    expect(ids().filter((id: string) => id.startsWith('h'))).toHaveLength(7);
    check('vmFilter-vlan-40');
    expect(bubbles()).toHaveLength(1);
    act(() => { Simulate.change(q('vmMapSearch')!, { target: { value: 'h13' } } as any); });
    const result = document.querySelector('.vmMapSearch__result')!;
    expect(result.textContent).toContain('inside the 16 hosts of acc: show');
    click(result);
    expect(ids()).toContain('h13');
  });

  it('VLAN view: one bubble per box', async () => {
    window.localStorage.setItem('vulnmapper.map.vlanView', 'true');
    await open();
    expect(mockFlow.nodes.filter((n: any) => n.type === 'bubble').map((n: any) => [n.parentNode, n.data.count])).toEqual([
      ['box:vlan:20', 8],
      ['box:vlan:40', 7],
    ]);
  });
});

describe('NAT and hosts with no place', () => {
  const withLost = () => {
    const g = graph();
    g.nodes.push(
      host('laptop', { ip: '192.168.10.10', agent_id: '6', status: 'active', behind_nat: { node_id: 'phone', outside_ip: '172.20.80.1', manual: true } }),
      host('lost', { hostname: 'Laptop-1', ip: '192.168.9.9', agent_id: '7', status: 'active', os: { family: 'windows' }, placement: 'unplaced', placement_reason: 'outside' }),
      host('gone', { ip: '192.168.9.8', agent_id: '8', status: 'disconnected', os: { family: 'linux' }, placement: 'unplaced', placement_reason: 'outside' })
    );
    g.edges.push(link('laptop', 'phone', { type: 'nat', manual: true }));
    return g;
  };
  beforeEach(() => { mockData.graph.graph = withLost(); });
  const count = () => q('vmFilter-placement')!.textContent;
  const label = () => node('label:unplaced');

  it('draws the NAT link labelled and the host tagged', async () => {
    await open();
    const nat = mockFlow.edges.find((e: any) => [e.source, e.target].includes('laptop'));
    expect(nat.label).toBe('NAT');
    expect(nat.style.strokeDasharray).toBeTruthy();
    const { ReactFlowProvider } = jest.requireActual('react-flow-renderer');
    const Device = mockFlow.nodeTypes.device;
    const at = document.createElement('div');
    act(() => { ReactDOM.render(<ReactFlowProvider><Device data={node('laptop').data} /></ReactFlowProvider>, at); });
    expect(at.textContent).toContain('Behind NAT');
    ReactDOM.unmountComponentAtNode(at);
  });

  it.each(['tree', 'vlan'])('%s: unplaced hosts are off by default but counted; the filter draws them in a labelled row', async (view) => {
    window.localStorage.setItem('vulnmapper.map.vlanView', String(view === 'vlan'));
    await open();
    expect([node('lost'), label()]).toEqual([undefined, undefined]);
    expect((document.getElementById('vmFilter-placement-unplaced') as HTMLInputElement).checked).toBe(false);
    expect(count()).toBe('PlacementNot placed (1)'); // the other one is offline
    expect(q('vmCounts')!.textContent).toBe('Showing 3 of 6 hosts and 3 devices, 1 not placed');
    const others = ids();

    check('vmFilter-placement-unplaced');
    await flush();
    expect(history.location.search).toBe('?placement=unplaced');
    expect(q('vmFilterChips')!.textContent).toContain('Placement: Not placed');
    expect(ids()).toEqual([...others, 'lost'].sort());
    expect(node('lost').parentNode).toBeUndefined();
    expect([label().data.title, label().draggable]).toEqual(['Not placed', false]);
    expect(q('vmCounts')!.textContent).toBe('Showing 4 of 6 hosts and 3 devices');

    click(document.querySelector('[aria-label="Remove filter: Placement: Not placed"]'));
    expect(ids()).toEqual(others);
    expect(label()).toBeUndefined();
  });

  it('is read from the URL, and its count and the note follow the other filters', async () => {
    await open('/topology?placement=unplaced&status=up,offline,discovered');
    expect(ids()).toEqual(expect.arrayContaining(['lost', 'gone']));
    expect(count()).toContain('(2)');
    check('vmFilter-os-linux');
    expect(ids()).toContain('gone');
    expect(ids()).not.toContain('lost');
    expect(count()).toContain('(1)');
    check('vmFilter-placement-unplaced');
    expect(q('vmCounts')!.textContent).toMatch(/, 1 not placed$/);
    check('vmFilter-os-linux');
    check('vmFilter-os-macos');
    expect(label()).toBeUndefined();
    expect(q('vmCounts')!.textContent).not.toContain('not placed');
  });

  it('search finds a hidden one, draws it and opens its drawer', async () => {
    await open();
    const box = document.querySelector('[aria-label="Search the map"]') as HTMLInputElement;
    act(() => Simulate.change(box, { target: { value: 'laptop-1' } } as any));
    act(() => Simulate.keyDown(box, { key: 'Enter' }));
    expect(q('vmDrawer')!.textContent).toBe('lost');
    expect(ids()).toContain('lost');
    expect(q('vmCounts')!.textContent).not.toContain('not placed');
    expect(history.location.search).toBe('');
  });

  describe('when no node is placed at all', () => {
    const lost = (id: string, extra = {}) => host(id, { placement: 'unplaced', placement_reason: 'not_in_switch_tables', ...extra });
    beforeEach(() => {
      mockData.graph.graph = graph({ nodes: [lost('a'), lost('b'), lost('off', { agent_id: '9', status: 'disconnected' })], edges: [] });
    });
    const ticked = () => (document.getElementById('vmFilter-placement-unplaced') as HTMLInputElement).checked;

    it.each(['tree', 'vlan'])('%s: shows them in the row, with a callout that says why', async (view) => {
      window.localStorage.setItem('vulnmapper.map.vlanView', String(view === 'vlan'));
      await open();
      expect(q('vmNothingPlaced')!.textContent).toBe(
        "No network devices answered SNMP, so hosts can't be placed. Check the SNMP community and the starting point on Scan settings."
      );
      expect(ids()).toEqual(['a', 'b']); // Status still leaves the offline one out
      expect(label().data.title).toBe('Not placed');
      expect(ticked()).toBe(true);
      expect(history.location.search).toBe('');
    });

    it('the option still hides and shows them, and Clear all does not empty the map', async () => {
      await open();
      check('vmFilter-placement-unplaced');
      expect(history.location.search).toBe('?placement=none');
      expect([ids(), ticked()]).toEqual([[], false]);
      expect(q('vmCounts')!.textContent).toMatch(/, 2 not placed$/);
      check('vmFilter-placement-unplaced');
      expect(history.location.search).toBe('?placement=unplaced');
      expect(ids()).toEqual(['a', 'b']);
      click(q('vmClearFilters'));
      expect(ids()).toEqual(['a', 'b', 'off']);
    });

    it('one placed node, or an empty graph, is the usual default', async () => {
      const g = graph({ nodes: [device('sw'), lost('a')], edges: [] });
      for (const nodes of [g.nodes, []]) {
        mockData.graph.graph = { ...g, nodes };
        await open();
        expect(q('vmNothingPlaced')).toBeNull();
        expect(ticked()).toBe(false);
        unmount();
      }
    });
  });

  it('asking for them opens no crowded switch', async () => {
    const g = withLost();
    for (let i = 0; i < 14; i++) {
      g.nodes.push(host(`h${i}`));
      g.edges.push(link(`h${i}`, 'acc'));
    }
    mockData.graph.graph = g;
    await open('/topology?placement=unplaced');
    expect(mockFlow.nodes.some((n: any) => n.type === 'bubble')).toBe(true);
  });
});

describe('export', () => {
  let saved: string[];
  let drawn: { footer: string; options: any } | null;
  beforeEach(() => {
    saved = [];
    drawn = null;
    (URL as any).createObjectURL = () => 'blob:x';
    (URL as any).revokeObjectURL = () => {};
    jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(this.download);
    });
    const draw = (el: HTMLElement, options: any) => {
      drawn = { footer: el.querySelector('.vmMapFooter')!.textContent!, options };
    };
    mockImage.toBlob.mockImplementation(async (el, options) => { draw(el, options); return new Blob(['x']); });
    mockImage.toSvg.mockImplementation(async (el, options) => { draw(el, options); return 'data:image/svg+xml;charset=utf-8,%3Csvg%2F%3E'; });
  });
  const run = async (kind: string) => {
    // the element ReactFlow would have drawn the map in
    const viewport = document.querySelector('.canvas')!.appendChild(document.createElement('div'));
    viewport.className = 'react-flow__viewport';
    const nodes = [{ position: { x: -100, y: 50 }, width: 184, height: 84 }, { position: { x: 12000, y: 900 }, width: 184, height: 84 }];
    act(() => mockFlow.onInit({ getNodes: () => nodes, fitView: jest.fn() }));
    click(q('vmExport'));
    click(q(`vmExport-${kind}`));
    await flush();
    return viewport;
  };

  it('saves the whole map under the scan date, with the legend, scan time and filters', async () => {
    await open('/topology?vlan=20&os=windows');
    const viewport = await run('png');
    expect(saved).toEqual(['ntm-map-2026-12-30.png']);
    expect(drawn!.footer).toContain('RiskP0P1P2P3Not assessedLinks');
    expect(drawn!.footer).toMatch(/Scan .*2026.*\. Filters: VLAN 20, OS family: Windows, Status: Up, Discovered$/);
    expect(drawn!.options.width).toBe(8000); // 12 380 px of map, scaled to what a canvas can hold
    expect(viewport.children).toHaveLength(0); // cleaned up
    viewport.remove();
    await run('svg');
    expect(saved[1]).toBe('ntm-map-2026-12-30.svg');
    expect(drawn!.options.width).toBe(12380);
  });

  const runJson = async () => {
    const parts: any[] = [];
    const Real = global.Blob;
    (global as any).Blob = function (p: any[]) { parts.push(...p); };
    try {
      click(q('vmExport'));
      click(q('vmExport-json'));
      await flush();
    } finally {
      global.Blob = Real;
    }
    return JSON.parse(parts[0]);
  };

  it('JSON holds only the visible nodes and links, where they stand, and the URL\'s filters', async () => {
    await open('/topology?vlan=20&os=windows');
    drag('pc1', 7, 9);
    const doc = await runJson();
    expect(saved).toEqual(['ntm-map-2026-12-30.json']);
    expect(doc.nodes.map((n: any) => n.node_id).sort()).toEqual(ids());
    expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1']);
    expect(doc.nodes.find((n: any) => n.node_id === 'pc1')).toMatchObject({ ip: '172.20.20.5', node_tier: 'P0', position: { x: 7, y: 9 } });
    expect(doc.links.map((l: any) => `${l.source}-${l.target}`).sort()).toEqual(['core-acc', 'core-ap', 'pc1-acc']);
    expect(JSON.stringify(doc)).not.toMatch(/pc2|phone/);
    expect(doc.filters).toEqual({ vlan: ['20'], os: ['windows'], status: ['up', 'discovered'] });
    expect([doc.scan_time, doc.view, doc.colour_by]).toEqual(['2026-12-30T09:00:00+00:00', 'tree', 'risk']);
  });

  it('JSON takes the status in the URL, and places VLAN view nodes on the canvas, not in their box', async () => {
    window.localStorage.setItem('vulnmapper.map.vlanView', 'true');
    await open('/topology?status=offline');
    const doc = await runJson();
    expect([doc.view, doc.filters]).toEqual(['vlan', { status: ['offline'] }]);
    const box = node(node('pc2').parentNode).position;
    const { x, y } = node('pc2').position;
    expect(doc.nodes.find((n: any) => n.node_id === 'pc2').position).toEqual({ x: box.x + x, y: box.y + y });
    expect(doc.nodes.some((n: any) => n.node_id.startsWith('box:'))).toBe(false);
  });

  it('JSON has an unplaced host only when it is drawn, and never the label', async () => {
    const g = graph();
    g.nodes.push(host('lost', { placement: 'unplaced' }));
    mockData.graph.graph = g;
    await open();
    expect(JSON.stringify(await runJson())).not.toContain('lost');
    unmount();
    await open('/topology?placement=unplaced');
    const doc = await runJson();
    expect(doc.nodes.map((n: any) => n.node_id)).toContain('lost');
    expect(doc.nodes.some((n: any) => n.node_id.startsWith('label:'))).toBe(false);
    expect(doc.filters.placement).toEqual(['unplaced']);
    expect(q('vmMapFooter')!.textContent).toContain('Placement: Not placed'); // the images' caption
  });

  it('JSON lists a bubble with only its visible hosts', async () => {
    const g = graph();
    for (let i = 0; i < 14; i++) {
      g.nodes.push(host(`h${i}`, i === 0 ? { agent_id: '9', status: 'disconnected' } : {}));
      g.edges.push(link(`h${i}`, 'ap'));
    }
    mockData.graph.graph = g;
    await open();
    const doc = await runJson();
    const bubble = doc.nodes.find((n: any) => n.kind === 'bubble');
    expect(bubble).toMatchObject({ node_id: 'bubble:ap', switch: 'ap' });
    expect(bubble.hosts).toHaveLength(14); // phone and 13 of the 14
    expect(bubble.hosts).not.toContain('h0');
    expect(doc.links).toContainEqual(expect.objectContaining({ source: 'bubble:ap', target: 'ap' }));
  });

  it('says so when it fails', async () => {
    mockImage.toBlob.mockRejectedValue(new Error('no canvas'));
    await open();
    await run('png');
    expect(root.textContent).toContain('The map could not be exported: no canvas');
    expect(q('vmMapFooter')!.textContent).toContain('Filters: Status: Up, Discovered');
  });
});

describe('Clear view', () => {
  it('empties the canvas until Reload or a new scan, fetching and writing nothing itself', async () => {
    await open('/topology?vlan=20');
    click(q('vmClearView'));
    expect(q('vmMapCleared')!.textContent).toBe('Map cleared. Press Reload to show it again.');
    expect(document.querySelector('.canvas')).toBeNull();
    expect(mockData.graph.reload).not.toHaveBeenCalled();
    click(q('vmReloadGraph'));
    expect(mockData.graph.reload).toHaveBeenCalledTimes(1);
    expect(q('vmMapCleared')).toBeNull();
    expect(ids()).toEqual(['acc', 'ap', 'core', 'pc1']); // the filters are as they were

    click(q('vmClearView'));
    mockData.graph = { ...mockData.graph, graph: graph() }; // the file watcher picked up a new scan
    render();
    expect(q('vmMapCleared')).toBeNull();
  });
});

it('the toolbar runs in order', async () => {
  await open('/topology?vlan=20');
  const wanted = ['vmMapSearch', 'vmVlanView', 'vmColourBy', 'vmFilters', 'vmReloadGraph', 'vmRearrange', 'vmClearView', 'vmExport'];
  const found = Array.from(document.querySelectorAll('.vmMapToolbar [data-test-subj]')).map((e) => e.getAttribute('data-test-subj'));
  expect(found.filter((s) => wanted.includes(s!))).toEqual(wanted);
});

describe('a big network', () => {
  // 40 switches under two routers, 520 hosts in 10 VLANs, and 38 more with no VLAN
  const big = () => {
    const nodes = [
      device('r0', { role: 'router' }), device('r1', { role: 'l3-switch' }),
      ...Array.from({ length: 40 }, (_, i) => device(`sw${i}`)),
      ...Array.from({ length: 520 }, (_, i) => host(`h${i}`, { vlan: 10 * (1 + (i % 10)), ip: `10.0.${i % 10}.${i % 250}` })),
      ...Array.from({ length: 38 }, (_, i) => host(`x${i}`, { ip: `10.9.0.${i}` })),
    ];
    const edges = [
      link('r0', 'r1', { type: 'lldp' }),
      ...Array.from({ length: 40 }, (_, i) => link(`r${i % 2}`, `sw${i}`, { type: 'lldp' })),
      ...Array.from({ length: 520 }, (_, i) => link(`h${i}`, `sw${i % 40}`)),
    ];
    return graph({ nodes, edges });
  };

  it.each(['tree', 'vlan'])('%s: 600 nodes render, and filters and colours never run the layout again', async (mode) => {
    window.localStorage.setItem('vulnmapper.map.vlanView', String(mode === 'vlan'));
    mockData.graph.graph = big();
    const run = jest.spyOn(layout, mode === 'tree' ? 'layoutGraph' : 'layoutVlan');
    await open();
    await flush();
    expect(q('vmCounts')!.textContent).toBe('Showing 558 of 558 hosts and 42 devices');
    expect(mockFlow.nodes.filter((n: any) => n.type === 'bubble').length).toBeGreaterThanOrEqual(40);
    expect(run).toHaveBeenCalledTimes(1);
    check('vmFilter-vlan-20'); // opens the bubbles it chooses from
    expect(ids().filter((id: string) => id.startsWith('h'))).toHaveLength(52);
    check('vmFilter-conn-wired');
    act(() => { Simulate.change(q('vmColourBy')!, { target: { value: 'vlan' } } as any); });
    click(q('vmClearFilters'));
    expect(run).toHaveBeenCalledTimes(1);
  });
});

it('shows the empty state when there is no graph (before a scan, after a reset)', async () => {
  mockData.graph = { ...mockData.graph, graph: null, noGraph: true };
  await open();
  expect(q('vmNoScanYet')).not.toBeNull();
  expect(q('vmCounts')).toBeNull();
});

describe('the drawer and its tabs', () => {
  it('a link opens a device on the map, in the tab it names', async () => {
    await open(nodeUrl('pc1', 'vulnerabilities'));
    expect(q('vmDrawer')!.textContent).toBe('pc1');
    expect(q('vmDrawer')!.dataset.tab).toBe('vulnerabilities');
  });

  it('a link zooms to the device, but only once the map has measured it', async () => {
    const setCenter = jest.fn();
    let width: number | undefined;
    await open(nodeUrl('pc1'));
    act(() => mockFlow.onInit({ getNode: (id: string) => ({ ...node(id), width }), setCenter, fitView: jest.fn() }));
    const wait = () => act(async () => { await new Promise((r) => setTimeout(r, 60)); });
    await wait();
    expect(setCenter).not.toHaveBeenCalled();
    width = 184;
    await wait();
    expect(setCenter).toHaveBeenCalledTimes(1);
  });

  it('a link reveals a host the filters leave out, and is followed once', async () => {
    await open(nodeUrl('pc2'));
    expect(ids()).toContain('pc2');
    expect(q('vmDrawer')!.dataset.tab).toBe('overview');
    act(() => mockFlow.onPaneClick());
    mockData.graph = { ...mockData.graph, graph: graph() };
    render();
    expect(q('vmDrawer')).toBeNull();
    unmount();
    await open(nodeUrl('gone'));
    expect(q('vmDrawer')).toBeNull();
  });

  it('the open tab stays from one device to the next', async () => {
    await open();
    act(() => mockFlow.onNodeClick({}, node('pc1')));
    click(q('vmDrawer'));
    act(() => mockFlow.onNodeClick({}, node('core')));
    expect([q('vmDrawer')!.textContent, q('vmDrawer')!.dataset.tab]).toEqual(['core', 'configuration']);
  });
});

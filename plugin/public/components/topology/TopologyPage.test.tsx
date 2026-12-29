/**
 * @jest-environment jsdom
 */
// The map page around a stub of ReactFlow, which records the nodes and links it
// is given: jsdom cannot measure or draw them.
import React from 'react';
import ReactDOM from 'react-dom';
import { act } from 'react-dom/test-utils';
import { Router } from 'react-router-dom';
import { createMemoryHistory, MemoryHistory } from 'history';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const v8 = require('v8');
(global as any).structuredClone ??= (value: unknown) => v8.deserialize(v8.serialize(value));

const mockFlow: any = {};
jest.mock('react-flow-renderer', () => {
  const actual = jest.requireActual('react-flow-renderer');
  const Stub = (props: any) => {
    Object.assign(mockFlow, props);
    return null;
  };
  return { __esModule: true, ...actual, default: Stub };
});
jest.mock('./elk', () => jest.requireActual('./elk.mock'));
const mockData: any = {};
jest.mock('../../lib/graph', () => ({ useGraph: () => mockData.graph }));
jest.mock('../../lib/liveness', () => ({ useLiveness: () => ({ liveness: mockData.liveness }) }));
jest.mock('../../lib/services', () => ({ useServices: () => ({ history: mockData.history }) }));
jest.mock('./DeviceDetail', () => ({
  DeviceDetail: ({ node }: any) => <div data-test-subj="vmDrawer">{node.node_id}</div>,
}));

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

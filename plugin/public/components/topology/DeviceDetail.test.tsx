/**
 * @jest-environment jsdom
 */
// The drawer's header (Criticality, how it was found, what drives the tier) and its
// Overview tab.
import React from 'react';
import ReactDOM from 'react-dom';
import { act, Simulate } from 'react-dom/test-utils';

// a whole drawer per step: slow on a loaded machine
jest.setTimeout(30000);

const mockData: any = {};
const mockPost = jest.fn();
const mockReload = jest.fn(async () => undefined);
const mockGet = jest.fn();
const mockServices = { http: { post: mockPost, get: mockGet } };
jest.mock('../../lib/services', () => ({ useServices: () => mockServices }));
jest.mock('../../lib/graph', () => ({ useGraph: () => ({ graph: { nodes: mockData.nodes || [], edges: [], metadata: {} }, reload: mockReload }) }));
jest.mock('../../lib/liveness', () => ({ useLiveness: () => ({ liveness: mockData.liveness || null }) }));
jest.mock('../../lib/vulnerabilities', () => ({ useVulnerabilities: () => ({ reload: mockReload }) }));
jest.mock('../../lib/attackPathsData', () => ({ useAttackPaths: () => ({ doc: { targets: mockData.targets }, reload: mockReload }) }));

import { DRAWER_TABS, DrawerTab } from '../../lib/drawer';
import { switch24 } from '../../lib/faceplate.fixtures';
import { AssetBlock } from '../vulnreport/AssetSections';
import { DeviceDetail } from './DeviceDetail';

const kev = { cve: 'CVE-2024-21762', score: 7.5, tier: 'P0', kev: true, severity: 'Critical', cvss: 9.8 };
const device: any = { ...switch24, firmware: '12.2(58)SE2', node_tier: 'P0', risk_score: 7.5, ovss_status: 'assessed', top_cves: [kev] };
const host: any = {
  node_id: 'endpoint:1', kind: 'endpoint', hostname: 'pc-1', role: 'host', discovery_method: 'wazuh', agent_id: '1', status: 'active',
  top_cves: [], vlan: 20, os: { name: 'Windows 11', version: '10.0', platform: 'windows', family: 'windows' }, ip: null, mac: null,
};
const root = document.createElement('div');
const show = (node: any, tab: DrawerTab = 'overview') =>
  act(() => {
    ReactDOM.render(<DeviceDetail node={node} onClose={() => {}} tab={tab} onTab={() => {}} />, root);
  });
const q = (subj: string) => document.querySelector(`[data-test-subj="${subj}"]`) as HTMLButtonElement;
// a list item's test subject may sit on its row
const item = (subj: string) => (q(subj).closest('button') || q(subj).querySelector('button') || q(subj)) as HTMLButtonElement;
const click = (el: HTMLElement) => act(async () => el.click());
const tooltip = async (anchor: Element) => {
  await act(async () => {
    Simulate.mouseOver(anchor);
    for (let i = 0; i < 50 && !document.querySelector('.euiToolTipPopover'); i++) await new Promise((done) => setTimeout(done, 100));
  });
  return document.querySelector('.euiToolTipPopover')!.textContent;
};
const header = () => document.querySelector('.euiFlyoutHeader')!;
const headings = () => Array.from(document.querySelectorAll('.euiFlyoutBody h3')).map((h) => h.firstChild!.textContent);
const rows = () => Array.from(document.querySelectorAll('.euiFlyoutBody .vmFields dt')).map((d) => d.textContent);
const value = (title: string) => {
  const at = Array.from(document.querySelectorAll('.euiFlyoutBody .vmFields dt')).find((d) => d.textContent === title)!;
  return at.nextElementSibling!.textContent;
};

beforeEach(() => {
  jest.clearAllMocks();
  mockPost.mockResolvedValue({});
  mockData.targets = [];
  mockData.liveness = null;
  document.body.appendChild(root);
});
afterEach(() => {
  act(() => {
    ReactDOM.unmountComponentAtNode(root);
  });
  document.body.innerHTML = '';
});

describe('Criticality, in the header', () => {
  const arrow = () => q('vmCriticality').querySelector('.euiButtonContent--iconRight svg');

  it('is there on every tab, with a down arrow', () => {
    for (const tab of Object.keys(DRAWER_TABS) as DrawerTab[]) {
      show(device, tab);
      expect(header().contains(q('vmCriticality'))).toBe(true);
      expect(q('vmCriticality').textContent).toBe('Criticality');
      expect(arrow()).not.toBeNull();
      expect(document.body.textContent).not.toMatch(/protect/i);
    }
  });

  it('its popover explains the levels, highest first, and sets one', async () => {
    show(device);
    await click(q('vmCriticality'));
    const menu = q('vmCriticalityMenu');
    expect(menu.querySelector('.euiPopoverTitle')!.textContent).toContain('Asset criticality');
    expect(menu.textContent).toContain("Raises this device's OVSS score and makes it a target on Attack paths.");
    expect(Array.from(menu.querySelectorAll('.euiListGroupItem')).map((i) => i.textContent)).toEqual([
      'HighSevere impact. Core network, database, domain controller.',
      'ModerateSerious impact. A department switch or file server.',
      'LowSmall impact. A test PC or a printer.',
    ]);
    expect(menu.querySelector('.euiListGroupItem-isActive')).toBeNull();
    expect(q('vmCriticalityUnmark')).toBeNull();
    expect(menu.querySelector('hr')).toBeNull();
    expect(await tooltip(menu.querySelector('.euiPopoverTitle .euiToolTipAnchor')!)).toBe(
      'The levels are the FIPS 199 impact levels. Their OVSS weights, used in the Dependency factor: High 1.0, Moderate 0.5, Low 0.25.'
    );
    await click(item('vmCriticality-high'));
    expect(mockPost).toHaveBeenCalledWith('/api/vulnmapper/targets', {
      body: JSON.stringify({ id: device.node_id, importance: 'high' }),
    });
    expect(mockReload).toHaveBeenCalledTimes(3);
  });

  it.each([
    ['high', 'High', 'danger'],
    ['moderate', 'Moderate', 'warning'],
    ['low', 'Low', 'text'],
  ])('shows and ticks a set level, and unmarks it: %s', async (importance, label, colour) => {
    mockData.targets = [{ id: device.node_id, importance }];
    show(device);
    expect(q('vmCriticality').textContent).toBe(`Criticality: ${label}`);
    expect(q('vmCriticality').className).toContain(`euiButton--${colour}`);
    expect(arrow()).not.toBeNull();
    await click(q('vmCriticality'));
    const active = q('vmCriticalityMenu').querySelectorAll('.euiListGroupItem-isActive');
    expect(active.length).toBe(1);
    expect(active[0].textContent).toMatch(new RegExp(`^${label}`));
    expect(q('vmCriticalityMenu').querySelector('hr')).not.toBeNull();
    await click(item('vmCriticalityUnmark'));
    expect(JSON.parse(mockPost.mock.calls[0][1].body)).toEqual({ id: device.node_id, importance: null });
  });

  it('stays open with the reason when it cannot save', async () => {
    mockPost.mockRejectedValue({ body: { message: 'A scan is running' } });
    show(device);
    await click(q('vmCriticality'));
    await click(item('vmCriticality-low'));
    expect(q('vmCriticalityError').textContent).toBe('A scan is running');
  });
});

describe('Connected through', () => {
  const lost = { ...host, ip: '192.168.10.10', placement: 'unplaced', placement_reason: 'outside' };
  const fw = { ...host, node_id: 'host:fw', hostname: 'fw', ip: '172.20.10.21', agent_id: null };
  const saved = { 'endpoint:1': { through: 'host:fw', name: 'fw' } };
  const open = async (node: any, placements: any = {}) => {
    mockData.nodes = [node, fw, { ...lost, node_id: 'endpoint:2', hostname: 'other' }];
    mockGet.mockResolvedValue(placements);
    await act(async () => show(node));
  };
  const note = () => q('vmConnectedThroughNote')?.textContent;
  const picked = () => q('vmConnectedThroughPick').textContent;

  it('an unplaced host says why, and can be put behind a node that is on the map', async () => {
    await open(lost);
    expect(header().contains(q('vmConnectedThrough'))).toBe(true);
    expect(q('vmUnplacedReason').textContent).toBe(
      'Its address is in no subnet of the devices the scan reached. It may be behind NAT. Use Connected through to place it.'
    );
    expect(q('vmConnectedThroughClear')).toBeNull();
    await click(q('vmConnectedThroughPick').querySelector('[data-test-subj="comboBoxToggleListButton"]') as HTMLElement);
    const options = Array.from(document.querySelectorAll<HTMLElement>('.euiComboBoxOption, .euiFilterSelectItem'));
    expect(options.map((o) => o.textContent)).toEqual(['fw (172.20.10.21)']); // not itself, nor another unplaced host
    mockPost.mockResolvedValue(saved);
    await click(options[0]);
    expect(mockPost).toHaveBeenCalledWith('/api/vulnmapper/placements', { body: JSON.stringify({ id: 'endpoint:1', through: 'host:fw' }) });
    expect(picked()).toContain('fw (172.20.10.21)');
    expect(note()).toBe('Saved. The next scan applies it.');
  });

  it('a host placed by hand shows it, and Clear takes it back', async () => {
    const { placement, placement_reason, ...rest } = lost;
    await open({ ...rest, behind_nat: { node_id: 'host:fw', outside_ip: '172.20.10.21', manual: true } }, saved);
    expect(value('Behind NAT')).toBe('Through fw, seen as 172.20.10.21 (set by hand)');
    expect(note()).toBeUndefined();
    mockPost.mockResolvedValue({});
    await click(q('vmConnectedThroughClear'));
    expect(JSON.parse(mockPost.mock.calls[0][1].body)).toEqual({ id: 'endpoint:1', through: null });
    expect(note()).toBe('Cleared. The next scan applies it.');
  });

  it('says so when the chosen node is gone', async () => {
    await open({ ...lost, placement_through: { node_id: 'host:x', name: 'old-fw', state: 'gone' } }, { 'endpoint:1': { through: 'host:x', name: 'old-fw' } });
    expect(note()).toBe('old-fw was not found in the last scan, so this host is not placed. Choose another.');
    expect(picked()).toContain('old-fw');
  });

  it('is not there for a placed host, one the scan found behind NAT, or a device', async () => {
    const { placement, placement_reason, ...placed } = lost;
    for (const n of [placed, { ...placed, behind_nat: { node_id: 'host:fw', outside_ip: '172.20.10.21', manual: false } }, device]) {
      await open(n);
      expect(q('vmConnectedThrough')).toBeNull();
    }
    expect(mockGet).not.toHaveBeenCalled();
  });
});

describe('a device NVD does not list', () => {
  const unlisted = {
    ...device, node_tier: null, risk_score: null, top_cves: [], ovss_status: 'Unassessed', ovss_reason: 'keyword match returned 0 CVEs',
    cve_lookup: { status: 'ok', match: 'keyword', product: 'HP Comware 5.20.99', cpe: null, source: 'nvd', fetched_at: null, stale: false, total: 0 },
  };
  const LINE = "NVD doesn't list HP Comware 5.20.99, so CVEs can't be checked for this firmware.";
  const TIP = 'Keyword match returned 0 CVEs; NVD has no CPE for this version.';

  it('the header: a badge, a line and the technical reason in the tooltip', async () => {
    show(unlisted);
    expect(q('vmDetailRisk').textContent).toBe('No CVE data');
    expect(q('vmUnscoredReason').textContent).toBe(LINE);
    expect(await tooltip(q('vmDetailRisk').querySelector('.euiToolTipAnchor')!)).toBe(TIP);
  });

  it('the Vulnerabilities tab says the same', () => {
    show(unlisted, 'vulnerabilities');
    expect(q('vmOvss').textContent).toContain('No CVE data');
    expect(q('vmNoCveList').textContent).toContain(LINE);
  });

  it('the report says the same', async () => {
    const none = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
    const report: any = {
      node: unlisted, name: 'sw', managed: true, onPath: false, level: 'none', cves: [], tiers: {},
      counts: { total: 0, confirmed: none, potential: none },
    };
    act(() => {
      ReactDOM.render(<AssetBlock report={report} cap={10} expandAll={false} />, root);
    });
    expect(q('vmAssetOvss').textContent).toMatch(/^No CVE data, exposure/);
    expect(root.querySelector('.vmNoCves')!.textContent).toBe(LINE);
    expect(await tooltip(q('vmAssetOvss').querySelector('.euiToolTipAnchor')!)).toBe(TIP);
  });
});

describe('the rest of the header', () => {
  it('says in words how the node was found, or nothing', () => {
    show(device);
    expect(header().textContent).toContain('Layer 3 switch, found by SNMP and LLDP');
    show(host);
    expect(header().textContent).toContain('Host, found by Wazuh');
    show({ ...device, discovery_method: 'new_code' });
    expect(header().textContent).not.toMatch(/new_code|found/i);
  });

  it('names what drives the tier, without the tier and score again', () => {
    show(device);
    expect(q('vmDetailRisk').textContent).toBe('P0, OVSS 7.5');
    expect(q('vmTierReason').textContent).toBe('Driven by CVE-2024-21762 (CISA KEV)');
  });
});

describe('the Overview tab', () => {
  it('a device: Ports first, Firmware for its OS, no tier', () => {
    show(device);
    expect(headings()).toEqual(['Ports', 'Device info']);
    expect(rows()).toContain('Firmware');
    expect(rows()).not.toContain('OS');
    expect(rows()).not.toContain('Tier');
    expect(value('Firmware')).toBe('12.2(58)SE2');
    show({ ...device, firmware: null });
    expect(value('Firmware')).toBe('Unknown');
  });

  it('without ports Device info comes first', () => {
    show({ ...device, ports: [], port_status: {} });
    expect(headings()).toEqual(['Device info', 'Ports']);
    show(host);
    expect(headings()).toEqual(['Device info']);
  });

  it.each(['overview', 'details'] as DrawerTab[])("a Wazuh host's vendor is its network card's, never its OS, and it has no model: %s", (tab) => {
    const agent = { ...host, mac: 'e4:a7:a0:25:ce:ad', vendor: 'windows', model: 'Microsoft Windows 11 Pro' };
    show({ ...agent, mac_type: 'global', mac_vendor: 'Intel Corporate' }, tab);
    expect(value('Vendor')).toBe('Intel Corporate');
    expect(rows()).not.toContain('Model');
    for (const mac_vendor of [null, undefined]) {
      show({ ...agent, mac_vendor }, tab);
      expect(value('Vendor')).toBe('Unknown');
    }
    expect(document.querySelector('.euiFlyoutBody')!.textContent).not.toMatch(/\bwindows\b/);
  });

  it('a device keeps its vendor and model, a host without an agent its model', () => {
    show(device);
    expect([value('Vendor'), value('Model')]).toEqual([device.vendor, device.model]);
    show({ ...host, agent_id: null, vendor: 'HP', model: 'LaserJet', mac_vendor: 'Hewlett Packard' });
    expect([value('Vendor'), value('Model')]).toEqual(['Hewlett Packard', 'LaserJet']);
  });

  it.each(['overview', 'details'] as DrawerTab[])('one Status row, with the liveness when it is on: %s', (tab) => {
    show(host, tab);
    expect(value('Status')).toBe('active');
    mockData.liveness = { enabled: true, nodes: { 'endpoint:1': { state: 'inactive', method: 'icmp', last_seen: null } } };
    show(host, tab);
    expect(rows().filter((r) => r === 'Status' || r === 'Liveness')).toEqual(['Status']);
    expect(value('Status')).toBe('Inactivelast seen never, via ping');
  });

  it('a host keeps its OS', () => {
    show(host);
    expect(value('OS')).toBe('Windows 11 10.0');
    expect(rows()).not.toContain('Firmware');
    expect(rows()).not.toContain('Tier');
  });
});

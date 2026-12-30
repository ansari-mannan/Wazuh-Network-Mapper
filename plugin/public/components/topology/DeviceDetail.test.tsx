/**
 * @jest-environment jsdom
 */
// The drawer's header (Protect, how it was found, what drives the tier) and its
// Overview tab.
import React from 'react';
import ReactDOM from 'react-dom';
import { act } from 'react-dom/test-utils';

// a whole drawer per step: slow on a loaded machine
jest.setTimeout(30000);

const mockData: any = {};
const mockPost = jest.fn();
const mockReload = jest.fn(async () => undefined);
jest.mock('../../lib/services', () => ({ useServices: () => ({ http: { post: mockPost } }) }));
jest.mock('../../lib/graph', () => ({ useGraph: () => ({ graph: { nodes: [], edges: [], metadata: {} }, reload: mockReload }) }));
jest.mock('../../lib/liveness', () => ({ useLiveness: () => ({ liveness: null }) }));
jest.mock('../../lib/vulnerabilities', () => ({ useVulnerabilities: () => ({ reload: mockReload }) }));
jest.mock('../../lib/attackPathsData', () => ({ useAttackPaths: () => ({ doc: { targets: mockData.targets }, reload: mockReload }) }));

import { DRAWER_TABS, DrawerTab } from '../../lib/drawer';
import { switch24 } from '../../lib/faceplate.fixtures';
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
const header = () => document.querySelector('.euiFlyoutHeader')!;
const rows = () => Array.from(document.querySelectorAll('.euiFlyoutBody .vmFields dt')).map((d) => d.textContent);
const value = (title: string) => {
  const at = Array.from(document.querySelectorAll('.euiFlyoutBody .vmFields dt')).find((d) => d.textContent === title)!;
  return at.nextElementSibling!.textContent;
};

beforeEach(() => {
  jest.clearAllMocks();
  mockPost.mockResolvedValue({});
  mockData.targets = [];
  document.body.appendChild(root);
});
afterEach(() => {
  act(() => {
    ReactDOM.unmountComponentAtNode(root);
  });
  document.body.innerHTML = '';
});

describe('Protect, in the header', () => {
  it('is there on every tab, and its card is gone', () => {
    for (const tab of Object.keys(DRAWER_TABS) as DrawerTab[]) {
      show(device, tab);
      expect(header().contains(q('vmProtect'))).toBe(true);
      expect(q('vmProtect').textContent).toBe('Protect');
      expect(q('vmProtect').querySelector('svg')).not.toBeNull();
      expect(document.querySelector('.euiFlyoutBody')!.textContent).not.toContain('Protect');
    }
  });

  it('its popover sets a level, as before, and closes', async () => {
    show(device);
    await click(q('vmProtect'));
    expect(['low', 'moderate', 'high'].map((l) => item(`vmProtect-${l}`).textContent)).toEqual(['Low', 'Moderate', 'High']);
    expect(item('vmUnprotect').disabled).toBe(true);
    await click(item('vmProtect-high'));
    expect(mockPost).toHaveBeenCalledWith('/api/vulnmapper/targets', {
      body: JSON.stringify({ id: device.node_id, importance: 'high' }),
    });
    expect(mockReload).toHaveBeenCalledTimes(3);
    expect(q('vmProtect').getAttribute('aria-label')).toBe('Protect this asset');
  });

  it.each([
    ['high', 'High', 'danger'],
    ['moderate', 'Moderate', 'warning'],
    ['low', 'Low', 'text'],
  ])('shows a set level: %s', async (importance, label, colour) => {
    mockData.targets = [{ id: device.node_id, importance }];
    show(device);
    expect(q('vmProtect').textContent).toBe(label);
    expect(q('vmProtect').className).toContain(`euiButton--${colour}`);
    await click(q('vmProtect'));
    await click(item('vmUnprotect'));
    expect(JSON.parse(mockPost.mock.calls[0][1].body)).toEqual({ id: device.node_id, importance: null });
  });

  it('stays open with the reason when it cannot save', async () => {
    mockPost.mockRejectedValue({ body: { message: 'A scan is running' } });
    show(device);
    await click(q('vmProtect'));
    await click(item('vmProtect-low'));
    expect(q('vmProtectError').textContent).toBe('A scan is running');
  });
});

describe('the rest of the header', () => {
  it('says in words how the node was found, or nothing', () => {
    show(device);
    expect(header().textContent).toContain('Layer 3 switch, Found by SNMP and LLDP');
    show({ ...device, discovery_method: 'new_code' });
    expect(header().textContent).not.toMatch(/new_code|Found/);
  });

  it('names what drives the tier, without the tier and score again', () => {
    show(device);
    expect(q('vmDetailRisk').textContent).toBe('P0, OVSS 7.5');
    expect(q('vmTierReason').textContent).toBe('Driven by CVE-2024-21762 (CISA KEV)');
  });
});

describe('the Overview tab', () => {
  it('a device: At a glance first, Firmware for its OS, no tier', () => {
    show(device);
    expect(Array.from(document.querySelectorAll('.euiFlyoutBody h3')).map((h) => h.textContent)).toEqual(['At a glance', 'Ports']);
    expect(rows()).toContain('Firmware');
    expect(rows()).not.toContain('OS');
    expect(rows()).not.toContain('Tier');
    expect(value('Firmware')).toBe('12.2(58)SE2');
    show({ ...device, firmware: null });
    expect(value('Firmware')).toBe('Unknown');
  });

  it('a host keeps its OS', () => {
    show(host);
    expect(value('OS')).toBe('Windows 11 10.0');
    expect(rows()).not.toContain('Firmware');
    expect(rows()).not.toContain('Tier');
  });
});

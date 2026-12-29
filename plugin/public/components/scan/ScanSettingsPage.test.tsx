/**
 * @jest-environment jsdom
 */
import React from 'react';
import ReactDOM from 'react-dom';
import { act, Simulate } from 'react-dom/test-utils';
import { Router } from 'react-router-dom';
import { createMemoryHistory } from 'history';

// nmap answers from mockNmap; every other panel's request stays pending
let mockNmap: any = { available: false, version: null };
const mockAsked: any[] = [];
let mockScan: any = { status: 'idle', defaults: { nmapUnmanaged: true } };
const mockStart = jest.fn();
// one object, as the real services context gives
const mockServices: any = {
  http: {
    get: (url: string, opts: any) => {
      if (url !== '/api/vulnmapper/nmap') return new Promise(() => undefined);
      mockAsked.push(opts?.query);
      return Promise.resolve(mockNmap);
    },
  },
  history: createMemoryHistory({ initialEntries: ['/scan'] }),
};
jest.mock('../../lib/services', () => ({ useServices: () => mockServices }));
jest.mock('../../lib/scan', () => ({
  useScan: () => ({ scan: mockScan, start: mockStart }),
  backgroundScanText: () => '',
}));
jest.mock('../../lib/graph', () => ({ useGraph: () => ({ graph: null, fileTime: null }) }));

import { ScanSettingsPage, tabOf } from './ScanSettingsPage';

const page = () => (
  <Router history={mockServices.history}>
    <ScanSettingsPage />
  </Router>
);

const flush = () => act(async () => undefined);

it('disables the nmap switch with the install note when nmap is missing, and Check again re-asks', async () => {
  const root = document.createElement('div');
  document.body.appendChild(root);
  act(() => {
    ReactDOM.render(page(), root);
  });
  await flush();
  const toggle = () => root.querySelector('[data-test-subj="vmNmapUnmanaged"]') as HTMLButtonElement;
  expect(toggle().disabled).toBe(true);
  expect(toggle().getAttribute('aria-checked')).toBe('false');
  const note = root.querySelector('[data-test-subj="vmNmapMissing"]')!;
  expect(note.textContent).toContain('nmap is not installed on the Wazuh server');
  expect(note.textContent).toContain('Ask an admin to run: sudo apt install nmap (or dnf install nmap)');
  expect(root.querySelector('[data-test-subj="vmNmapCopy"]')).not.toBeNull();

  // a scan started now does not ask for nmap, even though the default is on
  Simulate.click(root.querySelector('[data-test-subj="vmRunScan"]')!);
  expect(mockStart.mock.calls[0][1]).toMatchObject({ nmapUnmanaged: false, skipWifiClients: false });
  act(() => (root.querySelector('[data-test-subj="vmSkipWifiClients"]') as HTMLElement).click());
  Simulate.click(root.querySelector('[data-test-subj="vmRunScan"]')!);
  expect(mockStart.mock.calls[1][1].skipWifiClients).toBe(true);

  mockNmap = { available: true, version: '7.80' };
  Simulate.click(root.querySelector('[data-test-subj="vmNmapCheckAgain"]')!);
  await flush();
  expect(mockAsked).toEqual([{ refresh: false }, { refresh: true }]);
  expect(root.querySelector('[data-test-subj="vmNmapMissing"]')).toBeNull();
  expect(toggle().disabled).toBe(false);
  expect(toggle().getAttribute('aria-checked')).toBe('true');
  expect(root.querySelector('[data-test-subj="vmNmapVersion"]')!.textContent).toBe('(nmap 7.80)');
  act(() => {
    ReactDOM.unmountComponentAtNode(root);
  });
});

describe('tabs', () => {
  const root = document.createElement('div');
  const q = (subj: string) => root.querySelector(`[data-test-subj="${subj}"]`) as HTMLElement;
  const render = () => act(() => {
    ReactDOM.render(page(), root);
  });
  beforeAll(() => document.body.appendChild(root));
  afterAll(() => {
    ReactDOM.unmountComponentAtNode(root);
    root.remove();
  });

  it('reads the tab from the URL; a link to one scan opens the history', () => {
    expect(['?tab=schedule', '?tab=nope', '', '?history=x', '?tab=run&history=x'].map(tabOf)).toEqual([
      'schedule', 'run', 'run', 'history', 'run',
    ]);
  });

  it('each tab has its own panels, goes in the URL, and leaves the form as it was', async () => {
    render();
    await flush();
    const selected = () => root.querySelector('[role="tab"][aria-selected="true"]')!.textContent;
    act(() => Simulate.change(q('vmCommunity'), { target: { value: 'typed' } } as any));
    for (const [tab, panels] of [
      ['schedule', ['vmSchedule']],
      ['credentials', ['vmNvdKey']],
      ['history', ['vmScanHistory']],
      ['danger', ['vmDangerZone']],
    ] as Array<[string, string[]]>) {
      act(() => q(`vmScanTab-${tab}`).click());
      expect(mockServices.history.location.search).toBe(`?tab=${tab}`);
      for (const p of panels) expect(q(p)).not.toBeNull();
      expect(q('vmRunScan')).toBeNull();
    }
    act(() => mockServices.history.goBack());
    expect(selected()).toBe('History');
    act(() => q('vmScanTab-run').click());
    expect((q('vmCommunity') as HTMLInputElement).value).toBe('typed');
  });

  it('a running scan spins on its tab, whichever is open', () => {
    act(() => q('vmScanTab-history').click());
    expect(q('vmScanTabRunning')).toBeNull();
    mockScan = { status: 'running', trigger: 'scheduled' };
    render();
    expect(q('vmScanTab-run').contains(q('vmScanTabRunning'))).toBe(true);
  });
});

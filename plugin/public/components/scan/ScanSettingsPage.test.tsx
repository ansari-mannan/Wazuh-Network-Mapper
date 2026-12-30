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
  useScan: () => ({ scan: mockScan, start: mockStart, refresh: async () => {} }),
  backgroundScanText: () => '',
}));
let mockGraph: any = null;
jest.mock('../../lib/graph', () => ({ useGraph: () => ({ graph: mockGraph, fileTime: null, reload: async () => {} }) }));

import { ScanSettingsPage, startLine, tabOf } from './ScanSettingsPage';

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
  expect(note.textContent).toContain('Ask an admin to run sudo apt install nmap or sudo dnf install nmap there.');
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
  expect(root.querySelector('[data-test-subj="vmNmapVersion"]')!.textContent).toBe('nmap 7.80 is installed on the server.');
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
    expect(['?tab=schedule', '?tab=nope', '', '?history=x', '?tab=run&history=x', '?tab=danger', '?tab=constructor'].map(tabOf)).toEqual([
      'schedule', 'run', 'run', 'history', 'run', 'run', 'run',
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
    ] as Array<[string, string[]]>) {
      act(() => q(`vmScanTab-${tab}`).click());
      expect(mockServices.history.location.search).toBe(`?tab=${tab}`);
      for (const p of panels) expect(q(p)).not.toBeNull();
      expect(q('vmRunScan')).toBeNull();
    }
    act(() => mockServices.history.goBack());
    expect(selected()).toBe('Credentials');
    act(() => q('vmScanTab-run').click());
    expect((q('vmCommunity') as HTMLInputElement).value).toBe('typed');
  });

  it('has four tabs', () => {
    expect(Array.from(root.querySelectorAll('[role="tab"]')).map((t) => t.textContent)).toEqual([
      'Run a scan', 'Schedule', 'Credentials', 'History',
    ]);
  });

  it('the bar holds the community, the button and a short status', () => {
    const status = () => q('vmRunStatus').textContent;
    expect(q('vmRunBar').contains(q('vmCommunity'))).toBe(true);
    expect(q('vmRunBar').contains(q('vmRunScan'))).toBe(true);
    expect(status()).toContain('No scan has run since the server started.');
    expect(status()).toContain('There is no map yet.');
    mockGraph = {
      nodes: [{}, {}, {}], edges: [{}],
      metadata: { scan_time: '2026-12-30T09:00:00Z', snmp: { entered: ['a'], server: ['b', 'c'] }, warnings: [{ type: 'snmp_fallback', devices: ['sw1', 'sw2'] }] },
    };
    mockScan = { ...mockScan, finishedAt: '2026-12-30T09:00:00Z' };
    render();
    expect(status()).toMatch(/Last scan completed at .*2026/);
    expect(status()).toMatch(/The map has 3 nodes and 1 link, scanned .*2026/);
    expect(status()).toContain("SNMP fell back to the server's community on 2 devices.");
    expect(q('vmRunSpinner')).toBeNull();
    mockScan = { status: 'running', trigger: 'manual', stage: 'Crawling the network', startedAt: '2026-12-30T10:00:00Z' };
    render();
    expect(q('vmRunSpinner')).not.toBeNull();
    expect(status()).toContain('Crawling the network…');
    expect(q('vmRunScan').textContent).toContain('Scanning…');
    mockScan = { status: 'idle', defaults: {} };
    render();
  });

  it('three cards hold the options, each with one plain line', () => {
    const options = (card: string) => Array.from(q(card).querySelectorAll('.euiSwitch__label')).map((l) => l.textContent);
    // the last thing on the scope card, as text
    expect(q('vmCardScope').lastElementChild!.contains(q('vmSeeds'))).toBe(true);
    expect(q('vmSeeds').textContent).toBe("Starts at the server's gateway and follows the cables from there.");
    expect(q('vmCardScope').querySelectorAll('input')).toHaveLength(0);
    // one grid sized by the page, not columns sized by the window
    expect(q('vmCardScope').parentElement!.className).toBe('vmScanCards');
    expect(options('vmCardScope')).toEqual(['Skip Wi-Fi clients', 'Replace map if no device answers']);
    expect(q('vmCardChecks').textContent).toContain('Off by default');
    expect(options('vmCardChecks')).toEqual(['Try default SNMP names', 'Check telnet and web admin', 'Ask unmanaged hosts by SNMP']);
    expect(options('vmCardNmap')).toEqual(['Scan unmanaged hosts', 'Fresh scan']);
    expect((q('vmFreshServiceScan') as HTMLButtonElement).disabled).toBe(true); // until nmap is asked for
    act(() => q('vmNmapUnmanaged').click());
    expect((q('vmFreshServiceScan') as HTMLButtonElement).disabled).toBe(false);
    const help = Array.from(root.querySelectorAll('.euiFormHelpText')).map((h) => h.textContent!);
    expect(help).toHaveLength(8);
    for (const line of help) expect(line).not.toMatch(/[;:()–—]| - /);
  });

  it('"Starts at" lists the gateways that answered, unless vulnmapper.seeds is set', () => {
    const before = mockGraph;
    mockGraph = { ...before, metadata: { ...before.metadata, seeds: [{ ip: '10.222.119.45', answered: false }, { ip: '172.20.40.254', answered: true }] } };
    render();
    expect(q('vmSeeds').textContent).toBe('Starts at 172.20.40.254 and follows the cables from there.');
    mockScan = { ...mockScan, seeds: ['172.20.99.1'] };
    render();
    expect(q('vmSeeds').textContent).toBe('Starts at 172.20.99.1 and follows the cables from there.');
    mockScan = { status: 'idle', defaults: {} };
    mockGraph = before;
    render();
  });

  it('Reset scan data is closed at the bottom until opened, and still asks for RESET', () => {
    const section = q('vmResetSection');
    expect(section.parentElement!.lastElementChild).toBe(section);
    expect(section.querySelector('button')!.getAttribute('aria-expanded')).toBe('false');
    expect(q('vmReset')).toBeNull();
    act(() => section.querySelector('button')!.click());
    act(() => q('vmReset').click());
    const run = document.querySelector('[data-test-subj="vmResetRun"]') as HTMLButtonElement;
    expect(run.disabled).toBe(true);
    act(() => Simulate.change(document.querySelector('[data-test-subj="vmResetConfirm"]')!, { target: { value: 'RESET' } } as any));
    expect(run.disabled).toBe(false);
    act(() => (document.querySelector('.euiModal__closeIcon') as HTMLElement).click());
  });

  it('Credentials says which community the last scan used, and has no field for one', () => {
    act(() => q('vmScanTab-credentials').click());
    expect(q('vmGraphCredentials').textContent).toContain("The community you typed, on 1 of 3 devices. The scan fell back to the server's on 2.");
    expect(q('vmGraphCredentials').textContent).toContain('Connection security');
    expect(q('vmCommunity')).toBeNull();
    act(() => q('vmScanTab-run').click());
  });

  it('a running scan spins on its tab, whichever is open', () => {
    act(() => q('vmScanTab-history').click());
    expect(q('vmScanTabRunning')).toBeNull();
    mockScan = { status: 'running', trigger: 'scheduled' };
    render();
    expect(q('vmScanTab-run').contains(q('vmScanTabRunning'))).toBe(true);
  });
});

it('names the seeds the crawl starts at', () => {
  expect(startLine(['172.20.40.1'])).toBe('Starts at 172.20.40.1 and follows the cables from there.');
  expect(startLine(['a', 'b', 'c'])).toBe('Starts at a, b and c and follows the cables from there.');
});

it('pins the bar only above 768 px', () => {
  const root = document.createElement('div');
  const real = window.innerWidth;
  const resize = (width: number) =>
    act(() => {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: width });
      window.dispatchEvent(new Event('resize'));
    });
  mockServices.history.push('/scan?tab=run');
  act(() => {
    ReactDOM.render(page(), root);
  });
  const pinned = () => root.querySelector('[data-test-subj="vmRunBar"]')!.className.includes('vmRunBar--pinned');
  resize(1024);
  expect(pinned()).toBe(true);
  resize(768);
  expect(pinned()).toBe(false);
  resize(real);
  ReactDOM.unmountComponentAtNode(root);
});

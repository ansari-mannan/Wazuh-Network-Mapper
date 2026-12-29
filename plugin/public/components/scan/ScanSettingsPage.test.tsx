/**
 * @jest-environment jsdom
 */
import React from 'react';
import ReactDOM from 'react-dom';
import { act, Simulate } from 'react-dom/test-utils';

// nmap answers from mockNmap; every other panel's request stays pending
let mockNmap: any = { available: false, version: null };
const mockAsked: any[] = [];
const mockStart = jest.fn();
// one object, as the real services context gives
const mockServices = {
  http: {
    get: (url: string, opts: any) => {
      if (url !== '/api/vulnmapper/nmap') return new Promise(() => undefined);
      mockAsked.push(opts?.query);
      return Promise.resolve(mockNmap);
    },
  },
  history: { push: () => undefined },
};
jest.mock('../../lib/services', () => ({ useServices: () => mockServices }));
jest.mock('../../lib/scan', () => ({
  useScan: () => ({ scan: { status: 'idle', defaults: { nmapUnmanaged: true } }, start: mockStart }),
  backgroundScanText: () => '',
}));
jest.mock('../../lib/graph', () => ({ useGraph: () => ({ graph: null, fileTime: null }) }));

import { ScanSettingsPage } from './ScanSettingsPage';

const flush = () => act(async () => undefined);

it('disables the nmap switch with the install note when nmap is missing, and Check again re-asks', async () => {
  const root = document.createElement('div');
  document.body.appendChild(root);
  act(() => {
    ReactDOM.render(<ScanSettingsPage />, root);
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
  expect(mockStart.mock.calls[0][1].nmapUnmanaged).toBe(false);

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

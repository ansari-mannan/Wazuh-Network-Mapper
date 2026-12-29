/**
 * @jest-environment jsdom
 */
import React from 'react';
import ReactDOM from 'react-dom';
import { act } from 'react-dom/test-utils';

const graph = {
  nodes: [],
  edges: [],
  metadata: {
    warnings: [{ type: 'snmp_fallback', devices: ['CYFOR-HP-Switch', 'L2-Switch'] }],
    snmp: { entered: ['device:a'], server: ['device:b', 'device:c'] },
  },
};
let mockState: any = { graph, loading: false, error: null, noGraph: false, reload: async () => {} };
jest.mock('../../lib/graph', () => ({ useGraph: () => mockState }));
jest.mock('../../lib/services', () => ({ useServices: () => ({ history: { push: () => {} } }) }));
jest.mock('./SinceLastScan', () => ({ SinceLastScan: () => <i data-test-subj="vmSinceLastScan" /> }));
jest.mock('./SummaryPanels', () => ({ SummaryPanels: () => null }));
jest.mock('../layout/ThemeToggle', () => ({ ThemeToggle: () => null }));

import { Overview } from './Overview';

it('lists an SNMP fallback in the warnings callout, without a dismiss button', () => {
  const root = document.createElement('div');
  act(() => {
    ReactDOM.render(<Overview />, root);
  });
  const callout = root.querySelector('[data-test-subj="vmScanWarnings"]');
  expect(callout?.textContent).toContain(
    "The community you entered didn't work on CYFOR-HP-Switch, L2-Switch; the server's SNMP settings were used for them."
  );
  expect(callout?.querySelector('button')).toBeNull();
  ReactDOM.unmountComponentAtNode(root);
});

it('notes skipped Wi-Fi clients apart from the warnings', () => {
  mockState = { ...mockState, graph: { ...graph, metadata: { warnings: [{ type: 'wifi_skipped', access_points: ['AP1'] }] } } };
  const root = document.createElement('div');
  act(() => {
    ReactDOM.render(<Overview />, root);
  });
  expect(root.querySelector('[data-test-subj="vmWifiSkipped"]')!.textContent).toBe('Wi-Fi clients were skipped in this scan');
  expect(root.querySelector('[data-test-subj="vmScanWarnings"]')).toBeNull();
  ReactDOM.unmountComponentAtNode(root);
});

it('shows a neutral empty state, not an error, before the first scan', () => {
  mockState = { graph: null, loading: false, error: null, noGraph: true, reload: async () => {} };
  const root = document.createElement('div');
  act(() => {
    ReactDOM.render(<Overview />, root);
  });
  const empty = root.querySelector('[data-test-subj="vmNoScanYet"]');
  expect(empty?.textContent).toContain('No scan yet');
  expect(empty?.textContent).toContain('Run one from Scan settings.');
  expect(empty?.querySelector('button')?.textContent).toBe('Scan settings');
  expect(root.textContent).not.toContain('Could not load the graph');
  // the history may outlive a reset; what it last said is about no map now
  expect(root.querySelector('[data-test-subj="vmSinceLastScan"]')).toBeNull();
  ReactDOM.unmountComponentAtNode(root);
});

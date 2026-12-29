/**
 * @jest-environment jsdom
 */
// Every count of the Overview opens the map on the nodes it counts.
import React from 'react';
import ReactDOM from 'react-dom';
import { act } from 'react-dom/test-utils';
import labGraph from '../../../test/fixtures/lab.graph.json';
import { GraphResponse } from '../../../common';
import { filterGroups, readFilters, shownNodes } from '../../lib/mapFilters';

const mockPushed: string[] = [];
jest.mock('../../lib/services', () => ({
  useServices: () => ({
    history: { push: (url: string) => mockPushed.push(url), createHref: (to: any) => `/app/vulnmapper${to.pathname}${to.search}` },
  }),
}));
import { SummaryPanels } from './SummaryPanels';

const graph = labGraph as unknown as GraphResponse;
const groups = filterGroups(graph, null);
const root = document.createElement('div');
beforeAll(() => {
  document.body.appendChild(root);
  act(() => {
    ReactDOM.render(<SummaryPanels graph={graph} />, root);
  });
});

const ALL = 'status=up,offline,discovered';
it.each([
  [/^\d+ P1 assets/, `/topology?${ALL}&tier=p1`],
  [/^\d+ Unassessed assets/, `/topology?${ALL}&tier=unassessed`],
  [/^\d+ Layer 3 switch/, `/topology?role=l3-switch&${ALL}`],
  [/^\d+ Access point/, `/topology?role=access-point&${ALL}`],
  [/^\d+ active/, `/topology?${ALL}&state=active`],
  [/^\d+ discovered/, `/topology?${ALL}&state=discovered`],
  [/^\d+ managed hosts/, `/topology?${ALL}&agent=managed`],
  [/^\d+ unmanaged hosts/, `/topology?${ALL}&agent=unmanaged`],
  [/^\d+ medium findings/, `/topology?${ALL}&finding=medium`],
])('%s opens %s', (label, url) => {
  const link = Array.from(root.querySelectorAll('a')).find((a) => label.test(a.getAttribute('aria-label') || ''))!;
  expect(link.getAttribute('href')).toBe(`/app/vulnmapper${url}`);
  act(() => link.click());
  expect(mockPushed.pop()).toBe(url);

  const shown = shownNodes(graph, readFilters(url.split('?')[1], groups), null, new Map(), new Set(), new Set());
  const count = (kind: string) => graph.nodes.filter((n) => n.kind === kind && shown.has(n.node_id)).length;
  // a finding count is of findings, not of the devices that have them; a tier's
  // is of hosts and devices, and the map narrows only the hosts
  if (url.includes('finding')) expect([count('device') > 0, count('endpoint')]).toEqual([true, 0]);
  else if (url.includes('role')) expect(shown.size).toBe(Number(link.textContent));
  else {
    expect(count('device')).toBe(5);
    if (!url.includes('tier')) expect(count('endpoint')).toBe(Number(link.textContent));
  }
});

it('a count of none is no link', () => {
  const zeros = Array.from(root.querySelectorAll('a')).filter((a) => a.textContent === '0');
  expect(zeros).toEqual([]);
});

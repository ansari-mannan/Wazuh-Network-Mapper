/**
 * @jest-environment jsdom
 */
// Every count of the Overview opens the map on the nodes it counts.
import React from 'react';
import ReactDOM from 'react-dom';
import { act } from 'react-dom/test-utils';
import labGraph from '../../../test/fixtures/lab.graph.json';
import { GraphResponse } from '../../../common';
import { filterGroups, readFilters, shownNodes, uplinks } from '../../lib/mapFilters';
import { riskStats } from '../../lib/stats';
import { inferLinks, mapRoot } from '../topology/layout';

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

const ALL = 'status=up,offline,discovered&placement=unplaced';
it.each([
  [/^\d+ P1 assets/, `/topology?${ALL}&tier=p1`],
  [/^\d+ assets with no CVE data/, `/topology?${ALL}&tier=unassessed`],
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
  // a finding count is of findings, not of the devices that have them
  if (url.includes('finding')) expect([count('device') > 0, count('endpoint')]).toEqual([true, 0]);
  else if (/role|tier/.test(url)) expect(shown.size).toBe(Number(link.textContent));
  else expect([count('device'), count('endpoint')]).toEqual([5, Number(link.textContent)]);
});

it('a count of none is no link', () => {
  const zeros = Array.from(root.querySelectorAll('a')).filter((a) => a.textContent === '0');
  expect(zeros).toEqual([]);
});

it('the P0 link shows exactly the P0 nodes, faded devices linking them', () => {
  const search = '?status=up,offline,discovered&placement=unplaced&tier=p0';
  const up = uplinks(graph, mapRoot(graph), [...graph.edges, ...inferLinks(graph)]);
  const shown = shownNodes(graph, readFilters(search, groups), null, up, new Set(), new Set());
  const names = (why: string) => graph.nodes.filter((n) => shown.get(n.node_id) === why).map((n) => n.hostname || n.ip);
  expect(names('match')).toEqual(['L3-Switch', 'db-01']);
  expect(names('link')).toEqual(['172.20.100.1']); // the firewall above the switch
  expect(shown.size).toBe(3);
});

it('the panel counts each tier as the tiles do', () => {
  const { levels, unassessed } = riskStats(graph);
  const tiers = groups.find((g) => g.id === 'tier')!.options;
  expect(tiers.map((o) => [o.label, o.count])).toEqual([...levels.map((l) => [l.label, l.value]), ['No CVE data', unassessed]]);
});

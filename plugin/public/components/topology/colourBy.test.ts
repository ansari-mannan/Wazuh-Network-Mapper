/**
 * @jest-environment jsdom
 */
import { GraphResponse } from '../../../common';
import { bubbleColour, colourLegend, nodeColour, vlanColour } from './colourBy';
import { borderForLevel } from './nodeStyle';

const n = (extra: Record<string, unknown>): any => ({ node_id: 'x', kind: 'endpoint', status: 'active', ...extra });

it('Risk is the outline the map always had', () => {
  expect(nodeColour('risk', n({ node_tier: 'P0' }), null)).toEqual(borderForLevel('P0'));
  const device = n({ kind: 'device', node_tier: 'P3', config_summary: { findings: { high: 1, medium: 0, low: 0, advisory: 0 } } });
  expect(nodeColour('risk', device, null)).toEqual(borderForLevel('high'));
});

it('Status: up green, offline grey, discovered amber', () => {
  const of = (status: string) => nodeColour('status', n({ status, agent_id: '1' }), null).color;
  expect([of('active'), of('disconnected'), of('discovered')]).toEqual(['#22c55e', '#9ca3af', '#f59e0b']);
});

it('VLANs in steps of ten differ, and one keeps its colour', () => {
  const tens = Array.from({ length: 10 }, (_, i) => vlanColour(10 * (i + 1)));
  expect(new Set(tens).size).toBe(10);
  expect(nodeColour('vlan', n({ vlan: 20 }), null).color).toBe(vlanColour(20));
  expect(nodeColour('vlan', n({ wifi: { vlan: 20 } }), null).color).toBe(vlanColour(20));
});

it('OS families differ', () => {
  const of = (family: string) => nodeColour('os', n({ os: { family } }), null).color;
  expect(new Set(['windows', 'linux', 'macos', 'network', 'other', 'unknown'].map(of)).size).toBe(6);
});

it('a bubble takes its riskiest host, or the colour its hosts share', () => {
  expect(bubbleColour('risk', [n({}), n({ node_tier: 'P2' }), n({ node_tier: 'P1' })], null)).toEqual(borderForLevel('P1'));
  expect(bubbleColour('vlan', [n({ vlan: 20 }), n({ vlan: 20 })], null).color).toBe(vlanColour(20));
  expect([vlanColour(20), vlanColour(30)]).not.toContain(bubbleColour('vlan', [n({ vlan: 20 }), n({ vlan: 30 })], null).color);
});

it('the legend follows the mode', () => {
  const graph = { nodes: [n({ vlan: 30, os: { family: 'linux' } }), n({ vlan: 4 }), n({ kind: 'device' })], edges: [], metadata: {} } as GraphResponse;
  const labels = (by: any) => colourLegend(by, graph).map((e) => e.label);
  expect(labels('risk')).toEqual(['P0', 'P1', 'P2', 'P3', 'Not assessed']);
  expect(labels('status')).toEqual(['Up', 'Offline', 'Discovered']);
  expect(labels('os')).toEqual(['Linux', 'Network', 'Unknown']);
  expect(labels('vlan')).toEqual(['VLAN 4', 'VLAN 30', 'No VLAN']);
});

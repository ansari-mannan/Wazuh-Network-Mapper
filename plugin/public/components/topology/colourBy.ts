// "Colour by": what a node's outline (and its dot on the minimap) stands for.
// The tier badges, the liveness dot and a highlighted route keep their colours.
import { euiPaletteColorBlind } from '@elastic/eui';
import { GraphNode, GraphResponse, LivenessResponse, OsFamily } from '../../../common';
import { findingsBadge } from '../../lib/findingsBadge';
import { statusOf, vlanOf } from '../../lib/mapFilters';
import { NODE_LEVEL_META, nodeLevel, tierRank, TIERS } from '../../lib/risk';
import { themeVars } from '../../lib/theme';
import { borderForLevel, RiskBorder } from './nodeStyle';

export const COLOUR_BY = { risk: 'Risk', status: 'Status', os: 'OS family', vlan: 'VLAN' };
export type ColourBy = keyof typeof COLOUR_BY;

const NEUTRAL = themeVars.euiColorMediumShade;
const PALETTE = euiPaletteColorBlind();

const STATUS = {
  up: { label: 'Up', color: '#22c55e' },
  offline: { label: 'Offline', color: '#9ca3af' },
  discovered: { label: 'Discovered', color: '#f59e0b' },
};
const OS: Record<OsFamily, { label: string; color: string }> = {
  windows: { label: 'Windows', color: PALETTE[1] },
  linux: { label: 'Linux', color: PALETTE[7] },
  macos: { label: 'macOS', color: PALETTE[3] },
  network: { label: 'Network', color: PALETTE[0] },
  other: { label: 'Other', color: PALETTE[5] },
  unknown: { label: 'Unknown', color: NEUTRAL },
};
const osOf = (n: GraphNode) => OS[n.os?.family || (n.kind === 'device' ? 'network' : 'unknown')] || OS.unknown;

/**
 * The same colour for a VLAN in every scan. Spread so that 10, 20, 30 … 100
 * all differ.
 * shortcut: ten colours, so two VLANs of a network can share one; the box and
 * the filter names tell them apart.
 */
export const vlanColour = (vlan: number): string => PALETTE[(7 * vlan + Math.floor(vlan / 10)) % PALETTE.length];

export function nodeColour(by: ColourBy, n: GraphNode, liveness: LivenessResponse | null | undefined): RiskBorder {
  // At-a-glance risk = the more severe of the OVSS tier and the worst config
  // finding, so a calm tier never hides a high finding (see nodeLevel).
  if (by === 'risk') return borderForLevel(nodeLevel(n, findingsBadge(n)?.severity ?? null));
  if (by === 'status') return { color: STATUS[statusOf(n, liveness)].color, width: 2 };
  if (by === 'os') return { color: osOf(n).color, width: 2 };
  const vlan = vlanOf(n);
  return { color: vlan === null ? NEUTRAL : vlanColour(vlan), width: 2 };
}

/** A bubble's: its riskiest host's, else the colour all its hosts share, else neutral. */
export function bubbleColour(by: ColourBy, hosts: GraphNode[], liveness: LivenessResponse | null | undefined): RiskBorder {
  if (by === 'risk') {
    return nodeColour(by, hosts.reduce((a, b) => (tierRank(b.node_tier) > tierRank(a.node_tier) ? b : a)), liveness);
  }
  const colours = new Set(hosts.map((h) => nodeColour(by, h, liveness).color));
  return { color: colours.size === 1 ? [...colours][0] : NEUTRAL, width: 2 };
}

/** What the colours mean; for VLANs and OS families, those in this graph. */
export function colourLegend(by: ColourBy, graph: GraphResponse): Array<{ label: string; color: string }> {
  if (by === 'risk') return [...TIERS, 'none' as const].map((level) => NODE_LEVEL_META[level]);
  if (by === 'status') return Object.values(STATUS);
  if (by === 'os') return Object.values(OS).filter((o) => graph.nodes.some((n) => osOf(n) === o));
  const vlans = new Set(graph.nodes.map(vlanOf));
  return [
    ...[...vlans].filter((v): v is number => v !== null).sort((a, b) => a - b).map((v) => ({ label: `VLAN ${v}`, color: vlanColour(v) })),
    ...(vlans.has(null) ? [{ label: 'No VLAN', color: NEUTRAL }] : []),
  ];
}

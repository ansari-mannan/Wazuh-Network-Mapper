// Where a host sits when no switch lists it, in plain words, for the drawer and
// the Attack paths page. No theme imports: unit tested.
import { EndpointNode, GraphNode, PlacementsFile } from '../../common';

const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

const REASONS: Record<string, string> = {
  outside: 'Its address is in no subnet of the devices the scan reached.',
  not_in_switch_tables: 'No switch or access point lists this host in its tables.',
};

/** A host the scan could not place: it has no link, and is drawn only on request. */
export const isUnplaced = (n: GraphNode): boolean => n.kind === 'endpoint' && n.placement === 'unplaced';

/** Why a host has no place on the map; empty when it has one. */
export function unplacedText(node: GraphNode): string {
  if (node.kind !== 'endpoint' || !isUnplaced(node)) return '';
  const reason = REASONS[node.placement_reason || ''] || 'The scan found no place for this host.';
  return node.placement_reason === 'outside' && PRIVATE.test(node.ip || '')
    ? `${reason} It may be behind NAT. Use Connected through to place it.`
    : reason;
}

/** What the saved choice has not done yet, or could not do; empty when the map shows it. */
export function choiceText(node: EndpointNode, saved: PlacementsFile[string] | undefined): string {
  const applied = node.behind_nat?.manual ? node.behind_nat.node_id : undefined;
  if (saved?.through === applied) return '';
  if (!saved) return 'Cleared. The next scan applies it.';
  const failed = node.placement_through;
  if (failed?.node_id !== saved.through) return 'Saved. The next scan applies it.';
  const name = saved.name || failed.name || saved.through;
  return failed.state === 'gone'
    ? `${name} was not found in the last scan, so this host is not placed. Choose another.`
    : `${name} is not placed on the map itself, so this host is not either. Choose another.`;
}

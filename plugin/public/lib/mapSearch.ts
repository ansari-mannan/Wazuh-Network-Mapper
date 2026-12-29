// The map's search: hostname, IP, MAC in any notation, or node id.
import { GraphNode } from '../../common';

export const MAX_RESULTS = 8;

const hex = (text: string) => text.toLowerCase().replace(/[\s:.-]/g, '');

/** Up to MAX_RESULTS nodes, those that start with the text first, then in graph order. */
export function searchNodes(nodes: GraphNode[], text: string): GraphNode[] {
  const want = text.trim().toLowerCase();
  if (!want) return [];
  // a MAC, or two bytes or more of one: "e4a7.a025", "E4-A7", "0xe4a7a025cead"
  const digits = hex(want.replace(/^0x/, ''));
  const mac = /^[0-9a-f]{4,12}$/.test(digits) ? digits : null;
  const rank = (n: GraphNode): number => {
    const texts = [n.hostname, n.ip, n.node_id].map((t) => (t || '').toLowerCase());
    if (mac && n.mac) texts.push(hex(n.mac).includes(mac) ? want + hex(n.mac) : '');
    if (texts.includes(want)) return 0;
    if (texts.some((t) => t.startsWith(want))) return 1;
    return texts.some((t) => t.includes(want)) ? 2 : 3;
  };
  return [0, 1, 2]
    .flatMap((r) => nodes.filter((n) => rank(n) === r))
    .slice(0, MAX_RESULTS);
}

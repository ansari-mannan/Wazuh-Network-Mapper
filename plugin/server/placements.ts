// The hosts the owner placed behind another node (placements.json, beside the
// graph like targets.json). The scanner reads it when it builds the next graph.
import { promises as fs } from 'fs';
import path from 'path';
import { GraphResponse, PlacementsFile } from '../common';
import { withFileLock, writeFileAtomic } from './fsutil';

export function placementsFilePath(graphPath: string): string {
  return path.join(path.dirname(path.resolve(graphPath)), 'placements.json');
}

/** The saved placements; {} when there is no file. An unreadable one throws, so it is never written over. */
export async function readPlacements(graphPath: string): Promise<PlacementsFile> {
  const text = await fs.readFile(placementsFilePath(graphPath), 'utf-8').catch((e) => {
    if (e.code === 'ENOENT') return '{}';
    throw e;
  });
  const doc = JSON.parse(text);
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('placements.json is not in the expected form');
  return doc;
}

/** Why a host cannot be placed behind a node, from the graph in use; null when it can. */
export function placementRefusal(graph: GraphResponse, id: string, through: string): string | null {
  const find = (nodeId: string) => graph.nodes.find((n) => n.node_id === nodeId);
  if (find(id)?.kind !== 'endpoint') return 'Only a host on the map can be placed.';
  const node = find(through);
  if (!node || id === through) return 'Choose another device or host on the map.';
  if (node.kind === 'endpoint' && node.placement === 'unplaced') return 'That host is not placed on the map itself.';
  return null;
}

/** Save (or with through null, clear) where one host is connected. */
export function savePlacement(graphPath: string, graph: GraphResponse | null, id: string, through: string | null): Promise<PlacementsFile> {
  const file = placementsFilePath(graphPath);
  return withFileLock(file, async () => {
    const { [id]: _, ...rest } = await readPlacements(graphPath);
    const node = graph?.nodes.find((n) => n.node_id === through);
    const next = through === null ? rest : { ...rest, [id]: { through, name: node?.hostname || node?.ip || through } };
    await writeFileAtomic(file, JSON.stringify(next, null, 2));
    return next;
  });
}

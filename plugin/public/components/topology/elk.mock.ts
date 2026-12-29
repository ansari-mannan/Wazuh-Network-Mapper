// For tests: ELK in the test's own thread (jest has no worker and no raw-loader).
import ELK from 'elkjs/lib/elk.bundled.js';
import type { ElkNode } from './elk';

export const elkLayout = (graph: ElkNode): Promise<ElkNode> => new ELK().layout(graph);

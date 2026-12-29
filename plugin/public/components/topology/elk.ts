// ELK, the VLAN view's layout engine, in a web worker so a big network never
// blocks the page. Loaded on first use. The worker starts from a blob (the
// dashboard's content policy allows "worker-src blob:"), since a plugin bundle
// serves no separate worker file.
import type { ElkNode } from 'elkjs/lib/elk-api';

export type { ElkNode };

export async function elkLayout(graph: ElkNode): Promise<ElkNode> {
  const [{ default: ELK }, { default: source }] = await Promise.all([
    import('elkjs/lib/elk-api'),
    import('!!raw-loader!elkjs/lib/elk-worker.min.js'),
  ]);
  const url = URL.createObjectURL(new Blob([source], { type: 'application/javascript' }));
  let worker: Worker | undefined;
  try {
    return await new Promise<ElkNode>((resolve, reject) => {
      const elk = new ELK({
        workerFactory: () => {
          worker = new Worker(url);
          // elkjs only listens for answers: a worker that cannot start would never settle
          worker.addEventListener('error', (e) => reject(new Error(e.message || 'the layout worker failed')));
          return worker;
        },
      });
      elk.layout(graph).then(resolve, reject);
    });
  } finally {
    worker?.terminate();
    URL.revokeObjectURL(url);
  }
}

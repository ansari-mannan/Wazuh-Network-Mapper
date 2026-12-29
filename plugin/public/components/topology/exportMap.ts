// The map as an image file: everything on the canvas (not only what is in view),
// with the legend and a caption under it. html-to-image draws React Flow's
// viewport element, the way React Flow's own docs do it.
import { getRectOfNodes, Node } from 'react-flow-renderer';
import { Rect } from './layout';

export type ImageKind = 'png' | 'svg';

// a browser canvas fails past about 16000 px a side; a PNG is scaled down to this
const MAX_PNG_SIDE = 8000;
const MARGIN = 48;
const FOOTER_GAP = 24;
const MIN_WIDTH = 640;

export function exportName(scanTime: string | null | undefined, kind: ImageKind): string {
  return `ntm-map-${scanTime?.slice(0, 10) || 'unknown'}.${kind}`;
}

export function exportCaption(scanText: string, filters: string[]): string {
  return `Scan ${scanText} · ${filters.length ? `Filters: ${filters.join(', ')}` : 'No filters'}`;
}

/** The nodes and the links, whose curves and labels can reach past them. */
function contentRect(viewport: HTMLElement, nodes: Node[]): Rect {
  const links = Array.from(viewport.querySelectorAll<SVGGElement>('.react-flow__edges > g'))
    .map((g) => g.getBBox?.())
    .filter((b) => b && b.width > 0);
  const all = [getRectOfNodes(nodes), ...links] as Rect[];
  const x = Math.min(...all.map((r) => r.x)) - MARGIN;
  const y = Math.min(...all.map((r) => r.y)) - MARGIN;
  return {
    x,
    y,
    width: Math.max(...all.map((r) => r.x + r.width)) + MARGIN - x,
    height: Math.max(...all.map((r) => r.y + r.height)) + MARGIN - y,
  };
}

/** Draw `viewport` with a copy of `footer` (legend and caption) under it, and save it as `name`. */
export async function exportMap(
  viewport: HTMLElement,
  nodes: Node[],
  footer: HTMLElement,
  background: string,
  kind: ImageKind,
  name: string
): Promise<void> {
  const { toBlob, toSvg } = await import('html-to-image');
  const rect = contentRect(viewport, nodes);
  const scale = kind === 'png' ? Math.min(1, MAX_PNG_SIDE / rect.width, MAX_PNG_SIDE / rect.height) : 1;
  const width = Math.max(MIN_WIDTH, Math.ceil(rect.width * scale));

  // in the map's own coordinates, at its natural size in the image
  const foot = footer.cloneNode(true) as HTMLElement;
  foot.hidden = false;
  Object.assign(foot.style, {
    position: 'absolute',
    left: '0',
    top: '0',
    width: `${width - 2 * MARGIN}px`,
    transformOrigin: '0 0',
    transform: `translate(${rect.x + MARGIN / scale}px, ${rect.y + rect.height}px) scale(${1 / scale})`,
  });
  viewport.appendChild(foot);
  try {
    const height = Math.ceil(rect.height * scale) + foot.offsetHeight + FOOTER_GAP;
    const options = {
      width,
      height,
      backgroundColor: background,
      pixelRatio: kind === 'png' && width * height < 4e6 ? 2 : 1,
      style: {
        width: `${width}px`,
        height: `${height}px`,
        transform: `translate(${-rect.x * scale}px, ${-rect.y * scale}px) scale(${scale})`,
      },
    };
    const blob =
      kind === 'png'
        ? await toBlob(viewport, options)
        : new Blob([decodeURIComponent((await toSvg(viewport, options)).replace(/^[^,]*,/, ''))], { type: 'image/svg+xml' });
    if (!blob) throw new Error('the browser could not draw the image');
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
    // revoking at once can cancel the download
    window.setTimeout(() => URL.revokeObjectURL(url), 60000);
  } finally {
    foot.remove();
  }
}

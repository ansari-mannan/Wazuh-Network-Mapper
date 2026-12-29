import labGraph from '../../../test/fixtures/lab.graph.json';
import { CORE_BOX, layoutGraph, layoutVlan, NODE_H, NODE_W, Rect } from './layout';

jest.mock('./elk', () => jest.requireActual('./elk.mock'));
// dagre needs structuredClone, which jest's environment lacks
// eslint-disable-next-line @typescript-eslint/no-var-requires
const v8 = require('v8');
(global as any).structuredClone ??= (value: unknown) => v8.deserialize(v8.serialize(value));

const apart = (a: Rect, b: Rect) =>
  a.x + a.width <= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + b.height <= a.y;

describe('VLAN layout', () => {
  const devices = Array.from({ length: 40 }, (_, i) => `sw${i}`);
  const links = devices.slice(1).map((id, i) => ({ source: devices[Math.floor(i / 6)], target: id }));
  const boxes = Array.from({ length: 10 }, (_, i) => ({ id: `box:${i}`, width: 600 + 90 * i, height: 300 + 50 * (i % 4) }));

  it('puts the devices inside the Core box on top and every box below it, none overlapping', async () => {
    const at = await layoutVlan(devices, links, boxes);
    const core = at.get(CORE_BOX)!;
    for (const id of devices) {
      const d = at.get(id)!;
      expect(d.x).toBeGreaterThan(core.x);
      expect(d.x + NODE_W).toBeLessThan(core.x + core.width);
      expect(d.y + NODE_H).toBeLessThan(core.y + core.height);
    }
    const rects = boxes.map((b) => at.get(b.id)!);
    rects.forEach((r, i) => {
      expect([r.width, r.height]).toEqual([boxes[i].width, boxes[i].height]);
      expect(r.y).toBeGreaterThan(core.y + core.height);
      rects.slice(i + 1).forEach((o) => expect(apart(r, o)).toBe(true));
    });
    devices.forEach((a, i) => devices.slice(i + 1).forEach((b) => expect(apart(at.get(a)!, at.get(b)!)).toBe(true)));
    // wrapped, not one row of 40
    expect(core.width).toBeLessThan(20 * NODE_W);
  });

  it('works with no device or no box', async () => {
    expect((await layoutVlan([], [], boxes)).size).toBe(10);
    expect((await layoutVlan(['a'], [], [])).size).toBe(2);
  });

  it('is the same every time, as is the tree', async () => {
    expect(await layoutVlan(devices, links, boxes)).toEqual(await layoutVlan(devices, links, boxes));
    expect(layoutGraph(labGraph as any)).toEqual(layoutGraph(labGraph as any));
  });
});

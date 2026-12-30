// The minimap: every node as a dot in its "Colour by" colour. React Flow 10's
// own only shows the map; here a press or drag on it moves the map there and
// the wheel zooms it.
import React, { MutableRefObject, useEffect, useRef } from 'react';
import { MiniMap, Node, ReactFlowInstance } from 'react-flow-renderer';
import { themeVars } from '../../lib/theme';

const dot = (n: Node) => (n.type === 'box' || n.type === 'label' ? themeVars.euiColorLightestShade : n.data?.colour?.color || themeVars.euiColorMediumShade);

export function MapOverview({ map }: { map: MutableRefObject<ReactFlowInstance | null> }) {
  const wrap = useRef<HTMLDivElement>(null);

  const goTo = (e: React.PointerEvent) => {
    const toMap = wrap.current?.querySelector('svg')?.getScreenCTM()?.inverse();
    if (!toMap || !map.current) return;
    const { x, y } = new DOMPoint(e.clientX, e.clientY).matrixTransform(toMap);
    map.current.setCenter(x, y, { zoom: map.current.getZoom() });
  };

  // not React's onWheel, which cannot stop the page from scrolling
  useEffect(() => {
    const el = wrap.current;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      map.current?.zoomTo(map.current.getZoom() * (e.deltaY < 0 ? 1.2 : 1 / 1.2));
    };
    el?.addEventListener('wheel', onWheel, { passive: false });
    return () => el?.removeEventListener('wheel', onWheel);
  }, [map]);

  return (
    <div
      ref={wrap}
      className="vmMiniMap"
      onPointerDown={(e) => {
        e.currentTarget.setPointerCapture?.(e.pointerId);
        goTo(e);
      }}
      onPointerMove={(e) => e.buttons === 1 && goTo(e)}
      data-test-subj="vmMiniMap"
    >
      <MiniMap nodeColor={dot} nodeStrokeColor={dot} nodeBorderRadius={12} maskColor={themeVars.euiColorLightShade} />
    </div>
  );
}

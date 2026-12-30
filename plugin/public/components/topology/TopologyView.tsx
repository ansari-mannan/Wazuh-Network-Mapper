// Renders the placed graph (the tree or the VLAN view, placement.ts) with
// distinct edge styles for lldp, endpoint_link (by confidence) and inferred
// links. Nodes are draggable, and
// every link is drawn from the upper node to the lower one (see orientForDrawing).
import React, { CSSProperties, forwardRef, useEffect, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiLoadingSpinner } from '@elastic/eui';
import ReactFlow, {
  Background,
  BezierEdge,
  Controls,
  Edge,
  EdgeProps,
  EdgeText,
  MarkerType,
  NodeChange,
  ReactFlowInstance,
  useNodesState,
} from 'react-flow-renderer';
import { GraphNode, GraphResponse, LivenessResponse } from '../../../common';
import { bubbleColour, ColourBy, nodeColour } from './colourBy';
import { MapOverview } from './MapOverview';
import { exportMap, ImageKind } from './exportMap';
import { LayoutEdge, NODE_H, NODE_W } from './layout';
import { BaseLayout, breakdown, Crowded, MapMode, placedLinks, treeBase, vlanBase } from './placement';
import { DRAWER_WIDTH, drawerWidth } from '../../lib/faceplate';
import { Shown } from '../../lib/mapFilters';
import { isUnplaced } from '../../lib/placement';
import { recallPositions, rememberPositions } from '../../lib/mapStorage';
import { highlightClass, RouteEntry, routeArrows, routeMarks } from './highlight';
import { BoxNode, BubbleNode, CustomNode, LabelNode, TopologyFlowNode } from './CustomNode';
import { pointOnLink, portLabels, PortLabels } from './edgeLabels';
import { graphColors, themeVars } from '../../lib/theme';
import { isWireless, wirelessText } from '../../lib/wireless';
import { useHoverTip } from '../layout/HoverTip';
import { entryPortsText } from '../../lib/attackPaths';

const nodeTypes = { device: CustomNode, box: BoxNode, bubble: BubbleNode, label: LabelNode };

const FOCUS_ZOOM = 1.1;
const PULSE_MS = 2400;
const FOCUS_TRIES = 120;

const NONE = new Set<string>();
const NO_CROWDS: Crowded = new Map();

// How far along a device-to-device link its two port labels sit, from each end.
const PORT_LABEL_T = 0.22;

// A device-to-device link: the usual bezier, with each device's port printed
// near that device's end of the line instead of one label in the middle.
function PortsEdge(props: EdgeProps<PortLabels>) {
  const { sourceX, sourceY, targetX, targetY, data, labelStyle, labelBgStyle } = props;
  const end = (port: string | undefined, t: number, which: string) => {
    if (!port) return null;
    const { x, y } = pointOnLink(sourceX, sourceY, targetX, targetY, t);
    return (
      <EdgeText
        x={x}
        y={y}
        label={port}
        labelStyle={labelStyle}
        labelShowBg
        labelBgStyle={labelBgStyle}
        labelBgPadding={[3, 2]}
        labelBgBorderRadius={2}
        className={`vmPortLabel vmPortLabel--${which}`}
      />
    );
  };
  return (
    <>
      <BezierEdge {...props} label={undefined} />
      {end(data?.sourcePort, PORT_LABEL_T, 'source')}
      {end(data?.targetPort, 1 - PORT_LABEL_T, 'target')}
    </>
  );
}

/** The Wi-Fi mark: a dot and two arcs, centred on (x, y). */
export function WifiGlyph({ x, y, color, background }: { x: number; y: number; color: string; background: string }) {
  return (
    <g className="vmWifiGlyph" transform={`translate(${x} ${y})`}>
      <circle r={9} fill={background} stroke={color} strokeWidth={1.2} />
      <g fill="none" stroke={color} strokeWidth={1.4} strokeLinecap="round">
        <path d="M -5 -1 A 7 7 0 0 1 5 -1" />
        <path d="M -2.6 1.6 A 3.6 3.6 0 0 1 2.6 1.6" />
      </g>
      <circle cy={4} r={1.3} fill={color} />
    </g>
  );
}

// A Wi-Fi client's link: the dashed line, the Wi-Fi mark at its middle and
// "Wireless, SSID, band (radio)" on hover or keyboard focus.
function WifiEdge(props: EdgeProps<{ tooltip: string }>) {
  const { sourceX, sourceY, targetX, targetY, data, style } = props;
  const mid = pointOnLink(sourceX, sourceY, targetX, targetY, 0.5);
  const { tip, bind } = useHoverTip();
  const text = data?.tooltip || 'Wireless';
  return (
    <g className="vmWifiEdge" tabIndex={0} role="img" aria-label={text} {...bind({ title: text, lines: [] })}>
      {tip}
      <BezierEdge {...props} label={undefined} />
      <WifiGlyph x={mid.x} y={mid.y} color={String(style?.stroke)} background={themeVars.euiColorEmptyShade} />
    </g>
  );
}

// half of .node's 184 px width (topology.scss)
export const NODE_HALF_W = 92;

// The loop's reach beyond the node's side (the curve's control points sit at
// twice that), and the gap between it and its label.
export const LOOP_REACH = 60;
const LOOP_LABEL_GAP = 8;
const PILL_PAD = { x: 6, h: 18 };

// A route from a switch's own spare ports to that switch: a loop that leaves
// its right side and comes back in. Its label is a pill whose left edge sits
// past the loop's outer edge, so it only grows away from the node; the full
// port list is in the tooltip.
function LoopEdge({ sourceX, sourceY, targetY, style, markerEnd, data }: EdgeProps<{ short: string; full: string }>) {
  const x = sourceX + NODE_HALF_W;
  const y = (sourceY + targetY) / 2;
  const { tip, bind } = useHoverTip();
  const label = useRef<SVGTextElement>(null);
  const [textW, setTextW] = useState(0);
  useLayoutEffect(() => setTextW(label.current?.getBBox?.().width || 0), [data?.short]);
  // before measuring (and where SVG is not laid out): about 6 px a character at 10 px
  const w = (textW || (data?.short || '').length * 6) + 2 * PILL_PAD.x;
  const left = x + LOOP_REACH + LOOP_LABEL_GAP;
  const text = `Entry: ${data?.full || ''}`;
  return (
    <g className="vmLoopEdge" tabIndex={0} role="img" aria-label={text} {...bind({ title: text, lines: [] })}>
      {tip}
      <path
        className="react-flow__edge-path"
        d={`M ${x} ${y - 14} C ${x + LOOP_REACH * (4 / 3)} ${y - 70}, ${x + LOOP_REACH * (4 / 3)} ${y + 70}, ${x} ${y + 14}`}
        style={style}
        markerEnd={markerEnd}
        fill="none"
      />
      <g className="vmLoopLabel">
        <rect
          x={left}
          y={y - PILL_PAD.h / 2}
          width={w}
          height={PILL_PAD.h}
          rx={PILL_PAD.h / 2}
          fill={themeVars.euiColorEmptyShade}
          stroke={graphColors.route}
          strokeWidth={1}
        />
        <text ref={label} x={left + PILL_PAD.x} y={y} dominantBaseline="central" fontSize={10} fontWeight={600} fill={graphColors.route}>
          {data?.short}
        </text>
      </g>
    </g>
  );
}

const edgeTypes = { ports: PortsEdge, wifi: WifiEdge, loop: LoopEdge };

type EdgeStyle = CSSProperties & { stroke: string };

// a Wi-Fi link stays dashed, on a route too
const WIFI_DASH = '5 5';
export const ROUTE_DASH = '10 6';

// Edge visual style by relationship type + placement confidence (Issue 6).
export function edgeStyle(e: Pick<LayoutEdge, 'inferred' | 'type' | 'confidence'> & { label?: string }): EdgeStyle {
  if (e.inferred) {
    return { stroke: graphColors.edgeInferred, strokeWidth: 1.5, strokeDasharray: '6 3', opacity: 0.9 };
  }
  if (e.type === 'nat') {
    return { stroke: graphColors.edgeEndpoint, strokeWidth: 2, strokeDasharray: '10 4 2 4', opacity: 0.9 };
  }
  if (e.type === 'endpoint_link') {
    // A Wi-Fi client hangs off its access point: teal dashes with a Wi-Fi
    // mark (WifiEdge), unlike any wired host link.
    if (isWireless({ ...e, local_port: e.label })) {
      return { stroke: graphColors.edgeWifi, strokeWidth: 2, strokeDasharray: WIFI_DASH, strokeLinecap: 'round' };
    }
    // FDB-confidence links are visually distinct (lighter, finer dash) from the
    // higher-confidence LLDP-confidence ones.
    if (e.confidence === 'fdb') {
      return { stroke: graphColors.edgeFdb, strokeWidth: 1.5, strokeDasharray: '3 3', opacity: 0.9 };
    }
    return { stroke: graphColors.edgeEndpoint, strokeWidth: 1.5, strokeDasharray: '6 3', opacity: 0.9 };
  }
  // lldp (and anything else) -> solid, clearly visible, with a direction arrow.
  return { stroke: graphColors.edgeLldp, strokeWidth: 2 };
}

/**
 * The data records links in discovery order (host -> switch, or a switch that
 * happens to be the deeper node -> its neighbour). Drawn as-is, a link whose
 * source sits below its target leaves the bottom handle and loops back up into
 * the top handle. So each link is drawn from the node that is higher in the
 * computed layout (its bottom handle) to the lower one (its top handle). Only
 * the drawing is flipped; the data and the layout ranks are untouched. Links
 * between nodes on the same row keep their recorded direction.
 */
function orientForDrawing(
  e: LayoutEdge,
  layoutY: Map<string, number>
): { source: string; target: string } {
  const ys = layoutY.get(e.source);
  const yt = layoutY.get(e.target);
  if (ys !== undefined && yt !== undefined && ys > yt) {
    return { source: e.target, target: e.source };
  }
  return { source: e.source, target: e.target };
}

type Position = { x: number; y: number };
/** A node of the graph, or the bubble that stands for a crowded switch's hosts. */
export type ShownNode = (GraphNode | { node_id: string; kind: 'bubble'; switch: string; hosts: string[] }) & { position: Position };
export type ShownLink = Pick<LayoutEdge, 'source' | 'target' | 'type' | 'confidence'> & { local_port?: string; remote_port?: string };

export interface TopologyViewHandle {
  /** whether the user has dragged anything in this view */
  hasMoved: () => boolean;
  /** save what the canvas shows, with `footer` under it, as an image file */
  exportImage: (kind: ImageKind, footer: HTMLElement, name: string) => Promise<void>;
  /** the nodes and links on the canvas, each node with its position there */
  shownGraph: () => { nodes: ShownNode[]; links: ShownLink[] };
  /** forget this view's dragged positions: every node back on its computed place, refitted */
  resetLayout: () => void;
}

interface TopologyViewProps {
  graph: GraphResponse;
  onSelect: (nodeId: string | null) => void;
  selectedId: string | null;
  /** the node to move to and pulse (a search result); a new object each time */
  focus?: { id: string } | null;
  /** the tree, or the VLAN view */
  mode?: MapMode;
  /** what a node's outline shows */
  colourBy?: ColourBy;
  liveness?: LivenessResponse | null;
  /** the nodes left on the map and why (lib/mapFilters.ts); absent: all of them */
  shown?: Map<string, Shown>;
  /** the switches whose hosts show as one bubble (stable between renders) ... */
  crowded?: Crowded;
  /** ... but these show them one by one */
  expanded?: Set<string>;
  onToggleHosts?: (switchId: string) => void;
  /** node_ids of the offline hosts: the tree stands them to its right */
  offline?: Set<string>;
  /**
   * node_ids of one route to spotlight (comma-separated), from Attack paths
   * "Show on map". When set, hosts off the route and edges off it are dimmed.
   */
  highlightKey?: string;
  /**
   * node_ids the route only passes through (comma-separated): switches/routers on
   * the physical path between its assets. Together with highlightKey, the set
   * of nodes on the route.
   */
  passKey?: string;
  /**
   * The route's nodes in travel order, start to target (comma-separated; see
   * attackPaths.physicalPathWalk). Numbers the nodes and orients the arrows.
   */
  routeKey?: string;
  /**
   * Set when the route starts at spare switch ports: on the switch it enters
   * (the walk's first node), a loop back into it when that switch is the
   * target, else an entry chip under its Start tag. Display only.
   */
  entry?: RouteEntry;
}

// A link the route travels along: thicker, in the route colour, with marching
// dashes and a glow (topology.scss .vmRouteEdge), and the arrowhead at
// the end the route goes to. The link keeps the direction it is drawn in (from
// the upper node to the lower), so going "up" puts the arrow at its start.
function routeEdge(e: Edge, arrow: 'start' | 'end'): Edge {
  const marker = { type: MarkerType.ArrowClosed, color: graphColors.route, width: 18, height: 18 };
  return {
    ...e,
    // the dashes march the way the route goes, so backwards on a link drawn the other way
    className: arrow === 'start' ? 'vmRouteEdge vmRouteEdge--reverse' : 'vmRouteEdge',
    style: {
      ...e.style,
      stroke: graphColors.route,
      strokeWidth: 4,
      strokeDasharray: e.type === 'wifi' ? WIFI_DASH : ROUTE_DASH,
      opacity: 1,
    },
    markerEnd: arrow === 'end' ? marker : undefined,
    markerStart: arrow === 'start' ? { ...marker, orient: 'auto-start-reverse' } : undefined,
  };
}

/**
 * The engine's layout for a view. It runs again only for another graph, view or
 * (in the tree) set of offline hosts, never for a filter, a colour or an opened
 * bubble. The tree is ready at once; the VLAN view arrives from its worker.
 */
function useBaseLayout(graph: GraphResponse, mode: MapMode, offline: Set<string>, crowded: Crowded) {
  const tree = useMemo(() => (mode === 'tree' ? treeBase(graph, offline, crowded) : null), [mode, graph, offline, crowded]);
  const [vlan, setVlan] = useState<{ graph: GraphResponse; crowded: Crowded; base?: BaseLayout; error?: string } | null>(null);
  useEffect(() => {
    if (mode !== 'vlan') return;
    let current = true;
    vlanBase(graph, crowded).then(
      (base) => current && setVlan({ graph, crowded, base }),
      (e) => current && setVlan({ graph, crowded, error: e?.message || String(e) })
    );
    return () => {
      current = false;
    };
  }, [mode, graph, crowded]);
  if (mode === 'tree') return { base: tree, error: undefined };
  return vlan?.graph === graph && vlan.crowded === crowded ? { base: vlan.base ?? null, error: vlan.error } : { base: null, error: undefined };
}

export const TopologyView = forwardRef<TopologyViewHandle, TopologyViewProps>(
  (
    { graph, onSelect, selectedId, focus, mode = 'tree', colourBy = 'risk', liveness = null, shown, offline = NONE, crowded = NO_CROWDS, expanded = NONE, onToggleHosts, highlightKey = '', passKey = '', routeKey = '', entry },
    ref
  ) => {
    const highlight = useMemo(
      () => (highlightKey ? new Set(highlightKey.split(',')) : null),
      [highlightKey]
    );
    const passThrough = useMemo(() => new Set(passKey ? passKey.split(',') : []), [passKey]);
    const walk = useMemo(() => (routeKey ? routeKey.split(',') : []), [routeKey]);
    const marks = useMemo(() => (walk.length ? routeMarks(walk) : null), [walk]);
    const { base, error } = useBaseLayout(graph, mode, offline, crowded);
    // the unplaced hosts to draw, as a key: a liveness poll must not place it all again
    const unplacedKey = graph.nodes.filter((n) => isUnplaced(n) && (!shown || shown.has(n.node_id))).map((n) => n.node_id).join('\n');
    const placed = useMemo(() => {
      const ids = new Set(unplacedKey.split('\n'));
      return base?.place(expanded, offline, graph.nodes.filter((n) => ids.has(n.node_id))) ?? [];
    }, [base, expanded, offline, graph, unplacedKey]);
    const { layoutNodes, laidEdges, edges } = useMemo(() => {
      // placement.ts says where everything stands and which links there are
      // (incl. dashed "inferred" ones). We only translate its output into React
      // Flow styling here; a node in a box is positioned relative to the box.
      const at = new Map(placed.map((p) => [p.id, p]));
      const laidEdges = placedLinks(graph, placed, base?.inferred ?? []);
      const layoutY = new Map(placed.map((p) => [p.id, p.y]));
      const rfNodes = placed.map((p) => {
        const box = p.parent ? at.get(p.parent)! : undefined;
        return {
          id: p.id,
          type: p.type,
          position: { x: p.x - (box?.x ?? 0), y: p.y - (box?.y ?? 0) },
          ...(box ? { parentNode: box.id } : {}),
          ...(p.type === 'box' ? { style: { width: p.width, height: p.height }, selectable: false } : {}),
          ...(p.type === 'label' ? { selectable: false, draggable: false } : {}),
          data: p.node ?? p,
        } as TopologyFlowNode;
      });

      // Three legible channels (Issue 6):
      //   lldp           -> solid slate, width 2, arrow (confirmed device adjacency)
      //   endpoint_link  -> dashed slate, width 1.5 (a host attached to an access port)
      //     confidence=fdb -> lighter + finer dash (inferred-from-forwarding-table)
      //   nat            -> long and short dashes, labelled NAT (hidden behind that node)
      //   inferred       -> dashed amber (tentative, subnet-guessed; not confirmed)
      // Port labels: an lldp link shows each device's port at that device's
      // end (see edgeLabels.ts); a host link shows the switch port in the middle.
      const ssidOf = new Map(
        graph.nodes.map((n) => [n.node_id, n.kind === 'endpoint' ? n.wifi?.ssid : undefined])
      );
      const rfEdges: Edge[] = laidEdges.map((e) => {
        const style = edgeStyle(e);
        const wifi = !e.inferred && isWireless({ ...e, local_port: e.label });
        const drawn = orientForDrawing(e, layoutY);
        const ports =
          e.type === 'lldp'
            ? portLabels(
                { type: 'lldp', local_port: e.label, remote_port: e.remotePort },
                drawn.source !== e.source
              )
            : null;
        return {
          id: e.id,
          ...drawn,
          ...(ports ? { type: 'ports', data: ports } : {}),
          ...(wifi ? { type: 'wifi', data: { tooltip: wirelessText(ssidOf.get(e.source), e.label) } } : {}),
          label: e.inferred ? 'inferred' : e.type === 'nat' ? 'NAT' : ports || wifi ? undefined : e.label,
          style,
          labelStyle: {
            fontSize: 10,
            fill: e.inferred ? graphColors.labelInferred : themeVars.euiTextSubduedColor,
          },
          labelBgStyle: { fill: themeVars.euiColorEmptyShade, fillOpacity: 0.85 },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: style.stroke,
            width: 16,
            height: 16,
          },
        };
      });

      return { layoutNodes: rfNodes, laidEdges, edges: rfEdges };
    }, [graph, placed, base]);
    const arrows = useMemo(() => (walk.length ? routeArrows(walk, edges) : null), [walk, edges]);
    // The spare ports a route enters by, on its first switch: display only, so
    // never part of the layout or the counts.
    const entryAt = entry && walk[0] === entry.switch ? entry.switch : null;
    const entryText = useMemo(() => entry && entryPortsText(entry.ports, entry.vlan), [entry]);
    const loop = entryAt && walk.length === 1;

    // Where the user dragged nodes to, remembered per view for this scan.
    const scan = graph.metadata?.scan_time || '';
    const moved = useMemo(() => recallPositions(mode, scan), [mode, scan]);

    const withMoves = (list: TopologyFlowNode[]) =>
      list.map((n) => (moved.has(n.id) ? { ...n, position: moved.get(n.id)! } : n));

    const [nodes, setNodes, onNodesChange] = useNodesState(withMoves(layoutNodes));
    const instance = useRef<ReactFlowInstance | null>(null);
    const canvas = useRef<HTMLDivElement>(null);

    // Another layout replaces the nodes, except where the user has dragged them.
    const lastLayout = useRef(layoutNodes);
    if (lastLayout.current !== layoutNodes) {
      lastLayout.current = layoutNodes;
      setNodes(withMoves(layoutNodes));
    }

    useImperativeHandle(ref, () => ({
      hasMoved: () => moved.size > 0,
      exportImage: async (kind, footer, name) => {
        const viewport = canvas.current?.querySelector<HTMLElement>('.react-flow__viewport');
        if (viewport && instance.current) {
          await exportMap(viewport, instance.current.getNodes(), footer, themeVars.euiPageBackgroundColor, kind, name);
        }
      },
      shownGraph: () => {
        if (!base) throw new Error('it is still being laid out');
        const at = new Map(nodes.map((n) => [n.id, n]));
        const position = (id: string): Position => {
          const n = at.get(id)!;
          const box = n.parentNode ? position(n.parentNode) : { x: 0, y: 0 }; // a boxed node's is relative to its box
          return { x: box.x + n.position.x, y: box.y + n.position.y };
        };
        return {
          nodes: placed.filter((p) => p.type !== 'box' && p.type !== 'label' && looks.has(p.id)).map((p) => ({
            ...(p.node ?? {
              node_id: p.id,
              kind: 'bubble' as const,
              switch: p.switchId!,
              hosts: p.hosts!.map((h) => h.node_id).filter((id) => !shown || shown.has(id)),
            }),
            position: position(p.id),
          })),
          links: laidEdges.filter((e) => looks.has(e.source) && looks.has(e.target)).map((e) => ({
            source: e.source,
            target: e.target,
            type: e.type,
            confidence: e.confidence,
            local_port: e.label,
            remote_port: e.remotePort,
          })),
        };
      },
      resetLayout: () => {
        moved.clear();
        rememberPositions(mode, scan, moved);
        setNodes(layoutNodes);
        window.requestAnimationFrame(() => instance.current?.fitView());
      },
    }));

    const handleNodesChange = (changes: NodeChange[]) => {
      for (const c of changes) {
        if (c.type !== 'position') continue;
        if (c.position) moved.set(c.id, c.position);
        else if (!c.dragging) rememberPositions(mode, scan, moved); // dropped
      }
      onNodesChange(changes);
    };

    // Move to a search result once it is on the canvas, and pulse its outline.
    const [pulsing, setPulsing] = useState<string | null>(null);
    const focused = useRef<{ id: string } | null>(null);
    useEffect(() => {
      if (!focus || focused.current === focus || !base) return;
      let frame = 0;
      let tries = 0;
      // The page may ask before React Flow has started and measured the node;
      // moving earlier would be undone by its own first fit.
      const move = () => {
        const n = instance.current?.getNode(focus.id);
        if (!n?.width) {
          tries += 1;
          if (tries < FOCUS_TRIES) frame = window.requestAnimationFrame(move);
          return;
        }
        focused.current = focus;
        const { x, y } = n.positionAbsolute || n.position;
        const box = canvas.current!.getBoundingClientRect();
        const node = graph.nodes.find((g) => g.node_id === focus.id)!;
        const drawerLeft = window.innerWidth - (drawerWidth(node, window.innerWidth) ?? DRAWER_WIDTH);
        // the middle of what the drawer leaves free, unless that is next to nothing
        const covered = drawerLeft > box.left + NODE_W ? Math.max(0, box.right - drawerLeft) : 0;
        const aside = covered / 2 / FOCUS_ZOOM;
        instance.current!.setCenter(x + NODE_W / 2 + aside, y + NODE_H / 2, { zoom: FOCUS_ZOOM, duration: 500 });
        setPulsing(focus.id);
      };
      frame = window.requestAnimationFrame(move);
      return () => window.cancelAnimationFrame(frame);
    }, [focus, base, placed, shown]);
    useEffect(() => {
      if (!pulsing) return;
      const timer = window.setTimeout(() => setPulsing(null), PULSE_MS);
      return () => window.clearTimeout(timer);
    }, [pulsing]);

    const toggleHosts = useRef(onToggleHosts);
    toggleHosts.current = onToggleHosts;

    // Offline hosts stand past the tree's right edge, unplaced ones under it:
    // once a filter lets either in or out, fit the map again (after React Flow has measured the new nodes).
    const extras = `${[...offline].some((id) => !shown || shown.has(id))},${unplacedKey !== ''}`;
    const hadExtras = useRef(extras);
    useEffect(() => {
      if (hadExtras.current === extras || (focus ?? null) !== focused.current) return;
      hadExtras.current = extras;
      const timer = window.setTimeout(() => instance.current?.fitView({ duration: 300 }), 100);
      return () => window.clearTimeout(timer);
    }, [extras, focus]);

    // How each node left on the map looks. Spotlight one route (highlight.ts):
    // its nodes ringed and numbered in travel order, every node off it faded.
    // A filter never hides a route's nodes, only marks them. A box goes with
    // the last of its nodes.
    const looks = useMemo(() => {
      const out = new Map<string, { className: string; data: TopologyFlowNode['data'] }>();
      const inBox = new Map<string, number>();
      const count = (box: string | undefined, hosts: number) => box && inBox.set(box, (inBox.get(box) || 0) + hosts);
      const toggle = (switchId: string) => () => toggleHosts.current?.(switchId);
      for (const p of placed) {
        if (p.type === 'bubble') {
          const hosts = shown ? p.hosts!.filter((h) => shown.has(h.node_id)) : p.hosts!;
          if (!hosts.length) continue;
          const data = {
            ...p,
            count: hosts.length,
            breakdown: breakdown(hosts, offline),
            colour: bubbleColour(colourBy, hosts, liveness),
            onToggle: toggle(p.switchId!),
          };
          out.set(p.id, { className: highlightClass(p.id, highlight, passThrough, marks), data: data as any });
          count(p.parent, hosts.length);
          continue;
        }
        const why = shown ? shown.get(p.id) : 'match';
        if (p.type !== 'device' || !why) continue;
        const className = [
          highlightClass(p.id, highlight, passThrough, marks),
          (why === 'faded' || why === 'link') && 'vmFaded',
          why === 'route' && 'vmFilteredOut',
          p.id === pulsing && 'vmPulse',
        ].filter(Boolean).join(' ');
        const hosts = expanded.has(p.id) && crowded.get(p.id);
        const fold = hosts ? { hosts: hosts.length, onToggle: toggle(p.id) } : undefined;
        const route = (highlight && marks?.get(p.id)) || undefined;
        const chip = (highlight && !loop && p.id === entryAt && entryText) || undefined;
        out.set(p.id, { className, data: { ...p.node!, route, entry: chip, filteredOut: why === 'route', colour: nodeColour(colourBy, p.node!, liveness), fold } });
        count(p.parent, 1);
      }
      for (const p of placed) {
        if (p.type === 'label') out.set(p.id, { className: '', data: p as any });
        if (p.type === 'box' && inBox.has(p.id)) out.set(p.id, { className: '', data: { ...p, showing: inBox.get(p.id) } as any });
      }
      return out;
    }, [placed, shown, highlight, passThrough, marks, loop, entryAt, entryText, pulsing, colourBy, liveness, offline, crowded, expanded]);

    if (!graph.nodes || graph.nodes.length === 0) {
      return <div className="empty">The graph is empty (0 nodes).</div>;
    }

    if (error) {
      return <EuiCallOut color="danger" iconType="alert" title={`The VLAN view could not be laid out: ${error}`} />;
    }
    if (!base) {
      return (
        <EuiFlexGroup className="empty" justifyContent="center" alignItems="center" gutterSize="s" responsive={false} role="status" data-test-subj="vmLayingOut">
          <EuiFlexItem grow={false}>
            <EuiLoadingSpinner size="m" />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>Laying out…</EuiFlexItem>
        </EuiFlexGroup>
      );
    }

    const displayNodes = nodes
      .filter((n) => looks.has(n.id))
      .map((n) => ({ ...n, ...looks.get(n.id)!, selected: n.id === selectedId }));
    const loopEdges: Edge[] =
      highlight && loop
        ? [routeEdge({ id: 'vmEntryLoop', source: entryAt!, target: entryAt!, type: 'loop', data: entryText }, 'end')]
        : [];
    const lit = (id: string) => highlight!.has(id) || passThrough.has(id);
    const displayEdges = edges
      .filter((e) => looks.has(e.source) && looks.has(e.target))
      .map((e) => {
        const arrow = highlight && arrows?.get(e.id);
        if (arrow) return routeEdge(e, arrow);
        // a link off the route fades; an old link without the walk lights
        // every edge between two lit nodes instead
        if (highlight && (arrows || !lit(e.source) || !lit(e.target))) return { ...e, style: { ...e.style, opacity: 0.12 } };
        const faded = [e.source, e.target].some((id) => ['faded', 'link'].includes(shown?.get(id) || ''));
        return faded ? { ...e, style: { ...e.style, opacity: 0.55 } } : e;
      })
      .concat(loopEdges);

    return (
      <div
        ref={canvas}
        className="canvas"
        style={{ '--vm-route': graphColors.route, '--vm-route-text': graphColors.routeText } as CSSProperties}
      >
        <ReactFlow
          // another view starts from its own fitted viewport
          key={mode}
          nodes={displayNodes}
          edges={displayEdges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodesChange={handleNodesChange}
          onNodeClick={(_, n) => n.type === 'device' && onSelect(n.id)}
          onPaneClick={() => onSelect(null)}
          onInit={(rf) => {
            instance.current = rf;
          }}
          fitView
          minZoom={0.05}
          nodesDraggable
          nodesConnectable={false}
          elementsSelectable
        >
          <Background color={themeVars.euiColorLightShade} gap={22} size={1} />
          <Controls showInteractive={false} />
          <MapOverview map={instance} />
        </ReactFlow>
      </div>
    );
  }
);

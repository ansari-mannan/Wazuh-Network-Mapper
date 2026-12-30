// The topology page: the map, its toolbar, filters and counts, and the detail
// flyout of the selected node.
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import {
  EuiButton,
  EuiCallOut,
  EuiConfirmModal,
  EuiFlexGroup,
  EuiFlexItem,
  EuiLoadingSpinner,
  EuiPanel,
  EuiSelect,
  EuiSwitch,
  EuiText,
} from '@elastic/eui';
import { GraphNode, GraphResponse } from '../../../common';
import { useGraph } from '../../lib/graph';
import { downloadBlob } from '../../lib/download';
import { useLiveness } from '../../lib/liveness';
import { useServices } from '../../lib/services';
import { DRAWER_WIDTH, drawerWidth } from '../../lib/faceplate';
import { plural } from '../../lib/deviceCveText';
import { DrawerTab, drawerTabOf } from '../../lib/drawer';
import { ANY_STATUS, DEFAULT_STATUS, filterGroups, hiddenUnplaced, MapFilters, readFilters, shownCounts, shownNodes, UNPLACED, uplinks, writeFilters } from '../../lib/mapFilters';
import { isUnplaced } from '../../lib/placement';
import { ROUTE_DASH, TopologyView, TopologyViewHandle } from './TopologyView';
import { RouteEntry } from './highlight';
import { graphColors } from '../../lib/theme';
import { DeviceDetail } from './DeviceDetail';
import { MapLegend } from './MapLegend';
import { crowdedSwitches, MapMode } from './placement';
import { recall, remember } from '../../lib/mapStorage';
import { useWindowWidth } from '../../lib/windowWidth';
import { formatTime } from '../scan/ScanStatus';
import { hiddenKeyOf, offlineHosts } from './inactive';
import { activeFilters, FilterChips, FilterPanel } from './FilterPanel';
import { COLOUR_BY, ColourBy } from './colourBy';
import { ExportMenu } from '../layout/ExportMenu';
import { exportCaption, exportName, ImageKind } from './exportMap';
import { SearchBox } from './SearchBox';
import { inferLinks, mapRoot } from './layout';
import { NoScanYet } from '../layout/NoScanYet';

// Counts line, all from the loaded graph. "Unparented" = endpoints the scanner
// could not attach to a switch port (parent_id null).
function summary(graph: GraphResponse) {
  const devices = graph.nodes.filter((n) => n.kind === 'device').length;
  const endpoints = graph.nodes.filter((n) => n.kind === 'endpoint');
  return [
    `${graph.nodes.length} nodes`,
    `${devices} devices`,
    `${endpoints.length} endpoints`,
    `${graph.edges.length} links`,
    `${endpoints.filter((n) => n.parent_id === null || n.parent_id === undefined).length} unparented`,
  ].join(', ');
}

// Height of the canvas = whatever is left of the window below its top edge.
function useFillHeight() {
  const ref = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState(480);
  const update = () => {
    if (!ref.current) return;
    const top = ref.current.getBoundingClientRect().top + window.scrollY;
    setHeight(Math.max(360, window.innerHeight - top - 16));
  };
  // after every render: the filter chips and a wrapping toolbar move the top
  useLayoutEffect(update);
  useEffect(() => {
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, []);
  return { ref, height };
}

// Below this window width the filters slide over the map instead of beside it.
const NARROW = 900;
const PANEL_WIDTH = 240;

// The query parameters of "Show on map" (Attack paths).
const ROUTE_PARAMS = ['highlight', 'pass', 'route', 'entry', 'entryVlan', 'ports'];

// Whether the toolbar has room for the "Showing" line on its one line, measured
// after every render and when the toolbar's width changes (window, side menu).
const SHOWING_WIDTH = 330;
const TOOLBAR_GAP = 8;

function useToolbarRoom() {
  const ref = useRef<HTMLDivElement>(null);
  const [room, setRoom] = useState(false);
  const update = () => {
    const items = Array.from(ref.current?.querySelectorAll<HTMLElement>('.vmMapToolbar > .euiFlexItem') || []);
    const used = items
      .filter((el) => !el.classList.contains('vmMapToolbar__count'))
      .reduce((sum, el) => sum + el.offsetWidth + TOOLBAR_GAP, 0);
    setRoom((ref.current?.clientWidth || 0) - used >= SHOWING_WIDTH);
  };
  useLayoutEffect(update);
  useEffect(() => {
    const Observer = (window as any).ResizeObserver; // not in this TypeScript's DOM types
    if (!ref.current || !Observer) return;
    const observer = new Observer(update);
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return { ref, room };
}

export function TopologyPage() {
  const { graph, loading, error, noGraph, reload } = useGraph();
  const { liveness } = useLiveness();
  const { history } = useServices();
  const location = useLocation();
  const params = new URLSearchParams(location.search);
  const highlightKey = params.get('highlight') || '';
  const passKey = params.get('pass') || '';
  const routeKey = params.get('route') || '';
  // a route from spare switch ports: the switch it enters by, and those ports
  const entryId = params.get('entry');
  const entry = useMemo<RouteEntry | undefined>(
    () =>
      entryId
        ? { switch: entryId, vlan: Number(params.get('entryVlan') ?? params.get('vlan')), ports: (params.get('ports') || '').split(',').filter(Boolean) }
        : undefined,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [location.search]
  );
  const [selectedId, setSelectedId] = useState<string | null>(null);
  // hosts a search or the drawer led to, shown whatever the filters say until they change
  const [revealed, setRevealed] = useState<Set<string>>(() => new Set());
  const [drawerTab, setDrawerTab] = useState<DrawerTab>(() => drawerTabOf(location.search) ?? 'overview');
  const [focus, setFocus] = useState<{ id: string } | null>(null);
  const [panelOpen, setPanelOpen] = useState(() => recall<unknown>('filtersOpen', true) !== false);
  // emptied by Clear view, until a reload or a new scan's graph
  const [cleared, setCleared] = useState(false);
  useEffect(() => setCleared(false), [graph]);
  const [slideOpen, setSlideOpen] = useState(false);
  const view = useRef<TopologyViewHandle>(null);
  const [mode, setMode] = useState<MapMode>(() => (recall<unknown>('vlanView', false) === true ? 'vlan' : 'tree'));
  const [colourBy, setColourBy] = useState<ColourBy>(() => {
    const saved = recall<unknown>('colourBy', 'risk');
    return typeof saved === 'string' && Object.keys(COLOUR_BY).includes(saved) ? (saved as ColourBy) : 'risk';
  });
  const [confirmArrange, setConfirmArrange] = useState(false);
  const { ref, height } = useFillHeight();
  const { ref: toolbar, room } = useToolbarRoom();
  const selected = graph?.nodes.find((n) => n.node_id === selectedId) || null;

  // Offline hosts (the shared rule) are filtered out until Status includes them.
  const offline = useMemo(() => (graph ? offlineHosts(graph, liveness) : []), [graph, liveness]);
  // The canvas re-lays out only when this key changes, not on every poll.
  const offlineKey = hiddenKeyOf(offline);
  const offlineIds = useMemo(() => new Set(offlineKey ? offlineKey.split('\n') : []), [offlineKey]);

  const groups = useMemo(() => (graph ? filterGroups(graph, liveness) : []), [graph, liveness]);
  // With nothing placed the map would start empty, so Placement starts ticked;
  // unticking it is then what the URL records (placement=none).
  const nothingPlaced = Boolean(graph?.nodes.length && graph.nodes.every(isUnplaced));
  const filters = useMemo<MapFilters>(() => {
    const read = readFilters(location.search, groups);
    return nothingPlaced && !new URLSearchParams(location.search).has('placement') ? { ...read, placement: [UNPLACED] } : read;
  }, [location.search, groups, nothingPlaced]);
  const setFilters = (next: MapFilters) => {
    setRevealed(new Set());
    history.replace(`/topology${writeFilters(location.search, nothingPlaced && !next.placement ? { ...next, placement: ['none'] } : next)}`);
  };
  const up = useMemo(
    () => (graph ? uplinks(graph, mapRoot(graph), [...graph.edges, ...inferLinks(graph)]) : new Map<string, string>()),
    [graph]
  );
  const onRoute = useMemo(
    () => new Set([highlightKey, passKey, routeKey].join(',').split(',').filter(Boolean)),
    [highlightKey, passKey, routeKey]
  );
  const shown = useMemo(
    () => (graph ? shownNodes(graph, filters, liveness, up, onRoute, revealed) : new Map()),
    [graph, filters, liveness, up, onRoute, revealed]
  );
  const counts = useMemo(() => graph && shownCounts(graph, filters, liveness), [graph, filters, liveness]);
  const notPlaced = useMemo(() => (graph ? hiddenUnplaced(graph, filters, liveness, shown) : 0), [graph, filters, liveness, shown]);
  const hosts = graph?.nodes.filter((n) => n.kind === 'endpoint') || [];
  // left there by the filters: not one that only links others, or a route keeps
  const onMap = (n: GraphNode) => ['match', 'faded'].includes(shown.get(n.node_id) || '');
  const devicesShown = graph?.nodes.filter((n) => n.kind === 'device' && onMap(n)).length || 0;
  const showing = graph && !cleared && (
    <EuiText size="s" color="subdued" className="vmShowing" data-test-subj="vmCounts">
      <p title={summary(graph)}>
        Showing {hosts.filter(onMap).length} of {plural(hosts.length, 'host')} and {plural(devicesShown, 'device')}{notPlaced > 0 && `, ${notPlaced} not placed`}
      </p>
    </EuiText>
  );
  // the drawer of a node that leaves the map closes
  useEffect(() => {
    if (selectedId && !shown.has(selectedId)) setSelectedId(null);
  }, [selectedId, shown]);

  // A crowded switch's hosts are one bubble until something in it is asked for:
  // the route, a host the filters choose (not one a wider Status merely lets
  // in), or a click. Folding it by hand holds until the filters or route change.
  const crowded = useMemo(() => (graph ? crowdedSwitches(graph) : new Map<string, GraphNode[]>()), [graph]);
  const switchOf = useMemo(
    () => new Map([...crowded].flatMap(([sw, hosts]) => hosts.map((h) => [h.node_id, sw] as [string, string]))),
    [crowded]
  );
  const [opened, setOpened] = useState<Map<string, boolean>>(() => new Map());
  useEffect(() => setOpened((now) => new Map([...now].filter(([, open]) => open))), [location.search]);
  const expanded = useMemo(() => {
    const { status, placement, ...others } = filters;
    const choosing = Object.keys(others).length > 0 || Boolean(status && !DEFAULT_STATUS.every((s) => status.includes(s)));
    const asked = (h: GraphNode) => onRoute.has(h.node_id) || (choosing && shown.get(h.node_id) === 'match');
    return new Set([...crowded].filter(([sw, hosts]) => opened.get(sw) ?? hosts.some(asked)).map(([sw]) => sw));
  }, [crowded, opened, filters, shown, onRoute]);
  const toggleHosts = (sw: string) => setOpened(new Map(opened).set(sw, !expanded.has(sw)));
  const bubbleOf = (id: string) => {
    const sw = switchOf.get(id);
    return sw && !expanded.has(sw) ? `inside the ${plural(crowded.get(sw)!.length, 'host')} of ${nameOf(sw)}` : null;
  };
  const nameOf = (id: string) => graph?.nodes.find((n) => n.node_id === id)?.hostname || id;

  /** Select a node, bringing it back when a filter or a bubble hides it. */
  const select = (id: string | null) => {
    if (id && !shown.has(id) && graph?.nodes.some((n) => n.node_id === id)) setRevealed(new Set([...revealed, id]));
    const sw = id && switchOf.get(id);
    if (sw) setOpened(new Map(opened).set(sw, true));
    setSelectedId(id);
  };

  // A link to one device (lib/drawer.ts) zooms to it and opens its drawer, once
  // per link: what the user does next stays, and so it does on a new graph.
  const linked = params.get('node');
  const link = `${linked} ${params.get('tab')}`;
  const followed = useRef<string | null>(null);
  useEffect(() => {
    if (!linked || followed.current === link || !graph?.nodes.some((n) => n.node_id === linked)) return;
    followed.current = link;
    setDrawerTab(drawerTabOf(location.search) ?? 'overview');
    select(linked);
    setFocus({ id: linked });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [link, graph]);

  const width = useWindowWidth();
  const narrow = width < NARROW;
  const drawer = selected ? drawerWidth(selected, width) ?? DRAWER_WIDTH : 0;
  // never under the drawer: the panel gives way while the two do not fit
  const panelRoom = !drawer || (ref.current?.getBoundingClientRect().left ?? 0) + PANEL_WIDTH < width - drawer;
  const panelShown = (narrow ? slideOpen : panelOpen) && panelRoom;
  const setPanel = (open: boolean) => {
    if (narrow) setSlideOpen(open);
    else {
      setPanelOpen(open);
      remember('filtersOpen', open);
    }
  };
  const footer = useRef<HTMLDivElement>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const active = activeFilters({ groups, filters });
  const exportAs = async (kind: ImageKind | 'json') => {
    setExportError(null);
    try {
      const name = exportName(graph!.metadata?.scan_time, kind);
      if (kind !== 'json') return await view.current!.exportImage(kind, footer.current!, name);
      const doc = {
        scan_time: graph!.metadata?.scan_time ?? null,
        view: mode,
        colour_by: colourBy,
        filters: { status: DEFAULT_STATUS, ...filters },
        ...view.current!.shownGraph(),
      };
      downloadBlob(new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' }), name);
    } catch (e) {
      setExportError(e?.message || String(e));
    }
  };
  const clearHighlight = () => {
    const rest = new URLSearchParams(writeFilters(location.search, filters));
    ROUTE_PARAMS.forEach((k) => rest.delete(k));
    history.push(`/topology${writeFilters(rest.toString(), filters)}`);
  };

  return (
    <>
      <div ref={toolbar}>
      <EuiFlexGroup alignItems="center" gutterSize="s" className="vmMapToolbar" responsive={false} wrap>
        <EuiFlexItem grow={false}>
          <SearchBox
            nodes={graph?.nodes || []}
            disabled={!graph || cleared}
            hiddenBy={(id) => (shown.has(id) ? bubbleOf(id) : 'hidden by filter')}
            onPick={(id) => {
              select(id);
              setFocus({ id });
            }}
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiSwitch
            compressed
            label="VLAN view"
            checked={mode === 'vlan'}
            onChange={(e) => {
              setMode(e.target.checked ? 'vlan' : 'tree');
              remember('vlanView', e.target.checked);
            }}
            data-test-subj="vmVlanView"
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiSelect
            compressed
            prepend="Colour by"
            aria-label="Colour nodes by"
            options={Object.entries(COLOUR_BY).map(([value, text]) => ({ value, text }))}
            value={colourBy}
            onChange={(e) => {
              setColourBy(e.target.value as ColourBy);
              remember('colourBy', e.target.value);
            }}
            data-test-subj="vmColourBy"
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton
            size="s"
            iconType="filter"
            isDisabled={!graph || cleared}
            onClick={() => setPanel(!panelShown)}
            aria-expanded={panelShown}
            data-test-subj="vmFilters"
          >
            Filters ({active.length})
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton
            size="s"
            iconType="refresh"
            isLoading={loading}
            onClick={() => {
              setSelectedId(null);
              setCleared(false);
              reload();
            }}
            data-test-subj="vmReloadGraph"
          >
            Reload
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton
            size="s"
            iconType="editorUndo"
            isDisabled={!graph || cleared}
            onClick={() => (view.current?.hasMoved() ? setConfirmArrange(true) : view.current?.resetLayout())}
            data-test-subj="vmRearrange"
          >
            Re-arrange
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton
            size="s"
            iconType="eraser"
            isDisabled={!graph || cleared}
            onClick={() => {
              setSelectedId(null);
              setCleared(true);
            }}
            data-test-subj="vmClearView"
          >
            Clear view
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <ExportMenu
            formats={[
              { id: 'png', label: 'PNG' },
              { id: 'svg', label: 'SVG' },
              { id: 'json', label: 'JSON' },
            ]}
            disabled={!graph || cleared}
            onExport={exportAs}
          />
        </EuiFlexItem>
        {highlightKey && (
          <EuiFlexItem grow={false}>
            <EuiButton
              size="s"
              iconType="cross"
              onClick={clearHighlight}
              data-test-subj="vmClearHighlight"
            >
              Clear highlight
            </EuiButton>
          </EuiFlexItem>
        )}
        {room && showing && (
          <EuiFlexItem grow={false} className="vmMapToolbar__count">
            {showing}
          </EuiFlexItem>
        )}
      </EuiFlexGroup>
      </div>
      <div style={{ height: 8 }} />
      <FilterChips
        groups={groups}
        filters={filters}
        onChange={setFilters}
        cleared={{ status: ANY_STATUS, ...(nothingPlaced ? { placement: [UNPLACED] } : {}) }}
      >
        {!room && showing}
      </FilterChips>
      {routeKey && (
        <>
          <EuiText size="xs" color="subdued" data-test-subj="vmRouteLegend">
            <p>
              <svg width={44} height={12} aria-hidden="true" style={{ verticalAlign: 'middle', marginRight: 4 }}>
                <line x1={2} y1={6} x2={42} y2={6} stroke={graphColors.route} strokeWidth={4} strokeDasharray={ROUTE_DASH} />
              </svg>
              Attack route. Numbered ring = on this route; arrows show the direction of travel; risk colour is unchanged.</p>
          </EuiText>
          <div style={{ height: 8 }} />
        </>
      )}
      {nothingPlaced && (
        <>
          <EuiCallOut
            size="s"
            iconType="iInCircle"
            title="No network devices answered SNMP, so hosts can't be placed. Check the SNMP community and the starting point on Scan settings."
            data-test-subj="vmNothingPlaced"
          />
          <div style={{ height: 8 }} />
        </>
      )}
      {error && <EuiCallOut color="danger" iconType="alert" title={error} />}
      {exportError && <EuiCallOut size="s" color="danger" iconType="alert" title={`The map could not be exported: ${exportError}`} />}
      <div ref={ref} style={{ height }}>
        {graph && cleared ? (
          <EuiPanel paddingSize="none" className="vmTopology" style={{ height: '100%' }}>
            <div className="empty" role="status" data-test-subj="vmMapCleared">
              Map cleared. Press Reload to show it again.
            </div>
          </EuiPanel>
        ) : graph ? (
          <div className="vmMapBody">
            {panelShown && (
              <FilterPanel groups={groups} filters={filters} counts={counts!} onChange={setFilters} over={narrow} onClose={() => setPanel(false)}>
                <MapLegend colourBy={colourBy} graph={graph} />
              </FilterPanel>
            )}
            <EuiPanel paddingSize="none" className="vmTopology vmMapBody__canvas">
              <TopologyView
                ref={view}
                graph={graph}
                selectedId={selectedId}
                onSelect={setSelectedId}
                focus={focus}
                mode={mode}
                colourBy={colourBy}
                liveness={liveness}
                shown={shown}
                offline={offlineIds}
                crowded={crowded}
                expanded={expanded}
                onToggleHosts={toggleHosts}
                highlightKey={highlightKey}
                passKey={passKey}
                routeKey={routeKey}
                entry={entry}
              />
            </EuiPanel>
            {/* what an exported image has under the map */}
            <div ref={footer} hidden className="vmMapFooter" data-test-subj="vmMapFooter">
              <MapLegend colourBy={colourBy} graph={graph} />
              <p>{exportCaption(formatTime(graph.metadata?.scan_time), active.map((f) => f.text))}</p>
            </div>
          </div>
        ) : noGraph ? (
          <NoScanYet />
        ) : (
          loading && <EuiLoadingSpinner size="xl" />
        )}
      </div>
      {confirmArrange && (
        <EuiConfirmModal
          title="Re-arrange the map?"
          cancelButtonText="Cancel"
          confirmButtonText="Re-arrange"
          onCancel={() => setConfirmArrange(false)}
          onConfirm={() => {
            setConfirmArrange(false);
            view.current?.resetLayout();
          }}
          data-test-subj="vmRearrangeConfirm"
        >
          <p>The positions you dragged nodes to in this view are forgotten, and it is laid out again.</p>
        </EuiConfirmModal>
      )}
      {selected && (
        <DeviceDetail
          node={selected}
          onClose={() => setSelectedId(null)}
          route={routeKey ? routeKey.split(',') : undefined}
          entry={entry}
          onSelect={select}
          tab={drawerTab}
          onTab={setDrawerTab}
        />
      )}
    </>
  );
}

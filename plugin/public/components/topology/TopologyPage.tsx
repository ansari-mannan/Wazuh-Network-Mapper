// The topology page: the map, its toolbar and counts, the inactive hosts
// column and the detail flyout of the selected node.
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import {
  EuiButton,
  EuiCallOut,
  EuiConfirmModal,
  EuiFlexGroup,
  EuiFlexItem,
  EuiListGroup,
  EuiListGroupItem,
  EuiLoadingSpinner,
  EuiPanel,
  EuiSpacer,
  EuiSwitch,
  EuiText,
  EuiTextColor,
  EuiTitle,
} from '@elastic/eui';
import { GraphNode, GraphResponse, LivenessResponse } from '../../../common';
import { useGraph } from '../../lib/graph';
import { useLiveness } from '../../lib/liveness';
import { useServices } from '../../lib/services';
import { formatSeen, livenessMethod } from '../../lib/livenessText';
import { ROUTE_DASH, TopologyView, TopologyViewHandle } from './TopologyView';
import { RouteEntry } from './highlight';
import { graphColors } from '../../lib/theme';
import { DeviceDetail } from './DeviceDetail';
import { MapLegend } from './MapLegend';
import { MapMode } from './placement';
import { recall, remember } from '../../lib/mapStorage';
import { hiddenKeyOf, offlineHosts, visibleSelection } from './inactive';
import { NoScanYet } from '../layout/NoScanYet';

// Counts line, all from the loaded graph. "Unparented" = endpoints the scanner
// could not attach to a switch port (parent_id null).
function counts(graph: GraphResponse) {
  const devices = graph.nodes.filter((n) => n.kind === 'device').length;
  const endpoints = graph.nodes.filter((n) => n.kind === 'endpoint');
  return [
    `${graph.nodes.length} nodes`,
    `${devices} devices`,
    `${endpoints.length} endpoints`,
    `${graph.edges.length} links`,
    `${endpoints.filter((n) => n.parent_id === null || n.parent_id === undefined).length} unparented`,
  ].join(' · ');
}

// Height of the canvas = whatever is left of the window below its top edge.
function useFillHeight() {
  const ref = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState(480);
  useLayoutEffect(() => {
    const update = () => {
      if (!ref.current) return;
      const top = ref.current.getBoundingClientRect().top + window.scrollY;
      setHeight(Math.max(360, window.innerHeight - top - 16));
    };
    update();
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, []);
  return { ref, height };
}

// Where an offline host's state came from: liveness when it checked the host,
// else its Wazuh agent's status.
function offlineVia(n: GraphNode, liveness: LivenessResponse | null): string {
  const l = liveness?.enabled ? liveness.nodes[n.node_id] : undefined;
  if (l) return livenessMethod(l);
  return n.kind === 'endpoint' && n.agent_id ? `Wazuh agent ${(n.status || '').replace('_', ' ')}` : 'not checked';
}

function InactivePanel({ hosts, liveness, onSelect }: {
  hosts: GraphNode[];
  liveness: LivenessResponse | null;
  onSelect: (nodeId: string) => void;
}) {
  return (
    <EuiPanel paddingSize="s" className="vmInactivePanel" data-test-subj="vmInactivePanel">
      <EuiTitle size="xxs">
        <h3>Inactive ({hosts.length})</h3>
      </EuiTitle>
      <EuiSpacer size="xs" />
      <EuiListGroup flush gutterSize="none" maxWidth={false}>
        {hosts.map((n) => {
          const l = liveness?.nodes[n.node_id];
          return (
            <EuiListGroupItem
              key={n.node_id}
              size="xs"
              wrapText
              onClick={() => onSelect(n.node_id)}
              data-test-subj="vmInactiveHost"
              label={
                <span>
                  {n.hostname ? <strong>{n.hostname}</strong> : <span className="vmMono">{n.ip || '—'}</span>}
                  <br />
                  <EuiTextColor color="subdued">
                    <small>
                      <span className="vmMono">{n.mac || '—'}</span>
                      <br />
                      last seen {formatSeen(l?.last_seen)}
                      <br />
                      via {offlineVia(n, liveness)}
                    </small>
                  </EuiTextColor>
                </span>
              }
            />
          );
        })}
      </EuiListGroup>
    </EuiPanel>
  );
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
        ? { switch: entryId, vlan: Number(params.get('vlan')), ports: (params.get('ports') || '').split(',').filter(Boolean) }
        : undefined,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [location.search]
  );
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hideInactive, setHideInactive] = useState(true);
  const view = useRef<TopologyViewHandle>(null);
  const [mode, setMode] = useState<MapMode>(() => (recall<unknown>('vlanView', false) === true ? 'vlan' : 'tree'));
  const [confirmArrange, setConfirmArrange] = useState(false);
  const { ref, height } = useFillHeight();
  const selected = graph?.nodes.find((n) => n.node_id === selectedId) || null;

  // Offline hosts (the shared rule) never sit in the topology: hidden, they
  // are gone; shown, they are grouped greyed in a column on the right.
  const offline = useMemo(() => (graph ? offlineHosts(graph, liveness) : []), [graph, liveness]);
  // The canvas re-lays out only when this key changes, not on every poll.
  const offlineKey = hiddenKeyOf(offline);
  const offlineIds = useMemo(() => new Set(offlineKey ? offlineKey.split('\n') : []), [offlineKey]);
  const column = hideInactive ? [] : offline;
  useEffect(() => {
    const keep = visibleSelection(selectedId, hideInactive ? offline : []);
    if (keep !== selectedId) setSelectedId(keep);
  }, [selectedId, hideInactive, offline]);

  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false} wrap>
        <EuiFlexItem grow={false}>
          <EuiButton
            size="s"
            iconType="refresh"
            isLoading={loading}
            onClick={() => {
              setSelectedId(null);
              reload();
            }}
            data-test-subj="vmReloadGraph"
          >
            Reload graph
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton
            size="s"
            iconType="editorUndo"
            isDisabled={!graph}
            onClick={() => (view.current?.hasMoved() ? setConfirmArrange(true) : view.current?.resetLayout())}
            data-test-subj="vmRearrange"
          >
            Re-arrange
          </EuiButton>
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
          <EuiSwitch
            compressed
            label="Hide inactive hosts"
            checked={hideInactive}
            onChange={(e) => setHideInactive(e.target.checked)}
            data-test-subj="vmHideInactive"
          />
        </EuiFlexItem>
        {highlightKey && (
          <EuiFlexItem grow={false}>
            <EuiButton
              size="s"
              iconType="cross"
              onClick={() => history.push('/topology')}
              data-test-subj="vmClearHighlight"
            >
              Clear highlight
            </EuiButton>
          </EuiFlexItem>
        )}
        <EuiFlexItem>
          {graph && (
            <EuiText size="s" color="subdued" data-test-subj="vmCounts">
              <p>{counts(graph)}</p>
            </EuiText>
          )}
        </EuiFlexItem>
      </EuiFlexGroup>
      <div style={{ height: 8 }} />
      <MapLegend />
      <div style={{ height: 8 }} />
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
      {error && <EuiCallOut color="danger" iconType="alert" title={error} />}
      <div ref={ref} style={{ height }}>
        {graph ? (
          // The canvas, plus the offline hosts beside it unless they are hidden.
          <EuiFlexGroup gutterSize="s" responsive={false} style={{ height: '100%' }}>
            <EuiFlexItem style={{ minWidth: 0 }}>
              <EuiPanel paddingSize="none" className="vmTopology" style={{ height: '100%' }}>
                <TopologyView
                  ref={view}
                  graph={graph}
                  selectedId={selectedId}
                  onSelect={setSelectedId}
                  mode={mode}
                  offline={offlineIds}
                  highlightKey={highlightKey}
                  passKey={passKey}
                  routeKey={routeKey}
                  entry={entry}
                />
              </EuiPanel>
            </EuiFlexItem>
            {column.length > 0 && (
              <EuiFlexItem grow={false}>
                <InactivePanel hosts={column} liveness={liveness} onSelect={setSelectedId} />
              </EuiFlexItem>
            )}
          </EuiFlexGroup>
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
          onSelect={setSelectedId}
        />
      )}
    </>
  );
}

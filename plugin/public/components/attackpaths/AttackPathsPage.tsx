// The attack paths page: the most likely routes to the critical assets from
// attack_paths.json, grouped by what the attacker starts from and ranked, with
// the detail of the one selected.
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import {
  EuiAccordion,
  EuiBadge,
  EuiButton,
  EuiCallOut,
  EuiFlexGroup,
  EuiFlexItem,
  EuiLink,
  EuiLoadingSpinner,
  EuiPanel,
  EuiSpacer,
  EuiText,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import { AttackRoute, AttackStartKind, AttackStartingPoint, AttackTarget, GraphResponse } from '../../../common';
import { useAttackPaths } from '../../lib/attackPathsData';
import { useGraph } from '../../lib/graph';
import { WIFI_SKIPPED, wifiSkipped } from '../../lib/graphWarnings';
import { DrawerTab } from '../../lib/drawer';
import { plural } from '../../lib/deviceCveText';
import { useServices } from '../../lib/services';
import {
  chainText,
  compareRoutes,
  ENTRY_GROUPS,
  Hop,
  IMPORTANCE_META,
  IMPORTANCE_RANK,
  isStale,
  likelihoodText,
  pageState,
  routeChain,
  routeMapUrl,
  routePath,
  shortChain,
  spareStart,
  spareStartText,
  targetState,
} from '../../lib/attackPaths';
import { RouteDetail } from './RouteDetail';
import { tierReason } from '../../lib/ovssText';
import { CriticalAssets } from './CriticalAssets';
import { DeviceDetail } from '../topology/DeviceDetail';
import { graphColors } from '../../lib/theme';

const keyOf = (r: AttackRoute) => `${r.target}|${r.start}`;

// A readable name for a node id, or for a spare-ports start (not a graph node).
function makeNameOf(graph: GraphResponse | null, starts: AttackStartingPoint[]) {
  const spare = new Map(starts.filter((s) => s.kind === 'spare_ports').map((s) => [s.id, s]));
  const nameOf = (id: string): string => {
    const node = graph?.nodes.find((n) => n.node_id === id);
    if (node) return node.hostname || node.ip || id;
    const sp = spare.get(id);
    return sp ? spareStartText(sp, nameOf) : id;
  };
  return nameOf;
}

// The route on one line, each hop a link to its drawer; a long one is cut in
// the middle and whole in the tooltip.
function Chain({ hops, onOpen }: { hops: Hop[]; onOpen: (id: string) => void }) {
  const shown = shortChain(hops);
  const cut = shown.length < hops.length;
  const line = (
    <span className="vmChain" data-test-subj="vmChain">
      {shown.map((hop, i) => (
        <React.Fragment key={i}>
          {i > 0 && ' → '}
          {hop ? (
            <span className="vmChain__hop">
              {hop.prefix && `${hop.prefix} `}
              {hop.id ? <EuiLink onClick={() => onOpen(hop.id!)}>{hop.name}</EuiLink> : hop.name}
            </span>
          ) : (
            '…'
          )}
        </React.Fragment>
      ))}
    </span>
  );
  return cut ? <EuiToolTip content={chainText(hops)}>{line}</EuiToolTip> : line;
}

// One route's card. A click anywhere on it selects it; for the keyboard its
// title is the button, since a card with links in it cannot be one itself.
function RouteTile({
  route,
  target,
  targetName,
  dependants,
  hops,
  startName,
  selected,
  onSelect,
  onOpen,
  onShowOnMap,
}: {
  route: AttackRoute;
  target: AttackTarget;
  targetName: string;
  dependants: number;
  hops: Hop[];
  startName: string;
  selected: boolean;
  onSelect: () => void;
  onOpen: (id: string) => void;
  onShowOnMap: () => void;
}) {
  const meta = IMPORTANCE_META[target.importance];
  // a link or button on the card does its own thing only
  const onClick = (e: React.MouseEvent) => {
    if (!(e.target as Element).closest('a, button')) onSelect();
  };
  return (
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions
    <div onClick={onClick} role="listitem" aria-current={selected || undefined} data-test-subj="vmRouteTile">
      <EuiPanel paddingSize="m" hasBorder className={`vmRouteTile ${selected ? 'vmRouteTile--selected' : ''}`}>
        <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false} wrap>
          <EuiFlexItem grow={false}>
            <EuiBadge color="hollow">#{route.rank}</EuiBadge>
          </EuiFlexItem>
          {selected && (
            <EuiFlexItem grow={false}>
              <EuiBadge color={graphColors.route}>Selected</EuiBadge>
            </EuiFlexItem>
          )}
          <EuiFlexItem grow={false}>
            <EuiText size="s">
              <EuiLink color="text" onClick={onSelect} data-test-subj="vmRouteSelect">
                <strong>{targetName}</strong>
              </EuiLink>
            </EuiText>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiBadge color={meta.color}>{meta.label}</EuiBadge>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiText size="xs" color="subdued" data-test-subj="vmDependants">
              {dependants} dependants
            </EuiText>
          </EuiFlexItem>
        </EuiFlexGroup>
        <EuiSpacer size="xs" />
        <EuiText size="s">
          <Chain hops={hops} onOpen={onOpen} />
        </EuiText>
        <EuiText size="xs" color="subdued">
          <p>from {startName}</p>
        </EuiText>
        <EuiSpacer size="xs" />
        <EuiFlexGroup gutterSize="s" responsive={false} wrap alignItems="center">
          <EuiFlexItem grow={false}>
            <EuiText size="xs">Likelihood: {likelihoodText(route.likelihood)}</EuiText>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiBadge color="hollow">Highest asset OVSS: {route.highest_ovss} / 10</EuiBadge>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButton size="s" iconType="graphApp" onClick={onShowOnMap} data-test-subj="vmTileShowOnMap">
              Show on map
            </EuiButton>
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>
    </div>
  );
}

const CLOSED = 'closed';

export function AttackPathsPage() {
  const { doc, loading, error } = useAttackPaths();
  const { graph } = useGraph();
  const { history } = useServices();
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const { search } = useLocation();
  // the entry types whose group is collapsed, kept in the URL
  const closed = useMemo(() => new Set((new URLSearchParams(search).get(CLOSED) || '').split(',')), [search]);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('overview');
  const [drawer, setDrawer] = useState<{ id: string; route: AttackRoute } | null>(null);

  const nameOf = useMemo(
    () => makeNameOf(graph, doc?.starting_points || []),
    [graph, doc]
  );
  // A route's start in words; spare ports also say when they sit on the target.
  const startName = (route: AttackRoute) => {
    const sp = spareStart(route, doc?.starting_points || []);
    return sp ? spareStartText(sp, nameOf, route.target) : nameOf(route.start);
  };
  const reasonOf = useMemo(() => (id: string) => {
    const node = graph?.nodes.find((n) => n.node_id === id);
    return node ? tierReason(node.node_tier, node.top_cves) : null;
  }, [graph]);

  // Dependants count per asset (correct in per_asset, blank on the target block).
  const dependants = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of doc?.per_asset || []) m.set(a.id, a.dependants);
    return m;
  }, [doc]);

  // Every route, by importance of its target and then the engine's order.
  const targets = useMemo(
    () => (doc?.targets || []).slice().sort((a, b) => IMPORTANCE_RANK[a.importance] - IMPORTANCE_RANK[b.importance]),
    [doc]
  );
  const allRoutes = useMemo(() => targets.flatMap((t) => (t.routes || []).slice().sort(compareRoutes)), [targets]);
  const groups = useMemo(
    () =>
      ENTRY_GROUPS.map((g) => ({ ...g, routes: allRoutes.filter((r) => r.start_kind === g.kind) })).filter(
        (g) => g.routes.length > 0
      ),
    [allRoutes]
  );
  const selected = allRoutes.find((r) => keyOf(r) === selectedKey) || null;

  // Select the first card once the data is in (and when the data changes).
  useEffect(() => {
    if (groups.length && !allRoutes.some((r) => keyOf(r) === selectedKey)) {
      setSelectedKey(keyOf(groups[0].routes[0]));
    }
  }, [groups, allRoutes, selectedKey]);

  // Keep the selected card in view, and keep focus on it while the list has focus.
  useEffect(() => {
    const card = listRef.current?.querySelector<HTMLElement>('[aria-current="true"]');
    if (!card) return;
    card.scrollIntoView?.({ block: 'nearest' });
    if (listRef.current?.contains(document.activeElement)) card.querySelector('button')?.focus();
  }, [selectedKey]);

  // Up/down arrows move the selection through the cards of the open groups.
  const onListKey = (e: React.KeyboardEvent) => {
    const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
    const cards = groups.filter((g) => !closed.has(g.kind)).flatMap((g) => g.routes);
    if (!step || !cards.length) return;
    e.preventDefault();
    const i = cards.findIndex((r) => keyOf(r) === selectedKey);
    setSelectedKey(keyOf(cards[Math.min(cards.length - 1, Math.max(0, i + step))]));
  };

  const toggleGroup = (kind: AttackStartKind, open: boolean) => {
    const kinds = ENTRY_GROUPS.map((g) => g.kind).filter((k) => (k === kind ? !open : closed.has(k)));
    const q = new URLSearchParams(search);
    if (kinds.length) q.set(CLOSED, kinds.join(','));
    else q.delete(CLOSED);
    const text = q.toString().replace(/%2C/g, ',');
    history.replace(`/attack-paths${text && `?${text}`}`);
  };

  if (loading && !doc) return <EuiLoadingSpinner size="xl" />;
  if (error) return <EuiCallOut color="danger" iconType="alert" title={error} />;

  const state = pageState(doc);
  // The card is always there, so a first target can be marked before any routes exist.
  const notice =
    state === 'absent' ? (
      <EuiCallOut iconType="branch" title="No attack paths yet" data-test-subj="vmNotComputed">
        <p>Run a scan to compute attack paths to your critical assets.</p>
      </EuiCallOut>
    ) : isStale(doc, graph?.metadata.scan_time) ? (
      <EuiCallOut color="warning" iconType="clock" title="These attack paths are out of date" data-test-subj="vmStale">
        <p>They were computed from an older scan than the map shows. A rescan will refresh them.</p>
      </EuiCallOut>
    ) : null;
  const header = (
    <>
      {wifiSkipped(graph?.metadata.warnings) && (
        <>
          <EuiCallOut
            size="s"
            iconType="iInCircle"
            title={`${WIFI_SKIPPED}: routes that start from Wi-Fi clients aren't shown`}
            data-test-subj="vmWifiSkipped"
          />
          <EuiSpacer size="m" />
        </>
      )}
      {notice && (
        <>
          {notice}
          <EuiSpacer size="m" />
        </>
      )}
      <CriticalAssets />
    </>
  );
  if (state !== 'ok' || !doc) return header;
  const offlineStarts = doc.offline_starts || [];
  const unplaced = (doc.not_placed || []).filter((n) => n.placement);

  const starts = doc.starting_points;
  const targetName = (t: AttackTarget) => t.label || nameOf(t.id);
  const without = targets.filter((t) => targetState(t) !== 'ok');
  const openDrawer = (id: string, route: AttackRoute) => setDrawer({ id, route });
  const drawerNode = drawer && graph?.nodes.find((n) => n.node_id === drawer.id);
  const onShowOnMap = (route: AttackRoute) => history.push(routeMapUrl(route, starts, graph));

  return (
    <>
    {header}
    {offlineStarts.length > 0 && (
      <>
        <EuiSpacer size="s" />
        <EuiText size="xs" color="subdued" data-test-subj="vmOfflineStarts">
          <p>
            Not used as starting points ({offlineStarts.length} offline):{' '}
            {offlineStarts.map((s) => `${nameOf(s.id)} (${s.detail})`).join(', ')}
          </p>
        </EuiText>
      </>
    )}
    {unplaced.length > 0 && (
      <>
        <EuiSpacer size="s" />
        <EuiText size="xs" color="subdued" data-test-subj="vmNotPlaced">
          <p>
            Not placed on the map ({plural(unplaced.length, 'host')}, in no route):{' '}
            {unplaced.map((n) => `${nameOf(n.id)} (${n.reason})`).join(', ')}
          </p>
        </EuiText>
      </>
    )}
    <EuiSpacer size="l" />
    <EuiFlexGroup className="vmAttackPaths" gutterSize="l" alignItems="flexStart">
      <EuiFlexItem
        grow={2}
        data-test-subj="vmRouteList"
        onKeyDown={onListKey}
        style={{ '--vm-route': graphColors.route, '--vm-route-tint': `${graphColors.route}14` } as React.CSSProperties}
      >
        <div ref={listRef}>
          {groups.map(({ kind, title, routes }) => (
            <React.Fragment key={kind}>
              <EuiAccordion
                id={`vmRoutes-${kind}`}
                forceState={closed.has(kind) ? 'closed' : 'open'}
                onToggle={(open) => toggleGroup(kind, open)}
                buttonContent={
                  <EuiTitle size="xs">
                    <h3>
                      {title} ({routes.length})
                    </h3>
                  </EuiTitle>
                }
                data-test-subj={`vmRouteGroup-${kind}`}
              >
                <EuiSpacer size="s" />
                {!closed.has(kind) && (
                  <div role="list" aria-label={title}>
                    {routes.map((route) => {
                      const target = targets.find((t) => t.id === route.target)!;
                      return (
                        <React.Fragment key={keyOf(route)}>
                          <RouteTile
                            route={route}
                            target={target}
                            targetName={targetName(target)}
                            dependants={dependants.get(route.target) ?? 0}
                            hops={routeChain(route, starts, graph, nameOf)}
                            startName={startName(route)}
                            selected={keyOf(route) === selectedKey}
                            onSelect={() => setSelectedKey(keyOf(route))}
                            onOpen={(id) => openDrawer(id, route)}
                            onShowOnMap={() => onShowOnMap(route)}
                          />
                          <EuiSpacer size="s" />
                        </React.Fragment>
                      );
                    })}
                  </div>
                )}
              </EuiAccordion>
              <EuiSpacer size="m" />
            </React.Fragment>
          ))}
          {without.map((t) => (
            <EuiText size="s" color="subdued" key={t.id} data-test-subj={t.present ? 'vmNoRoutes' : 'vmMissingTarget'}>
              <p>
                <strong>{targetName(t)}</strong>:{' '}
                {t.present
                  ? 'no route found. Nothing in the current graph reaches this asset.'
                  : `not in the current graph${t.reason ? ` (${t.reason})` : ''}.`}
              </p>
            </EuiText>
          ))}
        </div>
      </EuiFlexItem>
      <EuiFlexItem grow={3}>
        {selected ? (
          <RouteDetail
            route={selected}
            nameOf={nameOf}
            startName={startName(selected)}
            spare={spareStart(selected, starts)}
            reasonOf={reasonOf}
            metadata={doc.metadata}
            onShowOnMap={() => onShowOnMap(selected)}
          />
        ) : (
          <EuiPanel paddingSize="l" hasBorder>
            <EuiText color="subdued">
              <p>Select a route to see how it reaches the asset.</p>
            </EuiText>
          </EuiPanel>
        )}
      </EuiFlexItem>
    </EuiFlexGroup>
    {drawer && drawerNode && (
      <DeviceDetail
        node={drawerNode}
        route={routePath(drawer.route, starts, graph)}
        onClose={() => setDrawer(null)}
        onSelect={(id) => openDrawer(id, drawer.route)}
        tab={drawerTab}
        onTab={setDrawerTab}
      />
    )}
    </>
  );
}

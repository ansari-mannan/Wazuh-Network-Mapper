// The detail flyout for one node, in tabs: an overview, its CVEs (endpoints
// from Wazuh, devices from NVD), a device's configuration checks, and every
// other fact. The panels themselves are in DetailSections.tsx.
import React, { ReactNode, useMemo } from 'react';
import {
  EuiBadge,
  EuiDescriptionList,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutHeader,
  EuiLink,
  EuiSpacer,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTitle,
} from '@elastic/eui';
import { GraphNode, NodeLiveness } from '../../../common';
import { useGraph } from '../../lib/graph';
import { useLiveness } from '../../lib/liveness';
import { clientCountText, wifiClientText } from '../../lib/wifiText';
import { discoveryText } from '../../lib/discoveryText';
import { DRAWER_TABS, DrawerTab } from '../../lib/drawer';
import { vlanOf } from '../../lib/mapFilters';
import { hasDeviceFindings, plural, unscoredReason } from '../../lib/deviceCveText';
import { deviceHintText, manufacturerText, nameSourceText, unmanagedText } from '../../lib/hostText';
import { NODE_LEVEL_META, nodeLevel } from '../../lib/risk';
import { findingsBadge } from '../../lib/findingsBadge';
import { tierReason } from '../../lib/ovssText';
import { unplacedText } from '../../lib/placement';
import { roleLabel } from '../../lib/roleLabel';
import { DRAWER_WIDTH, drawerWidth } from '../../lib/faceplate';
import { ConfigChecks } from './ConfigChecks';
import { DevicePorts, hasPorts, TopologyPorts, fields, LivenessValue, OpenPorts, RiskSummary, Section, Vulnerabilities } from './DetailSections';
import { iconForRole } from './icons';
import { OvssLine, TierTip } from '../layout/TierReason';
import { isOffline } from './nodeStyle';
import { ConnectedThrough } from './ConnectedThrough';
import { CriticalityControl } from './CriticalityControl';
import { isUnplaced } from './layout';
import { RouteEntry } from './highlight';

type Rows = Array<[string, ReactNode]>;

/** The node a host is behind, and the address the network sees it as. */
function natRow(node: GraphNode, nameOf: (id: string) => string): Rows {
  const nat = node.kind === 'endpoint' ? node.behind_nat : undefined;
  if (!nat) return [];
  return [['Behind NAT', `Through ${nameOf(nat.node_id)}${nat.outside_ip ? `, seen as ${nat.outside_ip}` : ''}${nat.manual ? ' (set by hand)' : ''}`]];
}

/** A host's vendor is its network card's, from the MAC: an agent's own vendor and
 *  model fields hold its OS (backend endpoints/inventory.py), as the OS row does. */
function makeRows(node: GraphNode): Rows {
  if (node.kind === 'device') return [['Vendor', node.vendor], ['Model', node.model]];
  const vendor: Rows = [['Vendor', node.mac_vendor || 'Unknown']];
  return node.agent_id ? vendor : [...vendor, ['Model', node.model]];
}

/** "Layer 3 switch, found by SNMP and LLDP": what it is and how it was found. */
function subtitle(node: GraphNode): string {
  const role = node.role ? roleLabel(node.role, node.kind) : node.kind;
  const found = discoveryText(node.discovery_method);
  return `${role.charAt(0).toUpperCase()}${role.slice(1)}${found ? `, ${found.charAt(0).toLowerCase()}${found.slice(1)}` : ''}`;
}

/** The rows of the Overview tab: what one asks first. */
function overviewRows(node: GraphNode, nameOf: (id: string) => string, status: ReactNode): Rows {
  const vlan = vlanOf(node);
  return [
    ['Status', status],
    ['Role', node.role && roleLabel(node.role, node.kind)],
    ['IP', node.ip],
    ['MAC', node.mac],
    ...makeRows(node),
    ...((node.kind === 'device'
      ? [['Firmware', node.firmware || 'Unknown']]
      : [
          ['OS', [node.os?.name, node.os?.version].filter(Boolean).join(' ')],
          ['VLAN', vlan],
          ...natRow(node, nameOf),
        ]) as Rows),
  ];
}

// The identity rows, in display order; host-only and Wi-Fi rows only where they apply.
function identityRows(node: GraphNode, nameOf: (id: string) => string, status: ReactNode): Rows {
  const hostRows: Rows = [];
  if (node.kind === 'endpoint') {
    if (node.mac_type) hostRows.push(['Manufacturer', manufacturerText(node)]);
    if (node.name_source) hostRows.push(['Name from', nameSourceText(node.name_source)]);
    if (node.device_hint) hostRows.push(['Device type', deviceHintText(node.device_hint)]);
  }
  if (node.snmp) hostRows.push(['SNMP reports', node.sys_descr || 'its name only']);
  // An access point shows its client count; a Wi-Fi client its SSID and AP.
  const wifiRows: Rows = [];
  if (node.kind === 'device' && typeof node.wifi_clients === 'number') {
    wifiRows.push(['Wi-Fi clients', clientCountText(node.wifi_clients)]);
  }
  if (node.kind === 'endpoint' && node.wifi) {
    wifiRows.push(['Wi-Fi', wifiClientText(node.wifi, nameOf)]);
  }
  const lookup = node.cve_lookup;
  return [
    ['Hostname', node.hostname],
    ['IP', node.ip],
    ['MAC', node.mac],
    ...hostRows,
    ...makeRows(node),
    ['Firmware', node.firmware],
    ...(lookup && lookup.product ? ([['Software', lookup.product]] as Rows) : []),
    ['Serial', node.serial],
    ['Role', node.role && roleLabel(node.role, node.kind)],
    ['Discovery method', node.discovery_method],
    ['Status', status],
    ...wifiRows,
  ];
}

export function DeviceDetail({
  node,
  onClose,
  route,
  entry,
  onSelect,
  tab,
  onTab,
}: {
  node: GraphNode;
  onClose: () => void;
  /** the highlighted route's walk, for the ports it uses */
  route?: string[];
  /** the spare ports that route enters by */
  entry?: RouteEntry;
  /** select another node on the map */
  onSelect?: (nodeId: string) => void;
  /** the open tab, kept by the page so it stays from one device to the next */
  tab: DrawerTab;
  onTab: (tab: DrawerTab) => void;
}) {
  const { graph } = useGraph();
  const nameOf = (id: string) => {
    const other = graph?.nodes.find((n) => n.node_id === id);
    return (other && (other.hostname || other.ip)) || id;
  };
  const { liveness } = useLiveness();
  const livenessOn = Boolean(liveness?.enabled);
  const nodeLiveness: NodeLiveness | undefined = livenessOn ? liveness?.nodes[node.node_id] : undefined;
  const isDevice = node.kind === 'device';
  // wide enough for the front panel at scale 1; decided when the drawer opens
  // for a device, so it does not jump while open (only a new device changes it)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const wide = useMemo(() => drawerWidth(node, window.innerWidth), [node.node_id]);
  const Icon = iconForRole(node.role);
  // the map's colour: the more severe of the OVSS tier and the worst configuration finding
  const level = nodeLevel(node, findingsBadge(node)?.severity ?? null);
  const offline = isOffline(node, liveness);
  const cves = node.top_cves || [];
  // Absent in older graph files (and null when unscored): keep the old display.
  const summary = node.cve_summary || null;
  const cveTotal = summary ? summary.total : cves.length;
  // A device's CVEs come from NVD by software version: potential findings. So
  // do those of a host without an agent that answered SNMP.
  const lookup = node.cve_lookup;
  const unmanaged = unmanagedText(node);
  const unplaced = unplacedText(node);
  const showCves = !isDevice || hasDeviceFindings(lookup);
  const reason = node.node_tier ? '' : unscoredReason(node);
  const why = tierReason(node.node_tier, cves);
  const configFailed = node.kind === 'device' && node.config_findings ? node.config_findings.length : null;
  const openPorts = node.kind === 'endpoint' && node.open_ports ? node.open_ports.length : null;
  // the front panel leads the Overview tab, unless it would be empty
  const portsFirst = node.kind === 'device' && hasPorts(node);
  const ports = node.kind === 'device' && (
    <>
      {!portsFirst && <EuiSpacer size="m" />}
      <DevicePorts node={node} edges={graph?.edges} route={route} entry={entry} onSelectNode={onSelect} />
      {portsFirst && <EuiSpacer size="m" />}
    </>
  );
  // what the scan recorded, only when nothing checks it since
  const status = livenessOn ? <LivenessValue value={nodeLiveness} /> : node.status;

  return (
    <EuiFlyout
      onClose={onClose}
      ownFocus={false}
      size={wide ?? 'm'}
      maxWidth={wide ?? DRAWER_WIDTH}
      className={wide ? 'vmDetailWide' : undefined}
      aria-labelledby="vmDetailTitle"
      data-test-subj="vmDetailFlyout"
    >
      <EuiFlyoutHeader hasBorder>
        <EuiFlexGroup alignItems="center" gutterSize="m" responsive={false}>
          <EuiFlexItem grow={false}>
            <span className="vmDetailIcon" style={{ borderColor: NODE_LEVEL_META[level].color }}>
              <Icon size={26} strokeWidth={1.5} />
            </span>
          </EuiFlexItem>
          <EuiFlexItem>
            <EuiTitle size="s">
              <h2 id="vmDetailTitle">{node.hostname || node.ip || node.node_id}</h2>
            </EuiTitle>
            <EuiText size="xs" color="subdued">
              {subtitle(node)}{' '}
              {offline && <EuiBadge color="hollow">offline</EuiBadge>}
              {node.stale && <EuiBadge color="hollow">stale</EuiBadge>}
              {node.unmanaged && (
                <EuiBadge color="warning" data-test-subj="vmUnmanaged">
                  Unmanaged
                </EuiBadge>
              )}
            </EuiText>
          </EuiFlexItem>
        </EuiFlexGroup>
        <EuiSpacer size="s" />
        <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" gutterSize="s" responsive={false}>
          <EuiFlexItem grow={false}>
            <div>
              <TierTip why={why}>
                <EuiBadge
                  color={node.node_tier ? NODE_LEVEL_META[node.node_tier].color : 'hollow'}
                  data-test-subj="vmDetailRisk"
                >
                  <OvssLine node={node} />
                </EuiBadge>
              </TierTip>
              {lookup && lookup.stale && (
                <EuiBadge color="warning" data-test-subj="vmCveStale">
                  stale
                </EuiBadge>
              )}
            </div>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <CriticalityControl nodeId={node.node_id} />
          </EuiFlexItem>
        </EuiFlexGroup>
        {why && (
          <EuiText size="xs" color="subdued" data-test-subj="vmTierReason">
            <p>Driven by {why.driver}</p>
          </EuiText>
        )}
        {reason && (
          <EuiText size="xs" color="subdued" data-test-subj="vmUnscoredReason">
            <p>{reason}</p>
          </EuiText>
        )}
        {unmanaged && (
          <EuiText size="xs" color="subdued" data-test-subj="vmUnmanagedText">
            <p>{unmanaged}</p>
          </EuiText>
        )}
        {unplaced && (
          <EuiText size="xs" color="subdued" data-test-subj="vmUnplacedReason">
            <p>{unplaced}</p>
          </EuiText>
        )}
        {node.kind === 'endpoint' && (isUnplaced(node) || node.behind_nat?.manual) && (
          <ConnectedThrough key={node.node_id} node={node} nodes={graph?.nodes || []} />
        )}
        <EuiSpacer size="s" />
        <EuiTabs size="s" display="condensed">
          {(Object.keys(DRAWER_TABS) as DrawerTab[]).map((id) => (
            <EuiTab
              key={id}
              id={`vmDrawerTab-${id}`}
              isSelected={id === tab}
              aria-controls="vmDrawerPanel"
              onClick={() => onTab(id)}
              data-test-subj={`vmDrawerTab-${id}`}
            >
              {DRAWER_TABS[id]}
            </EuiTab>
          ))}
        </EuiTabs>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <div role="tabpanel" id="vmDrawerPanel" aria-labelledby={`vmDrawerTab-${tab}`}>
          {tab === 'overview' && (
            <>
              {portsFirst && ports}
              <Section title="Device info">
                <EuiDescriptionList type="column" compressed className="vmFields" listItems={fields(overviewRows(node, nameOf, status))} />
                <EuiSpacer size="s" />
                <EuiFlexGroup gutterSize="s" wrap responsive={false} data-test-subj="vmQuickCounts">
                  {([
                    ['vulnerabilities', showCves ? cveTotal : null, 'CVE'],
                    ['configuration', configFailed, 'configuration finding'],
                    ['details', openPorts, 'open port'],
                  ] as Array<[DrawerTab, number | null, string]>).map(
                    ([to, count, word]) =>
                      count !== null && (
                        <EuiFlexItem grow={false} key={to}>
                          <EuiLink onClick={() => onTab(to)}>{plural(count, word)}</EuiLink>
                        </EuiFlexItem>
                      )
                  )}
                </EuiFlexGroup>
              </Section>
              {!portsFirst && ports}
            </>
          )}
          {tab === 'vulnerabilities' && (
            <>
              {(summary || node.ovss_status) && (
                <>
                  <RiskSummary node={node} summary={summary} />
                  <EuiSpacer size="m" />
                </>
              )}
              {showCves ? (
                <Vulnerabilities node={node} cves={cves} total={cveTotal} unscored={!summary} lookup={lookup} />
              ) : (
                <EuiText size="s" color="subdued" data-test-subj="vmNoCveList">
                  <p>There is no CVE list for this device. {reason}</p>
                </EuiText>
              )}
            </>
          )}
          {tab === 'configuration' &&
            (node.kind === 'device' ? (
              <ConfigChecks node={node} meta={graph?.metadata} />
            ) : (
              <EuiText size="s" color="subdued" data-test-subj="vmNoConfig">
                <p>Configuration checks run on network devices only.</p>
              </EuiText>
            ))}
          {tab === 'details' && (
            <>
              <Section title="Identity">
                <EuiDescriptionList
                  type="column"
                  compressed
                  className="vmFields"
                  listItems={fields(identityRows(node, nameOf, status))}
                />
              </Section>
              {node.kind === 'endpoint' && node.open_ports && (
                <>
                  <EuiSpacer size="m" />
                  <OpenPorts node={node} />
                </>
              )}
              {node.kind === 'device' && (
                <>
                  <EuiSpacer size="m" />
                  <TopologyPorts node={node} />
                </>
              )}
            </>
          )}
        </div>
      </EuiFlyoutBody>
    </EuiFlyout>
  );
}

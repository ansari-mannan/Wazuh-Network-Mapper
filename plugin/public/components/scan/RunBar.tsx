// The top of Run a scan, pinned while the page scrolls on all but small screens: the community for this
// scan, the button, and in short what is on the map and how the last scan went.
import React, { ReactNode } from 'react';
import { EuiButton, EuiFieldPassword, EuiFlexGroup, EuiFlexItem, EuiFormRow, EuiIconTip, EuiLoadingSpinner, EuiPanel, EuiText, EuiTextColor } from '@elastic/eui';
import { GraphResponse, ScanState } from '../../../common';
import { plural } from '../../lib/deviceCveText';
import { fixedHeaderHeight } from '../../lib/pageHeader';
import { useWindowWidth } from '../../lib/windowWidth';
import { formatTime } from './ScanStatus';

// on a small screen the bar would take most of it, so it scrolls with the page
const PIN_ABOVE = 768;

/** One line on the scan in progress or the last one. */
function scanLine(scan: ScanState | null): string {
  if (!scan) return '';
  if (scan.status === 'running') return `Scan running since ${formatTime(scan.startedAt)}. ${scan.stage || 'Starting'}…`;
  if (scan.status === 'failed') return `Last scan failed at ${formatTime(scan.finishedAt)}.`;
  if (scan.finishedAt) return `Last scan completed at ${formatTime(scan.finishedAt)}.`;
  return 'No scan has run since the server started.';
}

/** "SNMP fell back to the server's community on 2 devices.", or null. */
function fallbackLine(scan: ScanState | null, graph: GraphResponse | null): string | null {
  // a scan this server ran says it itself; after a restart only the graph does
  const warnings = scan?.warnings ?? graph?.metadata?.warnings;
  const fallback = warnings?.find((w) => w.type === 'snmp_fallback');
  if (!fallback) return null;
  const devices = Array.isArray(fallback.devices) ? fallback.devices.length : 0;
  return `SNMP fell back to the server's community on ${devices ? plural(devices, 'device') : 'some devices'}.`;
}

export function RunBar({ scan, graph, community, onCommunity, onRun, busy, children }: {
  scan: ScanState | null;
  graph: GraphResponse | null;
  community: string;
  onCommunity: (value: string) => void;
  onRun: () => void;
  /** a manual scan runs: nothing to change or start */
  busy: boolean;
  /** the question about a scan already running */
  children?: ReactNode;
}) {
  const fallback = fallbackLine(scan, graph);
  // under the dashboard's fixed header, whose height it leaves free at the top of the page
  const pinned = useWindowWidth() > PIN_ABOVE;
  const top = fixedHeaderHeight();
  return (
    <EuiPanel paddingSize="m" className={pinned ? 'vmRunBar vmRunBar--pinned' : 'vmRunBar'} style={pinned ? { top } : undefined} data-test-subj="vmRunBar">
      <EuiFlexGroup gutterSize="l" alignItems="center">
        <EuiFlexItem grow={false}>
          <EuiFormRow
            label={
              <>
                SNMP community{' '}
                <EuiIconTip
                  type="iInCircle"
                  color="subdued"
                  aria-label="More about the SNMP community"
                  content="Leave it empty to use the server's community. A device that does not answer yours is tried with the server's."
                />
              </>
            }
            helpText="Optional and for this scan only. It is never stored."
          >
            <EuiFieldPassword
              type="password"
              value={community}
              onChange={(e) => onCommunity(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') onRun();
              }}
              autoComplete="new-password"
              disabled={busy}
              data-test-subj="vmCommunity"
            />
          </EuiFormRow>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton fill iconType="play" onClick={onRun} isLoading={busy} data-test-subj="vmRunScan">
            {busy ? 'Scanning…' : 'Run scan'}
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem>
          <EuiText size="s" data-test-subj="vmRunStatus">
            <p role="status">
              {scan?.status === 'running' && <EuiLoadingSpinner size="s" data-test-subj="vmRunSpinner" />} {scanLine(scan)}
              {fallback && (
                <EuiTextColor color="warning">
                  <br />
                  {fallback}
                </EuiTextColor>
              )}
              <EuiTextColor color="subdued">
                <br />
                {graph
                  ? `The map has ${plural(graph.nodes.length, 'node')} and ${plural(graph.edges.length, 'link')}, scanned ${formatTime(graph.metadata?.scan_time)}.`
                  : 'There is no map yet.'}
              </EuiTextColor>
            </p>
          </EuiText>
        </EuiFlexItem>
      </EuiFlexGroup>
      {children}
    </EuiPanel>
  );
}

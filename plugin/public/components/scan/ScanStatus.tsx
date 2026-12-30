// How the last scan ended, in full. The bar (RunBar.tsx) has the short form, and
// shows a scan in progress.
import React from 'react';
import { EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiLoadingSpinner } from '@elastic/eui';
import { ScanState } from '../../../common';
import { graphWarnings, silentSeeds, WIFI_SKIPPED, wifiSkipped } from '../../lib/graphWarnings';

export const formatTime = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString() : '—';

// hasGraph: a graph from an earlier scan exists, so a failed scan left it in place
export function ScanStatus({ scan, hasGraph }: { scan: ScanState | null; hasGraph: boolean }) {
  if (!scan || scan.status === 'running') return null;
  if (scan.status === 'failed') {
    return (
      <EuiCallOut color="danger" iconType="alert" title="Scan failed" data-test-subj="vmScanStatus-failed">
        <p>{scan.message}</p>
        <p>
          Finished {formatTime(scan.finishedAt)}.{' '}
          {hasGraph ? 'The previous graph was kept and is still shown.' : 'No graph was saved.'}
        </p>
      </EuiCallOut>
    );
  }
  if (scan.finishedAt) {
    const warnings = graphWarnings(scan.warnings, scan.snmp);
    const silent = silentSeeds(scan.warnings);
    // nothing to add to the bar's "Last scan completed"
    if (!warnings.length && !silent.length && !wifiSkipped(scan.warnings) && !scan.refining) return null;
    return (
      <EuiCallOut
        color={warnings.length ? 'warning' : 'success'}
        iconType={warnings.length ? 'alert' : 'check'}
        title={warnings.length ? 'Scan completed with a warning' : 'Last scan completed'}
        data-test-subj="vmScanStatus-done"
      >
        {warnings.length > 0 && (
          <ul data-test-subj="vmScanStatusWarnings">
            {warnings.map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        )}
        <p>
          {scan.message} Finished {formatTime(scan.finishedAt)}.
        </p>
        {wifiSkipped(scan.warnings) && <p data-test-subj="vmWifiSkipped">{WIFI_SKIPPED}.</p>}
        {silent.map((text) => (
          <p key={text} data-test-subj="vmSilentSeed">{text}</p>
        ))}
        {scan.refining && (
          <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false} data-test-subj="vmScanRefining">
            <EuiFlexItem grow={false}>
              <EuiLoadingSpinner size="s" />
            </EuiFlexItem>
            <EuiFlexItem>Scores refining… CVE records from cve.org are still arriving; the scores update by themselves.</EuiFlexItem>
          </EuiFlexGroup>
        )}
      </EuiCallOut>
    );
  }
  return null;
}

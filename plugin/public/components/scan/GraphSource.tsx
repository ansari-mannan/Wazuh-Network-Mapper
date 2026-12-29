// The scan behind the graph in use: how it reached devices, NVD and Wazuh, and
// what each of its stages did (metadata.stages).
import React, { ReactNode } from 'react';
import { EuiBasicTable, EuiDescriptionList, EuiPanel, EuiSpacer, EuiText, EuiTextColor, EuiTitle } from '@elastic/eui';
import { ScanStageOutcome } from '../../../common';
import { useGraph } from '../../lib/graph';
import { connectionSecurity, snmpSources } from '../../lib/graphWarnings';
import { nvdKeyStatus } from '../../lib/nvdText';
import { formatTime } from './ScanStatus';

export function ScanStages({ stages, title }: { stages: ScanStageOutcome[]; title: string }) {
  return (
    <>
      <EuiSpacer size="m" />
      <EuiTitle size="xxs">
        <h3>{title}</h3>
      </EuiTitle>
      <EuiSpacer size="s" />
      <EuiBasicTable<ScanStageOutcome>
        compressed
        items={stages}
        data-test-subj="vmScanStages"
        columns={[
          { field: 'name', name: 'Stage' },
          {
            field: 'status',
            name: 'Result',
            width: '80px',
            render: (status: ScanStageOutcome['status']) =>
              status === 'failed' ? <EuiTextColor color="danger">Failed</EuiTextColor> : status === 'ran' ? 'Ran' : 'Skipped',
          },
          {
            field: 'seconds',
            name: 'Time',
            width: '70px',
            render: (s: number | null) => (s === null ? '—' : `${s} s`),
          },
          { field: 'note', name: 'Note', render: (note: string | null) => note || '' },
        ]}
      />
    </>
  );
}

type Row = { title: string; description: string };

function GraphPanel({ title, rows, testSubj, children }: { title: string; rows: Row[]; testSubj: string; children?: ReactNode }) {
  const { graph } = useGraph();
  return (
    <EuiPanel paddingSize="m">
      <EuiTitle size="xs">
        <h2>{title}</h2>
      </EuiTitle>
      <EuiSpacer size="m" />
      {graph ? (
        <EuiDescriptionList type="column" compressed data-test-subj={testSubj} listItems={rows} />
      ) : (
        <EuiText size="s" color="subdued">
          <p>No graph loaded.</p>
        </EuiText>
      )}
      {children}
    </EuiPanel>
  );
}

/** What the last scan used to reach the devices, NVD and Wazuh. */
export function GraphCredentials() {
  const { graph } = useGraph();
  return (
    <GraphPanel
      title="Used by the last scan"
      testSubj="vmGraphCredentials"
      rows={[
        { title: 'SNMP', description: snmpSources(graph?.metadata?.snmp, graph?.metadata?.warnings) },
        { title: 'NVD API key', description: nvdKeyStatus(graph?.metadata?.device_cves?.api_key) },
        { title: 'Connection security', description: connectionSecurity(graph?.metadata?.warnings) },
      ]}
    />
  );
}

/** The scan behind the current graph, stage by stage. */
export function LastScan() {
  const { graph, fileTime } = useGraph();
  const stages = graph?.metadata?.stages;
  return (
    <GraphPanel
      title="Last scan"
      testSubj="vmLastScan"
      rows={[
        { title: 'Graph file modified', description: formatTime(fileTime) },
        { title: 'Scan time (from the file)', description: formatTime(graph?.metadata?.scan_time) },
      ]}
    >
      {stages?.length ? <ScanStages stages={stages} title="Stage by stage" /> : null}
    </GraphPanel>
  );
}

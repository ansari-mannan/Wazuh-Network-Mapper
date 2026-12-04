// What a page that reads the graph shows before the first scan has written one.
import React from 'react';
import { EuiButton, EuiEmptyPrompt, EuiPanel } from '@elastic/eui';
import { useServices } from '../../lib/services';

export function NoScanYet() {
  const { history } = useServices();
  return (
    <EuiPanel paddingSize="l">
      <EuiEmptyPrompt
        iconType="graphApp"
        title={<h2>No scan yet</h2>}
        body={<p>Run one from Scan settings.</p>}
        actions={
          <EuiButton onClick={() => history.push('/scan')} iconType="gear">
            Scan settings
          </EuiButton>
        }
        data-test-subj="vmNoScanYet"
      />
    </EuiPanel>
  );
}

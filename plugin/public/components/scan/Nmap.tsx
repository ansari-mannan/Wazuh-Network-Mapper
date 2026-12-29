// Whether nmap is on the Wazuh server for the service scan of unmanaged hosts,
// and what to tell an admin when it is not. The plugin never installs it: it
// runs as the dashboard user, not root.
import React, { useCallback, useEffect, useState } from 'react';
import { EuiButton, EuiButtonEmpty, EuiCallOut, EuiCode, EuiCopy, EuiFlexGroup, EuiFlexItem } from '@elastic/eui';
import { NmapStatus } from '../../../common';
import { useServices } from '../../lib/services';

export const NMAP_INSTALL = 'sudo apt install nmap';

/** The server's answer (null until it comes, or if the request failed), and a re-check. */
export function useNmap(): { nmap: NmapStatus | null; checking: boolean; checkAgain: () => void } {
  const { http } = useServices();
  const [nmap, setNmap] = useState<NmapStatus | null>(null);
  const [checking, setChecking] = useState(false);
  const check = useCallback(
    async (refresh: boolean) => {
      setChecking(true);
      try {
        setNmap(await http.get<NmapStatus>('/api/vulnmapper/nmap', { query: { refresh } }));
      } catch {
        setNmap(null);
      } finally {
        setChecking(false);
      }
    },
    [http]
  );
  useEffect(() => {
    check(false);
  }, [check]);
  return { nmap, checking, checkAgain: () => check(true) };
}

export function NmapMissing({ checking, onCheckAgain }: { checking: boolean; onCheckAgain: () => void }) {
  return (
    <EuiCallOut size="s" color="warning" iconType="alert" title="nmap is not installed on the Wazuh server" data-test-subj="vmNmapMissing">
      <p>
        Ask an admin to run <EuiCode>{NMAP_INSTALL}</EuiCode> or <EuiCode>sudo dnf install nmap</EuiCode> there.
      </p>
      <EuiFlexGroup gutterSize="s" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiCopy textToCopy={NMAP_INSTALL}>
            {(copy) => (
              <EuiButtonEmpty size="s" iconType="copyClipboard" onClick={copy} data-test-subj="vmNmapCopy">
                Copy command
              </EuiButtonEmpty>
            )}
          </EuiCopy>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="refresh" isLoading={checking} onClick={onCheckAgain} data-test-subj="vmNmapCheckAgain">
            Check again
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
    </EuiCallOut>
  );
}

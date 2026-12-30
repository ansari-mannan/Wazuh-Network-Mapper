// Reset scan data: a collapsed section whose button opens a dialog that lists
// what goes and what stays and asks for the word RESET.
import React, { useState } from 'react';
import {
  EuiAccordion,
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiCheckbox,
  EuiFieldText,
  EuiFormRow,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiSpacer,
  EuiText,
} from '@elastic/eui';
import { ResetResponse } from '../../../common';
import { useGraph } from '../../lib/graph';
import { useScan } from '../../lib/scan';
import { useServices } from '../../lib/services';

const WORD = 'RESET';
const DELETED = [
  'The network map and scores (graph.json)',
  'The vulnerability report (vulnerabilities.json)',
  'The attack paths (attack_paths.json)',
  'The liveness state (liveness.json)',
  'The recommendation statuses (recommendations.json)',
];
const HISTORY = 'The scan history (history/)';
const KEPT = [
  'Your critical assets (targets.json)',
  'Where you placed hosts by hand (placements.json)',
  'The scan schedule (schedule.json) and the saved NVD API key',
  'The caches (NVD, CVE records, KEV and EPSS, OSV, nmap), so the next scan is not slower',
  "The server's settings and credentials",
];

function ResetDialog({ onClose }: { onClose: () => void }) {
  const { http, notifications } = useServices();
  const { reload } = useGraph();
  const { refresh } = useScan();
  const [history, setHistory] = useState(false);
  const [backup, setBackup] = useState(true);
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reset = async () => {
    setBusy(true);
    setError(null);
    try {
      const done = await http.post<ResetResponse>('/api/vulnmapper/reset', {
        body: JSON.stringify({ confirm: typed, history, backup }),
      });
      notifications.toasts.addSuccess({
        title: done.removed.length ? 'Scan data reset' : 'There was no scan data to reset',
        text: done.backup ? `The old files are in ${done.backup} on the server.` : undefined,
      });
      onClose();
      await Promise.all([reload(), refresh()]);
    } catch (e) {
      setError(e?.body?.message || e?.message || String(e));
      setBusy(false);
    }
  };

  return (
    <EuiModal onClose={onClose} data-test-subj="vmResetDialog">
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2>Reset scan data?</h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <EuiText size="s">
          <h4>Deleted</h4>
          <ul data-test-subj="vmResetDeleted">
            {[...DELETED, ...(history ? [HISTORY] : [])].map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
          <h4>Kept</h4>
          <ul data-test-subj="vmResetKept">
            {[...(history ? [] : [HISTORY]), ...KEPT].map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        </EuiText>
        <EuiSpacer size="m" />
        <EuiCheckbox
          id="vmResetHistory"
          label="Also delete scan history"
          checked={history}
          onChange={(e) => setHistory(e.target.checked)}
          disabled={busy}
        />
        <EuiSpacer size="s" />
        <EuiCheckbox
          id="vmResetBackup"
          label="Keep a backup copy (on the server; the 3 newest are kept)"
          checked={backup}
          onChange={(e) => setBackup(e.target.checked)}
          disabled={busy}
        />
        <EuiSpacer size="m" />
        <EuiFormRow label={`Type ${WORD} to confirm`}>
          <EuiFieldText
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            autoComplete="off"
            disabled={busy}
            data-test-subj="vmResetConfirm"
          />
        </EuiFormRow>
        {error && (
          <>
            <EuiSpacer size="m" />
            <EuiCallOut size="s" color="danger" iconType="alert" title={error} data-test-subj="vmResetError" />
          </>
        )}
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty>
        <EuiButton fill color="danger" onClick={reset} isLoading={busy} isDisabled={typed !== WORD} data-test-subj="vmResetRun">
          Reset scan data
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

/** The last thing on Run a scan: closed until asked for. */
export function ResetSection() {
  const [shown, setShown] = useState(false);
  const [open, setOpen] = useState(false);
  return (
    <EuiAccordion id="vmResetSection" buttonContent="Reset scan data" paddingSize="m" onToggle={setShown} data-test-subj="vmResetSection">
      {shown && (
        <>
          <EuiText size="s">
            <p>
              Starts over with an empty map. Every page is empty until the next scan. Scheduled scans go on and liveness
              checks wait.
            </p>
          </EuiText>
          <EuiSpacer size="m" />
          <EuiButton color="danger" iconType="trash" onClick={() => setOpen(true)} data-test-subj="vmReset">
            Reset scan data
          </EuiButton>
        </>
      )}
      {open && <ResetDialog onClose={() => setOpen(false)} />}
    </EuiAccordion>
  );
}

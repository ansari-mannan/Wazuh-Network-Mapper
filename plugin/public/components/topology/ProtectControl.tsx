// Mark this asset as one to protect: the drawer's header button, which shows the
// level, and a popover to pick its FIPS 199 importance or unmark it. Saving rescores on the server, then re-reads the graph, findings and paths.
import React, { useState } from 'react';
import {
  EuiButton,
  EuiCallOut,
  EuiIconTip,
  EuiListGroup,
  EuiListGroupItem,
  EuiPopover,
  EuiText,
} from '@elastic/eui';
import { Shield } from 'lucide-react';
import { Importance } from '../../../common';
import { useAttackPaths } from '../../lib/attackPathsData';
import { useGraph } from '../../lib/graph';
import { useVulnerabilities } from '../../lib/vulnerabilities';
import { useServices } from '../../lib/services';
import { IMPORTANCE_LEVELS, IMPORTANCE_META, IMPORTANCE_SHORT } from '../../lib/attackPaths';

// each level's colour (IMPORTANCE_META), as a button has it
const BUTTON_COLOR = { high: 'danger', moderate: 'warning', low: 'text' } as const;

export function ProtectControl({ nodeId }: { nodeId: string }) {
  const { doc, reload } = useAttackPaths();
  const { reload: reloadGraph } = useGraph();
  const { reload: reloadVulns } = useVulnerabilities();
  const { http } = useServices();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const current = doc?.targets.find((t) => t.id === nodeId)?.importance ?? null;

  /** Whether it was saved. */
  const save = async (importance: Importance | null): Promise<boolean> => {
    setBusy(true);
    setError(null);
    try {
      await http.post('/api/vulnmapper/targets', { body: JSON.stringify({ id: nodeId, importance }) });
      // the server rescored the graph and the findings too, not only the routes
      await Promise.all([reload(), reloadGraph(), reloadVulns()]);
      return true;
    } catch (e) {
      setError(e.body?.message || e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const pick = async (importance: Importance | null) => {
    if (await save(importance)) setOpen(false);
  };
  return (
    <EuiPopover
      isOpen={open}
      closePopover={() => setOpen(false)}
      anchorPosition="downRight"
      button={
        <EuiButton
          size="s"
          iconType={Shield}
          color={current ? BUTTON_COLOR[current] : 'primary'}
          isLoading={busy}
          onClick={() => {
            setError(null);
            setOpen(!open);
          }}
          aria-label={current ? `Protected, ${IMPORTANCE_META[current].label.toLowerCase()}. Change` : 'Protect this asset'}
          data-test-subj="vmProtect"
        >
          {current ? IMPORTANCE_SHORT[current] : 'Protect'}
        </EuiButton>
      }
    >
      <div className="vmProtect">
        <EuiText size="xs" color="subdued">
          <p>
            Shows the routes that could reach this asset.{' '}
            <EuiIconTip
              type="iInCircle"
              aria-label="More about the levels"
              content="The level is the impact of losing this asset (FIPS 199). It counts in the asset's score, and the Attack paths page lists the routes to it."
            />
          </p>
        </EuiText>
        <EuiListGroup flush gutterSize="none">
          {IMPORTANCE_LEVELS.map((level) => (
            <EuiListGroupItem
              key={level}
              size="s"
              label={IMPORTANCE_SHORT[level]}
              iconType={level === current ? 'check' : 'empty'}
              isActive={level === current}
              isDisabled={busy}
              onClick={() => pick(level)}
              data-test-subj={`vmProtect-${level}`}
            />
          ))}
          <EuiListGroupItem
            size="s"
            label="Unmark"
            iconType="cross"
            isDisabled={busy || !current}
            onClick={() => pick(null)}
            data-test-subj="vmUnprotect"
          />
        </EuiListGroup>
        {error && <EuiCallOut color="danger" size="s" iconType="alert" title={error} data-test-subj="vmProtectError" />}
      </div>
    </EuiPopover>
  );
}

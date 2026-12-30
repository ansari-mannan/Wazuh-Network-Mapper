// How critical this asset is: the drawer's header dropdown, which shows the
// level, with a popover to set it (FIPS 199) or unmark it. Saving rescores on the
// server, then re-reads the graph, findings and paths.
import React, { useState } from 'react';
import {
  EuiButton,
  EuiCallOut,
  EuiHorizontalRule,
  EuiIconTip,
  EuiListGroup,
  EuiListGroupItem,
  EuiPopover,
  EuiPopoverTitle,
  EuiText,
} from '@elastic/eui';
import { Importance } from '../../../common';
import { useAttackPaths } from '../../lib/attackPathsData';
import { useGraph } from '../../lib/graph';
import { useVulnerabilities } from '../../lib/vulnerabilities';
import { useServices } from '../../lib/services';
import { IMPORTANCE_LEVELS, IMPORTANCE_SHORT } from '../../lib/attackPaths';

// each level's colour (IMPORTANCE_META), as a button has it
const BUTTON_COLOR = { high: 'danger', moderate: 'warning', low: 'text' } as const;

const MEANING: Record<Importance, string> = {
  high: 'Severe impact. Core network, database, domain controller.',
  moderate: 'Serious impact. A department switch or file server.',
  low: 'Small impact. A test PC or a printer.',
};

export function CriticalityControl({ nodeId }: { nodeId: string }) {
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
          iconType="arrowDown"
          iconSide="right"
          color={current ? BUTTON_COLOR[current] : 'primary'}
          isLoading={busy}
          onClick={() => {
            setError(null);
            setOpen(!open);
          }}
          data-test-subj="vmCriticality"
        >
          {current ? `Criticality: ${IMPORTANCE_SHORT[current]}` : 'Criticality'}
        </EuiButton>
      }
    >
      <div className="vmCriticality" data-test-subj="vmCriticalityMenu">
        <EuiPopoverTitle>
          Asset criticality{' '}
          <EuiIconTip
            type="iInCircle"
            aria-label="More about the levels"
            content="The levels are the FIPS 199 impact levels. Their OVSS weights, used in the Dependency factor: High 1.0, Moderate 0.5, Low 0.25."
          />
        </EuiPopoverTitle>
        <EuiText size="xs" color="subdued">
          <p>Raises this device&apos;s OVSS score and makes it a target on Attack paths.</p>
        </EuiText>
        <EuiListGroup flush gutterSize="none">
          {IMPORTANCE_LEVELS.slice().reverse().map((level) => (
            <EuiListGroupItem
              key={level}
              size="s"
              wrapText
              label={
                <>
                  <strong>{IMPORTANCE_SHORT[level]}</strong>
                  <EuiText size="xs" color="subdued">
                    {MEANING[level]}
                  </EuiText>
                </>
              }
              iconType={level === current ? 'check' : 'empty'}
              isActive={level === current}
              isDisabled={busy}
              onClick={() => pick(level)}
              data-test-subj={`vmCriticality-${level}`}
            />
          ))}
        </EuiListGroup>
        {current && (
          <>
            <EuiHorizontalRule margin="xs" />
            <EuiListGroup flush gutterSize="none">
              <EuiListGroupItem
                size="s"
                label="Unmark"
                iconType="cross"
                isDisabled={busy}
                onClick={() => pick(null)}
                data-test-subj="vmCriticalityUnmark"
              />
            </EuiListGroup>
          </>
        )}
        {error && <EuiCallOut color="danger" size="s" iconType="alert" title={error} data-test-subj="vmCriticalityError" />}
      </div>
    </EuiPopover>
  );
}

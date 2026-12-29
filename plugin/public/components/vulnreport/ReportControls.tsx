// The report's filter bar and its Export menu. Screen only; the print
// stylesheet hides it. The filters edit a draft that reaches the report on
// Apply (or Enter); the limit on printed CVEs is a setting and acts at once.
import React, { useState } from 'react';
import {
  EuiButton,
  EuiButtonEmpty,
  EuiComboBox,
  EuiFieldNumber,
  EuiFieldSearch,
  EuiFilterGroup,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFormRow,
  EuiPanel,
  EuiPopover,
  EuiSwitch,
  EuiText,
  EuiToolTip,
} from '@elastic/eui';
import { Severity, SEVERITIES, Source, SOURCE_LABEL, SOURCES } from '../../lib/report';
import { StagedFilters } from '../../lib/reportFilters';
import { ExportMenu } from '../layout/ExportMenu';
import { MultiSelect } from '../layout/MultiSelect';
import { SEV_META } from './format';

export type ReportFormat = 'csv' | 'json' | 'print';
const FORMATS: Array<{ id: ReportFormat; label: string }> = [
  { id: 'csv', label: 'CSV' },
  { id: 'json', label: 'JSON' },
  { id: 'print', label: 'Print/PDF' },
];

export const ON_PATH_HELP =
  'Only assets on a route to a protected asset. Mark protected assets on the map or the Attack paths page.';

interface Props {
  assetOptions: Array<{ label: string; value: string }>;
  /** the filters as edited, not yet applied */
  draft: StagedFilters;
  onDraft: (change: Partial<StagedFilters>) => void;
  /** the draft differs from what the report shows */
  dirty: boolean;
  onApply: () => void;
  onReset: () => void;
  /** whether any asset is marked protected (else "On an attack path" means nothing) */
  hasProtected: boolean;
  pdfCap: number;
  onPdfCap: (n: number) => void;
  canExport: boolean;
  onExport: (format: ReportFormat) => void;
}

const atLeastOne = (text: string) => Math.max(1, Number(text) || 1);

// What does not fit the one row: which assets and how many.
function MoreFilters({ draft, onDraft, hasProtected, pdfCap, onPdfCap }: Props) {
  const [open, setOpen] = useState(false);
  const onPathSwitch = (
    <EuiSwitch
      label="On an attack path"
      checked={draft.onPath}
      disabled={!hasProtected}
      onChange={(e) => onDraft({ onPath: e.target.checked })}
      data-test-subj="vmOnPathSwitch"
    />
  );
  return (
    <EuiPopover
      isOpen={open}
      closePopover={() => setOpen(false)}
      button={
        <EuiButtonEmpty size="s" iconType="arrowDown" iconSide="right" onClick={() => setOpen(!open)} data-test-subj="vmMoreFilters">
          More
        </EuiButtonEmpty>
      }
    >
      <div className="vmMoreFilters">
        {/* with nothing protected there are no routes to filter by */}
        <EuiFormRow helpText={ON_PATH_HELP}>
          {hasProtected ? onPathSwitch : <EuiToolTip content={ON_PATH_HELP}>{onPathSwitch}</EuiToolTip>}
        </EuiFormRow>
        <EuiFormRow label="Top N" helpText="How many assets the report lists.">
          <EuiFieldNumber value={draft.topN} min={1} onChange={(e) => onDraft({ topN: atLeastOne(e.target.value) })} data-test-subj="vmTopN" />
        </EuiFormRow>
        <EuiFormRow label="CVEs per asset in print">
          <EuiFieldNumber value={pdfCap} min={1} onChange={(e) => onPdfCap(atLeastOne(e.target.value))} data-test-subj="vmPdfCap" />
        </EuiFormRow>
      </div>
    </EuiPopover>
  );
}

export function ReportControls(p: Props) {
  const { draft, onDraft } = p;
  // Enter in a field or list applies the draft; a button does its own thing on
  // Enter. The popovers are elsewhere in the page but still inside this handler.
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !(e.target as Element).closest('button')) {
      e.preventDefault();
      p.onApply();
    }
  };
  return (
    <EuiPanel paddingSize="s" hasBorder className="vmReportControls vmScreenOnly" data-test-subj="vmReportControls">
      <div onKeyDown={onKeyDown}>
        <EuiFlexGroup gutterSize="s" alignItems="center" wrap responsive={false}>
          <EuiFlexItem className="vmReportControls__search">
            <EuiFieldSearch
              compressed
              fullWidth
              placeholder="Asset, IP, CVE or package"
              aria-label="Search the report"
              value={draft.search}
              onChange={(e) => onDraft({ search: e.target.value })}
              data-test-subj="vmReportSearch"
            />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiFilterGroup>
              <MultiSelect
                label="Severity"
                options={SEVERITIES.map((s) => ({ value: s, label: SEV_META[s].label }))}
                selected={draft.severities}
                active={draft.severities.length < SEVERITIES.length}
                onChange={(severities) => onDraft({ severities: severities as Severity[] })}
                data-test-subj="vmSeverity"
              />
              <MultiSelect
                label="Source"
                options={SOURCES.map((s) => ({ value: s, label: SOURCE_LABEL[s] }))}
                selected={draft.sources}
                active={draft.sources.length < SOURCES.length}
                onChange={(sources) => onDraft({ sources: sources as Source[] })}
                data-test-subj="vmSource"
              />
            </EuiFilterGroup>
          </EuiFlexItem>
          <EuiFlexItem className="vmReportControls__device">
            <EuiComboBox
              compressed
              fullWidth
              singleSelection={{ asPlainText: true }}
              options={p.assetOptions}
              selectedOptions={p.assetOptions.filter((o) => o.value === draft.assetId)}
              onChange={(chosen) => onDraft({ assetId: chosen[0]?.value ?? null })}
              placeholder="All devices"
              aria-label="Device"
              data-test-subj="vmReportDevice"
            />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <MoreFilters {...p} />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButton
              size="s"
              fill
              iconType="check"
              onClick={p.onApply}
              isDisabled={!p.dirty}
              className={p.dirty ? 'vmApply vmApply--dirty' : 'vmApply'}
              data-test-subj="vmApplyFilters"
            >
              Apply
            </EuiButton>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButtonEmpty size="s" onClick={p.onReset} data-test-subj="vmResetFilters">
              Reset
            </EuiButtonEmpty>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <ExportMenu formats={FORMATS} disabled={!p.canExport} onExport={p.onExport} />
          </EuiFlexItem>
        </EuiFlexGroup>
        {p.dirty && (
          <EuiText size="xs" color="warning" className="vmFiltersChanged" data-test-subj="vmFiltersChanged">
            <p>Filters changed: press Apply</p>
          </EuiText>
        )}
      </div>
    </EuiPanel>
  );
}

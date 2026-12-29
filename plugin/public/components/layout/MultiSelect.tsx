// A filter button that opens a list to tick several values in; put it in an
// EuiFilterGroup.
import React, { useState } from 'react';
import { EuiFieldSearch, EuiFilterButton, EuiFilterSelectItem, EuiPopover } from '@elastic/eui';

export interface MultiSelectOption {
  value: string;
  label: string;
  count?: number;
}

const SEARCH_FROM = 10;

export function MultiSelect({ label, options, selected, onChange, active, 'data-test-subj': testSubj }: {
  label: string;
  options: MultiSelectOption[];
  selected: string[];
  onChange: (next: string[]) => void;
  /** whether the choice narrows anything, for the count on the button */
  active: boolean;
  'data-test-subj': string;
}) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');
  const shown = options.filter((o) => o.label.toLowerCase().includes(text.trim().toLowerCase()));
  const toggle = (value: string) =>
    onChange(selected.includes(value) ? selected.filter((v) => v !== value) : [...selected, value]);
  return (
    <EuiPopover
      isOpen={open}
      closePopover={() => setOpen(false)}
      panelPaddingSize="none"
      button={
        <EuiFilterButton
          iconType="arrowDown"
          isSelected={open}
          hasActiveFilters={active}
          numActiveFilters={active ? selected.length : undefined}
          onClick={() => setOpen(!open)}
          data-test-subj={testSubj}
        >
          {label}
        </EuiFilterButton>
      }
    >
      {options.length >= SEARCH_FROM && (
        <EuiFieldSearch compressed placeholder="Find" aria-label={`Find in ${label}`} value={text} onChange={(e) => setText(e.target.value)} />
      )}
      <div className="vmMultiSelect">
        {shown.map((o) => (
          <EuiFilterSelectItem
            key={o.value}
            checked={selected.includes(o.value) ? 'on' : undefined}
            onClick={() => toggle(o.value)}
            data-test-subj={`${testSubj}-${o.value}`}
          >
            {o.label}
            {o.count !== undefined && ` (${o.count})`}
          </EuiFilterSelectItem>
        ))}
      </div>
    </EuiPopover>
  );
}

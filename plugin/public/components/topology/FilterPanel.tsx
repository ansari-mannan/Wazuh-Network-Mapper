// The map's filters beside the canvas, the chips naming the ones in use, and
// the legend. What they mean is in lib/mapFilters.ts.
import React, { ReactNode } from 'react';
import {
  EuiBadge,
  EuiButtonEmpty,
  EuiButtonIcon,
  EuiCheckbox,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFormFieldset,
  EuiHorizontalRule,
  EuiPanel,
  EuiTitle,
} from '@elastic/eui';
import { DEFAULT_STATUS, FilterGroup, MapFilters, toggled, withFilter } from '../../lib/mapFilters';

interface FilterProps {
  groups: FilterGroup[];
  filters: MapFilters;
  onChange: (next: MapFilters) => void;
}

export function FilterPanel({ groups, filters, onChange, over, onClose, children }: FilterProps & {
  /** laid over the canvas (a narrow screen) */
  over: boolean;
  onClose: () => void;
  /** the legend */
  children: ReactNode;
}) {
  return (
    <EuiPanel paddingSize="s" className={`vmFilterPanel ${over ? 'vmFilterPanel--over' : ''}`} data-test-subj="vmFilterPanel">
      <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" gutterSize="none" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiTitle size="xs">
            <h2>Filters</h2>
          </EuiTitle>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButtonIcon iconType="menuLeft" aria-label="Collapse the filters" onClick={onClose} data-test-subj="vmCloseFilters" />
        </EuiFlexItem>
      </EuiFlexGroup>
      {groups
        .filter((g) => g.options.length > 0 && (!g.onlyWhenSet || filters[g.id]))
        .map((g) => {
          const chosen = filters[g.id] ?? (g.id === 'status' ? DEFAULT_STATUS : []);
          return (
            <EuiFormFieldset key={g.id} legend={{ children: g.title, compressed: true }} data-test-subj={`vmFilter-${g.id}`}>
              {g.options.map((o) => (
                <EuiCheckbox
                  key={o.value}
                  id={`vmFilter-${g.id}-${o.value}`}
                  compressed
                  label={
                    <>
                      {o.label} <span className="vmFilterPanel__count">({o.count})</span>
                    </>
                  }
                  checked={chosen.includes(o.value)}
                  onChange={() => onChange(toggled(filters, g.id, o.value))}
                />
              ))}
            </EuiFormFieldset>
          );
        })}
      <EuiHorizontalRule margin="s" />
      {children}
    </EuiPanel>
  );
}

/** One entry per chosen value, e.g. "VLAN 20" or "OS family: Windows"; Status with every value is one "any". */
export function activeFilters({ groups, filters }: Pick<FilterProps, 'groups' | 'filters'>) {
  return groups.flatMap((g) => {
    const chosen = g.options.filter((o) => filters[g.id]?.includes(o.value));
    if (g.id === 'status' && chosen.length === g.options.length) {
      return [{ id: g.id, value: '*', text: 'Status: any, offline included', without: withFilter(filters, 'status', []) }];
    }
    return chosen.map((o) => ({
      id: g.id,
      value: o.value,
      text: g.id === 'vlan' ? o.label : `${g.title}: ${o.label}`,
      without: toggled(filters, g.id, o.value),
    }));
  });
}

export function FilterChips({ groups, filters, onChange }: FilterProps) {
  const active = activeFilters({ groups, filters });
  if (!active.length) return null;
  return (
    <EuiFlexGroup gutterSize="xs" alignItems="center" wrap responsive={false} className="vmFilterChips" data-test-subj="vmFilterChips">
      {active.map((f) => (
        <EuiFlexItem grow={false} key={`${f.id}-${f.value}`}>
          <EuiBadge
            color="hollow"
            iconType="cross"
            iconSide="right"
            iconOnClick={() => onChange(f.without)}
            iconOnClickAriaLabel={`Remove filter: ${f.text}`}
          >
            {f.text}
          </EuiBadge>
        </EuiFlexItem>
      ))}
      <EuiFlexItem grow={false}>
        <EuiButtonEmpty size="xs" onClick={() => onChange({})} data-test-subj="vmClearFilters">
          Clear all
        </EuiButtonEmpty>
      </EuiFlexItem>
    </EuiFlexGroup>
  );
}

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
import { ANY_STATUS, DEFAULT_STATUS, FilterGroup, FilterId, MapFilters, toggled, withFilter } from '../../lib/mapFilters';

interface FilterProps {
  groups: FilterGroup[];
  filters: MapFilters;
  onChange: (next: MapFilters) => void;
}

/** "(9)", or "(9, 4 shown)" when other filters hide some. */
const countText = (count: number, shown: number) => (shown < count ? `(${count}, ${shown} shown)` : `(${count})`);

export function FilterPanel({ groups, filters, counts, onChange, over, onClose, children }: FilterProps & {
  /** per filter and value, how many the other filters leave on the map */
  counts: Record<FilterId, Record<string, number>>;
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
                    o.note ? (
                      `${o.label}: ${o.note}`
                    ) : (
                      <>
                        {o.label} <span className="vmFilterPanel__count">{g.id === 'placement' ? `(${counts.placement[o.value] || 0})` : countText(o.count, counts[g.id][o.value] || 0)}</span>
                      </>
                    )
                  }
                  checked={chosen.includes(o.value)}
                  disabled={Boolean(o.note) && !chosen.includes(o.value)}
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

/** One entry per chosen value, e.g. "VLAN 20" or "OS family: Windows"; one for Status, unless it shows every status. */
export function activeFilters({ groups, filters }: Pick<FilterProps, 'groups' | 'filters'>) {
  return groups.flatMap((g) => {
    const values = filters[g.id] ?? (g.id === 'status' ? DEFAULT_STATUS : []);
    const chosen = g.options.filter((o) => values.includes(o.value));
    if (g.id === 'status') {
      const text = `Status: ${chosen.map((o) => o.label).join(', ')}`;
      return chosen.length === g.options.length ? [] : [{ id: g.id, value: '*', text, without: withFilter(filters, 'status', ANY_STATUS) }];
    }
    return chosen.map((o) => ({
      id: g.id,
      value: o.value,
      text: g.id === 'vlan' ? o.label : `${g.title}: ${o.label}`,
      without: toggled(filters, g.id, o.value),
    }));
  });
}

/** The chips, after `children` (the "Showing" line, when the toolbar has no room for it). */
export function FilterChips({ groups, filters, onChange, cleared, children }: FilterProps & {
  /** the filters after Clear all */
  cleared: MapFilters;
  children?: ReactNode;
}) {
  const active = activeFilters({ groups, filters });
  if (!active.length && !children) return null;
  return (
    <EuiFlexGroup gutterSize="xs" alignItems="center" wrap responsive={false} className="vmFilterChips" data-test-subj="vmFilterChips">
      {children && <EuiFlexItem grow={false}>{children}</EuiFlexItem>}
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
      {active.length > 0 && (
        <EuiFlexItem grow={false}>
          <EuiButtonEmpty size="xs" onClick={() => onChange(cleared)} data-test-subj="vmClearFilters">
            Clear all
          </EuiButtonEmpty>
        </EuiFlexItem>
      )}
    </EuiFlexGroup>
  );
}

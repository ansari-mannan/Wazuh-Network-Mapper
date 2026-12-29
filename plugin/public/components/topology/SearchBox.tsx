// The map's search box: type, pick a result with the arrows and Enter (or a
// click), Esc clears; "/" anywhere on the page goes to it.
import React, { useEffect, useRef, useState } from 'react';
import { EuiFieldSearch, EuiPanel } from '@elastic/eui';
import { GraphNode } from '../../../common';
import { searchNodes } from '../../lib/mapSearch';

export function SearchBox({ nodes, disabled, hiddenBy, onPick }: {
  nodes: GraphNode[];
  disabled: boolean;
  /** why a node is not on the map now ("filter", "+14 hosts"), or null when it is */
  hiddenBy: (nodeId: string) => string | null;
  onPick: (nodeId: string) => void;
}) {
  const [text, setText] = useState('');
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement | null>(null);
  const results = open ? searchNodes(nodes, text) : [];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const at = e.target as HTMLElement | null;
      const typing = at?.isContentEditable || /^(input|textarea|select)$/i.test(at?.tagName || '');
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || typing) return;
      e.preventDefault();
      input.current?.focus();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  const pick = (n: GraphNode | undefined) => {
    if (!n) return;
    setOpen(false);
    onPick(n.node_id);
  };
  const change = (value: string) => {
    setText(value);
    setActive(0);
    setOpen(true);
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
    if (step && results.length) {
      e.preventDefault();
      setActive((active + step + results.length) % results.length);
    } else if (e.key === 'Enter') pick(results[active]);
    else if (e.key === 'Escape') change('');
  };

  return (
    <div className="vmMapSearch" onBlur={(e) => !e.currentTarget.contains(e.relatedTarget as Node) && setOpen(false)}>
      <EuiFieldSearch
        compressed
        placeholder="Name, IP or MAC ( / )"
        aria-label="Search the map"
        value={text}
        disabled={disabled}
        inputRef={(el) => {
          input.current = el;
        }}
        onChange={(e) => change(e.target.value)}
        onFocus={() => setOpen(true)}
        onKeyDown={onKeyDown}
        role="combobox"
        aria-expanded={results.length > 0}
        aria-controls="vmMapSearchResults"
        aria-activedescendant={results.length ? `vmMapSearchResult-${active}` : undefined}
        data-test-subj="vmMapSearch"
      />
      {open && text.trim() && (
        <EuiPanel paddingSize="none" className="vmMapSearch__results" id="vmMapSearchResults" role="listbox" data-test-subj="vmMapSearchResults">
          {results.length === 0 && <div className="vmMapSearch__none">No match</div>}
          {results.map((n, i) => {
            const why = hiddenBy(n.node_id);
            return (
              // the keyboard goes through the input (aria-activedescendant)
              // eslint-disable-next-line jsx-a11y/click-events-have-key-events
              <div
                key={n.node_id}
                id={`vmMapSearchResult-${i}`}
                role="option"
                tabIndex={-1}
                aria-selected={i === active}
                className={`vmMapSearch__result ${i === active ? 'vmMapSearch__result--active' : ''}`}
                onMouseEnter={() => setActive(i)}
                onClick={() => pick(n)}
              >
                <strong>{n.hostname || n.ip || n.node_id}</strong>
                <span className="vmMono">{[n.hostname && n.ip, n.mac].filter(Boolean).join(' · ')}</span>
                {why && <em>{why}: show</em>}
              </div>
            );
          })}
        </EuiPanel>
      )}
    </div>
  );
}

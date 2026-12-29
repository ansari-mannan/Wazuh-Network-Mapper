// The report's table of contents: a link per section with how much is in it.
// Screen only; on a wide screen it stays in view (vulnreport.scss).
import React from 'react';
import { EuiLink } from '@elastic/eui';
import { fixedHeaderHeight } from '../../lib/pageHeader';

export interface ContentsEntry {
  id: string;
  title: string;
  count?: number;
}

export function Contents({ entries }: { entries: ContentsEntry[] }) {
  // scrolls there itself: the address belongs to the dashboard's router
  const go = (id: string) => (e: React.MouseEvent) => {
    e.preventDefault();
    document.getElementById(id)?.scrollIntoView?.({ block: 'start' });
  };
  return (
    <nav
      className="vmContents vmScreenOnly"
      style={{ '--vm-header': fixedHeaderHeight() } as React.CSSProperties}
      aria-label="Contents"
      data-test-subj="vmContents"
    >
      <strong>Contents</strong>
      {entries.map(({ id, title, count }) => (
        <EuiLink key={id} href={`#${id}`} onClick={go(id)}>
          {title}
          {count !== undefined && ` (${count})`}
        </EuiLink>
      ))}
    </nav>
  );
}

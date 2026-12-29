// The toolbar's Export menu: the map as a PNG or an SVG file.
import React, { useState } from 'react';
import { EuiButton, EuiContextMenuItem, EuiContextMenuPanel, EuiPopover } from '@elastic/eui';
import { ImageKind } from './exportMap';

export function ExportMenu({ disabled, onExport }: { disabled: boolean; onExport: (kind: ImageKind) => Promise<void> }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const run = async (kind: ImageKind) => {
    setOpen(false);
    setBusy(true);
    await onExport(kind);
    setBusy(false);
  };
  return (
    <EuiPopover
      isOpen={open}
      closePopover={() => setOpen(false)}
      panelPaddingSize="none"
      anchorPosition="downLeft"
      button={
        <EuiButton size="s" iconType="arrowDown" iconSide="right" isLoading={busy} isDisabled={disabled} onClick={() => setOpen(!open)} data-test-subj="vmExport">
          Export
        </EuiButton>
      }
    >
      <EuiContextMenuPanel
        size="s"
        items={(['png', 'svg'] as ImageKind[]).map((kind) => (
          <EuiContextMenuItem key={kind} onClick={() => run(kind)} data-test-subj={`vmExport-${kind}`}>
            {kind.toUpperCase()}
          </EuiContextMenuItem>
        ))}
      />
    </EuiPopover>
  );
}

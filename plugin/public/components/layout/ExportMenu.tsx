// A toolbar's Export menu: one entry per format.
import React, { useState } from 'react';
import { EuiButton, EuiContextMenuItem, EuiContextMenuPanel, EuiPopover } from '@elastic/eui';

export function ExportMenu<T extends string>({ formats, disabled, onExport }: {
  formats: Array<{ id: T; label: string }>;
  disabled: boolean;
  onExport: (format: T) => Promise<void> | void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const run = async (format: T) => {
    setOpen(false);
    setBusy(true);
    await onExport(format);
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
        items={formats.map(({ id, label }) => (
          <EuiContextMenuItem key={id} onClick={() => run(id)} data-test-subj={`vmExport-${id}`}>
            {label}
          </EuiContextMenuItem>
        ))}
      />
    </EuiPopover>
  );
}

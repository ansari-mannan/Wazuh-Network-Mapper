// "Skip Wi-Fi clients", on the scan form and, as its own setting, on the schedule.
import React from 'react';
import { EuiFormRow, EuiSwitch } from '@elastic/eui';

export function SkipWifiSwitch({ checked, onChange, disabled, 'data-test-subj': testSubj }: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  'data-test-subj': string;
}) {
  return (
    <EuiFormRow helpText="On: access points are still scanned and drawn, but not the devices connected to them, so attack paths that start from a Wi-Fi client are not found.">
      <EuiSwitch
        label="Skip Wi-Fi clients"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        disabled={disabled}
        data-test-subj={testSubj}
      />
    </EuiFormRow>
  );
}

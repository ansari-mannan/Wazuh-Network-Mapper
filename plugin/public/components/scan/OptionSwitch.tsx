// A scan option: a short label, one plain line, and the rest in a tooltip.
import React from 'react';
import { EuiFlexGroup, EuiFlexItem, EuiFormRow, EuiIconTip, EuiSwitch } from '@elastic/eui';

export interface OptionText {
  label: string;
  help: string;
  /** the info icon's tooltip */
  detail: string;
}

export const SKIP_WIFI: OptionText = {
  label: 'Skip Wi-Fi clients',
  help: "Access points stay on the map. Devices on Wi-Fi don't.",
  detail: 'Attack paths that start from a Wi-Fi client are not found. A client with a Wazuh agent stays on the map.',
};

export function OptionSwitch({ text, checked, onChange, disabled, 'data-test-subj': testSubj }: {
  text: OptionText;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  'data-test-subj': string;
}) {
  return (
    <EuiFormRow helpText={text.help}>
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiSwitch
            label={text.label}
            checked={checked}
            onChange={(e) => onChange(e.target.checked)}
            disabled={disabled}
            data-test-subj={testSubj}
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiIconTip type="iInCircle" color="subdued" aria-label={`More about ${text.label}`} content={text.detail} />
        </EuiFlexItem>
      </EuiFlexGroup>
    </EuiFormRow>
  );
}

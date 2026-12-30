import { discoveryText } from './discoveryText';

it('says how a node was found, and nothing for a code it does not know', () => {
  expect(['snmp_lldp', 'wazuh', 'snmp_fdb', 'snmp_cdp', 'snmp_wifi', 'lldp', 'cdp'].map(discoveryText)).toEqual([
    'Found by SNMP and LLDP',
    'Found by Wazuh',
    'Found in switch tables',
    'Found by SNMP and CDP',
    'Found on an access point',
    'Found by LLDP',
    'Found by CDP',
  ]);
  expect(['x', '', null, undefined].map(discoveryText)).toEqual([null, null, null, null]);
});

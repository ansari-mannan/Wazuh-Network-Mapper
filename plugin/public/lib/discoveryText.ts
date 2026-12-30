// How a node was found, in plain words. graph.json and the drawer's Details tab
// keep the scanner's own code ("snmp_lldp").
const FOUND: Record<string, string> = {
  wazuh: 'Found by Wazuh',
  snmp_lldp: 'Found by SNMP and LLDP',
  snmp_cdp: 'Found by SNMP and CDP',
  snmp_fdb: 'Found in switch tables',
  snmp_wifi: 'Found on an access point',
  lldp: 'Found by LLDP',
  cdp: 'Found by CDP',
};

/** The label, or null for a code it does not know. */
export function discoveryText(method: string | null | undefined): string | null {
  return FOUND[method || ''] ?? null;
}

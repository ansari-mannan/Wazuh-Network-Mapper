// The device drawer's tabs, and the links that open the map on one device with
// its drawer: /topology?node=<id>&tab=vulnerabilities.
export const DRAWER_TABS = {
  overview: 'Overview',
  vulnerabilities: 'Vulnerabilities',
  configuration: 'Configuration',
  details: 'Details',
};
export type DrawerTab = keyof typeof DRAWER_TABS;

/** The tab a URL names, or null for none (or one there is not). */
export function drawerTabOf(search: string): DrawerTab | null {
  const tab = new URLSearchParams(search).get('tab') || '';
  return Object.keys(DRAWER_TABS).includes(tab) ? (tab as DrawerTab) : null;
}

export function nodeUrl(nodeId: string, tab?: DrawerTab): string {
  const q = new URLSearchParams({ node: nodeId, ...(tab ? { tab } : {}) });
  return `/topology?${q.toString()}`;
}

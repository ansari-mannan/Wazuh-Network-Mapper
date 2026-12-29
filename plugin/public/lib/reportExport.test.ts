import { reportCsv, reportJson } from './reportExport';

const report = (extra: any = {}): any => ({
  id: 'a', name: 'web-01', managed: true, ovss: 6, node: { ip: '10.0.0.1', node_tier: 'P1' },
  cves: [{ cve: 'CVE-1', cvss: 9.8, severity: 'critical', tier: 'P1', score: 6, source: 'wazuh', package: 'a "b", c', version: '1' }],
  configFindings: [{ id: 'x', title: 'Telnet enabled', severity: null, remediation: 'off' }],
  ...extra,
});
const skipped: any = {
  state: 'ready', since: 'T', cvesCompared: true,
  groups: [
    { title: 'Risk tier changed', items: [{ asset: { id: 'a', name: 'web-01' }, from: 'P2', to: 'none' }] },
    { title: 'Skipped (Wi-Fi clients off)', items: [{ asset: { id: 'p', name: 'phone' } }] },
  ],
};

it('CSV: a row per finding, configuration finding and change, quoted', () => {
  const [head, ...rows] = reportCsv([report()], skipped).split('\r\n');
  expect(head).toMatch(/^record,type,asset,ip,tier/);
  expect(rows).toEqual([
    'finding,CVE,web-01,10.0.0.1,P1,6,critical,CVE-1,9.8,,,wazuh,"a ""b"", c",1,',
    'finding,Configuration,web-01,10.0.0.1,,,advisory,,,,,,,,Telnet enabled',
    'change,Risk tier changed,web-01,,,,,,,,,,,,P2 to Not assessed',
    'change,Skipped (Wi-Fi clients off),phone,,,,,,,,,,,,',
  ]);
});

it('CSV: a host name cannot become a formula', () => {
  const csv = reportCsv([report({ name: '=HYPERLINK("http://x")', cves: [] })], { state: 'none' });
  expect(csv).toContain(`"'=HYPERLINK(""http://x"")"`);
});

it('JSON: the assets, the filters used and the changes', () => {
  const doc = JSON.parse(reportJson([report()], skipped, 'T2', ['Severity: Critical']));
  expect([doc.scan_time, doc.filters, doc.assets[0].cves[0].cve]).toEqual(['T2', ['Severity: Critical'], 'CVE-1']);
  expect(doc.changes.groups[1].items[0].asset.name).toBe('phone');
  expect(JSON.parse(reportJson([], { state: 'error', message: 'gone' }, null, [])).changes.note).toContain('gone');
});

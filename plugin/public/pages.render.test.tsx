/**
 * @jest-environment jsdom
 */
// Renders the larger pages on the backend's golden lab outputs and compares the
// HTML with a stored snapshot, so a refactor that changes what a user sees
// fails here. EUI's generated element ids differ per run and are blanked.
import React from 'react';
import ReactDOM from 'react-dom';
import { act, Simulate } from 'react-dom/test-utils';
import { MemoryRouter, Router } from 'react-router-dom';
import { createMemoryHistory, MemoryHistory } from 'history';
import labGraph from '../test/fixtures/lab.graph.json';
import labVulns from '../test/fixtures/lab.vulnerabilities.json';
import labPaths from '../test/fixtures/lab.attack_paths.json';
import labLiveness from '../test/fixtures/lab.liveness.json';
import unmanagedGraph from '../test/fixtures/unmanaged.graph.json';

const data: Record<string, any> = {};

jest.mock('./lib/graph', () => ({ useGraph: () => data.graph }));
jest.mock('./lib/vulnerabilities', () => ({ useVulnerabilities: () => data.vulns }));
jest.mock('./lib/attackPathsData', () => ({ useAttackPaths: () => data.paths }));
// the schedule and history panels fetch on mount; leave them loading
const mockHttp = { get: () => new Promise(() => undefined) };
jest.mock('./lib/services', () => ({
  useServices: () => ({ http: mockHttp, history: data.history }),
}));
jest.mock('./lib/recommendationsData', () => ({ useRecommendations: () => data.recommendations }));
jest.mock('./lib/scan', () => ({ useScan: () => data.scan }));
jest.mock('./lib/liveness', () => {
  const { offlineHosts } = jest.requireActual('./components/topology/inactive');
  return {
    useLiveness: () => ({ liveness: data.liveness }),
    useOfflineHosts: () => (data.graph.graph ? offlineHosts(data.graph.graph, data.liveness) : []), // as the real one
  };
});

import { VulnerabilityReportPage } from './components/vulnreport/VulnerabilityReportPage';
import { hasPorts } from './components/topology/DetailSections';
import { DeviceDetail } from './components/topology/DeviceDetail';
import { ScanSettingsPage } from './components/scan/ScanSettingsPage';
import { RecommendationsPage } from './components/recommendations/RecommendationsPage';
import { AttackPathsPage } from './components/attackpaths/AttackPathsPage';
import { DRAWER_TABS, DrawerTab } from './lib/drawer';
import { ON_PATH_HELP } from './components/vulnreport/ReportControls';
import { DRAWER_PAD, DRAWER_WIDTH, drawerWidth } from './lib/faceplate';
import { accessPoint, fortigate, smallGraph, switch24, switch48, switchHp1920 } from './lib/faceplate.fixtures';

const attackPaths = (url = '/attack-paths') => (
  <MemoryRouter initialEntries={[url]}>
    <AttackPathsPage />
  </MemoryRouter>
);

function html(element: React.ReactElement): string {
  const root = document.createElement('div');
  document.body.appendChild(root);
  act(() => {
    ReactDOM.render(element, root);
  });
  // flyouts render into a portal on document.body, so read the whole body
  const out = document.body.innerHTML
    .replace(/(id|for|aria-labelledby|aria-describedby|aria-controls|list)="[^"]*"/g, '$1="X"')
    .replace(/"[^"]*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[^"]*"/g, '"X"')
    .replace(/></g, '>\n<');
  act(() => {
    ReactDOM.unmountComponentAtNode(root);
  });
  document.body.innerHTML = '';
  return out;
}

const liveness = {
  enabled: true,
  intervalSeconds: 20,
  checkedAt: '2026-10-07T09:01:00+00:00',
  graphMtime: null,
  nodes: labLiveness.passes[2].nodes,
};

function load(graph: any) {
  data.graph = { graph, fileTime: '2026-10-07T09:00:00+00:00', loading: false, error: null };
  data.vulns = { doc: labVulns, loading: false, error: null };
  data.paths = { doc: labPaths, loading: false, error: null, reload: async () => {} };
  data.liveness = liveness;
  data.scan = { scan: null, start: async () => {} };
}

describe('page rendering on the golden lab outputs', () => {
  // "last check-in 5 d ago" is relative to now: pin now so the snapshot holds.
  beforeAll(() => jest.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-10-12T12:00:00Z')));
  afterAll(() => jest.restoreAllMocks());
  beforeEach(() => load(labGraph));

  it('vulnerability report', () => {
    expect(html(<VulnerabilityReportPage />)).toMatchSnapshot();
  });

  it('vulnerability report with liveness off', () => {
    data.liveness = { enabled: false, nodes: {} };
    expect(html(<VulnerabilityReportPage />)).toMatchSnapshot();
  });

  for (const [name, graph] of [
    ['lab', labGraph],
    ['unmanaged', unmanagedGraph],
  ] as Array<[string, any]>) {
    for (const node of graph.nodes) {
      it(`device detail: ${name} ${node.node_id}`, () => {
        load(graph);
        const tab = (id: DrawerTab) => html(<DeviceDetail node={node} onClose={() => {}} tab={id} onTab={() => {}} />);
        const headings = (out: string) => Array.from(out.matchAll(/euiFlyoutBody|<h3[^>]*>([^<]*)<\/h3>/g), (m) => m[1]).filter(Boolean);
        // a device's front panel comes first, then its facts
        expect(headings(tab('overview')).slice(0, 2)).toEqual(node.kind !== 'device' ? ['Device info'] : hasPorts(node) ? ['Ports', 'Device info'] : ['Device info', 'Ports']);
        const out = (Object.keys(DRAWER_TABS) as DrawerTab[]).map(tab).join('\n');
        // every section the drawer had before the tabs is still under one of them
        const had = ['Identity'];
        if (node.cve_summary || node.ovss_status) had.push('Risk');
        if (node.kind === 'device') had.push('Ports', 'Configuration checks', 'Ports');
        else had.push('Vulnerabilities');
        if (node.open_ports) had.push('Open ports');
        for (const title of had) expect(headings(out).some((h) => h.startsWith(title))).toBe(true);
        expect(out).toMatchSnapshot();
      });
    }
  }

  const scans: Array<[string, any]> = [
    ['none', null],
    ['idle', { status: 'idle', defaults: { checkDefaultCommunities: true } }],
    ['running', { status: 'running', stage: 'Crawling the network over SNMP/LLDP', startedAt: '2026-10-07T09:00:00Z' }],
    ['failed', { status: 'failed', message: 'nmap exploded', finishedAt: '2026-10-07T09:00:00Z' }],
    ['done', { status: 'done', message: 'Scan finished.', finishedAt: '2026-10-07T09:00:00Z', defaults: { nmapUnmanaged: true } }],
  ];
  const settings = (tab: string) => (
    <MemoryRouter initialEntries={[`/scan?tab=${tab}`]}>
      <ScanSettingsPage />
    </MemoryRouter>
  );
  for (const [name, scan] of scans) {
    it(`scan settings: ${name}`, () => {
      data.scan = { scan, start: async () => {} };
      expect(html(settings('run'))).toMatchSnapshot();
    });
  }
  for (const tab of ['schedule', 'credentials', 'history']) {
    it(`scan settings, ${tab} tab`, () => {
      data.scan = { scan: null, start: async () => {} };
      expect(html(settings(tab))).toMatchSnapshot();
    });
  }
});

describe('device drawer width', () => {
  const graph = { ...smallGraph, nodes: [...smallGraph.nodes, switchHp1920, switch48, accessPoint] };
  const realWidth = window.innerWidth;
  afterEach(() => {
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: realWidth });
    jest.restoreAllMocks();
    document.body.innerHTML = '';
  });

  // opens the drawer in a window `windowWidth` px wide; jsdom has no layout, so
  // the card reports the inner width of the drawer it sits in
  function open(node: any, windowWidth: number) {
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: windowWidth });
    load(graph);
    const inner = (drawerWidth(node, windowWidth) ?? DRAWER_WIDTH) - DRAWER_PAD;
    jest.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockImplementation(function (this: HTMLElement) {
      return this.classList.contains('vmFp') || this.classList.contains('vmFpStrip') ? inner : 0;
    });
    const root = document.createElement('div');
    document.body.appendChild(root);
    act(() => {
      ReactDOM.render(<DeviceDetail node={node} onClose={() => {}} tab="overview" onTab={() => {}} />, root);
    });
    const flyout = document.querySelector('[data-test-subj="vmDetailFlyout"]') as HTMLElement;
    const svg = flyout.querySelector('[data-test-subj="vmFaceplate"]')!;
    const scale = Number(svg.getAttribute('width')) / Number(svg.getAttribute('viewBox')!.split(' ')[2]);
    const scrolls = flyout.querySelector('[data-test-subj="vmFaceplateStrip"]')!.className.includes('--scroll');
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    return { flyout, scale, scrolls };
  }

  it.each([
    ['48+4 HP', switchHp1920],
    ['48+2 Cisco', switch48],
  ])('%s at 1600 px: a drawer wide enough for the strip at scale >= 1, no scroll', (_n, node) => {
    const { flyout, scale, scrolls } = open(node, 1600);
    const wide = drawerWidth(node, 1600)!;
    expect(wide).toBeGreaterThan(DRAWER_WIDTH);
    expect(flyout.style.width).toBe(`${wide}px`);
    expect(flyout.className).toContain('vmDetailWide');
    expect(scale).toBeGreaterThanOrEqual(1);
    expect(scrolls).toBe(false);
  });

  it.each([
    ['24+2 switch', switch24],
    ['firewall', fortigate],
    ['access point', accessPoint],
  ])('%s at 1600 px keeps the usual width, and its panel fits', (_n, node) => {
    const { flyout, scale, scrolls } = open(node, 1600);
    expect(flyout.style.width).toBe('');
    expect(flyout.style.maxWidth).toBe(`${DRAWER_WIDTH}px`);
    expect(flyout.className).not.toContain('vmDetailWide');
    expect(scale).toBeGreaterThanOrEqual(1);
    expect(scrolls).toBe(false);
  });

  it('48+4 HP at 800 px: the drawer is capped at 90% and the strip scrolls', () => {
    const { flyout, scrolls } = open(switchHp1920, 800);
    expect(flyout.style.width).toBe('720px');
    expect(scrolls).toBe(true);
  });
});

describe('vulnerability report: staged filters', () => {
  beforeAll(() => jest.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-10-12T12:00:00Z')));
  afterAll(() => jest.restoreAllMocks());
  let root: HTMLDivElement;
  beforeEach(() => {
    load(labGraph);
    root = document.createElement('div');
    document.body.appendChild(root);
    act(() => {
      ReactDOM.render(<VulnerabilityReportPage />, root);
    });
  });
  afterEach(() => {
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    document.body.innerHTML = '';
  });

  const q = (subj: string) => document.querySelector(`[data-test-subj="${subj}"]`) as HTMLElement | null;
  const result = () => q('vmReportResultText')!.textContent;
  const report = () => q('vmReport')!.innerHTML;
  const click = (el: HTMLElement) =>
    act(() => {
      el.click();
    });
  // ticks one source off or on in its list
  const pick = (source: string) => {
    if (!q(`vmSource-${source}`)) click(q('vmSource')!);
    click(q(`vmSource-${source}`)!);
  };
  const applyButton = () => q('vmApplyFilters') as HTMLButtonElement;

  it('a changed filter does not change the report until Apply', () => {
    const before = { result: result(), report: report() };
    expect(applyButton().disabled).toBe(true);
    expect(q('vmFiltersChanged')).toBeNull();
    pick('nvd');
    // the draft changed, the report did not
    expect(result()).toBe(before.result);
    expect(report()).toBe(before.report);
    expect(applyButton().disabled).toBe(false);
    expect(applyButton().className).toContain('vmApply--dirty');
    expect(q('vmFiltersChanged')!.textContent).toBe('Filters changed: press Apply');
    click(applyButton());
    expect(report()).not.toBe(before.report);
    expect(result()).not.toBe(before.result);
    expect(q('vmFilterBadge-sources')!.textContent).toContain('Source: Wazuh agent, nmap');
    expect(applyButton().disabled).toBe(true);
    expect(q('vmFiltersChanged')).toBeNull();
  });

  it('Enter in a control applies the draft', () => {
    const before = result();
    pick('wazuh');
    expect(result()).toBe(before);
    act(() => {
      Simulate.keyDown(q('vmReportSearch')!, { key: 'Enter' });
    });
    expect(result()).not.toBe(before);
    expect(q('vmFilterBadge-sources')!.textContent).toContain('Source: NVD');
  });

  it('Reset restores the defaults and applies them', () => {
    const before = { result: result(), report: report() };
    pick('nvd');
    click(applyButton());
    expect(result()).not.toBe(before.result);
    click(q('vmResetFilters')!);
    expect(result()).toBe(before.result);
    expect(report()).toBe(before.report);
    expect(q('vmFilterBadge-sources')).toBeNull();
  });

  it('removing a badge applies at once', () => {
    const before = result();
    pick('nvd');
    click(applyButton());
    const remove = q('vmFilterBadge-sources')!.querySelector('button')!;
    expect(remove.getAttribute('aria-label')).toBe('Remove filter: Source: Wazuh agent, nmap service scan, OSV package match');
    click(remove);
    expect(result()).toBe(before);
    expect(q('vmFilterBadge-sources')).toBeNull();
  });

  it('the search and the device narrow it too', () => {
    act(() => {
      Simulate.change(q('vmReportSearch')!, { target: { value: 'web-01' } } as any);
    });
    click(applyButton());
    expect(result()).toMatch(/^Showing 1 asset,/);
    expect(q('vmFilterBadge-search')!.textContent).toContain('Search: web-01');
  });

  it('shows what the applied filters show', () => {
    expect(result()).toMatch(/^Showing \d+ assets?, \d+ findings?$/);
  });

  it('explains the attack path switch, and disables it with no critical asset', () => {
    click(q('vmMoreFilters')!);
    expect(document.body.textContent).toContain(ON_PATH_HELP);
    const enabled = q('vmOnPathSwitch') as HTMLButtonElement;
    expect(enabled.disabled).toBe(false);
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    data.paths = { doc: { ...labPaths, targets: [] }, loading: false, error: null, reload: async () => {} };
    act(() => {
      ReactDOM.render(<VulnerabilityReportPage />, root);
    });
    click(q('vmMoreFilters')!);
    const disabled = q('vmOnPathSwitch') as HTMLButtonElement;
    expect(disabled.disabled).toBe(true);
    // the help is the tooltip on the disabled switch
    expect(disabled.closest('.euiToolTipAnchor')).not.toBeNull();
  });
});

describe('vulnerability report: contents, changes and export', () => {
  beforeAll(() => jest.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-10-12T12:00:00Z')));
  afterAll(() => jest.restoreAllMocks());
  const pending = mockHttp.get;
  const root = document.createElement('div');
  const saved: Array<{ name: string; blob: Blob }> = [];
  const q = (subj: string) => document.querySelector(`[data-test-subj="${subj}"]`) as HTMLElement;
  const click = (el: HTMLElement) => act(() => el.click());
  const entry = (id: string) => ({ id, time: '2026-10-07T08:00:00.000Z', trigger: 'manual', files: [], counts: {}, stages: [] });
  const noNvd = { ...labVulns, hosts: { ...labVulns.hosts, 'endpoint:102': { ...(labVulns.hosts as any)['endpoint:102'], findings: [] } } };

  async function open(scans: number) {
    load(labGraph);
    (mockHttp as any).get = async (url: string) =>
      url === '/api/vulnmapper/history'
        ? [entry('b'), entry('a')].slice(0, scans)
        : {
            current: { entry: entry('b'), graph: labGraph, vulns: labVulns, attackPaths: null },
            previous: {
              entry: entry('a'),
              graph: { ...labGraph, nodes: labGraph.nodes.filter((n) => n.node_id !== 'endpoint:103') },
              vulns: noNvd,
              attackPaths: null,
            },
          };
    document.body.appendChild(root);
    await act(async () => {
      ReactDOM.render(<VulnerabilityReportPage />, root);
    });
    await act(async () => undefined);
  }
  async function exported(format: string) {
    click(q('vmExport'));
    click(q(`vmExport-${format}`));
    await act(async () => undefined);
    const { name, blob } = saved.pop()!;
    const text = await new Promise<string>((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.readAsText(blob);
    });
    return { name, text };
  }
  beforeEach(() => {
    (URL as any).createObjectURL = (blob: Blob) => {
      saved.push({ name: '', blob });
      return 'blob:x';
    };
    (URL as any).revokeObjectURL = () => {};
    jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      if (this.download) saved[saved.length - 1].name = this.download;
    });
  });
  afterEach(() => {
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    document.body.innerHTML = '';
    mockHttp.get = pending;
  });

  it('one Export menu, with the three formats', async () => {
    await open(1);
    click(q('vmExport'));
    const items = Array.from(document.querySelectorAll('[data-test-subj^="vmExport-"]'));
    expect(items.map((i) => i.textContent)).toEqual(['CSV', 'JSON', 'Print/PDF']);
    expect(q('vmExportPdf')).toBeNull();
  });

  it('the contents link to every section, with counts', async () => {
    await open(2);
    const links = Array.from(q('vmContents').querySelectorAll('a'));
    expect(links.map((a) => a.getAttribute('href')!.slice(1)).map((id) => document.getElementById(id)?.tagName)).toEqual(
      links.map(() => 'SECTION')
    );
    const findings = /, (\d+) findings/.exec(q('vmReportResultText').textContent!)![1];
    expect(links.map((a) => a.textContent)).toContain(`Findings (${findings})`);
    const items = q('vmReportChanges').querySelectorAll('li').length;
    expect(items).toBeGreaterThan(1);
    expect(links.map((a) => a.textContent)).toContain(`Changes since the last scan (${items})`);
  });

  it('lists the changes on the page, in print and in both files', async () => {
    await open(2);
    const text = q('vmReportChanges').textContent!;
    expect(text).toContain('New devices (1)kiosk-01');
    expect(text).toMatch(/New CVEs \(\d+\)CVE-\d+-\d+ on db-01/);
    // print shows the report element, less what is screen only
    expect(q('vmReport').contains(q('vmReportChanges'))).toBe(true);
    expect(q('vmReportChanges').closest('.vmScreenOnly')).toBeNull();

    const csv = await exported('csv');
    expect(csv.name).toMatch(/^ntm-apa-mapper-vuln-report-.*\.csv$/);
    expect(csv.text).toContain('\r\nchange,New devices,kiosk-01,');
    expect(csv.text).toMatch(/\r\nchange,New CVEs,db-01,.*CVE-/);
    const json = JSON.parse((await exported('json')).text);
    expect(json.changes.groups.map((g: any) => g.title)).toEqual(expect.arrayContaining(['New CVEs', 'New devices']));
    // every asset assessed (two hosts are offline), whatever Top N shows
    expect(json.assets).toHaveLength(labGraph.nodes.length - 2);
  });

  it('says so everywhere when there is no earlier scan', async () => {
    await open(1);
    const none = 'No earlier scan to compare with.';
    expect(q('vmReportChanges').textContent).toBe(none);
    expect((await exported('csv')).text).toContain(none);
    expect(JSON.parse((await exported('json')).text).changes).toEqual({ note: none });
  });
});

describe('attack paths: the selected route card', () => {
  let root: HTMLDivElement;
  // three routes to one target; a copy of route #2 from another start is #3
  const [r1, r2] = labPaths.targets[1].routes;
  const three = { ...r2, rank: 3, start: 'host:00:00:00:00:00:03', likelihood: r2.likelihood - 0.1 };
  const doc = { ...labPaths, targets: [{ ...labPaths.targets[1], routes: [r1, r2, three] }] };

  beforeEach(() => {
    load(labGraph);
    data.paths = { doc, loading: false, error: null, reload: async () => {} };
    root = document.createElement('div');
    document.body.appendChild(root);
    act(() => {
      ReactDOM.render(attackPaths(), root);
    });
  });
  afterEach(() => {
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    document.body.innerHTML = '';
  });

  const cards = () => Array.from(root.querySelectorAll<HTMLElement>('[data-test-subj="vmRouteTile"]'));
  // the rank of each selected card
  const selected = () =>
    cards()
      .filter((c) => c.getAttribute('aria-current') === 'true')
      .map((c) => /#(\d+)/.exec(c.textContent!)![1]);

  it('marks only the clicked card selected, and arrow keys move it', () => {
    expect(selected()).toEqual(['1']);
    act(() => {
      Simulate.click(cards()[2]);
    });
    expect(selected()).toEqual(['3']);
    const card = cards()[2];
    expect(card.getAttribute('aria-current')).toBe('true');
    expect(card.textContent).toContain('Selected');
    expect(cards().filter((c) => c.textContent!.includes('Selected'))).toHaveLength(1);

    const key = (k: string) =>
      act(() => {
        Simulate.keyDown(root.querySelector('.vmRouteTile--selected')!, { key: k });
      });
    key('ArrowUp');
    expect(selected()).toEqual(['2']);
    key('ArrowUp');
    key('ArrowUp');
    expect(selected()).toEqual(['1']);
    key('ArrowDown');
    expect(selected()).toEqual(['2']);
  });
});

describe('recommendations: assets', () => {
  const root = document.createElement('div');
  let router: MemoryHistory;
  const show = (url: string) => {
    router = createMemoryHistory({ initialEntries: [url] });
    data.history = router;
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
      ReactDOM.render(<Router history={router as any}><RecommendationsPage /></Router>, root);
    });
  };
  const q = (subj: string) => document.querySelector(`[data-test-subj="${subj}"]`) as HTMLElement;
  const panels = () => Array.from(root.querySelectorAll('.vmRec'));
  const L2 = 'device:00:17:95:be:b2:00';
  beforeEach(() => {
    load(labGraph);
    data.recommendations = { file: { statuses: {} }, loading: false, error: null, setStatus: async () => {} };
    document.body.appendChild(root);
    show('/recommendations');
  });
  afterEach(() => {
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    document.body.innerHTML = '';
  });

  it('a badge opens the map on that device', () => {
    const badge = Array.from(root.querySelectorAll<HTMLElement>('[data-test-subj="vmRecAsset"]')).find((b) => b.textContent === 'L2-Switch')!;
    expect(badge.getAttribute('href')).toContain('/topology?node=');
    act(() => badge.click());
    expect(router.location.pathname).toBe('/topology');
    expect(new URLSearchParams(router.location.search).get('node')).toBe(L2);
  });

  it('the asset filter narrows the list, with counts, and survives a reload', () => {
    const all = panels().length;
    act(() => q('vmRecAssetFilter').click());
    const option = q(`vmRecAssetFilter-${L2}`);
    const count = Number(/^L2-Switch \((\d+)\)$/.exec(option.textContent!)![1]);
    act(() => option.click());
    expect(count).toBeLessThan(all);
    expect(panels()).toHaveLength(count);
    for (const p of panels()) expect(p.textContent).toContain('L2-Switch');
    const { search } = router.location;
    show(`/recommendations${search}`);
    expect(panels()).toHaveLength(count);
    show('/recommendations?asset=device:gone');
    expect(panels()).toHaveLength(all);
  });
});

it('after Reset scan data the pages show their empty states', () => {
  data.graph = { graph: null, fileTime: null, loading: false, error: null, noGraph: true };
  data.vulns = { doc: { metadata: { state: 'absent' }, cves: {}, hosts: {} }, loading: false, error: null };
  data.paths = { doc: { metadata: { state: 'absent' }, targets: [], starting_points: [], per_asset: [], not_placed: [] }, loading: false, error: null, reload: async () => {} };
  data.liveness = { ...liveness, checkedAt: null, nodes: {} };
  data.recommendations = { file: { statuses: {} }, loading: false, error: null };
  expect(html(<VulnerabilityReportPage />)).toContain('No scan yet');
  expect(html(<MemoryRouter><RecommendationsPage /></MemoryRouter>)).toContain('No scan yet');
  expect(html(attackPaths())).toContain('No attack paths yet');
  data.scan = { scan: { status: 'idle', message: null, startedAt: null, finishedAt: null } };
  expect(html(<MemoryRouter><ScanSettingsPage /></MemoryRouter>)).toContain('There is no map yet.');
});

it('attack paths: says routes from Wi-Fi clients are missing when the scan skipped them', () => {
  const note = "Wi-Fi clients were skipped in this scan: routes that start from Wi-Fi clients aren't shown";
  load(labGraph);
  expect(html(attackPaths())).not.toContain('vmWifiSkipped');
  load({ ...labGraph, metadata: { ...labGraph.metadata, warnings: [{ type: 'wifi_skipped', access_points: ['AP1'] }] } });
  expect(html(attackPaths())).toContain(note);
});

it('attack paths: lists the hosts with no place, not every asset without a VLAN', () => {
  load(labGraph);
  const at = document.createElement('div');
  at.innerHTML = html(attackPaths());
  const text = at.querySelector('[data-test-subj="vmNotPlaced"]')!.textContent!.trim();
  expect(text).toMatch(/^Not placed on the map \(5 hosts, in no route\): /);
  expect(text).toContain('web-01 (its address is in no subnet of the devices the scan reached)');
  expect(labPaths.not_placed.length).toBeGreaterThan(5);
});

describe('attack paths: groups', () => {
  const base = labPaths.targets[1].routes[0];
  const routes = [
    { ...base, start: 'host:7a:bd:06:18:06:2c', start_kind: 'unmanaged_host', rank: 1, likelihood: 0.9 },
    { ...base, start: 'endpoint:103', start_kind: 'managed_host', rank: 2, likelihood: 0.6 },
    { ...base, start: 'endpoint:104', start_kind: 'managed_host', rank: 3, likelihood: 0.2 },
  ];
  const doc = { ...labPaths, targets: [labPaths.targets[0], { ...labPaths.targets[1], routes }].map((t, i) => (i ? t : { ...t, routes: [] })) };
  const root = document.createElement('div');
  let url = '';
  const render = (at: string) => {
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
      ReactDOM.render(attackPaths(at), root);
    });
  };
  const q = (subj: string) => root.querySelector(`[data-test-subj="${subj}"]`) as HTMLElement;
  beforeEach(() => {
    load(labGraph);
    data.paths = { doc, loading: false, error: null, reload: async () => {} };
    data.history = { push: (to: string) => (url = to), replace: (to: string) => (url = to) };
    document.body.appendChild(root);
    render('/attack-paths');
  });
  afterEach(() => {
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    document.body.innerHTML = '';
  });
  const ranks = (group: string) =>
    Array.from(q(group).querySelectorAll('[data-test-subj="vmRouteTile"]')).map((c) => /#(\d+)/.exec(c.textContent!)![1]);

  it('by what the attacker starts from, with counts, the worst first and no empty group', () => {
    expect(q('vmRouteGroup-managed_host').querySelector('h3')!.textContent).toBe('From infected PCs (2)');
    expect(q('vmRouteGroup-unmanaged_host').querySelector('h3')!.textContent).toBe('From unmanaged hosts (1)');
    expect(q('vmRouteGroup-spare_ports')).toBeNull();
    expect(ranks('vmRouteGroup-managed_host')).toEqual(['2', '3']);
    expect(q('vmCriticalAssets').querySelector('h3')!.textContent).toBe('Critical assets');
    expect(root.textContent).not.toMatch(/protect/i);
    // a target nothing reaches is still named
    expect(q('vmNoRoutes').textContent).toContain('no route found');
  });

  it('a group closes into the URL, and opens closed from it', () => {
    act(() => q('vmRouteGroup-managed_host').querySelector('button')!.click());
    expect(url).toBe('/attack-paths?closed=managed_host');
    render(url);
    expect(ranks('vmRouteGroup-managed_host')).toEqual([]);
    expect(ranks('vmRouteGroup-unmanaged_host')).toEqual(['1']);
    act(() => q('vmRouteGroup-managed_host').querySelector('button')!.click());
    expect(url).toBe('/attack-paths');
  });

  it('a card shows its chain, opens a hop in the drawer and the route on the map', () => {
    const card = q('vmRouteGroup-unmanaged_host').querySelector('[data-test-subj="vmRouteTile"]')!;
    const hops = Array.from(card.querySelectorAll<HTMLElement>('.vmChain__hop button'));
    expect(card.querySelector('[data-test-subj="vmChain"]')!.textContent).toMatch(/^172\.20\.80\.1 → CYFOR-AP1 → /);
    act(() => hops[1].click());
    expect(document.querySelector('#vmDetailTitle')!.textContent).toBe('CYFOR-AP1');
    act(() => (card.querySelector('[data-test-subj="vmTileShowOnMap"]') as HTMLElement).click());
    const query = new URLSearchParams(url.split('?')[1]);
    expect(url.startsWith('/topology?')).toBe(true);
    expect(query.get('route')!.split(',').slice(0, 2)).toEqual(['host:7a:bd:06:18:06:2c', 'device:54:75:d0:ab:bd:1a']);
  });
});

describe('attack paths: spare-port starts', () => {
  // the lab's L3-Switch marked critical, reached from its own spare ports (one hop)
  // and from spare ports on L2-Switch (two hops)
  const L3 = 'device:00:23:ac:e5:74:00';
  const L2 = 'device:00:17:95:be:b2:00';
  const onL3 = `start:spare-ports:${L3}:20`;
  const onL2 = `start:spare-ports:${L2}:10`;
  const l3Ports = Array.from({ length: 9 }, (_, i) => `Fa1/0/${i + 7}`);
  const l2Ports = Array.from({ length: 10 }, (_, i) => `Fa0/${i + 9}`);
  const telnet = (from: string, to: string) =>
    ({ kind: 'misconfiguration', from, to, value: 0.2, check: 'mgmt-telnet-enabled', title: 'Telnet enabled' }) as const;
  const route = (start: string, steps: any[], rank: number) => ({
    ...labPaths.targets[1].routes[0], target: L3, start, start_kind: 'spare_ports', steps, rank, likelihood: 0.2 / rank,
  });
  const doc = {
    ...labPaths,
    starting_points: [
      { id: onL3, kind: 'spare_ports', switch: L3, switch_label: 'L3-Switch', vlans: [20], listed_ports: 9, ports: l3Ports },
      { id: onL2, kind: 'spare_ports', switch: L2, switch_label: 'L2-Switch', vlans: [10], listed_ports: 10, ports: l2Ports },
    ],
    targets: [{ ...labPaths.targets[1], routes: [route(onL3, [telnet(onL3, L3)], 1), route(onL2, [telnet(onL2, L2), telnet(L2, L3)], 2)] }],
  };
  let root: HTMLDivElement;
  let pushed: string[];
  beforeEach(() => {
    load(labGraph);
    data.paths = { doc, loading: false, error: null, reload: async () => {} };
    pushed = [];
    data.history = { push: (url: string) => pushed.push(url) };
    root = document.createElement('div');
    document.body.appendChild(root);
    act(() => {
      ReactDOM.render(attackPaths(), root);
    });
  });
  afterEach(() => {
    act(() => {
      ReactDOM.unmountComponentAtNode(root);
    });
    document.body.innerHTML = '';
  });
  const cards = () => Array.from(root.querySelectorAll<HTMLElement>('[data-test-subj="vmRouteTile"]'));

  it('cards name the switch that holds the ports, and say when it is the target', () => {
    expect(cards()[0].textContent).toContain('from 9 spare port(s) in VLAN 20 on L3-Switch (on the target itself)');
    expect(cards()[1].textContent).toContain('from 10 spare port(s) in VLAN 10 on L2-Switch');
    expect(cards()[1].textContent).not.toContain('on the target itself');
    expect(root.querySelector('[data-test-subj="vmRouteDetail"]')!.textContent).toContain(
      'Assumes 9 spare port(s) in VLAN 20 on L3-Switch (on the target itself)'
    );
  });

  // the map URL "Show on map" opens, and step 1 of the selected route's cards
  const showOnMap = (card: number) => {
    act(() => {
      Simulate.click(cards()[card]);
    });
    act(() => {
      Simulate.click(root.querySelector('[data-test-subj="vmShowOnMap"]')!);
    });
    return new URLSearchParams(pushed[0].split('?')[1]);
  };
  const firstStep = () => root.querySelector('[data-test-subj="vmRouteDetail"] .euiPanel')!.textContent;

  it('one hop: the map walks the target alone, entered by its own spare ports', () => {
    const q = showOnMap(0);
    expect(q.get('route')).toBe(L3);
    expect([q.get('entry'), q.get('entryVlan'), q.get('ports')]).toEqual([L3, '20', l3Ports.join(',')]);
    expect(firstStep()).toBe(`Plug into a spare port in VLAN 20 on L3-SwitchPorts: ${l3Ports.join(', ')}`);
  });

  it('the switch drawer shows its front panel with the entry ports ringed', () => {
    const l3 = labGraph.nodes.find((n: any) => n.node_id === L3) as any;
    const entry = { switch: L3, vlan: 20, ports: ['Fa1/0/2', 'Fa1/0/3'] };
    act(() => {
      ReactDOM.render(<DeviceDetail node={l3} onClose={() => {}} route={[L3]} entry={entry} tab="overview" onTab={() => {}} />, root);
    });
    const flyout = document.querySelector('[data-test-subj="vmDetailFlyout"]')!;
    expect(Array.from(flyout.querySelectorAll('h3')).map((h) => h.textContent)).toContain('Ports');
    const ringed = Array.from(flyout.querySelectorAll('.vmFpRoute')).map((r) => r.parentElement!.getAttribute('data-port'));
    expect(ringed).toEqual(['FastEthernet1/0/2', 'FastEthernet1/0/3']);
  });

  it('two hops: the map walks L2 -> L3, entered by the spare ports on L2', () => {
    const q = showOnMap(1);
    expect(q.get('route')).toBe(`${L2},${L3}`);
    expect([q.get('entry'), q.get('entryVlan'), q.get('ports')]).toEqual([L2, '10', l2Ports.join(',')]);
    expect(firstStep()).toBe(`Plug into a spare port in VLAN 10 on L2-SwitchPorts: ${l2Ports.join(', ')}`);
  });
});

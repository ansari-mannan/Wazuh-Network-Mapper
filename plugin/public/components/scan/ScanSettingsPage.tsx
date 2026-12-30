// The scan settings page, one tab per job (?tab= in the URL): start a scan
// (its bar, three cards of options, and Reset scan data at the bottom), set the
// schedule and the credentials, and browse the scan history. The form's state lives in the page, so it survives
// a look at another tab.
import React, { ReactNode, useState } from 'react';
import { useLocation } from 'react-router-dom';
import {
  EuiButton,
  EuiCallOut,
  EuiFlexGroup,
  EuiFlexItem,
  EuiIconTip,
  EuiLoadingSpinner,
  EuiPanel,
  EuiSpacer,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTitle,
} from '@elastic/eui';
import { ActiveChecks } from '../../../common';
import { backgroundScanText, useScan } from '../../lib/scan';
import { useGraph } from '../../lib/graph';
import { useServices } from '../../lib/services';
import { GraphCredentials, LastScan } from './GraphSource';
import { ScanStatus } from './ScanStatus';
import { ScheduledScans } from './ScheduledScans';
import { OptionSwitch, OptionText, SKIP_WIFI } from './OptionSwitch';
import { ResetSection } from './ResetSection';
import { RunBar } from './RunBar';
import { ScanHistory } from './ScanHistory';
import { NvdKey } from './NvdKey';
import { NmapMissing, useNmap } from './Nmap';

type Check = { key: keyof ActiveChecks; testSubj: string; text: OptionText };

const ACTIVE_CHECKS: Check[] = [
  {
    key: 'checkDefaultCommunities',
    testSubj: 'vmCheckDefaultCommunities',
    text: {
      label: 'Try default SNMP names',
      help: 'Tests public and private. Devices may log failed logins.',
      detail: 'Each device gets two extra read-only SNMP requests, one with each name.',
    },
  },
  {
    key: 'checkManagementPorts',
    testSubj: 'vmCheckManagementPorts',
    text: {
      label: 'Check telnet and web admin',
      help: 'Opens port 23 and 80 once. No login is tried.',
      detail: 'Only on devices that do not report these ports over SNMP. The connection is closed at once and nothing is sent.',
    },
  },
  {
    key: 'probeUnmanagedSnmp',
    testSubj: 'vmProbeUnmanagedSnmp',
    text: {
      label: 'Ask unmanaged hosts by SNMP',
      help: 'Sends your community to hosts without Wazuh. Use only on trusted networks.',
      detail: 'At most 256 hosts are asked. Nobody has verified them, so a hostile one would receive the community this scan uses.',
    },
  },
];
const NMAP: Check = {
  key: 'nmapUnmanaged',
  testSubj: 'vmNmapUnmanaged',
  text: {
    label: 'Scan unmanaged hosts',
    help: 'Finds open ports and versions, then looks up CVEs.',
    detail: 'Runs nmap -sV on the hosts without a Wazuh agent that the scan found, never on managed hosts or network devices. The CVEs are potential ones, from NVD.',
  },
};
const FRESH: OptionText = {
  label: 'Fresh scan',
  help: 'Ignores saved results and scans again.',
  detail: 'Otherwise a host that nmap scanned in the last 24 hours is not scanned again.',
};
const REPLACE: OptionText = {
  label: 'Replace map if no device answers',
  help: 'When off, the old map is kept if SNMP fails.',
  detail: 'When on, a scan that reaches no network device still replaces the map, which then shows hosts only.',
};

/** Where the crawl starts, in one line: the addresses in vulnmapper.seeds, or the gateways that answered the last scan. */
export function startLine(seeds: string[]): string {
  const last = seeds[seeds.length - 1];
  const named = seeds.length > 1 ? `${seeds.slice(0, -1).join(', ')} and ${last}` : last;
  return `Starts at ${named || "the server's gateway"} and follows the cables from there.`;
}

function OptionCard({ title, subtitle, testSubj, children }: { title: string; subtitle?: string; testSubj: string; children: ReactNode }) {
  return (
    <EuiPanel paddingSize="m" data-test-subj={testSubj}>
      <EuiTitle size="xs">
        <h2>{title}</h2>
      </EuiTitle>
      {subtitle && (
        <EuiText size="xs" color="subdued">
          <p>{subtitle}</p>
        </EuiText>
      )}
      <EuiSpacer size="m" />
      {children}
    </EuiPanel>
  );
}

const TABS = { run: 'Run a scan', schedule: 'Schedule', credentials: 'Credentials', history: 'History' };
type Tab = keyof typeof TABS;

/** The tab a URL asks for; ?history=<scan id> alone is a link to that scan. */
export function tabOf(search: string): Tab {
  const params = new URLSearchParams(search);
  const tab = params.get('tab') || (params.has('history') ? 'history' : '');
  return Object.keys(TABS).includes(tab) ? (tab as Tab) : 'run';
}

export function ScanSettingsPage() {
  const { history } = useServices();
  const tab = tabOf(useLocation().search);
  const { scan, start } = useScan();
  const { graph } = useGraph();
  // The community string lives only in this component's state: it is never
  // written to browser storage and is sent once, with the scan request.
  const [community, setCommunity] = useState('');
  // Each switch starts from the server's default (vulnmapper.<key>, off) until
  // the user flips it.
  const [choices, setChoices] = useState<Partial<ActiveChecks>>({});
  const { nmap, checking, checkAgain } = useNmap();
  // without nmap the switch is off and disabled, whatever the default says
  const nmapMissing = nmap?.available === false;
  const checks = Object.fromEntries(
    [...ACTIVE_CHECKS, NMAP].map(({ key }) => [key, choices[key] ?? Boolean(scan?.defaults?.[key])])
  ) as ActiveChecks;
  if (nmapMissing) checks.nmapUnmanaged = false;
  const running = scan?.status === 'running';
  // an automatic or scheduled scan, which Run scan may stop; a manual one keeps the form locked
  const background = running && (scan?.trigger === 'automatic' || scan?.trigger === 'scheduled');
  const busy = running && !background;
  const [offer, setOffer] = useState<string | null>(null);
  // a scan whose crawl polls no device keeps the previous map unless this is on
  const [replaceEmpty, setReplaceEmpty] = useState(false);
  // nmap every host again rather than reusing what it found in the last 24 h
  const [freshServiceScan, setFreshServiceScan] = useState(false);
  const [skipWifiClients, setSkipWifiClients] = useState(false);
  const answered = (graph?.metadata?.seeds ?? []).filter((s) => s.answered).map((s) => s.ip);
  const seeds = scan?.seeds?.length ? scan.seeds : answered;

  const run = () => {
    if (busy) return;
    if (background) return setOffer(backgroundScanText(scan, Date.now()));
    start(community, { ...checks, replaceEmpty, freshServiceScan, skipWifiClients });
  };
  const stopAndRun = () => {
    setOffer(null);
    start(community, { ...checks, replaceEmpty, freshServiceScan, skipWifiClients, preempt: true });
  };

  const checkSwitch = ({ key, testSubj, text }: Check, missing = false) => (
    <OptionSwitch
      key={key}
      text={text}
      checked={checks[key]}
      onChange={(on) => setChoices({ ...choices, [key]: on })}
      disabled={busy || missing}
      data-test-subj={testSubj}
    />
  );

  const content: Record<Tab, () => ReactNode> = {
    run: () => (
      <>
        <RunBar scan={scan} graph={graph} community={community} onCommunity={setCommunity} onRun={run} busy={busy}>
          {offer && background && (
            <>
              <EuiSpacer size="m" />
              <EuiCallOut size="s" color="primary" iconType="clock" title={offer} data-test-subj="vmBackgroundScanOffer">
                <EuiFlexGroup gutterSize="s" responsive={false}>
                  <EuiFlexItem grow={false}>
                    <EuiButton size="s" onClick={() => setOffer(null)} data-test-subj="vmWaitForScan">
                      Wait for it
                    </EuiButton>
                  </EuiFlexItem>
                  <EuiFlexItem grow={false}>
                    <EuiButton size="s" color="warning" onClick={stopAndRun} data-test-subj="vmStopAndRun">
                      Stop it and run mine
                    </EuiButton>
                  </EuiFlexItem>
                </EuiFlexGroup>
              </EuiCallOut>
            </>
          )}
        </RunBar>
        <EuiSpacer size="m" />
        <ScanStatus scan={scan} hasGraph={!!graph} />
        <EuiSpacer size="m" />
        <div className="vmScanCards">
          <OptionCard title="Scan scope" testSubj="vmCardScope">
            <OptionSwitch
              text={SKIP_WIFI}
              checked={skipWifiClients}
              onChange={setSkipWifiClients}
              disabled={busy}
              data-test-subj="vmSkipWifiClients"
            />
            <OptionSwitch text={REPLACE} checked={replaceEmpty} onChange={setReplaceEmpty} disabled={busy} data-test-subj="vmReplaceEmpty" />
            <EuiSpacer size="m" />
            <EuiText size="xs" color="subdued">
              <p>
                <span data-test-subj="vmSeeds">{startLine(seeds)}</span>{' '}
                <EuiIconTip
                  type="iInCircle"
                  color="subdued"
                  aria-label="More about where the scan starts"
                  content="An admin can change the starting point with vulnmapper.seeds in opensearch_dashboards.yml."
                />
              </p>
            </EuiText>
          </OptionCard>
          <OptionCard title="Active checks" subtitle="Off by default" testSubj="vmCardChecks">
            {ACTIVE_CHECKS.map((check) => checkSwitch(check))}
          </OptionCard>
          <OptionCard title="Service scan (nmap)" testSubj="vmCardNmap">
            {checkSwitch(NMAP, nmapMissing)}
            <OptionSwitch
              text={FRESH}
              checked={freshServiceScan && checks.nmapUnmanaged}
              onChange={setFreshServiceScan}
              disabled={busy || !checks.nmapUnmanaged}
              data-test-subj="vmFreshServiceScan"
            />
            <EuiSpacer size="m" />
            {nmapMissing && <NmapMissing checking={checking} onCheckAgain={checkAgain} />}
            {nmap?.version && (
              <EuiText size="xs" color="subdued" data-test-subj="vmNmapVersion">
                <p>nmap {nmap.version} is installed on the server.</p>
              </EuiText>
            )}
          </OptionCard>
        </div>
        <EuiSpacer size="l" />
        <ResetSection />
      </>
    ),
    schedule: () => <ScheduledScans />,
    credentials: () => (
      <>
        <NvdKey />
        <EuiSpacer size="m" />
        <GraphCredentials />
      </>
    ),
    history: () => (
      <>
        <ScanHistory />
        <EuiSpacer size="m" />
        <LastScan />
      </>
    ),
  };

  return (
    <div className="vmScanSettings">
      <EuiTabs>
        {(Object.keys(TABS) as Tab[]).map((id) => (
          <EuiTab
            key={id}
            id={`vmScanTab-${id}`}
            isSelected={id === tab}
            aria-controls="vmScanTabPanel"
            onClick={() => history.push(`/scan?tab=${id}`)}
            data-test-subj={`vmScanTab-${id}`}
          >
            {TABS[id]}
            {id === 'run' && running && (
              <>
                {' '}
                <EuiLoadingSpinner size="s" aria-label="A scan is running" data-test-subj="vmScanTabRunning" />
              </>
            )}
          </EuiTab>
        ))}
      </EuiTabs>
      <EuiSpacer size="m" />
      <div role="tabpanel" id="vmScanTabPanel" aria-labelledby={`vmScanTab-${tab}`}>
        {content[tab]()}
      </div>
    </div>
  );
}

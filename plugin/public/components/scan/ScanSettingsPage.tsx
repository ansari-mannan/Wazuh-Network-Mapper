// The scan settings page, one tab per job (?tab= in the URL): start a scan
// (with the optional active checks), set the schedule, the credentials, and
// browse the scan history. The form's state lives in the page, so it survives
// a look at another tab.
import React, { ReactNode, useState } from 'react';
import { useLocation } from 'react-router-dom';
import {
  EuiButton,
  EuiCallOut,
  EuiFieldPassword,
  EuiFlexGroup,
  EuiFlexItem,
  EuiForm,
  EuiFormRow,
  EuiLoadingSpinner,
  EuiPanel,
  EuiSpacer,
  EuiSwitch,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTitle,
} from '@elastic/eui';
import { ActiveChecks } from '../../../common';
import { backgroundScanText, useScan } from '../../lib/scan';
import { useGraph } from '../../lib/graph';
import { useServices } from '../../lib/services';
import { GraphCredentials, GraphSource, LastScan } from './GraphSource';
import { ScanStatus } from './ScanStatus';
import { DangerZone } from './DangerZone';
import { ScheduledScans } from './ScheduledScans';
import { SkipWifiSwitch } from './SkipWifiSwitch';
import { ScanHistory } from './ScanHistory';
import { NvdKey } from './NvdKey';
import { NmapMissing, useNmap } from './Nmap';

// The optional active checks, in the order shown; what each sends, in one sentence.
const ACTIVE_CHECKS: Array<{ key: keyof ActiveChecks; label: string; help: string; testSubj: string }> = [
  {
    key: 'checkDefaultCommunities',
    label: 'Also test factory-default SNMP names (public, private)',
    help: 'Each device gets two extra read-only SNMP requests with these names; the network may log them as failed logins.',
    testSubj: 'vmCheckDefaultCommunities',
  },
  {
    key: 'checkManagementPorts',
    label: 'Test whether telnet and web management answer on devices that do not report it',
    help: 'Each such device gets one TCP connection to port 23 and one to port 80, closed at once; nothing is sent and no login is tried.',
    testSubj: 'vmCheckManagementPorts',
  },
  {
    key: 'probeUnmanagedSnmp',
    label: 'Ask unmanaged hosts for their identity over SNMP',
    help: 'Sends this scan’s SNMP credential to every host without a Wazuh agent (at most 256), and those machines are not verified: one that is hostile receives the credential.',
    testSubj: 'vmProbeUnmanagedSnmp',
  },
  {
    key: 'nmapUnmanaged',
    label: 'Service-scan unmanaged hosts with nmap',
    help: 'Actively connects to and probes the discovered unmanaged hosts (nmap -sV: open ports and service versions, then NVD for potential CVEs). Never managed hosts or network devices. nmap must be installed on the Wazuh server.',
    testSubj: 'vmNmapUnmanaged',
  },
];

const TABS = { run: 'Run a scan', schedule: 'Schedule', credentials: 'Credentials', history: 'History', danger: 'Danger zone' };
type Tab = keyof typeof TABS;

/** The tab a URL asks for; ?history=<scan id> alone is a link to that scan. */
export function tabOf(search: string): Tab {
  const params = new URLSearchParams(search);
  const tab = params.get('tab') || (params.has('history') ? 'history' : '');
  return tab in TABS ? (tab as Tab) : 'run';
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
    ACTIVE_CHECKS.map(({ key }) => [key, choices[key] ?? Boolean(scan?.defaults?.[key])])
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
  const seeds = scan?.seeds ?? [];

  const run = () => {
    if (busy) return;
    if (background) return setOffer(backgroundScanText(scan, Date.now()));
    start(community, { ...checks, replaceEmpty, freshServiceScan, skipWifiClients });
  };
  const stopAndRun = () => {
    setOffer(null);
    start(community, { ...checks, replaceEmpty, freshServiceScan, skipWifiClients, preempt: true });
  };

  const content: Record<Tab, () => ReactNode> = {
    run: () => (
      <EuiFlexGroup gutterSize="m" alignItems="flexStart">
        <EuiFlexItem grow={3}>
          <EuiPanel paddingSize="m">
            <EuiTitle size="xs">
              <h2>Run a scan</h2>
            </EuiTitle>
            <EuiSpacer size="m" />
            <EuiForm>
              <EuiFormRow
                label="SNMP community string"
                helpText="Sent to the server with this scan only and never stored in the browser. Leave empty to use the SNMP settings of the dashboard server's environment."
              >
                <EuiFieldPassword
                  type="password"
                  value={community}
                  onChange={(e) => setCommunity(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') run();
                  }}
                  autoComplete="new-password"
                  disabled={busy}
                  data-test-subj="vmCommunity"
                />
              </EuiFormRow>
              <EuiFormRow
                label="Crawl starts from"
                helpText="Set with vulnmapper.seeds in opensearch_dashboards.yml."
              >
                <EuiText size="s" data-test-subj="vmSeeds">
                  {seeds.length
                    ? seeds.join(', ')
                    : "The dashboard server's default gateway and LLDP neighbours (no vulnmapper.seeds set)"}
                </EuiText>
              </EuiFormRow>
              <EuiFormRow helpText="Off: if no network device answers SNMP, the scan fails and the current map is kept.">
                <EuiSwitch
                  label="Replace the map even if no device answered"
                  checked={replaceEmpty}
                  onChange={(e) => setReplaceEmpty(e.target.checked)}
                  disabled={busy}
                  data-test-subj="vmReplaceEmpty"
                />
              </EuiFormRow>
              <SkipWifiSwitch
                checked={skipWifiClients}
                onChange={setSkipWifiClients}
                disabled={busy}
                data-test-subj="vmSkipWifiClients"
              />
              <EuiSpacer size="m" />
              <EuiTitle size="xxs">
                <h3>Active checks: optional, off by default</h3>
              </EuiTitle>
              <EuiText size="xs" color="subdued">
                <p>Each one sends something to the network that the scan otherwise would not.</p>
              </EuiText>
              <EuiSpacer size="s" />
              {ACTIVE_CHECKS.map(({ key, label, help, testSubj }) => (
                <EuiFormRow
                  key={key}
                  helpText={
                    key === 'nmapUnmanaged' && nmap?.version ? (
                      <>
                        {help} <span data-test-subj="vmNmapVersion">(nmap {nmap.version})</span>
                      </>
                    ) : (
                      help
                    )
                  }
                >
                  <EuiSwitch
                    label={label}
                    checked={checks[key]}
                    onChange={(e) => setChoices({ ...choices, [key]: e.target.checked })}
                    disabled={busy || (key === 'nmapUnmanaged' && nmapMissing)}
                    data-test-subj={testSubj}
                  />
                </EuiFormRow>
              ))}
              {nmapMissing && <NmapMissing checking={checking} onCheckAgain={checkAgain} />}
              {checks.nmapUnmanaged && (
                <EuiFormRow helpText="Off: a host nmap answered for in the last 24 hours reuses that answer (nmap-cache.json beside the graph). On: every host is scanned again.">
                  <EuiSwitch
                    label="Fresh service scan"
                    checked={freshServiceScan}
                    onChange={(e) => setFreshServiceScan(e.target.checked)}
                    disabled={busy}
                    data-test-subj="vmFreshServiceScan"
                  />
                </EuiFormRow>
              )}
              <EuiSpacer size="m" />
              {offer && background && (
                <>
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
                  <EuiSpacer size="m" />
                </>
              )}
              <EuiButton fill iconType="play" onClick={run} isLoading={busy} data-test-subj="vmRunScan">
                {busy ? 'Scanning…' : 'Run scan'}
              </EuiButton>
            </EuiForm>
            <EuiSpacer size="m" />
            <ScanStatus scan={scan} hasGraph={!!graph} />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={2}>
          <GraphSource />
        </EuiFlexItem>
      </EuiFlexGroup>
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
    danger: () => <DangerZone />,
  };

  return (
    <>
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
    </>
  );
}

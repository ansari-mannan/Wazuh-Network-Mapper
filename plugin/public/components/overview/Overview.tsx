// The landing page: the summary panels and a card for each page.
import React, { useState } from 'react';
import {
  EuiCallOut,
  EuiButton,
  EuiCard,
  EuiFlexGrid,
  EuiFlexGroup,
  EuiFlexItem,
  EuiIcon,
  EuiLoadingContent,
  EuiPage,
  EuiPageBody,
  EuiPageHeader,
  EuiPanel,
  EuiSpacer,
  EuiTitle,
} from '@elastic/eui';
import { GraphWarning, PLUGIN_NAME } from '../../../common';
import { PAGE_GROUPS, PAGES } from '../../pages';
import { useGraph } from '../../lib/graph';
import { useServices } from '../../lib/services';
import { ThemeToggle } from '../layout/ThemeToggle';
import { NoScanYet } from '../layout/NoScanYet';
import { SummaryPanels } from './SummaryPanels';
import { SinceLastScan } from './SinceLastScan';
import { threatFeedWarning } from '../../lib/ovssText';
import { graphWarnings, tlsNote, WIFI_SKIPPED, wifiSkipped } from '../../lib/graphWarnings';
import { isDismissed, rememberDismissed } from '../../lib/dismissed';

// The lab-default TLS note: small, informational, and gone once dismissed
// (remembered per kind, so a different note still shows).
function TlsNote({ warnings }: { warnings: GraphWarning[] | undefined }) {
  const note = tlsNote(warnings);
  const [dismissed, setDismissed] = useState<string | null>(null);
  if (!note || dismissed === note.key || isDismissed(note.key)) return null;
  return (
    <>
      <EuiCallOut
        size="s"
        color="primary"
        iconType="iInCircle"
        title={note.text}
        dismissible
        onDismiss={() => {
          rememberDismissed(note.key);
          setDismissed(note.key);
        }}
        data-test-subj="vmTlsNote"
      />
      <EuiSpacer size="m" />
    </>
  );
}

function PageCards() {
  const { history } = useServices();
  return (
    <EuiFlexGroup gutterSize="m">
      {PAGE_GROUPS.map((group) => {
        const pages = PAGES.filter((p) => p.group === group.id);
        return (
          <EuiFlexItem key={group.id} grow={pages.length as 2 | 3}>
            <EuiPanel paddingSize="m">
              <EuiTitle size="xs">
                <h2>{group.title}</h2>
              </EuiTitle>
              <EuiSpacer size="m" />
              <EuiFlexGrid columns={pages.length as 2 | 3} gutterSize="m">
                {pages.map((page) => (
                  <EuiFlexItem key={page.id}>
                    <EuiCard
                      layout="horizontal"
                      icon={<EuiIcon type={page.icon} size="xl" />}
                      title={page.title}
                      titleSize="xs"
                      description={page.description}
                      isDisabled={!page.available}
                      betaBadgeProps={page.available ? undefined : { label: 'Coming soon' }}
                      onClick={page.available ? () => history.push(`/${page.id}`) : undefined}
                      data-test-subj={`vmCard-${page.id}`}
                    />
                  </EuiFlexItem>
                ))}
              </EuiFlexGrid>
            </EuiPanel>
          </EuiFlexItem>
        );
      })}
    </EuiFlexGroup>
  );
}

export function Overview() {
  const { graph, loading, error, noGraph, reload } = useGraph();
  return (
    <EuiPage>
      <EuiPageBody component="main">
        <EuiPageHeader pageTitle={PLUGIN_NAME} rightSideItems={[<ThemeToggle key="theme" />]} />
        <EuiSpacer size="m" />
        {error && (
          <>
            <EuiCallOut color="danger" iconType="alert" title="Could not load the graph">
              <p>{error}</p>
              <EuiButton size="s" color="danger" onClick={reload}>
                Retry
              </EuiButton>
            </EuiCallOut>
            <EuiSpacer size="m" />
          </>
        )}
        {threatFeedWarning(graph?.metadata.threat_feeds) && (
          <>
            <EuiCallOut color="warning" iconType="alert" title={threatFeedWarning(graph?.metadata.threat_feeds)} data-test-subj="vmThreatFeeds" />
            <EuiSpacer size="m" />
          </>
        )}
        <TlsNote warnings={graph?.metadata.warnings} />
        {graphWarnings(graph?.metadata.warnings, graph?.metadata.snmp).length > 0 && (
          <>
            <EuiCallOut color="warning" iconType="alert" title="About this scan" data-test-subj="vmScanWarnings">
              <ul>
                {graphWarnings(graph?.metadata.warnings, graph?.metadata.snmp).map((text) => (
                  <li key={text}>{text}</li>
                ))}
              </ul>
            </EuiCallOut>
            <EuiSpacer size="m" />
          </>
        )}
        {wifiSkipped(graph?.metadata.warnings) && (
          <>
            <EuiCallOut size="s" color="primary" iconType="iInCircle" title={WIFI_SKIPPED} data-test-subj="vmWifiSkipped" />
            <EuiSpacer size="m" />
          </>
        )}
        {!noGraph && <SinceLastScan />}
        {noGraph && <NoScanYet />}
        {graph ? (
          <SummaryPanels graph={graph} />
        ) : (
          loading && <EuiLoadingContent lines={5} />
        )}
        <EuiSpacer size="m" />
        <PageCards />
      </EuiPageBody>
    </EuiPage>
  );
}

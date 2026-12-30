// Why a node has its tier (lib/ovssText tierReason): the rule as the tier
// badge's tooltip, and one short line under it; or why it has none.
import React, { ReactElement } from 'react';
import { EuiText, EuiToolTip } from '@elastic/eui';
import { GraphNode } from '../../../common';
import { ovssLine, TierReason, unassessedReason } from '../../lib/ovssText';

export function TierTip({ why, children }: { why: TierReason | null; children: ReactElement }) {
  return why ? <EuiToolTip content={why.rule}>{children}</EuiToolTip> : children;
}

/** The node's score and tier; "No CVE data" has the technical reason as its tooltip. */
export function OvssLine({ node }: { node: GraphNode }) {
  const reason = unassessedReason(node);
  const line = <span>{ovssLine(node)}</span>;
  return reason ? <EuiToolTip content={reason}>{line}</EuiToolTip> : line;
}

export function TierReasonLine({ why }: { why: TierReason | null }) {
  if (!why) return null;
  return (
    <EuiText size="xs" color="subdued" data-test-subj="vmTierReason">
      <p>{why.line}</p>
    </EuiText>
  );
}

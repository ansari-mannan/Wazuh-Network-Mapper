// "Connected through" in the drawer's header: the device or host an unplaced
// host sits behind, chosen by hand. It is saved on the server at once and
// drawn by the next scan.
import React, { useEffect, useState } from 'react';
import { EuiButtonEmpty, EuiCallOut, EuiComboBox, EuiComboBoxOptionOption, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText } from '@elastic/eui';
import { EndpointNode, GraphNode, PlacementsFile } from '../../../common';
import { useServices } from '../../lib/services';
import { choiceText } from '../../lib/placement';
import { isUnplaced } from './layout';

const URL = '/api/vulnmapper/placements';

const optionOf = (n: GraphNode): EuiComboBoxOptionOption<string> => ({
  label: n.hostname ? `${n.hostname}${n.ip ? ` (${n.ip})` : ''}` : n.ip || n.node_id,
  value: n.node_id,
  key: n.node_id,
});

export function ConnectedThrough({ node, nodes }: { node: EndpointNode; nodes: GraphNode[] }) {
  const { http } = useServices();
  const [saved, setSaved] = useState<PlacementsFile | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const send = async (request: () => Promise<PlacementsFile>) => {
    setBusy(true);
    setError(null);
    try {
      setSaved(await request());
    } catch (e) {
      setError(e.body?.message || e.message);
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    let current = true;
    http.get(URL).then(
      (doc: PlacementsFile) => current && setSaved(doc),
      (e: any) => current && setError(e.body?.message || e.message)
    );
    return () => {
      current = false;
    };
  }, [http]);

  const save = (through: string | null) => send(() => http.post(URL, { body: JSON.stringify({ id: node.node_id, through }) }));
  const choice = saved?.[node.node_id];
  const chosen = choice && nodes.find((n) => n.node_id === choice.through);
  const options = nodes.filter((n) => n.node_id !== node.node_id && !isUnplaced(n)).map(optionOf);
  const note = saved && choiceText(node, choice);
  return (
    <div data-test-subj="vmConnectedThrough">
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem>
          <EuiComboBox
            compressed
            fullWidth
            prepend="Connected through"
            aria-label="Connected through"
            placeholder="Choose a device or host"
            singleSelection={{ asPlainText: true }}
            isClearable={false}
            isDisabled={!saved || busy}
            options={options}
            selectedOptions={choice ? [chosen ? optionOf(chosen) : { label: choice.name || choice.through, value: choice.through }] : []}
            onChange={([pick]) => pick?.value && save(pick.value)}
            data-test-subj="vmConnectedThroughPick"
          />
        </EuiFlexItem>
        {choice && (
          <EuiFlexItem grow={false}>
            <EuiButtonEmpty size="s" iconType="cross" isDisabled={busy} onClick={() => save(null)} data-test-subj="vmConnectedThroughClear">
              Clear
            </EuiButtonEmpty>
          </EuiFlexItem>
        )}
      </EuiFlexGroup>
      {note && (
        <EuiText size="xs" color="subdued" data-test-subj="vmConnectedThroughNote">
          <p>{note}</p>
        </EuiText>
      )}
      {error && <EuiCallOut color="danger" size="s" iconType="alert" title={error} data-test-subj="vmConnectedThroughError" />}
    </div>
  );
}

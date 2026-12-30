import { EndpointNode } from '../../common';
import { unplacedText } from './placement';

const host = (extra: Partial<EndpointNode>) => ({ node_id: 'h', kind: 'endpoint', ip: '192.168.10.10', ...extra } as EndpointNode);
const NAT = / It may be behind NAT\. Use Connected through to place it\.$/;

it('says why a host has no place, and hints at NAT only for a private outside address', () => {
  expect(unplacedText(host({}))).toBe('');
  const outside = (ip: string | null) => unplacedText(host({ ip, placement: 'unplaced', placement_reason: 'outside' }));
  for (const ip of ['192.168.10.10', '10.1.1.1', '172.16.0.1', '172.31.0.1']) expect(outside(ip)).toMatch(NAT);
  for (const ip of ['203.0.113.7', '172.32.0.1', '100.64.0.1', null]) expect(outside(ip)).not.toMatch(NAT);
  expect(unplacedText(host({ placement: 'unplaced', placement_reason: 'not_in_switch_tables' }))).toBe(
    'No switch or access point lists this host in its tables.'
  );
});

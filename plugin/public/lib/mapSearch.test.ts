import { searchNodes } from './mapSearch';

const nodes: any[] = [
  { node_id: 'endpoint:001', hostname: 'web-01', ip: '10.0.0.10', mac: 'e4:a7:a0:25:ce:ad' },
  { node_id: 'device:00:23:ac:e5:74:00', hostname: 'L3-Switch', ip: '10.0.0.1', mac: null },
  { node_id: 'host:7a:bd:06:18:06:2c', hostname: null, ip: null, mac: '7a:bd:06:18:06:2c' },
  { node_id: 'endpoint:002', hostname: 'old-web', ip: '10.0.1.7', mac: null },
];
const found = (text: string) => searchNodes(nodes, text).map((n) => n.node_id);

it('finds a node by name, IP or id, exact and leading matches first', () => {
  expect(found('WEB')).toEqual(['endpoint:001', 'endpoint:002']);
  expect(found('10.0.0.1')).toEqual(['device:00:23:ac:e5:74:00', 'endpoint:001']);
  expect(found('endpoint:002')).toEqual(['endpoint:002']);
  expect(found('')).toEqual([]);
  expect(found('nothing')).toEqual([]);
});

it.each(['e4:a7:a0:25:ce:ad', 'E4-A7-A0-25-CE-AD', 'e4a7.a025.cead', '0xE4A7A025CEAD', 'e4a7a025', 'a0:25:ce'])(
  'finds a MAC written %s',
  (text) => expect(found(text)).toEqual(['endpoint:001'])
);

it('stops at 8', () => {
  const many = Array.from({ length: 30 }, (_, i) => ({ ...nodes[0], node_id: `n${i}` }));
  expect(searchNodes(many, 'web')).toHaveLength(8);
});

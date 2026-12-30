/**
 * @jest-environment jsdom
 */
import React from 'react';
import ReactDOM from 'react-dom';
import { act, Simulate } from 'react-dom/test-utils';

const mockPost = jest.fn();
const mockToast = jest.fn();
const mockReload = jest.fn(async () => undefined);
const mockRefresh = jest.fn(async () => undefined);
jest.mock('../../lib/services', () => ({ useServices: () => ({ http: { post: mockPost }, notifications: { toasts: { addSuccess: mockToast } } }) }));
jest.mock('../../lib/graph', () => ({ useGraph: () => ({ reload: mockReload }) }));
jest.mock('../../lib/scan', () => ({ useScan: () => ({ refresh: mockRefresh }) }));
import { ResetSection } from './ResetSection';

const root = document.createElement('div');
const q = (subj: string) => document.querySelector(`[data-test-subj="${subj}"]`) as any;
const click = (el: HTMLElement) => act(async () => el.click());
const type = (value: string) => act(() => Simulate.change(q('vmResetConfirm'), { target: { value } } as any));
beforeEach(async () => {
  jest.clearAllMocks();
  document.body.appendChild(root);
  act(() => {
    ReactDOM.render(<ResetSection />, root);
  });
  await click(root.querySelector('button')!); // opens the section
  await click(q('vmReset'));
});
afterEach(() => {
  ReactDOM.unmountComponentAtNode(root);
});

it('says what goes and what stays, and waits for RESET', async () => {
  expect(q('vmResetDeleted').textContent).toContain('recommendations.json');
  expect(q('vmResetKept').textContent).toContain('targets.json');
  expect(q('vmResetKept').textContent).toContain('placements.json');
  expect(q('vmResetKept').textContent).toContain('history/');
  await click(document.getElementById('vmResetHistory')!);
  expect(q('vmResetDeleted').textContent).toContain('history/');
  expect(q('vmResetKept').textContent).not.toContain('history/');
  expect(q('vmResetRun').disabled).toBe(true);
  type('reset');
  expect(q('vmResetRun').disabled).toBe(true);
  type('RESET');
  expect(q('vmResetRun').disabled).toBe(false);
});

it('sends the choices, names the backup folder and reads everything again', async () => {
  mockPost.mockResolvedValue({ removed: ['graph.json'], backup: '/data/backups/reset-x' });
  type('RESET');
  await click(q('vmResetRun'));
  expect(mockPost.mock.calls[0][0]).toBe('/api/vulnmapper/reset');
  expect(JSON.parse(mockPost.mock.calls[0][1].body)).toEqual({ confirm: 'RESET', history: false, backup: true });
  expect(mockToast.mock.calls[0][0].text).toContain('/data/backups/reset-x');
  expect(mockReload).toHaveBeenCalled();
  expect(mockRefresh).toHaveBeenCalled();
  expect(q('vmResetDialog')).toBeNull();
});

it('stays open and says why when the server refuses', async () => {
  mockPost.mockRejectedValue({ body: { message: 'A scan is running. Reset when it has finished.' } });
  type('RESET');
  await click(q('vmResetRun'));
  expect(q('vmResetError').textContent).toBe('A scan is running. Reset when it has finished.');
  expect(mockReload).not.toHaveBeenCalled();
});

/**
 * @jest-environment jsdom
 */
import React from 'react';
import ReactDOM from 'react-dom';
import { act } from 'react-dom/test-utils';
import { ScheduleResponse } from '../../../common';

let mockSchedule: ScheduleResponse = {
  frequency: 'daily',
  dailyHour: 2,
  skipWifiClients: false,
  nextRun: '2026-10-14T02:00:00.000Z',
  timeZone: 'UTC',
  lastRun: { at: '2026-10-13T02:00:00.000Z', status: 'failed', message: 'No SNMP credential is set in the dashboard server environment' },
};
const mockPost = jest.fn(async (_url: string, { body }: any) => ({ ...mockSchedule, ...JSON.parse(body) }));
const mockServices = { http: { get: async () => mockSchedule, post: mockPost }, notifications: {} };
jest.mock('../../lib/services', () => ({ useServices: () => mockServices }));
jest.mock('../../lib/scan', () => ({ useScan: () => ({ scan: null }) }));

import { ScheduledScans, shortIntervalWarning } from './ScheduledScans';

it('shows the choice, the next run and why the last scheduled scan failed', async () => {
  const root = document.createElement('div');
  await act(async () => {
    ReactDOM.render(<ScheduledScans />, root);
  });
  const text = root.textContent || '';
  expect((root.querySelector('[data-test-subj="vmScheduleFrequency"]') as HTMLSelectElement).value).toBe('daily');
  expect((root.querySelector('[data-test-subj="vmScheduleHour"]') as HTMLSelectElement).value).toBe('2');
  expect(text).toMatch(/Next run: .*\(UTC\)/);
  expect(root.querySelector('[data-test-subj="vmScheduleLastProblem"]')?.textContent).toMatch(/No SNMP credential/);
  ReactDOM.unmountComponentAtNode(root);
});

it('warns about load under a 15-minute schedule and shows a skipped run', async () => {
  mockSchedule = { ...mockSchedule, frequency: '15m', lastRun: { at: '2026-10-13T02:15:00.000Z', status: 'skipped', message: 'previous scan still running' } };
  const root = document.createElement('div');
  await act(async () => {
    ReactDOM.render(<ScheduledScans />, root);
  });
  expect(root.querySelector('[data-test-subj="vmScheduleShortWarning"]')?.textContent).toBe('Short intervals add SNMP and NVD load');
  expect(root.querySelector('[data-test-subj="vmScheduleLast"]')?.textContent).toMatch(/skipped: previous scan still running$/);
  ReactDOM.unmountComponentAtNode(root);
});

it('names the last scan duration in the warning when known', () => {
  expect(shortIntervalWarning(42400)).toBe('Short intervals add SNMP and NVD load. A scan takes about 42 s here');
  expect(shortIntervalWarning(null)).toBe('Short intervals add SNMP and NVD load');
});

it('saves its own Skip Wi-Fi clients with the rest of the choice', async () => {
  const root = document.body.appendChild(document.createElement('div'));
  await act(async () => {
    ReactDOM.render(<ScheduledScans />, root);
  });
  const toggle = () => root.querySelector('[data-test-subj="vmScheduleSkipWifi"]') as HTMLButtonElement;
  expect(toggle().getAttribute('aria-checked')).toBe('false');
  await act(async () => toggle().click());
  expect(JSON.parse(mockPost.mock.calls[0][1].body)).toEqual({ frequency: '15m', dailyHour: 2, skipWifiClients: true });
  expect(toggle().getAttribute('aria-checked')).toBe('true');
  ReactDOM.unmountComponentAtNode(root);
  root.remove();
});

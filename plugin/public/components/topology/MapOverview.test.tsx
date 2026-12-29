/**
 * @jest-environment jsdom
 */
import React from 'react';
import ReactDOM from 'react-dom';
import { act } from 'react-dom/test-utils';

const mockProps: any = {};
jest.mock('react-flow-renderer', () => ({
  MiniMap: (props: any) => {
    Object.assign(mockProps, props);
    return <svg />;
  },
}));
import { MapOverview } from './MapOverview';

it('dots take their node\'s colour; a press moves the map and the wheel zooms it', () => {
  const root = document.body.appendChild(document.createElement('div'));
  const map: any = { setCenter: jest.fn(), zoomTo: jest.fn(), getZoom: () => 0.5 };
  act(() => {
    ReactDOM.render(<MapOverview map={{ current: map }} />, root);
  });
  expect(mockProps.nodeColor({ type: 'device', data: { colour: { color: 'red' } } })).toBe('red');

  // jsdom lays nothing out: the svg says where a press is on the map
  (root.querySelector('svg') as any).getScreenCTM = () => ({ inverse: () => 'm' });
  (global as any).DOMPoint = class {
    constructor(public x: number, public y: number) {}
    matrixTransform = () => ({ x: this.x * 10, y: this.y * 10 });
  };
  const el = root.querySelector('.vmMiniMap')!;
  act(() => {
    el.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true, clientX: 7, clientY: 9 }));
  });
  expect(map.setCenter).toHaveBeenCalledWith(70, 90, { zoom: 0.5 });
  const wheel = new WheelEvent('wheel', { deltaY: -1, cancelable: true });
  el.dispatchEvent(wheel);
  expect(map.zoomTo).toHaveBeenCalledWith(0.6);
  expect(wheel.defaultPrevented).toBe(true);
  ReactDOM.unmountComponentAtNode(root);
});

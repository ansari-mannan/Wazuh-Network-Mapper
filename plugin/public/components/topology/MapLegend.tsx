// The map's legend: what the outlines mean under "Colour by", and the lines,
// each sample drawn with the map's own edgeStyle.
import React from 'react';
import { themeVars } from '../../lib/theme';
import { GraphResponse } from '../../../common';
import { ColourBy, colourLegend, COLOUR_BY } from './colourBy';
import { edgeStyle, WifiGlyph } from './TopologyView';

const ENTRIES: Array<[string, Parameters<typeof edgeStyle>[0], boolean]> = [
  ['Device link', { type: 'lldp', inferred: false }, false],
  ['Host link', { type: 'endpoint_link', confidence: 'lldp', inferred: false }, false],
  ['Wireless link', { type: 'endpoint_link', confidence: 'wifi', inferred: false }, true],
  ['Behind NAT', { type: 'nat', inferred: false }, false],
  ['Inferred', { type: 'inferred', inferred: true }, false],
];

export function MapLegend({ colourBy, graph }: { colourBy: ColourBy; graph: GraphResponse }) {
  return (
    <div className="vmMapLegend" data-test-subj="vmMapLegend">
      <strong>{COLOUR_BY[colourBy]}</strong>
      {colourLegend(colourBy, graph).map(({ label, color }) => (
        <span key={label}>
          <i className="vmMapLegend__swatch" style={{ borderColor: color }} />
          {label}
        </span>
      ))}
      <strong>Links</strong>
      {ENTRIES.map(([text, edge, wifi]) => {
        const { stroke, strokeWidth, strokeDasharray, opacity } = edgeStyle(edge);
        return (
          <span key={text}>
            <svg width={44} height={20} aria-hidden="true">
              <line x1={2} y1={10} x2={42} y2={10} stroke={stroke} strokeWidth={strokeWidth} strokeDasharray={strokeDasharray} opacity={opacity} />
              {wifi && <WifiGlyph x={22} y={10} color={stroke} background={themeVars.euiColorEmptyShade} />}
            </svg>
            {text}
          </span>
        );
      })}
    </div>
  );
}

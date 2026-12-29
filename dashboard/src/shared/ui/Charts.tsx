// Hand-rolled SVG charts (design.zip Charts.jsx): severity Donut + ResizeObserver Bars. Zero chart libs.

import { useLayoutEffect, useRef, useState } from "react";

const R = 48;
const C = 2 * Math.PI * R;

export function Donut({
  counts,
  order,
  selected = [],
  onToggle,
}: {
  counts: Record<string, number>;
  order: readonly string[];
  selected?: readonly string[];
  onToggle?: (key: string) => void;
}) {
  const total = order.reduce((n, k) => n + (counts[k] ?? 0), 0);
  const shown = order.filter((k) => (counts[k] ?? 0) > 0);
  const gap = shown.length > 1 ? 2 : 0;
  let offset = 0;

  return (
    <div className="donut">
      <svg viewBox="0 0 120 120" width="140" height="140" aria-hidden="true">
        <circle cx="60" cy="60" r={R} className="ring" />
        {total > 0 && shown.map((k) => {
          const val = counts[k] ?? 0;
          const len = (C * val) / total;
          const from = offset;
          offset += len;
          const dim = selected.length > 0 && !selected.includes(k);
          return (
            <circle
              key={k}
              cx="60"
              cy="60"
              r={R}
              className={`seg s-${k}${dim ? " dim" : ""}`}
              strokeDasharray={`${Math.max(len - gap, 1)} ${C}`}
              strokeDashoffset={-from}
              transform="rotate(-90 60 60)"
              onClick={() => onToggle?.(k)}
            >
              <title>{`${k}: ${val}`}</title>
            </circle>
          );
        })}
        <text x="60" y="62" className="total">{total}</text>
        <text x="60" y="78" className="unit">{total === 1 ? "finding" : "findings"}</text>
      </svg>
      <ul className="legend">
        {order.map((k) => {
          const active = selected.includes(k);
          return (
            <li key={k}>
              <button
                type="button"
                className={`s-${k}`}
                aria-pressed={active}
                onClick={() => onToggle?.(k)}
              >
                <span className={`sevdot s-${k}`} aria-hidden="true" />
                <span className="name">{k}</span>
                <b>{counts[k] ?? 0}</b>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export interface BarPoint {
  key: string;
  label: string;
  tip: string;
  value: number;
}

const short = (n: number): string => (n >= 1e6 ? `${+(n / 1e6).toFixed(1)}M` : n >= 1e3 ? `${+(n / 1e3).toFixed(1)}k` : String(n));
const niceStep = (max: number): number => {
  const raw = max / 3;
  const p = 10 ** Math.floor(Math.log10(raw));
  const mult = [1, 2, 5, 10].find((m) => m * p >= raw) ?? 10;
  return Math.max(1, mult * p);
};
const barPath = (x: number, y: number, w: number, h: number): string => {
  const r = Math.min(4, h, w / 2);
  return `M${x} ${y + h}V${y + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${y + h}Z`;
};

export function BarChart({
  points,
  name,
  yLabel,
  xLabel,
}: {
  points: BarPoint[];
  name: string;
  yLabel: string;
  xLabel: string;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(480);

  useLayoutEffect(() => {
    const el = box.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([entry]) => {
      if (entry && entry.contentRect.width > 0) setWidth(Math.round(entry.contentRect.width));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [points.length]);

  if (points.length === 0) return <p className="cap">No scans yet.</p>;

  const H = 190;
  const left = 48;
  const right = 18;
  const top = 20;
  const bottom = 40;
  const plot = H - top - bottom;
  const max = Math.max(...points.map((p) => p.value), 1);
  const step = niceStep(max);
  const peak = step * Math.ceil(max / step);
  const ticks = Array.from({ length: Math.floor(peak / step) + 1 }, (_, i) => i * step);
  const y = (n: number): number => top + plot - (n / peak) * plot;
  const slot = Math.min(80, Math.max(10, (width - left - right) / points.length));
  const bw = Math.max(2, Math.min(40, slot * 0.6));
  const x0 = left + (width - left - right - slot * points.length) / 2;
  const every = Math.max(1, Math.ceil(48 / slot));

  return (
    <div ref={box} className="weekly">
      <svg width={width} height={H} role="img" aria-label={`${name}. ${points.map((p) => p.tip).join(", ")}`}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={left} x2={width - right} y1={y(t)} y2={y(t)} className="grid" />
            <text x={left - 8} y={y(t) + 4} className="tick-y">{short(t)}</text>
          </g>
        ))}
        <text className="axis" transform={`translate(12 ${top + plot / 2}) rotate(-90)`}>{yLabel}</text>
        {points.map((p, i) => {
          const cx = x0 + slot * i + slot / 2;
          return (
            <g key={p.key} className="week">
              <title>{p.tip}</title>
              <rect x={cx - slot / 2} y={top} width={slot} height={plot} fill="transparent" />
              {p.value > 0 && <path className="bar-fill" d={barPath(cx - bw / 2, y(p.value), bw, y(0) - y(p.value))} />}
              {p.value > 0 && slot >= 26 && <text x={cx} y={y(p.value) - 5} className="value">{short(p.value)}</text>}
              {(points.length - 1 - i) % every === 0 && <text x={cx} y={H - bottom + 16} className="tick-x">{p.label}</text>}
            </g>
          );
        })}
        <text className="axis" x={left + (width - left - right) / 2} y={H - 6}>{xLabel}</text>
      </svg>
    </div>
  );
}

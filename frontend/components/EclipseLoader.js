"use client";

import { Emblem } from "./Logo";

/*
 * Scan loader: the emblem sits on the dark moon of an eclipse while light runs around
 * its rim, a glint keeps sliding down the blade, and the outer ring fills with progress.
 */
const R = 112;
const C = 2 * Math.PI * R;

export default function EclipseLoader({ progress = 0 }) {
  const p = Math.max(0, Math.min(1, progress));
  const angle = p * 360 - 90;
  const hx = 120 + R * Math.cos((angle * Math.PI) / 180);
  const hy = 120 + R * Math.sin((angle * Math.PI) / 180);
  return (
    <div className="ce-loader" role="img" aria-label={`Scanning, about ${Math.round(p * 100)}% of the usual time`}>
      <div className="ce-loader__halo" />
      <div className="ce-loader__corona" />
      <div className="ce-loader__corona ce-loader__corona--silver" />
      <div className="ce-loader__moon" />
      <svg viewBox="0 0 240 240" className="ce-loader__ring" aria-hidden>
        <circle cx="120" cy="120" r={R} fill="none" stroke="rgb(255 255 255 / 0.06)" strokeWidth="1.5" />
        <circle cx="120" cy="120" r={R} fill="none" stroke="url(#ce-loader-grad)" strokeWidth="2" strokeLinecap="round"
                strokeDasharray={`${C * p} ${C}`} transform="rotate(-90 120 120)" style={{ transition: "stroke-dasharray 0.7s ease-out" }} />
        <defs>
          <linearGradient id="ce-loader-grad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#d9dce3" />
            <stop offset="1" stopColor="#ff4b53" />
          </linearGradient>
        </defs>
        {p > 0.01 && <circle cx={hx} cy={hy} r="3.5" fill="#ff4b53" className="ce-loader__head" style={{ transition: "cx 0.7s ease-out, cy 0.7s ease-out" }} />}
      </svg>
      <div className="ce-loader__emblem">
        <Emblem sheen className="h-full w-full" />
      </div>
    </div>
  );
}

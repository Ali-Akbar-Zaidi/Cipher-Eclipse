"use client";

import { useId } from "react";

/*
 * The Cipher Eclipse emblem: a crescent split silver / crimson, pierced by a blade.
 * Drawn as an SVG so it stays sharp from favicon size to the intro animation, and so
 * the intro can animate its parts. Header and intro use the same viewBox (200 x 240),
 * so the intro emblem can fly into the header slot without a jump.
 */
export const EMBLEM_VIEWBOX = "0 0 200 240";

// Outer circle: centre (100,110) r 58. Inner circles are offset so each half is a
// crescent that is hair-thin at the top and full at the bottom, ending in a hooked tip.
const LEFT = "M100 52 A58 58 0 0 0 85 166 L95.5 175.5 L90 156 A52 52 0 0 1 100 54.2 Z";
const RIGHT = "M100 52 A58 58 0 0 1 115 166 L104.5 175.5 L110 156 A52 52 0 0 0 100 54.2 Z";
const BLADE_L = "M100 4 L99.2 112 L92.5 170 L100 214 Z";
const BLADE_R = "M100 4 L100.8 112 L107.5 170 L100 214 Z";

export function Emblem({ className = "", intro = false, sheen = false, title = "Cipher Eclipse" }) {
  const raw = useId();
  const id = (name) => `ce${raw.replace(/[^a-zA-Z0-9]/g, "")}${name}`;
  const draw = intro ? { pathLength: 1, className: "ce-draw" } : {};
  const shine = intro || sheen;

  return (
    <svg viewBox={EMBLEM_VIEWBOX} className={className} role="img" aria-label={title} overflow="visible">
      <defs>
        <linearGradient id={id("silver")} x1="0" y1="0" x2="0.6" y2="1">
          <stop offset="0" stopColor="#ffffff" />
          <stop offset="0.45" stopColor="#d9dce3" />
          <stop offset="1" stopColor="#7c818d" />
        </linearGradient>
        <linearGradient id={id("crimson")} x1="1" y1="0" x2="0.3" y2="1">
          <stop offset="0" stopColor="#ff5a61" />
          <stop offset="0.5" stopColor="#e3262f" />
          <stop offset="1" stopColor="#8f0e15" />
        </linearGradient>
        <linearGradient id={id("bladeL")} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#f4f5f7" />
          <stop offset="1" stopColor="#9aa0ab" />
        </linearGradient>
        <linearGradient id={id("bladeR")} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#ff4b53" />
          <stop offset="0.35" stopColor="#2a0b0e" />
          <stop offset="1" stopColor="#120809" />
        </linearGradient>
        <filter id={id("glow")} x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="4" result="b" />
          <feMerge>
            <feMergeNode in="b" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        {shine && (
          <linearGradient id={id("sheen")} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#fff" stopOpacity="0" />
            <stop offset="0.5" stopColor="#fff" stopOpacity="0.95" />
            <stop offset="1" stopColor="#fff" stopOpacity="0" />
          </linearGradient>
        )}
        {shine && (
          <clipPath id={id("bladeClip")}>
            <path d={BLADE_L} />
            <path d={BLADE_R} />
          </clipPath>
        )}
      </defs>

      <g className={intro ? "ce-crescents" : undefined}>
        <path d={LEFT} fill={`url(#${id("silver")})`} stroke="#eef0f4" strokeWidth={intro ? 0.9 : 0} {...draw} />
        <path d={RIGHT} fill={`url(#${id("crimson")})`} stroke="#ff4b53" strokeWidth={intro ? 0.9 : 0}
              filter={`url(#${id("glow")})`} {...draw} />
      </g>
      <g className={intro ? "ce-blade" : undefined}>
        <path d={BLADE_L} fill={`url(#${id("bladeL")})`} />
        <path d={BLADE_R} fill={`url(#${id("bladeR")})`} stroke="#e3262f" strokeWidth="0.7" />
        {shine && (
          <g clipPath={`url(#${id("bladeClip")})`}>
            <rect className={intro ? "ce-sheen" : "ce-sheen ce-sheen--loop"} x="88" y="-60" width="24" height="60" fill={`url(#${id("sheen")})`} />
          </g>
        )}
      </g>
    </svg>
  );
}

/* Wordmark used in the header and the intro: CIPHER : ECLIPSE in Cinzel. */
export function Wordmark({ className = "", letters = false }) {
  const word = (text, offset) =>
    letters
      ? [...text].map((ch, i) => (
          <span key={i} className="ce-letter" style={{ "--i": i + offset }}>{ch}</span>
        ))
      : text;
  return (
    <span className={`font-display ${className}`}>
      {word("CIPHER", 0)}
      <span className="ce-colon" aria-hidden>:</span>
      {word("ECLIPSE", 7)}
    </span>
  );
}

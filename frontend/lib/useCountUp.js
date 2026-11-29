"use client";

import { useEffect, useState } from "react";

/** Animate a number from 0 to `value` (ease-out), once per value. Respects reduced motion. */
export function useCountUp(value, duration = 900) {
  const [shown, setShown] = useState(typeof value === "number" ? 0 : value);
  useEffect(() => {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      setShown(value);
      return undefined;
    }
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches || value === 0) {
      setShown(value);
      return undefined;
    }
    let raf;
    const t0 = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setShown(Math.round(value * eased * 10) / 10);
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value, duration]);
  return shown;
}

/** Whole-number variant for counts. */
export function useCount(value, duration) {
  const v = useCountUp(value, duration);
  return typeof v === "number" ? Math.round(v) : v;
}

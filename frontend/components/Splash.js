"use client";

import { useEffect, useRef, useState } from "react";
import { Emblem, Wordmark } from "./Logo";

/*
 * Intro shown while the page loads. It is server-rendered, so it is on screen with the
 * first paint, before the app's JavaScript has even started, and its first act runs on
 * pure CSS. Once the intro has played and the app is ready, the emblem flies into the
 * header slot (#ce-logo-mark) and the overlay dissolves. Click or any key skips it.
 * If JavaScript never runs, a CSS fallback removes the overlay after a few seconds.
 */
const INTRO_MS = 3000; // when the hand-off may start, counted from navigation start
const REDUCED_MS = 450;

export default function Splash() {
  const [gone, setGone] = useState(false);
  const rootRef = useRef(null);
  const emblemRef = useRef(null);

  useEffect(() => {
    const root = rootRef.current;
    const emblem = emblemRef.current;
    if (!root || !emblem) return undefined;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let finished = false;
    let timer;

    const reveal = () => {
      document.documentElement.classList.remove("ce-intro");
      setGone(true);
    };

    const finish = async () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      const target = document.getElementById("ce-logo-mark");
      const to = target?.getBoundingClientRect();
      root.classList.add("ce-splash--leaving");
      if (reduce || !to || !to.width || !emblem.animate) {
        root.classList.add("ce-splash--fade");
        setTimeout(reveal, reduce ? 250 : 500);
        return;
      }
      const from = emblem.getBoundingClientRect();
      const dx = to.left + to.width / 2 - (from.left + from.width / 2);
      const dy = to.top + to.height / 2 - (from.top + from.height / 2);
      const s = to.width / from.width;
      const flight = emblem.animate(
        [
          { transform: "translate(0px, 0px) scale(1)" },
          { transform: `translate(${dx}px, ${dy}px) scale(${s})` },
        ],
        { duration: 1000, easing: "cubic-bezier(0.76, 0, 0.24, 1)", fill: "forwards" },
      );
      try {
        await flight.finished;
      } catch {
        /* cancelled: reveal anyway */
      }
      reveal();
    };

    const start = () => {
      const fonts = document.fonts?.ready ?? Promise.resolve();
      fonts.then(finish, finish);
    };
    timer = setTimeout(start, Math.max(0, (reduce ? REDUCED_MS : INTRO_MS) - performance.now()));
    root.addEventListener("click", finish);
    window.addEventListener("keydown", finish);
    return () => {
      clearTimeout(timer);
      root.removeEventListener("click", finish);
      window.removeEventListener("keydown", finish);
    };
  }, []);

  if (gone) return null;
  return (
    <div ref={rootRef} className="ce-splash" aria-hidden="true" title="Click to skip">
      <div className="ce-splash__bg" />
      <div className="ce-splash__stage">
        <div className="ce-splash__mark">
          <div className="ce-corona" />
          <div ref={emblemRef} className="ce-splash__emblem">
            <Emblem intro className="h-full w-full" />
          </div>
        </div>
        <div className="ce-splash__words">
          <p className="ce-splash__project font-display">Project</p>
          <Wordmark letters className="ce-splash__title" />
          <div className="ce-splash__tagline">
            <span className="ce-rule" />
            <span className="font-display">Decode / Infiltrate / Secure</span>
            <span className="ce-rule" />
          </div>
        </div>
      </div>
    </div>
  );
}

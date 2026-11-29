"use client";

import { useMemo } from "react";
import { FACTOR_CHART, PORT_NAMES, SEVERITY_CHART, SEVERITY_LABEL, fmtPct, riskTier, severityOf } from "@/lib/format";
import { useCount, useCountUp } from "@/lib/useCountUp";

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const TIER_TEXT = { CRITICAL: "text-red-300", HIGH: "text-orange-300", MEDIUM: "text-amber-200", LOW: "text-sky-300", NONE: "text-zinc-400" };

function CardTitle({ children, aside }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-2">
      <h2 className="whitespace-nowrap font-display text-[13px] tracking-[0.18em] text-zinc-200">{children}</h2>
      {aside}
    </div>
  );
}

/* --- Risk posture: an eclipse-style gauge of the highest risk score ------------------- */
const R = 84;
const ARC = 0.75; // 270 degrees
function Gauge({ value }) {
  const shown = useCountUp(value ?? 0, 1100);
  const pct = Math.max(0, Math.min(100, value ?? 0)) / 100;
  const len = 2 * Math.PI * R * ARC;
  const tier = riskTier(value);
  return (
    <div className="relative mx-auto h-[200px] w-[200px]">
      <svg viewBox="0 0 200 200" className="h-full w-full -rotate-[225deg]" aria-hidden>
        <defs>
          <linearGradient id="ce-gauge" x1="0" y1="1" x2="1" y2="0">
            <stop offset="0" stopColor="#d9dce3" />
            <stop offset="0.55" stopColor="#ff4b53" />
            <stop offset="1" stopColor="#e3262f" />
          </linearGradient>
        </defs>
        <circle cx="100" cy="100" r={R} fill="none" stroke="#1b1e27" strokeWidth="10" strokeLinecap="round"
                strokeDasharray={`${len} ${2 * Math.PI * R}`} />
        <circle cx="100" cy="100" r={R} fill="none" stroke="url(#ce-gauge)" strokeWidth="10" strokeLinecap="round"
                className="ce-gauge-arc" style={{ "--len": len, "--to": len * (1 - pct) }}
                strokeDasharray={`${len} ${2 * Math.PI * R}`} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">
        <div>
          <div className="text-[44px] font-semibold leading-none text-zinc-50">{value == null ? "—" : Math.round(shown)}</div>
          <div className="mt-1 text-[11px] text-zinc-500">of 100 · peak risk</div>
          <div className={`mt-2 inline-flex items-center gap-1.5 rounded-full bg-white/[0.04] px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider ring-1 ring-white/10 ${TIER_TEXT[tier]}`}>
            <span className="h-1.5 w-1.5 rounded-full" style={{ background: SEVERITY_CHART[tier] }} />
            {value == null ? "No CVEs" : SEVERITY_LABEL[tier]}
          </div>
        </div>
      </div>
    </div>
  );
}

/* --- Severity mix: a segmented bar plus a labelled legend ------------------------------ */
function SeverityMix({ counts, total }) {
  return (
    <div>
      <div className="flex h-3.5 w-full gap-[2px] overflow-hidden rounded-full bg-[#1b1e27]" role="img"
           aria-label={SEVERITIES.map((s) => `${SEVERITY_LABEL[s]} ${counts[s]}`).join(", ")}>
        {total > 0 && SEVERITIES.filter((s) => counts[s] > 0).map((s, i) => (
          <span key={s} className="ce-grow h-full first:rounded-l-full last:rounded-r-full"
                title={`${SEVERITY_LABEL[s]}: ${counts[s]} (${Math.round((counts[s] / total) * 100)}%)`}
                style={{ width: `${(counts[s] / total) * 100}%`, background: SEVERITY_CHART[s], "--d": i }} />
        ))}
      </div>
      <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-2.5">
        {SEVERITIES.map((s) => (
          <div key={s} className="flex items-center gap-2 text-[13px]">
            <span className="h-2.5 w-2.5 rounded-[3px]" style={{ background: SEVERITY_CHART[s] }} />
            <dt className="text-zinc-400">{SEVERITY_LABEL[s]}</dt>
            <dd className="ml-auto font-mono tabular-nums text-zinc-100">
              {counts[s]}
              <span className="ml-1.5 text-[11px] text-zinc-500">{total ? `${Math.round((counts[s] / total) * 100)}%` : ""}</span>
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function Fact({ label, value }) {
  const v = useCount(value);
  return (
    <div className="rounded-lg bg-black/25 px-3 py-2 ring-1 ring-white/[0.05]">
      <div className="text-[10px] uppercase tracking-[0.16em] text-zinc-500">{label}</div>
      <div className="mt-0.5 text-lg font-semibold text-zinc-100">{v}</div>
    </div>
  );
}

/* --- Fix first: the top CVEs with the three parts of their score ------------------------ */
function FactorBar({ v }) {
  const f = v.risk_factors || {};
  const parts = FACTOR_CHART.map(([key, label, color]) => [label, color, Math.max(0, f[key] || 0)]);
  const tip = parts.map(([label, , x]) => `${label} ${x.toFixed(1)}`).join(" + ") + ` = ${(v.risk_score ?? 0).toFixed(1)}`;
  return (
    <div className="flex h-2 w-full gap-[2px] overflow-hidden rounded-full bg-[#1b1e27]" title={tip} role="img" aria-label={tip}>
      {parts.filter(([, , x]) => x > 0).map(([label, color, x]) => (
        <span key={label} className="ce-grow h-full first:rounded-l-full last:rounded-r-full" style={{ width: `${x}%`, background: color }} />
      ))}
    </div>
  );
}

function FixFirst({ top, onSelect }) {
  return (
    <ol className="mt-3 space-y-1.5">
      {top.map((v, i) => {
        const svc = v.services?.[0];
        const where = svc ? `${svc.product || svc.cpe}${svc.port ? ` · ${svc.port}${PORT_NAMES[svc.port] ? "/" + PORT_NAMES[svc.port] : ""}` : ""}` : `${v.hosts?.length || 0} host(s)`;
        return (
          <li key={v.cve_id}>
            <button type="button" onClick={() => onSelect("c:" + v.cve_id)}
                    className="group grid w-full grid-cols-[22px_minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 rounded-lg px-2 py-2 text-left transition hover:bg-white/[0.04]">
              <span className="row-span-2 font-display text-[13px] text-zinc-500 group-hover:text-[var(--brand-hi)]">{i + 1}</span>
              <span className="flex min-w-0 items-center gap-2">
                <span className="shrink-0 whitespace-nowrap font-mono text-[13px] text-zinc-100">{v.cve_id}</span>
                <span className="truncate text-[11px] text-zinc-500">{where}</span>
              </span>
              <span className="flex items-center gap-2">
                {v.kev_probability >= 0.1 && (
                  <span className="rounded bg-amber-400/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200 ring-1 ring-amber-400/30" title="Estimated chance of being added to CISA KEV">
                    KEV {fmtPct(v.kev_probability, 0)}
                  </span>
                )}
                <span className="w-8 text-right font-mono text-sm font-semibold text-zinc-50">{Math.round(v.risk_score ?? 0)}</span>
              </span>
              <span className="col-span-2"><FactorBar v={v} /></span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}

export default function RiskOverview({ scan, onSelect }) {
  const { top, counts, total, peak, services, ports } = useMemo(() => {
    const vulns = [...(scan.vulnerabilities || [])].sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0));
    const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const v of vulns) {
      const s = severityOf(v);
      if (s in c) c[s] += 1;
    }
    const hosts = scan.hosts || [];
    return {
      top: vulns.slice(0, 5),
      counts: c,
      total: Object.values(c).reduce((a, b) => a + b, 0),
      peak: vulns.length ? vulns[0].risk_score ?? null : null,
      services: new Set(hosts.flatMap((h) => h.cpes || [])).size,
      ports: hosts.reduce((n, h) => n + (h.ports?.length || 0), 0),
    };
  }, [scan]);

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-[280px_minmax(0,1fr)_minmax(0,1.35fr)]">
      <section className="ce-panel ce-rise relative overflow-hidden p-5" style={{ "--d": 1 }}>
        <div aria-hidden className="pointer-events-none absolute -right-20 -top-24 h-64 w-64 rounded-full bg-[radial-gradient(circle,rgba(227,38,47,0.18),transparent_65%)]" />
        <CardTitle>Risk posture</CardTitle>
        <div className="mt-3"><Gauge value={peak} /></div>
        <p className="mt-1 text-center text-[11.5px] leading-relaxed text-zinc-500">
          Highest weighted score: CVSS 32%, EPSS 48%, exposure 20%.
        </p>
      </section>

      <section className="ce-panel ce-rise p-5" style={{ "--d": 2 }}>
        <CardTitle aside={<span className="text-[11px] text-zinc-500">{total} potential CVEs</span>}>Severity mix</CardTitle>
        <div className="mt-5"><SeverityMix counts={counts} total={total} /></div>
        <div className="mt-5 grid grid-cols-3 gap-2">
          <Fact label="Open ports" value={ports} />
          <Fact label="Software" value={services} />
          <Fact label="KEV-likely" value={scan.stats?.kev_likely ?? 0} />
        </div>
      </section>

      <section className="ce-panel ce-rise p-5" style={{ "--d": 3 }}>
        <CardTitle
          aside={
            <span className="flex flex-wrap items-center justify-end gap-x-3 gap-y-1 text-[10.5px] text-zinc-400">
              {FACTOR_CHART.map(([key, label, color]) => (
                <span key={key} className="flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-[2px]" style={{ background: color }} />
                  {label}
                </span>
              ))}
            </span>
          }
        >
          Fix first
        </CardTitle>
        {top.length ? (
          <FixFirst top={top} onSelect={onSelect} />
        ) : (
          <p className="mt-6 text-sm text-zinc-500">No CVEs to rank. See the summary's limitations for what the passive sources could not see.</p>
        )}
      </section>
    </div>
  );
}

"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import DataTables from "@/components/DataTables";
import DetailsPanel from "@/components/DetailsPanel";
import SummaryPanel from "@/components/SummaryPanel";
import ThreatGraph from "@/components/ThreatGraph";
import { Emblem, Wordmark } from "@/components/Logo";
import ExploitMatrix from "@/components/ExploitMatrix";
import RiskOverview from "@/components/RiskOverview";
import EclipseLoader from "@/components/EclipseLoader";
import { useCount } from "@/lib/useCountUp";
import { getHealth, startScan } from "@/lib/api";
import { anonymiseScan, isPublicTestTarget } from "@/lib/anonymise";

const SAMPLE_TARGETS = ["nmap.org", "vulnweb.com"];
const STAGES = [
  [0, "Reading Certificate Transparency logs (crt.sh)"],
  [8, "Resolving subdomains through public DNS"],
  [18, "Filtering CDN edge addresses"],
  [22, "Looking up exposed services in Shodan InternetDB"],
  [28, "Scoring CVEs with CVSS, EPSS and the KEV model"],
  [34, "Writing and fact-checking the executive summary"],
];

function Num({ value }) {
  const v = useCount(value);
  return <>{v ?? "—"}</>;
}

function Stat({ label, value, second, tone = "text-zinc-100", hint, i = 0 }) {
  return (
    <div className="ce-panel ce-rise group relative overflow-hidden px-4 py-3.5 transition-colors hover:border-white/10" style={{ "--d": i }} title={hint}>
      <span aria-hidden className="absolute inset-x-4 top-0 h-px bg-gradient-to-r from-transparent via-white/15 to-transparent" />
      <div className="ce-kicker">{label}</div>
      <div className={`mt-1.5 text-[26px] font-semibold leading-tight ${tone}`}>
        <Num value={value} />
        {second !== undefined && <span className="text-zinc-600"> / </span>}
        {second !== undefined && <Num value={second} />}
      </div>
    </div>
  );
}

function ScanProgress({ domain, elapsed, stage }) {
  const idx = STAGES.findIndex(([, label]) => label === stage);
  const pct = Math.min(94, (elapsed / 45) * 100);
  return (
    <div className="ce-panel ce-rise relative mt-6 overflow-hidden px-6 py-12">
      <div aria-hidden className="pointer-events-none absolute left-1/2 top-[-160px] h-[380px] w-[380px] -translate-x-1/2 rounded-full bg-[radial-gradient(circle,rgba(227,38,47,0.12),transparent_65%)]" />
      <div className="relative flex flex-col items-center gap-3 text-center">
        <EclipseLoader progress={pct / 100} />
        <p className="mt-3 text-sm text-zinc-200">Scanning <span className="font-mono text-zinc-50">{domain}</span> · {elapsed}s</p>
        <p className="text-xs text-zinc-500">Usually 30–90 s, mostly waiting on crt.sh</p>
      </div>
      <div className="relative mx-auto mt-8 max-w-md">
        <ol className="space-y-2.5 text-left">
          {STAGES.map(([, label], i) => {
            const state = i < idx ? "done" : i === idx ? "now" : "todo";
            return (
              <li key={label} className={`flex items-center gap-3 text-[13px] transition-colors ${state === "todo" ? "text-zinc-600" : state === "now" ? "text-zinc-100" : "text-zinc-400"}`}>
                <span className="grid h-5 w-5 shrink-0 place-items-center">
                  {state === "done" ? (
                    <svg viewBox="0 0 16 16" className="h-4 w-4 text-emerald-400" aria-hidden><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg>
                  ) : state === "now" ? (
                    <span className="relative flex h-2.5 w-2.5"><span className="absolute inset-0 animate-ping rounded-full bg-[#ff4b53]/60" /><span className="relative h-2.5 w-2.5 rounded-full bg-[#ff4b53]" /></span>
                  ) : (
                    <span className="h-2 w-2 rounded-full ring-1 ring-zinc-600" />
                  )}
                </span>
                {label}
                <span className="sr-only">{state === "done" ? "(done)" : state === "now" ? "(in progress)" : ""}</span>
              </li>
            );
          })}
        </ol>
      </div>
    </div>
  );
}

const FEATURES = [
  ["Discover", "Subdomains from Certificate Transparency, resolved through public DNS, with CDN and shared-hosting edges set aside."],
  ["Prioritise", "Every CVE ranked by CVSS severity, EPSS exploit likelihood and exposure, with a model's KEV estimate alongside."],
  ["Explain", "A plain-English executive summary, fact-checked against the scan so it cannot cite anything that is not there."],
];

function HealthPill({ health }) {
  if (health === undefined) return null;
  const ok = health && health.vulndb_ready;
  return (
    <span className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] ring-1 ${ok ? "text-emerald-300 ring-emerald-500/30" : health ? "text-amber-300 ring-amber-500/30" : "text-red-300 ring-red-500/30"}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${ok ? "bg-emerald-400" : health ? "bg-amber-400" : "bg-red-400"}`} />
      {ok ? `API ready${health.llm_configured ? " · LLM on" : " · LLM off"}` : health ? "Vulnerability DB building" : "API offline"}
    </span>
  );
}

export default function Home() {
  const [domain, setDomain] = useState("");
  const [useLlm, setUseLlm] = useState(true);
  const [scan, setScan] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [selectedId, setSelectedId] = useState(null);
  const [health, setHealth] = useState(undefined);
  const [anon, setAnon] = useState(false);
  const abortRef = useRef(null);
  const fileRef = useRef(null);

  useEffect(() => {
    getHealth().then(setHealth);
  }, []);

  useEffect(() => {
    if (!loading) return;
    const t0 = Date.now();
    const id = setInterval(() => setElapsed(Math.floor((Date.now() - t0) / 1000)), 500);
    return () => clearInterval(id);
  }, [loading]);

  async function run(target) {
    const d = (target ?? domain).trim();
    if (!d) return;
    setDomain(d);
    setError(null);
    setLoading(true);
    setElapsed(0);
    setSelectedId(null);
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    try {
      const result = await startScan(d, { useLlm, signal: ctrl.signal });
      setAnon(!isPublicTestTarget(result.domain));
      setScan(result);
    } catch (err) {
      if (err.name !== "AbortError") setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  // What the page shows and exports: anonymised for real organisations (proposal, section 3).
  const view = useMemo(() => (scan && anon ? anonymiseScan(scan) : scan), [scan, anon]);

  function exportJson() {
    const blob = new Blob([JSON.stringify(view, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `cipher-eclipse-${view.domain}-${view.started_at?.slice(0, 10) || "scan"}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  async function importJson(e) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const data = JSON.parse(await file.text());
      if (!data?.domain || !Array.isArray(data.vulnerabilities) || !Array.isArray(data.hosts)) throw new Error("Not a Cipher Eclipse scan file.");
      setAnon(!data.anonymised && !isPublicTestTarget(data.domain));
      setScan(data);
      setDomain(data.domain);
      setSelectedId(null);
      setError(null);
    } catch (err) {
      setError(`Could not open file: ${err.message}`);
    }
  }

  const stage = [...STAGES].reverse().find(([t]) => elapsed >= t)?.[1];
  const st = view?.stats;

  return (
    <div className="mx-auto max-w-[1500px] px-4 pb-16 sm:px-6">
      <header className="flex flex-wrap items-center gap-3 py-6">
        <a href="/" className="ce-logo flex items-center gap-3.5" aria-label="Cipher Eclipse home">
          <span id="ce-logo-mark" className="ce-logo-mark block h-[41px] w-[34px] shrink-0">
            <Emblem className="h-full w-full" />
          </span>
          <span className="block">
            <h1 className="text-[17px] leading-none tracking-[0.16em] text-zinc-50">
              <Wordmark />
            </h1>
            <span className="mt-1.5 block text-[10.5px] uppercase tracking-[0.2em] text-zinc-500">
              Passive attack-surface mapping · exploit-aware prioritisation
            </span>
          </span>
        </a>
        <div className="ml-auto"><HealthPill health={health} /></div>
      </header>

      <form
        className="ce-panel flex flex-wrap items-center gap-3 p-3.5"
        onSubmit={(e) => {
          e.preventDefault();
          run();
        }}
      >
        <label htmlFor="domain" className="sr-only">Target domain</label>
        <input
          id="domain"
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          placeholder="Target domain, e.g. nmap.org"
          className={`ce-input min-w-0 flex-1 basis-64 py-2.5 font-mono text-[15px]${anon && scan ? " ce-anon" : ""}`}
          title={anon && scan ? "Blurred while the anonymised view is on; click to edit" : undefined}
          autoComplete="off"
          spellCheck={false}
          disabled={loading}
        />
        <label className="flex items-center gap-2 text-xs text-zinc-400">
          <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} className="accent-red-500" disabled={loading} />
          LLM summary
        </label>
        {loading ? (
          <button type="button" className="ce-btn-secondary" onClick={() => abortRef.current?.abort()}>Cancel</button>
        ) : (
          <button type="submit" className="ce-btn" disabled={!domain.trim()}>Scan</button>
        )}
        <div className="flex gap-2">
          <button type="button" className="ce-btn-secondary" onClick={() => fileRef.current?.click()} disabled={loading}>Open JSON</button>
          {scan && <button type="button" className="ce-btn-secondary" onClick={exportJson} disabled={loading} title={anon ? "Exports the anonymised view" : "Exports the full scan"}>Export JSON</button>}
          {scan && !scan.anonymised && (
            <label className="flex items-center gap-2 text-xs text-zinc-400" title="Replace hostnames and IPs with placeholders for demos and reports">
              <input type="checkbox" checked={anon} onChange={(e) => { setAnon(e.target.checked); setSelectedId(null); }} className="accent-red-500" disabled={loading} />
              Anonymise
            </label>
          )}
          <input ref={fileRef} type="file" accept="application/json,.json" className="hidden" onChange={importJson} />
        </div>
      </form>
      <p className="mt-2.5 px-1 text-[11px] leading-relaxed text-zinc-500">
        Passive only: data comes from crt.sh, public DNS, Shodan InternetDB, NVD, EPSS and CISA KEV. No traffic is sent to the target.
        Scan only domains you own, public test sites, or programmes that permit research.
      </p>

      {error && (
        <div role="alert" className="ce-rise mt-4 rounded-xl border border-red-500/40 bg-red-950/40 px-4 py-3 text-sm text-red-200">{error}</div>
      )}

      {loading && <ScanProgress domain={domain} elapsed={elapsed} stage={stage} />}

      {!loading && !scan && !error && (
        <section className="ce-panel ce-rise relative mt-6 overflow-hidden px-6 py-16 text-center sm:py-20">
          <div aria-hidden className="pointer-events-none absolute left-1/2 top-[-140px] h-[420px] w-[420px] -translate-x-1/2 rounded-full bg-[radial-gradient(circle,rgba(227,38,47,0.16),transparent_65%)]" />
          <p className="ce-kicker relative">Passive OSINT · exploit-aware risk</p>
          <h2 className="font-display relative mx-auto mt-4 max-w-3xl text-[26px] leading-tight tracking-[0.06em] text-zinc-50 sm:text-[34px]">
            See what you expose. <span className="text-[var(--brand-hi)]">Fix what matters first.</span>
          </h2>
          <p className="relative mx-auto mt-4 max-w-2xl text-sm leading-relaxed text-zinc-400">
            Root domain → subdomains → IPs → services → CVEs, ranked by a transparent score of CVSS severity, EPSS exploit likelihood and service exposure, with a model&apos;s estimate of which CVEs end up in CISA&apos;s Known Exploited Vulnerabilities catalogue shown alongside.
          </p>
          <div className="relative mt-7 flex flex-wrap items-center justify-center gap-2.5">
            <span className="text-[11px] text-zinc-500">Try a public test target</span>
            {SAMPLE_TARGETS.map((t) => (
              <button key={t} type="button" onClick={() => run(t)} className="ce-chip font-mono text-xs text-zinc-300">
                {t}
              </button>
            ))}
          </div>
          <div className="relative mx-auto mt-12 grid max-w-4xl gap-3 text-left sm:grid-cols-3">
            {FEATURES.map(([title, text], i) => (
              <div key={title} className="ce-rise rounded-xl border border-[var(--line-soft)] bg-black/20 p-4" style={{ "--d": i + 2 }}>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-[var(--brand-hi)]">0{i + 1}</span>
                  <span className="font-display text-sm tracking-[0.14em] text-zinc-100">{title}</span>
                </div>
                <p className="mt-2 text-[12.5px] leading-relaxed text-zinc-400">{text}</p>
              </div>
            ))}
          </div>
        </section>
      )}

      {scan && !loading && (
        <main className="mt-6 space-y-5">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Stat i={0} label="Subdomains" value={st.subdomains} />
            <Stat i={1} label="IP addresses" value={st.unique_ips} />
            <Stat i={2} label="Origin hidden" value={st.origin_hidden} tone="text-zinc-400" hint="Behind a CDN or shared hosting: their services are not the organisation's, so they are not assessed" />
            <Stat i={3} label="Potential CVEs" value={st.vulnerabilities} />
            <Stat i={4} label="Critical / High" value={st.critical} second={st.high} tone="text-red-400" />
            <Stat i={5} label="KEV-likely" value={st.kev_likely} tone="text-amber-300" hint="CVEs the model gives a ≥10% chance of being in CISA KEV" />
          </div>
          {view.warnings?.length ? (
            <div className="ce-rise rounded-xl border border-amber-500/30 bg-amber-950/25 px-4 py-2.5 text-xs leading-relaxed text-amber-200">{view.warnings.join(" ")}</div>
          ) : null}

          <RiskOverview scan={view} onSelect={setSelectedId} />

          <div className="ce-rise grid gap-5 lg:grid-cols-[minmax(0,1fr)_340px]" style={{ "--d": 3 }}>
            <section className="ce-panel h-[640px] overflow-hidden">
              <ThreatGraph scan={view} selectedId={selectedId} onSelect={setSelectedId} />
            </section>
            <aside className="ce-panel max-h-[640px] overflow-auto">
              <DetailsPanel scan={view} selectedId={selectedId} onSelect={setSelectedId} />
            </aside>
          </div>

          <div className="ce-rise" style={{ "--d": 4 }}>
            <ExploitMatrix scan={view} selectedId={selectedId} onSelect={setSelectedId} />
          </div>
          <div className="ce-rise" style={{ "--d": 5 }}>
            <SummaryPanel summary={view.summary} domain={view.domain} onSelect={setSelectedId} />
          </div>
          <div className="ce-rise" style={{ "--d": 6 }}>
            <DataTables scan={view} onSelect={setSelectedId} selectedId={selectedId} />
          </div>

          <p className="text-[11px] text-zinc-600">
            Scan {view.scan_id} · {view.started_at} · {view.timings?.total}s total{anon ? " · anonymised view" : ""}
            {view.ranking ? ` · ranking: ${view.ranking.mode === "combined" ? "weighted score + KEV model" : "weighted score (CVSS, EPSS, exposure)"}` : ""}
            {view.pipeline ? ` · pipeline: ${Object.entries(view.pipeline).map(([k, v]) => `${k}=${v}`).join(", ")}` : ""}
          </p>
        </main>
      )}
    </div>
  );
}

// Anonymisation for demos and screenshots (proposal, section 3: "real organisations are
// anonymised and specific vulnerable hosts are shown only for the public test sites").
//
// Replaces the target domain, every hostname under it, reverse-DNS names and every IPv4
// address in the scan (including the LLM summary text) with stable placeholders:
//   example.org        -> target-org.example
//   api.example.org    -> host-1.target-org.example
//   1.2.3.4            -> 192.0.2.1   (RFC 5737 documentation ranges)
// CVE IDs, scores, ports and software stay, so the demo keeps its meaning.

// Public hosts provided for testing security tools: shown by name.
export const PUBLIC_TEST_DOMAINS = ["nmap.org", "scanme.nmap.org", "vulnweb.com", "testfire.net", "webappsecurity.com"];

export function isPublicTestTarget(domain) {
  const d = (domain || "").toLowerCase();
  return PUBLIC_TEST_DOMAINS.some((t) => d === t || d.endsWith("." + t));
}

const DOC_NETS = ["192.0.2", "198.51.100", "203.0.113"];
const IPV4 = /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w-]|\.\w)/g;

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function anonymiseScan(scan) {
  if (!scan?.domain) return scan;
  const domain = scan.domain.toLowerCase();
  const names = new Map([[domain, "target-org.example"]]);
  let h = 0;
  let r = 0;
  const host = () => `host-${++h}.target-org.example`;
  const add = (n, label) => {
    const k = String(n || "").toLowerCase().replace(/\.$/, "");
    if (k && !names.has(k)) names.set(k, label());
  };
  for (const s of scan.subdomains || []) add(s.name, host);
  for (const x of scan.hosts || []) for (const s of x.subdomains || []) add(s, host);
  for (const n of Object.keys(scan.unresolved || {})) add(n, host);
  for (const x of scan.hosts || []) for (const n of x.hostnames || []) add(n, () => `rdns-${++r}.hosting.example`);

  const ips = new Map();
  const ipFor = (ip) => {
    if (!ips.has(ip)) {
      const i = ips.size;
      ips.set(ip, `${DOC_NETS[Math.floor(i / 254) % 3]}.${(i % 254) + 1}`);
    }
    return ips.get(ip);
  };
  for (const host of scan.hosts || []) ipFor(host.ip);

  let text = JSON.stringify(scan);
  // Longest names first, so "api.example.org" is replaced before "example.org".
  const ordered = [...names.keys()].sort((a, b) => b.length - a.length);
  for (const n of ordered) {
    text = text.replace(new RegExp(`(?<![a-z0-9.-])${escapeRe(n)}(?![a-z0-9]|\\.[a-z0-9])`, "gi"), names.get(n));
  }
  // Any other name under the target domain (e.g. one the LLM spelled differently).
  text = text.replace(new RegExp(`(?<![a-z0-9.-])(?:[a-z0-9-]+\\.)*${escapeRe(domain)}(?![a-z0-9]|\\.[a-z0-9])`, "gi"),
    (m) => names.get(m.toLowerCase()) || host());
  text = text.replace(IPV4, (m) => ipFor(m));
  const out = JSON.parse(text);
  out.anonymised = true;
  return out;
}

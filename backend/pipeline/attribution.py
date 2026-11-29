"""
Service attribution: which exposed service does a CVE belong to?

Shodan InternetDB reports, per IP, a flat list of open ports, CPEs and CVE IDs.
It does not say which CVE belongs to which port, and it has no banners. This
module links each CVE to a CPE when the CPE's product name (or a known alias)
appears in the CVE's NVD description, and links that CPE to the port its
product normally listens on, when that port is open on the host.

The proposal's weighted score uses *service* exposure. With attribution, a
jQuery CVE on a host that also runs SSH is scored with the web port's
exposure, not SSH's. When nothing can be attributed, the caller falls back to
the host's most exposed port (the conservative choice). The dashboard graph
uses the same rules (frontend/lib/graph.js), so score and picture agree.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

WEB = (80, 443, 8080, 8443, 8000, 8008, 8888, 8081)
TLS = (443, 8443, 465, 993, 995, 636)

# product -> (extra names NVD descriptions use, ports the product usually listens on)
PRODUCTS: dict[str, tuple[tuple[str, ...], tuple[int, ...]]] = {
    "openssh": (("openssh", "sshd"), (22, 2222)),
    "dropbear_ssh": (("dropbear",), (22, 2222)),
    "http_server": (("apache http server", "apache httpd", "httpd", "mod_"), WEB),
    "nginx": (("nginx",), WEB),
    "internet_information_services": (("internet information services", " iis "), WEB),
    "tomcat": (("tomcat",), (8080, 8443, 80, 443)),
    "jetty": (("jetty",), (8080, 80, 443)),
    "lighttpd": (("lighttpd",), WEB),
    "openresty": (("openresty",), WEB),
    "php": (("php",), WEB),
    "jquery": (("jquery",), WEB),
    "jquery_ui": (("jquery ui", "jquery-ui"), WEB),
    "bootstrap": (("bootstrap",), WEB),
    "wordpress": (("wordpress",), WEB),
    "drupal": (("drupal",), WEB),
    "joomla\\!": (("joomla",), WEB),
    "openssl": (("openssl",), TLS),
    "mysql": (("mysql",), (3306,)),
    "mariadb": (("mariadb",), (3306,)),
    "postgresql": (("postgresql",), (5432,)),
    "redis": (("redis",), (6379,)),
    "mongodb": (("mongodb",), (27017,)),
    "elasticsearch": (("elasticsearch",), (9200,)),
    "proftpd": (("proftpd",), (21,)),
    "vsftpd": (("vsftpd",), (21,)),
    "pure-ftpd": (("pure-ftpd",), (21,)),
    "exim": (("exim",), (25, 465, 587)),
    "postfix": (("postfix",), (25, 465, 587)),
    "dovecot": (("dovecot",), (110, 143, 993, 995)),
    "bind": (("isc bind", "bind 9", "named"), (53,)),
    "samba": (("samba",), (139, 445)),
    "squid": (("squid",), (3128, 8080)),
    "varnish_cache": (("varnish",), WEB),
    "grafana": (("grafana",), (3000,)),
    "jenkins": (("jenkins",), (8080,)),
    "node.js": (("node.js", "nodejs"), (3000, 8080, 80, 443)),
    "telnet": (("telnet",), (23,)),
}


@dataclass(frozen=True)
class Attribution:
    ip: str
    cpe: str | None          # matched CPE, or None
    product: str | None      # human label, e.g. "apache http server 2.4.49"
    port: int | None         # open port the product most likely listens on
    method: str              # "service" (CPE + open port), "product" (CPE only), "host" (nothing matched)

    def as_dict(self) -> dict[str, Any]:
        return {"ip": self.ip, "cpe": self.cpe, "product": self.product, "port": self.port, "method": self.method}


def parse_cpe(cpe: str) -> dict[str, str] | None:
    """cpe:/a:apache:http_server:2.4.7 or cpe:2.3:a:apache:http_server:2.4.7:..."""
    text = str(cpe).strip()
    if text.startswith("cpe:2.3:"):
        parts = text[len("cpe:2.3:"):].split(":")
    elif text.startswith("cpe:/"):
        parts = text[len("cpe:/"):].split(":")
    else:
        return None
    if len(parts) < 3:
        return None
    part, vendor, product = parts[0], parts[1], parts[2]
    version = parts[3] if len(parts) > 3 and parts[3] not in ("*", "-") else ""
    label = " ".join(x for x in (product.replace("_", " "), version) if x)
    return {"cpe": text, "part": part, "vendor": vendor, "product": product, "version": version, "label": label}


def _names(product: str) -> tuple[str, ...]:
    base = product.replace("_", " ")
    extra = PRODUCTS.get(product, ((), ()))[0]
    return tuple(dict.fromkeys(n for n in (base, product, *extra) if len(n.strip()) > 2))


def _matches(c: dict[str, str], desc: str, vendor_unique: bool) -> bool:
    if any(n in desc for n in _names(c["product"])):
        return True
    # Only one product from this vendor on the host: the vendor name is enough.
    return vendor_unique and len(c["vendor"]) > 2 and c["vendor"].replace("_", " ") in desc


def attribute(ip: str, host: dict[str, Any] | None, description: str | None) -> Attribution:
    """Attribute one CVE (by its description) on one host to a CPE and an open port."""
    host = host or {}
    desc = f" {(description or '').lower()} "
    cpes = [c for c in (parse_cpe(x) for x in host.get("cpes") or []) if c and c["part"] == "a"]
    if not cpes or not desc.strip():
        return Attribution(ip, None, None, None, "host")
    vendors: dict[str, int] = {}
    for c in cpes:
        vendors[c["vendor"]] = vendors.get(c["vendor"], 0) + 1
    hit = next((c for c in cpes if _matches(c, desc, False)), None) or next(
        (c for c in cpes if _matches(c, desc, vendors[c["vendor"]] == 1)), None)
    if hit is None:
        return Attribution(ip, None, None, None, "host")
    ports = set(host.get("ports") or [])
    port = next((p for p in PRODUCTS.get(hit["product"], ((), ()))[1] if p in ports), None)
    return Attribution(ip, hit["cpe"], hit["label"], port, "service" if port is not None else "product")


def attribute_all(vuln: dict[str, Any], hosts: dict[str, dict[str, Any]]) -> list[Attribution]:
    return [attribute(ip, hosts.get(ip), vuln.get("description")) for ip in vuln.get("hosts") or []]


def open_ports(hosts: Iterable[dict[str, Any]]) -> set[int]:
    return {int(p) for h in hosts for p in h.get("ports") or []}

"""Service attribution and service-level exposure (proposal: 'service exposure')."""

from __future__ import annotations

import pytest

from pipeline import risk_scoring
from pipeline.attribution import attribute, parse_cpe

HOST = {
    "ports": [22, 80, 443],
    "cpes": ["cpe:/a:openbsd:openssh:7.4", "cpe:/a:apache:http_server:2.4.49", "cpe:/a:jquery:jquery:1.8.1",
             "cpe:/o:canonical:ubuntu_linux"],
    "tags": [],
}


def test_parse_cpe_both_formats():
    assert parse_cpe("cpe:/a:apache:http_server:2.4.49")["product"] == "http_server"
    c = parse_cpe("cpe:2.3:a:openbsd:openssh:8.2:*:*:*:*:*:*:*")
    assert c["vendor"] == "openbsd" and c["version"] == "8.2"
    assert parse_cpe("garbage") is None


@pytest.mark.parametrize("desc,port,method", [
    ("Path traversal in Apache HTTP Server 2.4.49 allows mapping URLs to files.", 80, "service"),
    ("sshd in OpenSSH before 7.5 allows user enumeration.", 22, "service"),
    ("jQuery before 3.5.0 allows XSS via the htmlPrefilter method.", 80, "service"),
    ("A flaw in libfoo allows denial of service.", None, "host"),
    ("", None, "host"),
])
def test_attribute(desc, port, method):
    a = attribute("1.2.3.4", HOST, desc)
    assert a.port == port and a.method == method


def test_product_without_open_port():
    a = attribute("1.2.3.4", {"ports": [8888], "cpes": ["cpe:/a:mysql:mysql:5.7"]}, "MySQL server crash")
    assert a.method == "product" and a.port is None and a.cpe.endswith("mysql:5.7")


def _v(desc, cvss=7.5, epss=0.2):
    return {"cve_id": "CVE-X", "cvss_score": cvss, "epss_score": epss, "hosts": ["1.2.3.4"], "description": desc}


def test_web_cve_on_ssh_host_gets_web_exposure():
    """Before: any CVE on a host with SSH open got exposure 1.0. Now the service decides."""
    web = risk_scoring.score_vulnerabilities([_v("jQuery before 3.5.0 allows XSS.")], {"1.2.3.4": HOST},
                                             model=None, mode="weighted")[0]
    ssh = risk_scoring.score_vulnerabilities([_v("sshd in OpenSSH allows user enumeration.")],
                                             {"1.2.3.4": HOST}, model=None, mode="weighted")[0]
    other = risk_scoring.score_vulnerabilities([_v("Unrelated library bug.")], {"1.2.3.4": HOST},
                                               model=None, mode="weighted")[0]
    assert web["risk_factors"]["exposure_level"] == pytest.approx(0.7)
    assert ssh["risk_factors"]["exposure_level"] == pytest.approx(1.0)
    assert other["risk_factors"]["exposure_level"] == pytest.approx(1.0)  # unattributed -> host max
    assert ssh["risk_score"] > web["risk_score"]
    assert web["services"][0]["port"] == 80 and web["services"][0]["method"] == "service"


def test_eol_tag_still_bumps_service_exposure():
    host = {**HOST, "tags": ["eol-product"]}
    v = risk_scoring.score_vulnerabilities([_v("jQuery before 3.5.0 allows XSS.")], {"1.2.3.4": host},
                                           model=None, mode="weighted")[0]
    assert v["risk_factors"]["exposure_level"] == pytest.approx(0.8)

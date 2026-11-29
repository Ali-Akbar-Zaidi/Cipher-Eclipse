"""
Cipher Eclipse data-processing stage (owner: Azaan).

    cdn_filter.filter_cdn_ips(ips)                 -> (scannable_ips, {hidden_ip: provider})
    shodan_internetdb.lookup_ips(ips, session=...) -> {ip: InternetDB record}
    risk_scoring.score_vulnerabilities(vulns, hosts) -> vulns with kev_probability + risk_score

app/integrations.py picks these up automatically.
"""

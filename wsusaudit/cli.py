"""WSUSAudit — Windows Server Update Services: servers that hand out updates over HTTP, the client policy in Group Policy
(WUServer over http://, user proxy allowed for detection) that makes every client trust them, and the web services
exposed by the server (CVE-2025-59287 surface)."""
from __future__ import annotations

import argparse
import functools
import ssl

from . import __version__
from . import _core as core
from . import _gpo as gpo
from . import _http as http
from ._x509 import parse_cert

WU = "Software\\Policies\\Microsoft\\Windows\\WindowsUpdate"
AU = WU + "\\AU"
SERVICES = [("client", "/ClientWebService/client.asmx"), ("simpleauth", "/SimpleAuthWebService/SimpleAuth.asmx"),
            ("reporting", "/ReportingWebService/ReportingWebService.asmx"), ("apiremoting", "/ApiRemoting30/WebService.asmx"),
            ("selfupdate", "/selfupdate/wuident.cab")]


def probe_server(host: str, port: int, tls: bool, timeout: float) -> dict | None:
    seen, server, tls_version, cert = [], "", "", {}
    for name, path in SERVICES:
        try:
            r = http.request(host, port, path, "GET", {}, b"", tls, timeout, limit=4096)
        except (OSError, ssl.SSLError, ValueError) as e:
            core.debug("%s:%d%s: %s" % (host, port, path, e))
            if not seen and name == "client":
                return None
            continue
        server = server or r.header("server")
        tls_version = tls_version or r.tls_version
        if tls and r.cert_der and not cert:
            try:
                cert = parse_cert(r.cert_der)
            except (ValueError, IndexError):
                pass
        body = r.body[:4096]
        ok = r.status == 200 and (body[:4] == b"MSCF" if name == "selfupdate" else
                                  any(k in body for k in (b"GetCookie", b"SimpleAuth", b"ReportEventBatch", b"ApiRemoting",
                                                          b"GetAuthorizationCookie", b"ClientWebService", b"wsdl")))
        if ok or (r.status in (401, 403, 500) and name != "selfupdate" and "iis" in r.header("server").lower()):
            seen.append(name)
    if "client" not in seen and "selfupdate" not in seen:
        return None
    return {"kind": "server", "host": host, "port": port, "url": "%s://%s:%d" % ("https" if tls else "http", host, port),
            "services": seen, "server": server, "tls": tls_version, "cert": cert}


def server_findings(r: dict, args) -> list:
    out, h, p = [], r["host"], r["port"]
    if r["url"].startswith("http://"):
        out.append(core.Finding(h, p, "wsus-http", "WSUS serves updates over HTTP (%s)" % r["url"], "medium",
                                "Update metadata and the self-update CAB are served without TLS on %s. Clients pointed at an http:// "
                                "WSUS URL accept update metadata from anyone who can intercept the traffic (ARP / DHCPv6 / WPAD "
                                "spoofing), and an attacker installs a Microsoft-signed binary such as PsExec with arbitrary "
                                "arguments as SYSTEM (WSUSpect / PyWSUS)." % r["url"], {"services": r["services"], "server": r["server"]},
                                "Configure WSUS for SSL (8531, wsusutil configuressl) and point the client policy at https://."))
    if "reporting" in r["services"] or "client" in r["services"]:
        out.append(core.Finding(h, p, "wsus-cve-2025-59287-surface", "WSUS web services reachable — verify CVE-2025-59287 patch",
                                "medium" if not args.no_cve_note else "info",
                                "The ClientWebService / ReportingWebService endpoints that CVE-2025-59287 (unauthenticated "
                                "deserialization RCE as SYSTEM, exploited in the wild since October 2025) targets answer on %s. "
                                "The tool cannot see the patch level without credentials: confirm the October 23 2025 out-of-band "
                                "update (or later) is installed." % r["url"], {"services": r["services"]},
                                "Install the latest cumulative update on the WSUS server and allow 8530 / 8531 only from client networks "
                                "that need it."))
    c = r.get("cert") or {}
    if c.get("expired"):
        out.append(core.Finding(h, p, "wsus-cert-expired", "WSUS certificate expired", "low",
                                "Certificate %s expired on %s: clients refuse to scan." % (c.get("subject"), c.get("not_after")), {"cert": c},
                                "Renew the WSUS SSL certificate."))
    return out


def policy_rows(host: str, policies: list) -> list:
    rows = []
    for p in policies:
        url = p.get(WU, "WUServer")
        if url is None and p.get(AU, "UseWUServer") is None:
            continue
        rows.append({"kind": "policy", "host": host, "port": 445, "gpo": p.guid, "gpo_name": p.name, "url": url or "",
                     "status_url": p.get(WU, "WUStatusServer") or "", "alternate": p.get(WU, "UpdateServiceUrlAlternate") or "",
                     "use_wuserver": p.get(AU, "UseWUServer"), "user_proxy": p.get(WU, "SetProxyBehaviorForUpdateDetection"),
                     "no_pinning": p.get(WU, "DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection"), "path": p.path,
                     "links": None, "applies": None})
    return rows


def policy_findings(rows: list) -> list:
    out = []
    for r in rows:
        if r["kind"] != "policy" or r["use_wuserver"] == 0:
            continue
        where = "GPO %s (%s)" % (r["gpo_name"] or r["gpo"], r["gpo"])
        ev = {k: r[k] for k in ("gpo", "gpo_name", "url", "status_url", "use_wuserver", "user_proxy", "path", "links")}
        dormant = r["applies"] is False
        note = " (GPO not linked or computer settings disabled)" if dormant else ""
        if r["url"].lower().startswith("http://"):
            out.append(core.Finding(r["host"], 445, "wsus-policy-http", "Clients get updates over HTTP: %s%s" % (r["url"], note),
                                    "low" if dormant else "high",
                                    "%s sets WUServer=%s. Every computer the GPO applies to trusts unauthenticated update metadata: "
                                    "anyone on the path (ARP, DHCPv6 / mitm6, WPAD) can serve a malicious update and run commands "
                                    "as SYSTEM on those clients." % (where, r["url"]), ev,
                                    "Enable SSL on WSUS and change WUServer / WUStatusServer to https://<fqdn>:8531."))
        elif r["url"].lower().startswith("https://") and r["user_proxy"] == 1:
            out.append(core.Finding(r["host"], 445, "wsus-user-proxy", "WSUS detection may use the user's proxy (%s)" % where, "low" if dormant else "medium",
                                    "%s sets SetProxyBehaviorForUpdateDetection=1: update detection falls back to the user proxy, which a "
                                    "low-privileged user controls, and with a certificate the user trusts the HTTPS scan can be "
                                    "intercepted (CVE-2020-1013)." % where, ev,
                                    "Set 'Specify proxy behavior for Windows Update detection' to 'Only use system proxy'."))
        if r["no_pinning"] == 1:
            out.append(core.Finding(r["host"], 445, "wsus-no-pinning", "Enterprise TLS certificate pinning for WSUS disabled (%s)" % where,
                                    "low", "%s sets DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection=1." % where, ev,
                                    "Remove the setting so clients enforce the pinned WSUS certificate."))
    return out


def audit(host: str, args):
    rows, findings = [], []
    if not args.no_server:
        for port in args.ports:
            tls = port in (8531, 443) or port in args.tls_ports
            r = probe_server(host, port, tls, args.timeout)
            if r:
                findings += server_findings(r, args)
                rows.append({**r, "services": ", ".join(r["services"]), "cert": (r["cert"] or {}).get("subject", "")})
    if args.user is not None or args.anonymous_sysvol:
        pols = gpo.read_policies(host, args)
        if pols is not None:
            pr = policy_rows(host, pols)
            info = gpo.ldap_info(host, args) if pr and args.user and not args.no_ldap else {}
            for r in pr:
                i = info.get(r["gpo"])
                if i:
                    r["gpo_name"] = i["name"] or r["gpo_name"]
                    r["links"] = i["links"]
                    r["applies"] = bool(i["links"]) and not i["flags"] & 2  # flags 2 / 3: computer settings disabled
            rows += pr
            findings += policy_findings(pr)
    return (rows, findings) if rows or findings else None


async def run(args) -> int:
    targets = core.build_targets(args, services=("http", "https", "smb", "microsoft-ds", "ldap"), ports=tuple(args.ports) + (445,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("wsusaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, args.quiet, "hosts")
    seen = set()
    for r in res:
        if not r:
            continue
        for row in r[0]:
            if row["kind"] == "policy":  # every DC serves the same SYSVOL: keep one copy of each GPO
                if row["gpo"] in seen:
                    continue
                seen.add(row["gpo"])
            report.results.append(row)
        keep = {(x["host"], x["gpo"]) for x in report.results if x["kind"] == "policy"}
        report.findings += [f for f in r[1] if f.port != 445 or (f.host, f.evidence.get("gpo")) in keep]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("kind", "KIND"), ("port", "PORT"), ("url", "URL"), ("services", "SERVICES"), ("server", "SERVER"),
           ("gpo_name", "GPO"), ("applies", "LINKED"), ("use_wuserver", "USEWUSERVER"), ("user_proxy", "USER PROXY")]


def parser():
    p = core.base_parser("wsusaudit", "WSUS: servers serving updates over HTTP, client Group Policy pointing at http:// (SYSTEM code "
                         "execution by MITM), user-proxy detection, CVE-2025-59287 surface.", __version__,
                         epilog="examples:\n  wsusaudit 10.0.0.0/24\n  wsusaudit 10.0.0.10 10.0.5.20 -u alice -p 'Summer2026!' -d CORP"
                                "\n  wsusaudit --from scan.json -u alice -H <NT hash> -o wsus.json")
    g = p.add_argument_group("options")
    g.add_argument("--ports", type=core.parse_ports, default=[8530, 8531], help="WSUS ports (default 8530,8531)")
    g.add_argument("--tls-ports", type=core.parse_ports, default=[], help="other ports that speak TLS")
    g.add_argument("--no-server", action="store_true", help="only read the client policy from SYSVOL")
    g.add_argument("--no-cve-note", action="store_true", help="report the CVE-2025-59287 surface as info instead of medium")
    g.add_argument("--smb-port", type=int, default=445)
    a = p.add_argument_group("credentials (any domain user can read SYSVOL; targets that are DCs are read)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT)")
    a.add_argument("--no-ldap", action="store_true", help="do not look up GPO names and links over LDAP")
    a.add_argument("--ldaps", action="store_true", help=argparse.SUPPRESS)
    a.add_argument("--ldap-port", type=int, default=0, help=argparse.SUPPRESS)
    a.add_argument("--anonymous-sysvol", action="store_true", help="try SYSVOL without credentials")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

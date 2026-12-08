import argparse

import pytest

from wsusaudit import _gpo as gpo
from wsusaudit import _http as http
from wsusaudit import cli

WU, AU = cli.WU, cli.AU


def args(**kw):
    a = argparse.Namespace(timeout=1, ports=[8530, 8531], tls_ports=[], no_server=False, no_cve_note=False, user=None, password=None,
                           domain="", hashes=None, anonymous_sysvol=False, no_ldap=False, smb_port=445)
    a.__dict__.update(kw)
    return a


# --- Registry.pol / gPLink --------------------------------------------------------------------------------------------

def test_pol_roundtrip():
    data = gpo.build_pol([(WU, "WUServer", gpo.REG_SZ, "http://w:8530"), (AU, "UseWUServer", gpo.REG_DWORD, 1),
                          ("K", "multi", gpo.REG_MULTI_SZ, ["a", "b"]), ("K", "q", gpo.REG_QWORD, 7), ("K", "bin", gpo.REG_BINARY, b"\x01\x02")])
    e = gpo.parse_pol(data)
    assert [x.name for x in e] == ["WUServer", "UseWUServer", "multi", "q", "bin"]
    assert e[0].value == "http://w:8530" and e[1].value == 1 and e[2].value == ["a", "b"] and e[3].value == 7 and e[4].value == b"\x01\x02"
    assert e[0].path.endswith("WindowsUpdate\\WUServer")


def test_pol_rejects_garbage():
    with pytest.raises(ValueError):
        gpo.parse_pol(b"nope")
    assert gpo.parse_pol(b"PReg\x01\x00\x00\x00") == []


def test_policy_get_is_case_insensitive():
    p = gpo.Policy("{X}", machine=gpo.parse_pol(gpo.build_pol([(WU.upper(), "wuserver", gpo.REG_SZ, "http://a")])))
    assert p.get(WU, "WUServer") == "http://a" and p.get(WU, "WUServer", "user") is None


def test_parse_gplink():
    v = ("[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=local;0]"
         "[LDAP://CN={620fdb5d-e0eb-4d76-96d2-eea6289cc58b},CN=Policies,CN=System,DC=corp,DC=local;1]")
    assert gpo.parse_gplink(v) == [("{31B2F340-016D-11D2-945F-00C04FB984F9}", 0), ("{620FDB5D-E0EB-4D76-96D2-EEA6289CC58B}", 1)]
    assert gpo.parse_gplink("") == []


# --- client policy ----------------------------------------------------------------------------------------------------

def pol(guid="{A}", name="WSUS", **values):
    entries = []
    for k, v in values.items():
        key = AU if k == "UseWUServer" else WU
        entries.append((key, k, gpo.REG_SZ if isinstance(v, str) else gpo.REG_DWORD, v))
    return gpo.Policy(guid, name, machine=gpo.parse_pol(gpo.build_pol(entries)), path="\\\\dc\\SYSVOL\\x")


def run_policy(monkeypatch, policies, info=None, **kw):
    monkeypatch.setattr(cli.gpo, "read_policies", lambda h, a: policies)
    monkeypatch.setattr(cli.gpo, "ldap_info", lambda h, a: info or {})
    return cli.audit("10.0.0.10", args(no_server=True, user="alice", password="x", **kw))


def test_http_wuserver_is_high(monkeypatch):
    rows, findings = run_policy(monkeypatch, [pol(WUServer="http://wsus:8530", UseWUServer=1, SetProxyBehaviorForUpdateDetection=1)])
    assert rows[0]["url"] == "http://wsus:8530" and rows[0]["user_proxy"] == 1
    assert [(f.check, f.severity) for f in findings] == [("wsus-policy-http", "high")]


def test_https_with_user_proxy_is_medium(monkeypatch):
    _, findings = run_policy(monkeypatch, [pol(WUServer="https://wsus:8531", UseWUServer=1, SetProxyBehaviorForUpdateDetection=1,
                                               DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection=1)])
    assert {(f.check, f.severity) for f in findings} == {("wsus-user-proxy", "medium"), ("wsus-no-pinning", "low")}


def test_https_clean(monkeypatch):
    rows, findings = run_policy(monkeypatch, [pol(WUServer="https://wsus:8531", UseWUServer=1)])
    assert rows and findings == []


def test_usewuserver_zero_ignored(monkeypatch):
    _, findings = run_policy(monkeypatch, [pol(WUServer="http://wsus:8530", UseWUServer=0)])
    assert findings == []


def test_unrelated_gpo_skipped(monkeypatch):
    assert run_policy(monkeypatch, [pol("{B}", "Other")]) is None


def test_unlinked_gpo_is_low(monkeypatch):
    info = {"{A}": {"name": "Old WSUS", "flags": 0, "links": []}}
    rows, findings = run_policy(monkeypatch, [pol(WUServer="http://wsus:8530", UseWUServer=1)], info)
    assert rows[0]["gpo_name"] == "Old WSUS" and rows[0]["applies"] is False
    assert findings[0].severity == "low" and "not linked" in findings[0].title


def test_linked_but_computer_settings_disabled(monkeypatch):
    info = {"{A}": {"name": "WSUS", "flags": 2, "links": ["DC=corp,DC=local"]}}
    _, findings = run_policy(monkeypatch, [pol(WUServer="http://wsus:8530", UseWUServer=1)], info)
    assert findings[0].severity == "low"


def test_linked_gpo_stays_high(monkeypatch):
    info = {"{A}": {"name": "WSUS", "flags": 0, "links": ["OU=Workstations,DC=corp,DC=local"]}}
    rows, findings = run_policy(monkeypatch, [pol(WUServer="http://wsus:8530", UseWUServer=1)], info)
    assert rows[0]["applies"] is True and findings[0].severity == "high"
    assert findings[0].evidence["links"] == ["OU=Workstations,DC=corp,DC=local"]


def test_sysvol_unreadable(monkeypatch):
    assert run_policy(monkeypatch, None) is None


def test_no_credentials_no_sysvol(monkeypatch):
    called = []
    monkeypatch.setattr(cli.gpo, "read_policies", lambda h, a: called.append(h))
    assert cli.audit("10.0.0.10", args(no_server=True)) is None and called == []


# --- server -----------------------------------------------------------------------------------------------------------

def wsus(pages, tls=False, server="Microsoft-IIS/10.0"):
    def request(host, port, path, method="GET", headers=None, body=b"", t=False, timeout=5, **kw):
        if port not in (8530, 8531) or (port == 8531) != tls:
            raise ConnectionRefusedError(111, "refused")
        if path in pages:
            st, b = pages[path]
            return http.Response(st, "", [("server", server)], b, tls_version="TLSv1.2" if t else "")
        return http.Response(404, "", [("server", server)], b"")
    return request


FULL = {"/ClientWebService/client.asmx": (200, b"<html>GetCookie GetConfig</html>"),
        "/SimpleAuthWebService/SimpleAuth.asmx": (200, b"GetAuthorizationCookie"),
        "/ReportingWebService/ReportingWebService.asmx": (200, b"ReportEventBatch"),
        "/selfupdate/wuident.cab": (200, b"MSCF\x00\x00\x00\x00")}


def test_http_server(monkeypatch):
    monkeypatch.setattr(cli.http, "request", wsus(FULL))
    rows, findings = cli.audit("10.0.0.20", args())
    assert rows[0]["url"] == "http://10.0.0.20:8530" and "reporting" in rows[0]["services"]
    by = {f.check: f.severity for f in findings}
    assert by == {"wsus-http": "medium", "wsus-cve-2025-59287-surface": "medium"}


def test_https_server_no_http_finding(monkeypatch):
    monkeypatch.setattr(cli.http, "request", wsus(FULL, tls=True))
    rows, findings = cli.audit("10.0.0.20", args(no_cve_note=True))
    assert rows[0]["url"].startswith("https://") and {f.check: f.severity for f in findings} == {"wsus-cve-2025-59287-surface": "info"}


def test_iis_auth_protected_services_count(monkeypatch):
    monkeypatch.setattr(cli.http, "request", wsus({"/ClientWebService/client.asmx": (401, b""), "/selfupdate/wuident.cab": (200, b"MSCF")}))
    rows, _ = cli.audit("10.0.0.20", args())
    assert rows[0]["services"] == "client, selfupdate"


def test_plain_web_server_ignored(monkeypatch):
    monkeypatch.setattr(cli.http, "request", wsus({"/selfupdate/wuident.cab": (200, b"<html>")}, server="nginx"))
    assert cli.audit("10.0.0.20", args()) is None


def test_parser_defaults():
    a = cli.parser().parse_args(["10.0.0.1"])
    assert a.ports == [8530, 8531] and a.user is None and not a.no_server

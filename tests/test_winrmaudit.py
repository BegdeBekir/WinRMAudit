import argparse
import base64
import struct

from winrmaudit import _http as http
from winrmaudit import cli

IDENT = ('<s:Envelope><s:Body><wsmid:IdentifyResponse><wsmid:ProductVendor>%s</wsmid:ProductVendor>'
         '<wsmid:ProductVersion>%s</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>')


def challenge(build=14393, major=10, minor=0):
    def av(i, s):
        v = s.encode("utf-16-le")
        return struct.pack("<HH", i, len(v)) + v
    target = "CORP".encode("utf-16-le")
    info = av(2, "CORP") + av(1, "SRV01") + struct.pack("<HH", 0, 0)
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(target), len(target), 56) + struct.pack("<I", 0xE2898215)
            + b"\x11" * 8 + b"\x00" * 8 + struct.pack("<HHI", len(info), len(info), 56 + len(target)) + bytes([major, minor])
            + struct.pack("<H", build) + b"\x00\x00\x00\x0f" + target + info)


def server(listeners):
    """listeners: {port: dict(vendor, version, schemes, build, tls)}"""
    def request(host, port, path, method="GET", headers=None, body=b"", tls=False, timeout=5, **kw):
        L = listeners.get(port)
        if not L:
            raise ConnectionRefusedError(111, "refused")
        if L.get("tls", False) != tls:
            raise OSError("wrong protocol")
        headers = headers or {}
        if headers.get("WSMANIDENTIFY") == "unauthenticated" and b"Identify" in body:
            if L.get("identify", True):
                return http.Response(200, "OK", [("content-type", "application/soap+xml")],
                                     (IDENT % (L["vendor"], L["version"])).encode())
            return http.Response(401, "", [("www-authenticate", s) for s in L["schemes"]])
        auth = headers.get("Authorization", "")
        if auth.split(" ")[0] in ("Negotiate", "NTLM") and L.get("build"):
            return http.Response(401, "", [("www-authenticate", auth.split(" ")[0] + " " +
                                            base64.b64encode(challenge(L["build"], *L.get("ver", (10, 0)))).decode())])
        return http.Response(401, "", [("www-authenticate", s) for s in L["schemes"]] + [("server", "Microsoft-HTTPAPI/2.0")],
                             tls_version="TLSv1.2" if tls else "", cert_der=L.get("cert", b""))
    return request


def args(**kw):
    a = argparse.Namespace(timeout=1, ports=[5985, 5986, 1270], tls_ports=[1270], no_exposure_finding=False)
    a.__dict__.update(kw)
    return a


WIN = dict(vendor="Microsoft Corporation", version="OS: 10.0.14393 SP: 0.0 Stack: 3.0", schemes=["Negotiate", "Kerberos"], build=14393)


def checks(findings):
    return {f.check: f for f in findings}


def test_hardened_winrm(monkeypatch):
    monkeypatch.setattr(cli.http, "request", server({5985: WIN}))
    rows, findings = cli.audit("10.0.0.5", args())
    assert len(rows) == 1 and rows[0]["host_name"] == "SRV01" and rows[0]["domain"] == "CORP"
    assert rows[0]["os"].startswith("Windows 10 1607") and rows[0]["auth"] == "Negotiate, Kerberos"
    assert set(checks(findings)) == {"winrm-exposed"}


def test_basic_and_credssp_over_http(monkeypatch):
    monkeypatch.setattr(cli.http, "request", server({5985: dict(WIN, schemes=["Negotiate", "Basic", "CredSSP"])}))
    _, findings = cli.audit("10.0.0.5", args())
    by = checks(findings)
    assert by["winrm-basic-auth"].severity == "medium" and "over HTTP" in by["winrm-basic-auth"].title
    assert by["winrm-credssp"].severity == "medium"


def test_basic_over_https_is_low(monkeypatch):
    monkeypatch.setattr(cli.http, "request", server({5986: dict(WIN, schemes=["Basic"], tls=True)}))
    rows, findings = cli.audit("10.0.0.5", args())
    assert rows[0]["scheme"] == "https" and rows[0]["tls"] == "TLSv1.2"
    assert checks(findings)["winrm-basic-auth"].severity == "low"


def test_omigod_on_plain_1270(monkeypatch):
    omi = dict(vendor="Open Management Infrastructure", version="1.6.6-0", schemes=["Basic"], build=None)
    monkeypatch.setattr(cli.http, "request", server({1270: omi}))
    rows, findings = cli.audit("10.0.0.7", args())
    by = checks(findings)
    assert by["winrm-omigod"].severity == "critical" and "CVE-2021-38647" in by["winrm-omigod"].title
    assert by["winrm-basic-auth"].title.startswith("OMI") and rows[0]["scheme"] == "http"


def test_patched_omi(monkeypatch):
    omi = dict(vendor="Open Management Infrastructure", version="1.6.8-1", schemes=["Basic"], tls=True)
    monkeypatch.setattr(cli.http, "request", server({1270: omi}))
    rows, findings = cli.audit("10.0.0.7", args())
    assert "winrm-omigod" not in checks(findings) and rows[0]["scheme"] == "https"


def test_eol_build_from_identify(monkeypatch):
    old = dict(WIN, version="OS: 6.1.7601 SP: 1.0 Stack: 2.0", build=None, schemes=["Negotiate"])
    monkeypatch.setattr(cli.http, "request", server({5985: old}))
    rows, findings = cli.audit("10.0.0.5", args())
    assert rows[0]["build"] == 7601 and checks(findings)["winrm-eol-os"].severity == "medium"


def test_identify_refused_still_reports(monkeypatch):
    monkeypatch.setattr(cli.http, "request", server({5985: dict(WIN, identify=False)}))
    rows, _ = cli.audit("10.0.0.5", args())
    assert rows[0]["vendor"] == "" and rows[0]["host_name"] == "SRV01"


def test_nothing_listening(monkeypatch):
    monkeypatch.setattr(cli.http, "request", server({}))
    assert cli.audit("10.0.0.5", args()) is None


def test_non_wsman_http_ignored(monkeypatch):
    def req(host, port, path, method="GET", headers=None, body=b"", tls=False, timeout=5, **kw):
        if port != 5985 or tls:
            raise OSError("no")
        return http.Response(404, "Not Found", [("server", "nginx")], b"<html>nope</html>")
    monkeypatch.setattr(cli.http, "request", req)
    assert cli.audit("10.0.0.5", args()) is None


def test_no_exposure_finding(monkeypatch):
    monkeypatch.setattr(cli.http, "request", server({5985: WIN}))
    _, findings = cli.audit("10.0.0.5", args(no_exposure_finding=True))
    assert findings == []


def test_helpers():
    assert cli.vtuple("1.6.8-1") == (1, 6, 8, 1) and cli.vtuple("1.6.6-0") < cli.OMI_FIXED
    assert cli.tag("<a:ProductVendor> X </a:ProductVendor>", "ProductVendor") == "X"
    assert cli.tag("<x/>", "ProductVendor") == ""


def test_parser_defaults():
    a = cli.parser().parse_args(["10.0.0.1"])
    assert a.ports == [5985, 5986, 1270] and a.tls_ports == [1270]

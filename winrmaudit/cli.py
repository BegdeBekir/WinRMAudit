"""WinRMAudit — WS-Management listeners (WinRM 5985 / 5986, OMI 1270 / 5985 / 5986 on Linux / Azure): which
authentication schemes they offer (Basic over HTTP, CredSSP), what they are (unauthenticated WS-Man Identify:
product, OS build, OMI version and OMIGOD), host / domain from the NTLM challenge, and the HTTPS certificate."""
from __future__ import annotations

import base64
import functools
import re
import ssl

from . import __version__
from . import _core as core
from . import _http as http
from . import _ntlm as ntlm
from . import _winver as winver
from ._x509 import parse_cert

IDENTIFY = (b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            b'xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/>'
            b'<s:Body><wsmid:Identify/></s:Body></s:Envelope>')
OMI_FIXED = (1, 6, 8, 1)


def tag(xml: str, name: str) -> str:
    m = re.search(r"<(?:\w+:)?%s>([^<]*)</" % name, xml)
    return m.group(1).strip() if m else ""


def vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def probe(host: str, port: int, tls: bool, args) -> dict | None:
    t = args.timeout
    try:
        r = http.request(host, port, "/wsman", "POST", {"Content-Type": "application/soap+xml;charset=UTF-8"}, b"", tls, t)
    except (OSError, ssl.SSLError, ValueError) as e:
        core.debug("%s:%d: %s" % (host, port, e))
        return None
    if r.status not in (401, 200, 400, 405, 415, 500) or (r.status != 401 and "wsman" not in r.text.lower() and
                                                          "httpapi" not in r.header("server").lower()):
        return None
    out = {"host": host, "port": port, "scheme": "https" if tls else "http", "auth": r.auth_schemes, "vendor": "", "version": "",
           "os": "", "build": "", "host_name": "", "domain": "", "tls": r.tls_version, "cert": {}}
    if tls and r.cert_der:
        try:
            out["cert"] = parse_cert(r.cert_der)
        except (ValueError, IndexError):
            pass
    try:
        idr = http.request(host, port, "/wsman", "POST", {"Content-Type": "application/soap+xml;charset=UTF-8",
                                                          "WSMANIDENTIFY": "unauthenticated"}, IDENTIFY, tls, t)
        if idr.status == 200:
            out["vendor"] = tag(idr.text, "ProductVendor")
            out["version"] = tag(idr.text, "ProductVersion")
    except (OSError, ssl.SSLError, ValueError):
        pass
    scheme = "Negotiate" if "Negotiate" in out["auth"] else ("NTLM" if "NTLM" in out["auth"] else "")
    if scheme:
        try:
            tok = base64.b64encode(ntlm.negotiate()).decode()
            cr = http.request(host, port, "/wsman", "POST", {"Authorization": "%s %s" % (scheme, tok),
                                                             "Content-Type": "application/soap+xml;charset=UTF-8"}, b"", tls, t)
            for v in cr.all("www-authenticate"):
                parts = v.split(" ", 1)
                if len(parts) == 2 and parts[0] in ("Negotiate", "NTLM"):
                    blob = base64.b64decode(parts[1].split(",")[0].strip())
                    i = blob.find(ntlm.SIGNATURE)
                    if i >= 0:
                        ch = ntlm.parse_challenge(blob[i:])
                        out["host_name"], out["domain"] = ch.nb_computer, ch.nb_domain
                        if ch.version:
                            v_ = winver.evaluate(*ch.version)
                            out["os"], out["build"] = v_.os, ch.version[2]
                            out["os_status"] = v_.status
                    break
        except (OSError, ssl.SSLError, ValueError):
            pass
    if not out["os"]:
        m = re.search(r"OS:\s*(\d+)\.(\d+)\.(\d+)", out["version"])
        if m:
            v_ = winver.evaluate(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            out["os"], out["build"], out["os_status"] = v_.os, int(m.group(3)), v_.status
    return out


def findings_for(r: dict) -> list:
    out = []
    h, p, tls = r["host"], r["port"], r["scheme"] == "https"

    def f(check, title, sev, detail, ev, rem):
        out.append(core.Finding(h, p, check, title, sev, detail, ev, rem))
    omi = "open management infrastructure" in r["vendor"].lower()
    svc = "OMI" if omi else "WinRM"
    if omi and r["version"] and vtuple(r["version"]) < OMI_FIXED:
        f("winrm-omigod", "OMI %s vulnerable to OMIGOD (CVE-2021-38647)" % r["version"], "critical",
          "Open Management Infrastructure %s answers on %s:%d. Versions before 1.6.8-1 execute commands as root for requests "
          "without an Authorization header (CVE-2021-38647, plus CVE-2021-38645/38648/38649). The tool only read the version "
          "with an Identify request." % (r["version"], h, p), {"vendor": r["vendor"], "version": r["version"]},
          "Update OMI to 1.6.8-1 or later (Azure extensions: update the agents) and block 5985 / 5986 / 1270 from untrusted networks.")
    if any(s.lower() == "basic" for s in r["auth"]):
        f("winrm-basic-auth", "%s offers Basic authentication%s" % (svc, "" if tls else " over HTTP"), "medium" if not tls else "low",
          "Basic authentication sends the password base64-encoded with every request%s." % (
              "; over HTTP that is clear text on the wire if AllowUnencrypted is set" if not tls else ""),
          {"auth": r["auth"]}, "Disable Basic on the WinRM service (winrm set winrm/config/service/auth @{Basic=\"false\"}).")
    if any(s.lower() == "credssp" for s in r["auth"]):
        f("winrm-credssp", "%s accepts CredSSP" % svc, "medium",
          "CredSSP delegates the user's full credentials to the server: an attacker with admin on this host collects the clear-text "
          "password of everyone who connects with CredSSP.", {"auth": r["auth"]},
          "Disable CredSSP on the service (Disable-WSManCredSSP -Role Server) and use Kerberos delegation alternatives.")
    if r.get("os_status") == "end-of-life":
        f("winrm-eol-os", "End-of-life Windows with WinRM exposed (%s)" % r["os"], "medium",
          "%s no longer receives security updates and offers remote management on %d." % (r["os"], p), {"build": r["build"]},
          "Upgrade or isolate the host.")
    c = r.get("cert") or {}
    if c.get("expired"):
        f("winrm-cert-expired", "WinRM HTTPS certificate expired", "low", "Certificate %s expired on %s." % (c.get("subject"), c.get("not_after")),
          {"cert": c}, "Renew the listener certificate.")
    return out


def audit(host: str, args):
    rows, findings = [], []
    for port in args.ports:
        tls = port in (5986, 443) or port in args.tls_ports
        r = probe(host, port, tls, args)
        if not r and tls:
            r = probe(host, port, False, args)  # TLS-expected port answering plain HTTP
        elif not r and port not in (5985, 80):
            r = probe(host, port, True, args)
        if not r:
            continue
        rows.append({**r, "auth": ", ".join(r["auth"]), "cert": (r["cert"] or {}).get("subject", "")})
        findings += findings_for(r)
    if not rows:
        return None
    if not args.no_exposure_finding:
        findings.append(core.Finding(host, rows[0]["port"], "winrm-exposed", "Remote management (WS-Man) reachable", "info",
                                     "WS-Management answers on %s: with administrator credentials this is a remote shell (PowerShell "
                                     "remoting / evil-winrm)." % ", ".join("%s:%d" % (x["scheme"], x["port"]) for x in rows),
                                     {"ports": [x["port"] for x in rows]}, "Restrict WinRM to management networks with the host firewall."))
    return rows, findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("wsman", "winrm", "http", "https"), ports=tuple(args.ports))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("winrmaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("scheme", "SCHEME"), ("auth", "AUTH"), ("vendor", "VENDOR"), ("version", "VERSION"),
           ("os", "OS"), ("host_name", "NAME"), ("domain", "DOMAIN"), ("cert", "CERTIFICATE")]


def parser():
    p = core.base_parser("winrmaudit", "WS-Management (WinRM / OMI) listeners: auth schemes (Basic, CredSSP), unauthenticated Identify, "
                         "OMIGOD, OS build, certificate.", __version__,
                         epilog="examples:\n  winrmaudit 10.0.0.0/24\n  winrmaudit --from scan.json -o winrm.json")
    g = p.add_argument_group("options")
    g.add_argument("--ports", type=core.parse_ports, default=[5985, 5986, 1270], help="ports to test (default 5985,5986,1270)")
    g.add_argument("--tls-ports", type=core.parse_ports, default=[1270], help="ports that speak TLS besides 5986 / 443 (default 1270)")
    g.add_argument("--no-exposure-finding", action="store_true", help="do not add the informational 'WS-Man reachable' finding")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

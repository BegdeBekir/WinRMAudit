"""Windows version identification and Microsoft lifecycle (end-of-support) data.

The NTLM / SMB version field carries major.minor.build. A build number maps to a release; the same build is shared by
a client and a server edition (e.g. 14393 = Windows 10 1607 and Windows Server 2016), so each build lists every
candidate with its end-of-support date. Dates: Microsoft Lifecycle, extended support (or the last servicing date
of a feature update). "ESU" dates are paid Extended Security Updates that most organisations do not have."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Optional


@dataclass(frozen=True)
class Edition:
    name: str
    end: date  # end of (extended) support
    kind: str  # "client" | "server"
    esu_end: Optional[date] = None
    note: str = ""


D = date
BUILDS: dict[int, list[Edition]] = {
    2195: [Edition("Windows 2000", D(2010, 7, 13), "client"), Edition("Windows 2000 Server", D(2010, 7, 13), "server")],
    2600: [Edition("Windows XP", D(2014, 4, 8), "client")],
    3790: [Edition("Windows Server 2003 / 2003 R2", D(2015, 7, 14), "server"), Edition("Windows XP x64", D(2014, 4, 8), "client")],
    6000: [Edition("Windows Vista", D(2017, 4, 11), "client")],
    6001: [Edition("Windows Vista SP1", D(2017, 4, 11), "client"), Edition("Windows Server 2008", D(2020, 1, 14), "server", D(2023, 1, 10))],
    6002: [Edition("Windows Vista SP2", D(2017, 4, 11), "client"), Edition("Windows Server 2008 SP2", D(2020, 1, 14), "server", D(2023, 1, 10))],
    6003: [Edition("Windows Server 2008 SP2", D(2020, 1, 14), "server", D(2023, 1, 10))],
    7600: [Edition("Windows 7", D(2020, 1, 14), "client", D(2023, 1, 10)), Edition("Windows Server 2008 R2", D(2020, 1, 14), "server", D(2023, 1, 10))],
    7601: [Edition("Windows 7 SP1", D(2020, 1, 14), "client", D(2023, 1, 10)), Edition("Windows Server 2008 R2 SP1", D(2020, 1, 14), "server", D(2023, 1, 10))],
    9200: [Edition("Windows 8", D(2016, 1, 12), "client"), Edition("Windows Server 2012", D(2023, 10, 10), "server", D(2026, 10, 13))],
    9600: [Edition("Windows 8.1", D(2023, 1, 10), "client"), Edition("Windows Server 2012 R2", D(2023, 10, 10), "server", D(2026, 10, 13))],
    10240: [Edition("Windows 10 1507", D(2017, 5, 9), "client", note="LTSB 2015 until 2025-10-14")],
    10586: [Edition("Windows 10 1511", D(2017, 10, 10), "client")],
    14393: [Edition("Windows 10 1607", D(2018, 4, 10), "client", note="LTSB 2016 until 2026-10-13"),
            Edition("Windows Server 2016", D(2027, 1, 12), "server")],
    15063: [Edition("Windows 10 1703", D(2019, 10, 8), "client")],
    16299: [Edition("Windows 10 1709", D(2020, 10, 13), "client")],
    17134: [Edition("Windows 10 1803", D(2021, 5, 11), "client")],
    17763: [Edition("Windows 10 1809", D(2021, 5, 11), "client", note="LTSC 2019 until 2029-01-09"),
            Edition("Windows Server 2019", D(2029, 1, 9), "server")],
    18362: [Edition("Windows 10 1903", D(2020, 12, 8), "client")],
    18363: [Edition("Windows 10 1909", D(2022, 5, 10), "client")],
    19041: [Edition("Windows 10 2004", D(2021, 12, 14), "client")],
    19042: [Edition("Windows 10 20H2", D(2023, 5, 9), "client")],
    19043: [Edition("Windows 10 21H1", D(2022, 12, 13), "client")],
    19044: [Edition("Windows 10 21H2", D(2024, 6, 11), "client", note="LTSC 2021 until 2027-01-12")],
    19045: [Edition("Windows 10 22H2", D(2025, 10, 14), "client", D(2026, 10, 13), note="paid ESU up to 2028-10-10")],
    20348: [Edition("Windows Server 2022", D(2031, 10, 14), "server")],
    22000: [Edition("Windows 11 21H2", D(2024, 10, 8), "client")],
    22621: [Edition("Windows 11 22H2", D(2025, 10, 14), "client")],
    22631: [Edition("Windows 11 23H2", D(2026, 11, 10), "client")],
    25398: [Edition("Windows Server 23H2", D(2025, 10, 24), "server")],
    26100: [Edition("Windows 11 24H2", D(2027, 10, 12), "client", note="Home / Pro: 2026-10-13"),
            Edition("Windows Server 2025", D(2034, 10, 10), "server")],
    26200: [Edition("Windows 11 25H2", D(2028, 10, 10), "client", note="Home / Pro: 2027-10-12")],
}

NT_NAMES = {(5, 0): "Windows 2000", (5, 1): "Windows XP", (5, 2): "Windows Server 2003", (6, 0): "Windows Vista / Server 2008",
            (6, 1): "Windows 7 / Server 2008 R2", (6, 2): "Windows 8 / Server 2012", (6, 3): "Windows 8.1 / Server 2012 R2",
            (10, 0): "Windows 10 / 11 / Server 2016+"}


@dataclass
class Verdict:
    os: str
    build: int
    status: str  # "end-of-life" | "ends-soon" | "supported" | "unknown"
    end: Optional[date]
    note: str = ""
    candidates: tuple = ()

    def as_dict(self) -> dict:
        return {"os": self.os, "build": self.build, "status": self.status, "support_ends": self.end.isoformat() if self.end else "",
                "note": self.note}


def _nearest(build: int) -> Optional[int]:
    """Builds between known ones (Insider / unusual) map to the closest earlier release."""
    known = sorted(BUILDS)
    earlier = [b for b in known if b <= build]
    return earlier[-1] if earlier else None


def evaluate(major: int, minor: int, build: int, kind_hint: str = "", today: Optional[date] = None,
             soon_days: int = 180) -> Verdict:
    """Lifecycle verdict for a Windows version. ``kind_hint`` ("server"/"client") narrows shared builds."""
    today = today or date.today()
    eds = BUILDS.get(build)
    note = ""
    if eds is None:
        near = _nearest(build) if major >= 10 else None
        if near and build - near < 1000 and near >= 26100:
            eds = BUILDS[near]
            note = "build %d not in the table; treated as %d" % (build, near)
        elif major < 10 and (major, minor) in NT_NAMES:
            # Old NT kernels: every edition of these is out of support regardless of the build.
            name = NT_NAMES[(major, minor)]
            ends = [e.end for b in BUILDS.values() for e in b if e.name.startswith(name.split(" /")[0])]
            return Verdict(name + " (build %d)" % build, build, "end-of-life", max(ends) if ends else None, "", ())
        else:
            return Verdict(NT_NAMES.get((major, minor), "Windows %d.%d" % (major, minor)) + " build %d" % build, build, "unknown", None,
                           "build not in the lifecycle table")
    cands = [e for e in eds if not kind_hint or e.kind == kind_hint] or eds
    name = " / ".join(e.name for e in cands)
    best = max(cands, key=lambda e: e.end)  # the most favourable reading
    worst = min(cands, key=lambda e: e.end)
    if best.end < today:
        status = "end-of-life"
    elif (best.end - today).days <= soon_days:
        status = "ends-soon"
    else:
        status = "supported"
    notes = [n for n in (note,) if n]
    if len(cands) > 1 and worst.end < today <= best.end:
        notes.append("%s is out of support since %s; %s is supported until %s" % (worst.name, worst.end, best.name, best.end))
    for e in cands:
        if e.esu_end and e.end < today:
            notes.append("%s: paid Extended Security Updates %s" % (e.name, "ended " + e.esu_end.isoformat() if e.esu_end < today else "until " + e.esu_end.isoformat()))
        if e.note:
            notes.append(e.note)
    return Verdict(name, build, status, best.end, "; ".join(notes), tuple(cands))


def parse_version(s: str) -> Optional[tuple]:
    try:
        parts = [int(x) for x in s.split(".")[:3]]
        return tuple(parts) if len(parts) == 3 else None
    except ValueError:
        return None


def from_native_os(s: str) -> Optional[tuple]:
    """SMB1 native OS strings -> (kind, build). Examples: 'Windows Server 2008 R2 Standard 7601 Service Pack 1',
    'Windows Server 2003 3790 Service Pack 2', 'Windows 5.1' (XP), 'Windows 5.0' (2000)."""
    import re
    low = (s or "").lower()
    if "windows" not in low:
        return None
    kind = "server" if "server" in low else "client"
    nums = [int(n) for n in re.findall(r"\b(\d{4,5})\b", s)]
    known = [n for n in nums if n in BUILDS]
    if known:
        return kind, known[-1]
    m = re.search(r"windows (\d+)\.(\d+)", low)
    if m:
        old = {(5, 0): 2195, (5, 1): 2600, (5, 2): 3790}.get((int(m.group(1)), int(m.group(2))))
        if old:
            return kind, old
    years = {2000, 2003, 2008, 2012, 2016, 2019, 2022, 2025}
    builds = [n for n in nums if n not in years]
    return (kind, builds[-1]) if builds else None

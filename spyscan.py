#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SpyScan - spyware/stalkerware-detektor til Android, koerer i Termux.

Tilstande:
  adb   (anbefalet) Termux forbinder til telefonen selv via "Traadloes fejlfinding".
        Giver shell-rettigheder: dumpsys, appops, settings, device policy m.m.
  root  Koerer kommandoer via su (kun hvis telefonen er rootet).
  local Ingen adb/root. Begraenset: pakkeliste + certifikat-tjek af APK'er.

Kun Python-standardbiblioteket bruges. Intet sendes nogen steder hen; det eneste
netvaerkskald er download af den offentlige IOC-liste (AssoEchap/stalkerware-indicators).
"""

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import urllib.request
import zipfile

VERSION = "1.0.0"
IOC_URL = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "spyscan")
IOC_PATH = os.path.join(CACHE_DIR, "ioc.yaml")
ALLOW_PATH = os.path.join(os.path.expanduser("~"), ".spyscan_allow")

TRUSTED_INSTALLERS = {
    "com.android.vending",            # Google Play
    "com.google.android.feedback",
    "com.amazon.venezia",             # Amazon Appstore
    "org.fdroid.fdroid", "org.fdroid.basic", "com.looker.droidify", "com.machiav3lli.fdroid",
    "com.aurora.store",
    "com.sec.android.app.samsungapps", "com.samsung.android.app.updatecenter",
    "com.huawei.appmarket", "com.xiaomi.market", "com.xiaomi.mipicks",
    "com.oppo.market", "com.heytap.market", "com.bbk.appstore", "com.oneplus.appstore",
    "dev.imranr.obtainium",
}
SIDELOAD_INSTALLERS = {
    None, "", "null",
    "com.google.android.packageinstaller", "com.android.packageinstaller",
    "com.android.shell", "adb",
}

# tilladelse -> (kategori, vaegt)
DANGEROUS = {
    "android.permission.READ_SMS": ("SMS", 10),
    "android.permission.RECEIVE_SMS": ("SMS", 8),
    "android.permission.SEND_SMS": ("SMS", 6),
    "android.permission.RECEIVE_MMS": ("SMS", 4),
    "android.permission.READ_CALL_LOG": ("Opkald", 10),
    "android.permission.PROCESS_OUTGOING_CALLS": ("Opkald", 6),
    "android.permission.ANSWER_PHONE_CALLS": ("Opkald", 3),
    "android.permission.CALL_PHONE": ("Opkald", 2),
    "android.permission.READ_PHONE_STATE": ("Opkald", 2),
    "android.permission.RECORD_AUDIO": ("Mikrofon", 8),
    "android.permission.CAMERA": ("Kamera", 5),
    "android.permission.ACCESS_FINE_LOCATION": ("Lokation", 5),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("Lokation", 10),
    "android.permission.READ_CONTACTS": ("Kontakter", 4),
    "android.permission.GET_ACCOUNTS": ("Konti", 2),
    "android.permission.READ_EXTERNAL_STORAGE": ("Filer", 2),
    "android.permission.READ_MEDIA_IMAGES": ("Filer", 3),
    "android.permission.READ_MEDIA_VIDEO": ("Filer", 2),
    "android.permission.READ_MEDIA_AUDIO": ("Filer", 1),
    "android.permission.READ_CALENDAR": ("Kalender", 2),
    "android.permission.BODY_SENSORS": ("Sensorer", 2),
}

APPOPS_SPECIAL = {
    "SYSTEM_ALERT_WINDOW": ("Vises oven paa andre apps", 5),
    "GET_USAGE_STATS": ("Adgang til brugsdata", 10),
    "REQUEST_INSTALL_PACKAGES": ("Maa installere andre apps", 5),
    "MANAGE_EXTERNAL_STORAGE": ("Adgang til alle filer", 5),
    "PROJECT_MEDIA": ("Skaermoptagelse", 8),
}

SYSTEM_PREFIXES = ("com.android.", "android.", "com.google.android.", "com.samsung.android.",
                   "com.sec.android.", "com.miui.", "com.huawei.", "com.qualcomm.")
DISGUISE_TOKENS = ("system", "service", "update", "sync", "framework", "security", "wifi",
                   "battery", "process", "settings", "manager", "monitor", "tracker", "spy",
                   "kidsguard", "parental", "track")

# ------------------------------------------------------------------ farver
USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
def c(code, s):
    return f"\033[{code}m{s}\033[0m" if USE_COLOR else s
RED, YEL, GRN, CYA, MAG, BOLD, DIM = "1;31", "1;33", "1;32", "1;36", "1;35", "1", "2"
LEVEL_COLOR = {"KRITISK": MAG, "HOEJ": RED, "MEDIUM": YEL, "LAV": CYA, "INFO": DIM, "OK": GRN}


def level_for(score):
    if score >= 100: return "KRITISK"
    if score >= 50: return "HOEJ"
    if score >= 25: return "MEDIUM"
    if score >= 10: return "LAV"
    return "OK"


# ------------------------------------------------------------------ enhed
class Device:
    def __init__(self, mode, serial=None):
        self.mode = mode
        self.serial = serial

    def _base(self):
        b = ["adb"]
        if self.serial:
            b += ["-s", self.serial]
        return b

    def sh(self, cmd, timeout=120):
        """Koer shell-kommando paa telefonen. Returnerer stdout (tom streng ved fejl)."""
        try:
            if self.mode == "adb":
                argv = self._base() + ["shell", cmd]
            elif self.mode == "root":
                argv = ["su", "-c", cmd]
            else:
                argv = ["sh", "-c", cmd]
            r = subprocess.run(argv, capture_output=True, timeout=timeout)
            return r.stdout.decode("utf-8", "replace")
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            return ""

    def read_bytes(self, path, tail=None, timeout=180):
        """Laes fil (eller de sidste `tail` bytes) binaert."""
        if self.mode == "local":
            try:
                with open(path, "rb") as f:
                    if tail:
                        f.seek(0, 2)
                        size = f.tell()
                        f.seek(max(0, size - tail))
                    return f.read()
            except OSError:
                return None
        cmd = f"tail -c {int(tail)} '{path}'" if tail else f"cat '{path}'"
        try:
            if self.mode == "adb":
                argv = self._base() + ["exec-out", cmd]
            else:
                argv = ["su", "-c", cmd]
            r = subprocess.run(argv, capture_output=True, timeout=timeout)
            return r.stdout if r.returncode == 0 and r.stdout else None
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            return None

    def file_size(self, path):
        if self.mode == "local":
            try:
                return os.path.getsize(path)
            except OSError:
                return None
        out = self.sh(f"stat -c %s '{path}'").strip()
        return int(out) if out.isdigit() else None


def pick_device(args):
    if args.mode in (None, "adb") and shutil.which("adb"):
        try:
            out = subprocess.run(["adb", "devices"], capture_output=True, timeout=20).stdout.decode()
        except (subprocess.TimeoutExpired, OSError):
            out = ""
        devs = [l.split()[0] for l in out.splitlines()[1:] if l.strip().endswith("device")]
        if args.serial:
            if args.serial in devs:
                return Device("adb", args.serial)
            sys.exit(c(RED, f"Enheden {args.serial} er ikke forbundet (adb devices)."))
        if len(devs) == 1:
            return Device("adb", devs[0])
        if len(devs) > 1:
            sys.exit(c(RED, "Flere adb-enheder fundet. Vaelg med --serial: " + ", ".join(devs)))
        if args.mode == "adb":
            sys.exit(c(RED, "Ingen adb-enhed forbundet. Se README: 'adb pair' + 'adb connect'."))
    if args.mode in (None, "root") and shutil.which("su"):
        d = Device("root")
        if d.sh("id").find("uid=0") >= 0:
            return d
        if args.mode == "root":
            sys.exit(c(RED, "su gav ikke root-adgang."))
    return Device("local")


# ------------------------------------------------------------------ IOC
def update_ioc(quiet=False):
    os.makedirs(CACHE_DIR, exist_ok=True)
    try:
        with urllib.request.urlopen(IOC_URL, timeout=30) as r:
            data = r.read()
        if b"- name:" not in data:
            raise ValueError("uventet indhold")
        tmp = IOC_PATH + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, IOC_PATH)
        if not quiet:
            print(c(GRN, f"IOC-liste opdateret ({len(data)//1024} KB)."))
        return True
    except Exception as e:  # noqa: BLE001
        print(c(YEL, f"Kunne ikke hente IOC-liste: {e}"))
        return False


def parse_ioc(text):
    """Minimal parser til ioc.yaml-formatet (undgaar afhaengighed af PyYAML)."""
    entries, cur, key, sub = [], None, None, None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^- name:\s*(.+)$", line)
        if m:
            cur = {"name": m.group(1).strip().strip("'\""), "packages": [], "certificates": [],
                   "websites": [], "c2": [], "type": ""}
            entries.append(cur)
            key = sub = None
            continue
        if cur is None:
            continue
        m = re.match(r"^  ([\w]+):\s*(.*)$", line)
        if m:
            key, sub = m.group(1), None
            if m.group(2):
                cur[key] = m.group(2).strip().strip("'\"")
            continue
        m = re.match(r"^    ([\w]+):\s*$", line)
        if m:
            sub = m.group(1)
            continue
        m = re.match(r"^(\s*)- (.+)$", line)
        if m and key:
            val = m.group(2).strip().strip("'\"")
            if key == "c2":
                cur["c2"].append(val.lower())
            elif isinstance(cur.get(key), list):
                cur[key].append(val)
    pkgs, certs, domains = {}, {}, {}
    for e in entries:
        for p in e["packages"]:
            pkgs[p] = e["name"]
        for h in e["certificates"]:
            certs[h.upper().replace(":", "")] = e["name"]
        for d in e["websites"] + e["c2"]:
            domains[d.lower()] = e["name"]
    return {"packages": pkgs, "certificates": certs, "domains": domains, "families": len(entries)}


def load_ioc(force_update=False, offline=False):
    if not offline and (force_update or not os.path.exists(IOC_PATH)):
        update_ioc(quiet=not force_update)
    if not os.path.exists(IOC_PATH):
        return {"packages": {}, "certificates": {}, "domains": {}, "families": 0}
    with open(IOC_PATH, encoding="utf-8", errors="replace") as f:
        return parse_ioc(f.read())


# ------------------------------------------------------------------ APK-certifikater
def _der_tlv(buf, pos):
    tag = buf[pos]
    l = buf[pos + 1]
    hdr = 2
    if l & 0x80:
        n = l & 0x7F
        l = int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
        hdr += n
    return tag, pos + hdr, l  # tag, start af indhold, laengde


def cert_from_pkcs7(der):
    """Udtraek foerste X.509-certifikat (DER) fra en PKCS#7 SignedData (v1 META-INF/*.RSA)."""
    try:
        _, p, _ = _der_tlv(der, 0)               # ContentInfo SEQUENCE
        _, oid_p, oid_l = _der_tlv(der, p)       # contentType OID
        p = oid_p + oid_l
        _, p, _ = _der_tlv(der, p)               # [0] EXPLICIT
        _, p, _ = _der_tlv(der, p)               # SignedData SEQUENCE
        for _ in range(3):                       # version, digestAlgorithms, contentInfo
            _, cp, cl = _der_tlv(der, p)
            p = cp + cl
        tag, cp, cl = _der_tlv(der, p)
        if tag != 0xA0:
            return None
        _, inner, il = _der_tlv(der, cp)        # foerste Certificate SEQUENCE
        return der[cp:inner + il]
    except (IndexError, ValueError):
        return None


def cert_from_sig_block(data, file_size):
    """Laes foerste signer-certifikat fra APK Signature Scheme v2/v3-blokken.
    `data` er de sidste len(data) bytes af filen."""
    base = file_size - len(data)
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(data):
        return None
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    rel = cd_off - base
    if rel < 24 or data[rel - 16:rel] != b"APK Sig Block 42":
        return None
    size = struct.unpack_from("<Q", data, rel - 24)[0]
    start = rel - size - 8
    if start < 0:
        return "NEED_MORE"
    p, end = start + 8, rel - 24
    blocks = {}
    while p + 12 <= end:
        ln, bid = struct.unpack_from("<QI", data, p)
        blocks[bid] = data[p + 12:p + 8 + ln]
        p += 8 + ln
    for bid in (0xF05368C0, 0x1B93AD61, 0x7109871A):  # v3, v3.1, v2
        v = blocks.get(bid)
        if not v:
            continue
        try:
            q = 4                                         # laengde af signers-sekvens
            q += 4                                        # laengde af foerste signer
            sd_len = struct.unpack_from("<I", v, q)[0]; q += 4
            sd = v[q:q + sd_len]
            dl = struct.unpack_from("<I", sd, 0)[0]      # digests
            r = 4 + dl
            r += 4                                        # certificates-sekvens laengde
            cl = struct.unpack_from("<I", sd, r)[0]; r += 4
            return sd[r:r + cl]
        except struct.error:
            continue
    return None


def apk_cert_sha1(dev, path, max_full=150 * 1024 * 1024):
    size = dev.file_size(path)
    if not size:
        return None
    for tail in (2 * 1024 * 1024, 16 * 1024 * 1024):
        data = dev.read_bytes(path, tail=min(tail, size))
        if not data:
            return None
        cert = cert_from_sig_block(data, size)
        if cert == "NEED_MORE" and tail < size:
            continue
        if isinstance(cert, (bytes, bytearray)) and cert:
            return hashlib.sha1(cert).hexdigest().upper()
        break
    # Fallback: kun v1-signatur -> hele filen
    if size > max_full:
        return None
    data = dev.read_bytes(path)
    if not data:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n, re.I):
                    cert = cert_from_pkcs7(z.read(n))
                    if cert:
                        return hashlib.sha1(cert).hexdigest().upper()
    except zipfile.BadZipFile:
        pass
    return None


# ------------------------------------------------------------------ indsamling
def list_packages(dev):
    out = dev.sh("pm list packages -f -i -U --user 0 2>/dev/null || pm list packages -f -i")
    pkgs = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        toks = line.split()
        path, _, name = toks[0][len("package:"):].rpartition("=")
        info = {"name": name, "path": path, "uid": None, "installer": None}
        for t in toks[1:]:
            if t.startswith("uid:"):
                info["uid"] = t[4:]
            elif t.startswith("installer="):
                info["installer"] = t[len("installer="):]
        pkgs[name] = info
    third = set()
    for line in dev.sh("pm list packages -3 --user 0 2>/dev/null || pm list packages -3").splitlines():
        if line.startswith("package:"):
            third.add(line.split(":", 1)[1].strip())
    return pkgs, third


def parse_dumpsys_package(text):
    """Returnerer {pkg: {granted:set, requested:set, first_install, last_update, version}}."""
    res, cur, section, user = {}, None, None, 0
    for line in text.splitlines():
        m = re.match(r"^  Package \[([^\]]+)\]", line)
        if m:
            cur = res.setdefault(m.group(1), {"granted": set(), "requested": set(),
                                               "first_install": None, "last_update": None,
                                               "version": None})
            section, user = None, 0
            continue
        if cur is None:
            continue
        if re.match(r"^\S", line):  # ny topsektion
            cur = None
            continue
        s = line.strip()
        mu = re.match(r"^User (\d+):", s)
        if mu:
            user = int(mu.group(1)); section = None
            continue
        if s.endswith("permissions:"):
            section = s
            continue
        if s.startswith("versionName="):
            cur["version"] = s.split("=", 1)[1]
        elif s.startswith("firstInstallTime="):
            cur["first_install"] = s.split("=", 1)[1]
        elif s.startswith("lastUpdateTime="):
            cur["last_update"] = s.split("=", 1)[1]
        if section == "requested permissions:" and re.match(r"^[\w.]+(: restricted=\w+)?$", s):
            cur["requested"].add(s.split(":")[0])
        mg = re.match(r"^([\w.]+): granted=true", s)
        if mg and user == 0:
            cur["granted"].add(mg.group(1))
    return res


def components_to_pkgs(value):
    out = set()
    if not value or value.strip() in ("null", ""):
        return out
    for part in re.split(r"[:;]", value.strip()):
        if "/" in part:
            out.add(part.split("/")[0].strip())
    return out


def parse_device_admins(dp):
    """Pakker med aktiv enhedsadministrator fra `dumpsys device_policy`."""
    admins = set(re.findall(r"ComponentInfo\{([\w.]+)/", dp))
    in_sec = False
    for line in dp.splitlines():
        if "Enabled Device Admins" in line:
            in_sec = True
            continue
        if in_sec:
            m = re.match(r"^\s+([\w.]+)/[\w.$]+:?\s*$", line)
            if m:
                admins.add(m.group(1))
            elif line.strip() and not line.startswith("      ") and not re.match(r"^\s+\w+=", line):
                in_sec = False
    return admins


def get_setting(dev, ns, key):
    v = dev.sh(f"settings get {ns} {key} 2>/dev/null").strip()
    return None if v in ("", "null") else v


def collect(dev, ioc, args):
    data = {"mode": dev.mode, "posture": [], "apps": {}, "skipped": []}
    prop = lambda k: dev.sh(f"getprop {k}").strip()
    data["device"] = {
        "model": prop("ro.product.model"), "brand": prop("ro.product.brand"),
        "android": prop("ro.build.version.release"), "sdk": prop("ro.build.version.sdk"),
        "patch": prop("ro.build.version.security_patch"), "build": prop("ro.build.fingerprint"),
    }

    step("Henter pakkeliste")
    pkgs, third = list_packages(dev)
    if not pkgs:
        data["skipped"].append("Pakkeliste (pm list packages fejlede)")
    data["counts"] = {"total": len(pkgs), "third_party": len(third)}

    can_shell = dev.mode in ("adb", "root")
    perms, launchers = {}, None
    acc, notif, admins = set(), set(), set()
    special = {k: set() for k in APPOPS_SPECIAL}
    ime_default = sms_default = vpn_app = None
    ime_enabled = set()
    battery_whitelist = set()

    if can_shell:
        step("Laeser tilladelser (dumpsys package)")
        perms = parse_dumpsys_package(dev.sh("dumpsys package packages", timeout=300))
        step("Finder apps uden ikon (skjulte apps)")
        q = dev.sh("cmd package query-activities --brief --user 0 "
                   "-a android.intent.action.MAIN -c android.intent.category.LAUNCHER")
        launchers = {l.strip().split("/")[0] for l in q.splitlines() if "/" in l}
        if not launchers:
            launchers = None
            data["skipped"].append("Launcher-tjek (query-activities ikke understoettet)")
        step("Tjekker saerlige adgange")
        acc = components_to_pkgs(get_setting(dev, "secure", "enabled_accessibility_services"))
        notif = components_to_pkgs(get_setting(dev, "secure", "enabled_notification_listeners"))
        dp = dev.sh("dumpsys device_policy")
        admins = parse_device_admins(dp)
        for op in APPOPS_SPECIAL:
            out = dev.sh(f"cmd appops query-op --user 0 {op} allow 2>/dev/null")
            special[op] = {l.strip() for l in out.splitlines()
                           if re.match(r"^[\w.]+$", l.strip()) and "." in l}
        ime_default = get_setting(dev, "secure", "default_input_method")
        ime_enabled = components_to_pkgs(get_setting(dev, "secure", "enabled_input_methods"))
        sms_default = get_setting(dev, "secure", "sms_default_application")
        vpn_app = get_setting(dev, "secure", "always_on_vpn_app")
        bw = dev.sh("dumpsys deviceidle whitelist")
        battery_whitelist = {m.group(1) for m in re.finditer(r"^user,([\w.]+),", bw, re.M)}
        posture_checks(dev, data, dp, ioc, pkgs)
    else:
        data["skipped"] += ["Tilladelser", "Skjulte apps", "Tilgaengelighed/admin/notifikationer",
                            "Enhedssikkerhed (kraever adb eller root)"]

    allow = load_allowlist()
    step("Analyserer apps")
    cert_targets = []
    for name, info in pkgs.items():
        is_third = name in third or (not third and info["path"].startswith("/data/"))
        app = {"package": name, "path": info["path"], "installer": info["installer"],
               "third_party": is_third, "score": 0, "reasons": [], "cert_sha1": None,
               "ioc": None}
        reasons = app["reasons"]

        def add(points, text):
            app["score"] += points
            reasons.append((points, text))

        if name in ioc["packages"]:
            app["ioc"] = ioc["packages"][name]
            add(100, f"Pakkenavn findes i stalkerware-IOC-liste ({ioc['packages'][name]})")
        if not is_third and not app["ioc"]:
            continue

        inst = info["installer"]
        trusted = inst in TRUSTED_INSTALLERS
        sideloaded = inst in SIDELOAD_INSTALLERS or (inst and not trusted and
                                                     not inst.startswith(("com.android", "com.google")))
        hidden = launchers is not None and name not in launchers
        quiet = trusted and not hidden  # app fra appbutik med ikon -> daempede point
        app.update(trusted_store=trusted, sideloaded=bool(sideloaded), hidden=hidden)

        if sideloaded:
            add(10, f"Installeret uden om appbutik (installer: {inst or 'ukendt'})")
        if hidden:
            add(20, "Har intet ikon i app-skuffen (skjult app)")
        if name.startswith(SYSTEM_PREFIXES) and not trusted:
            add(30, "Pakkenavn udgiver sig for at vaere system-app, men er ikke fra appbutik")
        elif (sideloaded or hidden) and any(t in name.lower() for t in DISGUISE_TOKENS):
            add(15, "Mistaenkeligt/forklaedt pakkenavn")

        if name in acc:
            add(15 if quiet else 25, "Tilgaengelighedstjeneste AKTIV (kan laese skaerm og tastetryk)")
        if name in admins:
            add(15 if quiet else 20, "Enhedsadministrator (svaer at afinstallere)")
        if name in notif:
            add(10 if quiet else 20, "Laeser alle notifikationer (beskeder, 2FA-koder)")
        if ime_default and ime_default.split("/")[0] == name:
            add(10 if quiet else 15, "Er standard-tastatur (ser alt du skriver)")
        elif name in ime_enabled and not quiet:
            add(5, "Aktiveret som tastatur")
        if sms_default == name and not quiet:
            add(10, "Er standard-SMS-app")
        if vpn_app == name and not quiet:
            add(10, "Altid-aktiv VPN (kan se netvaerkstrafik)")
        for op, (label, w) in APPOPS_SPECIAL.items():
            if name in special[op]:
                add(w // 2 if quiet else w, label)
        if name in battery_whitelist and (sideloaded or hidden):
            add(5, "Undtaget fra batterioptimering (koerer altid i baggrunden)")

        p = perms.get(name)
        if p:
            cats, pscore = {}, 0
            for perm in p["granted"]:
                if perm in DANGEROUS:
                    cat, w = DANGEROUS[perm]
                    cats[cat] = cats.get(cat, 0) + w
            pscore = min(30, sum(cats.values()))
            if quiet:
                pscore //= 2
            if pscore:
                add(pscore, "Tilladelser: " + ", ".join(sorted(cats)))
            if len(cats) >= 4 and not quiet:
                add(15, f"Overvaagningsprofil: {len(cats)} foelsomme kategorier samtidig")
            app["permission_categories"] = sorted(cats)
            app["first_install"] = p["first_install"]
            app["last_update"] = p["last_update"]
            app["version"] = p["version"]

        if args.certs == "all" or (args.certs == "suspicious" and (sideloaded or hidden or app["score"] >= 25)):
            cert_targets.append(app)
        data["apps"][name] = app

    if args.certs != "none" and cert_targets:
        step(f"Tjekker signeringscertifikater ({len(cert_targets)} apps)")
        for i, app in enumerate(cert_targets, 1):
            progress(i, len(cert_targets))
            sha = apk_cert_sha1(dev, app["path"])
            app["cert_sha1"] = sha
            if sha and sha in ioc["certificates"] and not app["ioc"]:
                app["ioc"] = ioc["certificates"][sha]
                app["score"] += 100
                app["reasons"].append((100, f"Signeringscertifikat matcher kendt stalkerware "
                                            f"({ioc['certificates'][sha]})"))
        progress_done()

    for name, app in data["apps"].items():
        if name in allow and not app["ioc"]:
            app["reasons"].append((0, "Paa din tilladelsesliste (~/.spyscan_allow)"))
            app["score"] = min(app["score"], 9)
        app["level"] = level_for(app["score"])

    if can_shell:
        flagged = [a for a in data["apps"].values() if a["score"] >= 25]
        if flagged:
            step("Henter seneste brug af kamera/mikrofon/lokation for markerede apps")
            for a in flagged:
                a["recent_sensors"] = recent_sensor_use(dev, a["package"])
    return data


def recent_sensor_use(dev, pkg):
    out = dev.sh(f"cmd appops get {pkg} 2>/dev/null")
    res = {}
    for line in out.splitlines():
        m = re.match(r"^\s*(CAMERA|RECORD_AUDIO|FINE_LOCATION|COARSE_LOCATION|READ_SMS|"
                     r"READ_CALL_LOG|READ_CONTACTS|PROJECT_MEDIA):\s*(\w+).*?time=\+?([^;\)]+?) ago", line)
        if m:
            res[m.group(1)] = m.group(3).strip()
    return res


def posture_checks(dev, data, dp, ioc, pkgs):
    P = data["posture"]
    def add(level, text, hint=""):
        P.append({"level": level, "text": text, "hint": hint})

    se = dev.sh("getenforce").strip()
    if se and se.lower() != "enforcing":
        add("HOEJ", f"SELinux er '{se}' (ikke Enforcing)", "Kan tyde paa root/kompromitteret system.")
    vb = dev.sh("getprop ro.boot.verifiedbootstate").strip()
    if vb and vb != "green":
        add("MEDIUM", f"Verified boot-status: {vb}", "Systemet er modificeret eller bootloader er ulaast.")
    if dev.sh("getprop ro.boot.flash.locked").strip() == "0":
        add("MEDIUM", "Bootloader er ulaast", "Giver mulighed for at installere aendret system.")
    if dev.sh("getprop ro.debuggable").strip() == "1":
        add("MEDIUM", "ro.debuggable=1 (debug-/eng-build)")
    su = dev.sh("for p in /system/bin/su /system/xbin/su /sbin/su /vendor/bin/su /data/local/su "
                "/data/local/bin/su /data/local/xbin/su /debug_ramdisk/su; do [ -e $p ] && echo $p; done").split()
    root_pkgs = [p for p in ("com.topjohnwu.magisk", "me.weishu.kernelsu", "io.github.huskydg.magisk",
                             "eu.chainfire.supersu", "com.koushikdutta.superuser") if p in pkgs]
    if su or root_pkgs:
        add("HOEJ", "Root-tegn fundet: " + ", ".join(su + root_pkgs),
            "Har du ikke selv rootet telefonen, er det et alvorligt faresignal.")

    patch = data["device"].get("patch")
    try:
        age = (dt.date.today() - dt.date.fromisoformat(patch)).days
        if age > 180:
            add("MEDIUM", f"Sikkerhedsopdatering er {age} dage gammel ({patch})",
                "Installer systemopdateringer.")
    except (TypeError, ValueError):
        pass

    if "Device Owner" in dp or re.search(r"Device owner|DeviceOwner", dp):
        m = re.search(r"admin=ComponentInfo\{([\w.]+)/", dp[dp.find("Device Owner"):] if "Device Owner" in dp else dp)
        owner = m.group(1) if m else "ukendt"
        add("HOEJ", f"Telefonen har en Device Owner (MDM): {owner}",
            "Normalt kun paa arbejdstelefoner. Giver fuld fjernkontrol.")
    if re.search(r"Profile Owner", dp):
        add("INFO", "Arbejdsprofil (Profile Owner) findes", "Ok hvis du har en arbejdsprofil.")

    proxy = get_setting(dev, "global", "http_proxy") or get_setting(dev, "global", "global_http_proxy_host")
    if proxy and proxy not in (":0",):
        lvl = "KRITISK" if proxy.split(":")[0].lower() in ioc["domains"] else "HOEJ"
        add(lvl, f"Global HTTP-proxy er sat: {proxy}", "Al trafik kan aflyttes. Fjern den hvis du ikke kender den.")
    pdns = get_setting(dev, "global", "private_dns_specifier")
    if pdns:
        lvl = "KRITISK" if pdns.lower() in ioc["domains"] else "INFO"
        add(lvl, f"Privat DNS: {pdns}")
    if get_setting(dev, "global", "adb_enabled") == "1":
        add("INFO", "USB/traadloes fejlfinding er slaaet til", "Slaa det fra igen efter scanningen.")
    if get_setting(dev, "secure", "install_non_market_apps") == "1":
        add("LAV", "Installation fra ukendte kilder er tilladt (globalt)")

    ca = dev.sh("ls /data/misc/user/0/cacerts-added 2>&1")
    if "denied" in ca.lower() or "No such" in ca:
        if "denied" in ca.lower():
            add("INFO", "Brugerinstallerede CA-certifikater kunne ikke laeses",
                "Tjek manuelt: Indstillinger > Sikkerhed > Krypteringsoplysninger > Brugeroplysninger.")
    elif ca.strip():
        n = len(ca.split())
        add("HOEJ", f"{n} brugerinstalleret(e) CA-certifikat(er)",
            "Kan bruges til at aflytte krypteret trafik (HTTPS).")

    users = re.findall(r"UserInfo\{(\d+):([^:]*):", dev.sh("pm list users"))
    if len(users) > 1:
        add("INFO", "Flere brugere/profiler: " + ", ".join(f"{u}:{n}" for u, n in users))
    accts = re.findall(r"Account \{name=([^,]+), type=([^}]+)\}", dev.sh("dumpsys account"))
    if accts:
        google = sorted({n for n, t in accts if t == "com.google"})
        if len(google) > 1:
            add("LAV", "Flere Google-konti paa telefonen: " + ", ".join(google),
                "Kontroller at du kender alle konti (en fremmed konto kan synkronisere dine data).")


# ------------------------------------------------------------------ hjaelpere
def load_allowlist():
    try:
        with open(ALLOW_PATH, encoding="utf-8") as f:
            return {l.strip() for l in f if l.strip() and not l.startswith("#")}
    except OSError:
        return set()


QUIET = False
def step(msg):
    if not QUIET:
        print(c(DIM, f"  > {msg}..."), file=sys.stderr)


def progress(i, n):
    if not QUIET and sys.stderr.isatty():
        print(f"\r    {i}/{n}", end="", file=sys.stderr, flush=True)


def progress_done():
    if not QUIET and sys.stderr.isatty():
        print(file=sys.stderr)


# ------------------------------------------------------------------ rapport
def render(data, ioc, show_all=False):
    out = []
    w = out.append
    d = data["device"]
    w(c(BOLD, "=" * 60))
    w(c(BOLD, f" SpyScan {VERSION}  -  rapport {dt.datetime.now():%Y-%m-%d %H:%M}"))
    w(c(BOLD, "=" * 60))
    w(f" Enhed:     {d.get('brand','')} {d.get('model','')}  (Android {d.get('android','?')}, SDK {d.get('sdk','?')})")
    w(f" Patch:     {d.get('patch') or '?'}")
    w(f" Tilstand:  {data['mode']}" + ("" if data["mode"] != "local" else c(YEL, "  (begraenset - brug adb for fuld scanning)")))
    w(f" Apps:      {data['counts']['total']} i alt, {data['counts']['third_party']} installeret af bruger")
    w(f" IOC-data:  {ioc['families']} stalkerware-familier, {len(ioc['packages'])} pakkenavne, "
      f"{len(ioc['certificates'])} certifikater" + ("" if ioc["families"] else c(YEL, "  (IKKE INDLAEST)")))
    w("")

    if data["posture"]:
        w(c(BOLD, "-- Enhedens sikkerhed " + "-" * 38))
        order = ["KRITISK", "HOEJ", "MEDIUM", "LAV", "INFO"]
        for p in sorted(data["posture"], key=lambda x: order.index(x["level"])):
            lv = p["level"]
            w(" " + c(LEVEL_COLOR[lv], "[%-7s]" % lv) + " " + p["text"])
            if p["hint"]:
                w(c(DIM, f"            {p['hint']}"))
        w("")

    apps = sorted(data["apps"].values(), key=lambda a: -a["score"])
    shown = [a for a in apps if show_all or a["score"] >= 10]
    w(c(BOLD, "-- Apps " + "-" * 52))
    if not shown and data["counts"]["total"]:
        w(c(GRN, " Ingen mistaenkelige apps fundet."))
    for a in shown:
        lvl = a["level"]
        w(" " + c(LEVEL_COLOR[lvl], "[%-7s]" % lvl) + " " + c(BOLD, a["package"]) + "  (score %d)" % a["score"])
        meta = []
        if a.get("version"): meta.append(f"v{a['version']}")
        if a.get("first_install"): meta.append(f"installeret {a['first_install']}")
        meta.append(f"via {a['installer'] or 'ukendt'}")
        w(c(DIM, "            " + ", ".join(meta)))
        for pts, why in sorted(a["reasons"], key=lambda r: -r[0]):
            w(f"            {'+' + str(pts) if pts else '  '} {why}")
        if a.get("recent_sensors"):
            w("            Seneste brug: " + ", ".join(f"{k} for {v} siden" for k, v in a["recent_sensors"].items()))
        if a.get("cert_sha1"):
            w(c(DIM, f"            Cert SHA1: {a['cert_sha1']}"))
    w("")

    crit = [a for a in apps if a["level"] in ("KRITISK", "HOEJ")]
    w(c(BOLD, "-- Konklusion " + "-" * 46))
    if not data["counts"]["total"]:
        w(c(RED, " SCANNING IKKE GENNEMFOERT: kunne ikke hente listen over apps."))
        w(c(RED, " Forbind via adb (se README) og proev igen."))
    elif any(a["ioc"] for a in apps):
        w(c(MAG, " KENDT STALKERWARE FUNDET. Laes 'Hvad goer jeg nu?' nedenfor foer du sletter noget."))
    elif crit:
        w(c(RED, f" {len(crit)} app(s) med hoej risiko. Undersoeg dem - kender du dem og har du selv installeret dem?"))
    else:
        w(c(GRN, " Ingen kendt stalkerware og ingen hoejrisiko-apps fundet."))
    if data["skipped"]:
        w(c(YEL, " Sprunget over: " + "; ".join(data["skipped"])))
    w("")
    if crit or any(a["ioc"] for a in apps):
        w(c(BOLD, "-- Hvad goer jeg nu? " + "-" * 39))
        w(" 1. Hvis en anden person kan have installeret appen: fjernelse kan advare dem.")
        w("    Laeg en sikkerhedsplan foerst (fx via stopstalkerware.org / krisecentre).")
        w(" 2. Gem rapporten (--save) som dokumentation foer du fjerner noget.")
        w(" 3. Fjern adgange: Indstillinger > Tilgaengelighed / Enhedsadministratorer /")
        w("    Notifikationsadgang - slaa appen fra der FOERST, derefter afinstaller.")
        w(" 4. Via adb:  adb shell pm uninstall --user 0 <pakkenavn>")
        w(" 5. Skift adgangskoder (Google-konto, e-mail, iCloud) fra en ANDEN enhed og")
        w("    tjek 'Enheder' og 'Tredjepartsadgang' paa din Google-konto. Aktiver 2FA.")
        w(" 6. Ved fortsat mistanke: nulstil telefonen til fabriksindstillinger (uden")
        w("    at gendanne apps fra backup).")
        w("")
    w(c(DIM, " Ingen scanner kan garantere at en telefon er ren. Avanceret spyware (fx"))
    w(c(DIM, " Pegasus-klassen) kraever retsteknisk analyse, fx Amnesty MVT."))
    return "\n".join(out)


def to_json(data, ioc):
    d = json.loads(json.dumps(data, default=list))
    d["generated"] = dt.datetime.now().isoformat(timespec="seconds")
    d["version"] = VERSION
    d["ioc_families"] = ioc["families"]
    return json.dumps(d, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ main
def main():
    global QUIET, USE_COLOR
    ap = argparse.ArgumentParser(description="SpyScan - find spyware/stalkerware paa Android (Termux).")
    ap.add_argument("--mode", choices=["adb", "root", "local"], help="tving tilstand (standard: auto)")
    ap.add_argument("--serial", help="adb-enhed (hvis flere er forbundet)")
    ap.add_argument("--update", action="store_true", help="opdater IOC-listen foer scanning")
    ap.add_argument("--offline", action="store_true", help="hent ikke IOC-listen")
    ap.add_argument("--certs", choices=["none", "suspicious", "all"], default="suspicious",
                    help="tjek APK-signeringscertifikater (standard: suspicious)")
    ap.add_argument("--all", action="store_true", help="vis ogsaa apps med lav score")
    ap.add_argument("--json", metavar="FIL", help="gem resultat som JSON")
    ap.add_argument("--save", metavar="FIL", help="gem tekstrapport")
    ap.add_argument("--quiet", action="store_true", help="ingen fremdriftsbeskeder")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"SpyScan {VERSION}")
    args = ap.parse_args()
    QUIET = args.quiet
    if args.no_color:
        USE_COLOR = False

    ioc = load_ioc(force_update=args.update, offline=args.offline)
    if not ioc["families"]:
        print(c(YEL, "Advarsel: ingen IOC-liste. Koer med --update naar du har internet."), file=sys.stderr)
    dev = pick_device(args)
    step(f"Tilstand: {dev.mode}" + (f" ({dev.serial})" if dev.serial else ""))
    data = collect(dev, ioc, args)
    report = render(data, ioc, show_all=args.all)
    print(report)
    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            f.write(re.sub(r"\033\[[\d;]*m", "", report) + "\n")
        print(c(GRN, f"Rapport gemt: {args.save}"))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            f.write(to_json(data, ioc))
        print(c(GRN, f"JSON gemt: {args.json}"))
    if not data["counts"]["total"]:
        sys.exit(3)
    worst = max([a["score"] for a in data["apps"].values()] or [0])
    sys.exit(2 if worst >= 100 else 1 if worst >= 50 else 0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)

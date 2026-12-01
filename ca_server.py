#!/usr/bin/env python3
"""CA manager – a web-based certificate authority that does all its work with openssl.

Run:       python3 ca_server.py      ->  http://127.0.0.1:8080
Requires:  python3 (3.8 or newer) and openssl (1.1.1 or newer). Nothing else needs to be installed.
Adjust the settings below before starting."""

# ════════════════════════════════════ SETTINGS ════════════════════════════════════

# Storage – certificates, keys, CRLs and the log. A relative path starts from the folder you run from.
CA_DIR = "ca-data"

# Web server
LISTEN_HOST = "127.0.0.1"      # "0.0.0.0" to reach the manager from other computers (requires ADMIN_PASSWORD)
LISTEN_PORT = 8080

# Sign-in to the manager. Empty password = no sign-in (only allowed on 127.0.0.1).
ADMIN_USER     = "admin"
ADMIN_PASSWORD = ""
SESSION_HOURS  = 8

# Language of the web interface: "en" (English) or "sv" (Swedish).
# Each user can switch with the EN/SV button; the choice is remembered in their browser.
LANGUAGE = "en"

# Default values in the forms
DEFAULT_ORG      = ""          # prefilled for new root CAs (subordinate certificates inherit from their CA)
DEFAULT_COUNTRY  = "SE"        # two letters
DEFAULT_ROOT_ALG = "P-384"     # root CA: P-256, P-384 or P-521
DEFAULT_ALG      = "P-256"     # others: P-256, P-384, RSA-2048 or RSA-3072
DEFAULT_DAYS     = {"root": 3650, "sub": 1825, "server": 397, "client": 365}
DEFAULT_CRL_DAYS = 90

# Audit log (append-only). A relative path is placed in CA_DIR.
AUDIT_LOG = "audit.log"

# Public certificates via ACME (Let's Encrypt and other free CAs)
ACME_EMAIL            = ""             # contact address for the ACME account (recommended, used for important notices)
ACME_DEFAULT_PROVIDER = "letsencrypt"  # letsencrypt, letsencrypt-staging, zerossl, google or custom
ACME_CUSTOM_DIRECTORY = ""             # directory URL for "custom", e.g. a step-ca or Pebble server
ACME_EAB = {                           # External Account Binding – required by ZeroSSL and Google Trust Services
    "zerossl": {"kid": "", "hmac_key": ""},   # ZeroSSL dashboard → Developer → EAB Credentials
    "google":  {"kid": "", "hmac_key": ""},   # gcloud publicca external-account-keys create
}
ACME_AUTO_RENEW  = True                # renew when the CA suggests it (ARI), otherwise when a third of the lifetime remains
ACME_CHECK_HOURS = 6                   # how often the background renewal check runs
ACME_WEBROOT     = ""                  # default folder for HTTP-01 via webroot, e.g. "/var/www/html"
ACME_HTTP_HOST   = "0.0.0.0"           # built-in HTTP-01 responder; it only listens while a challenge is pending
ACME_HTTP_PORT   = 80                  # must be reachable from the internet on every domain (needs root or CAP_NET_BIND_SERVICE)
ACME_HTTP_STOP_SERVICES = []           # services from SERVICES to pause while the built-in responder needs the port, e.g. ["nginx"].
                                       # Default for new certificates; can be changed per certificate. Also used at automatic renewal.
CLOUDFLARE_API_TOKEN = ""              # API token with Zone → DNS → Edit, for DNS-01 via Cloudflare
ACME_DNS_RESOLVERS   = ["1.1.1.1", "8.8.8.8"]   # used to check that TXT records are visible before validation
ACME_DNS_TIMEOUT     = 300             # max seconds to wait for Cloudflare TXT records to become visible
PUBLIC_CERT_MODE     = 0o644           # default permissions for cert.pem and chain.pem of public certificates
PUBLIC_KEY_MODE      = 0o640           # default permissions for key.pem and bundle.p12 of public certificates
PUBLIC_KEY_GROUP     = ""              # default group for public certificate keys, e.g. "ssl-cert" so FreeRADIUS (user freerad)
                                       # can read them through a symbolic link. Owner and group can also be set per certificate.
SUDO_TIMEOUT         = 120             # max seconds for a privileged command (chown, chmod, config test, service restart)

# Services that can be reloaded/restarted from the panel. "test" runs before the action; the action is skipped if it fails.
# Unit names differ between distributions, e.g. "httpd" and "radiusd" on Red Hat-based systems.
SERVICES = {
    "nginx":      {"name": "nginx",      "unit": "nginx",      "actions": ["reload", "restart"], "test": ["nginx", "-t"]},
    "apache":     {"name": "Apache",     "unit": "apache2",    "actions": ["reload", "restart"], "test": ["apache2ctl", "configtest"]},
    "freeradius": {"name": "FreeRADIUS", "unit": "freeradius", "actions": ["restart"],           "test": ["freeradius", "-XC"]},
}
LOOPIA_API_USER        = ""            # LoopiaAPI user, e.g. "name@loopiaapi", for DNS-01 via Loopia
LOOPIA_API_PASSWORD    = ""            # Loopia Customer Zone → Account settings → LoopiaAPI
LOOPIA_CUSTOMER_NUMBER = ""            # only for resellers working on a customer's account
LOOPIA_NAMESERVERS     = ["ns1.loopia.se", "ns2.loopia.se"]   # asked directly, so a cached "not found" can't delay validation
LOOPIA_DNS_TIMEOUT     = 1800          # Loopia publishes zone changes with a delay; max seconds to wait

# Distribution of certificates to other servers over SSH/SCP (needs the OpenSSH client, package openssh-client)
SSH_BIN              = "ssh"
SCP_BIN              = "scp"
SSH_CONNECT_TIMEOUT  = 15              # seconds to wait for a target server to answer
DIST_TIMEOUT         = 120             # max seconds per file copy or remote command

# ══════════════════════════════════ END OF SETTINGS ══════════════════════════════════

import base64, hashlib, hmac, http.cookies, http.server, ipaddress, json, os, re, secrets, shlex, shutil, socket, struct, subprocess, sys, tempfile, threading, time, urllib.error, urllib.parse, urllib.request, xmlrpc.client
from datetime import datetime, timedelta, timezone

# The environment variables CA_DIR and PORT override the settings above (handy with systemd or Docker).
CA_DIR = os.environ.get("CA_DIR", CA_DIR)
LISTEN_PORT = int(os.environ.get("PORT", LISTEN_PORT))
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")

def _check_settings():
    errs = []
    if LANGUAGE not in ("en", "sv"): errs.append('LANGUAGE must be "en" or "sv"')
    if DEFAULT_ROOT_ALG not in ("P-256", "P-384", "P-521"): errs.append("DEFAULT_ROOT_ALG must be P-256, P-384 or P-521")
    if DEFAULT_ALG not in ("P-256", "P-384", "RSA-2048", "RSA-3072"): errs.append("DEFAULT_ALG must be P-256, P-384, RSA-2048 or RSA-3072")
    for k in ("root", "sub", "server", "client"):
        v = DEFAULT_DAYS.get(k) if isinstance(DEFAULT_DAYS, dict) else None
        if not isinstance(v, int) or not 1 <= v <= 7300: errs.append(f"DEFAULT_DAYS[{k!r}] must be a whole number 1–7300")
    if not isinstance(DEFAULT_CRL_DAYS, int) or not 1 <= DEFAULT_CRL_DAYS <= 3650: errs.append("DEFAULT_CRL_DAYS must be a whole number 1–3650")
    if DEFAULT_COUNTRY and not re.fullmatch(r"[A-Za-z]{2}", DEFAULT_COUNTRY): errs.append("DEFAULT_COUNTRY must be two letters or empty")
    if not isinstance(SESSION_HOURS, (int, float)) or SESSION_HOURS <= 0: errs.append("SESSION_HOURS must be greater than 0")
    if not ADMIN_USER: errs.append("ADMIN_USER must not be empty")
    if ACME_DEFAULT_PROVIDER not in ("letsencrypt", "letsencrypt-staging", "zerossl", "google", "custom"):
        errs.append("ACME_DEFAULT_PROVIDER must be letsencrypt, letsencrypt-staging, zerossl, google or custom")
    if ACME_EMAIL and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", ACME_EMAIL): errs.append("ACME_EMAIL is not a valid email address")
    if not isinstance(ACME_HTTP_PORT, int) or not 1 <= ACME_HTTP_PORT <= 65535: errs.append("ACME_HTTP_PORT must be 1–65535")
    if not isinstance(ACME_CHECK_HOURS, (int, float)) or ACME_CHECK_HOURS <= 0: errs.append("ACME_CHECK_HOURS must be greater than 0")
    if not isinstance(ACME_DNS_RESOLVERS, (list, tuple)) or not ACME_DNS_RESOLVERS: errs.append("ACME_DNS_RESOLVERS must be a non-empty list")
    if not isinstance(ACME_EAB, dict): errs.append("ACME_EAB must be a dict")
    for k, v in (("PUBLIC_CERT_MODE", PUBLIC_CERT_MODE), ("PUBLIC_KEY_MODE", PUBLIC_KEY_MODE)):
        if not isinstance(v, int) or not 0 <= v <= 0o777: errs.append(f"{k} must be an octal number such as 0o644")
        elif v & 0o002: errs.append(f"{k} must not be writable by everyone")
    if not isinstance(ACME_HTTP_STOP_SERVICES, (list, tuple)) or any(x not in (SERVICES if isinstance(SERVICES, dict) else {}) for x in ACME_HTTP_STOP_SERVICES):
        errs.append("ACME_HTTP_STOP_SERVICES must be a list of ids from SERVICES, e.g. [\"nginx\"]")
    if not isinstance(SERVICES, dict): errs.append("SERVICES must be a dict")
    else:
        for k, v in SERVICES.items():
            if not re.fullmatch(r"[a-z0-9-]+", str(k)) or not isinstance(v, dict) or not re.fullmatch(r"[A-Za-z0-9@._-]+", str(v.get("unit", ""))):
                errs.append(f"SERVICES[{k!r}]: needs a lowercase id and a valid \"unit\"")
            elif not set(v.get("actions") or ["restart"]) <= {"reload", "restart"}:
                errs.append(f"SERVICES[{k!r}]: actions can only be \"reload\" and \"restart\"")
    if PUBLIC_KEY_GROUP:
        try:
            import grp; grp.getgrnam(PUBLIC_KEY_GROUP)
        except ImportError: errs.append("PUBLIC_KEY_GROUP is only supported on Linux/Unix")
        except KeyError: errs.append(f"PUBLIC_KEY_GROUP: the group {PUBLIC_KEY_GROUP!r} does not exist")
    if bool(LOOPIA_API_USER) != bool(LOOPIA_API_PASSWORD): errs.append("LOOPIA_API_USER and LOOPIA_API_PASSWORD must both be set (or both empty)")
    if not isinstance(LOOPIA_NAMESERVERS, (list, tuple)) or not LOOPIA_NAMESERVERS: errs.append("LOOPIA_NAMESERVERS must be a non-empty list")
    for k, v in (("ACME_DNS_TIMEOUT", ACME_DNS_TIMEOUT), ("LOOPIA_DNS_TIMEOUT", LOOPIA_DNS_TIMEOUT), ("DIST_TIMEOUT", DIST_TIMEOUT)):
        if not isinstance(v, (int, float)) or v < 30: errs.append(f"{k} must be at least 30 seconds")
    if errs: sys.exit("Errors in the settings at the top of the file:\n  - " + "\n  - ".join(errs))
_check_settings()

BASE = os.path.abspath(CA_DIR)
os.makedirs(BASE, exist_ok=True)

# ────────────────────────────── Constants and validation ────────────────────────────────────
FILES = {"cert.pem": "application/x-pem-file", "key.pem": "application/x-pem-file",
         "chain.pem": "application/x-pem-file", "bundle.p12": "application/x-pkcs12", "crl.pem": "application/pkix-crl", "req.csr": "application/pkcs10"}
NAME = re.compile(r"^[\w .@åäöÅÄÖ-]{1,64}$")
HOST = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.I)
ALGS = {"P-256": ["EC", "ec_paramgen_curve:P-256"], "P-384": ["EC", "ec_paramgen_curve:P-384"],
        "P-521": ["EC", "ec_paramgen_curve:P-521"], "RSA-2048": ["RSA", "rsa_keygen_bits:2048"],
        "RSA-3072": ["RSA", "rsa_keygen_bits:3072"]}


# ────────────────────────────── openssl helpers ─────────────────────────────────────────────
def ossl(*a, env=None):
    r = subprocess.run(["openssl", *a], capture_output=True, text=True, env=env)
    if r.returncode:
        raise ValueError("openssl: " + (r.stderr.strip().splitlines() or ["okänt fel"])[-1])
    return r.stdout

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
def subj_email(crt):
    s = ossl("x509", "-in", crt, "-noout", "-subject", "-nameopt", "RFC2253")
    m = re.search(r"emailAddress=([^,\s]+)", s); return m[1] if m else ""
def subj_fields(crt):
    s = ossl("x509", "-in", crt, "-noout", "-subject", "-nameopt", "RFC2253").strip().split("=", 1)[1]
    g = lambda k: (re.search(r"(?:^|,)" + k + r"=((?:\\,|[^,])*)", s) or [None, ""])[1].replace("\\,", ",")
    return g("O"), g("C")
def san_entry(s):
    s = s.strip()
    try:
        return "IP:" + str(ipaddress.ip_address(s))
    except ValueError:
        pass
    if re.fullmatch(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", s):
        return "email:" + s
    if len(s) <= 253 and HOST.match(s):
        return "DNS:" + s
    raise ValueError("Ogiltigt alternativt namn: " + s)


# ────────────────────────────── Certificate store (one folder per certificate) ──────────────
def meta(cid):
    with open(os.path.join(BASE, cid, "meta.json"), encoding="utf-8") as f:
        return json.load(f)

def items():
    out = []
    for cid in sorted(os.listdir(BASE)):
        try:
            m = meta(cid)
        except (OSError, ValueError):
            continue
        m["files"] = [f for f in FILES if os.path.exists(os.path.join(BASE, cid, f))]
        out.append(m)
    return out


# ────────────────────────────── Issuing certificates ────────────────────────────────────────
def issue(d):
    kind, cn = d.get("kind"), (d.get("cn") or "").strip()
    if kind not in ("root", "sub", "server", "client"): raise ValueError("Okänd typ")
    org, cc = (d.get("org") or "").strip(), (d.get("cc") or "").strip().upper()
    wild = kind == "server" and cn.startswith("*.")
    for v in (cn[2:] if wild else cn, org):
        if v and not NAME.match(v): raise ValueError("Namn får bara innehålla bokstäver, siffror, mellanslag och . _ @ -")
    if not cn: raise ValueError("Ange ett namn (CN)")
    if cc and not re.fullmatch(r"[A-Z]{2}", cc): raise ValueError("Landskod ska vara två bokstäver")
    alg = d.get("alg") or (DEFAULT_ROOT_ALG if kind == "root" else DEFAULT_ALG)
    if alg not in ALGS: raise ValueError("Okänd nyckeltyp")
    days = max(1, min(int(d.get("days") or DEFAULT_DAYS[kind]), 7300))
    ca = kind in ("root", "sub")
    sans = [] if ca else [san_entry(s) for s in d.get("sans", [])]
    if kind == "server" and HOST.match(cn) and "DNS:" + cn not in sans: sans.insert(0, "DNS:" + cn)
    if kind == "server" and not sans: raise ValueError("Ange minst ett alternativt namn (SAN)")
    if kind == "server" and d.get("wildcard") and not wild: sans.append(san_entry("*." + cn))
    sans = list(dict.fromkeys(sans))
    email, inh = (d.get("email") or "").strip(), False
    if ca and email and not EMAIL.fullmatch(email): raise ValueError("Ogiltig e-postadress")
    issuer = None
    if kind != "root":
        issuer = meta(d.get("issuer") or "?") if re.fullmatch(r"[a-z0-9-]+", d.get("issuer") or "") else None
        if not issuer or issuer["kind"] not in ("root", "sub"): raise ValueError("Välj en CA som utfärdare")
        if issuer.get("revoked") or issuer.get("deleted"): raise ValueError("Utfärdaren är återkallad eller raderad")
        if kind == "sub" and "pathlen:0" in ossl("x509", "-in", os.path.join(BASE, issuer["id"], "cert.pem"), "-noout", "-ext", "basicConstraints"):
            raise ValueError("Utfärdaren tillåter inga underordnade CA (pathlen 0). Välj en rot-CA som utfärdare")
        left = (datetime.fromisoformat(issuer["notAfter"]) - datetime.now(timezone.utc)).days
        if left < 1: raise ValueError("Utfärdaren har gått ut")
        days = min(days, left)
        if d.get("inheritEmail"):
            if not issuer.get("email"): raise ValueError("Utfärdaren har ingen e-postadress att ärva")
            inh = True
            if ca: email = issuer["email"]
            else: sans = list(dict.fromkeys(sans + ["email:" + issuer["email"]]))
    base = re.sub(r"[^a-z0-9]+", "-", cn.lower()).strip("-") or "cert"
    if wild: base = "wildcard-" + base
    cid, n = base, 1
    while os.path.exists(os.path.join(BASE, cid)):
        n += 1; cid = f"{base}-{n}"
    dr = os.path.join(BASE, cid); os.makedirs(dr)
    key, crt, csr = (os.path.join(dr, x) for x in ("key.pem", "cert.pem", "req.csr"))
    try:
        ossl("genpkey", "-algorithm", ALGS[alg][0], "-pkeyopt", ALGS[alg][1], "-out", key)
        os.chmod(key, 0o600)
        subj = "".join(f"/{k}={v}" for k, v in (("C", cc), ("O", org), ("CN", cn), ("emailAddress", email if ca else "")) if v)
        sha = "sha384" if alg in ("P-384", "P-521") else "sha256"
        if ca:
            bc = "critical,CA:TRUE" + (",pathlen:0" if kind == "sub" else "")
            ext = ["basicConstraints=" + bc, "keyUsage=critical,keyCertSign,cRLSign", "subjectKeyIdentifier=hash"]
        else:
            ku = "critical,digitalSignature" + (",keyEncipherment" if alg.startswith("RSA") else "")
            ext = ["basicConstraints=critical,CA:FALSE", "keyUsage=" + ku,
                   eku(kind, d.get("ipsec")),
                   "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"]
            if sans: ext.append("subjectAltName=" + ",".join(sans))
        if kind == "root":
            args = ["req", "-x509", "-new", "-batch", "-key", key, "-subj", subj, "-days", str(days), "-" + sha, "-out", crt]
            for e in ext: args += ["-addext", e]
            ossl(*args)
        else:
            idr = os.path.join(BASE, issuer["id"]); cnf = os.path.join(dr, "ext.cnf")
            ossl("req", "-new", "-batch", "-key", key, "-subj", subj, "-out", csr)
            with open(cnf, "w") as f: f.write("\n".join(ext) + "\n")
            ossl("x509", "-req", "-in", csr, "-CA", os.path.join(idr, "cert.pem"), "-CAkey", os.path.join(idr, "key.pem"),
                 "-set_serial", "0x" + secrets.token_hex(15), "-days", str(days), "-" + sha, "-extfile", cnf, "-out", crt)
            os.remove(cnf)
            add_index(idr, crt, subj)
        if os.path.exists(csr): os.remove(csr)
        with open(crt) as f: chain = f.read()
        if issuer:
            with open(os.path.join(BASE, issuer["id"], "chain.pem")) as f: chain += f.read()
        with open(os.path.join(dr, "chain.pem"), "w") as f: f.write(chain)
        pw = d.get("p12pw") or ""
        if pw: mk_p12(dr, None, pw, d.get("p12legacy"))
        end = ossl("x509", "-in", crt, "-noout", "-enddate").strip().split("=", 1)[1]
        m = {"id": cid, "kind": kind, "cn": cn, "org": org, "cc": cc, "issuer": issuer["id"] if issuer else None, "alg": alg,
             "sans": [s.split(":", 1)[1] for s in sans], "ipsec": bool(d.get("ipsec")) and not ca,
             "email": email if ca else next((x[6:] for x in sans if x.startswith("email:")), ""), "emailInherited": inh,
             "serial": ossl("x509", "-in", crt, "-noout", "-serial").strip().split("=", 1)[1],
             "fp": ossl("x509", "-in", crt, "-noout", "-fingerprint", "-sha256").strip().split("=", 1)[1],
             "created": datetime.now(timezone.utc).isoformat(),
             "notAfter": datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).isoformat()}
        with open(os.path.join(dr, "meta.json"), "w", encoding="utf-8") as f: json.dump(m, f, ensure_ascii=False)
        return cid
    except Exception:
        shutil.rmtree(dr, ignore_errors=True); raise


# ────────────────────────────── Revocation, CRL, PKCS#12 and deletion ───────────────────────
REASONS = ["unspecified", "keyCompromise", "superseded", "cessationOfOperation", "affiliationChanged"]
def now(): return datetime.now(timezone.utc).isoformat()
def save_meta(m):
    with open(os.path.join(BASE, m["id"], "meta.json"), "w", encoding="utf-8") as f: json.dump(m, f, ensure_ascii=False)
def ser_of(crt):
    s = ossl("x509", "-in", crt, "-noout", "-serial").strip().split("=", 1)[1]
    return "0" + s if len(s) % 2 else s
def ca_prep(idr):
    cnf = os.path.join(idr, "ca.cnf")
    if not os.path.exists(cnf):
        for n, t in (("index.txt", ""), ("index.txt.attr", "unique_subject = no\n"), ("crlnumber", "01\n")):
            if not os.path.exists(os.path.join(idr, n)):
                with open(os.path.join(idr, n), "w") as f: f.write(t)
        with open(cnf, "w") as f:
            f.write(f"[ca]\ndefault_ca=c\n[c]\ndatabase={idr}/index.txt\ncrlnumber={idr}/crlnumber\ndefault_md=sha256\ndefault_crl_days=30\ncertificate={idr}/cert.pem\nprivate_key={idr}/key.pem\n")
    return cnf
def add_index(idr, crt, subj):
    ca_prep(idr)
    end = ossl("x509", "-in", crt, "-noout", "-enddate").strip().split("=", 1)[1]
    exp = datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").strftime("%y%m%d%H%M%SZ")
    with open(os.path.join(idr, "index.txt"), "a") as f: f.write(f"V\t{exp}\t\t{ser_of(crt)}\tunknown\t{subj}\n")
def gencrl(cid, days):
    days = max(1, min(int(days or DEFAULT_CRL_DAYS), 3650)); idr = os.path.join(BASE, cid); cnf = ca_prep(idr)
    ossl("ca", "-batch", "-config", cnf, "-gencrl", "-crldays", str(days), "-out", os.path.join(idr, "crl.pem"))
    m = meta(cid); m["crlUntil"] = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(); save_meta(m)
def descendants(cid):
    its, out, todo = items(), [], [cid]
    while todo:
        c = todo.pop()
        for i in its:
            if i["issuer"] == c and not i.get("deleted"): out.append(i["id"]); todo.append(i["id"])
    return out
def act(a, cid, d):
    m = meta(cid)
    if a == "purge":
        if not m.get("deleted"): raise ValueError("Bara raderade poster kan rensas från listan")
        audit("purge", m); shutil.rmtree(os.path.join(BASE, cid)); chans_drop_cert(f"priv:{cid}"); return
    if m.get("deleted"): raise ValueError("Certifikatet är redan raderat")
    if a == "crl":
        if m["kind"] not in ("root", "sub"): raise ValueError("Bara en CA har en CRL")
        gencrl(cid, d.get("crldays")); audit("crl", m, days=max(1, min(int(d.get("crldays") or DEFAULT_CRL_DAYS), 3650))); return
    if a == "delcrl":
        if m["kind"] not in ("root", "sub"): raise ValueError("Bara en CA har en CRL")
        pth = os.path.join(BASE, cid, "crl.pem")
        if not os.path.exists(pth): raise ValueError("CA:n har ingen CRL")
        os.remove(pth); m.pop("crlUntil", None); save_meta(m); audit("delcrl", m); return
    if a in ("p12", "delp12"):
        dr = os.path.join(BASE, cid); p12 = os.path.join(dr, "bundle.p12")
        if m["kind"] == "csr": raise ValueError("En CSR måste signeras innan PKCS#12 kan skapas")
        if a == "delp12":
            if not os.path.exists(p12): raise ValueError("Det finns ingen PKCS#12-fil")
            os.remove(p12); audit("delp12", m); return
        if m.get("revoked"): raise ValueError("Certifikatet är återkallat")
        if not os.path.exists(os.path.join(dr, "key.pem")): raise ValueError("Privat nyckel saknas, PKCS#12 kan inte skapas")
        existed = os.path.exists(p12)
        mk_p12(dr, None, d.get("p12pw") or "", d.get("p12legacy"))
        audit("p12", m, format="legacy" if d.get("p12legacy") else "modern", replaced=existed); return
    if a == "revoke":
        if m.get("revoked"): raise ValueError("Certifikatet är redan återkallat")
        rs = d.get("reason", "unspecified")
        if rs not in REASONS: raise ValueError("Okänd orsak")
        if m["issuer"]:
            if meta(m["issuer"]).get("deleted"): raise ValueError("Utfärdaren är raderad")
            idr, crt = os.path.join(BASE, m["issuer"]), os.path.join(BASE, cid, "cert.pem")
            cnf = ca_prep(idr)
            with open(os.path.join(idr, "index.txt")) as f: known = ("\t" + ser_of(crt) + "\t") in f.read()
            if not known: add_index(idr, crt, "/CN=" + m["cn"])
            ossl("ca", "-batch", "-config", cnf, "-revoke", crt, "-crl_reason", rs)
            gencrl(m["issuer"], d.get("crldays"))
        m.update(revoked=True, revokedAt=now(), reason=rs); save_meta(m); audit("revoke", m, reason=rs, issuer=m["issuer"]); return
    if m["kind"] == "csr":
        audit("csr_delete", m); shutil.rmtree(os.path.join(BASE, cid)); return
    kids = descendants(cid)
    if kids and not d.get("cascade"): raise ValueError(f"Certifikatet har {len(kids)} underordnade certifikat. Bekräfta för att radera även dessa.")
    for k in [cid] + kids:
        dr = os.path.join(BASE, k)
        for f in os.listdir(dr):
            if f != "meta.json":
                pth = os.path.join(dr, f); (shutil.rmtree if os.path.isdir(pth) else os.remove)(pth)
        mk = meta(k); mk.update(deleted=True, deletedAt=now()); save_meta(mk); audit("delete", mk, cascade=(k != cid))


# ────────────────────────────── Importing existing certificates ─────────────────────────────
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
def certs_in(t): return [c.strip() + "\n" for c in PEM_RE.findall(t or "")]
def import_ca(d):
    env = {**os.environ, "IMPPW": (d.get("p12pw") if d.get("format") == "p12" else d.get("keypw")) or ""}
    with tempfile.TemporaryDirectory() as tmp:
        P = lambda n: os.path.join(tmp, n)
        def w(n, data, mode="w"):
            with open(P(n), mode) as f: f.write(data)
        if d.get("format") == "p12":
            if not d.get("p12"): raise ValueError("Välj en PKCS#12-fil")
            w("in.p12", base64.b64decode(d["p12"]), "wb")
            base = ["pkcs12", "-in", P("in.p12"), "-passin", "env:IMPPW"]
            try:
                keytxt, ctxt = ossl(*base, "-nocerts", "-nodes", env=env), ossl(*base, "-nokeys", env=env)
            except ValueError:
                try: keytxt, ctxt = ossl(*base, "-nocerts", "-nodes", "-legacy", env=env), ossl(*base, "-nokeys", "-legacy", env=env)
                except ValueError: raise ValueError("Kunde inte läsa PKCS#12-filen. Kontrollera lösenordet.")
            w("key.in", keytxt); certs = certs_in(ctxt); pa = []
        else:
            w("key.in", d.get("key") or ""); certs = certs_in(d.get("cert")) + certs_in(d.get("chain")); pa = ["-passin", "env:IMPPW"]
        try: ossl("pkey", "-in", P("key.in"), *pa, "-out", P("key.pem"), env=env)
        except ValueError: raise ValueError("Kunde inte läsa den privata nyckeln. Kontrollera lösenordet och formatet.")
        if not certs: raise ValueError("Inget certifikat hittades i filerna")
        pub, ca = ossl("pkey", "-in", P("key.pem"), "-pubout"), None
        for n, c in enumerate(certs):
            w("c.pem", c)
            if ossl("x509", "-in", P("c.pem"), "-pubkey", "-noout") == pub: ca = c; break
        if not ca: raise ValueError("Den privata nyckeln hör inte till något av certifikaten")
        w("ca.pem", ca); crt = P("ca.pem")
        others = []
        for c in certs:
            if c != ca and c not in others: others.append(c)
        text = ossl("x509", "-in", crt, "-noout", "-text")
        is_ca = "CA:TRUE" in text
        ckind = None if is_ca else (d.get("ctype") if d.get("ctype") in ("server", "client") else ("client" if "TLS Web Client Authentication" in text and ("TLS Web Server Authentication" not in text or not parse_sans(text)) else "server"))
        alg = parse_alg(text)
        if not alg and is_ca: raise ValueError("Bara RSA och EC (P-256, P-384, P-521) stöds för CA")
        alg = alg or "annan"
        sub = ossl("x509", "-in", crt, "-noout", "-subject", "-nameopt", "RFC2253").strip().split("=", 1)[1]
        iss = ossl("x509", "-in", crt, "-noout", "-issuer", "-nameopt", "RFC2253").strip().split("=", 1)[1]
        fp = ossl("x509", "-in", crt, "-noout", "-fingerprint", "-sha256").strip().split("=", 1)[1]
        if any(i.get("fp") == fp for i in items()): raise ValueError("Det här certifikatet är redan importerat")
        cm = re.search(r"(?:^|,)CN=([^,]+)", sub); cn = (cm[1] if cm else sub)[:64]
        base = re.sub(r"[^a-z0-9]+", "-", cn.lower()).strip("-") or "ca"
        cid, n = base, 1
        while os.path.exists(os.path.join(BASE, cid)):
            n += 1; cid = f"{base}-{n}"
        dr = os.path.join(BASE, cid); os.makedirs(dr)
        try:
            shutil.copy(P("key.pem"), os.path.join(dr, "key.pem")); os.chmod(os.path.join(dr, "key.pem"), 0o600)
            shutil.copy(crt, os.path.join(dr, "cert.pem"))
            with open(os.path.join(dr, "chain.pem"), "w") as f: f.write(ca + "".join(others))
            end = ossl("x509", "-in", crt, "-noout", "-enddate").strip().split("=", 1)[1]
            m = {"id": cid, "kind": ("root" if sub == iss else "sub") if is_ca else ckind, "cn": cn, "org": "", "issuer": None, "alg": alg, "sans": [] if is_ca else parse_sans(text), "ipsec": (not is_ca) and is_ipsec(text), "email": subj_email(crt) if is_ca else next(iter([x for x in parse_sans(text) if "@" in x]), ""),
                 "serial": ossl("x509", "-in", crt, "-noout", "-serial").strip().split("=", 1)[1], "fp": fp, "imported": True,
                 "created": now(), "notAfter": datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).isoformat()}
            m["org"], m["cc"] = subj_fields(crt); save_meta(m)
            try: n = link_all()
            except Exception: n = 0
            return cid, n
        except Exception:
            shutil.rmtree(dr, ignore_errors=True); raise


# ────────────────────────────── CSR: create, import and sign ────────────────────────────────
def parse_sans(text):
    m = re.search(r"Subject Alternative Name:[^\n]*\n\s*([^\n]+)", text); out = []
    for part in (m[1].split(",") if m else []):
        part = part.strip()
        for pre in ("DNS:", "IP Address:", "email:"):
            if part.startswith(pre): out.append(part[len(pre):].strip())
    return out
def parse_alg(text):
    e, r = re.search(r"ASN1 OID: (\S+)", text), re.search(r"Public-Key: \((\d+) bit\)", text)
    if "id-ecPublicKey" in text and e: return {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(e[1])
    if "rsaEncryption" in text and r: return "RSA-" + r[1]
def new_dir(cn, fallback):
    base = re.sub(r"[^a-z0-9]+", "-", cn.lower()).strip("-") or fallback
    cid, n = base, 1
    while os.path.exists(os.path.join(BASE, cid)):
        n += 1; cid = f"{base}-{n}"
    os.makedirs(os.path.join(BASE, cid)); return cid, os.path.join(BASE, cid)
def mk_p12(dr, issuer_id, pw, legacy):
    if not pw: raise ValueError("Ange ett lösenord för PKCS#12")
    with open(os.path.join(dr, "cert.pem")) as f: own = certs_in(f.read())
    rest = []
    if os.path.exists(os.path.join(dr, "chain.pem")):
        with open(os.path.join(dr, "chain.pem")) as f: rest = [c for c in certs_in(f.read()) if c not in own]
    with tempfile.TemporaryDirectory() as tmp:
        args = ["pkcs12", "-export", "-inkey", os.path.join(dr, "key.pem"), "-in", os.path.join(dr, "cert.pem"), "-out", os.path.join(tmp, "b.p12"), "-passout", "env:P12PASS"]
        if rest:
            with open(os.path.join(tmp, "c.pem"), "w") as f: f.write("".join(rest))
            args += ["-certfile", os.path.join(tmp, "c.pem")]
        if legacy: args += ["-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES", "-macalg", "sha1"]
        ossl(*args, env={**os.environ, "P12PASS": pw})
        shutil.move(os.path.join(tmp, "b.p12"), os.path.join(dr, "bundle.p12")); os.chmod(os.path.join(dr, "bundle.p12"), 0o600)
def csr_new(d):
    ct = d.get("ctype")
    if ct not in ("server", "client"): raise ValueError("Välj server eller klient")
    cn, org, cc = (d.get("cn") or "").strip(), (d.get("org") or "").strip(), (d.get("cc") or "").strip().upper()
    wild = ct == "server" and cn.startswith("*.")
    for v in (cn[2:] if wild else cn, org):
        if v and not NAME.match(v): raise ValueError("Namn får bara innehålla bokstäver, siffror, mellanslag och . _ @ -")
    if not cn: raise ValueError("Ange ett namn (CN)")
    if cc and not re.fullmatch(r"[A-Z]{2}", cc): raise ValueError("Landskod ska vara två bokstäver")
    alg = d.get("alg") or DEFAULT_ALG
    if alg not in ALGS: raise ValueError("Okänd nyckeltyp")
    sans = [san_entry(x) for x in d.get("sans", [])]
    if ct == "server" and HOST.match(cn) and "DNS:" + cn not in sans: sans.insert(0, "DNS:" + cn)
    cid, dr = new_dir(cn, "csr")
    try:
        key = os.path.join(dr, "key.pem")
        ossl("genpkey", "-algorithm", ALGS[alg][0], "-pkeyopt", ALGS[alg][1], "-out", key); os.chmod(key, 0o600)
        subj = "".join(f"/{k}={v}" for k, v in (("C", cc), ("O", org), ("CN", cn)) if v)
        args = ["req", "-new", "-batch", "-key", key, "-subj", subj, "-out", os.path.join(dr, "req.csr")]
        if sans: args += ["-addext", "subjectAltName=" + ",".join(sans)]
        ossl(*args)
        save_meta({"id": cid, "kind": "csr", "ctype": ct, "cn": cn, "org": org, "issuer": None, "alg": alg, "sans": [x.split(":", 1)[1] for x in sans],
                   "serial": "", "fp": "", "notAfter": None, "created": now(), "ipsecWant": bool(d.get("ipsec"))})
        return cid
    except Exception:
        shutil.rmtree(dr, ignore_errors=True); raise
def csr_import(d):
    ct = d.get("ctype") if d.get("ctype") in ("server", "client") else "server"
    mm = re.search(r"-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----.+?-----END (?:NEW )?CERTIFICATE REQUEST-----", d.get("csr") or "", re.S)
    if not mm: raise ValueError("Ingen CSR hittades i filen")
    with tempfile.TemporaryDirectory() as tmp:
        P = lambda n: os.path.join(tmp, n)
        with open(P("r.csr"), "w") as f: f.write(mm[0] + "\n")
        try: ossl("req", "-in", P("r.csr"), "-noout", "-verify")
        except ValueError: raise ValueError("CSR:ns signatur är ogiltig")
        text = ossl("req", "-in", P("r.csr"), "-noout", "-text")
        sub = ossl("req", "-in", P("r.csr"), "-noout", "-subject", "-nameopt", "RFC2253").strip().split("=", 1)[1]
        sans = parse_sans(text); cm = re.search(r"(?:^|,)CN=([^,]+)", sub)
        cn = (cm[1] if cm else (sans[0] if sans else "csr"))[:64]
        haskey = bool(d.get("key"))
        if haskey:
            with open(P("k.in"), "w") as f: f.write(d["key"])
            try: ossl("pkey", "-in", P("k.in"), "-passin", "env:IMPPW", "-out", P("key.pem"), env={**os.environ, "IMPPW": d.get("keypw") or ""})
            except ValueError: raise ValueError("Kunde inte läsa den privata nyckeln. Kontrollera lösenordet och formatet.")
            if ossl("pkey", "-in", P("key.pem"), "-pubout") != ossl("req", "-in", P("r.csr"), "-noout", "-pubkey"):
                raise ValueError("Den privata nyckeln hör inte till CSR:n")
        cid, dr = new_dir(cn, "csr")
        try:
            shutil.copy(P("r.csr"), os.path.join(dr, "req.csr"))
            if haskey: shutil.copy(P("key.pem"), os.path.join(dr, "key.pem")); os.chmod(os.path.join(dr, "key.pem"), 0o600)
            save_meta({"id": cid, "kind": "csr", "ctype": ct, "cn": cn, "org": "", "issuer": None, "alg": parse_alg(text) or "annan", "sans": sans,
                       "serial": "", "fp": "", "notAfter": None, "created": now(), "imported": True})
            return cid
        except Exception:
            shutil.rmtree(dr, ignore_errors=True); raise
def csr_sign(cid, d):
    if not re.fullmatch(r"[a-z0-9-]+", cid or ""): raise ValueError("Ogiltigt id")
    m = meta(cid)
    if m["kind"] != "csr" or m.get("deleted"): raise ValueError("Bara väntande CSR kan signeras")
    ct = d.get("ctype") if d.get("ctype") in ("server", "client") else m["ctype"]
    iid = d.get("issuer") or ""
    if not re.fullmatch(r"[a-z0-9-]+", iid): raise ValueError("Välj en CA som utfärdare")
    iss = meta(iid)
    if iss["kind"] not in ("root", "sub") or iss.get("revoked") or iss.get("deleted"): raise ValueError("Utfärdaren är inte en aktiv CA")
    left = (datetime.fromisoformat(iss["notAfter"]) - datetime.now(timezone.utc)).days
    if left < 1: raise ValueError("Utfärdaren har gått ut")
    days = min(max(1, min(int(d.get("days") or DEFAULT_DAYS[ct]), 7300)), left)
    sans = [san_entry(x) for x in m["sans"]]
    if ct == "server" and HOST.match(m["cn"]) and "DNS:" + m["cn"] not in sans: sans.insert(0, "DNS:" + m["cn"])
    inh = bool(d.get("inheritEmail"))
    if inh:
        if not iss.get("email"): raise ValueError("Utfärdaren har ingen e-postadress att ärva")
        sans = list(dict.fromkeys(sans + ["email:" + iss["email"]]))
    if ct == "server" and not sans: raise ValueError("Servercertifikat behöver minst ett alternativt namn (SAN)")
    dr, idr = os.path.join(BASE, cid), os.path.join(BASE, iid)
    ku = "critical,digitalSignature" + (",keyEncipherment" if m["alg"].startswith("RSA") else "")
    ext = ["basicConstraints=critical,CA:FALSE", "keyUsage=" + ku, eku(ct, d.get("ipsec")),
           "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"]
    if sans: ext.append("subjectAltName=" + ",".join(sans))
    cnf, crt = os.path.join(dr, "ext.cnf"), os.path.join(dr, "cert.pem")
    with open(cnf, "w") as f: f.write("\n".join(ext) + "\n")
    try:
        ossl("x509", "-req", "-in", os.path.join(dr, "req.csr"), "-CA", os.path.join(idr, "cert.pem"), "-CAkey", os.path.join(idr, "key.pem"),
             "-set_serial", "0x" + secrets.token_hex(15), "-days", str(days), "-" + ("sha384" if iss["alg"] in ("P-384", "P-521") else "sha256"), "-extfile", cnf, "-out", crt)
    except Exception:
        if os.path.exists(crt): os.remove(crt)
        raise
    finally:
        os.remove(cnf)
    add_index(idr, crt, "/CN=" + m["cn"])
    with open(crt) as f: chain = f.read()
    with open(os.path.join(idr, "chain.pem")) as f: chain += f.read()
    with open(os.path.join(dr, "chain.pem"), "w") as f: f.write(chain)
    pw = d.get("p12pw") or ""
    if pw and os.path.exists(os.path.join(dr, "key.pem")): mk_p12(dr, iid, pw, d.get("p12legacy"))
    end = ossl("x509", "-in", crt, "-noout", "-enddate").strip().split("=", 1)[1]
    m.update(kind=ct, ipsec=bool(d.get("ipsec")), issuer=iid, sans=[x.split(":", 1)[1] for x in sans],
             email=next((x[6:] for x in sans if x.startswith("email:")), ""), emailInherited=inh, serial=ossl("x509", "-in", crt, "-noout", "-serial").strip().split("=", 1)[1],
             fp=ossl("x509", "-in", crt, "-noout", "-fingerprint", "-sha256").strip().split("=", 1)[1], created=now(),
             notAfter=datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).isoformat())
    save_meta(m)


# ────────────────────────────── Audit log and sign-in sessions ──────────────────────────────
AUDIT = AUDIT_LOG if os.path.isabs(AUDIT_LOG) else os.path.join(BASE, AUDIT_LOG)
CTX = threading.local()          # who makes the request, set per request
ALOCK = threading.Lock()
def audit(action, m=None, **kw):
    e = {"t": now(), "action": action}
    if m: e.update(id=m["id"], cn=m["cn"], kind=m["kind"])
    who, ip = getattr(CTX, "who", None), getattr(CTX, "ip", None)
    if who: e["by"] = who
    if ip: e["ip"] = ip
    e.update(kw)
    with ALOCK, open(AUDIT, "a", encoding="utf-8") as f: f.write(json.dumps(e, ensure_ascii=False) + "\n")

# Sign-in sessions (in memory – everyone is signed out when the server restarts)
COOKIE = "capanel"
SESS, SLOCK = {}, threading.Lock()
def new_session():
    tok, t = secrets.token_urlsafe(32), time.time()
    with SLOCK:
        for k in [k for k, v in SESS.items() if v <= t]: SESS.pop(k, None)
        SESS[tok] = t + SESSION_HOURS * 3600
    return tok
def logged(action, cid):
    audit(action, meta(cid)); return cid


# ────────────────────────────── IPsec flag and upgrade of older entries ─────────────────────
IPSEC_RE = re.compile(r"ipsec|1\.3\.6\.1\.5\.5\.7\.3\.(?:5|6|7|17)\b|1\.3\.6\.1\.5\.5\.8\.2\.2", re.I)
def is_ipsec(text):
    m = re.search(r"Extended Key Usage:[^\n]*\n\s*([^\n]+)", text)
    return bool(m and IPSEC_RE.search(m[1]))
def eku(kind, ipsec):
    if ipsec: return "extendedKeyUsage=serverAuth,clientAuth,1.3.6.1.5.5.7.3.17,1.3.6.1.5.5.7.3.5"
    return "extendedKeyUsage=" + ("serverAuth" if kind == "server" else "clientAuth,emailProtection")
def migrate():
    for it in items():
        if "cc" not in it and "cert.pem" in it["files"]:
            try: m = meta(it["id"]); m["org"], m["cc"] = subj_fields(os.path.join(BASE, it["id"], "cert.pem")); save_meta(m)
            except Exception: pass
        if it["kind"] in ("root", "sub") and "email" not in it and "cert.pem" in it["files"]:
            try: m = meta(it["id"]); m["email"] = subj_email(os.path.join(BASE, it["id"], "cert.pem")); save_meta(m)
            except Exception: pass
        if "ipsec" in it or it["kind"] not in ("server", "client") or it.get("deleted") or "cert.pem" not in it["files"]: continue
        try:
            m = meta(it["id"]); m["ipsec"] = is_ipsec(ossl("x509", "-in", os.path.join(BASE, it["id"], "cert.pem"), "-noout", "-text")); save_meta(m)
        except Exception: pass


# ────────────────────────────── Linking imported certificates into trees ────────────────────
def signed_by(child, parent):
    x = subprocess.run(["openssl", "verify", "-no_check_time", "-partial_chain", "-CAfile", parent, child], capture_output=True, text=True)
    return x.returncode == 0
def rebuild_chain(cid):
    m, dr = meta(cid), os.path.join(BASE, cid)
    with open(os.path.join(dr, "cert.pem")) as f: own = certs_in(f.read())[0]
    old = []
    if os.path.exists(os.path.join(dr, "chain.pem")):
        with open(os.path.join(dr, "chain.pem")) as f: old = certs_in(f.read())
    par = []
    if m["issuer"]:
        with open(os.path.join(BASE, m["issuer"], "chain.pem")) as f: par = certs_in(f.read())
    extra = [c for c in old if c != own and c not in par]
    with open(os.path.join(dr, "chain.pem"), "w") as f: f.write(own + "".join(par) + "".join(extra))
    for i in items():
        if i["issuer"] == cid and not i.get("deleted"): rebuild_chain(i["id"])
def link_all():
    its = [i for i in items() if not i.get("deleted") and "cert.pem" in i["files"]]
    n = 0
    for c in its:
        if c["issuer"] or c["kind"] not in ("sub", "server", "client"): continue
        cp = os.path.join(BASE, c["id"], "cert.pem")
        for q in its:
            if q["id"] != c["id"] and q["kind"] in ("root", "sub") and signed_by(cp, os.path.join(BASE, q["id"], "cert.pem")):
                cm = meta(c["id"]); cm["issuer"] = q["id"]; save_meta(cm); rebuild_chain(c["id"]); n += 1; break
    return n


# ────────────────────────────── Public certificates via ACME (Let's Encrypt and similar) ──────────────────────────────
# A small ACME client (RFC 8555) built on the standard library and openssl. Each public certificate lives in
# CA_DIR/_public/<id>/ with cert.pem (leaf), chain.pem (leaf + intermediates) and key.pem. ACME account keys are
# kept per provider in CA_DIR/_acme/<provider>/. Orders run in background threads and their progress is saved in
# meta.json, so a manual DNS-01 order can wait for the user and survive a restart.

ACME_PROVIDERS = {
    "letsencrypt":         {"name": "Let's Encrypt", "url": "https://acme-v02.api.letsencrypt.org/directory"},
    "letsencrypt-staging": {"name": "Let's Encrypt (staging)", "url": "https://acme-staging-v02.api.letsencrypt.org/directory", "test": True},
    "zerossl":             {"name": "ZeroSSL", "url": "https://acme.zerossl.com/v2/DV90", "eab": True},
    "google":              {"name": "Google Trust Services", "url": "https://dv.acme-v02.api.pki.goog/directory", "eab": True},
    "custom":              {"name": "Egen ACME-server", "url": ACME_CUSTOM_DIRECTORY},
}
ACME_METHODS = ("dns-manual", "dns-cloudflare", "dns-loopia", "http-webroot", "http-builtin")
ACME_REASONS = {"unspecified": 0, "keyCompromise": 1, "superseded": 4, "cessationOfOperation": 5}
CF_API = os.environ.get("CA_CF_API", "https://api.cloudflare.com/client/v4")   # overridable for testing
LOOPIA_API = os.environ.get("CA_LOOPIA_API", "https://api.loopia.se/RPCSERV")   # overridable for testing
PUB = os.path.join(BASE, "_public")
ACC = os.path.join(BASE, "_acme")
os.makedirs(PUB, exist_ok=True)
os.makedirs(ACC, mode=0o700, exist_ok=True)
DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(?=[a-z0-9-]*[a-z])[a-z0-9-]{2,63}$")
PRIVATE_TLDS = ("local", "lan", "home", "internal", "localhost", "intranet", "corp", "test", "invalid", "example")
PLOCKS, PLOCK = {}, threading.Lock()
BUSY = ("ordering", "validating", "issuing")


class AcmeError(Exception):
    def __init__(self, msg, typ=""):
        super().__init__(msg)
        self.typ = typ


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def ossl_bin(*a, inp=None):
    r = subprocess.run(["openssl", *a], input=inp, capture_output=True)
    if r.returncode:
        raise ValueError("openssl: " + (r.stderr.decode("utf-8", "replace").strip().splitlines() or ["okänt fel"])[-1])
    return r.stdout


def _http(method, url, body=None, headers=None, timeout=30):
    req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": "ca-manager/1.0 (openssl)", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
    except (urllib.error.URLError, OSError) as e:
        raise AcmeError(f"Kunde inte nå {urllib.parse.urlparse(url).netloc}: {getattr(e, 'reason', e)}")


def _der_sig_to_raw(sig, n):
    # ECDSA signatures from openssl are DER (SEQUENCE of two INTEGERs); JWS wants r || s.
    i = 2 + ((sig[1] & 0x7F) if sig[1] & 0x80 else 0)
    out = b""
    for _ in range(2):
        ln = sig[i + 1]
        out += sig[i + 2:i + 2 + ln].lstrip(b"\x00").rjust(n, b"\x00")
        i += 2 + ln
    return out


def _problem(p):
    txt = p.get("detail") or p.get("type") or "okänt fel"
    subs = [s.get("detail", "") for s in p.get("subproblems") or [] if s.get("detail")]
    return txt + (" (" + "; ".join(subs) + ")" if subs else "")


class Acme:
    """One ACME session: directory, account and signed requests."""
    _dirs = {}

    def __init__(self, provider):
        p = ACME_PROVIDERS.get(provider)
        if not p: raise AcmeError("Okänd utfärdare")
        if not p["url"]: raise AcmeError("ACME_CUSTOM_DIRECTORY saknas överst i filen")
        self.provider, self.url, self.nonce, self.kid = provider, p["url"], None, None
        self.dir = Acme.directory(provider)
        self.adir = os.path.join(ACC, provider)
        os.makedirs(self.adir, mode=0o700, exist_ok=True)
        self.key = os.path.join(self.adir, "account.key")
        if not os.path.exists(self.key):
            ossl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.key)
            os.chmod(self.key, 0o600)
        der = ossl_bin("pkey", "-in", self.key, "-pubout", "-outform", "DER")
        self.jwk = {"crv": "P-256", "kty": "EC", "x": b64u(der[-64:-32]), "y": b64u(der[-32:])}
        self.thumb = b64u(hashlib.sha256(json.dumps(self.jwk, sort_keys=True, separators=(",", ":")).encode()).digest())

    @classmethod
    def directory(cls, provider, fresh=False):
        url = ACME_PROVIDERS[provider]["url"]
        c = cls._dirs.get(url)
        if c and not fresh and time.time() - c[0] < 3600: return c[1]
        st, h, b = _http("GET", url)
        if st != 200: raise AcmeError(f"ACME-katalogen svarade med fel {st}")
        try: d = json.loads(b)
        except ValueError: raise AcmeError("ACME-katalogen svarade inte med JSON")
        cls._dirs[url] = (time.time(), d)
        return d

    def _nonce(self):
        if self.nonce:
            n, self.nonce = self.nonce, None
            return n
        st, h, _ = _http("HEAD", self.dir["newNonce"])
        n = h.get("Replay-Nonce")
        if not n: raise AcmeError("Utfärdaren skickade ingen nonce")
        return n

    def post(self, url, payload, jwk=False, retry=2):
        prot = {"alg": "ES256", "nonce": self._nonce(), "url": url}
        if jwk or not self.kid: prot["jwk"] = self.jwk
        else: prot["kid"] = self.kid
        p64 = b64u(json.dumps(prot).encode())
        pl = "" if payload is None else b64u(json.dumps(payload).encode())
        sig = b64u(_der_sig_to_raw(ossl_bin("dgst", "-sha256", "-sign", self.key, inp=(p64 + "." + pl).encode()), 32))
        st, h, b = _http("POST", url, json.dumps({"protected": p64, "payload": pl, "signature": sig}).encode(),
                         {"Content-Type": "application/jose+json"})
        if h.get("Replay-Nonce"): self.nonce = h.get("Replay-Nonce")
        if st >= 400:
            try: prob = json.loads(b)
            except ValueError: prob = {"detail": f"HTTP {st}"}
            if str(prob.get("type", "")).endswith(":badNonce") and retry:
                return self.post(url, payload, jwk, retry - 1)
            raise AcmeError(_problem(prob), prob.get("type", ""))
        ct = h.get("Content-Type", "")
        return (json.loads(b) if "json" in ct and b else b), h

    def get(self, url):
        return self.post(url, None)   # POST-as-GET

    def _eab(self, url):
        e = ACME_EAB.get(self.provider) or {}
        kid, hk = (e.get("kid") or "").strip(), (e.get("hmac_key") or "").strip()
        if not (kid and hk): return None
        prot = b64u(json.dumps({"alg": "HS256", "kid": kid, "url": url}).encode())
        pl = b64u(json.dumps(self.jwk).encode())
        key = base64.urlsafe_b64decode(hk + "=" * (-len(hk) % 4))
        return {"protected": prot, "payload": pl, "signature": b64u(hmac.new(key, (prot + "." + pl).encode(), hashlib.sha256).digest())}

    def account(self, agree):
        f = os.path.join(self.adir, "account.json")
        acc = json.load(open(f)) if os.path.exists(f) else {}
        if acc.get("url") and acc.get("dir") == self.url:
            self.kid = acc["url"]
            return
        if not agree: raise AcmeError("Godkänn utfärdarens villkor för att skapa ett ACME-konto")
        payload = {"termsOfServiceAgreed": True}
        if ACME_EMAIL: payload["contact"] = ["mailto:" + ACME_EMAIL]
        eab = self._eab(self.dir["newAccount"])
        if eab: payload["externalAccountBinding"] = eab
        elif (self.dir.get("meta") or {}).get("externalAccountRequired"):
            raise AcmeError("Utfärdaren kräver EAB-nycklar. Fyll i ACME_EAB överst i filen")
        _, h = self.post(self.dir["newAccount"], payload, jwk=True)
        self.kid = h.get("Location")
        with open(f, "w") as fh:
            json.dump({"url": self.kid, "dir": self.url, "email": ACME_EMAIL, "created": now()}, fh)

    def forget_account(self):
        f = os.path.join(self.adir, "account.json")
        if os.path.exists(f): os.remove(f)
        self.kid = None


# ── challenge helpers ──

H01 = {"tokens": {}, "srv": None}
H01LOCK = threading.Lock()


class H01Handler(http.server.BaseHTTPRequestHandler):
    """Built-in HTTP-01 responder. Only answers /.well-known/acme-challenge/<token>."""
    server_version = "acme-responder"
    sys_version = ""

    def log_message(self, *a): pass

    def do_GET(self):
        m = re.fullmatch(r"/\.well-known/acme-challenge/([A-Za-z0-9_-]+)", urllib.parse.urlparse(self.path).path)
        ka = H01["tokens"].get(m[1]) if m else None
        body = (ka or "Not found").encode()
        self.send_response(200 if ka else 404)
        self.send_header("Content-Type", "text/plain"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)


def h01_add(tok, ka):
    with H01LOCK:
        if not H01["srv"]:
            try:
                fam = socket.AF_INET6 if ":" in ACME_HTTP_HOST else socket.AF_INET
                srv = type("S", (http.server.ThreadingHTTPServer,), {"address_family": fam, "daemon_threads": True})((ACME_HTTP_HOST, ACME_HTTP_PORT), H01Handler)
            except OSError as e:
                raise AcmeError(f"Kunde inte lyssna på port {ACME_HTTP_PORT}: {e.strerror or e}. Starta med behörighet för låga portar eller välj webroot")
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            H01["srv"] = srv
        H01["tokens"][tok] = ka


def h01_remove(tok):
    srv = None
    with H01LOCK:
        H01["tokens"].pop(tok, None)
        if not H01["tokens"] and H01["srv"]:
            srv, H01["srv"] = H01["srv"], None
    if srv: srv.shutdown(); srv.server_close()   # free the port before paused services start again


# ── pausing web servers while the built-in responder needs the port ──
SVC_HOLD, SVC_LOCK, JOB_PW = {}, threading.Lock(), {}   # JOB_PW: sudo password for a running order, in memory only


def stop_list(m):
    if m.get("method") != "http-builtin": return []
    return [x for x in (m.get("stopSvc") or []) if x in SERVICES]


def svc_precheck(sids, pw=None):
    """Make sure the services can be stopped and started again, before anything is changed."""
    for sid in sids:
        unit = SERVICES[sid]["unit"]
        for act in ("stop", "start"): run_priv(["systemctl", act, unit], pw, only_check=True)


def _svc_active(sid):
    try:
        return next(x for x in svc_list() if x["id"] == sid)["active"] in ("active", "reloading", "activating")
    except StopIteration:
        return False


def svc_hold(pid, m):
    """Stop the chosen services (only those running) and remember them in the certificate, so a crash can't leave them stopped."""
    held, pw = [], JOB_PW.get(pid)
    for sid in stop_list(m):
        with SVC_LOCK:
            if sid in SVC_HOLD:
                SVC_HOLD[sid]["n"] += 1; held.append(sid); continue
            if not _svc_active(sid): continue
            try:
                run_priv(["systemctl", "stop", SERVICES[sid]["unit"]], pw)
            except NeedSudo:
                raise AcmeError(f"{SERVICES[sid].get('name', sid)} kunde inte pausas: sudo kräver lösenord. Förnya från panelen eller kör hanteraren som root")
            except ValueError as e:
                raise AcmeError(f"{SERVICES[sid].get('name', sid)} kunde inte pausas: {e}")
            SVC_HOLD[sid] = {"n": 1, "pw": pw}; held.append(sid)
        audit("service_stop", {"id": sid, "cn": SERVICES[sid].get("name", sid), "kind": "service"}, cert=", ".join(m["domains"][:2]))
        m["stoppedSvc"] = held; psave(m)
    m["stoppedSvc"] = held; psave(m)


def svc_release(pid, sids):
    """Start paused services again once no running order needs the port. Unknown holds (after a restart) are started directly."""
    pw = JOB_PW.pop(pid, None)
    errs = []
    for sid in sids:
        if sid not in SERVICES: continue
        with SVC_LOCK:
            h = SVC_HOLD.get(sid)
            if h:
                h["n"] -= 1
                if h["n"] > 0: continue
                del SVC_HOLD[sid]; pw = pw or h.get("pw")
            name = SERVICES[sid].get("name", sid)
            for attempt in (1, 2):
                try:
                    run_priv(["systemctl", "start", SERVICES[sid]["unit"]], pw); err = ""; break
                except (NeedSudo, ValueError) as e:
                    err = str(e) or "sudo kräver lösenord"; time.sleep(2)
        if err:
            errs.append(f"{name} kunde inte startas igen: {err}")
            audit("service_start_failed", {"id": sid, "cn": name, "kind": "service"}, error=err[:300])
            sys.stderr.write(f"Could not start {name} again after HTTP-01 validation: {err}\n")
        else:
            audit("service_start", {"id": sid, "cn": name, "kind": "service"}, active="active" if _svc_active(sid) else "inactive")
    return errs


def webroot_dir(root):
    root = (root or "").strip()
    if not root or not os.path.isabs(root): raise AcmeError("Ange webroot som en absolut sökväg, t.ex. /var/www/html")
    if not os.path.isdir(root): raise AcmeError(f"Webroot-mappen {root} finns inte")
    return os.path.join(root, ".well-known", "acme-challenge")


def webroot_put(root, tok, ka):
    d = webroot_dir(root)
    try:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, tok), "w") as f: f.write(ka)
        os.chmod(os.path.join(d, tok), 0o644)
    except OSError as e:
        raise AcmeError(f"Kunde inte skriva till {d}: {e.strerror or e}")


def webroot_del(root, tok):
    try: os.remove(os.path.join(webroot_dir(root), tok))
    except (OSError, AcmeError): pass


def cf(method, path, body=None):
    if not CLOUDFLARE_API_TOKEN: raise AcmeError("CLOUDFLARE_API_TOKEN saknas överst i filen")
    st, h, b = _http(method, CF_API + path, None if body is None else json.dumps(body).encode(),
                     {"Authorization": "Bearer " + CLOUDFLARE_API_TOKEN, "Content-Type": "application/json"})
    try: j = json.loads(b)
    except ValueError: j = {}
    if st >= 400 or not j.get("success"):
        msg = "; ".join(str(e.get("message", "")) for e in j.get("errors") or []) or f"HTTP {st}"
        raise AcmeError("Cloudflare: " + msg)
    return j.get("result")


def cf_zone(name):
    labels = name.rstrip(".").split(".")
    for i in range(1, len(labels) - 1):
        r = cf("GET", "/zones?name=" + urllib.parse.quote(".".join(labels[i:])))
        if r: return r[0]["id"]
    raise AcmeError(f"Hittade ingen Cloudflare-zon för {name}. Kontrollera att token har åtkomst till zonen")


def loopia(method, *args):
    """Call the Loopia XML-RPC API. Credentials and the optional customer number are added first."""
    if not (LOOPIA_API_USER and LOOPIA_API_PASSWORD): raise AcmeError("LOOPIA_API_USER och LOOPIA_API_PASSWORD saknas överst i filen")
    auth = (LOOPIA_API_USER, LOOPIA_API_PASSWORD) + ((LOOPIA_CUSTOMER_NUMBER,) if LOOPIA_CUSTOMER_NUMBER else ())
    body = xmlrpc.client.dumps(auth + args, method, allow_none=False).encode("utf-8")
    st, _h, b = _http("POST", LOOPIA_API, body, {"Content-Type": "text/xml; charset=utf-8"})
    if st >= 400: raise AcmeError(f"Loopia: HTTP {st}")
    try:
        r = xmlrpc.client.loads(b)[0][0]
    except xmlrpc.client.Fault as e:
        raise AcmeError(f"Loopia: {e.faultString}")
    except Exception:
        raise AcmeError("Loopia: oväntat svar från API:t")
    if isinstance(r, list) and len(r) == 1 and isinstance(r[0], str): r = r[0]   # errors may come wrapped in a list
    if isinstance(r, str) and r != "OK":
        hint = {"AUTH_ERROR": "fel användare/lösenord eller saknad behörighet för " + method,
                "RATE_LIMITED": "för många anrop, försök igen om en stund",
                "BAD_INDATA": "ogiltiga uppgifter", "UNKNOWN_ERROR": "okänt fel"}.get(r, r)
        raise AcmeError(f"Loopia: {hint}")
    return r


def loopia_split(fqdn):
    """Split _acme-challenge.www.example.com into (zone, subdomain) using the account's domains."""
    name = fqdn.rstrip(".").lower()
    try:
        doms = [str(x.get("domain", "")).lower() for x in loopia("getDomains") if isinstance(x, dict)]
    except AcmeError as e:
        if "behörighet" not in str(e): raise   # getDomains not permitted: guess the zone below
        doms = []
    zone = max((d for d in doms if d and name.endswith("." + d)), key=len, default="")
    if not zone:
        if doms:
            short = name[len("_acme-challenge."):] if name.startswith("_acme-challenge.") else name
            raise AcmeError(f"Domänen för {short} finns inte i Loopia-kontot")
        zone = ".".join(name.split(".")[-2:])
    return zone, name[:-len(zone) - 1]


def _rdata(r):
    return str(r.get("rdata", "")).strip().strip('"')


def loopia_add(fqdn, value, ours=()):
    """Create the TXT record. `ours` are this order's own values (apex + wildcard share one name)."""
    zone, sub = loopia_split(fqdn)
    rec = {"type": "TXT", "ttl": 300, "priority": 0, "rdata": value, "record_id": 0}
    before = [r for r in loopia_records(zone, sub) if _rdata(r) not in ours]
    try:
        loopia("addZoneRecord", zone, sub, rec)
    except AcmeError as e:
        if "behörighet" in str(e): raise
        loopia("addSubdomain", zone, sub)            # some accounts need the subdomain created first
        loopia("addZoneRecord", zone, sub, rec)
    rid = next((r.get("record_id") for r in loopia_records(zone, sub) if r.get("type") == "TXT" and _rdata(r) == value), None)
    return {"loopia_zone": zone, "loopia_sub": sub, "loopia_id": rid, "loopia_newsub": not before}


def loopia_records(zone, sub):
    try:
        r = loopia("getZoneRecords", zone, sub)
    except AcmeError:
        return []
    return [x for x in r if isinstance(x, dict)] if isinstance(r, list) else []


def loopia_del(a):
    zone, sub, rid = a["loopia_zone"], a["loopia_sub"], a.get("loopia_id")
    if rid is None:
        rid = next((r.get("record_id") for r in loopia_records(zone, sub) if _rdata(r) == a.get("txt_value")), None)
    if rid is not None: loopia("removeZoneRecord", zone, sub, rid)
    if a.get("loopia_newsub") and not loopia_records(zone, sub): loopia("removeSubdomain", zone, sub)


def dns_txt(name, server):
    """Ask one resolver for TXT records over UDP. Returns a list of strings."""
    host, port = (server.rsplit(":", 1) if server.count(":") == 1 else (server, "53"))
    qid = secrets.randbits(16)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0" + struct.pack(">HH", 16, 1)
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(q, (host, int(port)))
        data = s.recv(4096)
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != qid: return []

    def skip(i):
        while True:
            ln = data[i]
            if ln & 0xC0 == 0xC0: return i + 2
            if ln == 0: return i + 1
            i += 1 + ln
    i = 12
    for _ in range(qd): i = skip(i) + 4
    out = []
    for _ in range(an):
        i = skip(i)
        typ, _c, _t, rl = struct.unpack(">HHIH", data[i:i + 10]); i += 10
        if typ == 16:
            j, txt = i, b""
            while j < i + rl:
                ln = data[j]; txt += data[j + 1:j + 1 + ln]; j += 1 + ln
            out.append(txt.decode("utf-8", "replace"))
        i += rl
    return out


def dns_visible(name, value, servers=None):
    for r in servers or ACME_DNS_RESOLVERS:
        try:
            if value in dns_txt(name, r): return True
        except (OSError, struct.error, IndexError, ValueError):
            continue
    return False


# ── storage ──

def plock(pid):
    with PLOCK:
        return PLOCKS.setdefault(pid, threading.Lock())


def pmeta(pid):
    with open(os.path.join(PUB, pid, "meta.json"), encoding="utf-8") as f:
        return json.load(f)


def psave(m):
    p = os.path.join(PUB, m["id"], "meta.json")
    with open(p + ".tmp", "w", encoding="utf-8") as f: json.dump(m, f, ensure_ascii=False)
    os.replace(p + ".tmp", p)


def pupdate(pid, **kw):
    m = pmeta(pid); m.update(kw); psave(m); return m


def pub_items():
    out = []
    for pid in sorted(os.listdir(PUB)):
        try: m = pmeta(pid)
        except (OSError, ValueError): continue
        m.pop("order", None) if m.get("state") not in ("awaiting_dns",) + BUSY else None
        m["files"] = [f for f in ("cert.pem", "chain.pem", "key.pem", "bundle.p12") if os.path.exists(os.path.join(PUB, pid, f))]
        m["busy"] = m.get("state") in BUSY
        m["dir"] = os.path.join(PUB, pid)
        m["permWant"] = perm_want(m)
        m["permNow"] = perm_now(m["dir"])
        ra = renew_at(m) if m.get("notAfter") else None
        m["renewAt"] = ra.isoformat() if ra else ""
        out.append(m)
    return out


class NeedSudo(Exception):
    """Raised when a command needs root and no (correct) sudo password was given."""


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run_priv(cmd, pw=None, check=True, only_check=False):
    """Run a command as root: directly if we are root, otherwise through sudo.
    Without a password, sudo -n is tried (works with a NOPASSWD rule); NeedSudo is raised if it asks for one.
    only_check=True asks sudo whether the command is allowed (sudo -l) without running it.
    The password is only passed to sudo on stdin and never written to disk or logged."""
    env = dict(os.environ, LC_ALL="C", LANG="C")
    lst = ["-l"] if only_check else []
    if is_root():
        if only_check: return subprocess.CompletedProcess(cmd, 0, "", "")
        full, inp = list(cmd), None
    elif pw: full, inp = ["sudo", "-S", "-k", "-p", ""] + lst + ["--"] + list(cmd), pw + "\n"
    else: full, inp = ["sudo", "-n"] + lst + ["--"] + list(cmd), None
    try:
        r = subprocess.run(full, input=inp, capture_output=True, text=True, timeout=SUDO_TIMEOUT, env=env)
    except FileNotFoundError:
        if not is_root() and not shutil.which("sudo"): raise ValueError("sudo är inte installerat. Kör hanteraren som root eller installera sudo.")
        raise ValueError(f"Programmet {cmd[0]} finns inte på den här datorn")
    except subprocess.TimeoutExpired:
        raise ValueError(f"{cmd[0]} svarade inte inom {SUDO_TIMEOUT} sekunder")
    err = (r.stderr or "").strip()
    if r.returncode != 0 and not is_root():
        low = err.lower()
        if "password is required" in low or "terminal is required" in low or "askpass" in low:
            raise NeedSudo("")
        if "incorrect password" in low or "sorry, try again" in low or "no password was provided" in low:
            raise NeedSudo("Fel sudo-lösenord")
        if "not in the sudoers" in low or "not allowed to" in low or "may not run sudo" in low:
            raise ValueError(f"Användaren {run_user()} får inte köra {cmd[0]} med sudo")
        if "command not found" in low:
            raise ValueError(f"Programmet {cmd[0]} finns inte på den här datorn")
    if check and r.returncode != 0:
        out = (err or (r.stdout or "").strip() or f"slutkod {r.returncode}").splitlines()
        raise ValueError(f"{' '.join(cmd[:2])} misslyckades: " + " ".join(out[-3:])[:400])
    return r


def _uid(name):
    import pwd
    try: return pwd.getpwnam(name).pw_uid
    except KeyError: raise ValueError(f"Användaren {name} finns inte")


def _gid(name):
    import grp
    try: return grp.getgrnam(name).gr_gid
    except KeyError: raise ValueError(f"Gruppen {name} finns inte")


def _uname(uid):
    try:
        import pwd; return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError): return str(uid)


def _gname(gid):
    try:
        import grp; return grp.getgrgid(gid).gr_name
    except (ImportError, KeyError): return str(gid)


PERM_FILES = {"cert": ("cert.pem", "chain.pem"), "key": ("key.pem", "bundle.p12")}


def perm_want(m):
    """Effective owner, group and mode per file kind: the certificate's own choice, else the defaults at the top."""
    p = m.get("perm") or {}
    c, k = p.get("cert") or {}, p.get("key") or {}
    return {"cert": {"user": c.get("user", ""), "group": c.get("group", ""), "mode": c.get("mode") or f"{PUBLIC_CERT_MODE:03o}"},
            "key": {"user": k.get("user", ""), "group": k.get("group", PUBLIC_KEY_GROUP), "mode": k.get("mode") or f"{PUBLIC_KEY_MODE:03o}"}}


def perm_now(dr):
    out = {}
    for kind, files in PERM_FILES.items():
        f = os.path.join(dr, files[0])
        if os.path.exists(f):
            st = os.stat(f)
            out[kind] = {"user": _uname(st.st_uid), "group": _gname(st.st_gid), "mode": f"{st.st_mode & 0o7777:03o}"}
    out["managerCanRead"] = os.access(os.path.join(dr, "key.pem"), os.R_OK) if os.path.exists(os.path.join(dr, "key.pem")) else True
    return out


def perm_check(spec, kind):
    """Validate {user, group, mode} from the panel."""
    if not isinstance(spec, dict): raise ValueError("Ogiltiga rättigheter")
    u, g, mo = (str(spec.get(x) or "").strip() for x in ("user", "group", "mode"))
    for v in (u, g):
        if v and not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}\$?", v, re.I): raise ValueError(f"Ogiltigt namn: {v}")
    if u: _uid(u)
    if g: _gid(g)
    if not re.fullmatch(r"0?[0-7]{3}", mo): raise ValueError(f"Rättigheterna ska anges som tre siffror 0–7, till exempel {'640' if kind == 'key' else '644'}")
    if int(mo, 8) & 0o002: raise ValueError("Filerna får inte vara skrivbara för alla")
    return {"user": u, "group": g, "mode": mo[-3:]}


def pub_perms(dr, pw=None, files=None):
    """Apply the wanted owner, group and mode to a public certificate's files.
    `files` maps actual file names to a kind (used for the .new files before they replace the old ones).
    Plain chmod/chgrp is tried first; only what needs root goes through run_priv. Returns True when all is applied."""
    if not hasattr(os, "chown"): return True
    pid = os.path.basename(dr.rstrip(os.sep))
    try: m = pmeta(pid)
    except (OSError, ValueError): return True
    want = perm_want(m)
    files = files or {f: k for k, fs in PERM_FILES.items() for f in fs}
    priv = []
    for f, kind in files.items():
        p = os.path.join(dr, f)
        if not os.path.isfile(p) or os.path.islink(p): continue
        w = want[kind]; mode = int(w["mode"], 8)
        try:
            uid = _uid(w["user"]) if w["user"] else -1
            gid = _gid(w["group"]) if w["group"] else -1
        except (ValueError, ImportError) as e:
            sys.stderr.write(f"Permissions for {p}: {e}\n"); continue
        st = os.stat(p)
        need_own = (uid != -1 and st.st_uid != uid) or (gid != -1 and st.st_gid != gid)
        need_mode = (st.st_mode & 0o7777) != mode
        if need_mode:
            try: os.chmod(p, mode); need_mode = False
            except PermissionError: pass
        if need_own:
            try: os.chown(p, uid, gid); need_own = False
            except PermissionError: pass
            if not need_own and (os.stat(p).st_mode & 0o7777) != mode:   # chown may clear bits; set the mode again
                try: os.chmod(p, mode)
                except PermissionError: need_mode = True
        if need_own: priv.append(["chown", (w["user"] or "") + (":" + w["group"] if w["group"] else ""), "--", p])
        if need_mode or need_own: priv.append(["chmod", w["mode"], "--", p])
    for cmd in priv: run_priv(cmd, pw)
    return True


def pub_perms_bg(dr, files=None):
    """Background variant (renewal, startup): never asks for a password, flags the certificate if sudo is needed."""
    pid = os.path.basename(dr.rstrip(os.sep))
    try:
        pub_perms(dr, files=files)
        ok, err = True, ""
    except NeedSudo:
        ok, err = False, ""
    except ValueError as e:
        ok, err = False, str(e)
    try:
        m = pmeta(pid)
        if bool(m.get("permPending")) != (not ok) or m.get("permError", "") != err:
            pupdate(pid, permPending=not ok, permError=err)
            if not ok: pub_audit("perm_pending", m, error=err or "sudo krävs")
    except (OSError, ValueError): pass
    return ok


def svc_list():
    """Configured services with their systemd state. Reading the state needs no root."""
    out = []
    for sid, sv in SERVICES.items():
        unit = sv["unit"]
        load, active = "unknown", "unknown"
        try:
            r = subprocess.run(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", unit], capture_output=True, text=True, timeout=10,
                               env=dict(os.environ, LC_ALL="C"))
            kv = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
            load, active = kv.get("LoadState", "unknown"), kv.get("ActiveState", "unknown")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            load = "nosystemd"
        out.append({"id": sid, "name": sv.get("name", sid), "unit": unit, "actions": sv.get("actions") or ["restart"],
                    "test": " ".join(sv.get("test") or []), "load": load, "active": active})
    return out


def svc_action(sid, action, pw=None):
    sv = SERVICES.get(sid)
    if not sv: raise ValueError("Okänd tjänst")
    if action not in (sv.get("actions") or ["restart"]): raise ValueError("Åtgärden finns inte för den här tjänsten")
    st = next(x for x in svc_list() if x["id"] == sid)
    if st["load"] == "nosystemd": raise ValueError("systemctl finns inte på den här datorn")
    if st["load"] == "not-found": raise ValueError(f"Tjänsten {sv['unit']} finns inte på den här datorn")
    test = ""
    if sv.get("test"):
        r = run_priv(sv["test"], pw, check=False)
        test = ((r.stdout or "") + (r.stderr or "")).strip()
        if r.returncode != 0:
            audit("service_test_failed", {"id": sid, "cn": sv.get("name", sid), "kind": "service"}, attempted=action)
            raise ValueError(f"Konfigurationstestet misslyckades, {sv.get('name', sid)} lämnades orörd: " + " ".join(test.splitlines()[-4:])[:600])
    run_priv(["systemctl", action, sv["unit"]], pw)
    time.sleep(1)
    after = next(x for x in svc_list() if x["id"] == sid)
    audit("service_" + action, {"id": sid, "cn": sv.get("name", sid), "kind": "service"}, active=after["active"])
    return {"active": after["active"], "test": test[-2000:]}


def path_block():
    """First folder on the way to the public certificates that other users can't pass through (no x bit), or ""."""
    gid = None
    if PUBLIC_KEY_GROUP:
        try:
            import grp; gid = grp.getgrnam(PUBLIC_KEY_GROUP).gr_gid
        except (ImportError, KeyError): pass
    parts, d = [], os.path.realpath(PUB)
    while True:
        parts.append(d)
        nd = os.path.dirname(d)
        if nd == d: break
        d = nd
    for d in reversed(parts):
        try:
            st = os.stat(d)
        except OSError:
            return d
        if not (st.st_mode & 0o001 or (gid is not None and st.st_gid == gid and st.st_mode & 0o010)):
            return d
    return ""


def sys_names(kind):
    try:
        if kind == "users":
            import pwd; return sorted({x.pw_name for x in pwd.getpwall()})
        import grp; return sorted({x.gr_name for x in grp.getgrall()})
    except ImportError:
        return []


def run_user():
    try:
        import pwd; return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError, AttributeError):
        return ""


def pub_audit(action, m, **kw):
    audit(action, {"id": m["id"], "cn": m["domains"][0], "kind": "public"}, **kw)


def as_ip(v):
    """Normalised IP address string, or None if v isn't an IP address."""
    import ipaddress
    try: return str(ipaddress.ip_address(str(v).strip().strip("[]")))
    except ValueError: return None


def ip_profile(profile):
    """IP address identifiers are only issued with short-lived profiles (Let's Encrypt: "shortlived")."""
    return "short" in (profile or "").lower()


def clean_domains(ds, method, profile="", provider=""):
    out = []
    for d in ds or []:
        d = str(d).strip().lower().rstrip(".")
        if not d: continue
        ip = as_ip(d)
        if ip:
            import ipaddress
            if not method.startswith("http"): raise ValueError(f"IP-adressen {ip} kan bara verifieras med HTTP, inte DNS")
            if provider != "custom" and not ip_profile(profile): raise ValueError(f"IP-adressen {ip} kräver profilen shortlived")
            if provider != "custom" and not ipaddress.ip_address(ip).is_global:
                raise ValueError(f"{ip} är inte en publik IP-adress. Publika utfärdare kan bara verifiera adresser som nås från internet")
            if ip not in out: out.append(ip)
            continue
        if not DOMAIN_RE.match(d) or len(d) > 253: raise ValueError(f"Ogiltigt domännamn: {d}")
        if d.rsplit(".", 1)[-1] in PRIVATE_TLDS or d.endswith(".home.arpa"):
            raise ValueError(f"{d} är inte ett publikt domännamn. Publika utfärdare kan bara verifiera domäner på internet")
        if d.startswith("*.") and not method.startswith("dns"):
            raise ValueError(f"Wildcard ({d}) kräver DNS-verifiering")
        if d not in out: out.append(d)
    if not out: raise ValueError("Ange minst ett domännamn")
    if len(out) > 100: raise ValueError("Högst 100 domännamn per certifikat")
    return out


def cert_info(crt):
    t = ossl("x509", "-in", crt, "-noout", "-text")
    end = ossl("x509", "-in", crt, "-noout", "-enddate").strip().split("=", 1)[1]
    beg = ossl("x509", "-in", crt, "-noout", "-startdate").strip().split("=", 1)[1]
    iss = ossl("x509", "-in", crt, "-noout", "-issuer", "-nameopt", "RFC2253").strip().split("=", 1)[1]
    pd = lambda s: datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).isoformat()
    g = lambda k: (re.search(r"(?:^|,)" + k + r"=([^,]+)", iss) or [None, ""])[1]
    aki = re.search(r"Authority Key Identifier:\s*\n\s*(?:keyid:)?([0-9A-Fa-f:]+)", t)
    return {"notBefore": pd(beg), "notAfter": pd(end), "issuerCN": g("CN"), "issuerO": g("O"),
            "serial": ossl("x509", "-in", crt, "-noout", "-serial").strip().split("=", 1)[1],
            "fp": ossl("x509", "-in", crt, "-noout", "-fingerprint", "-sha256").strip().split("=", 1)[1],
            "aki": aki[1].replace(":", "") if aki else "", "alg": parse_alg(t) or "", "sans": parse_sans(t)}


def ari_certid(m):
    if not m.get("aki") or not m.get("serial"): return None
    ser = bytes.fromhex(m["serial"] if len(m["serial"]) % 2 == 0 else "0" + m["serial"])
    if ser[0] & 0x80: ser = b"\x00" + ser
    return b64u(bytes.fromhex(m["aki"])) + "." + b64u(ser)


def ari_refresh(pid):
    """Ask the CA when it wants this certificate renewed (ACME Renewal Information, RFC 9773)."""
    m = pmeta(pid)
    cid = ari_certid(m)
    if not cid or m.get("revoked"): return
    try:
        d = Acme.directory(m["provider"])
        if not d.get("renewalInfo"): return
        st, h, b = _http("GET", d["renewalInfo"].rstrip("/") + "/" + cid)
        if st != 200: return
        w = json.loads(b).get("suggestedWindow") or {}
        s, e = datetime.fromisoformat(w["start"].replace("Z", "+00:00")), datetime.fromisoformat(w["end"].replace("Z", "+00:00"))
        at = s + (e - s) * (secrets.randbelow(1000) / 1000)
        pupdate(pid, ariAt=at.astimezone(timezone.utc).isoformat(), ariChecked=now())
    except (AcmeError, ValueError, KeyError, TypeError):
        pass


def renew_at(m):
    """When this certificate should be renewed: the CA's ARI suggestion, otherwise when a third of the lifetime remains."""
    if not m.get("notAfter"): return None
    na, nb = datetime.fromisoformat(m["notAfter"]), datetime.fromisoformat(m.get("notBefore") or m["notAfter"])
    fallback = na - (na - nb) / 3
    if m.get("ariAt"):
        try: return min(datetime.fromisoformat(m["ariAt"]), fallback)
        except ValueError: pass
    return fallback


# ── order flow ──

def _cleanup(m):
    try: _cleanup_chall(m)
    finally:
        try: held = pmeta(m["id"]).get("stoppedSvc") or []
        except (OSError, ValueError): held = m.get("stoppedSvc") or []
        if held or m["id"] in JOB_PW:
            errs = svc_release(m["id"], held)
            m["stoppedSvc"] = []
            try: pupdate(m["id"], stoppedSvc=[], svcError="; ".join(errs))
            except (OSError, ValueError): pass
            m["svcError"] = "; ".join(errs)


def _cleanup_chall(m):
    for a in (m.get("order") or {}).get("auths", []):
        try:
            if a["type"] == "http-01":
                h01_remove(a["token"]) if m["method"] == "http-builtin" else webroot_del(m.get("webroot"), a["token"])
            elif a.get("cf_id"):
                cf("DELETE", f"/zones/{a['cf_zone']}/dns_records/{a['cf_id']}")
            elif a.get("loopia_zone"):
                loopia_del(a)
        except AcmeError:
            pass


def _fail(pid, e):
    m = pmeta(pid)
    _cleanup(m)
    for f in ("key.new.pem", "chain.new.pem", "cert.new.pem"):
        try: os.remove(os.path.join(PUB, pid, f))
        except OSError: pass
    m.update(state="failed", lastError=str(e), failedAt=now())
    m.pop("order", None)
    psave(m)
    pub_audit("acme_failed", m, error=str(e)[:300])


def _session(m):
    ac = Acme(m["provider"])
    ac.account(m.get("agree", True))
    return ac


def pub_begin(pid):
    """Create an order, collect the challenges and prepare them. Manual DNS stops here and waits for the user."""
    with plock(pid):
        m = pmeta(pid)
        renew = bool(m.get("notAfter"))
        m.update(state="ordering", lastError="", startedAt=now()); m.pop("order", None); psave(m)
        try:
            new_acc = no_rep = False   # each problem gets one retry: a lost account, and an ARI hint the CA doesn't know
            while True:
                ac = _session(m)
                payload = {"identifiers": [{"type": "ip" if as_ip(d) else "dns", "value": d} for d in m["domains"]]}
                if m.get("profile"): payload["profile"] = m["profile"]
                if renew and not no_rep and ac.dir.get("renewalInfo") and ari_certid(m) and not m.get("revoked"): payload["replaces"] = ari_certid(m)
                try:
                    order, h = ac.post(ac.dir["newOrder"], payload)
                    break
                except AcmeError as e:
                    if e.typ.endswith(":accountDoesNotExist") and not new_acc: new_acc = True; ac.forget_account(); continue
                    if "replaces" in payload: no_rep = True; continue   # retry without the ARI hint
                    raise
            auths, typ = [], ("dns-01" if m["method"].startswith("dns") else "http-01")
            for au in order["authorizations"]:
                a, _ = ac.get(au)
                dom = a["identifier"]["value"]
                name = "*." + dom if a.get("wildcard") else dom
                if a.get("status") == "valid":
                    auths.append({"domain": name, "authz": au, "type": typ, "status": "valid"}); continue
                ch = next((c for c in a.get("challenges", []) if c["type"] == typ), None)
                if not ch: raise AcmeError(f"Utfärdaren erbjuder inte {typ} för {name}")
                ka = ch["token"] + "." + ac.thumb
                e = {"domain": name, "authz": au, "chall": ch["url"], "type": typ, "token": ch["token"], "status": "pending"}
                if typ == "dns-01":
                    e.update(txt_name="_acme-challenge." + dom, txt_value=b64u(hashlib.sha256(ka.encode()).digest()))
                else:
                    e["keyauth"] = ka
                auths.append(e)
            m = pmeta(pid)
            m["order"] = {"url": h.get("Location"), "finalize": order["finalize"], "auths": auths}
            psave(m)
            pend = [a for a in auths if a["status"] == "pending"]
            if m["method"] == "http-webroot":
                for a in pend: webroot_put(m.get("webroot"), a["token"], a["keyauth"])
            elif m["method"] == "http-builtin":
                if pend: svc_hold(pid, m)
                for a in pend: h01_add(a["token"], a["keyauth"])
            elif m["method"] in ("dns-cloudflare", "dns-loopia"):
                lp = m["method"] == "dns-loopia"
                for a in pend:
                    if lp:
                        a.update(loopia_add(a["txt_name"], a["txt_value"], {x["txt_value"] for x in pend}))
                    else:
                        z = cf_zone(a["txt_name"])
                        r = cf("POST", f"/zones/{z}/dns_records", {"type": "TXT", "name": a["txt_name"], "content": a["txt_value"], "ttl": 60, "comment": "ACME challenge (CA manager)"})
                        a.update(cf_zone=z, cf_id=r["id"])
                    m["order"]["auths"] = auths; psave(m)
                limit = LOOPIA_DNS_TIMEOUT if lp else ACME_DNS_TIMEOUT
                servers = LOOPIA_NAMESERVERS if lp else None
                deadline = time.time() + limit
                while not all(dns_visible(a["txt_name"], a["txt_value"], servers) for a in pend):
                    if time.time() > deadline:
                        raise AcmeError(f"TXT-posterna syntes inte i DNS inom {limit} sekunder")
                    time.sleep(15 if lp else 5)
                time.sleep(5)   # give the CA's resolvers a moment too
            elif pend:
                m.update(state="awaiting_dns"); psave(m)
                pub_audit("acme_order", m, method=m["method"])
                return
            pub_audit("acme_order", m, method=m["method"])
            _validate_issue(pid, ac)
        except Exception as e:
            _fail(pid, e)


def pub_resume(pid):
    """Second half for manual DNS: tell the CA to validate, then finalize."""
    with plock(pid):
        m = pmeta(pid)
        if m.get("state") != "awaiting_dns" or not m.get("order"): return
        try:
            _validate_issue(pid, _session(m))
        except Exception as e:
            _fail(pid, e)


def _poll(ac, url, done, what, timeout=180):
    t0 = time.time()
    while True:
        o, h = ac.get(url)
        if o.get("status") in done: return o
        if o.get("status") == "invalid": return o
        if time.time() - t0 > timeout: raise AcmeError(f"Utfärdaren svarade inte i tid ({what})")
        try: wait = min(10, max(1, int(h.get("Retry-After") or 2)))
        except ValueError: wait = 2
        time.sleep(wait)


def _validate_issue(pid, ac):
    m = pmeta(pid)
    m["state"] = "validating"; psave(m)
    od = m["order"]
    try:
        for a in od["auths"]:
            if a["status"] == "pending": ac.post(a["chall"], {})
        for a in od["auths"]:
            if a["status"] == "valid": continue
            r = _poll(ac, a["authz"], ("valid",), "verifiering")
            if r.get("status") != "valid":
                err = next((c.get("error") for c in r.get("challenges", []) if c.get("error")), None) or {}
                raise AcmeError(f"Verifieringen av {a['domain']} misslyckades: {_problem(err) if err else r.get('status')}")
            a["status"] = "valid"
    finally:
        _cleanup(m)
    m = pmeta(pid)
    m["state"] = "issuing"; m["order"]["auths"] = od["auths"]; psave(m)
    dr = os.path.join(PUB, pid)
    knew, cnew = os.path.join(dr, "key.new.pem"), os.path.join(dr, "chain.new.pem")
    ossl("genpkey", "-algorithm", ALGS[m["alg"]][0], "-pkeyopt", ALGS[m["alg"]][1], "-out", knew); os.chmod(knew, 0o600)
    cn = next((d for d in m["domains"] if not d.startswith("*.") and not as_ip(d) and len(d) <= 64), "")   # never an IP as CN
    csr = ossl_bin("req", "-new", "-key", knew, "-subj", f"/CN={cn}" if cn else "/", "-outform", "DER",
                   "-addext", "subjectAltName=" + ",".join(("IP:" if as_ip(d) else "DNS:") + d for d in m["domains"]))
    o, _ = ac.post(od["finalize"], {"csr": b64u(csr)})
    if o.get("status") != "valid": o = _poll(ac, od["url"], ("valid",), "utfärdande")
    if o.get("status") != "valid": raise AcmeError(f"Beställningen blev {o.get('status')}: {_problem(o.get('error') or {})}")
    pem, _ = ac.get(o["certificate"])
    pem = pem.decode() if isinstance(pem, bytes) else str(pem)
    certs = certs_in(pem)
    if not certs: raise AcmeError("Utfärdaren skickade inget certifikat")
    with open(cnew, "w") as f: f.write("".join(certs))
    with open(os.path.join(dr, "cert.new.pem"), "w") as f: f.write(certs[0])
    pub_perms_bg(dr, {"key.new.pem": "key", "chain.new.pem": "cert", "cert.new.pem": "cert"})   # set owner/mode before the swap
    os.replace(knew, os.path.join(dr, "key.pem"))
    os.replace(cnew, os.path.join(dr, "chain.pem"))
    os.replace(os.path.join(dr, "cert.new.pem"), os.path.join(dr, "cert.pem"))   # same path every time, so symlinks keep working
    if os.path.exists(os.path.join(dr, "bundle.p12")): os.remove(os.path.join(dr, "bundle.p12"))
    pub_perms_bg(dr)
    info = cert_info(os.path.join(dr, "cert.pem"))
    m = pmeta(pid)
    renewed = bool(m.get("notAfter"))
    hist = (m.get("history") or [])[-19:] + [{"t": now(), "serial": info["serial"], "notAfter": info["notAfter"]}]
    m.update(info, state="", lastError="", issuedAt=now(), history=hist, revoked=False, renewDue=False, renewBlock="", ariAt="")
    m.pop("order", None)
    psave(m)
    pub_audit("acme_renewed" if renewed else "acme_issued", m, issuer=info["issuerCN"])
    dist_after_change(f"pub:{pid}")
    ari_refresh(pid)


def pub_start(pid, fn):
    m = pmeta(pid)
    if m.get("state") in BUSY: raise ValueError("Certifikatet bearbetas redan")
    who, ip = getattr(CTX, "who", None), getattr(CTX, "ip", None)

    def run():
        CTX.who, CTX.ip = who, ip
        fn(pid)
    threading.Thread(target=run, daemon=True).start()


def pub_new(d):
    method = d.get("method")
    if method not in ACME_METHODS: raise ValueError("Okänt verifieringssätt")
    provider = d.get("provider") or ACME_DEFAULT_PROVIDER
    p = ACME_PROVIDERS.get(provider)
    if not p: raise ValueError("Okänd utfärdare")
    if provider == "custom" and not ACME_CUSTOM_DIRECTORY: raise ValueError("ACME_CUSTOM_DIRECTORY saknas överst i filen")
    if p.get("eab") and not all((ACME_EAB.get(provider) or {}).get(k) for k in ("kid", "hmac_key")):
        raise ValueError(f"{p['name']} kräver EAB-nycklar. Fyll i ACME_EAB överst i filen")
    alg = d.get("alg") or "P-256"
    if alg not in ("P-256", "P-384", "RSA-2048", "RSA-3072"): raise ValueError("Okänd nyckeltyp")
    profile = str(d.get("profile") or "")
    if profile and not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", profile): raise ValueError("Ogiltig profil")
    domains = clean_domains(d.get("domains"), method, profile, provider)
    webroot = ""
    if method == "http-webroot":
        webroot = (d.get("webroot") or ACME_WEBROOT or "").strip(); webroot_dir(webroot)
    if method == "dns-cloudflare" and not CLOUDFLARE_API_TOKEN: raise ValueError("CLOUDFLARE_API_TOKEN saknas överst i filen")
    if method == "dns-loopia" and not (LOOPIA_API_USER and LOOPIA_API_PASSWORD): raise ValueError("LOOPIA_API_USER och LOOPIA_API_PASSWORD saknas överst i filen")
    stop = []
    if method == "http-builtin":
        stop = d.get("stopSvc") if isinstance(d.get("stopSvc"), list) else list(ACME_HTTP_STOP_SERVICES)
        if any(x not in SERVICES for x in stop): raise ValueError("Okänd tjänst")
        svc_precheck(stop, d.get("sudo") or None)
    acc = os.path.join(ACC, provider, "account.json")
    if not d.get("agree") and not os.path.exists(acc): raise ValueError("Godkänn utfärdarens villkor för att skapa ett ACME-konto")
    base = ("wildcard-" if domains[0].startswith("*.") else "ip-" if as_ip(domains[0]) else "") + re.sub(r"[^a-z0-9]+", "-", domains[0]).strip("-")
    pid, n = base[:60], 1
    while os.path.exists(os.path.join(PUB, pid)):
        n += 1; pid = f"{base[:56]}-{n}"
    os.makedirs(os.path.join(PUB, pid))
    m = {"id": pid, "domains": domains, "provider": provider, "providerName": p["name"], "test": bool(p.get("test")),
         "method": method, "webroot": webroot, "alg": alg, "profile": profile, "agree": bool(d.get("agree")),
         "autoRenew": bool(d.get("autoRenew", True)) and method != "dns-manual", "created": now(), "state": "", "stopSvc": stop}
    psave(m)
    if stop and d.get("sudo") and not is_root(): JOB_PW[pid] = d["sudo"]
    pub_start(pid, pub_begin)
    return pid


def pub_check_dns(pid):
    m = pmeta(pid)
    out = []
    for a in (m.get("order") or {}).get("auths", []):
        if a.get("type") == "dns-01" and a.get("status") == "pending":
            out.append({"name": a["txt_name"], "value": a["txt_value"], "visible": dns_visible(a["txt_name"], a["txt_value"])})
    return {"records": out}


def pub_act(a, pid, d):
    if not re.fullmatch(r"[a-z0-9-]+", pid or "") or not os.path.isdir(os.path.join(PUB, pid)): raise ValueError("Ogiltigt id")
    m = pmeta(pid)
    dr = os.path.join(PUB, pid)
    if a == "continue":
        if m.get("state") != "awaiting_dns": raise ValueError("Certifikatet väntar inte på DNS")
        pub_start(pid, pub_resume); return {}
    if a == "checkdns": return pub_check_dns(pid)
    if a == "renew":
        if m.get("state") in BUSY or m.get("state") == "awaiting_dns": raise ValueError("Certifikatet bearbetas redan")
        if stop_list(m):
            svc_precheck(stop_list(m), d.get("sudo") or None)
            if d.get("sudo") and not is_root(): JOB_PW[pid] = d["sudo"]
        pub_audit("acme_renew_start", m)
        pub_start(pid, pub_begin); return {}
    if a == "cancel":
        if m.get("state") not in ("awaiting_dns", "failed"): raise ValueError("Det finns ingen beställning att avbryta")
        _cleanup(m)
        m.update(state="cancelled" if not m.get("notAfter") else "", lastError=""); m.pop("order", None); psave(m)
        pub_audit("acme_cancel", m); return {}
    if a == "stopsvc":
        if m["method"] != "http-builtin": raise ValueError("Gäller bara HTTP-verifiering med den inbyggda svararen")
        stop = d.get("stop") if isinstance(d.get("stop"), list) else []
        if any(x not in SERVICES for x in stop): raise ValueError("Okänd tjänst")
        pupdate(pid, stopSvc=stop, renewBlock="")
        pub_audit("acme_stopsvc", m, services=", ".join(SERVICES[x].get("name", x) for x in stop) or "-"); return {}
    if a == "autorenew":
        if m["method"] == "dns-manual" and d.get("on"): raise ValueError("Manuell DNS-verifiering kan inte förnyas automatiskt")
        pupdate(pid, autoRenew=bool(d.get("on"))); pub_audit("acme_autorenew", m, on=bool(d.get("on"))); return {}
    if a == "revoke":
        if not os.path.exists(os.path.join(dr, "cert.pem")) or m.get("revoked"): raise ValueError("Det finns inget giltigt certifikat att återkalla")
        reason = d.get("reason", "unspecified")
        if reason not in ACME_REASONS: raise ValueError("Okänd orsak")
        der = ossl_bin("x509", "-in", os.path.join(dr, "cert.pem"), "-outform", "DER")
        ac = _session(m)
        ac.post(ac.dir["revokeCert"], {"certificate": b64u(der), "reason": ACME_REASONS[reason]})
        pupdate(pid, revoked=True, revokedAt=now(), reason=reason, autoRenew=False)
        pub_audit("acme_revoked", m, reason=reason); return {}
    if a == "delete":
        if m.get("state") in BUSY: raise ValueError("Vänta tills beställningen är klar eller avbruten")
        _cleanup(m)
        pub_audit("acme_deleted", m)
        shutil.rmtree(dr); chans_drop_cert(f"pub:{pid}"); return {}
    if a == "p12":
        if not os.path.exists(os.path.join(dr, "key.pem")) or not os.path.exists(os.path.join(dr, "cert.pem")): raise ValueError("Det finns inget certifikat ännu")
        existed = os.path.exists(os.path.join(dr, "bundle.p12"))
        if not os.access(os.path.join(dr, "key.pem"), os.R_OK): raise ValueError("Hanteraren kan inte läsa nyckeln med nuvarande ägare och rättigheter, så PKCS#12 kan inte skapas")
        mk_p12(dr, None, d.get("p12pw") or "", d.get("p12legacy"))
        pub_perms_bg(dr, {"bundle.p12": "key"})
        pub_audit("p12", m, format="legacy" if d.get("p12legacy") else "modern", replaced=existed); return {}
    if a == "perm":
        new = {"cert": perm_check(d.get("cert"), "cert"), "key": perm_check(d.get("key"), "key")}
        pupdate(pid, perm=new)
        try:
            pub_perms(dr, d.get("sudo") or None)
        except NeedSudo:
            pupdate(pid, permPending=True, permError=""); raise
        pupdate(pid, permPending=False, permError="")
        fmt = lambda x: f"{x['user'] or '-'}:{x['group'] or '-'} {x['mode']}"
        pub_audit("perm", m, cert=fmt(new["cert"]), key=fmt(new["key"])); return {"now": perm_now(dr)}
    if a == "applyperm":
        pub_perms(dr, d.get("sudo") or None)
        pupdate(pid, permPending=False, permError="")
        pub_audit("perm_applied", m); return {"now": perm_now(dr)}
    if a == "delp12":
        p = os.path.join(dr, "bundle.p12")
        if not os.path.exists(p): raise ValueError("Det finns ingen PKCS#12-fil")
        os.remove(p); pub_audit("delp12", m); return {}
    raise ValueError("Okänt anrop")


def pub_provider(provider):
    p = ACME_PROVIDERS.get(provider)
    if not p: raise ValueError("Okänd utfärdare")
    if not p["url"]: raise ValueError("ACME_CUSTOM_DIRECTORY saknas överst i filen")
    try:
        meta = (Acme.directory(provider).get("meta") or {})
    except AcmeError as e:
        raise ValueError(str(e))
    return {"tos": meta.get("termsOfService", ""), "website": meta.get("website", ""), "profiles": meta.get("profiles") or {},
            "eabRequired": bool(meta.get("externalAccountRequired") or p.get("eab")),
            "account": os.path.exists(os.path.join(ACC, provider, "account.json"))}


def renew_check():
    """Runs in the background: refresh ARI windows and renew what is due."""
    CTX.who, CTX.ip = "auto", None
    for m in pub_items():
        pid = m["id"]
        if not m.get("notAfter") or m.get("revoked") or m.get("state") in BUSY or m.get("state") == "awaiting_dns": continue
        ari_refresh(pid); m = pmeta(pid)   # the CA may move the window, e.g. before a mass revocation
        at = renew_at(m)
        if not at or datetime.now(timezone.utc) < at: continue
        if ACME_AUTO_RENEW and m.get("autoRenew") and m["method"] != "dns-manual":
            if m.get("state") == "failed" and m.get("failedAt") and (datetime.now(timezone.utc) - datetime.fromisoformat(m["failedAt"])).total_seconds() < 6 * 3600:
                continue   # back off for a while after a failed renewal
            if stop_list(m):
                try:
                    svc_precheck(stop_list(m))
                except (NeedSudo, ValueError) as e:
                    if not m.get("renewDue"):
                        why = str(e) or "sudo kräver lösenord"
                        pupdate(pid, renewDue=True, renewBlock=why); pub_audit("acme_due", m, error=f"Kan inte pausa tjänster automatiskt: {why}")
                    continue
            pub_begin(pid)
        elif not m.get("renewDue"):
            pupdate(pid, renewDue=True); pub_audit("acme_due", m)


def pub_recover():
    """Orders that were running when the server stopped cannot continue; mark them as failed."""
    for m in pub_items():
        if m.get("state") in BUSY:
            _fail(m["id"], AcmeError("Avbröts när servern startades om. Försök igen"))
        elif m.get("stoppedSvc"):
            _cleanup(m)


def renew_loop():
    time.sleep(30)
    while True:
        try: renew_check()
        except Exception as e: sys.stderr.write(f"Renewal check failed: {type(e).__name__}: {e}\n")
        time.sleep(max(60, ACME_CHECK_HOURS * 3600))



# ────────────────────────────── Distribution over SSH/SCP ──────────────────────────────────
# Channels copy a certificate's files to other servers. Each channel belongs to one certificate
# ("pub:<id>" or "priv:<id>"), so one certificate can be sent to several servers.
DIST = os.path.join(BASE, "_dist")
DKEYS = os.path.join(DIST, "keys")
KNOWN_HOSTS = os.path.join(DIST, "known_hosts")
DIST_LOCK, DIST_RUN = threading.RLock(), {}
DIST_KINDS = ("fullchain", "cert", "key", "chain", "p12")
HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9.-]{1,253}$|^[0-9A-Fa-f:]{2,39}$")
RPATH_RE = re.compile(r"^(?!-)[A-Za-z0-9._/+@=-]{1,300}$")
RNAME_RE = re.compile(r"^(?!-)(?!\.\.?$)[A-Za-z0-9._+@=-]{1,120}$")
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _dist_init():
    os.makedirs(DKEYS, exist_ok=True)
    for d in (DIST, DKEYS):
        try: os.chmod(d, 0o700)
        except OSError: pass


def ssh_tools():
    return {k: bool(shutil.which(v)) for k, v in (("ssh", SSH_BIN), ("scp", SCP_BIN), ("keygen", "ssh-keygen"), ("keyscan", "ssh-keyscan"))}


def _jload(path, default):
    try:
        with open(path, encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return default


def _jsave(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(data, f, indent=1, ensure_ascii=False)
    os.chmod(tmp, 0o600); os.replace(tmp, path)


def chans():
    return _jload(os.path.join(DIST, "channels.json"), [])


def chans_save(cs):
    _dist_init(); _jsave(os.path.join(DIST, "channels.json"), cs)


def keys():
    return _jload(os.path.join(DIST, "keys.json"), [])


def ssh_fp(blob_b64):
    """OpenSSH SHA256 fingerprint of a base64 public key blob."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob_b64)).digest()).decode().rstrip("=")


# ── SSH keys ──
def key_new(d):
    t = ssh_tools()
    if not t["keygen"]: raise ValueError("ssh-keygen saknas. Installera paketet openssh-client")
    name = str(d.get("name") or "").strip()[:60] or "Nyckel"
    _dist_init()
    kid = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:30] or "key"
    kid = f"{kid}-{secrets.token_hex(3)}"
    path = os.path.join(DKEYS, kid)
    pasted = str(d.get("private") or "").strip()
    if pasted:
        txt = pasted.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"   # OpenSSH needs the final newline
        if "PRIVATE KEY" not in txt or len(txt) > 20000: raise ValueError("Det där ser inte ut som en privat SSH-nyckel")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f: f.write(txt)
        r = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", path], capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            os.remove(path)
            low = (r.stderr or "").lower()
            if "passphrase" in low: raise ValueError("Nyckeln är skyddad med en lösenfras. Ta bort lösenfrasen (ssh-keygen -p) eller skapa en ny nyckel här")
            raise ValueError("Nyckeln kunde inte läsas: " + (r.stderr or "").strip()[:200])
        pub = r.stdout.strip()
        source = "imported"
    else:
        r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"ca-manager@{socket.gethostname()}", "-f", path],
                           capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        if r.returncode != 0: raise ValueError("ssh-keygen misslyckades: " + (r.stderr or "").strip()[:200])
        os.chmod(path, 0o600)
        with open(path + ".pub") as f: pub = f.read().strip()
        source = "generated"
    parts = pub.split()
    if len(parts) < 2: raise ValueError("Kunde inte läsa den publika nyckeln")
    with open(path + ".pub", "w") as f: f.write(pub + "\n")
    k = {"id": kid, "name": name, "type": parts[0], "pub": pub, "fp": ssh_fp(parts[1]), "created": now(), "source": source}
    with DIST_LOCK:
        ks = keys(); ks.append(k); _jsave(os.path.join(DIST, "keys.json"), ks)
    audit("sshkey_" + source, {"id": kid, "cn": name, "kind": "sshkey"}, fp=k["fp"])
    return k


def key_del(kid):
    with DIST_LOCK:
        used = [c for c in chans() if c.get("key") == kid]
        if used: raise ValueError(f"Nyckeln används av {len(used)} distributionskanal(er). Byt nyckel i dem först")
        ks = keys(); k = next((x for x in ks if x["id"] == kid), None)
        if not k: raise ValueError("Okänd nyckel")
        _jsave(os.path.join(DIST, "keys.json"), [x for x in ks if x["id"] != kid])
    for f in (kid, kid + ".pub"):
        try: os.remove(os.path.join(DKEYS, f))
        except FileNotFoundError: pass
    audit("sshkey_deleted", {"id": kid, "cn": k["name"], "kind": "sshkey"}, fp=k["fp"])


# ── host keys (our own known_hosts, never the user's) ──
def kh_name(host, port):
    return host if int(port) == 22 else f"[{host}]:{port}"


def kh_lines():
    try:
        with open(KNOWN_HOSTS) as f: return [l.rstrip("\n") for l in f if l.strip() and not l.startswith("#")]
    except FileNotFoundError: return []


def kh_known(host, port):
    n = kh_name(host, port)
    out = []
    for l in kh_lines():
        p = l.split()
        if len(p) >= 3 and n in p[0].split(","):
            try: out.append({"type": p[1], "fp": ssh_fp(p[2])})
            except (ValueError, base64.binascii.Error): pass
    return out


def host_scan(host, port):
    if not ssh_tools()["keyscan"]: raise ValueError("ssh-keyscan saknas. Installera paketet openssh-client")
    try:
        r = subprocess.run(["ssh-keyscan", "-T", "10", "-p", str(port), "--", host], capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{host}:{port} svarade inte")
    out = []
    for l in r.stdout.splitlines():
        p = l.split()
        if l.startswith("#") or len(p) < 3: continue
        try: out.append({"type": p[1], "fp": ssh_fp(p[2]), "line": l.strip()})
        except (ValueError, base64.binascii.Error): pass
    if not out:
        err = " ".join(x for x in (r.stderr or "").splitlines() if not x.startswith("#"))[:200]
        raise ValueError(f"Kunde inte hämta värdnyckeln från {host}:{port}" + (f": {err}" if err else ". Kontrollera adress, port och brandvägg"))
    return out


def host_trust(host, port, fps):
    scanned = host_scan(host, port)
    if sorted(fps or []) != sorted(x["fp"] for x in scanned):
        raise ValueError("Värdnyckeln har ändrats sedan den visades. Testa anslutningen igen")
    n = kh_name(host, port)
    with DIST_LOCK:
        _dist_init()
        keep = [l for l in kh_lines() if n not in l.split()[0].split(",")]
        with open(KNOWN_HOSTS + ".tmp", "w") as f: f.write("\n".join(keep + [x["line"] for x in scanned]) + "\n")
        os.chmod(KNOWN_HOSTS + ".tmp", 0o600); os.replace(KNOWN_HOSTS + ".tmp", KNOWN_HOSTS)
    audit("hostkey_trusted", {"id": n, "cn": n, "kind": "host"}, fp=", ".join(fps))


# ── channels ──
def dist_cert(ref):
    """(kind, id, folder, display name, meta) for "pub:<id>" or "priv:<id>"."""
    kind, _, cid = str(ref).partition(":")
    if kind not in ("pub", "priv") or not re.fullmatch(r"[a-z0-9-]+", cid): raise ValueError("Ogiltigt certifikat")
    try:
        if kind == "pub":
            m = pmeta(cid); return kind, cid, os.path.join(PUB, cid), (m.get("domains") or [cid])[0], m
        m = meta(cid); return kind, cid, os.path.join(BASE, cid), m.get("cn", cid), m
    except (OSError, ValueError):
        raise ValueError("Certifikatet finns inte längre")


def next_run(s, after=None):
    """Next local time for a schedule {type: off|hourly|daily|weekly, time: "HH:MM", day: "mon".."sun"}."""
    t = (s or {}).get("type", "off")
    if t == "off": return ""
    after = after or datetime.now().astimezone()
    hh, mm = (int(x) for x in ((s.get("time") or "03:15").split(":") + ["0"])[:2])
    if t == "hourly":
        c = after.replace(minute=mm, second=0, microsecond=0)
        while c <= after: c += timedelta(hours=1)
        return c.isoformat()
    c = after.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if t == "daily":
        while c <= after: c += timedelta(days=1)
        return c.isoformat()
    wd = WEEKDAYS.index(s.get("day") or "mon")
    c += timedelta(days=(wd - c.weekday()) % 7)
    while c <= after: c += timedelta(days=7)
    return c.isoformat()


def chan_check(d, old=None):
    """Validate a channel from the panel and return the stored form."""
    c = dict(old or {})
    kind, cid, _dr, _n, _m = dist_cert(d.get("cert") or c.get("cert"))
    c["cert"] = f"{kind}:{cid}"
    c["name"] = str(d.get("name") or "").strip()[:60]
    host = str(d.get("host") or "").strip().strip("[]")
    if not HOST_RE.match(host): raise ValueError("Ogiltig värd")
    try: port = int(d.get("port") or 22)
    except ValueError: port = 0
    if not 1 <= port <= 65535: raise ValueError("Ogiltig port")
    user = str(d.get("user") or "").strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", user): raise ValueError("Ogiltigt användarnamn")
    if not any(k["id"] == d.get("key") for k in keys()): raise ValueError("Välj en SSH-nyckel")
    method = d.get("method") if d.get("method") in ("scp", "ssh") else "ssh"
    rdir = str(d.get("dir") or "").strip().rstrip("/") or "."
    if not RPATH_RE.match(rdir) or "/../" in f"/{rdir}/": raise ValueError("Ogiltig målmapp. Använd bokstäver, siffror och . _ - / +")
    files = {}
    for k in DIST_KINDS:
        v = str((d.get("files") or {}).get(k) or "").strip()
        if v and not RNAME_RE.match(v): raise ValueError(f"Ogiltigt filnamn: {v}")
        if v: files[k] = v
    if not files: raise ValueError("Välj minst en fil att skicka")
    if len(set(files.values())) != len(files): raise ValueError("Två filer har samma namn på målservern")
    modes = {}
    for k, dflt in (("cert", "644"), ("key", "600")):
        v = str((d.get("modes") or {}).get(k) or dflt).strip()
        if not re.fullmatch(r"0?[0-7]{3}", v) or int(v, 8) & 0o002: raise ValueError("Rättigheterna ska vara tre siffror 0–7 och inte skrivbara för alla")
        modes[k] = v[-3:]
    owner = str(d.get("owner") or "").strip()
    if owner and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}(:[A-Za-z_][A-Za-z0-9_.-]{0,31})?|:[A-Za-z_][A-Za-z0-9_.-]{0,31}", owner):
        raise ValueError("Ägare anges som användare, användare:grupp eller :grupp")
    post = str(d.get("post") or "").strip()
    if len(post) > 500 or "\n" in post: raise ValueError("Kommandot efteråt ska vara en rad och högst 500 tecken")
    s = d.get("schedule") or {}
    st = s.get("type") if s.get("type") in ("off", "hourly", "daily", "weekly") else "off"
    tm = str(s.get("time") or "03:15")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", tm): raise ValueError("Ange tiden som TT:MM")
    day = s.get("day") if s.get("day") in WEEKDAYS else "mon"
    c.update(host=host, port=port, user=user, key=d["key"], method=method, dir=rdir, files=files, modes=modes,
             owner=owner if method == "ssh" else "", sudo=bool(d.get("sudo")) and method == "ssh", post=post,
             onChange=bool(d.get("onChange", True)) and kind == "pub", onlyChanged=bool(d.get("onlyChanged", True)),
             enabled=bool(d.get("enabled", True)), schedule={"type": st, "time": tm, "day": day})
    c["nextRun"] = next_run(c["schedule"]) if c["enabled"] else ""
    return c


def chan_save(d):
    with DIST_LOCK:
        cs = chans()
        old = next((x for x in cs if x["id"] == d.get("id")), None) if d.get("id") else None
        if d.get("id") and not old: raise ValueError("Okänd kanal")
        c = chan_check(d, old)
        if not old:
            c["id"] = secrets.token_hex(4); c["created"] = now(); cs.append(c)
        else:
            cs = [c if x["id"] == c["id"] else x for x in cs]
        chans_save(cs)
    _k, _i, _dr, n, _m = dist_cert(c["cert"])
    audit("dist_saved" if old else "dist_added", {"id": c["cert"], "cn": n, "kind": "dist"}, target=chan_target(c))
    return c


def chan_del(chid, quiet=False):
    with DIST_LOCK:
        cs = chans(); c = next((x for x in cs if x["id"] == chid), None)
        if not c: raise ValueError("Okänd kanal")
        chans_save([x for x in cs if x["id"] != chid])
    if not quiet: audit("dist_deleted", {"id": c["cert"], "cn": c["cert"].split(":", 1)[1], "kind": "dist"}, target=chan_target(c))


def chans_drop_cert(ref):
    """Remove every channel of a certificate that is gone for good."""
    with DIST_LOCK:
        cs = chans(); keep = [x for x in cs if x.get("cert") != ref]
        if len(keep) != len(cs): chans_save(keep)


def chan_target(c):
    h = f"[{c['host']}]" if ":" in c["host"] else c["host"]
    return f"{c['user']}@{h}:{c['dir']}" + (f" (port {c['port']})" if int(c["port"]) != 22 else "")


def _ssh_opts(c):
    k = os.path.join(DKEYS, c["key"])
    return ["-i", k, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"ConnectTimeout={SSH_CONNECT_TIMEOUT}", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR"]


def _ssh_err(c, r, what):
    err = ((r.stderr or "") + "\n" + (r.stdout or "")).strip()
    low = err.lower()
    if "remote host identification has changed" in low:
        return f"Värdnyckeln för {c['host']} har ändrats. Testa anslutningen och godkänn den nya nyckeln om ändringen är väntad"
    if "host key verification failed" in low:
        return f"Värdnyckeln för {c['host']} är inte godkänd. Testa anslutningen för att se och godkänna den"
    if "permission denied (publickey" in low or "permission denied (" in low and "password" in low:
        return f"Inloggningen nekades för {c['user']}@{c['host']}. Lägg in den publika nyckeln i ~/.ssh/authorized_keys hos {c['user']}"
    if "unprotected private key" in low or "bad permissions" in low:
        return "SSH vägrar använda nyckelfilen eftersom rättigheterna är för öppna"
    if "sudo:" in low and ("password is required" in low or "terminal is required" in low):
        return f"sudo på {c['host']} kräver lösenord. Lägg in en NOPASSWD-regel för {c['user']} eller använd en mapp användaren får skriva i"
    if r.returncode == 255 and ("connect to host" in low or "could not resolve" in low or "timed out" in low or "no route" in low):
        return f"Kunde inte ansluta till {c['host']}:{c['port']}: " + err.splitlines()[-1][:200]
    lines = [l for l in err.splitlines() if l.strip()][-3:]
    return f"{what} misslyckades" + (": " + " ".join(lines)[:400] if lines else f" (slutkod {r.returncode})")


def _ssh(c, cmd, data=None, timeout=None):
    full = [SSH_BIN] + _ssh_opts(c) + ["-p", str(c["port"]), f"{c['user']}@{c['host']}", cmd]
    try:
        return subprocess.run(full, input=data, capture_output=True, timeout=timeout or DIST_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{c['host']} svarade inte inom {timeout or DIST_TIMEOUT} sekunder")
    except FileNotFoundError:
        raise ValueError("ssh saknas. Installera paketet openssh-client")


def _txt(r):
    return subprocess.CompletedProcess(r.args, r.returncode, (r.stdout or b"").decode("utf-8", "replace"), (r.stderr or b"").decode("utf-8", "replace"))


def dist_sources(c):
    """Local files to send: [(kind, local path, remote name, mode)]. Temporary files are cleaned by the caller."""
    kind, cid, dr, _n, m = dist_cert(c["cert"])
    if m.get("deleted") or (kind == "pub" and not os.path.exists(os.path.join(dr, "cert.pem"))):
        raise ValueError("Certifikatet har inga filer att skicka")
    if m.get("revoked"): raise ValueError("Certifikatet är återkallat och skickas inte ut")
    out, tmp = [], []
    for k, rname in c["files"].items():
        src = {"fullchain": "chain.pem", "cert": "cert.pem", "key": "key.pem", "p12": "bundle.p12", "chain": "chain.pem"}[k]
        p = os.path.join(dr, src)
        if not os.path.exists(p):
            raise ValueError({"p12": "PKCS#12-filen finns inte. Skapa den under Åtgärder först", "key": "Certifikatet har ingen privat nyckel här"}.get(k, f"{src} saknas"))
        if not os.access(p, os.R_OK): raise ValueError(f"Hanteraren kan inte läsa {src} med nuvarande ägare och rättigheter")
        if k == "chain":   # issuers only: the full chain without the certificate itself
            with open(p) as f: rest = certs_in(f.read())[1:]
            if not rest: raise ValueError("Certifikatet har ingen utfärdarkedja")
            fd, tp = tempfile.mkstemp(prefix="chain-", dir=DIST); os.close(fd); tmp.append(tp)
            with open(tp, "w") as f: f.write("".join(rest))
            os.chmod(tp, 0o644); p = tp
        out.append((k, p, rname, c["modes"]["key"] if k in ("key", "p12") else c["modes"]["cert"]))
    return out, tmp


def dist_fp(c):
    _k, _i, dr, _n, _m = dist_cert(c["cert"])
    h = hashlib.sha256()
    for f in ("cert.pem", "key.pem", "bundle.p12"):
        p = os.path.join(dr, f)
        if os.path.exists(p) and os.access(p, os.R_OK):
            with open(p, "rb") as fh: h.update(f.encode() + fh.read())
    cfg = {k: c.get(k) for k in ("host", "port", "user", "method", "dir", "files", "modes", "owner", "sudo", "post")}
    h.update(json.dumps(cfg, sort_keys=True).encode())
    return h.hexdigest()[:32]


def dist_run(chid, reason="manual", only_changed=False):
    """Send one channel's files. Returns {"ok", "skipped", "steps", "error"}."""
    lock = DIST_RUN.setdefault(chid, threading.Lock())
    if not lock.acquire(blocking=False): raise ValueError("Distributionen pågår redan")
    try:
        c = next((x for x in chans() if x["id"] == chid), None)
        if not c: raise ValueError("Okänd kanal")
        _k, _i, _dr, cname, _m = dist_cert(c["cert"])
        steps, tmp, ok, err = [], [], False, ""
        try:
            fp = dist_fp(c)
            if only_changed and c.get("lastOkFp") == fp:
                return {"ok": True, "skipped": True, "steps": ["Oförändrat sedan förra distributionen"]}
            srcs, tmp = dist_sources(c)
            for k, p, rname, mode in srcs:
                dst = f"{c['dir']}/{rname}"
                if c["method"] == "scp":
                    h = f"[{c['host']}]" if ":" in c["host"] else c["host"]
                    full = [SCP_BIN, "-p", "-q"] + _ssh_opts(c) + ["-P", str(c["port"]), p, f"{c['user']}@{h}:{dst}"]
                    try: r = subprocess.run(full, capture_output=True, text=True, timeout=DIST_TIMEOUT)
                    except FileNotFoundError: raise ValueError("scp saknas. Installera paketet openssh-client")
                    except subprocess.TimeoutExpired: raise ValueError(f"{c['host']} svarade inte inom {DIST_TIMEOUT} sekunder")
                    if r.returncode != 0: raise ValueError(_ssh_err(c, r, f"Kopieringen av {rname}"))
                else:
                    q = shlex.quote
                    own = f' && chown {q(c["owner"])} "$t"' if c.get("owner") else ""
                    script = (f'umask 077; d={q(c["dir"])}; mkdir -p "$d" && t=$(mktemp "$d/.ca-manager-XXXXXX") || exit 1; '
                              f'trap \'rm -f "$t"\' EXIT; cat > "$t" && chmod {mode} "$t"{own} && mv -f "$t" "$d"/{q(rname)} && trap - EXIT')
                    cmd = ("sudo -n sh -c " if c.get("sudo") else "sh -c ") + q(script)
                    with open(p, "rb") as f: r = _txt(_ssh(c, cmd, f.read()))
                    if r.returncode != 0: raise ValueError(_ssh_err(c, r, f"Skrivningen av {rname}"))
                steps.append(f"{rname} → {dst}")
            if c.get("post"):
                r = _txt(_ssh(c, c["post"]))
                if r.returncode != 0: raise ValueError(_ssh_err(c, r, "Kommandot efteråt"))
                out = (r.stdout or "").strip().splitlines()
                steps.append("Kommando: " + c["post"] + (f" ({out[-1][:120]})" if out else ""))
            ok = True
        except ValueError as e:
            err = str(e)
        finally:
            for t in tmp:
                try: os.remove(t)
                except OSError: pass
        with DIST_LOCK:
            cs = chans()
            for x in cs:
                if x["id"] == chid:
                    x.update(lastRun=now(), lastOk=ok, lastError=err, lastReason=reason)
                    if ok: x.update(lastOkAt=now(), lastOkFp=fp)
            chans_save(cs)
        audit("dist_ok" if ok else "dist_failed", {"id": c["cert"], "cn": cname, "kind": "dist"},
              target=chan_target(c), reason=reason, **({"error": err[:300]} if err else {}))
        return {"ok": ok, "skipped": False, "steps": steps, "error": err}
    finally:
        lock.release()


def dist_test(d):
    """Check host key, login, the target folder and sudo. Unknown or changed host keys are returned for approval."""
    c = next((x for x in chans() if x["id"] == d.get("id")), None) if d.get("id") else None
    c = chan_check(d, c) if not d.get("id") or d.get("host") else c
    if not c: raise ValueError("Okänd kanal")
    t = ssh_tools()
    if not t["ssh"]: raise ValueError("ssh saknas. Installera paketet openssh-client")
    known = kh_known(c["host"], c["port"])
    scanned = host_scan(c["host"], c["port"])
    sfp = sorted(x["fp"] for x in scanned)
    if not known or not set(x["fp"] for x in known) & set(sfp):
        return {"needTrust": True, "changed": bool(known), "host": c["host"], "port": c["port"],
                "keys": [{"type": x["type"], "fp": x["fp"]} for x in scanned], "known": known}
    q = shlex.quote
    probe = (f'echo login-ok; d={q(c["dir"])}; if [ -d "$d" ]; then [ -w "$d" ] && echo dir-writable || echo dir-readonly; else echo dir-missing; fi; '
             + ("sudo -n true 2>/dev/null && echo sudo-ok || echo sudo-no" if c.get("sudo") else "true"))
    r = _txt(_ssh(c, probe, timeout=SSH_CONNECT_TIMEOUT + 20))
    if r.returncode != 0 or "login-ok" not in r.stdout: raise ValueError(_ssh_err(c, r, "Inloggningen"))
    o = r.stdout
    checks = [["ok", f"Inloggad som {c['user']} på {c['host']}"]]
    if "dir-writable" in o: checks.append(["ok", f"{c['dir']} finns och är skrivbar"])
    elif "dir-readonly" in o: checks.append(["ok" if c.get("sudo") else "bad", f"{c['dir']} finns men är inte skrivbar för {c['user']}" + ("" if c.get("sudo") else ". Använd SSH-metoden med sudo eller en annan mapp")])
    else: checks.append(["ok" if c["method"] == "ssh" else "bad", f"{c['dir']} finns inte" + (" och skapas vid första distributionen" if c["method"] == "ssh" else ". Skapa mappen eller använd SSH-metoden")])
    if c.get("sudo"): checks.append(["ok" if "sudo-ok" in o else "bad", "sudo utan lösenord fungerar" if "sudo-ok" in o else f"sudo kräver lösenord för {c['user']}. Lägg in en NOPASSWD-regel"])
    return {"ok": all(x[0] == "ok" for x in checks), "checks": checks}


def dist_after_change(ref):
    """After issue/renewal: send to every channel of the certificate that wants it."""
    for c in chans():
        if c.get("cert") == ref and c.get("enabled") and c.get("onChange"):
            threading.Thread(target=lambda i=c["id"]: _dist_bg(i, "renewal"), daemon=True).start()


def _dist_bg(chid, reason, only_changed=False):
    try: dist_run(chid, reason, only_changed)
    except Exception as e: sys.stderr.write(f"Distribution {chid}: {e}\n")


def dist_loop():
    while True:
        time.sleep(20)
        try:
            nowt = datetime.now().astimezone()
            due = []
            with DIST_LOCK:
                cs = chans(); changed = False
                for c in cs:
                    if not c.get("enabled") or (c.get("schedule") or {}).get("type", "off") == "off": continue
                    if not c.get("nextRun"):
                        c["nextRun"] = next_run(c["schedule"]); changed = True; continue
                    if datetime.fromisoformat(c["nextRun"]) <= nowt:
                        due.append((c["id"], c.get("onlyChanged", True)))
                        c["nextRun"] = next_run(c["schedule"], nowt); changed = True
                if changed: chans_save(cs)
            for chid, oc in due:
                threading.Thread(target=_dist_bg, args=(chid, "schedule", oc), daemon=True).start()
        except Exception as e:
            sys.stderr.write(f"Distribution schedule: {e}\n")


def dist_view(ref=None):
    """Channels (optionally for one certificate) with what the panel needs."""
    ks = {k["id"]: k for k in keys()}
    out = []
    for c in chans():
        if ref and c.get("cert") != ref: continue
        x = dict(c); x["target"] = chan_target(c); x["keyName"] = ks.get(c.get("key"), {}).get("name", "")
        try:
            _k, _i, _dr, x["certName"], _m = dist_cert(c["cert"])
            x["changed"] = c.get("lastOkFp") != dist_fp(c)
        except ValueError:
            x["certName"], x["changed"] = c["cert"], False
        out.append(x)
    return out


# ────────────────────────────── HTTP server and API ─────────────────────────────────────────
class H(http.server.BaseHTTPRequestHandler):
    server_version = "CAHanterare"
    sys_version = ""
    def log_message(self, *a): pass
    def out(self, code, body, ct="application/json", extra=None):
        if isinstance(body, (dict, list)): body = json.dumps(body, ensure_ascii=False)
        if isinstance(body, str): body = body.encode("utf-8")
        self.send_response(code); self.send_header("Content-Type", ct + ("; charset=utf-8" if ct.startswith("text") or "json" in ct else ""))
        self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def guard(self):
        # Without a password, only requests addressed to localhost are accepted (protects against DNS rebinding).
        if ADMIN_PASSWORD: return True
        h = self.headers.get("Host", "")
        h = h[1:h.index("]")] if h.startswith("[") and "]" in h else h.split(":")[0]
        if h not in LOCAL_HOSTS:
            self.out(403, {"error": "Förbjudet"}); return False
        return True
    def _token(self):
        c = http.cookies.SimpleCookie()
        try: c.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError: return None
        m = c.get(COOKIE)
        return m.value if m else None
    def actor(self):
        if not ADMIN_PASSWORD: return "lokal"
        tok = self._token()
        with SLOCK:
            exp = SESS.get(tok or "")
            if exp and exp > time.time(): return ADMIN_USER
            SESS.pop(tok or "", None)
        return None
    def _ctx(self, who):
        CTX.who, CTX.ip = who, self.client_address[0]
    def do_GET(self):
        if not self.guard(): return
        u = urllib.parse.urlparse(self.path); p = u.path
        who = self.actor(); self._ctx(who)
        try:
            if p in ("/", "/index.html"): return self.out(200, PAGE, "text/html")
            if p == "/favicon.ico": return self.out(204, b"", "image/x-icon")
            if p == "/api/config":
                return self.out(200, {"auth": bool(ADMIN_PASSWORD), "loggedIn": bool(who), "user": who, "lang": LANGUAGE,
                    "defaults": {"org": DEFAULT_ORG, "cc": DEFAULT_COUNTRY.upper(), "rootAlg": DEFAULT_ROOT_ALG, "alg": DEFAULT_ALG,
                                 "days": DEFAULT_DAYS, "crlDays": DEFAULT_CRL_DAYS}})
            if not who: return self.out(401, {"error": "Inloggning krävs."})
            if p == "/api/audit":
                rows = []
                if os.path.exists(AUDIT):
                    with open(AUDIT, encoding="utf-8") as f: rows = [json.loads(x) for x in f if x.strip()]
                return self.out(200, {"items": rows[::-1][:300]})
            if p == "/audit.log":
                data = open(AUDIT, "rb").read() if os.path.exists(AUDIT) else b""
                return self.out(200, data, "text/plain", {"Content-Disposition": 'attachment; filename="audit.log"'})
            if p == "/api/list":
                return self.out(200, {"openssl": ossl("version").strip(), "dir": BASE, "items": items()})
            if p == "/api/public":
                return self.out(200, {"items": pub_items(), "default": ACME_DEFAULT_PROVIDER, "cloudflare": bool(CLOUDFLARE_API_TOKEN),
                    "loopia": bool(LOOPIA_API_USER and LOOPIA_API_PASSWORD), "loopiaWait": LOOPIA_DNS_TIMEOUT,
                    "runUser": run_user(), "keyGroup": PUBLIC_KEY_GROUP, "pathBlock": path_block(),
                    "root": is_root(), "permOk": hasattr(os, "chown"), "users": sys_names("users"), "groups": sys_names("groups"),
                    "services": [{"id": k, "name": v.get("name", k), "actions": v.get("actions") or ["restart"]} for k, v in SERVICES.items()],
                    "stopDefault": list(ACME_HTTP_STOP_SERVICES),
                    "webroot": ACME_WEBROOT, "httpPort": ACME_HTTP_PORT, "email": ACME_EMAIL, "autoRenew": ACME_AUTO_RENEW,
                    "providers": [{"id": k, "name": v["name"], "test": bool(v.get("test")), "eab": bool(v.get("eab")), "available": bool(v["url"]),
                                   "eabOk": all((ACME_EAB.get(k) or {}).get(x) for x in ("kid", "hmac_key"))} for k, v in ACME_PROVIDERS.items()]})
            if p == "/api/services": return self.out(200, {"items": svc_list(), "root": is_root(), "user": run_user()})
            if p == "/api/dist":
                ref = urllib.parse.parse_qs(u.query).get("cert", [""])[0]
                if ref: dist_cert(ref)
                return self.out(200, {"channels": dist_view(ref or None), "keys": keys(), "tools": ssh_tools(), "runUser": run_user()})
            if p == "/api/public/provider":
                return self.out(200, pub_provider(urllib.parse.parse_qs(u.query).get("id", [""])[0]))
            if p == "/api/public/detail":
                pid = urllib.parse.parse_qs(u.query).get("id", [""])[0]
                if not re.fullmatch(r"[a-z0-9-]+", pid) or not os.path.exists(os.path.join(PUB, pid, "cert.pem")): raise ValueError("Det finns inget certifikat ännu")
                return self.out(200, {"text": ossl("x509", "-in", os.path.join(PUB, pid, "cert.pem"), "-noout", "-text")})
            m = re.fullmatch(r"/pubfiles/([a-z0-9-]+)/(cert\.pem|chain\.pem|key\.pem|bundle\.p12)", p)
            if m and os.path.exists(os.path.join(PUB, m[1], m[2])):
                with open(os.path.join(PUB, m[1], m[2]), "rb") as f: data = f.read()
                return self.out(200, data, FILES[m[2]], {"Content-Disposition": f'attachment; filename="{m[1]}.{m[2]}"'})
            if p == "/api/detail":
                cid = urllib.parse.parse_qs(u.query).get("id", [""])[0]
                if not re.fullmatch(r"[a-z0-9-]+", cid): raise ValueError("Ogiltigt id")
                crt = os.path.join(BASE, cid, "cert.pem")
                return self.out(200, {"text": ossl("x509", "-in", crt, "-noout", "-text") if os.path.exists(crt) else ossl("req", "-in", os.path.join(BASE, cid, "req.csr"), "-noout", "-text")})
            m = re.fullmatch(r"/files/([a-z0-9-]+)/([a-z0-9.]+)", p)
            if m and m[2] in FILES and os.path.exists(os.path.join(BASE, m[1], m[2])):
                with open(os.path.join(BASE, m[1], m[2]), "rb") as f: data = f.read()
                return self.out(200, data, FILES[m[2]], {"Content-Disposition": f'attachment; filename="{m[1]}.{m[2]}"'})
            self.out(404, {"error": "Hittades inte"})
        except Exception as e: self.out(400, {"error": str(e)})
    def do_POST(self):
        if not self.guard(): return
        if self.headers.get("X-Requested-With") != "capanel":
            return self.out(403, {"error": "Saknar X-Requested-With."})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > 5_000_000: return self.out(413, {"error": "För stor förfrågan."})
            d = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(d, dict): raise ValueError
        except ValueError:
            return self.out(400, {"error": "Ogiltig JSON."})
        self._ctx(None)
        if self.path == "/api/login":
            if not ADMIN_PASSWORD: return self.out(200, {"ok": True})
            ok_u = hmac.compare_digest(str(d.get("user", "")).encode(), ADMIN_USER.encode())
            ok_p = hmac.compare_digest(str(d.get("password", "")).encode(), ADMIN_PASSWORD.encode())
            if not (ok_u and ok_p):
                time.sleep(1.0)
                audit("login_failed", user=str(d.get("user", ""))[:64] or "-")
                return self.out(401, {"error": "Fel användarnamn eller lösenord."})
            tok = new_session(); self._ctx(ADMIN_USER); audit("login")
            return self.out(200, {"ok": True, "user": ADMIN_USER}, extra={
                "Set-Cookie": f"{COOKIE}={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={int(SESSION_HOURS * 3600)}"})
        if self.path == "/api/logout":
            who = self.actor()
            with SLOCK: SESS.pop(self._token() or "", None)
            if who and ADMIN_PASSWORD: self._ctx(who); audit("logout")
            return self.out(200, {"ok": True}, extra={"Set-Cookie": f"{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
        who = self.actor()
        if not who: return self.out(401, {"error": "Inloggning krävs."})
        self._ctx(who)
        try:
            if self.path == "/api/issue": return self.out(200, {"id": logged("issue", issue(d))})
            if self.path == "/api/import":
                cid, n = import_ca(d); logged("import", cid); return self.out(200, {"id": cid, "linked": n})
            if self.path == "/api/csr": return self.out(200, {"id": logged("csr_new", csr_new(d))})
            if self.path == "/api/csrimport": return self.out(200, {"id": logged("csr_import", csr_import(d))})
            if self.path == "/api/sign": csr_sign(d.get("id"), d); audit("sign", meta(d["id"]), issuer=d.get("issuer")); return self.out(200, {"ok": True})
            if self.path == "/api/csrclear":
                gone = [i["id"] for i in items() if i["kind"] == "csr"]
                for g in gone: audit("csr_delete", meta(g), via="rensa alla"); shutil.rmtree(os.path.join(BASE, g))
                return self.out(200, {"cleared": len(gone)})
            if self.path == "/api/link": return self.out(200, {"linked": link_all()})
            if self.path == "/api/public/order": return self.out(200, {"id": pub_new(d)})
            dm = re.fullmatch(r"/api/dist/(save|delete|run|test|trust|key|keydel)", self.path)
            if dm:
                a = dm[1]
                if a == "save": return self.out(200, {"channel": chan_save(d)})
                if a == "delete": chan_del(str(d.get("id"))); return self.out(200, {"ok": True})
                if a == "run": return self.out(200, dist_run(str(d.get("id")), "manual"))
                if a == "test": return self.out(200, dist_test(d))
                if a == "trust":
                    host, port = str(d.get("host") or "").strip("[]"), int(d.get("port") or 22)
                    if not HOST_RE.match(host) or not 1 <= port <= 65535: raise ValueError("Ogiltig värd")
                    host_trust(host, port, d.get("fps")); return self.out(200, {"ok": True})
                if a == "key": return self.out(200, {"key": key_new(d)})
                if a == "keydel": key_del(str(d.get("id"))); return self.out(200, {"ok": True})
            sm = re.fullmatch(r"/api/services/([a-z0-9-]+)/(reload|restart)", self.path)
            if sm: return self.out(200, svc_action(sm[1], sm[2], d.get("sudo") or None))
            pm = re.fullmatch(r"/api/public/(continue|checkdns|renew|cancel|autorenew|revoke|delete|p12|delp12|perm|applyperm|stopsvc)", self.path)
            if pm: return self.out(200, pub_act(pm[1], d.get("id", ""), d) or {"ok": True})
            if self.path in ("/api/delete", "/api/revoke", "/api/purge", "/api/crl", "/api/delcrl", "/api/p12", "/api/delp12"):
                cid = d.get("id", "")
                if not re.fullmatch(r"[a-z0-9-]+", cid) or not os.path.isdir(os.path.join(BASE, cid)): raise ValueError("Ogiltigt id")
                act(self.path[5:], cid, d); return self.out(200, {"ok": True})
            self.out(404, {"error": "Hittades inte"})
        except NeedSudo as e: self.out(200, {"needSudo": True, "sudoError": str(e), "user": run_user()})
        except Exception as e: self.out(400, {"error": str(e)})


# ────────────────────────────── Web interface (HTML, CSS and JavaScript in one page) ────────
PAGE = r"""<!doctype html><html lang="sv"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#ffffff" id="tcolor"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="CA">
<title>Certifikatutfärdare</title><link rel="icon" href="data:,">
<script>try{var t=localStorage.getItem("ca-theme");if(t==="light"||t==="dark")document.documentElement.dataset.theme=t}catch(e){}</script>
<style>
:root{
 --bg:#eef2f1;--surface:#fff;--surface-2:#f5f8f7;--sunken:#e5ebe9;--ink:#13201e;--ink-2:#34433f;--muted:#5c6c68;--line:#d2dbd8;--line-2:#e4eae8;
 --accent:#0d6a63;--accent-ink:#fff;--accent-soft:#dcefec;
 --root:#a06f12;--sub:#6a4eb6;--server:#1d61c2;--client:#16774f;--csr:#7c6b9e;
 --ok:#16774f;--warn:#9a5b00;--exp:#c2410c;--bad:#b3243b;--bad-ink:#fff;--gone:#7c8986;
 --ok-soft:#e0f1e9;--warn-soft:#fbefd8;--exp-soft:#fde7dc;--bad-soft:#f9e2e6;--gone-soft:#eceff0;--csr-soft:#eeeaf5;
 --pop:0 14px 34px -10px rgba(14,30,28,.30),0 2px 6px rgba(14,30,28,.08);
 --r-s:6px;--r-m:10px;--r-l:14px;color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
 --bg:#0d1312;--surface:#141c1b;--surface-2:#19221f;--sunken:#0a0f0e;--ink:#e3ebe8;--ink-2:#c4d1cd;--muted:#8fa19c;--line:#2a3633;--line-2:#1f2a27;
 --accent:#4cc0b3;--accent-ink:#062320;--accent-soft:#16332f;
 --root:#e2b350;--sub:#ab93ee;--server:#6ea7f5;--client:#5fcc98;--csr:#b5a8d8;
 --ok:#5fcc98;--warn:#f0b64d;--exp:#ff9a62;--bad:#ff8497;--bad-ink:#2b0a11;--gone:#7f8f8b;
 --ok-soft:#13302a;--warn-soft:#342914;--exp-soft:#3a2114;--bad-soft:#3a1820;--gone-soft:#1d2624;--csr-soft:#242036;
 --pop:0 16px 40px -10px rgba(0,0,0,.7),0 2px 6px rgba(0,0,0,.4);color-scheme:dark}}
:root[data-theme="dark"]{
 --bg:#0d1312;--surface:#141c1b;--surface-2:#19221f;--sunken:#0a0f0e;--ink:#e3ebe8;--ink-2:#c4d1cd;--muted:#8fa19c;--line:#2a3633;--line-2:#1f2a27;
 --accent:#4cc0b3;--accent-ink:#062320;--accent-soft:#16332f;
 --root:#e2b350;--sub:#ab93ee;--server:#6ea7f5;--client:#5fcc98;--csr:#b5a8d8;
 --ok:#5fcc98;--warn:#f0b64d;--exp:#ff9a62;--bad:#ff8497;--bad-ink:#2b0a11;--gone:#7f8f8b;
 --ok-soft:#13302a;--warn-soft:#342914;--exp-soft:#3a2114;--bad-soft:#3a1820;--gone-soft:#1d2624;--csr-soft:#242036;
 --pop:0 16px 40px -10px rgba(0,0,0,.7),0 2px 6px rgba(0,0,0,.4);color-scheme:dark}
*{box-sizing:border-box}
[hidden]{display:none!important}
html,body{margin:0}
body{background:var(--bg);color:var(--ink);font:14.5px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;-webkit-font-smoothing:antialiased}
td,dl.facts dd,.tr .c,.lg b,.tab .n,.sv,.wb{font-variant-numeric:tabular-nums}
a{color:var(--accent);text-underline-offset:2px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.muted{color:var(--muted)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
button{font:inherit;color:inherit}
.i{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
.i.big{width:36px;height:36px;stroke-width:1.3}
kbd{font:600 11px ui-monospace,Menlo,monospace;padding:1px 6px;border-radius:4px;border:1px solid var(--line);background:var(--surface);color:var(--muted)}
/* buttons and fields */
.btn{display:inline-flex;align-items:center;gap:7px;height:34px;padding:0 13px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface);color:var(--ink);font-weight:550;cursor:pointer;white-space:nowrap;text-decoration:none;font-size:14px}
.btn:hover{border-color:color-mix(in srgb,var(--ink) 28%,var(--line))}
.btn.pri{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.btn.pri:hover{filter:brightness(1.07)}
.btn.danger{background:var(--bad);border-color:var(--bad);color:var(--bad-ink)}
.btn.ghost.danger{background:transparent;border-color:transparent;color:var(--bad)}.btn.ghost.danger:hover{background:var(--bad-soft)}
.btn.warn{color:var(--bad)}
.btn.ghost{border-color:transparent;background:none}
.btn.ghost:hover{background:var(--surface-2);border-color:var(--line)}
.btn.icon{width:34px;padding:0;justify-content:center}
.btn.sm{height:28px;padding:0 10px;font-size:13px}
.btn.icon.sm{width:28px;padding:0}
.btn:disabled{opacity:.5;cursor:not-allowed;filter:none}
.btn .chev{width:14px;height:14px;margin-right:-3px;opacity:.8}
.link{border:0;background:none;padding:0;color:var(--accent);font-weight:550;cursor:pointer;text-align:left;text-decoration:underline;text-underline-offset:2px;text-decoration-color:color-mix(in srgb,var(--accent) 40%,transparent)}
input:not([type=checkbox]):not([type=file]),select{height:36px;width:100%;padding:0 10px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface);color:var(--ink);font:inherit;font-size:14px}
input:not([type=checkbox]):focus,select:focus{outline:2px solid color-mix(in srgb,var(--accent) 50%,transparent);outline-offset:0;border-color:var(--accent)}
input:disabled{opacity:.65}
input[type=checkbox]{width:16px;height:16px;margin:2px 0 0;accent-color:var(--accent);flex:none}
/* layout */
.app{display:grid;grid-template-columns:268px minmax(0,1fr);grid-template-rows:auto 1fr;min-height:100vh}
.top{grid-column:1/-1;display:flex;align-items:center;gap:12px;padding:10px 20px;background:var(--surface);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:30}
.brand{display:flex;align-items:center;gap:11px;margin-right:auto;min-width:0}
.brand svg{width:34px;height:34px;flex:none}
.brand>div{min-width:0}
.brand b{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:16px;font-weight:650;letter-spacing:-.01em;line-height:1.2}
.brand small{display:block;font-size:12px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:360px}
.cmdk{display:flex;align-items:center;gap:8px;height:36px;width:300px;padding:0 10px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface-2);color:var(--muted);cursor:pointer;font-size:14px}
.cmdk:hover{border-color:color-mix(in srgb,var(--ink) 25%,var(--line))}
.cmdk kbd{margin-left:auto}
.tb{display:flex;gap:8px;align-items:center}
.side{background:var(--surface-2);border-right:1px solid var(--line);padding:16px 12px;display:flex;flex-direction:column;gap:4px;min-width:0}
.sh{font-size:12.5px;font-weight:600;color:var(--muted);margin:2px 10px 6px}
#trees{display:flex;flex-direction:column;gap:2px}
.tr{display:grid;grid-template-columns:12px minmax(0,1fr) auto auto;gap:10px;align-items:center;width:100%;padding:8px 10px;border:0;border-radius:var(--r-s);background:none;color:var(--ink-2);text-align:left;cursor:pointer;font-size:14px}
.tr:hover{background:var(--sunken)}
.tr[aria-current=true]{background:var(--surface);color:var(--ink);font-weight:600;box-shadow:0 0 0 1px var(--line),0 1px 2px rgba(0,0,0,.05)}
.tr .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tr.gone .nm{text-decoration:line-through;opacity:.6}
.tr .c{font-size:12.5px;color:var(--muted);font-weight:500}
.wb{font-size:11px;font-weight:650;padding:0 6px;border-radius:99px;background:var(--warn-soft);color:var(--warn)}
.sfoot{margin-top:auto;padding:14px 10px 2px;border-top:1px solid var(--line);font-size:12px;color:var(--muted);overflow-wrap:anywhere}
main{padding:20px 24px 48px;min-width:0}
/* glyphs per type */
.k-root{--k:var(--root)}.k-sub{--k:var(--sub)}.k-server{--k:var(--server)}.k-client{--k:var(--client)}.k-csr{--k:var(--csr)}
.g{width:10px;height:10px;flex:none;background:var(--k,var(--muted));justify-self:center}
.g.k-root{transform:rotate(45deg);border-radius:1px}
.g.k-sub{transform:rotate(45deg);background:none;border:2px solid var(--k);border-radius:1px}
.g.k-server{border-radius:2px}
.g.k-client{border-radius:50%}
.g.k-csr{background:none;border:1.5px dashed var(--k);border-radius:2px}
.k-pub{--k:var(--accent)}
.g.k-pub{border-radius:50%;background:none;border:2.5px solid var(--k);width:11px;height:11px}
.g.g-all{background:none;border:2px solid var(--ink-2);border-radius:3px}
.g.g-loose{background:none;border:1.5px dotted var(--muted);border-radius:50%}
/* status */
.s-ok{--sc:var(--ok);--ss:var(--ok-soft)}.s-w{--sc:var(--warn);--ss:var(--warn-soft)}.s-x{--sc:var(--exp);--ss:var(--exp-soft)}
.s-r{--sc:var(--bad);--ss:var(--bad-soft)}.s-d{--sc:var(--gone);--ss:var(--gone-soft)}.s-p{--sc:var(--csr);--ss:var(--csr-soft)}
.pill{display:inline-flex;align-items:center;font-size:12px;font-weight:600;padding:1px 9px;border-radius:99px;background:var(--ss);color:var(--sc);white-space:nowrap}
.flag{display:inline-flex;align-items:center;font-size:11px;font-weight:650;padding:0 6px;border-radius:4px;color:var(--server);background:color-mix(in srgb,var(--server) 12%,transparent);border:1px solid color-mix(in srgb,var(--server) 32%,transparent);white-space:nowrap}
.flag.fe{color:var(--muted);background:none;border-color:var(--line)}
.flag.fw{color:var(--warn);background:var(--warn-soft);border-color:transparent}
/* overview */
.health{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l);padding:16px 18px;margin-bottom:16px}
.htitle{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:12px}
h1{font-size:21px;line-height:1.25;margin:0;font-weight:650;letter-spacing:-.015em;overflow-wrap:anywhere}
.hbar{display:flex;gap:2px;height:10px;border-radius:5px;overflow:hidden;background:var(--sunken)}
.hbar button{border:0;padding:0;min-width:6px;flex-basis:0;cursor:pointer}
@media (max-width:700px){.hbar{pointer-events:none}}
.hbar button:hover{filter:brightness(1.12)}
.hleg{display:flex;flex-wrap:wrap;gap:6px;margin-top:12px}
.lg{display:inline-flex;align-items:center;gap:7px;height:28px;padding:0 10px;border-radius:99px;border:1px solid var(--line);background:var(--surface);color:var(--ink-2);font-size:13px;cursor:pointer}
.lg:hover{border-color:color-mix(in srgb,var(--ink) 25%,var(--line))}
.lg .dot{width:8px;height:8px;border-radius:50%;background:var(--c)}
.lg .dot.sq{border-radius:2px}
.lg b{font-weight:650;color:var(--ink)}
.lg.zero{opacity:.55}
.lg[aria-pressed=true]{background:var(--ink);border-color:var(--ink);color:var(--surface);opacity:1}
.lg[aria-pressed=true] b{color:var(--surface)}
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);margin-bottom:16px;overflow-x:auto}
.tab{display:inline-flex;align-items:center;gap:7px;padding:9px 14px;border:0;background:none;color:var(--muted);font-weight:550;border-bottom:2px solid transparent;margin-bottom:-1px;cursor:pointer;white-space:nowrap;font-size:14px}
.tab:hover{color:var(--ink)}
.tab[aria-selected=true]{color:var(--ink);border-bottom-color:var(--accent)}
.tab .n{font-size:11.5px;font-weight:600;padding:0 7px;border-radius:99px;background:var(--sunken);color:var(--muted)}
.split{display:grid;gap:16px;grid-template-columns:minmax(0,1fr)}
@media (min-width:1180px){.split{grid-template-columns:minmax(0,1.05fr) minmax(400px,.95fr);align-items:start}.detail{position:sticky;top:76px;max-height:calc(100vh - 92px);overflow:auto}}
#detail,.row{scroll-margin-top:72px}
.pane{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l);min-width:0}
.toolbar{display:flex;gap:8px;align-items:center;padding:12px 14px;border-bottom:1px solid var(--line-2);flex-wrap:wrap}
.sbox{flex:1;min-width:200px;display:flex;align-items:center;gap:8px;height:36px;padding:0 10px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface-2);color:var(--muted)}
.sbox:focus-within{border-color:var(--accent);outline:2px solid color-mix(in srgb,var(--accent) 50%,transparent)}
.sbox input:not([type=checkbox]){border:0;background:none;height:34px;padding:0;outline:none!important}
.tree{padding:8px}
.fline{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:4px 8px 8px;font-size:13px;color:var(--muted)}
.banner{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin:0 0 8px;padding:10px 12px;border-radius:var(--r-m);background:var(--csr-soft);font-size:13.5px}
.row{display:grid;grid-template-columns:12px minmax(0,1fr) 56px auto 30px;gap:12px;align-items:center;padding:8px 6px 8px 12px;border-radius:var(--r-s);border:1px solid transparent;cursor:pointer}
.row:hover{background:var(--surface-2)}
.row.sel{background:var(--accent-soft);border-color:color-mix(in srgb,var(--accent) 38%,transparent)}
.rmain{min-width:0}
.rtop{display:flex;align-items:center;gap:8px;min-width:0}
.cn{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.meta{display:block;font-size:12.5px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row.s-d .cn{text-decoration:line-through;color:var(--muted)}
.row.s-d .g{opacity:.5}
.life{height:4px;border-radius:2px;background:var(--line-2)}
.life i{display:block;height:100%;border-radius:2px;background:var(--sc)}
.more{width:28px;height:28px;display:inline-flex;align-items:center;justify-content:center;border:1px solid transparent;border-radius:6px;background:none;color:var(--muted);cursor:pointer}
.more:hover,.row:hover .more{color:var(--ink)}
.more:hover{border-color:var(--line);background:var(--surface)}
.kids{margin-left:17px;padding-left:12px;border-left:1px solid var(--line)}
.empty{padding:40px 20px;text-align:center;color:var(--muted)}
.empty h3{color:var(--ink);font-size:17px;margin:10px 0 4px}
.empty p{margin:0 auto 16px;max-width:46ch}
.empty .eseal{width:84px;height:84px;margin:0 auto}
.arow{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.arow.c{justify-content:center}
.arow input:not([type=checkbox]),.arow select{width:auto;flex:0 1 auto;min-width:0}
/* detail */
.dempty{padding:48px 24px;text-align:center;color:var(--muted)}
.dempty h3{color:var(--ink);margin:12px 0 4px;font-size:16px}
.dempty p{margin:0 auto;max-width:40ch;font-size:13.5px}
.dhead{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:16px;align-items:center;padding:18px 16px 14px 18px}
.seal{position:relative;width:104px;height:104px;flex:none}
.seal svg{display:block;width:100%;height:100%}
.rbg{fill:none;stroke:var(--line-2);stroke-width:5}
.seal.s-p .rbg{stroke:var(--line);stroke-dasharray:3 4;stroke-width:2}
.ring{fill:none;stroke:var(--sc);stroke-width:5;stroke-linecap:round;transition:stroke-dashoffset .7s cubic-bezier(.2,.7,.2,1)}
.hair{fill:none;stroke:var(--k);stroke-width:.8;opacity:.55}
.ros{fill:none;stroke:var(--k);stroke-width:.55}
.r0{opacity:.8}.r1{opacity:.42}.r2{opacity:.62}.r3{opacity:.32}
.seal.s-d{--k:var(--gone)}
.core{fill:var(--surface);stroke:var(--k);stroke-width:.8}
.sv{font:700 14px system-ui,sans-serif;fill:var(--ink);text-anchor:middle}
.sv.s4{font-size:12px}
.sl{font:600 6.4px system-ui,sans-serif;fill:var(--muted);text-anchor:middle}
.stamp{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%) rotate(-15deg);border:2px solid var(--bad);color:var(--bad);font-weight:800;font-size:11px;letter-spacing:.08em;text-transform:uppercase;padding:1px 7px;border-radius:4px;background:color-mix(in srgb,var(--surface) 84%,transparent);white-space:nowrap}
.kline{font-size:12.5px;color:var(--muted)}
.dtitle h2{font-size:20px;line-height:1.25;margin:2px 0 8px;font-weight:650;letter-spacing:-.01em;overflow-wrap:anywhere}
.pills{display:flex;flex-wrap:wrap;gap:6px}
.dtabs{display:flex;gap:2px;padding:0 12px;border-bottom:1px solid var(--line)}
.dtabs .tab{padding:8px 10px;font-size:13.5px}
.dbody{padding:16px 18px 20px}
dl.facts{display:grid;grid-template-columns:118px minmax(0,1fr);gap:7px 16px;margin:0;font-size:14px}
dl.facts dt{color:var(--muted)}
dl.facts dd{margin:0;overflow-wrap:anywhere;display:flex;gap:6px;align-items:flex-start;flex-wrap:wrap}
.fp{word-break:break-all;flex:1;min-width:0}
h3.sec{font-size:13.5px;font-weight:650;margin:22px 0 8px}
.sans{display:flex;flex-wrap:wrap;gap:6px}
.san{display:inline-flex;gap:6px;align-items:center;font-size:13px;padding:2px 8px;border-radius:5px;background:var(--surface-2);border:1px solid var(--line)}
.san em{font-style:normal;font-size:11px;font-weight:650;color:var(--muted)}
.files{display:grid;gap:6px}
.fileln{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:10px;align-items:center;padding:8px 10px;border:1px solid var(--line);border-radius:var(--r-s);color:var(--ink);text-decoration:none}
.fileln:hover{border-color:var(--accent);background:var(--accent-soft)}
.fileln b{font:600 13px ui-monospace,Menlo,monospace}
.fileln span{display:block;font-size:12.5px;color:var(--muted)}
.fileln .i{color:var(--accent)}
.act{padding:16px 0;border-top:1px solid var(--line-2)}
.permk{margin:12px 0 0}.permk h4{margin:0 0 6px;font-size:13px;font-weight:600;display:flex;flex-wrap:wrap;gap:4px 10px;align-items:baseline}.permk h4 .now{font:500 12px ui-monospace,Menlo,monospace;color:var(--muted)}
.permr{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr) 92px;gap:8px}.permr label{display:block;font-size:12px;color:var(--muted);margin:0 0 3px}.permr input{width:100%}
.act .warnbox{margin:0 0 10px;padding:8px 10px;border-radius:var(--r-s);background:var(--warn-soft);color:var(--warn);font-size:13px;font-weight:500}
.dch{border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface);padding:12px 14px;margin:0 0 10px}
.dch .dt{display:flex;gap:8px 12px;align-items:center;flex-wrap:wrap}.dch .dt b{font-size:14px}.dch .tg{font:12.5px ui-monospace,Menlo,monospace;color:var(--muted);overflow-wrap:anywhere;margin:2px 0 6px}
.dch .dm{font-size:12.5px;color:var(--muted);line-height:1.6}.dch .dm span+span::before{content:" · "}
.dch .derr{margin:8px 0 0;padding:6px 10px;border-radius:var(--r-s);background:var(--bad-soft,rgba(200,40,40,.08));color:var(--bad);font-size:12.5px;overflow-wrap:anywhere}
.dch .arow{margin-top:10px}.dres{margin:8px 0 0;font-size:12.5px;display:grid;gap:3px}.dres .ok{color:var(--ok)}.dres .bad{color:var(--bad)}
.dfiles{display:grid;grid-template-columns:auto minmax(0,1fr);gap:6px 12px;align-items:center}.dfiles .chk{margin:0;white-space:nowrap}
.keyc{border:1px solid var(--line);border-radius:var(--r-s);padding:10px 12px;margin:0 0 10px;background:var(--surface)}.keyc .kh{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.keyc .kf{font:12px ui-monospace,Menlo,monospace;color:var(--muted);overflow-wrap:anywhere}.keyc textarea,#kpriv{width:100%;font:12px ui-monospace,Menlo,monospace;min-height:64px;resize:vertical}
.dsum{display:grid;gap:6px;margin-top:8px}.dsum .r{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 10px;align-items:center;font-size:13px;padding:6px 0;border-top:1px solid var(--line-2)}
.dsum .r .tg{font:12px ui-monospace,Menlo,monospace;color:var(--muted);overflow-wrap:anywhere}
.svcl{display:grid;gap:8px}.svc{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:6px 12px;align-items:center;padding:10px 12px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface)}
.svc .sn{font-weight:600}.svc .su{font:12px ui-monospace,Menlo,monospace;color:var(--muted);overflow-wrap:anywhere}.svc .arow{grid-column:1/-1}
.svcb{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.serr{color:var(--bad);font-size:13px;font-weight:500;margin:8px 0 0}.sinfo{font-size:12.5px;color:var(--muted);margin:10px 0 0}
.act:first-child{border-top:0;padding-top:0}
.act h3{margin:0 0 3px;font-size:14px;font-weight:650}
.act p{margin:0 0 10px;font-size:13px;color:var(--muted)}
.act.danger{border:1px solid color-mix(in srgb,var(--bad) 32%,var(--line));background:var(--bad-soft);border-radius:var(--r-m);padding:14px;margin-top:6px}
.act.danger+.act.danger{margin-top:10px}
.act .chk{margin:0}
#pipH.bad{color:var(--bad);font-weight:500}
.stopc{display:flex;flex-wrap:wrap;gap:4px 18px}.stopc .chk{margin:4px 0 0}
.txtw{position:relative}
.txtw .btn{position:absolute;top:8px;right:8px}
pre.ossl{margin:0;background:var(--sunken);border:1px solid var(--line);border-radius:var(--r-s);padding:12px;font:12px/1.45 ui-monospace,Menlo,monospace;max-height:62vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
/* tables */
.sc{overflow:auto;max-height:72vh;border-radius:0 0 var(--r-l) var(--r-l)}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{font-weight:600;font-size:12.5px;color:var(--muted);text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);background:var(--surface-2);position:sticky;top:0;white-space:nowrap}
td{padding:8px 12px;border-bottom:1px solid var(--line-2);vertical-align:middle}
tbody tr:hover td{background:var(--surface-2)}
tr.gone td:first-child .link{text-decoration:line-through;color:var(--muted)}
td.fc{text-align:center}
.dl{display:inline-flex;width:30px;height:28px;align-items:center;justify-content:center;border-radius:6px;color:var(--accent);border:1px solid transparent}
.dl:hover{border-color:var(--line);background:var(--surface)}
.nofile{color:var(--line)}
td.when{white-space:nowrap;color:var(--muted)}
/* menus */
.menu{position:fixed;z-index:200;min-width:230px;max-width:min(330px,calc(100vw - 16px));background:var(--surface);border:1px solid var(--line);border-radius:var(--r-m);box-shadow:var(--pop);padding:5px;animation:mIn .12s ease-out}
@keyframes mIn{from{opacity:0;transform:translateY(-4px) scale(.98)}to{opacity:1;transform:none}}
.mi{display:flex;align-items:center;gap:10px;width:100%;padding:7px 10px;border:0;background:none;border-radius:6px;color:var(--ink);text-align:left;cursor:pointer;font-size:14px}
.mi .ml{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mi:hover,.mi:focus-visible{background:var(--accent-soft);outline:none}
.mi:focus{outline:none}
.mi.danger{color:var(--bad)}
.mi.danger:hover,.mi.danger:focus-visible{background:var(--bad-soft)}
.mi:disabled{opacity:.45;cursor:not-allowed;background:none}
.mi kbd{margin-left:auto}
.mhead{padding:6px 10px 4px;font-size:12px;font-weight:600;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.msep{height:1px;background:var(--line);margin:5px 4px}
/* dialogs */
dialog.dlg{border:1px solid var(--line);border-radius:var(--r-l);padding:0;background:var(--surface);color:var(--ink);width:min(560px,calc(100vw - 24px));max-height:min(90vh,880px);box-shadow:var(--pop)}
dialog.dlg[open]{display:flex;flex-direction:column;animation:dIn .16s ease-out}
dialog.dlg.wide{width:min(700px,calc(100vw - 24px))}
@keyframes dIn{from{opacity:0;transform:translateY(8px) scale(.985)}to{opacity:1;transform:none}}
dialog::backdrop{background:rgba(6,14,13,.5);backdrop-filter:blur(2px)}
.dh{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 16px 14px 20px;border-bottom:1px solid var(--line)}
.dh h2{margin:0;font-size:17px;font-weight:650}
.db{padding:18px 20px;overflow:auto;min-height:0}
.df{display:flex;justify-content:flex-end;gap:8px;padding:12px 20px;border-top:1px solid var(--line);background:var(--surface-2);border-radius:0 0 var(--r-l) var(--r-l)}
.lead{margin:0 0 14px;color:var(--muted);font-size:13.5px}
.kinds{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-bottom:18px}
.kc{display:flex;flex-direction:column;align-items:flex-start;gap:6px;padding:11px 12px;border:1px solid var(--line);border-radius:var(--r-m);background:var(--surface);cursor:pointer;text-align:left}
.kc:hover{border-color:color-mix(in srgb,var(--k) 55%,var(--line))}
.kc b{font-weight:600;font-size:13.5px}
.kc .d{font-size:12px;color:var(--muted);line-height:1.35}
.kc[aria-pressed=true]{border-color:var(--k);box-shadow:inset 0 0 0 1px var(--k);background:color-mix(in srgb,var(--k) 8%,var(--surface))}
.kc:disabled{opacity:.45;cursor:not-allowed}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px 16px}
.f{min-width:0}
.f.full{grid-column:1/-1}
.f>label:not(.chk),.lbl{display:block;font-size:13px;font-weight:550;color:var(--ink-2);margin-bottom:5px}
.hint{font-size:12.5px;color:var(--muted);margin:6px 0 0}
.hint:empty{display:none}
.chk{display:flex;align-items:flex-start;gap:9px;margin-top:10px;font-size:13.5px;cursor:pointer}
.chk em{display:block;font-style:normal;color:var(--muted);font-size:12px}
.presets{display:flex;flex-wrap:wrap;gap:6px}
.presets button{height:28px;padding:0 11px;border:1px solid var(--line);border-radius:99px;background:var(--surface);font-size:12.5px;cursor:pointer}
.presets button:hover{border-color:color-mix(in srgb,var(--ink) 25%,var(--line))}
.presets button[aria-pressed=true]{background:var(--ink);color:var(--surface);border-color:var(--ink)}
.tagbox{display:flex;flex-wrap:wrap;gap:6px;align-items:center;padding:4px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface);min-height:36px}
.tagbox:focus-within{border-color:var(--accent);outline:2px solid color-mix(in srgb,var(--accent) 50%,transparent)}
.tagbox input:not([type=checkbox]){flex:1;min-width:170px;border:0;height:26px;padding:0 6px;outline:none!important;background:none}
.tag{display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 3px 0 8px;border-radius:5px;background:var(--surface-2);border:1px solid var(--line);font-size:13px}
.tag em{font-style:normal;font-size:11px;font-weight:650;color:var(--muted)}
.tag button{border:0;background:none;color:var(--muted);cursor:pointer;width:20px;height:20px;border-radius:4px;display:inline-flex;align-items:center;justify-content:center}
.tag button:hover{background:var(--sunken);color:var(--ink)}
details.opt{grid-column:1/-1;border:1px solid var(--line);border-radius:var(--r-m);padding:0 14px}
details.opt summary{cursor:pointer;padding:11px 0;font-weight:550;font-size:13.5px}
details.opt[open]{padding-bottom:14px}
.segc{display:inline-flex;padding:3px;background:var(--sunken);border-radius:8px;gap:2px;margin-bottom:16px}
.segc button{height:30px;padding:0 13px;border:0;border-radius:6px;background:none;color:var(--muted);font-weight:550;cursor:pointer;font-size:13.5px}
.segc button[aria-pressed=true]{background:var(--surface);color:var(--ink);box-shadow:0 1px 2px rgba(0,0,0,.14)}
.drop{position:relative;display:flex;align-items:center;gap:12px;padding:12px 14px;border:1.5px dashed var(--line);border-radius:var(--r-m);background:var(--surface-2);cursor:pointer}
.drop:hover,.drop.over{border-color:var(--accent);background:var(--accent-soft)}
.drop:focus-within{outline:2px solid var(--accent);outline-offset:2px}
.drop input{position:absolute;opacity:0;width:1px;height:1px;pointer-events:none}
.drop .i{color:var(--muted);width:20px;height:20px}
.drop.has .i{color:var(--accent)}
.drop .dt{display:block;font-weight:600;font-size:13.5px}
.drop .dn{display:block;font-size:12.5px;color:var(--muted);overflow-wrap:anywhere}
.drop.has .dn{color:var(--ink)}
.stack{display:grid;gap:12px}
.err{color:var(--bad);font-size:13.5px;margin-top:12px}
.err:empty{display:none}
#dAsk p{margin:0;color:var(--ink-2);font-size:14px}
#dAsk .typed{margin-top:14px}
#dPal{width:min(620px,calc(100vw - 24px));margin:12vh auto auto}
.pin{display:flex;align-items:center;gap:10px;padding:10px 16px;border-bottom:1px solid var(--line);color:var(--muted)}
.pin input:not([type=checkbox]){border:0;height:36px;font-size:16px;padding:0;outline:none!important;background:none}
.plist{max-height:56vh;overflow:auto;padding:6px}
.pg{padding:8px 10px 4px;font-size:12px;font-weight:600;color:var(--muted)}
.po{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:6px;cursor:pointer}
.po[aria-selected=true]{background:var(--accent-soft)}
.po .ps{margin-left:auto;font-size:12px;color:var(--muted);white-space:nowrap}
.po span:first-of-type{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pfoot{display:flex;gap:16px;padding:8px 16px;border-top:1px solid var(--line);font-size:12px;color:var(--muted);background:var(--surface-2)}
/* public certificates */
.stepbox{border:1px solid color-mix(in srgb,var(--csr) 40%,var(--line));background:var(--csr-soft);border-radius:var(--r-m);padding:14px;margin-bottom:16px}
.stepbox.busy{border-color:color-mix(in srgb,var(--accent) 35%,var(--line));background:var(--accent-soft)}
.stepbox h3{margin:0 0 4px;font-size:14.5px}
.stepbox p{margin:0 0 12px;font-size:13.5px;color:var(--ink-2)}
.stepbox p:last-child{margin-bottom:0}
.paths{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:4px 12px;align-items:center;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-s);padding:8px 8px 8px 12px}
.paths .tl{font-size:12.5px;color:var(--muted);white-space:nowrap}.paths .tv{font:12.5px ui-monospace,Menlo,monospace;overflow-wrap:anywhere}
.lnk{margin-top:10px}.lnk .segc{margin-bottom:10px}.lnk h4{margin:12px 0 6px;font-size:12.5px;font-weight:600;color:var(--muted)}.lnk pre.ossl{max-height:none;padding-right:46px}.lnk .note{font-size:12.5px;color:var(--muted);margin:10px 0 0;line-height:1.5}.lnk .note.warn{color:var(--warn,#b45309);font-weight:500}
.txtrec{display:grid;grid-template-columns:64px minmax(0,1fr) auto;gap:6px 10px;align-items:center;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-s);padding:10px 12px;margin-bottom:10px}
.txtrec .tl{font-size:12.5px;color:var(--muted)}
.txtrec .tv{word-break:break-all;font-size:13px}
.vis-ok{color:var(--ok);font-weight:600}.vis-no{color:var(--warn);font-weight:600}
.steps{list-style:none;margin:0 0 10px;padding:0;display:grid;gap:9px}
.steps li{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:14px}
.steps .dot{width:18px;height:18px;border-radius:50%;border:2px solid var(--line);flex:none}
.steps li.done{color:var(--ink)}.steps li.done .dot{background:var(--ok);border-color:var(--ok)}
.steps li.now{color:var(--ink);font-weight:600}.steps li.now .dot{border-color:var(--accent);border-top-color:transparent;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.errtxt{white-space:pre-wrap;overflow-wrap:anywhere;color:var(--ink-2)!important}
.hist{display:grid;gap:5px;font-size:13px;color:var(--ink-2)}
.kinds.m4{grid-template-columns:repeat(2,minmax(0,1fr))}
.kinds.m5{grid-template-columns:repeat(6,minmax(0,1fr))}.kinds.m5>.kc{grid-column:span 2}.kinds.m5>.kc[data-m^="http"]{grid-column:span 3}
@media (max-width:700px){.kinds.m5{grid-template-columns:repeat(2,minmax(0,1fr))}.kinds.m5>.kc,.kinds.m5>.kc[data-m^="http"]{grid-column:auto}.kinds.m5>.kc[data-m="dns-loopia"]{grid-column:span 2}}
#vPublic .health{margin-bottom:16px}
/* sign-in */
.login{min-height:100vh;display:grid;place-items:center;padding:20px}
.login form{width:min(380px,100%);background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l);padding:28px;box-shadow:var(--pop)}
.lseal{width:56px;height:56px;margin-bottom:14px}
.lseal svg{width:100%;height:100%}
.login h1{font-size:20px;margin:0 0 4px}
.login p{margin:0 0 6px;font-size:13.5px}
.login .f{margin-top:14px}
.login .btn{width:100%;justify-content:center;margin-top:20px;height:38px}
.llang{display:block;margin:14px auto 0;font-size:13px}
#mLang{font-weight:650;font-size:12.5px;min-width:42px;justify-content:center;padding:0 8px}
.av{width:24px;height:24px;border-radius:50%;background:var(--accent);color:var(--accent-ink);font-size:12px;font-weight:700;display:grid;place-items:center;line-height:1}
/* notifications */
#toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:300;max-width:min(420px,calc(100vw - 32px))}
.toast{display:flex;gap:10px;align-items:flex-start;padding:11px 14px;border-radius:var(--r-m);background:var(--ink);color:var(--surface);box-shadow:var(--pop);font-size:13.5px;animation:tIn .18s ease-out}
.toast.t-bad{background:var(--bad);color:var(--bad-ink)}
.toast.out{opacity:0;transform:translateY(6px);transition:all .22s}
.toast .i{margin-top:1px}
@keyframes tIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@media (max-width:900px){
 .app{grid-template-columns:minmax(0,1fr)}
 .side{flex-direction:row;align-items:center;border-right:0;border-bottom:1px solid var(--line);padding:8px 12px;overflow-x:auto}
 .side .sh,.sfoot{display:none}
 #trees{flex-direction:row;gap:4px}
 .tr{width:auto;flex:none;grid-template-columns:12px auto auto auto;white-space:nowrap}
 .tr .nm{max-width:170px}
 .cmdk{width:auto}.cmdk span,.cmdk kbd{display:none}
 .brand small{display:none}
 main{padding:16px 16px 40px}
 .top{padding:10px 16px}
}
@media (max-width:620px){
 .kinds{grid-template-columns:repeat(2,minmax(0,1fr))}
 .grid2{grid-template-columns:1fr}
 .row{grid-template-columns:12px minmax(0,1fr) auto 30px}
 .row .life{display:none}
 .tb .bl,.tb .chev{display:none}
 .top{gap:8px}.tb{gap:6px}
 .dhead{grid-template-columns:auto minmax(0,1fr);}
 .dhead #dmore{grid-column:2;justify-self:start}
 .seal{width:84px;height:84px}
 dl.facts{grid-template-columns:1fr;gap:2px}
 dl.facts dd{margin-bottom:8px}
}
/* phone: bottom navigation, full-screen detail, cards and sheets */
.bnav,.dbar{display:none}
td.fm{display:none}
@media (max-width:700px){
 body{font-size:15px}
 .top{padding:calc(8px + env(safe-area-inset-top)) 12px 8px;gap:8px}
 .brand small{display:none}.brand b{font-size:16.5px}
 #mNew,#mTools,#mLang,#mTheme,#mUser{display:none}
 .cmdk{width:42px;height:42px;padding:0;justify-content:center;flex:none}
 .side{padding:8px 12px;gap:6px}
 .tr{padding:8px 12px;min-height:40px;font-size:14px}
 main{padding:12px 12px calc(96px + env(safe-area-inset-bottom))}
 .tabs{display:none}
 .health{padding:14px;margin-bottom:12px;border-radius:12px}
 .htitle{margin-bottom:10px;gap:8px}
 h1{font-size:18px}
 .hleg{flex-wrap:nowrap;overflow-x:auto;margin:10px -14px 0;padding:0 14px 2px;scrollbar-width:none;-webkit-overflow-scrolling:touch}
 .hleg::-webkit-scrollbar{display:none}
 .lg{height:36px;flex:none;font-size:13.5px}
 .hbar button{pointer-events:none}
 .pane{border-radius:12px}
 .toolbar{padding:10px}
 .sbox{height:42px}
 .tree{padding:4px 6px 8px}
 .row{grid-template-columns:12px minmax(0,1fr) auto 40px;gap:10px;padding:10px 4px 10px 10px;-webkit-touch-callout:none;-webkit-user-select:none;user-select:none}
 .row .life{display:none}
 .more{width:40px;height:40px}
 .kids{margin-left:12px;padding-left:8px}
 .btn{height:40px}.btn.sm{height:36px}.btn.icon{width:40px}.btn.icon.sm{width:36px}
 input:not([type=checkbox]):not([type=file]),select{height:44px;font-size:16px}
 .tagbox input:not([type=checkbox]),.sbox input:not([type=checkbox]),.pin input:not([type=checkbox]){font-size:16px}
 input[type=checkbox]{width:20px;height:20px}
 .chk{min-height:28px}
 .presets button{height:34px;padding:0 12px}
 .segc button{height:36px}
 /* bottom navigation */
 .bnav{display:grid;grid-template-columns:repeat(5,1fr);align-items:end;position:fixed;left:0;right:0;bottom:0;z-index:35;background:color-mix(in srgb,var(--surface) 94%,transparent);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);border-top:1px solid var(--line);padding:4px 6px calc(4px + env(safe-area-inset-bottom))}
 .bnav button{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;height:54px;border:0;background:none;color:var(--muted);font-size:11.5px;font-weight:600;border-radius:12px;cursor:pointer}
 .bnav button .i{width:22px;height:22px}
 .bnav button[aria-current=true]{color:var(--accent)}
 .bnav .fab{justify-self:center;width:56px;height:56px;margin-bottom:6px;border-radius:18px;background:var(--accent);color:var(--accent-ink);box-shadow:0 8px 20px -6px color-mix(in srgb,var(--accent) 70%,transparent)}
 .bnav .fab .i{width:26px;height:26px;stroke-width:2.2}
 /* detail as a full-screen sheet */
 .detail{display:none}
 body.sheet{overflow:hidden}
 body.sheet .view:not([hidden]) .detail{display:block;position:fixed;inset:0;z-index:40;border:0;border-radius:0;overflow:auto;-webkit-overflow-scrolling:touch;max-height:none;padding-bottom:env(safe-area-inset-bottom);animation:shIn .22s cubic-bezier(.2,.7,.2,1)}
 @keyframes shIn{from{transform:translateX(24px);opacity:.4}to{transform:none;opacity:1}}
 .dbar{display:flex;align-items:center;gap:4px;position:sticky;top:0;z-index:3;background:color-mix(in srgb,var(--surface) 94%,transparent);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);border-bottom:1px solid var(--line);padding:calc(6px + env(safe-area-inset-top)) 6px 6px}
 .dbar .dbt{flex:1;min-width:0;text-align:center;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 .dbar #dback{padding:0 10px 0 4px;gap:2px}
 .dbar #dback .i{width:22px;height:22px}
 .dhead{grid-template-columns:auto minmax(0,1fr);padding:16px 16px 12px}
 .dhead .dmore{display:none}
 .seal{width:88px;height:88px}
 .dtabs{position:sticky;top:calc(53px + env(safe-area-inset-top));z-index:2;background:var(--surface);padding:0 8px}
 .dtabs .tab{flex:1;justify-content:center;padding:12px 6px;font-size:14px}
 .dbody{padding:14px 16px 28px}
 dl.facts{grid-template-columns:1fr;gap:0}
 dl.facts dt{font-size:12.5px;margin-top:10px}
 .fileln{padding:12px}
 .act .arow{flex-direction:column;align-items:stretch}
 .act .arow .btn,.act .arow select,.act .arow input:not([type=checkbox]){width:100%;justify-content:center}
 /* files and log as cards */
 .sc{max-height:none;overflow:visible}
 #files thead,#aud thead{display:none}
 #files tbody,#aud tbody{display:block}
 .txtrec{grid-template-columns:52px minmax(0,1fr) auto}
 #files tr,#aud tr{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;padding:12px 14px;border-bottom:1px solid var(--line-2)}
 #files td,#aud td{padding:0;border:0;background:none!important}
 #files td:first-child{flex:1 0 100%;font-weight:600;font-size:15px}
 #files td.fc{display:none}
 #files td.fm{display:flex;flex:1 0 100%;flex-wrap:wrap;gap:6px;margin-top:4px}
 #files td.fm a{display:inline-flex;align-items:center;gap:6px;height:36px;padding:0 10px;border:1px solid var(--line);border-radius:8px;color:var(--accent);text-decoration:none;font:600 12.5px ui-monospace,Menlo,monospace}
 #aud .link,#files .link,.facts .link{display:inline-flex;align-items:center;min-height:36px}
 #aud td.when{flex:1 0 100%;font-size:12.5px}
 #aud td:nth-child(3){font-weight:600}
 #aud td:nth-child(4){color:var(--muted);font-size:13px}
 #aud td:nth-child(5){flex:1 0 100%;font-size:13px}
 /* dialogs as full-screen sheets, confirmation and menus from the bottom */
 dialog.dlg,dialog.dlg.wide{width:100vw;max-width:100vw;height:100dvh;max-height:100dvh;margin:0;border:0;border-radius:0}
 dialog.dlg[open]{animation:sUp .22s cubic-bezier(.2,.7,.2,1)}
 @keyframes sUp{from{transform:translateY(40px);opacity:.3}to{transform:none;opacity:1}}
 .dh{padding:calc(10px + env(safe-area-inset-top)) 10px 10px 18px}
 .db{flex:1;padding:16px}
 .df{padding:10px 16px calc(10px + env(safe-area-inset-bottom));border-radius:0}
 .df .btn{flex:1;justify-content:center;height:46px}
 #dAsk{inset:auto 0 0 0;height:auto;max-height:90dvh;margin:0;border-radius:18px 18px 0 0}
 #dAsk .db{flex:none}
 #dAsk .dh{padding-top:16px}
 #dPal .plist{max-height:none;flex:1}
 #dPal .pin{padding-top:calc(10px + env(safe-area-inset-top))}
 .pfoot{display:none}
 .po{min-height:46px}
 .menu.sheet{left:0!important;right:0;top:auto!important;bottom:0;width:100%;max-width:none;border-radius:18px 18px 0 0;padding:8px 8px calc(10px + env(safe-area-inset-bottom));max-height:75dvh;overflow:auto;animation:sUp .2s cubic-bezier(.2,.7,.2,1)}
 .menu.sheet .mi{min-height:48px;font-size:15.5px;padding:10px 12px}
 .menu.sheet .mhead{font-size:13px;padding:8px 12px 6px}
 .mback{position:fixed;inset:0;z-index:199;background:rgba(6,14,13,.45)}
 #toasts{left:12px;right:12px;bottom:calc(76px + env(safe-area-inset-bottom));max-width:none}
 body.sheet #toasts{bottom:calc(16px + env(safe-area-inset-bottom))}
 .login{padding:16px;align-items:start;padding-top:calc(12vh + env(safe-area-inset-top))}
 .login .btn{height:46px}
}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
</style></head>
<body>
<section class="login" id="login" hidden>
 <form id="loginForm" autocomplete="on" novalidate>
  <div class="lseal" id="llogo"></div>
  <h1>Certifikatutfärdare</h1>
  <p class="muted" id="lmsg">Logga in för att hantera certifikat.</p>
  <div class="f"><label for="lu">Användarnamn</label><input id="lu" name="username" autocomplete="username" autocapitalize="off" spellcheck="false"></div>
  <div class="f"><label for="lp">Lösenord</label><input id="lp" name="password" type="password" autocomplete="current-password"></div>
  <div class="err" id="lerr" role="alert"></div>
  <button class="btn pri" type="submit" id="lgo">Logga in</button>
  <button class="link llang notr" type="button" id="lLang"></button>
 </form>
</section>
<div class="app" hidden>
<header class="top">
 <div class="brand"><span id="logo"></span><div><b>Certifikatutfärdare</b><small id="ver">Ansluter…</small></div></div>
 <button class="cmdk" id="cmdk" type="button"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4"/></svg><span>Sök och kör kommandon</span><kbd id="kk">Ctrl K</kbd></button>
 <div class="tb">
  <button class="btn pri" id="mNew" type="button" aria-haspopup="menu" aria-expanded="false"></button>
  <button class="btn" id="mTools" type="button" aria-haspopup="menu" aria-expanded="false"></button>
  <button class="btn" id="mLang" type="button" aria-label="Språk"></button>
  <button class="btn icon" id="mTheme" type="button" aria-haspopup="menu" aria-expanded="false" aria-label="Tema"></button>
  <button class="btn icon" id="mUser" type="button" aria-haspopup="menu" aria-expanded="false" aria-label="Konto" hidden></button>
 </div>
</header>
<aside class="side" aria-label="Träd">
 <div class="sh">Träd</div>
 <nav id="trees"></nav>
 <div class="sh" style="margin-top:14px">Publika</div>
 <nav id="ptrees"></nav>
 <div class="sfoot" id="dir"></div>
</aside>
<main>
 <section class="health" aria-label="Status för valt träd">
  <div class="htitle"><h1 id="scope">Alla träd</h1><span id="scopeMeta" class="muted"></span></div>
  <div class="hbar" id="hbar"></div>
  <div class="hleg" id="hleg"></div>
 </section>
 <div class="tabs" role="tablist" id="vtabs">
  <button class="tab" role="tab" data-v="tree" type="button"></button>
  <button class="tab" role="tab" data-v="public" type="button"></button>
  <button class="tab" role="tab" data-v="files" type="button"></button>
  <button class="tab" role="tab" data-v="log" type="button"></button>
 </div>
 <div id="vTree" class="view">
  <div class="split">
   <section class="pane">
    <div class="toolbar"><label class="sbox"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4"/></svg><input id="q" placeholder="Filtrera på namn, SAN eller serienummer" aria-label="Filtrera certifikat" autocomplete="off" spellcheck="false"></label></div>
    <div id="tree" class="tree" role="tree" aria-label="Förtroendekedja"></div>
   </section>
   <section class="pane detail" id="detail" aria-label="Detaljer"></section>
  </div>
 </div>
 <div id="vPublic" class="view" hidden>
  <section class="health" aria-label="Status för publika certifikat">
   <div class="htitle"><h1>Publika certifikat</h1><span id="pmeta" class="muted"></span></div>
   <div class="hbar" id="pbar"></div>
   <div class="hleg" id="publeg"></div>
  </section>
  <div class="split">
   <section class="pane">
    <div class="toolbar"><label class="sbox"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4"/></svg><input id="pubq" placeholder="Filtrera på domän eller utfärdare" aria-label="Filtrera publika certifikat" autocomplete="off" spellcheck="false"></label><button class="btn pri" type="button" data-act="newpub" id="pnewb"></button></div>
    <div id="publist" class="tree" role="tree" aria-label="Publika certifikat"></div>
   </section>
   <section class="pane detail" id="pdetail" aria-label="Detaljer"></section>
  </div>
 </div>
 <div id="vFiles" class="view" hidden><section class="pane"><div class="sc"><table id="files"></table></div></section></div>
 <div id="vLog" class="view" hidden><section class="pane">
  <div class="toolbar"><select id="logf" style="width:auto" aria-label="Filtrera händelser"><option value="">Alla händelser</option><option value="new">Utfärdat, importerat och signerat</option><option value="rev">Återkallelser</option><option value="del">Raderingar</option><option value="crl">CRL</option><option value="p12">PKCS#12</option><option value="pub">Publika certifikat</option><option value="svc">Tjänster</option><option value="dist">Distribution</option><option value="auth">Inloggningar</option></select><span class="muted" id="logn" style="margin-right:auto;font-size:13px"></span><button class="btn" type="button" data-act="dllog" id="dllogb"></button></div>
  <div class="sc"><table id="aud"></table></div></section></div>
</main>
</div>
<nav class="bnav" id="bnav" aria-label="Navigering">
 <button type="button" data-v="tree"><span class="bi" data-i="tree"></span><span>Kedja</span></button>
 <button type="button" data-v="public"><span class="bi" data-i="globe"></span><span>Publika</span></button>
 <button type="button" class="fab" id="bNew" aria-label="Nytt certifikat" aria-haspopup="menu"><span class="bi" data-i="plus"></span></button>
 <button type="button" data-v="log"><span class="bi" data-i="log"></span><span>Logg</span></button>
 <button type="button" id="bMore" aria-haspopup="menu"><span class="bi" data-i="more"></span><span>Mer</span></button>
</nav>
<div id="toasts" aria-live="polite"></div>

<dialog class="dlg wide" id="dNew" aria-labelledby="dNewT">
 <div class="dh"><h2 id="dNewT">Nytt certifikat</h2><button class="btn icon ghost xbtn" type="button" data-close aria-label="Stäng"></button></div>
 <div class="db">
  <div class="kinds" id="seg" role="group" aria-label="Typ av certifikat"></div>
  <div class="grid2">
   <div class="f full" id="issW"><label for="iss">Utfärdare</label><select id="iss"></select></div>
   <div class="f full"><label for="cn" id="cnL">Namn (CN)</label><input id="cn" autocomplete="off" spellcheck="false"></div>
   <div class="f full" id="sanW"><label for="sanin" id="sanL">Alternativa namn</label><div class="tagbox" id="chips"><input id="sanin" placeholder="DNS-namn, IP eller e-post. Tryck Enter" autocomplete="off" spellcheck="false"></div>
    <label class="chk" id="wcW"><input type="checkbox" id="wc"><span>Lägg även till wildcard (*.namn)<em>Du kan också skriva *.namn som CN eller som SAN.</em></span></label></div>
   <div class="f full" id="emW"><div id="emOwn"><label for="em">E-postadress för CA (valfritt)</label><input id="em" type="email" autocomplete="off"></div>
    <label class="chk" id="emIW"><input type="checkbox" id="emI"><span>Ärv e-post från utfärdande CA</span></label><p class="hint" id="emH"></p></div>
   <div class="f"><label for="org">Organisation</label><input id="org" autocomplete="off"></div>
   <div class="f"><label for="cc">Land</label><input id="cc" maxlength="2" placeholder="SE" autocomplete="off"></div>
   <div class="f"><label for="alg">Nyckel</label><select id="alg"></select></div>
   <div class="f"><label for="days">Giltighet (dagar)</label><input id="days" type="number" min="1" max="7300"></div>
   <div class="f full"><div class="presets" id="pre" role="group" aria-label="Snabbval för giltighet"></div><p class="hint" id="endd"></p></div>
   <div class="f full" id="ipW"><label class="chk" style="margin:0"><input type="checkbox" id="ips"><span>IPsec-profil<em>serverAuth och clientAuth plus ipsecIKE och ipsecEndSystem</em></span></label></div>
   <details class="opt" id="p12d"><summary>PKCS#12 vid utfärdandet (valfritt)</summary><div class="grid2"><div class="f"><label for="pw">Lösenord</label><input id="pw" type="password" autocomplete="new-password"></div><div class="f"><label for="p12f">Format</label><select id="p12f"><option value="">Modern (AES-256)</option><option value="1">Legacy (3DES och SHA-1)</option></select></div></div></details>
  </div>
  <div class="err" id="err" role="alert"></div>
 </div>
 <div class="df"><button class="btn" type="button" data-close>Avbryt</button><button class="btn pri" type="button" id="go">Skapa med openssl</button></div>
</dialog>

<dialog class="dlg wide" id="dPub" aria-labelledby="dPubT">
 <div class="dh"><h2 id="dPubT">Nytt publikt certifikat</h2><button class="btn icon ghost xbtn" type="button" data-close aria-label="Stäng"></button></div>
 <div class="db">
  <p class="lead">Certifikatet utfärdas av en publik utfärdare och godtas av webbläsare och enheter utan att du installerar någon egen rot. Domänerna måste finnas på internet. Publika certifikat fungerar som servercertifikat, inte som klientcertifikat.</p>
  <div class="grid2">
   <div class="f full"><label for="pprov">Utfärdare</label><select id="pprov"></select><p class="hint" id="pprovh"></p></div>
   <div class="f full"><label for="pdomin">Domännamn</label><div class="tagbox" id="pdoms"><input id="pdomin" placeholder="t.ex. radius.example.se. Tryck Enter" autocomplete="off" spellcheck="false" autocapitalize="off"></div><p class="hint">Första namnet blir certifikatets namn. Wildcard, t.ex. *.example.se, kräver DNS-verifiering. IP-adresser kräver profilen shortlived och HTTP-verifiering.</p><p class="hint" id="pipH" hidden></p></div>
   <div class="f full"><span class="lbl">Verifiering av domänerna</span><div class="kinds m5" id="pmeth" role="group" aria-label="Verifiering"></div></div>
   <div class="f full" id="pwebW"><label for="pweb">Webroot</label><input id="pweb" placeholder="/var/www/html" autocomplete="off" spellcheck="false"><p class="hint">Mappen som webbservern delar ut som http://domän/ på port 80. Hanteraren behöver skrivrätt i .well-known/acme-challenge.</p></div>
   <div class="f full"><p class="hint" id="pportH" style="margin:0"></p></div>
   <div class="f full" id="pstopW"><span class="lbl">Pausa under verifieringen</span><div class="stopc" id="pstop"></div><p class="hint" id="pstopH"></p></div>
   <div class="f"><label for="palg">Nyckel</label><select id="palg"><option>P-256</option><option>P-384</option><option>RSA-2048</option><option>RSA-3072</option></select></div>
   <div class="f" id="pprofW"><label for="pprof">Profil</label><select id="pprof"></select></div>
   <div class="f full"><label class="chk" style="margin:0"><input type="checkbox" id="pauto"><span>Förnya automatiskt<em id="pautoH"></em></span></label></div>
   <div class="f full" id="pagreeW"><label class="chk" style="margin:0"><input type="checkbox" id="pagree"><span>Jag godkänner utfärdarens villkor <a id="ptos" target="_blank" rel="noopener noreferrer">Läs villkoren</a></span></label></div>
   <div class="f full"><p class="hint" id="pemailH" style="margin:0"></p></div>
  </div>
  <div class="err" id="perr" role="alert"></div>
 </div>
 <div class="df"><button class="btn" type="button" data-close>Avbryt</button><button class="btn pri" type="button" id="pgo">Beställ certifikat</button></div>
</dialog>
<dialog class="dlg" id="dImp" aria-labelledby="dImpT">
 <div class="dh"><h2 id="dImpT">Importera certifikat</h2><button class="btn icon ghost xbtn" type="button" data-close aria-label="Stäng"></button></div>
 <div class="db">
  <p class="lead">Importera en CA, ett servercertifikat eller ett klientcertifikat med nyckel. Det kopplas in under rätt CA om den finns i appen, och IPsec-EKU flaggas automatiskt.</p>
  <div class="segc" id="ifmt" role="group" aria-label="Format"><button type="button" data-v="pem">PEM-filer</button><button type="button" data-v="p12">PKCS#12</button></div>
  <div id="ipem" class="stack">
   <label class="drop"><input type="file" id="icert"><span class="dz"></span><span><span class="dt">Certifikat</span><span class="dn">Välj eller släpp en fil (.pem, .crt, .cer)</span></span></label>
   <label class="drop"><input type="file" id="ikey"><span class="dz"></span><span><span class="dt">Privat nyckel</span><span class="dn">Välj eller släpp en fil (.key, .pem)</span></span></label>
   <label class="drop"><input type="file" id="ichain"><span class="dz"></span><span><span class="dt">Kedja, valfritt</span><span class="dn">Välj eller släpp en fil (.pem)</span></span></label>
   <div class="f"><label for="ikpw">Lösenord för nyckeln, om den är krypterad</label><input type="password" id="ikpw" autocomplete="off"></div>
  </div>
  <div id="ip12" class="stack">
   <label class="drop"><input type="file" id="ip12f"><span class="dz"></span><span><span class="dt">PKCS#12-fil</span><span class="dn">Välj eller släpp en fil (.p12, .pfx)</span></span></label>
   <div class="f"><label for="ip12pw">Lösenord</label><input type="password" id="ip12pw" autocomplete="off"></div>
  </div>
  <div class="f" style="margin-top:12px"><label for="ictype">Typ om certifikatet inte är en CA</label><select id="ictype"><option value="">Avgör automatiskt utifrån EKU</option><option value="server">Servercertifikat</option><option value="client">Klientcertifikat</option></select></div>
  <div class="err" id="ierr" role="alert"></div>
 </div>
 <div class="df"><button class="btn" type="button" data-close>Avbryt</button><button class="btn pri" type="button" id="igo">Importera</button></div>
</dialog>

<dialog class="dlg" id="dCsr" aria-labelledby="dCsrT">
 <div class="dh"><h2 id="dCsrT">CSR</h2><button class="btn icon ghost xbtn" type="button" data-close aria-label="Stäng"></button></div>
 <div class="db">
  <div class="segc" id="cmode" role="group" aria-label="Åtgärd"><button type="button" data-v="new">Skapa ny med nyckel</button><button type="button" data-v="imp">Importera befintlig</button></div>
  <div class="grid2">
   <div class="f full"><label for="cct">Typ</label><select id="cct"><option value="server">Servercertifikat</option><option value="client">Klientcertifikat</option></select></div>
  </div>
  <div id="cnew" class="grid2" style="margin-top:14px">
   <div class="f full"><label for="ccn">Namn (CN)</label><input id="ccn" autocomplete="off" spellcheck="false"></div>
   <div class="f full"><label for="csan">Alternativa namn (DNS, IP eller e-post), separerade med komma eller mellanslag</label><input id="csan" autocomplete="off" spellcheck="false"></div>
   <div class="f"><label for="corg">Organisation</label><input id="corg" autocomplete="off"></div>
   <div class="f"><label for="ccc">Land</label><input id="ccc" maxlength="2" placeholder="SE" autocomplete="off"></div>
   <div class="f"><label for="calg">Nyckel</label><select id="calg"><option>P-256</option><option>P-384</option><option>RSA-2048</option><option>RSA-3072</option></select></div>
   <div class="f" style="align-self:end"><label class="chk" style="margin:0 0 8px"><input type="checkbox" id="cips"><span>IPsec-profil vid signering</span></label></div>
  </div>
  <div id="cimp" class="stack" style="margin-top:14px">
   <label class="drop"><input type="file" id="cfile"><span class="dz"></span><span><span class="dt">CSR-fil</span><span class="dn">Välj eller släpp en fil (.csr, .pem)</span></span></label>
   <label class="drop"><input type="file" id="ckey"><span class="dz"></span><span><span class="dt">Privat nyckel, valfritt</span><span class="dn">Välj eller släpp en fil (.key, .pem)</span></span></label>
   <div class="f"><label for="ckpw">Lösenord för nyckeln, om den är krypterad</label><input type="password" id="ckpw" autocomplete="off"></div>
  </div>
  <div class="err" id="cerr" role="alert"></div>
 </div>
 <div class="df"><button class="btn" type="button" data-close>Avbryt</button><button class="btn pri" type="button" id="cgo">Skapa CSR</button></div>
</dialog>

<dialog class="dlg" id="dAsk" aria-labelledby="aT">
 <div class="dh"><h2 id="aT"></h2></div>
 <div class="db"><p id="aB"></p><div class="typed f" id="aTW"><label for="aIn">Skriv <b id="aName"></b> för att fortsätta</label><input id="aIn" autocomplete="off" spellcheck="false"></div></div>
 <div class="df"><button class="btn" type="button" id="aNo">Avbryt</button><button class="btn" type="button" id="aOk">Bekräfta</button></div>
</dialog>

<dialog class="dlg" id="dSudo" aria-labelledby="sT">
 <div class="dh"><h2 id="sT">Sudo-lösenord krävs</h2></div>
 <div class="db"><p id="sB"></p><div class="f"><label for="sIn" id="sL">Lösenord</label><input id="sIn" type="password" autocomplete="current-password" spellcheck="false"></div><p class="serr" id="sErr" hidden></p><p class="sinfo">Lösenordet skickas bara till sudo för den här åtgärden och sparas inte.</p></div>
 <div class="df"><button class="btn" type="button" id="sNo">Avbryt</button><button class="btn pri" type="button" id="sOk">Fortsätt</button></div>
</dialog>

<dialog class="dlg" id="dSvc" aria-labelledby="svT">
 <div class="dh"><h2 id="svT">Tjänster</h2><button class="btn icon ghost xbtn" type="button" data-close aria-label="Stäng"></button></div>
 <div class="db"><p class="sinfo" style="margin:0 0 12px">Läs om eller starta om tjänster som använder certifikaten. Konfigurationen testas först, och tjänsten lämnas orörd om testet misslyckas.</p><div class="svcl" id="svcl"></div></div>
</dialog>

<dialog class="dlg wide" id="dDist" aria-labelledby="ddT">
 <div class="dh"><h2 id="ddT">Distributionskanal</h2><button class="btn icon ghost xbtn" type="button" data-close aria-label="Stäng"></button></div>
 <div class="db">
  <p class="lead" id="ddLead"></p>
  <div class="grid2">
   <div class="f full"><label for="dn">Namn (valfritt)</label><input id="dn" placeholder="t.ex. Webbserver 2" autocomplete="off"></div>
   <div class="f"><label for="dhost">Värd</label><input id="dhost" placeholder="server.example.se" autocomplete="off" spellcheck="false" autocapitalize="off"></div>
   <div class="f"><label for="dport">Port</label><input id="dport" inputmode="numeric" value="22" autocomplete="off"></div>
   <div class="f"><label for="duser">Användare</label><input id="duser" placeholder="deploy" autocomplete="off" spellcheck="false" autocapitalize="off"></div>
   <div class="f"><label for="dkey">SSH-nyckel</label><select id="dkey"></select><p class="hint"><a href="#" id="dkeys">Hantera SSH-nycklar</a></p></div>
   <div class="f full"><span class="lbl">Metod</span><div class="segc" role="group" aria-label="Metod" id="dmeth"><button type="button" data-dm="ssh">SSH</button><button type="button" data-dm="scp">SCP</button></div><p class="hint" id="dmethH"></p></div>
   <div class="f full"><label for="ddir">Målmapp</label><input id="ddir" placeholder="/etc/ssl/example" autocomplete="off" spellcheck="false" autocapitalize="off"><p class="hint">Absolut sökväg, eller relativ till användarens hemkatalog.</p></div>
   <div class="f full"><span class="lbl">Filer och namn på målservern</span><div class="dfiles" id="dfiles"></div></div>
   <div class="f dsshonly"><label for="dmc">Rättigheter för certifikat</label><input id="dmc" value="644" inputmode="numeric" maxlength="4" autocomplete="off"></div>
   <div class="f dsshonly"><label for="dmk">Rättigheter för nyckel</label><input id="dmk" value="600" inputmode="numeric" maxlength="4" autocomplete="off"></div>
   <div class="f dsshonly"><label for="downer">Ägare (valfritt)</label><input id="downer" placeholder="root:ssl-cert" autocomplete="off" spellcheck="false"><p class="hint">Kräver sudo eller root på målservern.</p></div>
   <div class="f dsshonly" style="align-self:center"><label class="chk"><input type="checkbox" id="dsudo"><span>Skriv med sudo</span></label><p class="hint">Kräver en sudo-regel utan lösenord för användaren.</p></div>
   <div class="f full"><label for="dpost">Kommando efteråt (valfritt)</label><input id="dpost" placeholder="t.ex. sudo systemctl reload nginx" autocomplete="off" spellcheck="false"><p class="hint">Körs på målservern efter kopieringen.</p></div>
   <div class="f"><label for="dsch">Schema</label><select id="dsch"><option value="off">Av</option><option value="hourly">Varje timme</option><option value="daily">Varje dag</option><option value="weekly">Varje vecka</option></select></div>
   <div class="f" id="dtimeW"><label for="dtime">Tid</label><div style="display:flex;gap:8px"><select id="dday" style="flex:1"><option value="mon">måndag</option><option value="tue">tisdag</option><option value="wed">onsdag</option><option value="thu">torsdag</option><option value="fri">fredag</option><option value="sat">lördag</option><option value="sun">söndag</option></select><input id="dtime" type="time" value="03:15" style="flex:1"></div><p class="hint" id="dtimeH"></p></div>
   <div class="f full"><label class="chk" id="donchW"><input type="checkbox" id="donch" checked><span>Skicka automatiskt efter utfärdande och förnyelse</span></label>
    <label class="chk"><input type="checkbox" id="donly" checked><span>Schemalagda körningar bara när certifikatet har ändrats sedan förra lyckade distributionen</span></label>
    <label class="chk"><input type="checkbox" id="den" checked><span>Kanalen är aktiv</span></label></div>
  </div>
  <div class="dres" id="dtres"></div>
 </div>
 <div class="df"><button class="btn" type="button" data-close>Avbryt</button><button class="btn" type="button" id="dtest">Testa anslutning</button><button class="btn pri" type="button" id="dsave">Spara</button></div>
</dialog>

<dialog class="dlg wide" id="dKeys" aria-labelledby="dkT">
 <div class="dh"><h2 id="dkT">SSH-nycklar och distribution</h2><button class="btn icon ghost xbtn" type="button" data-close aria-label="Stäng"></button></div>
 <div class="db">
  <p class="lead">Hanteraren loggar in på målservrarna med en SSH-nyckel utan lösenord. Lägg in den publika nyckeln i ~/.ssh/authorized_keys hos användaren på varje målserver.</p>
  <div id="ktools"></div>
  <div id="klist"></div>
  <div class="act" style="border-top:0;padding-top:4px"><h3>Ny nyckel</h3>
   <div class="grid2"><div class="f full"><label for="kname">Namn</label><input id="kname" placeholder="t.ex. Distribution" autocomplete="off"></div>
   <div class="f full"><details><summary>Klistra in en befintlig privat nyckel i stället</summary><textarea id="kpriv" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" spellcheck="false" autocomplete="off"></textarea><p class="hint">Nyckeln får inte ha lösenfras. Den sparas med rättigheten 600 och visas aldrig igen.</p></details></div></div>
   <div class="arow" style="margin-top:10px"><button class="btn pri" type="button" id="knew">Skapa nyckel</button></div></div>
  <div class="act"><h3>Alla distributionskanaler</h3><div class="dsum" id="kchans"></div></div>
 </div>
</dialog>

<dialog class="dlg" id="dPal" aria-label="Sök och kommandon">
 <div class="pin"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4"/></svg><input id="pq" placeholder="Sök certifikat eller skriv ett kommando" autocomplete="off" spellcheck="false" role="combobox" aria-controls="plist" aria-expanded="true"></div>
 <div class="plist" id="plist" role="listbox"></div>
 <div class="pfoot"><span><kbd>↑</kbd> <kbd>↓</kbd> välj</span><span><kbd>Enter</kbd> kör</span><span><kbd>Esc</kbd> stäng</span></div>
</dialog>

<script>
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const KIND={root:"Rot-CA",sub:"Underordnad CA",server:"Server",client:"Klient",csr:"CSR"};
const KDESC={root:"Självsignerad toppnivå i ett nytt träd.",sub:"Utfärdar under en rot-CA.",server:"Tjänster: TLS, RADIUS, IPsec.",client:"Användare och enheter, t.ex. 802.1X."};
let DAYS={root:3650,sub:1825,server:397,client:365};
let CFG={auth:false,loggedIn:true,user:null,defaults:{org:"",cc:"SE",rootAlg:"P-384",alg:"P-256",days:DAYS,crlDays:90}};
const DRS={manual:"manuellt",schedule:"schemalagt",renewal:"efter förnyelse"};
const RS={unspecified:"Ospecificerad",keyCompromise:"Nyckel komprometterad",superseded:"Ersatt av nytt certifikat",cessationOfOperation:"Används inte längre",affiliationChanged:"Tillhörighet ändrad"};
const AL={acme_order:"Publik beställning",acme_issued:"Publikt utfärdat",acme_renewed:"Publikt förnyat",acme_renew_start:"Förnyelse startad",acme_failed:"Beställning misslyckades",acme_revoked:"Återkallat hos utfärdaren",acme_deleted:"Publikt borttaget",acme_cancel:"Beställning avbruten",acme_autorenew:"Automatisk förnyelse ändrad",acme_due:"Behöver förnyas",perm:"Rättigheter ändrade",perm_applied:"Rättigheter tillämpade",perm_pending:"Rättigheter väntar på sudo",service_reload:"Tjänst omläst",service_restart:"Tjänst omstartad",service_test_failed:"Konfigurationstest misslyckades",service_stop:"Tjänst pausad",service_start:"Tjänst startad igen",service_start_failed:"Tjänst kunde inte startas",acme_stopsvc:"Pausade tjänster ändrade",sshkey_generated:"SSH-nyckel skapad",sshkey_imported:"SSH-nyckel inklistrad",sshkey_deleted:"SSH-nyckel borttagen",hostkey_trusted:"Värdnyckel godkänd",dist_added:"Distributionskanal tillagd",dist_saved:"Distributionskanal ändrad",dist_deleted:"Distributionskanal borttagen",dist_ok:"Distribuerat",dist_failed:"Distribution misslyckades",login:"Inloggning",login_failed:"Misslyckad inloggning",logout:"Utloggning",issue:"Utfärdat",import:"Importerat",csr_new:"CSR skapad",csr_import:"CSR importerad",sign:"CSR signerad",revoke:"Återkallat",delete:"Raderat",purge:"Rensat från listan",csr_delete:"CSR raderad",delcrl:"CRL borttagen",p12:"PKCS#12 skapad",delp12:"PKCS#12 borttagen",crl:"CRL förnyad"};
const LOGG={new:["issue","import","csr_new","csr_import","sign"],rev:["revoke"],del:["delete","purge","csr_delete","delp12","delcrl"],crl:["crl","delcrl"],p12:["p12","delp12"],auth:["login","login_failed","logout"],pub:["acme_order","acme_issued","acme_renewed","acme_renew_start","acme_failed","acme_revoked","acme_deleted","acme_cancel","acme_autorenew","acme_due","perm","perm_applied","perm_pending","acme_stopsvc"],svc:["service_reload","service_restart","service_test_failed","service_stop","service_start","service_start_failed"],dist:["dist_ok","dist_failed","dist_added","dist_saved","dist_deleted","sshkey_generated","sshkey_imported","sshkey_deleted","hostkey_trusted"]};
const STAT={ok:"Giltiga",w:"Går ut snart",x:"Utgångna",r:"Återkallade",p:"Väntande CSR",d:"Raderade"};
const SCOL={ok:"var(--ok)",w:"var(--warn)",x:"var(--exp)",r:"var(--bad)",p:"var(--csr)",d:"var(--gone)"};
const FCOLS=["cert.pem","key.pem","req.csr","chain.pem","bundle.p12","crl.pem"];
const FDESC={"cert.pem":"Certifikat (PEM)","key.pem":"Privat nyckel, okrypterad","req.csr":"Certifikatbegäran","chain.pem":"Hela kedjan upp till roten","bundle.p12":"PKCS#12 med nyckel och kedja","crl.pem":"Återkallningslista"};
const CRLD=[[30,"30 dagar"],[90,"90 dagar"],[180,"180 dagar"],[365,"1 år"],[730,"2 år"],[1825,"5 år"]];
const PRE=[["30 dagar",30],["90 dagar",90],["1 år",365],["2 år",730],["5 år",1825],["10 år",3650]];
const P={plus:"M12 5v14M5 12h14",chev:"M6 9l6 6 6-6",more:"M5 12h.01M12 12h.01M19 12h.01",search:"M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
 sun:"M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M5.6 18.4 7 17M17 7l1.4-1.4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",moon:"M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z",monitor:"M3 5h18v11H3zM8 20h8M12 16v4",
 download:"M12 4v11M7 10l5 5 5-5M5 20h14",upload:"M12 16V5M7 10l5-5 5 5M5 20h14",shield:"M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z",file:"M14 3H6v18h12V7zM14 3v4h4",
 trash:"M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13",ban:"M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM5.6 5.6l12.8 12.8",refresh:"M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
 link:"M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1",x:"M6 6l12 12M18 6 6 18",check:"M5 12l5 5 9-10",copy:"M9 9h11v11H9zM5 15V4h11",
 pen:"M4 20l4-1L19 8l-3-3L5 16zM14 7l3 3",tree:"M5 4h5v5H5zM14 15h5v5h-5zM14 9.5h5v5h-5zM7.5 9v9.5H14M7.5 12H14",log:"M5 4h14v16H5zM8 8h8M8 12h8M8 16h5",folder:"M3 6h6l2 2h10v11H3z",
 tools:"M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.8-.7-.7-2.8z",alert:"M12 3l10 18H2zM12 10v5M12 18h.01",pkg:"M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10",logout:"M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",globe:"M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3z",chevl:"M15 5l-7 7 7 7",blank:""};
const ic=(n,c)=>`<svg class="i${c?" "+c:""}" viewBox="0 0 24 24" aria-hidden="true"><path d="${P[n]||""}"/></svg>`;
const esc=s=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const lsGet=k=>{try{return localStorage.getItem(k)}catch(e){return null}};
const lsSet=(k,v)=>{try{v==null?localStorage.removeItem(k):localStorage.setItem(k,v)}catch(e){}};
const isMac=/Mac|iPhone|iPad/.test(navigator.platform||navigator.userAgent),kbdK=isMac?"⌘K":"Ctrl K";
/* ---------- language (English / Swedish) ----------
   The UI source texts are Swedish. In English mode every text node and the attributes
   placeholder, title, aria-label and label are translated in the browser with TR (exact
   matches) and TRP (patterns). Server error messages are translated the same way.
   User data (certificate names, SAN, openssl output) is never translated. */
const TR={
/* frame and navigation */
"Certifikatutfärdare":"Certificate Authority","Ansluter…":"Connecting…","Kunde inte nå servern":"Could not reach the server",
"Sök och kör kommandon":"Search and run commands","Ny":"New","Verktyg":"Tools","Tema":"Theme","Konto":"Account","Språk":"Language",
"Träd":"Trees","Alla träd":"All trees","Ej kopplade certifikat":"Unlinked certificates","Väntande CSR":"Pending CSRs","Data":"Data",
"Status för valt träd":"Status of the selected tree","Förtroendekedja":"Chain of trust","Filer":"Files","Händelselogg":"Event log",
"Filtrera certifikat":"Filter certificates","Filtrera på namn, SAN eller serienummer":"Filter by name, SAN or serial number",
"Detaljer":"Details","Utgångna, återkallade eller snart utgående":"Expired, revoked or expiring soon","Inga poster":"No entries",
/* kinds, statuses, reasons */
"Rot-CA":"Root CA","Underordnad CA":"Intermediate CA","Server":"Server","Klient":"Client","CSR":"CSR",
"Självsignerad toppnivå i ett nytt träd.":"Self-signed top level of a new tree.","Utfärdar under en rot-CA.":"Issues under a root CA.",
"Tjänster: TLS, RADIUS, IPsec.":"Services: TLS, RADIUS, IPsec.","Användare och enheter, t.ex. 802.1X.":"Users and devices, e.g. 802.1X.",
"Giltig":"Valid","Går ut snart":"Expiring soon","Utgången":"Expired","Återkallad":"Revoked","Raderad":"Deleted","Väntar på signering":"Awaiting signing",
"Giltiga":"Valid","Utgångna":"Expired","Återkallade":"Revoked","Raderade":"Deleted","IPsec":"IPsec",
"Ospecificerad":"Unspecified","Nyckel komprometterad":"Key compromise","Ersatt av nytt certifikat":"Superseded","Används inte längre":"Cessation of operation","Tillhörighet ändrad":"Affiliation changed",
/* audit log */
"Utfärdat":"Issued","Importerat":"Imported","CSR skapad":"CSR created","CSR importerad":"CSR imported","CSR signerad":"CSR signed","Återkallat":"Revoked","Raderat":"Deleted",
"Rensat från listan":"Removed from list","CSR raderad":"CSR deleted","CRL borttagen":"CRL removed","PKCS#12 skapad":"PKCS#12 created","PKCS#12 borttagen":"PKCS#12 removed","CRL förnyad":"CRL renewed",
"Inloggning":"Sign-in","Misslyckad inloggning":"Failed sign-in","Utloggning":"Sign-out",
"Tid":"Time","Händelse":"Event","Namn":"Name","Av":"By","Typ":"Type","Status":"Status","Inga händelser än.":"No events yet.","Inga filer här än.":"No files here yet.","saknas":"missing",
"Alla händelser":"All events","Utfärdat, importerat och signerat":"Issued, imported and signed","Återkallelser":"Revocations","Raderingar":"Deletions","Inloggningar":"Sign-ins",
"Filtrera händelser":"Filter events","Ladda ner logg":"Download log","via överordnad CA":"via parent CA","rensa alla":"clear all","ersatte befintlig":"replaced existing","modern":"modern","legacy":"legacy",
/* tree and detail */
"Ingen CA än":"No CA yet","Skapa en rot-CA med elliptisk kurva, eller importera en CA du redan har.":"Create a root CA with an elliptic curve, or import a CA you already have.",
"Skapa rot-CA":"Create root CA","Importera befintlig CA":"Import existing CA","Det här trädet är tomt.":"This tree is empty.","Inget matchar filtret.":"Nothing matches the filter.","Rensa filter":"Clear filter",
"Rensa alla CSR":"Clear all CSRs","Inget valt":"Nothing selected",
"Välj ett certifikat i kedjan för detaljer, filer och åtgärder. Högerklicka på en rad för snabbmenyn.":"Select a certificate in the chain for details, files and actions. Right-click a row for the quick menu.",
"Fler åtgärder":"More actions","Översikt":"Overview","Åtgärder":"Actions","openssl":"openssl","importerad":"imported","E-post ärvd":"Email inherited",
"Utfärdare":"Issuer","Organisation":"Organization","E-post":"Email","Profil":"Profile","Giltigt till":"Valid until","CRL":"CRL","Serienummer":"Serial number","SHA-256":"SHA-256",
"Ej signerad":"Not signed","Självsignerad":"Self-signed","Ej kopplad, CA:n finns inte i appen":"Not linked, the CA is not in the app","IPsec, identifierad via EKU":"IPsec, identified via EKU",
"Certifikat och nycklar är borttagna.":"Certificate and keys have been removed.","Ingen skapad":"None created","Kopiera fingeravtryck":"Copy fingerprint","Kopiera":"Copy",
"Alternativa namn":"Alternative names","Utfärdat av denna CA":"Issued by this CA","e-post":"email","DNS":"DNS","IP":"IP",
"Certifikat (PEM)":"Certificate (PEM)","Privat nyckel, okrypterad":"Private key, unencrypted","Certifikatbegäran":"Certificate request","Hela kedjan upp till roten":"Full chain up to the root",
"PKCS#12 med nyckel och kedja":"PKCS#12 with key and chain","Återkallningslista":"Certificate revocation list",
"dagar kvar":"days left","dagar sedan":"days ago","raderad":"deleted","osignerad":"unsigned","återkallad":"revoked","Läser med openssl…":"Reading with openssl…",
/* actions tab */
"Utfärda från denna CA":"Issue from this CA","Servercertifikat":"Server certificate","Klientcertifikat":"Client certificate",
"Signera CSR":"Sign CSR","Certifikatet flyttas in under vald CA när det är signerat.":"The certificate moves under the selected CA once it is signed.",
"Ingen aktiv CA":"No active CA","Giltighet":"Validity","PKCS#12-lösenord, valfritt":"PKCS#12 password, optional","PKCS#12-format":"PKCS#12 format",
"Modern (AES-256)":"Modern (AES-256)","Legacy (3DES, SHA-1)":"Legacy (3DES, SHA-1)","Legacy (3DES och SHA-1)":"Legacy (3DES and SHA-1)",
"IPsec-profil":"IPsec profile","Ärv e-post från CA":"Inherit email from CA","CA:n saknar e-post":"The CA has no email","Signera":"Sign",
"PKCS#12":"PKCS#12","bundle.p12 finns. Skapa en ny för att byta lösenord eller format.":"bundle.p12 exists. Create a new one to change password or format.",
"Ingen bundle.p12 finns. Den innehåller nyckel, certifikat och hela kedjan.":"There is no bundle.p12. It contains the key, the certificate and the full chain.",
"Lösenord":"Password","Lösenord för PKCS#12":"Password for PKCS#12","Format":"Format","Skapa om":"Recreate","Skapa p12":"Create p12","Ta bort p12":"Delete p12",
"Förnya CRL":"Renew CRL","Ta bort CRL":"Delete CRL","CRL:ns giltighet":"CRL validity","Återkalla":"Revoke","Orsak":"Reason",
"Går inte att ångra. Utfärdarens crl.pem uppdateras direkt.":"Cannot be undone. The issuer's crl.pem is updated immediately.",
"Går inte att ångra. En rot-CA markeras bara som återkallad, eftersom ingen kan publicera en CRL för den.":"Cannot be undone. A root CA is only marked as revoked, since nobody can publish a CRL for it.",
"Ta bort CSR":"Delete CSR","Ta bort med filer":"Delete with files","Ta bort":"Delete","CSR:n och dess nyckel raderas direkt.":"The CSR and its key are deleted immediately.",
"Certifikat, nyckel, kedja och p12 raderas från disk. Posten blir kvar som raderad.":"Certificate, key, chain and p12 are deleted from disk. The entry stays as deleted.",
"Rensa från listan":"Remove from list","Tar bort den raderade posten helt. Händelseloggen behåller sin rad.":"Removes the deleted entry completely. The event log keeps its line.",
"30 dagar":"30 days","90 dagar":"90 days","180 dagar":"180 days","397 dagar":"397 days","1 år":"1 year","2 år":"2 years","5 år":"5 years","10 år":"10 years",
/* menus and palette */
"Utfärda servercertifikat":"Issue server certificate","Utfärda klientcertifikat":"Issue client certificate","Utfärda underordnad CA":"Issue intermediate CA",
"Signera CSR…":"Sign CSR…","Visa openssl-utskrift":"Show openssl output","Förnya CRL…":"Renew CRL…","Skapa PKCS#12…":"Create PKCS#12…","Skapa om PKCS#12…":"Recreate PKCS#12…",
"Återkalla…":"Revoke…","Ta bort CSR…":"Delete CSR…","Ta bort med filer…":"Delete with files…","Rensa från listan…":"Remove from list…",
"Nytt certifikat":"New certificate","Nytt träd (rot-CA)":"New tree (root CA)","Ny CSR":"New CSR","Importera certifikat":"Import certificate","Importera CSR":"Import CSR",
"Matcha ihop träd":"Link trees","Ladda ner händelselogg":"Download event log","Sök och kommandon":"Search and commands","Rensa alla väntande CSR":"Clear all pending CSRs",
"Ljust":"Light","Mörkt":"Dark","Följ systemet":"Follow system","Logga ut":"Sign out","Kommandon":"Commands","Certifikat":"Certificates",
"Visa förtroendekedja":"Show chain of trust","Visa filer":"Show files","Visa händelselogg":"Show event log","Ljust tema":"Light theme","Mörkt tema":"Dark theme","Följ systemets tema":"Follow system theme",
"Sök och kommandon":"Search and commands","Sök certifikat eller skriv ett kommando":"Search certificates or type a command","Inga träffar":"No matches","välj":"select","kör":"run","stäng":"close",
"English":"English","Svenska":"Svenska","Tillbaka":"Back","Kedja":"Chain","Logg":"Log","Mer":"More","Navigering":"Navigation",
/* dialogs */
"Stäng":"Close","Avbryt":"Cancel","Bekräfta":"Confirm","Skriv":"Type","för att fortsätta":"to continue","Ersätt":"Replace","Rensa":"Remove","Rensa alla":"Clear all",
"Typ av certifikat":"Certificate type","Namn (CN)":"Name (CN)","Namn (CN), t.ex. värdnamn":"Name (CN), e.g. hostname","Namn på användare eller enhet (CN)":"Name of user or device (CN)","Namn på CA (CN)":"CA name (CN)",
"Alternativa namn och IP-adresser (SAN)":"Alternative names and IP addresses (SAN)","E-post eller namn (valfritt)":"Email or name (optional)",
"DNS-namn, IP eller e-post. Tryck Enter":"DNS name, IP or email. Press Enter","Lägg även till wildcard (*.namn)":"Also add a wildcard (*.name)",
"Du kan också skriva *.namn som CN eller som SAN.":"You can also enter *.name as the CN or as a SAN.","E-postadress för CA (valfritt)":"Email address for the CA (optional)",
"Ärv e-post från utfärdande CA":"Inherit email from the issuing CA","Land":"Country","Nyckel":"Key","Giltighet (dagar)":"Validity (days)","Snabbval för giltighet":"Validity presets",
"serverAuth och clientAuth plus ipsecIKE och ipsecEndSystem":"serverAuth and clientAuth plus ipsecIKE and ipsecEndSystem","PKCS#12 vid utfärdandet (valfritt)":"PKCS#12 when issuing (optional)",
"Skapa med openssl":"Create with openssl","Skapar…":"Creating…","Skapa eller importera en CA först":"Create or import a CA first",
"Utfärdaren har ingen e-postadress.":"The issuer has no email address.","Utfärdaren har ingen e-postadress. Avmarkera för att ange en egen.":"The issuer has no email address. Untick to enter your own.",
"Importera en CA, ett servercertifikat eller ett klientcertifikat med nyckel. Det kopplas in under rätt CA om den finns i appen, och IPsec-EKU flaggas automatiskt.":"Import a CA, a server certificate or a client certificate with its key. It is linked under the right CA if that CA is in the app, and IPsec EKU is flagged automatically.",
"PEM-filer":"PEM files","Privat nyckel":"Private key","Kedja, valfritt":"Chain, optional","Lösenord för nyckeln, om den är krypterad":"Password for the key, if it is encrypted",
"PKCS#12-fil":"PKCS#12 file","Typ om certifikatet inte är en CA":"Type if the certificate is not a CA","Avgör automatiskt utifrån EKU":"Decide automatically from EKU",
"Importera":"Import","Importerar…":"Importing…","Välj eller släpp en fil (.pem, .crt, .cer)":"Choose or drop a file (.pem, .crt, .cer)","Välj eller släpp en fil (.key, .pem)":"Choose or drop a file (.key, .pem)",
"Välj eller släpp en fil (.pem)":"Choose or drop a file (.pem)","Välj eller släpp en fil (.p12, .pfx)":"Choose or drop a file (.p12, .pfx)","Välj eller släpp en fil (.csr, .pem)":"Choose or drop a file (.csr, .pem)",
"Åtgärd":"Action","Skapa ny med nyckel":"Create new with key","Importera befintlig":"Import existing","Alternativa namn (DNS, IP eller e-post), separerade med komma eller mellanslag":"Alternative names (DNS, IP or email), separated by commas or spaces",
"IPsec-profil vid signering":"IPsec profile when signing","CSR-fil":"CSR file","Privat nyckel, valfritt":"Private key, optional","Skapa CSR":"Create CSR",
/* login */
"Logga in för att hantera certifikat.":"Sign in to manage certificates.","Användarnamn":"Username","Logga in":"Sign in","Loggar in…":"Signing in…","Du är utloggad.":"You are signed out.",
"Sessionen har gått ut. Logga in igen.":"Your session has expired. Sign in again.","Fyll i användarnamn och lösenord.":"Enter username and password.",
/* confirmations and notices */
"Ersätta bundle.p12?":"Replace bundle.p12?","Ta bort bundle.p12?":"Delete bundle.p12?","Rensa alla väntande CSR?":"Clear all pending CSRs?",
"Listan över återkallade certifikat finns kvar i CA:n. Du kan skapa en ny CRL med Förnya CRL.":"The list of revoked certificates stays in the CA. You can create a new CRL with Renew CRL.",
"CSR:n och dess nyckel raderas permanent.":"The CSR and its key are deleted permanently.","Posten försvinner helt. Händelseloggen behåller sin rad.":"The entry disappears completely. The event log keeps its line.",
"CSR:n togs bort.":"The CSR was deleted.","CRL-filen togs bort.":"The CRL file was deleted.","PKCS#12-filen togs bort.":"The PKCS#12 file was deleted.",
"CSR:n signerades och flyttades in i trädet.":"The CSR was signed and moved into the tree.","Det finns inga väntande CSR.":"There are no pending CSRs.",
"CSR skapad. Signera den under Åtgärder.":"CSR created. Sign it under Actions.","CSR importerad. Signera den under Åtgärder.":"CSR imported. Sign it under Actions.",
"Inga ej kopplade certifikat kunde matchas mot en CA i appen.":"No unlinked certificates could be matched to a CA in the app.",
"Ljust tema.":"Light theme.","Mörkt tema.":"Dark theme.","Temat följer systemet.":"The theme follows the system.","Språk: English.":"Language: English.",
"Fingeravtrycket kopierades.":"The fingerprint was copied.","Utskriften kopierades.":"The output was copied.","Kopierat.":"Copied.",
"Kunde inte kopiera. Markera texten och kopiera manuellt.":"Could not copy. Select the text and copy it manually.","Ange ett lösenord för PKCS#12.":"Enter a password for PKCS#12.",
"Det finns ingen aktiv CA att signera med.":"There is no active CA to sign with.","Kunde inte nå servern. Kontrollera att ca_server.py körs.":"Could not reach the server. Check that ca_server.py is running.",
"Välj både certifikat och privat nyckel.":"Choose both a certificate and a private key.","Välj en PKCS#12-fil.":"Choose a PKCS#12 file.","Välj en CSR-fil.":"Choose a CSR file.",
"Certifikatet":"The certificate",
/* server error messages */
"Ange ett lösenord för PKCS#12":"Enter a password for PKCS#12","Ange ett namn (CN)":"Enter a name (CN)","Ange minst ett alternativt namn (SAN)":"Enter at least one alternative name (SAN)",
"Bara RSA och EC (P-256, P-384, P-521) stöds för CA":"Only RSA and EC (P-256, P-384, P-521) are supported for a CA","Bara en CA har en CRL":"Only a CA has a CRL",
"Bara raderade poster kan rensas från listan":"Only deleted entries can be removed from the list","Bara väntande CSR kan signeras":"Only pending CSRs can be signed",
"CA:n har ingen CRL":"The CA has no CRL","CSR:ns signatur är ogiltig":"The CSR signature is invalid","Certifikatet är redan raderat":"The certificate is already deleted",
"Certifikatet är redan återkallat":"The certificate is already revoked","Certifikatet är återkallat":"The certificate is revoked",
"Den privata nyckeln hör inte till CSR:n":"The private key does not belong to the CSR","Den privata nyckeln hör inte till något av certifikaten":"The private key does not belong to any of the certificates",
"Det finns ingen PKCS#12-fil":"There is no PKCS#12 file","Det här certifikatet är redan importerat":"This certificate is already imported",
"En CSR måste signeras innan PKCS#12 kan skapas":"A CSR must be signed before a PKCS#12 can be created","Fel användarnamn eller lösenord.":"Wrong username or password.",
"För stor förfrågan.":"Request too large.","Förbjudet":"Forbidden","Hittades inte":"Not found","Ingen CSR hittades i filen":"No CSR was found in the file",
"Inget certifikat hittades i filerna":"No certificate was found in the files","Inloggning krävs.":"Sign-in required.",
"Kunde inte läsa PKCS#12-filen. Kontrollera lösenordet.":"Could not read the PKCS#12 file. Check the password.",
"Kunde inte läsa den privata nyckeln. Kontrollera lösenordet och formatet.":"Could not read the private key. Check the password and the format.",
"Landskod ska vara två bokstäver":"The country code must be two letters","Namn får bara innehålla bokstäver, siffror, mellanslag och . _ @ -":"Names may only contain letters, digits, spaces and . _ @ -",
"Ogiltig JSON.":"Invalid JSON.","Ogiltig e-postadress":"Invalid email address","Ogiltigt id":"Invalid id","Okänd nyckeltyp":"Unknown key type","Okänd orsak":"Unknown reason","Okänd typ":"Unknown type",
"Privat nyckel saknas, PKCS#12 kan inte skapas":"The private key is missing, PKCS#12 cannot be created","Saknar X-Requested-With.":"Missing X-Requested-With.",
"Servercertifikat behöver minst ett alternativt namn (SAN)":"A server certificate needs at least one alternative name (SAN)","Utfärdaren har gått ut":"The issuer has expired",
"Utfärdaren har ingen e-postadress att ärva":"The issuer has no email address to inherit",
"Utfärdaren tillåter inga underordnade CA (pathlen 0). Välj en rot-CA som utfärdare":"The issuer does not allow intermediate CAs (pathlen 0). Choose a root CA as the issuer",
"Utfärdaren är inte en aktiv CA":"The issuer is not an active CA","Utfärdaren är raderad":"The issuer is deleted","Utfärdaren är återkallad eller raderad":"The issuer is revoked or deleted",
"Välj en CA som utfärdare":"Choose a CA as the issuer","Välj en PKCS#12-fil":"Choose a PKCS#12 file","Välj server eller klient":"Choose server or client",
"Inloggning krävs":"Sign-in required",
/* public certificates */
"Publika":"Public","Publika certifikat":"Public certificates","Status för publika certifikat":"Status of public certificates","Filtrera på domän eller utfärdare":"Filter by domain or issuer","Filtrera publika certifikat":"Filter public certificates","Nytt publikt certifikat":"New public certificate",
"Certifikatet utfärdas av en publik utfärdare och godtas av webbläsare och enheter utan att du installerar någon egen rot. Domänerna måste finnas på internet. Publika certifikat fungerar som servercertifikat, inte som klientcertifikat.":"The certificate is issued by a public CA and is trusted by browsers and devices without installing your own root. The domains must exist on the internet. Public certificates work as server certificates, not as client certificates.",
"Domännamn":"Domain names","t.ex. radius.example.se. Tryck Enter":"e.g. radius.example.com. Press Enter","Första namnet blir certifikatets namn. Wildcard, t.ex. *.example.se, kräver DNS-verifiering. IP-adresser kräver profilen shortlived och HTTP-verifiering.":"The first name becomes the certificate name. Wildcards, e.g. *.example.com, require DNS validation. IP addresses require the shortlived profile and HTTP validation.",
"Verifiering av domänerna":"Domain validation","Verifiering":"Validation","Webroot":"Webroot","Mappen som webbservern delar ut som http://domän/ på port 80. Hanteraren behöver skrivrätt i .well-known/acme-challenge.":"The folder the web server serves as http://domain/ on port 80. The manager needs write access to .well-known/acme-challenge.",
"Standard":"Default","Förnya automatiskt":"Renew automatically","Jag godkänner utfärdarens villkor":"I accept the CA's terms","Läs villkoren":"Read the terms","Beställ certifikat":"Order certificate","Beställer…":"Ordering…",
"DNS manuellt":"DNS, manual","DNS via Cloudflare":"DNS via Cloudflare","DNS via Loopia":"DNS via Loopia","Distributionskanal":"Distribution channel","Namn (valfritt)":"Name (optional)","t.ex. Webbserver 2":"e.g. Web server 2","Värd":"Host","Port":"Port","Användare":"User","SSH-nyckel":"SSH key","Hantera SSH-nycklar":"Manage SSH keys","Metod":"Method","Målmapp":"Target folder","Absolut sökväg, eller relativ till användarens hemkatalog.":"Absolute path, or relative to the user's home folder.","Filer och namn på målservern":"Files and names on the target server","Rättigheter för certifikat":"Certificate permissions","Rättigheter för nyckel":"Key permissions","Ägare (valfritt)":"Owner (optional)","Kräver sudo eller root på målservern.":"Requires sudo or root on the target server.","Skriv med sudo":"Write with sudo","Kräver en sudo-regel utan lösenord för användaren.":"Requires a sudo rule without password for the user.","Kommando efteråt (valfritt)":"Command afterwards (optional)","t.ex. sudo systemctl reload nginx":"e.g. sudo systemctl reload nginx","Körs på målservern efter kopieringen.":"Runs on the target server after copying.","Schema":"Schedule","Av":"Off","Varje timme":"Every hour","Varje dag":"Every day","Varje vecka":"Every week","Tid":"Time","måndag":"Monday","tisdag":"Tuesday","onsdag":"Wednesday","torsdag":"Thursday","fredag":"Friday","lördag":"Saturday","söndag":"Sunday","Skicka automatiskt efter utfärdande och förnyelse":"Send automatically after issue and renewal","Schemalagda körningar bara när certifikatet har ändrats sedan förra lyckade distributionen":"Scheduled runs only when the certificate changed since the last successful distribution","Kanalen är aktiv":"The channel is active","Testa anslutning":"Test connection","SSH-nycklar och distribution":"SSH keys and distribution","Hanteraren loggar in på målservrarna med en SSH-nyckel utan lösenord. Lägg in den publika nyckeln i ~/.ssh/authorized_keys hos användaren på varje målserver.":"The manager signs in to the target servers with an SSH key without passphrase. Add the public key to ~/.ssh/authorized_keys for the user on each target server.","Ny nyckel":"New key","t.ex. Distribution":"e.g. Distribution","Klistra in en befintlig privat nyckel i stället":"Paste an existing private key instead","Nyckeln får inte ha lösenfras. Den sparas med rättigheten 600 och visas aldrig igen.":"The key must not have a passphrase. It is stored with mode 600 and never shown again.","Skapa nyckel":"Create key","Alla distributionskanaler":"All distribution channels","Certifikat med kedja (fullchain)":"Certificate with chain (fullchain)","Privat nyckel":"Private key","Utfärdarkedja":"Issuer chain","Inget schema":"No schedule","Läser distributionskanaler…":"Loading distribution channels…","Avstängd":"Disabled","Aldrig skickad":"Never sent","Misslyckades":"Failed","Ny version att skicka":"New version to send","Uppdaterad":"Up to date","SSH med sudo":"SSH with sudo","efter förnyelse":"after renewal","Skicka certifikatets filer till andra servrar över SSH. Lägg till en kanal per målserver.":"Send the certificate's files to other servers over SSH. Add one channel per target server.","Inga distributionskanaler än.":"No distribution channels yet.","Lägg till kanal":"Add channel","Skapa SSH-nyckel först":"Create an SSH key first","Distribuera nu":"Distribute now","Testa":"Test","Redigera":"Edit","Filerna som redan finns på målservern ligger kvar.":"Files already on the target server are left in place.","Kanalen togs bort.":"The channel was removed.","Skickar…":"Sending…","Testar anslutningen…":"Testing the connection…","Godkänn ny värdnyckel":"Approve new host key","Godkänn":"Approve","Värdnyckeln godkändes inte.":"The host key was not approved.","Redigera distributionskanal":"Edit distribution channel","Ny distributionskanal":"New distribution channel","Ingen nyckel. Skapa en först":"No key. Create one first","inklistrad":"pasted","skapad här":"created here","Den publika nyckeln kopierades.":"The public key was copied.","Kopiera den publika nyckeln":"Copy the public key","Inga SSH-nycklar än.":"No SSH keys yet.","Inga kanaler än. Lägg till dem under fliken Distribution på ett certifikat.":"No channels yet. Add them under the Distribution tab of a certificate.","Den privata nyckeln raderas här. Ta också bort raden i authorized_keys på målservrarna.":"The private key is deleted here. Also remove the line from authorized_keys on the target servers.","Nyckeln togs bort.":"The key was removed.","Distribution":"Distribution","Filerna skrivs till en temporär fil och byts in, så tjänster aldrig läser en halv fil. Mappen skapas om den saknas, och sudo kan användas för mappar som ägs av root.":"The files are written to a temporary file and swapped in, so services never read half a file. The folder is created if missing, and sudo can be used for folders owned by root.","Kopierar med scp som användaren. Fungerar även för konton som bara får använda scp. Filerna behåller sina rättigheter härifrån, och mappen måste finnas.":"Copies with scp as the user. Also works for accounts limited to scp. The files keep their permissions from here, and the folder must exist.","Minuten används, till exempel 03:15 = varje timme kvart över.":"The minute is used, e.g. 03:15 = every hour at quarter past.","manuellt":"manually","schemalagt":"scheduled","SSH-nyckel skapad":"SSH key created","SSH-nyckel inklistrad":"SSH key pasted","SSH-nyckel borttagen":"SSH key removed","Värdnyckel godkänd":"Host key approved","Distributionskanal tillagd":"Distribution channel added","Distributionskanal ändrad":"Distribution channel changed","Distributionskanal borttagen":"Distribution channel removed","Distribuerat":"Distributed","Distribution misslyckades":"Distribution failed","ssh-keygen saknas. Installera paketet openssh-client":"ssh-keygen is missing. Install the openssh-client package","Det där ser inte ut som en privat SSH-nyckel":"That doesn't look like a private SSH key","Nyckeln är skyddad med en lösenfras. Ta bort lösenfrasen (ssh-keygen -p) eller skapa en ny nyckel här":"The key is protected with a passphrase. Remove the passphrase (ssh-keygen -p) or create a new key here","Kunde inte läsa den publika nyckeln":"Could not read the public key","Okänd nyckel":"Unknown key","ssh-keyscan saknas. Installera paketet openssh-client":"ssh-keyscan is missing. Install the openssh-client package","Värdnyckeln har ändrats sedan den visades. Testa anslutningen igen":"The host key changed since it was shown. Test the connection again","Ogiltigt certifikat":"Invalid certificate","Certifikatet finns inte längre":"The certificate no longer exists","Ogiltig värd":"Invalid host","Ogiltig port":"Invalid port","Ogiltigt användarnamn":"Invalid user name","Välj en SSH-nyckel":"Choose an SSH key","Ogiltig målmapp. Använd bokstäver, siffror och . _ - / +":"Invalid target folder. Use letters, digits and . _ - / +","Välj minst en fil att skicka":"Choose at least one file to send","Två filer har samma namn på målservern":"Two files have the same name on the target server","Rättigheterna ska vara tre siffror 0–7 och inte skrivbara för alla":"Permissions must be three digits 0–7 and not writable by everyone","Ägare anges som användare, användare:grupp eller :grupp":"Enter the owner as user, user:group or :group","Kommandot efteråt ska vara en rad och högst 500 tecken":"The command afterwards must be one line of at most 500 characters","Ange tiden som TT:MM":"Enter the time as HH:MM","Okänd kanal":"Unknown channel","SSH vägrar använda nyckelfilen eftersom rättigheterna är för öppna":"SSH refuses the key file because its permissions are too open","ssh saknas. Installera paketet openssh-client":"ssh is missing. Install the openssh-client package","scp saknas. Installera paketet openssh-client":"scp is missing. Install the openssh-client package","Certifikatet har inga filer att skicka":"The certificate has no files to send","Certifikatet är återkallat och skickas inte ut":"The certificate is revoked and is not sent out","PKCS#12-filen finns inte. Skapa den under Åtgärder först":"The PKCS#12 file doesn't exist. Create it under Actions first","Certifikatet har ingen privat nyckel här":"The certificate has no private key here","Certifikatet har ingen utfärdarkedja":"The certificate has no issuer chain","Distributionen pågår redan":"The distribution is already running","Oförändrat sedan förra distributionen":"Unchanged since the last distribution","sudo utan lösenord fungerar":"sudo without password works","IP-adresser kräver HTTP-verifiering":"IP addresses require HTTP validation","Certifikat med IP-adress gäller i ungefär 6 dagar och förnyas automatiskt.":"Certificates with an IP address are valid for about 6 days and renew automatically.","Utfärdaren erbjuder ingen profil för IP-adresser. Ta bort IP-adressen eller välj en annan utfärdare.":"The CA offers no profile for IP addresses. Remove the IP address or choose another CA.","IP-adresser kräver profilen shortlived. Välj den under Profil.":"IP addresses require the shortlived profile. Choose it under Profile.","Pausa under verifieringen":"Pause during validation","Pausas under verifiering":"Paused during validation","Inga":"None","Pausa tjänster under verifiering":"Pause services during validation","Spara":"Save","Inställningen har sparats.":"The setting has been saved.","Att pausa tjänsterna under verifieringen kräver root-behörighet.":"Pausing the services during validation requires root privileges.","Tjänst pausad":"Service paused","Tjänst startad igen":"Service started again","Tjänst kunde inte startas":"Service could not be started","Pausade tjänster ändrade":"Paused services changed","Gäller bara HTTP-verifiering med den inbyggda svararen":"Only applies to HTTP validation with the built-in responder","Sudo-lösenord krävs":"Sudo password required","Lösenordet skickas bara till sudo för den här åtgärden och sparas inte.":"The password is only passed to sudo for this action and is not stored.","Fortsätt":"Continue","Tjänster":"Services","Läs om eller starta om tjänster som använder certifikaten. Konfigurationen testas först, och tjänsten lämnas orörd om testet misslyckas.":"Reload or restart services that use the certificates. The configuration is tested first, and the service is left untouched if the test fails.","Aktiv":"Active","Stoppad":"Stopped","Fel":"Failed","Startar":"Starting","Läser om":"Reloading","Stoppas":"Stopping","systemctl saknas":"systemctl missing","Finns inte":"Not installed","Läs om":"Reload","Starta om":"Restart","Inga tjänster är inställda i SERVICES.":"No services are configured in SERVICES.","Läser status…":"Reading status…","Rättigheter väntar":"Permissions pending","Ägare och rättigheter":"Owner and permissions","Tillämpas direkt och igen efter varje förnyelse. Tomma fält för ägare och grupp lämnar dem oförändrade. Ändringar som kräver root frågar efter sudo-lösenord.":"Applied right away and again after every renewal. Empty owner and group fields leave them unchanged. Changes that need root ask for the sudo password.","Rättigheterna är inte tillämpade, eftersom det kräver sudo. Tillämpa dem nu.":"The permissions have not been applied because that requires sudo. Apply them now.","Certifikat och kedja":"Certificate and chain","Ägare":"Owner","Grupp":"Group","Rättigheter":"Permissions","oförändrad":"unchanged","Hanteraren kan inte läsa nyckeln med nuvarande inställning, så PKCS#12 kan inte skapas. Förnyelse fungerar ändå.":"The manager can't read the key with the current setting, so PKCS#12 can't be created. Renewal still works.","Spara och tillämpa":"Save and apply","Tillämpa nu":"Apply now","Göra nyckeln läsbar för alla?":"Make the key readable by everyone?","Spara ändå":"Save anyway","Att ändra ägare för filerna kräver root-behörighet.":"Changing the owner of the files requires root privileges.","Tjänster: läs om eller starta om":"Services: reload or restart","Nyckeln ägs av freerad, så FreeRADIUS kan läsa den.":"The key is owned by freerad, so FreeRADIUS can read it.","Fel sudo-lösenord":"Wrong sudo password","Hanteraren kan inte läsa nyckeln med nuvarande ägare och rättigheter, så PKCS#12 kan inte skapas":"The manager can't read the key with the current owner and permissions, so PKCS#12 can't be created","sudo är inte installerat. Kör hanteraren som root eller installera sudo.":"sudo is not installed. Run the manager as root or install sudo.","Okänd tjänst":"Unknown service","Åtgärden finns inte för den här tjänsten":"That action isn't available for this service","systemctl finns inte på den här datorn":"systemctl is not available on this computer","Filerna får inte vara skrivbara för alla":"The files must not be writable by everyone","Ogiltiga rättigheter":"Invalid permissions","Rättigheter ändrade":"Permissions changed","Rättigheter tillämpade":"Permissions applied","Rättigheter väntar på sudo":"Permissions waiting for sudo","Tjänst omläst":"Service reloaded","Tjänst omstartad":"Service restarted","Konfigurationstest misslyckades":"Configuration test failed","sudo krävs":"sudo required","Sökvägar på servern":"Paths on the server","Mapp":"Folder","Nyckel":"Key","Certifikat":"Certificate","Symbolisk länk":"Symbolic link","Tjänst":"Service","Skapa länkarna":"Create the links","I server-blocket":"In the server block","I VirtualHost-blocket":"In the VirtualHost block","I mods-available/eap, under tls-config tls-common":"In mods-available/eap, under tls-config tls-common","Efter varje förnyelse":"After each renewal","Kopiera kommandona":"Copy the commands","Kopiera konfigurationen":"Copy the configuration","Kopiera kommandot":"Copy the command","Kontrollera att freerad kan läsa nyckeln":"Check that freerad can read the key","Kopiera sökvägen":"Copy the path","Sökvägen kopierades.":"Path copied.","Filerna skrivs om på samma sökväg vid varje förnyelse, så länkarna pekar alltid på det aktuella certifikatet. Tjänsten behöver läsas om efter förnyelsen för att börja använda det.":"The files are rewritten at the same path on every renewal, so the links always point to the current certificate. The service needs to be reloaded after renewal to start using it.","Automatiskt via Loopias API. Fungerar för wildcard.":"Automatic via the Loopia API. Works for wildcards.","Sätt LOOPIA_API_USER och LOOPIA_API_PASSWORD överst i filen":"Set LOOPIA_API_USER and LOOPIA_API_PASSWORD at the top of the file","LOOPIA_API_USER och LOOPIA_API_PASSWORD saknas överst i filen":"LOOPIA_API_USER and LOOPIA_API_PASSWORD are missing at the top of the file","Loopia: oväntat svar från API:t":"Loopia: unexpected response from the API","Loopia: för många anrop, försök igen om en stund":"Loopia: too many requests, try again in a while","Loopia: ogiltiga uppgifter":"Loopia: invalid data","Loopia: okänt fel":"Loopia: unknown error","HTTP via webroot":"HTTP via webroot","HTTP på port 80":"HTTP on port 80",
"Du lägger in en TXT-post själv. Fungerar för wildcard.":"You add a TXT record yourself. Works for wildcards.","Automatiskt via Cloudflares API. Fungerar för wildcard.":"Automatic via the Cloudflare API. Works for wildcards.","Filer läggs i en mapp som din webbserver delar ut på port 80.":"Files are placed in a folder your web server serves on port 80.","Hanteraren svarar själv på port 80 under verifieringen.":"The manager answers on port 80 itself during validation.",
"Väntar på DNS":"Awaiting DNS","Beställer":"Ordering","Verifierar":"Validating","Utfärdar":"Issuing","Misslyckades":"Failed","Avbruten":"Cancelled","Förnyelse misslyckades":"Renewal failed","Behöver förnyas":"Needs renewal","Pågår":"In progress","Fel eller återkallade":"Failed or revoked",
"Väntar på dig, behöver förnyas eller har fel":"Waiting for you, needs renewal or has errors","Förnyas automatiskt":"Renews automatically","Auto":"Auto","Test":"Test","Publikt certifikat":"Public certificate","Publikt":"Public",
"Inga publika certifikat än":"No public certificates yet","Beställ ett gratis certifikat från Let's Encrypt eller en annan publik utfärdare. Domänen måste finnas på internet.":"Order a free certificate from Let's Encrypt or another public CA. The domain must exist on the internet.","Inga publika certifikat":"No public certificates",
"Välj ett publikt certifikat för detaljer, filer och åtgärder.":"Select a public certificate for details, files and actions.","Senast utfärdat":"Last issued","Förnyelse":"Renewal","Manuellt, med nya TXT-poster":"Manually, with new TXT records","Manuellt":"Manually","Domäner":"Domains","wildcard":"wildcard",
"Certifikat med mellanliggande certifikat (fullchain)":"Certificate with intermediate certificates (fullchain)","Historik":"History",
"Lägg in TXT-posterna":"Add the TXT records","Skapa den här TXT-posten hos din DNS-leverantör och tryck sedan Fortsätt verifieringen.":"Create this TXT record at your DNS provider and then press Continue validation.",
"Skapa de här TXT-posterna hos din DNS-leverantör och tryck sedan Fortsätt verifieringen. Har två poster samma namn ska båda finnas samtidigt.":"Create these TXT records at your DNS provider and then press Continue validation. If two records share a name, both must exist at the same time.",
"Värde":"Value","TXT, TTL 60–300 sekunder":"TXT, TTL 60–300 seconds","I DNS":"In DNS","Inte kontrollerad":"Not checked","Syns":"Visible","Syns inte än":"Not visible yet","Kopiera namnet":"Copy the name","Kopiera värdet":"Copy the value",
"Kontrollera DNS":"Check DNS","Fortsätt verifieringen":"Continue validation","Avbryt beställningen":"Cancel the order","Verifierar domänerna":"Validating the domains","Utfärdar certifikatet":"Issuing the certificate",
"TXT-posterna skapas i Cloudflare och kontrolleras i DNS innan utfärdaren verifierar. Det kan ta några minuter.":"The TXT records are created in Cloudflare and checked in DNS before the CA validates. This can take a few minutes.","Utfärdaren kontrollerar TXT-posterna.":"The CA is checking the TXT records.",
"Förnyelsen misslyckades":"The renewal failed","Beställningen misslyckades":"The order failed","Försök igen":"Try again","Beställningen avbröts":"The order was cancelled","Inget certifikat utfärdades. Du kan försöka igen eller ta bort posten.":"No certificate was issued. You can try again or delete the entry.",
"Dags att förnya":"Time to renew","Certifikatet förnyas inte automatiskt eftersom DNS-posterna läggs in manuellt. Förnya nu och lägg in de nya TXT-posterna.":"The certificate is not renewed automatically because the DNS records are added manually. Renew now and add the new TXT records.","Förnya certifikatet innan det går ut.":"Renew the certificate before it expires.","Förnya nu":"Renew now",
"Ett nytt certifikat beställs med samma domäner. Du får nya TXT-poster att lägga in.":"A new certificate is ordered for the same domains. You will get new TXT records to add.","Ett nytt certifikat beställs med samma domäner och verifieringssätt.":"A new certificate is ordered with the same domains and validation method.",
"Automatisk förnyelse":"Automatic renewal","Går inte med manuell DNS-verifiering. Du får en markering när det är dags att förnya.":"Not possible with manual DNS validation. You will see a marker when it is time to renew.","Förnyas när utfärdaren föreslår det, annars när en tredjedel av giltighetstiden återstår.":"Renews when the CA suggests it, otherwise when a third of the lifetime remains.",
"Återkalla hos utfärdaren":"Revoke at the CA","Går inte att ångra. Tjänster som använder certifikatet slutar fungera tills de får ett nytt.":"Cannot be undone. Services using the certificate stop working until they get a new one.","Certifikat, nyckel och historik tas bort från hanteraren. Certifikatet återkallas inte hos utfärdaren.":"Certificate, key and history are removed from the manager. The certificate is not revoked at the CA.",
"Alla TXT-poster syns i DNS.":"All TXT records are visible in DNS.","Alla TXT-poster syns inte än. Det kan ta några minuter.":"Not all TXT records are visible yet. It can take a few minutes.","Verifieringen har startat.":"Validation has started.","Avbryta beställningen?":"Cancel the order?",
"Inget certifikat utfärdas. Du kan ta bort TXT-posterna hos din DNS-leverantör.":"No certificate is issued. You can remove the TXT records at your DNS provider.","Beställningen avbröts.":"The order was cancelled.","En ny beställning har startat.":"A new order has started.",
"Automatisk förnyelse påslagen.":"Automatic renewal turned on.","Automatisk förnyelse avslagen.":"Automatic renewal turned off.","Beställningen har skickats. Följ förloppet i detaljvyn.":"The order has been sent. Follow the progress in the detail view.",
"Visa TXT-posterna":"Show the TXT records","Återkalla hos utfärdaren…":"Revoke at the CA…","Ta bort…":"Delete…","Visa publika certifikat":"Show public certificates",
"Hämtar uppgifter från utfärdaren…":"Fetching details from the CA…","Det finns redan ett ACME-konto hos utfärdaren.":"An ACME account already exists at this CA.","Ett ACME-konto skapas vid första beställningen.":"An ACME account is created with the first order.","Egen ACME-server":"Custom ACME server",
"Ingen kontaktadress är inställd. Sätt ACME_EMAIL överst i filen för att få viktiga meddelanden från utfärdaren.":"No contact address is set. Set ACME_EMAIL at the top of the file to receive important notices from the CA.",
"Manuell DNS-verifiering kan inte förnyas automatiskt. Du får en markering när det är dags.":"Manual DNS validation cannot be renewed automatically. You will see a marker when it is time.","Sätt CLOUDFLARE_API_TOKEN överst i filen":"Set CLOUDFLARE_API_TOKEN at the top of the file","Wildcard kräver DNS-verifiering":"Wildcards require DNS validation",
"Ange minst ett domännamn.":"Enter at least one domain name.","Godkänn utfärdarens villkor för att skapa ett ACME-konto.":"Accept the CA's terms to create an ACME account.",
"Publik beställning":"Public order","Publikt utfärdat":"Public certificate issued","Publikt förnyat":"Public certificate renewed","Förnyelse startad":"Renewal started","Beställning misslyckades":"Order failed","Återkallat hos utfärdaren":"Revoked at the CA","Publikt borttaget":"Public certificate deleted","Beställning avbruten":"Order cancelled","Automatisk förnyelse ändrad":"Automatic renewal changed",
"på":"on","av":"off","auto":"auto",
"Certifikatet bearbetas redan":"The certificate is already being processed","Okänt verifieringssätt":"Unknown validation method","Okänd utfärdare":"Unknown CA","ACME_CUSTOM_DIRECTORY saknas överst i filen":"ACME_CUSTOM_DIRECTORY is missing at the top of the file","Ogiltig profil":"Invalid profile",
"CLOUDFLARE_API_TOKEN saknas överst i filen":"CLOUDFLARE_API_TOKEN is missing at the top of the file","Godkänn utfärdarens villkor för att skapa ett ACME-konto":"Accept the CA's terms to create an ACME account","Ange minst ett domännamn":"Enter at least one domain name","Högst 100 domännamn per certifikat":"At most 100 domain names per certificate",
"Ange webroot som en absolut sökväg, t.ex. /var/www/html":"Enter the webroot as an absolute path, e.g. /var/www/html","Certifikatet väntar inte på DNS":"The certificate is not waiting for DNS","Det finns ingen beställning att avbryta":"There is no order to cancel","Manuell DNS-verifiering kan inte förnyas automatiskt":"Manual DNS validation cannot be renewed automatically",
"Det finns inget giltigt certifikat att återkalla":"There is no valid certificate to revoke","Vänta tills beställningen är klar eller avbruten":"Wait until the order is finished or cancelled","Det finns inget certifikat ännu":"There is no certificate yet","Okänt anrop":"Unknown request","Utfärdaren skickade ingen nonce":"The CA sent no nonce",
"ACME-katalogen svarade inte med JSON":"The ACME directory did not respond with JSON","Utfärdaren kräver EAB-nycklar. Fyll i ACME_EAB överst i filen":"The CA requires EAB keys. Fill in ACME_EAB at the top of the file","Utfärdaren skickade inget certifikat":"The CA sent no certificate","Avbröts när servern startades om. Försök igen":"Interrupted when the server restarted. Try again",
};
const TRK={server:"server",klient:"client"};
let _trl=null;const TRL=()=>_trl||(_trl=Object.fromEntries(Object.entries(TR).map(([k,v])=>[k.toLowerCase(),v])));
const pl=(n,one,many)=>n+" "+(+n===1?one:many);
const TRP=[
 [/^Automatiskt, omkring (\S+)$/,"Automatically, around $1"],[/^rekommenderas från (\S+)$/,"recommended from $1"],[/^profil (.+)$/,"profile $1"],[/^giltigt till (\S+)$/,"valid until $1"],[/^\+(\d+) domäner$/,"+$1 domains"],
 [/^(\d+) certifikat, (\d+) förnyas automatiskt$/,r=>pl(r[1],"certificate","certificates")+", "+r[2]+" renew automatically"],
 [/^Hanteraren svarar på port (\d+) medan verifieringen pågår\.$/,"The manager answers on port $1 while validation is in progress."],[/^Verifieringsfilerna ligger i (.+) under verifieringen\.$/,"The validation files are in $1 during validation."],
 [/^Certifikatet för (.+) utfärdades\.$/,"The certificate for $1 was issued."],[/^Beställningen för (.+) misslyckades\.$/,"The order for $1 failed."],[/^Lägg in TXT-posterna för (.+)\.$/,"Add the TXT records for $1."],
 [/^(.+) återkallades hos utfärdaren\.$/,"$1 was revoked at the CA."],[/^(.+) togs bort\.$/,"$1 was deleted."],
 [/^Certifikatet återkallas hos (.+?)\. Orsak: (.+?)\. Det går inte att ångra\.$/,r=>"The certificate is revoked at "+tr(r[1])+". Reason: "+tr(r[2])+". It cannot be undone."],
 [/^(.+) \(kräver EAB-nycklar\)$/,r=>tr(r[1])+" (requires EAB keys)"],[/^(.+) \(inte inställd\)$/,r=>tr(r[1])+" (not configured)"],
 [/^Port (\d+) måste vara ledig på den här datorn och nåbar från internet för alla domänerna\.$/,"Port $1 must be free on this computer and reachable from the internet for all the domains."],[/^Kontaktadress för kontot: (.+)$/,"Contact address for the account: $1"],
 [/^Ogiltigt domännamn: (.+)$/,"Invalid domain name: $1"],[/^(.+) är inte ett publikt domännamn\. Publika utfärdare kan bara verifiera domäner på internet$/,"$1 is not a public domain name. Public CAs can only validate domains on the internet"],
 [/^Wildcard \((.+)\) kräver DNS-verifiering$/,"A wildcard ($1) requires DNS validation"],[/^(.+) kräver EAB-nycklar\. Fyll i ACME_EAB överst i filen$/,r=>tr(r[1])+" requires EAB keys. Fill in ACME_EAB at the top of the file"],
 [/^Webroot-mappen (.+) finns inte$/,"The webroot folder $1 does not exist"],[/^Kunde inte nå (.+?): (.+)$/,"Could not reach $1: $2"],[/^ACME-katalogen svarade med fel (\d+)$/,"The ACME directory responded with error $1"],
 [/^Utfärdaren erbjuder inte (\S+) för (.+)$/,"The CA does not offer $1 for $2"],[/^Kunde inte lyssna på port (\d+): (.+?)\. Starta med behörighet för låga portar eller välj webroot$/,"Could not listen on port $1: $2. Start with permission for low ports or choose webroot"],
 [/^TXT-posterna skapas hos Loopia och kontrolleras på Loopias namnservrar innan utfärdaren verifierar\. Loopia publicerar ändringar med fördröjning, så det kan ta upp till (\d+) minuter\.$/,"The TXT records are created at Loopia and checked on Loopia's name servers before the CA validates. Loopia publishes changes with a delay, so this can take up to $1 minutes."],[/^Loopia: fel användare\/lösenord eller saknad behörighet för (.+)$/,"Loopia: wrong user/password or missing permission for $1"],[/^Domänen för (.+) finns inte i Loopia-kontot$/,"The domain for $1 is not in the Loopia account"],[/^Loopia: HTTP (\d+)$/,"Loopia: HTTP $1"],
 [/^Nyckeln kan läsas av gruppen (.+)\. Användaren freerad måste vara medlem i den gruppen\.$/,"The key can be read by the group $1. The freerad user must be a member of that group."],[/^Nyckeln kan bara läsas av användaren (.+?)\. FreeRADIUS läser filerna som användaren freerad\. Sätt PUBLIC_KEY_GROUP överst i filen, till exempel till ssl-cert, så att freerad får läsrätt\.$/,"Only the user $1 can read the key. FreeRADIUS reads the files as the user freerad. Set PUBLIC_KEY_GROUP at the top of the file, for example to ssl-cert, so freerad gets read access."],
 [/^Mappen (.+?) går inte att passera för andra användare, så freerad kommer inte åt filerna via länken\. Ge mappen sökbehörighet \(sudo chmod o\+x (.+?)\) eller flytta CA_DIR, till exempel till (.+)\.$/,"The folder $1 can't be passed through by other users, so freerad can't reach the files through the link. Make the folder searchable (sudo chmod o+x $2) or move CA_DIR, for example to $3."],
 [/^Lösenord för (.*)$/,"Password for $1"],[/^Att läsa om (.+) kräver root-behörighet\.$/,"Reloading $1 requires root privileges."],[/^Att starta om (.+) kräver root-behörighet\.$/,"Restarting $1 requires root privileges."],
 [/^(.+) kör inte efter åtgärden \((.+)\)\.$/,"$1 is not running after the action ($2)."],[/^(.+) lästes om\.$/,"$1 was reloaded."],[/^(.+) startades om\.$/,"$1 was restarted."],[/^Läs om (\S+)$/,"Reload $1"],[/^Starta om (\S+)$/,"Restart $1"],
 [/^Rättigheterna för (.+) har tillämpats\.$/,"The permissions for $1 have been applied."],[/^Rättigheterna ska anges som tre siffror 0–7, till exempel (\d+)\.?$/,"Enter the permissions as three digits 0–7, for example $1."],
 [/^Med (\d+) kan alla användare på datorn läsa den privata nyckeln för (.+)\.$/,"With $1, every user on the computer can read the private key for $2."],
 [/^Nyckeln har gruppen (.+?)\. Användaren freerad måste vara medlem i den gruppen, annars ange freerad som ägare eller grupp under Åtgärder\.$/,"The key has the group $1. The freerad user must be a member of that group, otherwise set freerad as owner or group under Actions."],
 [/^Nyckeln kan bara läsas av ägaren (.*?)\. FreeRADIUS läser filerna som användaren freerad\. Ange freerad som ägare eller grupp för nyckeln under Åtgärder\.$/,"Only the owner $1 can read the key. FreeRADIUS reads the files as the user freerad. Set freerad as owner or group for the key under Actions."],
 [/^Användaren (.+) får inte köra (.+) med sudo$/,"The user $1 is not allowed to run $2 with sudo"],[/^Användaren (.+) finns inte$/,"The user $1 does not exist"],[/^Gruppen (.+) finns inte$/,"The group $1 does not exist"],[/^Ogiltigt namn: (.+)$/,"Invalid name: $1"],
 [/^Programmet (.+) finns inte på den här datorn$/,"The program $1 is not installed on this computer"],[/^Tjänsten (.+) finns inte på den här datorn$/,"The service $1 is not installed on this computer"],[/^(.+) svarade inte inom (\d+) sekunder$/,"$1 did not respond within $2 seconds"],
 [/^Konfigurationstestet misslyckades, (.+?) lämnades orörd: ([\s\S]*)$/,"The configuration test failed, $1 was left untouched: $2"],
 [/^Tjänster som kör stoppas medan hanteraren behöver port (\d+) och startas igen direkt efteråt, även vid automatisk förnyelse\.$/,"Running services are stopped while the manager needs port $1 and started again right after, also at automatic renewal."],
 [/^Tjänster som kör stoppas medan hanteraren svarar på port (\d+) och startas igen direkt efteråt, även vid automatisk förnyelse\. Utan root krävs sudo-lösenord vid förnyelse från panelen, och för automatisk förnyelse en sudo-regel utan lösenord\.$/,"Running services are stopped while the manager answers on port $1 and started again right after, also at automatic renewal. Without root, renewing from the panel asks for the sudo password, and automatic renewal needs a sudo rule without password."],
 [/^Automatisk förnyelse kunde inte pausa tjänsterna utan lösenord: ([\s\S]+?)\. Förnya här och ange sudo-lösenordet, eller kör hanteraren som root\.$/,"Automatic renewal could not pause the services without a password: $1. Renew here and enter the sudo password, or run the manager as root."],
 [/^(.+) kunde inte pausas: sudo kräver lösenord\. Förnya från panelen eller kör hanteraren som root$/,"$1 could not be paused: sudo requires a password. Renew from the panel or run the manager as root"],
 [/^(.+) kunde inte pausas: (.+)$/,"$1 could not be paused: $2"],[/^(.+) kunde inte startas igen: (.+)$/,"$1 could not be started again: $2"],
 [/^HTTP på port (\d+)$/,"HTTP on port $1"],[/^Hanteraren svarar själv på port (\d+) under verifieringen\.$/,"The manager answers on port $1 itself during validation."],
 [/^Profilen (\S+) valdes eftersom certifikatet innehåller en IP-adress\. Certifikatet gäller i ungefär 6 dagar och förnyas automatiskt\.$/,"The $1 profile was chosen because the certificate contains an IP address. The certificate is valid for about 6 days and renews automatically."],
 [/^IP-adressen (\S+) kan bara verifieras med HTTP, inte DNS$/,"The IP address $1 can only be validated over HTTP, not DNS"],[/^IP-adressen (\S+) kräver profilen shortlived$/,"The IP address $1 requires the shortlived profile"],
 [/^(\S+) är inte en publik IP-adress\. Publika utfärdare kan bara verifiera adresser som nås från internet$/,"$1 is not a public IP address. Public CAs can only validate addresses reachable from the internet"],
 [/^Varje timme, minut (\d+)$/,"Every hour at minute $1"],[/^Varje dag kl\. (.+)$/,"Every day at $1"],[/^Varje (måndag|tisdag|onsdag|torsdag|fredag|lördag|söndag) kl\. (.+)$/,r=>"Every "+TR[r[1]]+" at "+r[2]],
 [/^senast skickad (.+)$/,"last sent $1"],[/^nästa (.+)$/,"next $1"],[/^(.+) saknas på den här datorn\. Installera paketet openssh-client\.$/,"$1 missing on this computer. Install the openssh-client package."],
 [/^Ta bort kanalen till (.+)\?$/,"Remove the channel to $1?"],[/^Skickat till (.+)\.$/,"Sent to $1."],[/^Värdnyckeln för (.+) har ändrats$/,"The host key for $1 has changed"],
 [/^Godkänn bara om du vet att servern har installerats om eller fått nya nycklar\. Annars kan någon försöka avlyssna anslutningen\. Ny nyckel: (.+)$/,"Only approve if you know the server was reinstalled or got new keys. Otherwise someone may be trying to intercept the connection. New key: $1"],
 [/^Godkänn värdnyckel för (.+)\?$/,"Approve the host key for $1?"],[/^Hanteraren har inte anslutit till (.+?) förut\. Jämför fingeravtrycket med servern \(ssh-keygen -lf \/etc\/ssh\/ssh_host_ed25519_key\.pub\)\. (.+)$/,"The manager hasn't connected to $1 before. Compare the fingerprint with the server (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). $2"],
 [/^Skickar filerna för (.+) till en annan server över SSH\.$/,"Sends the files for $1 to another server over SSH."],[/^Kanalen till (.+) sparades\.$/,"The channel to $1 was saved."],[/^Ta bort nyckeln (.+)\?$/,"Remove the key $1?"],
 [/^Nyckeln (.+) skapades\. Kopiera den publika nyckeln till målservern\.$/,"The key $1 was created. Copy the public key to the target server."],
 [/^Nyckeln kunde inte läsas: (.+)$/,"The key could not be read: $1"],[/^ssh-keygen misslyckades: (.+)$/,"ssh-keygen failed: $1"],[/^Nyckeln används av (\d+) distributionskanal\(er\)\. Byt nyckel i dem först$/,"The key is used by $1 distribution channel(s). Change their key first"],
 [/^Kunde inte hämta värdnyckeln från (.+?)\. Kontrollera adress, port och brandvägg$/,"Could not fetch the host key from $1. Check address, port and firewall"],[/^Kunde inte hämta värdnyckeln från (\S+): (.+)$/,"Could not fetch the host key from $1: $2"],
 [/^Ogiltigt filnamn: (.+)$/,"Invalid file name: $1"],[/^Värdnyckeln för (.+) har ändrats\. Testa anslutningen och godkänn den nya nyckeln om ändringen är väntad$/,"The host key for $1 has changed. Test the connection and approve the new key if the change is expected"],
 [/^Värdnyckeln för (.+) är inte godkänd\. Testa anslutningen för att se och godkänna den$/,"The host key for $1 is not approved. Test the connection to see and approve it"],
 [/^Inloggningen nekades för (.+)\. Lägg in den publika nyckeln i ~\/\.ssh\/authorized_keys hos (.+)$/,"Sign-in was refused for $1. Add the public key to ~/.ssh/authorized_keys for $2"],
 [/^sudo på (.+) kräver lösenord\. Lägg in en NOPASSWD-regel för (.+) eller använd en mapp användaren får skriva i$/,"sudo on $1 requires a password. Add a NOPASSWD rule for $2 or use a folder the user can write to"],
 [/^Kunde inte ansluta till (\S+): (.+)$/,"Could not connect to $1: $2"],[/^Kopieringen av (.+?) misslyckades(?:: ([\s\S]*))?$/,r=>"Copying "+r[1]+" failed"+(r[2]?": "+r[2]:"")],[/^Skrivningen av (.+?) misslyckades(?:: ([\s\S]*))?$/,r=>"Writing "+r[1]+" failed"+(r[2]?": "+r[2]:"")],
 [/^Kommandot efteråt misslyckades(?:: ([\s\S]*))?$/,r=>"The command afterwards failed"+(r[1]?": "+r[1]:"")],[/^Inloggningen misslyckades(?:: ([\s\S]*))?$/,r=>"Sign-in failed"+(r[1]?": "+r[1]:"")],[/^(.+) misslyckades \(slutkod (\d+)\)$/,"$1 failed (exit code $2)"],
 [/^Hanteraren kan inte läsa (.+) med nuvarande ägare och rättigheter$/,"The manager can't read $1 with the current owner and permissions"],[/^(\S+\.pem) saknas$/,"$1 is missing"],
 [/^Inloggad som (.+) på (.+)$/,"Signed in as $1 on $2"],[/^(.+) finns och är skrivbar$/,"$1 exists and is writable"],[/^(.+) finns men är inte skrivbar för (.+?)\. Använd SSH-metoden med sudo eller en annan mapp$/,"$1 exists but is not writable for $2. Use the SSH method with sudo or another folder"],
 [/^(.+) finns men är inte skrivbar för (.+)$/,"$1 exists but is not writable for $2"],[/^(.+) finns inte och skapas vid första distributionen$/,"$1 doesn't exist and is created at the first distribution"],[/^(.+) finns inte\. Skapa mappen eller använd SSH-metoden$/,"$1 doesn't exist. Create the folder or use the SSH method"],
 [/^sudo kräver lösenord för (.+)\. Lägg in en NOPASSWD-regel$/,"sudo requires a password for $1. Add a NOPASSWD rule"],[/^Kommando: (.+)$/,"Command: $1"],
 [/^Kunde inte skriva till (.+?): (.+)$/,"Could not write to $1: $2"],[/^Hittade ingen Cloudflare-zon för (.+)\. Kontrollera att token har åtkomst till zonen$/,"No Cloudflare zone was found for $1. Check that the token has access to the zone"],
 [/^TXT-posterna syntes inte i DNS inom (\d+) sekunder$/,"The TXT records did not appear in DNS within $1 seconds"],[/^Utfärdaren svarade inte i tid \((verifiering|utfärdande)\)$/,r=>"The CA did not respond in time ("+(r[1]==="verifiering"?"validation":"issuance")+")"],
 [/^Verifieringen av (.+?) misslyckades: (.+)$/,"Validation of $1 failed: $2"],[/^Beställningen blev (\S+): (.*)$/,"The order became $1: $2"],
 [/^(\d+) poster, varav (\d+) CA$/,r=>pl(r[1],"entry","entries")+", including "+pl(r[2],"CA","CAs")],[/^(\d+) poster?$/,r=>pl(r[1],"entry","entries")],
 [/^(\d+) händelser?$/,r=>pl(r[1],"event","events")],[/^Visar (\d+) av (\d+)$/,"Showing $1 of $2"],
 [/^(\d+) CSR väntar på signering\. Markera en för att signera den\.$/,r=>pl(r[1],"CSR is","CSRs are")+" awaiting signing. Select one to sign it."],
 [/^Visa (.+), (\d+) st$/,r=>"Show "+(TRL()[r[1]]||r[1]).toLowerCase().replace("csrs","CSRs")+", "+r[2]],
 [/^(.+), importerad$/,r=>tr(r[1])+", imported"],[/^till (\d{4}-\d\d-\d\d)$/,"until $1"],[/^raderad (\d{4}-\d\d-\d\d)$/,"deleted $1"],[/^återkallad (\d{4}-\d\d-\d\d)$/,"revoked $1"],
 [/^väntar på signering$/,"awaiting signing"],[/^under (.+)$/,"under $1"],[/^(\d+) SAN$/,"$1 SAN"],
 [/^CSR för (server|klient)certifikat$/,r=>"CSR for a "+TRK[r[1]]+" certificate"],
 [/^(\d+) dagar kvar$/,"$1 days left"],[/^gick ut för (\d+) dagar sedan$/,r=>"expired "+pl(r[1],"day","days")+" ago"],[/^(\d+) dagar$/,r=>pl(r[1],"day","days")],
 [/^Giltig till (\d{4}-\d\d-\d\d)$/,"Valid until $1"],[/^ärvd från (.+)$/,"inherited from $1"],[/^från (.+)$/,"from $1"],
 [/^Öppnar formuläret med (.+) förvald som utfärdare\.$/,"Opens the form with $1 preselected as the issuer."],
 [/^Nuvarande CRL gäller till (\S+)\. Lägg ut den nya crl\.pem på RADIUS-servern eller gatewayen efter varje ändring\.$/,"The current CRL is valid until $1. Publish the new crl.pem on the RADIUS server or gateway after every change."],
 [/^Ingen CRL skapad än\. Lägg ut den nya crl\.pem på RADIUS-servern eller gatewayen efter varje ändring\.$/,"No CRL created yet. Publish the new crl.pem on the RADIUS server or gateway after every change."],
 [/^Certifikat, nyckel, kedja och p12 raderas från disk\. Posten blir kvar som raderad, och (\d+) underordnade certifikat raderas samtidigt\.$/,r=>"Certificate, key, chain and p12 are deleted from disk. The entry stays as deleted, and "+pl(r[1],"subordinate certificate is","subordinate certificates are")+" deleted at the same time."],
 [/^Återkalla (.+)\?$/,"Revoke $1?"],[/^Ta bort CSR:n för (.+)\?$/,"Delete the CSR for $1?"],[/^Ta bort CRL för (.+)\?$/,"Delete the CRL for $1?"],[/^Ta bort (.+)\?$/,"Delete $1?"],[/^Rensa (.+) från listan\?$/,"Remove $1 from the list?"],
 [/^Orsak: (.+?)\. Det går inte att ångra\.( Utfärdarens crl\.pem uppdateras\.)?$/,r=>"Reason: "+tr(r[1])+". It cannot be undone."+(r[2]?" The issuer's crl.pem is updated.":"")],
 [/^Certifikat och nycklar raderas(?:, liksom (\d+) underordnade certifikat)?\. Posten blir kvar i listan som raderad\.$/,r=>"Certificate and keys are deleted"+(r[1]?", along with "+pl(r[1],"subordinate certificate","subordinate certificates"):"")+". The entry stays in the list as deleted."],
 [/^Den befintliga PKCS#12-filen för (.+) skrivs över\.$/,"The existing PKCS#12 file for $1 will be overwritten."],
 [/^Certifikat och nyckel för (.+) finns kvar, och du kan skapa en ny p12 senare\.$/,"The certificate and key for $1 are kept, and you can create a new p12 later."],
 [/^(\d+) CSR raderas med sina nycklar\. Det går inte att ångra\.$/,r=>pl(r[1],"CSR is","CSRs are")+" deleted with their keys. It cannot be undone."],
 [/^(.+) utfärdades\.$/,r=>(r[1]==="Certifikatet"?"The certificate":r[1])+" was issued."],[/^(.+) återkallades\.$/,"$1 was revoked."],[/^(.+) togs bort med sina filer\.$/,"$1 was deleted with its files."],
 [/^(.+) rensades från listan\.$/,"$1 was removed from the list."],[/^CRL förnyad för (.+)\.$/,"CRL renewed for $1."],[/^PKCS#12 skapad för (.+)\.$/,"PKCS#12 created for $1."],
 [/^(\d+) CSR rensades\.$/,r=>pl(r[1],"CSR was","CSRs were")+" cleared."],
 [/^(\d+) certifikat kopplades in under sin utfärdande CA\.$/,r=>pl(r[1],"certificate was","certificates were")+" linked under their issuing CA."],
 [/^(.+) importerades\.( (\d+) certifikat kopplades in under sin utfärdande CA\.)?$/,r=>(r[1]==="Certifikatet"?"The certificate":r[1])+" was imported."+(r[2]?" "+pl(r[3],"certificate was","certificates were")+" linked under their issuing CA.":"")],
 [/^Ärvs från (.+)\.$/,"Inherited from $1."],[/^(.+) läggs till som e-post i SAN, ärvd från (.+)\.$/,"$1 is added as email in the SAN, inherited from $2."],
 [/^Går ut (\S+)\.( Kortas till utfärdarens slutdatum (\S+)\.)?$/,r=>"Expires "+r[1]+"."+(r[2]?" Shortened to the issuer's end date "+r[3]+".":"")],
 [/^Inloggad som (.+)$/,"Signed in as $1"],[/^Ladda ner (\S+) för (.+)$/,"Download $1 for $2"],[/^Ladda ner (\S+)$/,"Download $1"],[/^Åtgärder för (.+)$/,"Actions for $1"],[/^Ta bort (.+)$/,"Remove $1"],
 [/^Kunde inte läsa filen (.+)$/,"Could not read the file $1"],[/^Servern svarade med fel (\d+)$/,"The server responded with error $1"],
 [/^Ogiltigt alternativt namn: (.+)$/,"Invalid alternative name: $1"],
 [/^Certifikatet har (\d+) underordnade certifikat\. Bekräfta för att radera även dessa\.$/,r=>"The certificate has "+pl(r[1],"subordinate certificate","subordinate certificates")+". Confirm to delete them as well."],
 [/^Tema: (ljust|mörkt|följer systemet)$/,r=>"Theme: "+{ljust:"light","mörkt":"dark","följer systemet":"follows the system"}[r[1]]],
 [/^Träd: (.+)$/,"Tree: $1"],
 [/^(\S+(?: -\S+)?) misslyckades: ([\s\S]+)$/,"$1 failed: $2"],
 [/^([^:]{1,40}): (.+)$/,r=>TR[r[1]]!==undefined?TR[r[1]]+": "+tr(r[2]):undefined],
 [/^utfärdare: (.+)$/,"issuer: $1"],[/^format: (.+)$/,r=>"format: "+tr(r[1])]
];
function tr(s){if(LANG!=="en"||!s)return s;const m=/^(\s*)([\s\S]*?)(\s*)$/.exec(s),c=m[2];if(!c)return s;let t=TR[c];
 if(t===undefined)for(const[re,rep]of TRP){const x=re.exec(c);if(!x)continue;const v=typeof rep==="function"?rep(x):rep.replace(/\$(\d)/g,(_,n)=>x[n]||"");if(v!==undefined){t=v;break}}
 if(t===undefined&&c.includes(" · ")){const p=c.split(" · ").map(tr);if(p.join(" · ")!==c)t=p.join(" · ")}
 if(t===undefined&&c.includes(", ")){const p=c.split(", ").map(tr);if(p.join(", ")!==c)t=p.join(", ")}
 return t===undefined?s:m[1]+t+m[3]}
let LANG="en";
const TRA=["placeholder","title","aria-label","label"],TSKIP="script,style,pre,textarea,.cn,.dtitle h2,.fp,.mono,.notr";
function trText(n){const p=n.parentElement;if(!p||p.closest(TSKIP))return;const v=n.nodeValue;if(!/[A-Za-zÅÄÖåäö]/.test(v))return;const t=tr(v);if(t!==v){if(n.__sv===undefined)n.__sv=v;n.nodeValue=t}}
function trAttr(e,a){if(!e.hasAttribute(a)||e.closest("pre,.notr"))return;const v=e.getAttribute(a),t=tr(v);if(t!==v){(e.__sva||(e.__sva={}))[a]=v;e.setAttribute(a,t)}}
function trTree(root){if(LANG!=="en")return;if(root.nodeType===3)return trText(root);if(root.nodeType!==1)return;
 const w=document.createTreeWalker(root,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT);let n=root;
 do{if(n.nodeType===3)trText(n);else for(const a of TRA)trAttr(n,a)}while((n=w.nextNode()))}
function unTree(){const w=document.createTreeWalker(document.documentElement,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT);let n;
 while((n=w.nextNode())){if(n.nodeType===3){if(n.__sv!==undefined){n.nodeValue=n.__sv;delete n.__sv}}else if(n.__sva){for(const a in n.__sva)n.setAttribute(a,n.__sva[a]);delete n.__sva}}}
new MutationObserver(ms=>{if(LANG!=="en")return;for(const m of ms){if(m.type==="childList")m.addedNodes.forEach(trTree);else if(m.type==="characterData")trText(m.target);else trAttr(m.target,m.attributeName)}})
 .observe(document.documentElement,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:TRA});
function setLang(l,save){if(l!=="en"&&l!=="sv")l="en";if(save)lsSet("ca-lang",l);const was=LANG;LANG=l;document.documentElement.lang=l;
 if(l==="en")trTree(document.documentElement);else if(was==="en")unTree();langBtn()}
function langBtn(){const b=document.getElementById("mLang");if(b){b.textContent=LANG==="en"?"EN":"SV";b.title=LANG==="en"?"Language: English":"Språk: svenska"}
 const lb=document.getElementById("lLang");if(lb)lb.textContent=LANG==="en"?"Svenska":"English"}

setLang(lsGet("ca-lang")||"en");
let D={items:[],audit:[]},sel=null,kind="root",sans=[],flt="all",trs="all",q="",dtab="info",fmtImp="pem",cmode="new";
let view=["tree","public","files","log"].includes(lsGet("ca-view"))?lsGet("ca-view"):"tree";
const txt={};
async function api(u,b){const r=await fetch(u,b?{method:"POST",headers:{"Content-Type":"application/json","X-Requested-With":"capanel"},body:JSON.stringify(b)}:{});let j={};try{j=await r.json()}catch(e){}
 if(r.status===401&&u!=="/api/login"){showLogin("Sessionen har gått ut. Logga in igen.");const e=new Error("Inloggning krävs.");e.auth=true;throw e}
 if(!r.ok)throw new Error(j.error||"Servern svarade med fel "+r.status);return j}
const left=i=>Math.ceil((new Date(i.notAfter)-Date.now())/864e5);
const fmt=d=>new Date(d).toLocaleDateString("sv-SE");
const st=i=>{if(i.deleted)return["Raderad","d"];if(i.revoked)return["Återkallad","r"];if(i.kind==="csr")return["Väntar på signering","p"];const l=left(i);return l<0?["Utgången","x"]:l<=30?["Går ut snart","w"]:["Giltig","ok"]};
const item=id=>D.items.find(x=>x.id===id);
const isCA=i=>i&&(i.kind==="root"||i.kind==="sub");
const activeCAs=()=>D.items.filter(i=>isCA(i)&&!i.revoked&&!i.deleted);
const rootOf=i=>{let x=i;const seen=new Set();while(x&&x.issuer&&!seen.has(x.id)){seen.add(x.id);const p=item(x.issuer);if(!p)break;x=p}return isCA(x)?x.id:x.kind==="csr"?"_csr":"_loose"};
const ord=x=>({_loose:1,_csr:2}[rootOf(x)]||0);
const isTop=i=>!i.issuer&&isCA(i);
const desc=id=>D.items.filter(x=>x.issuer===id&&!x.deleted).flatMap(x=>[x.id,...desc(x.id)]);
const ipRe=/^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:.]+$/i;
const typ=s=>s.includes("@")?"e-post":ipRe.test(s)?"IP":"DNS";

/* ---------- theme ---------- */
const isPhone=()=>matchMedia("(max-width:700px)").matches;
function openSheet(){if(!isPhone()||!curSel()||document.body.classList.contains("sheet"))return;document.body.classList.add("sheet");try{history.pushState({caSheet:1},"")}catch(e){}
 (view==="public"?$("#pdetail"):$("#detail")).scrollTop=0;setTimeout(()=>{const b=$(view==="public"?"#uback":"#dback");if(b)b.focus({preventScroll:true})},60)}
function closeSheet(fromPop){if(!document.body.classList.contains("sheet"))return;document.body.classList.remove("sheet");
 if(!fromPop&&history.state&&history.state.caSheet){try{history.back()}catch(e){}}
 const k=curSel(),r=k&&document.querySelector(view==="public"?`.row[data-pid="${CSS.escape(k)}"]`:`.row[data-id="${CSS.escape(k)}"]`);if(r){r.scrollIntoView({block:"nearest"});r.focus({preventScroll:true})}}
addEventListener("popstate",()=>closeSheet(true));
function syncThemeColor(){const m=$("#tcolor");if(m)m.content=getComputedStyle(document.body).getPropertyValue("--surface").trim()||"#ffffff"}
const theme=()=>{const t=lsGet("ca-theme");return t==="light"||t==="dark"?t:"system"};
const isDark=()=>{const t=theme();return t==="dark"||(t==="system"&&matchMedia("(prefers-color-scheme: dark)").matches)};
function setTheme(t){lsSet("ca-theme",t==="system"?null:t);if(t==="system")delete document.documentElement.dataset.theme;else document.documentElement.dataset.theme=t;themeIcon();syncThemeColor();toast({light:"Ljust tema",dark:"Mörkt tema",system:"Temat följer systemet"}[t]+".")}
function themeIcon(){const t=theme();$("#mTheme").innerHTML=ic(t==="system"?"monitor":isDark()?"moon":"sun");$("#mTheme").title="Tema: "+{light:"ljust",dark:"mörkt",system:"följer systemet"}[t]}
try{matchMedia("(prefers-color-scheme: dark)").addEventListener("change",()=>{themeIcon();syncThemeColor()})}catch(e){}

/* ---------- menu ---------- */
const Menu=(()=>{let cur=null;
 function close(refocus){if(!cur)return;const c=cur;cur=null;c.el.remove();if(c.back)c.back.remove();if(c.btn){c.btn.setAttribute("aria-expanded","false");if(refocus)c.btn.focus()}}
 function show(items,o){close(false);const el=document.createElement("div");el.className="menu";el.setAttribute("role","menu");
  for(const it of items){if(!it)continue;
   if(it==="-"){el.insertAdjacentHTML("beforeend",'<div class="msep" role="separator"></div>');continue}
   if(it.head){el.insertAdjacentHTML("beforeend",`<div class="mhead">${esc(it.head)}</div>`);continue}
   const b=document.createElement("button"),radio=it.checked!==undefined;b.type="button";b.className="mi"+(it.danger?" danger":"");
   b.setAttribute("role",radio?"menuitemradio":"menuitem");if(radio)b.setAttribute("aria-checked",String(!!it.checked));b.disabled=!!it.disabled;
   b.innerHTML=ic(radio?(it.checked?"check":"blank"):(it.icon||"blank"))+`<span class="ml">${esc(it.label)}</span>`+(it.hint?`<kbd>${esc(it.hint)}</kbd>`:"");
   b.addEventListener("click",()=>{close(false);if(it.run)it.run()});el.append(b)}
  const sheet=isPhone();let back=null;
  if(sheet){back=document.createElement("div");back.className="mback";back.addEventListener("click",()=>close(false));document.body.append(back);el.classList.add("sheet")}
  document.body.append(el);
  const W=el.offsetWidth,H=el.offsetHeight,vw=innerWidth,vh=innerHeight;let L,T;
  if(sheet){L=0;T=0}else if(o.btn){const r=o.btn.getBoundingClientRect();L=r.right-W;if(L<8)L=r.left;T=r.bottom+6;if(T+H>vh-8)T=Math.max(8,r.top-H-6)}
  else{L=o.x;T=o.y;if(L+W>vw-8)L=vw-W-8;if(T+H>vh-8)T=Math.max(8,vh-H-8)}
  if(!sheet){el.style.left=Math.max(8,L)+"px";el.style.top=Math.max(8,T)+"px"}
  cur={el,btn:o.btn||null,back};if(o.btn)o.btn.setAttribute("aria-expanded","true");
  const f=el.querySelector(".mi:not(:disabled)");if(f)f.focus({preventScroll:true});
  el.addEventListener("keydown",e=>{const its=[...el.querySelectorAll(".mi:not(:disabled)")],ix=its.indexOf(document.activeElement);if(!its.length)return;
   if(e.key==="ArrowDown"){e.preventDefault();its[(ix+1)%its.length].focus()}
   else if(e.key==="ArrowUp"){e.preventDefault();its[(ix-1+its.length)%its.length].focus()}
   else if(e.key==="Home"){e.preventDefault();its[0].focus()}
   else if(e.key==="End"){e.preventDefault();its[its.length-1].focus()}
   else if(e.key==="Escape"){e.preventDefault();e.stopPropagation();close(true)}
   else if(e.key==="Tab")close(false)})}
 document.addEventListener("mousedown",e=>{if(cur&&!cur.el.contains(e.target)&&!(cur.btn&&cur.btn.contains(e.target)))close(false)});
 addEventListener("resize",()=>close(false));
 document.addEventListener("scroll",e=>{if(cur&&!cur.el.contains(e.target))close(false)},true);
 return{show,close,isOpen:b=>!!cur&&cur.btn===b}})();
function menuBtn(b,items){b.addEventListener("click",()=>{if(Menu.isOpen(b))return Menu.close(true);Menu.show(items(),{btn:b})});
 b.addEventListener("keydown",e=>{if(e.key==="ArrowDown"&&!Menu.isOpen(b)){e.preventDefault();Menu.show(items(),{btn:b})}})}

/* ---------- notifications and confirmations ---------- */
function toast(msg,type){const t=document.createElement("div");t.className="toast t-"+(type||"ok");t.setAttribute("role",type==="bad"?"alert":"status");
 t.innerHTML=ic(type==="bad"?"alert":"check")+`<span>${esc(msg)}</span>`;$("#toasts").append(t);
 setTimeout(()=>{t.classList.add("out");setTimeout(()=>t.remove(),260)},type==="bad"?7000:3800)}
function ask(o){return new Promise(res=>{const d=$("#dAsk"),ok=$("#aOk"),inp=$("#aIn");let done=false;
 $("#aT").textContent=o.title;$("#aB").textContent=o.body||"";$("#aTW").hidden=!o.typeName;$("#aName").textContent=o.typeName||"";inp.value="";
 ok.textContent=o.ok||"Bekräfta";ok.className="btn "+(o.danger?"danger":"pri");ok.disabled=!!o.typeName;
 const fin=v=>{if(done)return;done=true;if(d.open)d.close();res(v)};
 inp.oninput=()=>{ok.disabled=inp.value!==o.typeName};
 inp.onkeydown=e=>{if(e.key==="Enter"&&!ok.disabled){e.preventDefault();fin(true)}};
 ok.onclick=()=>fin(true);$("#aNo").onclick=()=>fin(false);d.onclose=()=>fin(false);
 d.showModal();(o.typeName?inp:(o.danger?$("#aNo"):ok)).focus()})}
function sudoPw(desc,err,user){return new Promise(res=>{const d=$("#dSudo"),inp=$("#sIn"),e=$("#sErr");let done=false;
 $("#sB").textContent=desc;$("#sL").textContent="Lösenord för "+(user||PUBD.runUser||"");e.hidden=!err;e.textContent=err||"";inp.value="";
 const fin=v=>{if(done)return;done=true;if(d.open)d.close();inp.value="";res(v)};
 $("#sOk").onclick=()=>{if(inp.value)fin(inp.value);else inp.focus()};inp.onkeydown=ev=>{if(ev.key==="Enter"&&inp.value){ev.preventDefault();fin(inp.value)}};
 $("#sNo").onclick=()=>fin(null);d.onclose=()=>fin(null);d.showModal();inp.focus()})}
async function sapi(u,b,desc){let r=await api(u,b);while(r&&r.needSudo){const pw=await sudoPw(desc,r.sudoError,r.user);if(pw===null)return null;r=await api(u,Object.assign({},b,{sudo:pw}))}return r}
const SVST={active:["Aktiv","ok"],inactive:["Stoppad","d"],failed:["Fel","r"],activating:["Startar","w"],reloading:["Läser om","w"],deactivating:["Stoppas","w"]};
let SVC=[];
async function svcLoad(){try{const r=await api("/api/services");SVC=r.items}catch(e){if(!e.auth)toast(e.message,"bad");return}
 $("#svcl").innerHTML=SVC.map(x=>{const nf=x.load==="not-found"||x.load==="nosystemd",[t,c]=nf?[x.load==="nosystemd"?"systemctl saknas":"Finns inte","d"]:(SVST[x.active]||[x.active,"d"]);
  return`<div class="svc"><div><div class="sn">${esc(x.name)}</div><div class="su">${esc(x.unit)}${x.test?" · "+esc(x.test):""}</div></div><span class="pill s-${c}">${esc(t)}</span><div class="arow">${x.actions.map(a=>`<button class="btn sm" type="button" data-svc="${x.id}" data-sact="${a}"${nf?" disabled":""}>${ic("refresh")}${a==="reload"?"Läs om":"Starta om"}</button>`).join("")}</div></div>`}).join("")||'<p class="muted">Inga tjänster är inställda i SERVICES.</p>'}
async function openSvc(){Menu.close(false);$("#svcl").innerHTML='<p class="muted">Läser status…</p>';$("#dSvc").showModal();svcLoad()}
async function svcDo(id,a){const x=(PUBD.services||[]).find(v=>v.id===id)||SVC.find(v=>v.id===id)||{name:id},n=x.name;
 const bs=$$(`[data-svc="${id}"]`);bs.forEach(b=>b.disabled=true);
 try{const r=await sapi("/api/services/"+id+"/"+a,{},(a==="reload"?"Att läsa om ":"Att starta om ")+n+" kräver root-behörighet.");
  if(r){if(r.active&&r.active!=="active")toast(n+" kör inte efter åtgärden ("+r.active+").","bad");else toast(a==="reload"?n+" lästes om.":n+" startades om.");
   try{D.audit=(await api("/api/audit")).items;renderLog();tabs(scope().it)}catch(x){}}}
 catch(e){if(!e.auth)toast(e.message,"bad")}
 $$(`[data-svc="${id}"]`).forEach(b=>b.disabled=false);if($("#dSvc").open)svcLoad()}
document.addEventListener("click",e=>{const b=e.target.closest("[data-svc]");if(b&&!b.disabled)svcDo(b.dataset.svc,b.dataset.sact)});

let DISTD={channels:[],keys:[],tools:{}},distEdit=null,distRef="";
const DFK=[["fullchain","Certifikat med kedja (fullchain)"],["cert","Certifikat"],["key","Privat nyckel"],["chain","Utfärdarkedja"],["p12","PKCS#12"]];
const DSCH={off:"Inget schema",hourly:"Varje timme",daily:"Varje dag",weekly:"Varje vecka"},DDAY={mon:"måndag",tue:"tisdag",wed:"onsdag",thu:"torsdag",fri:"fredag",sat:"lördag",sun:"söndag"};
function distBox(ref){return `<div class="distbox" data-ref="${esc(ref)}"><p class="muted">Läser distributionskanaler…</p></div>`}
const distEl=()=>view==="public"?$("#pdetail .distbox"):$("#detail .distbox");
function distBase(ref){if(ref.startsWith("pub:")){const m=pitem(ref.slice(4));return ((m&&m.domains[0])||ref.slice(4)).replace(/^\*\./,"wildcard.")}const i=item(ref.slice(5));return ((i&&i.cn)||ref.slice(5)).toLowerCase().replace(/[^a-z0-9.+@=_-]+/g,"-").replace(/^-+|-+$/g,"")||"cert"}
function distIsCA(ref){if(!ref.startsWith("priv:"))return false;const i=item(ref.slice(5));return !!(i&&(i.kind==="root"||i.kind==="sub"))}
function schText(c){const s=c.schedule||{};if(s.type==="hourly")return "Varje timme, minut "+(s.time||"00:00").slice(3);if(s.type==="daily")return "Varje dag kl. "+s.time;if(s.type==="weekly")return "Varje "+DDAY[s.day||"mon"]+" kl. "+s.time;return DSCH.off}
function distCard(c){const st=!c.enabled?["Avstängd","d"]:!c.lastRun?["Aldrig skickad","d"]:!c.lastOk?["Misslyckades","r"]:c.changed?["Ny version att skicka","w"]:["Uppdaterad","ok"];
 const fl=Object.entries(c.files||{}).map(([k,v])=>esc(v)).join(", ");
 return `<div class="dch" data-ch="${c.id}"><div class="dt"><b>${esc(c.name||c.host)}</b><span class="pill s-${st[1]}">${st[0]}</span></div><div class="tg">${esc(c.target)}</div>
 <div class="dm"><span>${c.method==="scp"?"SCP":"SSH"+(c.sudo?" med sudo":"")}</span><span>${fl}</span><span>${esc(schText(c))}</span>${c.onChange?"<span>efter förnyelse</span>":""}${c.lastOkAt?`<span>senast skickad ${fmt(c.lastOkAt)}</span>`:""}${c.nextRun&&c.enabled&&(c.schedule||{}).type!=="off"?`<span>nästa ${fmt(c.nextRun)}</span>`:""}</div>
 ${c.lastError&&!c.lastOk?`<div class="derr">${esc(c.lastError)}</div>`:""}<div class="dres"></div>
 <div class="arow"><button class="btn pri sm" type="button" data-dact="run">${ic("upload")}Distribuera nu</button><button class="btn sm" type="button" data-dact="test">Testa</button><button class="btn sm" type="button" data-dact="edit">Redigera</button><button class="btn sm ghost danger" type="button" data-dact="del">${ic("trash")}Ta bort</button></div></div>`}
async function distLoad(){const b=distEl();if(!b)return;const ref=b.dataset.ref;distRef=ref;
 try{DISTD=await api("/api/dist?cert="+encodeURIComponent(ref))}catch(e){if(!e.auth)b.innerHTML=`<p class="muted">${esc(e.message)}</p>`;return}
 const box=distEl();if(!box||box.dataset.ref!==ref)return;
 const miss=Object.entries(DISTD.tools||{}).filter(([k,v])=>!v).map(([k])=>({ssh:"ssh",scp:"scp",keygen:"ssh-keygen",keyscan:"ssh-keyscan"}[k]));
 let h=`<p class="muted" style="margin:0 0 12px">Skicka certifikatets filer till andra servrar över SSH. Lägg till en kanal per målserver.</p>`;
 if(miss.length)h+=`<div class="warnbox" style="margin:0 0 12px">${esc(miss.join(", "))} saknas på den här datorn. Installera paketet openssh-client.</div>`;
 h+=DISTD.channels.map(distCard).join("")||`<p class="muted">Inga distributionskanaler än.</p>`;
 h+=`<div class="arow" style="margin-top:6px"><button class="btn dadd" type="button">${ic("plus")}Lägg till kanal</button>${DISTD.keys.length?"":`<button class="btn ghost dmk2" type="button">Skapa SSH-nyckel först</button>`}</div>`;
 box.innerHTML=h;
 box.querySelector(".dadd").onclick=()=>distOpen(null);const mk=box.querySelector(".dmk2");if(mk)mk.onclick=()=>openKeys()}
document.addEventListener("click",async e=>{const b=e.target.closest("[data-dact]");if(!b)return;const card=b.closest("[data-ch]"),id=card.dataset.ch,c=DISTD.channels.find(x=>x.id===id);if(!c)return;
 const a=b.dataset.dact;
 if(a==="edit")return distOpen(c);
 if(a==="del"){if(await ask({title:"Ta bort kanalen till "+c.target+"?",body:"Filerna som redan finns på målservern ligger kvar.",ok:"Ta bort",danger:true})){try{await api("/api/dist/delete",{id});toast("Kanalen togs bort.");distLoad()}catch(x){if(!x.auth)toast(x.message,"bad")}}return}
 if(a==="test")return distTest({id},card.querySelector(".dres"));
 if(a==="run"){b.disabled=true;const t0=b.innerHTML;b.textContent="Skickar…";
  try{const r=await api("/api/dist/run",{id});if(r.ok)toast("Skickat till "+c.target+".");else toast(r.error,"bad")}catch(x){if(!x.auth)toast(x.message,"bad")}
  b.disabled=false;b.innerHTML=t0;distLoad();try{D.audit=(await api("/api/audit")).items;renderLog()}catch(x){}}});
async function distTest(body,out){out.innerHTML='<span class="muted">Testar anslutningen…</span>';
 try{let r=await api("/api/dist/test",body);
  if(r.needTrust){const fps=r.keys.map(k=>k.type+" "+k.fp).join(" · ");
   const yes=await ask(r.changed?{title:"Värdnyckeln för "+r.host+" har ändrats",body:"Godkänn bara om du vet att servern har installerats om eller fått nya nycklar. Annars kan någon försöka avlyssna anslutningen. Ny nyckel: "+fps,ok:"Godkänn ny värdnyckel",danger:true}:{title:"Godkänn värdnyckel för "+r.host+"?",body:"Hanteraren har inte anslutit till "+r.host+" förut. Jämför fingeravtrycket med servern (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). "+fps,ok:"Godkänn"});
   if(!yes){out.innerHTML='<span class="muted">Värdnyckeln godkändes inte.</span>';return}
   await api("/api/dist/trust",{host:r.host,port:r.port,fps:r.keys.map(k=>k.fp)});r=await api("/api/dist/test",body)}
  out.innerHTML=(r.checks||[]).map(([k,t])=>`<div class="${k==="ok"?"ok":"bad"}"><span aria-hidden="true">${k==="ok"?"✓":"✗"}</span> <span>${esc(t)}</span></div>`).join("")}
 catch(x){if(!x.auth)out.innerHTML=`<div class="bad"><span aria-hidden="true">✗</span> <span>${esc(x.message)}</span></div>`}}
function distForm(){const files={};$$("#dfiles [data-df]").forEach(cb=>{if(cb.checked)files[cb.dataset.df]=$("#dfn_"+cb.dataset.df).value.trim()});
 return {id:distEdit?distEdit.id:"",cert:distRef,name:$("#dn").value.trim(),host:$("#dhost").value.trim(),port:+$("#dport").value||22,user:$("#duser").value.trim(),key:$("#dkey").value,
  method:$("#dmeth [aria-pressed=true]").dataset.dm,dir:$("#ddir").value.trim(),files,modes:{cert:$("#dmc").value.trim(),key:$("#dmk").value.trim()},owner:$("#downer").value.trim(),sudo:$("#dsudo").checked,
  post:$("#dpost").value.trim(),schedule:{type:$("#dsch").value,time:$("#dtime").value||"03:15",day:$("#dday").value},onChange:$("#donch").checked,onlyChanged:$("#donly").checked,enabled:$("#den").checked}}
function distMeth(m){$$("#dmeth [data-dm]").forEach(b=>b.setAttribute("aria-pressed",b.dataset.dm===m));$$("#dDist .dsshonly").forEach(x=>x.hidden=m!=="ssh");
 $("#dmethH").textContent=m==="ssh"?"Filerna skrivs till en temporär fil och byts in, så tjänster aldrig läser en halv fil. Mappen skapas om den saknas, och sudo kan användas för mappar som ägs av root.":"Kopierar med scp som användaren. Fungerar även för konton som bara får använda scp. Filerna behåller sina rättigheter härifrån, och mappen måste finnas."}
function distSch(){const t=$("#dsch").value;$("#dtimeW").hidden=t==="off";$("#dday").hidden=t!=="weekly";$("#dtimeH").textContent=t==="hourly"?"Minuten används, till exempel 03:15 = varje timme kvart över.":""}
function distOpen(c){distEdit=c;const ref=distRef,base=distBase(ref),ca=distIsCA(ref),pub=ref.startsWith("pub:");
 $("#ddLead").textContent="Skickar filerna för "+(pub?(pitem(ref.slice(4))||{domains:[base]}).domains[0]:(item(ref.slice(5))||{cn:base}).cn)+" till en annan server över SSH.";
 $("#dkey").innerHTML=DISTD.keys.map(k=>`<option value="${esc(k.id)}">${esc(k.name)} (${esc(k.type.replace("ssh-",""))})</option>`).join("")||'<option value="">Ingen nyckel. Skapa en först</option>';
 const dn={fullchain:base+".fullchain.pem",cert:base+".pem",key:base+".key",chain:base+".chain.pem",p12:base+".p12"},on=c?Object.keys(c.files):(ca?["cert"]:["fullchain","key"]);
 $("#dfiles").innerHTML=DFK.map(([k,l])=>`<label class="chk"><input type="checkbox" data-df="${k}"${on.includes(k)?" checked":""}><span>${l}</span></label><input id="dfn_${k}" value="${esc(c&&c.files[k]||dn[k])}" aria-label="${l}" autocomplete="off" spellcheck="false">`).join("");
 $("#dn").value=c?c.name:"";$("#dhost").value=c?c.host:"";$("#dport").value=c?c.port:22;$("#duser").value=c?c.user:"";if(c)$("#dkey").value=c.key;
 $("#ddir").value=c?c.dir:"";$("#dmc").value=c?c.modes.cert:"644";$("#dmk").value=c?c.modes.key:"600";$("#downer").value=c?c.owner:"";$("#dsudo").checked=!!(c&&c.sudo);$("#dpost").value=c?c.post:"";
 const s=(c&&c.schedule)||{type:"off",time:"03:15",day:"mon"};$("#dsch").value=s.type;$("#dtime").value=s.time;$("#dday").value=s.day;
 $("#donchW").hidden=!pub;$("#donch").checked=c?c.onChange:true;$("#donly").checked=c?c.onlyChanged:true;$("#den").checked=c?c.enabled:true;
 distMeth(c?c.method:"ssh");distSch();$("#dtres").innerHTML="";$("#ddT").textContent=c?"Redigera distributionskanal":"Ny distributionskanal";$("#dDist").showModal();(c?$("#dsave"):$("#dhost")).focus()}
$("#dmeth").addEventListener("click",e=>{const b=e.target.closest("[data-dm]");if(b)distMeth(b.dataset.dm)});
$("#dsch").addEventListener("change",distSch);
$("#dkeys").addEventListener("click",e=>{e.preventDefault();openKeys(true)});
$("#dtest").addEventListener("click",()=>distTest(distForm(),$("#dtres")));
$("#dsave").addEventListener("click",async()=>{const b=$("#dsave");b.disabled=true;
 try{const r=await api("/api/dist/save",distForm());distEdit=r.channel;$("#dDist").close();toast("Kanalen till "+r.channel.host+" sparades.");await distLoad();
  if(!r.channel.lastRun){const card=distEl()&&distEl().querySelector(`[data-ch="${r.channel.id}"]`);if(card)distTest({id:r.channel.id},card.querySelector(".dres"))}}
 catch(e){if(!e.auth)toast(e.message,"bad")}b.disabled=false});
async function openKeys(fromDist){if(!fromDist)Menu.close(false);if(!$("#dKeys").open)$("#dKeys").showModal();await keysLoad()}
async function keysLoad(){let d;try{d=await api("/api/dist")}catch(e){if(!e.auth)toast(e.message,"bad");return}
 DISTD.keys=d.keys;const miss=Object.entries(d.tools||{}).filter(([k,v])=>!v).map(([k])=>({ssh:"ssh",scp:"scp",keygen:"ssh-keygen",keyscan:"ssh-keyscan"}[k]));
 $("#ktools").innerHTML=miss.length?`<div class="warnbox" style="margin:0 0 12px">${esc(miss.join(", "))} saknas på den här datorn. Installera paketet openssh-client.</div>`:"";
 $("#klist").innerHTML=d.keys.map(k=>`<div class="keyc"><div class="kh"><b>${esc(k.name)}</b><button class="btn sm ghost danger" type="button" data-kdel="${esc(k.id)}">${ic("trash")}Ta bort</button></div><div class="kf">${esc(k.type)} ${esc(k.fp)} · <span>${k.source==="imported"?"inklistrad":"skapad här"}</span> ${fmt(k.created)}</div>
  <div class="txtw" style="margin-top:8px"><button class="btn icon sm ghost" type="button" data-copy="${esc(k.pub)}" data-msg="Den publika nyckeln kopierades." aria-label="Kopiera den publika nyckeln" title="Kopiera">${ic("copy")}</button><pre class="ossl" style="max-height:none;padding-right:46px;white-space:pre-wrap;overflow-wrap:anywhere">${esc(k.pub)}</pre></div></div>`).join("")||'<p class="muted">Inga SSH-nycklar än.</p>';
 $("#kchans").innerHTML=d.channels.map(c=>`<div class="r"><div><b>${esc(c.certName)}</b> → ${esc(c.name||c.host)}<div class="tg">${esc(c.target)} · ${esc(schText(c))}</div></div><span class="pill s-${!c.enabled?"d":!c.lastRun?"d":!c.lastOk?"r":c.changed?"w":"ok"}">${!c.enabled?"Avstängd":!c.lastRun?"Aldrig skickad":!c.lastOk?"Misslyckades":c.changed?"Ny version att skicka":"Uppdaterad"}</span></div>`).join("")||'<p class="muted">Inga kanaler än. Lägg till dem under fliken Distribution på ett certifikat.</p>';
 if($("#dDist").open){const v=$("#dkey").value;$("#dkey").innerHTML=d.keys.map(k=>`<option value="${esc(k.id)}">${esc(k.name)} (${esc(k.type.replace("ssh-",""))})</option>`).join("");if(v)$("#dkey").value=v}}
$("#klist").addEventListener("click",async e=>{const b=e.target.closest("[data-kdel]");if(!b)return;const k=DISTD.keys.find(x=>x.id===b.dataset.kdel);
 if(!await ask({title:"Ta bort nyckeln "+k.name+"?",body:"Den privata nyckeln raderas här. Ta också bort raden i authorized_keys på målservrarna.",ok:"Ta bort",danger:true}))return;
 try{await api("/api/dist/keydel",{id:k.id});toast("Nyckeln togs bort.");keysLoad()}catch(x){if(!x.auth)toast(x.message,"bad")}});
$("#knew").addEventListener("click",async()=>{const b=$("#knew");b.disabled=true;
 try{const r=await api("/api/dist/key",{name:$("#kname").value.trim(),private:$("#kpriv").value});$("#kname").value="";$("#kpriv").value="";toast("Nyckeln "+r.key.name+" skapades. Kopiera den publika nyckeln till målservern.");await keysLoad();if($("#dDist").open)$("#dkey").value=r.key.id;if(distEl())distLoad()}
 catch(e){if(!e.auth)toast(e.message,"bad")}b.disabled=false});
const askFor=(i,o)=>ask(Object.assign({},o,{typeName:isCA(i)?i.cn:null}));
async function go(u,b,msg,after){try{const r=await api(u,b);if(after)after(r);await load();if(msg)toast(typeof msg==="function"?msg(r):msg);return r}catch(e){if(!e.auth)toast(e.message,"bad");return null}}
function copy(t,msg){(navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(()=>toast(msg||"Kopierat."),()=>toast("Kunde inte kopiera. Markera texten och kopiera manuellt.","bad"))}
function dl(href){const a=document.createElement("a");a.href=href;a.download="";document.body.append(a);a.click();a.remove()}
const dlLog=()=>dl("/audit.log");

/* ---------- seal ---------- */
const ROS=(()=>{const r=(n,a,b,ph)=>{let d="";for(let k=0;k<=540;k++){const t=k/540*2*Math.PI,rr=a+b*Math.cos(n*t+ph);d+=(k?"L":"M")+(60+rr*Math.cos(t)).toFixed(2)+" "+(60+rr*Math.sin(t)).toFixed(2)}return d+"Z"};return[r(16,35,6,0),r(16,35,6,Math.PI),r(10,28.5,4,0),r(10,28.5,4,Math.PI)]})();
let lastSeal=null;
function seal(i,cc){const c=cc||st(i)[1],live=!i.deleted,R=52,C=+(2*Math.PI*R).toFixed(2);let pct=0;
 if(i.notAfter&&live&&!i.revoked){const tot=Math.max(1,(new Date(i.notAfter)-new Date(i.created))/864e5);pct=Math.max(0,Math.min(1,left(i)/tot))}
 if(i.revoked&&live)pct=1;
 const off=(C*(1-pct)).toFixed(2),anim=lastSeal!==i.id;lastSeal=i.id;let v,l;
 if(i.deleted){v="–";l="raderad"}else if(i.kind==="csr"){v="CSR";l="osignerad"}else if(i.revoked){v="–";l="återkallad"}else{const d=left(i);v=String(Math.abs(d));l=d<0?"dagar sedan":"dagar kvar"}
 return `<div class="seal s-${c} k-${i.kind}" aria-hidden="true"><svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="${R}" class="rbg"/>${pct>0?`<circle cx="60" cy="60" r="${R}" class="ring" stroke-dasharray="${C}" style="stroke-dashoffset:${anim?C:off}" data-off="${off}" transform="rotate(-90 60 60)"/>`:""}<circle cx="60" cy="60" r="44.5" class="hair"/>${ROS.map((d,n)=>`<path d="${d}" class="ros r${n}"/>`).join("")}<circle cx="60" cy="60" r="23" class="core"/><text x="60" y="61" class="sv${v.length>3?" s4":""}">${v}</text><text x="60" y="71" class="sl">${l}</text></svg>${i.revoked&&live?'<span class="stamp">Återkallad</span>':""}</div>`}
const logo=()=>`<svg viewBox="0 0 120 120" aria-hidden="true" style="--k:var(--accent)"><circle cx="60" cy="60" r="55" fill="none" stroke="var(--accent)" stroke-width="5"/>${ROS.map((d,n)=>`<path d="${d}" class="ros r${n}" style="stroke-width:1.6"/>`).join("")}<circle cx="60" cy="60" r="16" fill="var(--accent)"/></svg>`;

/* ---------- data ---------- */
async function load(){try{const d=await api("/api/list");let a=[];try{a=(await api("/api/audit")).items}catch(x){}
 D=Object.assign(d,{audit:a});$("#ver").textContent=d.openssl;$("#dir").textContent="Data: "+d.dir;for(const k in txt)delete txt[k]}
 catch(e){if(e.auth)return;$("#ver").textContent="Kunde inte nå servern";toast("Kunde inte nå servern. Kontrollera att ca_server.py körs.","bad")}
 if(sel&&!item(sel))sel=null;render();loadPub(true)}
function scope(){const all=D.items,loose=all.filter(i=>rootOf(i)==="_loose"),pend=all.filter(i=>rootOf(i)==="_csr");
 if(trs!=="all"&&!(trs==="_loose"?loose.length:trs==="_csr"?pend.length:all.some(x=>x.id===trs)))trs="all";
 const tt=item(trs);if(tt&&tt.issuer)trs=rootOf(tt);
 return{all,loose,pend,it:trs==="all"?all:all.filter(i=>rootOf(i)===trs)}}
function render(){const s=scope();renderTrees(s);renderHealth(s.it);renderTree(s.it);renderFiles(s.it);renderLog();tabs(s.it);detail();renderPTrees();renderPub()}
function renderTrees({all,loose,pend}){
 const tb=(id,label,count,cls,extra,g)=>`<button class="tr ${cls}" type="button" data-t="${id}" aria-current="${trs===id}"><span class="g ${g}"></span><span class="nm" title="${esc(label)}">${esc(label)}</span>${extra}<span class="c">${count}</span></button>`;
 $("#trees").innerHTML=tb("all","Alla träd",all.length,"","","g-all")+all.filter(isTop).map(r=>{const m=all.filter(i=>rootOf(i)===r.id),bad=m.filter(i=>["x","r","w"].includes(st(i)[1])).length;
  return tb(r.id,r.cn,m.length,r.deleted?"gone":"",bad?`<span class="wb" title="Utgångna, återkallade eller snart utgående">${bad}</span>`:"","k-"+r.kind)}).join("")
  +(loose.length?tb("_loose","Ej kopplade certifikat",loose.length,"","","g-loose"):"")+(pend.length?tb("_csr","Väntande CSR",pend.length,"","","k-csr"):"")}
function renderHealth(it){const n=c=>it.filter(i=>st(i)[1]===c).length,codes=["ok","w","x","r","p","d"];
 $("#scope").textContent=trs==="all"?"Alla träd":trs==="_loose"?"Ej kopplade certifikat":trs==="_csr"?"Väntande CSR":(item(trs)||{}).cn||"";
 const cas=it.filter(isCA).length;$("#scopeMeta").textContent=it.length?`${it.length} ${it.length===1?"post":"poster"}${cas?`, varav ${cas} CA`:""}`:"Inga poster";
 $("#hbar").innerHTML=codes.filter(c=>n(c)).map(c=>`<button type="button" data-f="${c}" style="flex-grow:${n(c)};background:${SCOL[c]}" title="${STAT[c]}: ${n(c)}" aria-label="Visa ${STAT[c].toLowerCase()}, ${n(c)} st"></button>`).join("");
 $("#hleg").innerHTML=codes.map(c=>`<button type="button" class="lg${n(c)?"":" zero"}" data-f="${c}" aria-pressed="${flt===c}" style="--c:${SCOL[c]}"><span class="dot"></span>${STAT[c]}<b>${n(c)}</b></button>`).join("")
  +`<button type="button" class="lg${it.some(i=>i.ipsec)?"":" zero"}" data-f="ipsec" aria-pressed="${flt==="ipsec"}" style="--c:var(--server)"><span class="dot sq"></span>IPsec<b>${it.filter(i=>i.ipsec).length}</b></button>`}
function node(i,K,flat){const[s,c]=st(i),is=item(i.issuer);let pct=0;
 if(i.notAfter&&!i.deleted&&!i.revoked){const tot=Math.max(1,(new Date(i.notAfter)-new Date(i.created))/864e5);pct=Math.max(0,Math.min(100,left(i)/tot*100))}
 const when=i.deleted?"raderad "+fmt(i.deletedAt):i.revoked?"återkallad "+fmt(i.revokedAt):i.kind==="csr"?"väntar på signering":"till "+fmt(i.notAfter);
 const meta=[KIND[i.kind]+(i.imported?", importerad":""),i.alg,i.sans.length?i.sans.length+" SAN":"",flat&&is?"under "+is.cn:"",when].filter(Boolean).map(esc).join(" · ");
 return `<div class="node" role="none"><div class="row k-${i.kind} s-${c}${sel===i.id?" sel":""}" role="treeitem" aria-selected="${sel===i.id}" tabindex="0" data-id="${i.id}"><span class="g k-${i.kind}"></span><span class="rmain"><span class="rtop"><span class="cn">${esc(i.cn)}</span>${i.ipsec&&i.kind!=="csr"?'<span class="flag">IPsec</span>':""}</span><span class="meta">${meta}</span></span><span class="life">${pct>0?`<i style="width:${pct}%"></i>`:""}</span><span class="pill s-${c}">${s}</span><button class="more" type="button" data-ctx="${i.id}" aria-haspopup="menu" aria-label="Åtgärder för ${esc(i.cn)}">${ic("more")}</button></div>${K[i.id]?`<div class="kids" role="group">${K[i.id].map(x=>node(x,K,flat)).join("")}</div>`:""}</div>`}
function renderTree(it){const el=$("#tree");
 if(!D.items.length){el.innerHTML=`<div class="empty"><div class="eseal">${logo()}</div><h3>Ingen CA än</h3><p>Skapa en rot-CA med elliptisk kurva, eller importera en CA du redan har.</p><div class="arow c"><button class="btn pri" type="button" data-act="newroot">${ic("plus")}Skapa rot-CA</button><button class="btn" type="button" data-act="import">${ic("upload")}Importera befintlig CA</button></div></div>`;return}
 const kids={};it.forEach(i=>{const k=it.some(x=>x.id===i.issuer)?i.issuer:"";(kids[k]=kids[k]||[]).push(i)});
 const ql=q.trim().toLowerCase().split(/\s+/).filter(Boolean),filtered=flt!=="all"||ql.length;
 const hit=i=>{if(flt!=="all"&&!(flt==="ipsec"?i.ipsec:st(i)[1]===flt))return false;if(!ql.length)return true;const h=[i.cn,i.sans.join(" "),i.serial,i.org,i.email,i.id].join(" ").toLowerCase();return ql.every(t=>h.includes(t))};
 const np=it.filter(i=>st(i)[1]==="p").length;
 let h=(flt==="p"||trs==="_csr")&&np?`<div class="banner"><span>${np} ${np===1?"CSR väntar":"CSR väntar"} på signering. Markera en för att signera den.</span><button class="btn sm warn" type="button" data-act="clearcsr">${ic("trash")}Rensa alla CSR</button></div>`:"";
 if(!it.length)h+='<div class="empty">Det här trädet är tomt.</div>';
 else if(!filtered)h+=(kids[""]||[]).slice().sort((a,b)=>ord(a)-ord(b)).map(x=>node(x,kids)).join("");
 else{const m=it.filter(hit);h+=`<div class="fline">Visar ${m.length} av ${it.length}${flt!=="all"?" · "+(flt==="ipsec"?"IPsec":STAT[flt]):""}${ql.length?" · ”"+esc(q.trim())+"”":""}<button class="link" type="button" data-reset>Rensa filter</button></div>`+(m.length?m.map(x=>node(x,{},true)).join(""):'<div class="empty">Inget matchar filtret.</div>')}
 el.innerHTML=h}
function renderFiles(it){const rows=it.map(i=>{const[s,c]=st(i);return`<tr class="${i.deleted?"gone":""}"><td><button class="link" type="button" data-goto="${i.id}">${esc(i.cn)}</button>${i.ipsec?' <span class="flag">IPsec</span>':""}</td><td>${KIND[i.kind]}</td><td><span class="pill s-${c}">${s}</span></td>${FCOLS.map(f=>i.files.includes(f)?`<td class="fc"><a class="dl" href="/files/${i.id}/${f}" download title="Ladda ner ${f} för ${esc(i.cn)}" aria-label="Ladda ner ${f} för ${esc(i.cn)}">${ic("download")}</a></td>`:'<td class="fc nofile" aria-label="saknas">–</td>').join("")}<td class="fm">${i.files.map(f=>`<a href="/files/${i.id}/${f}" download>${ic("download")}${f}</a>`).join("")}</td></tr>`}).join("");
 $("#files").innerHTML=`<thead><tr><th>Namn</th><th>Typ</th><th>Status</th>${FCOLS.map(c=>`<th style="text-align:center">${c}</th>`).join("")}</tr></thead><tbody>${rows||'<tr><td colspan="9" class="muted">Inga filer här än.</td></tr>'}</tbody>`}
function renderLog(){const g=$("#logf").value,rows=(D.audit||[]).filter(e=>!g||LOGG[g].includes(e.action));
 $("#logn").textContent=rows.length+" "+(rows.length===1?"händelse":"händelser");
 $("#aud").innerHTML=`<thead><tr><th>Tid</th><th>Händelse</th><th>Namn</th><th>Av</th><th>Detaljer</th></tr></thead><tbody>${rows.map(e=>{const c=e.action==="revoke"||e.action==="login_failed"||e.action==="acme_failed"||e.action==="acme_revoked"||e.action==="service_test_failed"||e.action==="service_start_failed"||e.action==="dist_failed"?"s-r":e.action==="acme_due"||e.action==="perm_pending"?"s-w":e.action==="acme_deleted"||e.action==="acme_cancel"||e.action==="dist_deleted"||e.action==="sshkey_deleted"?"s-d":LOGG.del.includes(e.action)||e.action==="logout"?"s-d":LOGG.auth.includes(e.action)?"s-p":"s-ok";const det=[e.method&&ML[e.method],e.on!==undefined&&(e.on?"på":"av"),e.error,e.ip&&"från "+e.ip,e.reason&&(RS[e.reason]||DRS[e.reason]||e.reason),e.cascade&&"via överordnad CA",e.via,e.issuer&&"utfärdare: "+e.issuer,e.days&&e.days+" dagar",e.format&&"format: "+e.format,e.replaced&&"ersatte befintlig",e.cert&&(e.action==="service_stop"?e.cert:"cert "+e.cert),e.services&&e.services,e.key&&"key "+e.key,e.active&&e.active,e.attempted&&e.attempted,e.target,e.fp].filter(Boolean).map(x=>`<span>${esc(x)}</span>`).join(", ");
  return`<tr><td class="when">${new Date(e.t).toLocaleString("sv-SE")}</td><td><span class="pill ${c}">${AL[e.action]||esc(e.action)}</span></td><td>${e.kind==="public"&&pitem(e.id)?`<button class="link" type="button" data-pgoto="${e.id}">${esc(e.cn)}</button>`:e.kind!=="public"&&e.id&&item(e.id)?`<button class="link" type="button" data-goto="${e.id}">${esc(e.cn)}</button>`:esc(e.cn||(e.action==="login_failed"?e.user:"")||"")}</td><td>${esc(e.by||"–")}</td><td class="muted">${det}</td></tr>`}).join("")||'<tr><td colspan="5" class="muted">Inga händelser än.</td></tr>'}</tbody>`}
function tabs(it){const nf=it.reduce((a,i)=>a+i.files.length,0);
 const T={tree:["tree","Förtroendekedja",""],public:["globe","Publika certifikat",PUBD.items.length],files:["folder","Filer",nf],log:["log","Händelselogg",(D.audit||[]).length]};
 $$("#vtabs .tab").forEach(b=>{const t=T[b.dataset.v];b.innerHTML=ic(t[0])+t[1]+(t[2]!==""?`<span class="n">${t[2]}</span>`:"");b.setAttribute("aria-selected",view===b.dataset.v);b.tabIndex=view===b.dataset.v?0:-1});
 $$("#bnav [data-v]").forEach(b=>b.setAttribute("aria-current",view===b.dataset.v));
 $("#vTree").hidden=view!=="tree";$("#vFiles").hidden=view!=="files";$("#vLog").hidden=view!=="log";$("#vPublic").hidden=view!=="public";$("main>.health").hidden=view==="public";
 const pt=$("#ptrees .tr");if(pt)pt.setAttribute("aria-current",view==="public")}
function setView(v){if(v!==view)closeSheet();view=v;lsSet("ca-view",v);tabs(scope().it)}
function select(id){const i=item(id);if(!i)return;sel=id;const s=scope();
 if(!s.it.includes(i))trs="all";flt="all";q="";$("#q").value="";if(view!=="tree")setView("tree");render();
 const r=document.querySelector(`.row[data-id="${CSS.escape(id)}"]`);if(r)r.scrollIntoView({block:"nearest"});openSheet()}
function mark(id){if(sel!==id&&dtab==="txt"&&item(id)&&item(id).deleted)dtab="info";sel=id;
 $$("#tree .row").forEach(x=>{const on=x.dataset.id===id;x.classList.toggle("sel",on);x.setAttribute("aria-selected",on)});detail()}
function pick(id){if(sel!==id&&dtab==="txt"&&item(id)&&item(id).deleted)dtab="info";sel=id;
 $$("#tree .row").forEach(x=>{const on=x.dataset.id===id;x.classList.toggle("sel",on);x.setAttribute("aria-selected",on)});detail();
 if(isPhone())openSheet();else if(innerWidth<1180)$("#detail").scrollIntoView({block:"start",behavior:"smooth"})}

/* ---------- public certificates (ACME) ---------- */
let PUBD={items:[],providers:[],services:[],users:[],groups:[],permOk:false,cloudflare:false,loopia:false,loopiaWait:1800,webroot:"",httpPort:80,autoRenew:true},psel=null,pflt="all",pq="",pdtab="info",ptimer=null,pprev=null,pdoms=[],pmeth="dns-manual",pautoTouched=false;
const ML={"dns-manual":"DNS manuellt","dns-cloudflare":"DNS via Cloudflare","dns-loopia":"DNS via Loopia","http-webroot":"HTTP via webroot","http-builtin":"HTTP på port 80"};
const MDESC={"dns-manual":"Du lägger in en TXT-post själv. Fungerar för wildcard.","dns-cloudflare":"Automatiskt via Cloudflares API. Fungerar för wildcard.","dns-loopia":"Automatiskt via Loopias API. Fungerar för wildcard.","http-webroot":"Filer läggs i en mapp som din webbserver delar ut på port 80.","http-builtin":"Hanteraren svarar själv på port 80 under verifieringen."};
const PBUSY=["ordering","validating","issuing"],PSTEP={ordering:"Beställer",validating:"Verifierar",issuing:"Utfärdar"};
const PSTAT={ok:"Giltiga",w:"Behöver förnyas",p:"Pågår",r:"Fel eller återkallade",x:"Utgångna"};
const PRS={unspecified:"Ospecificerad",keyCompromise:"Nyckel komprometterad",superseded:"Ersatt av nytt certifikat",cessationOfOperation:"Används inte längre"};
const pitem=id=>PUBD.items.find(x=>x.id===id);
const curSel=()=>view==="public"?psel:sel;
function pst(m){if(m.state==="awaiting_dns")return["Väntar på DNS","p"];if(PBUSY.includes(m.state))return[PSTEP[m.state],"p"];
 if(!m.notAfter)return m.state==="failed"?["Misslyckades","r"]:m.state==="cancelled"?["Avbruten","d"]:["Beställer","p"];
 if(m.revoked)return["Återkallad","r"];const l=left(m);if(l<0)return["Utgången","x"];if(m.state==="failed")return["Förnyelse misslyckades","r"];
 if(m.renewDue||(!m.autoRenew&&m.renewAt&&new Date(m.renewAt)<new Date()))return["Behöver förnyas","w"];return["Giltig","ok"]}
async function loadPub(quiet){try{const d=await api("/api/public");
 d.items.forEach(m=>{m.kind="pub";m.cn=m.domains[0];m.created=m.notBefore||m.created;if(!m.sans||!m.sans.length)m.sans=m.domains});
 let changed=false;
 if(pprev)for(const m of d.items){const p=pprev[m.id];if(!p)continue;if(p.state!==m.state)changed=true;
  if(PBUSY.includes(p.state)||p.state==="awaiting_dns"){if(!m.state&&m.issuedAt&&m.issuedAt!==p.issuedAt)toast("Certifikatet för "+m.cn+" utfärdades.");
   else if(m.state==="failed")toast("Beställningen för "+m.cn+" misslyckades.","bad");else if(m.state==="awaiting_dns"&&p.state!=="awaiting_dns")toast("Lägg in TXT-posterna för "+m.cn+".")}}
 pprev=Object.fromEntries(d.items.map(m=>[m.id,{state:m.state,issuedAt:m.issuedAt}]));
 PUBD=d;httpLabels();if(psel&&!pitem(psel))psel=null;renderPub();renderPTrees();tabs(scope().it);
 if(changed){try{D.audit=(await api("/api/audit")).items;renderLog();tabs(scope().it)}catch(x){}}
 clearTimeout(ptimer);if(d.items.some(m=>PBUSY.includes(m.state)))ptimer=setTimeout(()=>loadPub(true),2000)}
 catch(e){if(!e.auth&&!quiet)toast(e.message,"bad")}}
function renderPTrees(){const it=PUBD.items,att=it.filter(m=>["w","r","x"].includes(pst(m)[1])||m.state==="awaiting_dns").length;
 $("#ptrees").innerHTML=`<button class="tr" type="button" data-pv="1" aria-current="${view==="public"}"><span class="g k-pub"></span><span class="nm">Publika certifikat</span>${att?`<span class="wb" title="Väntar på dig, behöver förnyas eller har fel">${att}</span>`:""}<span class="c">${it.length}</span></button>`}
function prow(m){const[s,c]=pst(m);let pct=0;
 if(m.notAfter&&!m.revoked){const tot=Math.max(1,(new Date(m.notAfter)-new Date(m.notBefore||m.created))/864e5);pct=Math.max(0,Math.min(100,left(m)/tot*100))}
 const meta=[m.providerName,ML[m.method],m.revoked?"återkallad "+fmt(m.revokedAt):m.notAfter?"till "+fmt(m.notAfter):""].filter(Boolean).map(esc).join(" · ");
 return `<div class="node" role="none"><div class="row k-pub s-${c}${psel===m.id?" sel":""}" role="treeitem" aria-selected="${psel===m.id}" tabindex="0" data-pid="${m.id}"><span class="g k-pub"></span><span class="rmain"><span class="rtop"><span class="cn">${esc(m.domains[0])}</span>${m.domains.length>1?`<span class="flag fe">+${m.domains.length-1}</span>`:""}${m.test?'<span class="flag">Test</span>':""}${m.permPending?'<span class="flag fw">Rättigheter väntar</span>':""}${m.autoRenew&&!m.revoked?'<span class="flag fe" title="Förnyas automatiskt">Auto</span>':""}</span><span class="meta">${meta}</span></span><span class="life">${pct>0?`<i style="width:${pct}%"></i>`:""}</span><span class="pill s-${c}">${s}</span><button class="more" type="button" data-pctx="${m.id}" aria-haspopup="menu" aria-label="Åtgärder för ${esc(m.domains[0])}">${ic("more")}</button></div></div>`}
function renderPub(){const it=PUBD.items,n=c=>it.filter(m=>pst(m)[1]===c).length,codes=["ok","w","p","r","x"];
 $("#pmeta").textContent=it.length?`${it.length} certifikat, ${it.filter(m=>m.autoRenew&&!m.revoked).length} förnyas automatiskt`:"Inga publika certifikat";
 $("#pbar").innerHTML=codes.filter(c=>n(c)).map(c=>`<button type="button" data-pf="${c}" style="flex-grow:${n(c)};background:${SCOL[c]}" title="${PSTAT[c]}: ${n(c)}" aria-label="Visa ${PSTAT[c].toLowerCase()}, ${n(c)} st"></button>`).join("");
 $("#publeg").innerHTML=codes.map(c=>`<button type="button" class="lg${n(c)?"":" zero"}" data-pf="${c}" aria-pressed="${pflt===c}" style="--c:${SCOL[c]}"><span class="dot"></span>${PSTAT[c]}<b>${n(c)}</b></button>`).join("");
 const el=$("#publist");
 if(!it.length){el.innerHTML=`<div class="empty"><div class="eseal">${logo()}</div><h3>Inga publika certifikat än</h3><p>Beställ ett gratis certifikat från Let's Encrypt eller en annan publik utfärdare. Domänen måste finnas på internet.</p><div class="arow c"><button class="btn pri" type="button" data-act="newpub">${ic("globe")}Nytt publikt certifikat</button></div></div>`;pdetail();return}
 const ql=pq.trim().toLowerCase().split(/\s+/).filter(Boolean),m=it.filter(x=>(pflt==="all"||pst(x)[1]===pflt)&&ql.every(t=>[x.domains.join(" "),x.providerName,x.serial||"",x.id].join(" ").toLowerCase().includes(t)));
 el.innerHTML=(pflt!=="all"||ql.length?`<div class="fline">Visar ${m.length} av ${it.length}${pflt!=="all"?" · "+PSTAT[pflt]:""}<button class="link" type="button" data-preset>Rensa filter</button></div>`:"")+(m.length?m.map(prow).join(""):'<div class="empty">Inget matchar filtret.</div>');
 pdetail()}
function pseal(m){const c=pst(m)[1];if(!m.notAfter){return `<div class="seal s-${c} k-pub" aria-hidden="true"><svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" class="rbg" style="stroke-dasharray:3 4;stroke-width:2"/><circle cx="60" cy="60" r="44.5" class="hair"/>${ROS.map((d,n)=>`<path d="${d}" class="ros r${n}"/>`).join("")}<circle cx="60" cy="60" r="23" class="core"/><text x="60" y="64" class="sv s4">ACME</text></svg></div>`}
 return seal(m,c)}
function pfacts(m){const R=[],add=(k,v)=>R.push(`<dt>${k}</dt><dd>${v}</dd>`),live=!!m.notAfter;
 add("Utfärdare",esc(m.providerName)+(m.issuerCN?` <span class="muted">${esc(m.issuerCN)}${m.issuerO?", "+esc(m.issuerO):""}</span>`:"")+(m.test?' <span class="flag">Test</span>':""));
 add("Verifiering",esc(ML[m.method])+(m.webroot?` <span class="muted mono">${esc(m.webroot)}</span>`:""));
 if(m.method==="http-builtin")add("Pausas under verifiering",esc((m.stopSvc||[]).map(x=>((PUBD.services||[]).find(v=>v.id===x)||{name:x}).name).join(", ")||"Inga"));
 add("Nyckel",esc(m.alg)+(m.profile?` <span class="muted">profil ${esc(m.profile)}</span>`:""));
 if(live){const d=left(m);add("Giltigt till",fmt(m.notAfter)+(!m.revoked?` <span class="muted">${d>=0?d+" dagar kvar":"gick ut för "+(-d)+" dagar sedan"}</span>`:""))}
 if(live&&!m.revoked)add("Förnyelse",m.autoRenew?"Automatiskt, omkring "+fmt(m.renewAt):m.method==="dns-manual"?"Manuellt, med nya TXT-poster":"Manuellt"+(m.renewAt?` <span class="muted">rekommenderas från ${fmt(m.renewAt)}</span>`:""));
 if(m.issuedAt)add("Senast utfärdat",fmt(m.issuedAt));
 if(m.revoked)add("Återkallad",fmt(m.revokedAt)+", "+esc(PRS[m.reason]||m.reason||""));
 if(m.serial)add("Serienummer",`<span class="mono fp">${esc(m.serial)}</span>`);
 if(m.fp)add("SHA-256",`<span class="mono fp">${esc(m.fp)}</span><button class="btn icon sm ghost" type="button" data-copy="${esc(m.fp)}" aria-label="Kopiera fingeravtryck" title="Kopiera">${ic("copy")}</button>`);
 let h=`<dl class="facts">${R.join("")}</dl><h3 class="sec">Domäner</h3><div class="sans">${m.domains.map(d=>`<span class="san"><em>${d.startsWith("*.")?"wildcard":"DNS"}</em>${esc(d)}</span>`).join("")}</div>`;
 const PF={"cert.pem":"Certifikat (PEM)","chain.pem":"Certifikat med mellanliggande certifikat (fullchain)","key.pem":"Privat nyckel, okrypterad","bundle.p12":"PKCS#12 med nyckel och kedja"};
 if(m.files.length)h+=`<h3 class="sec">Filer</h3><div class="files">${m.files.map(f=>`<a class="fileln" href="/pubfiles/${m.id}/${f}" download>${ic(f==="bundle.p12"?"pkg":"file")}<span><b>${f}</b><span>${PF[f]}</span></span>${ic("download")}</a>`).join("")}</div>`;
 if(m.files.includes("key.pem")&&m.dir)h+=plinks(m);
 if((m.history||[]).length>1)h+=`<h3 class="sec">Historik</h3><div class="hist">${m.history.slice().reverse().map(x=>`<div>${fmt(x.t)} · <span>giltigt till ${fmt(x.notAfter)}</span> · <span class="mono">${esc(String(x.serial).slice(0,16))}…</span></div>`).join("")}</div>`;
 return h}
let plink=lsGet("ca-plink")||"nginx";
function plinks(m){const D=m.dir.replace(/\/+$/,""),n=m.id,cp=(t,lbl)=>`<div class="txtw"><button class="btn icon sm ghost" type="button" data-copy="${esc(t)}" data-msg="Kopierat." aria-label="${lbl}" title="Kopiera">${ic("copy")}</button><pre class="ossl">${esc(t)}</pre></div>`;
 const row=(l,p)=>`<span class="tl">${l}</span><span class="tv">${esc(p)}</span><button class="btn icon sm ghost" type="button" data-copy="${esc(p)}" data-msg="Sökvägen kopierades." aria-label="Kopiera sökvägen" title="Kopiera">${ic("copy")}</button>`;
 let h=`<h3 class="sec">Sökvägar på servern</h3><div class="paths">${row("Mapp",D+"/")}${row("Fullchain",D+"/chain.pem")}${row("Nyckel",D+"/key.pem")}${row("Certifikat",D+"/cert.pem")}${m.files.includes("bundle.p12")?row("PKCS#12",D+"/bundle.p12"):""}</div>`;
 const T={nginx:["/etc/nginx/ssl","I server-blocket",d=>`ssl_certificate     ${d}/${n}.fullchain.pem;\nssl_certificate_key ${d}/${n}.key.pem;`,"sudo systemctl reload nginx"],
  apache:["/etc/apache2/ssl","I VirtualHost-blocket",d=>`SSLCertificateFile    ${d}/${n}.fullchain.pem\nSSLCertificateKeyFile ${d}/${n}.key.pem`,"sudo systemctl reload apache2"],
  freeradius:["/etc/freeradius/3.0/certs","I mods-available/eap, under tls-config tls-common",d=>`certificate_file = ${d}/${n}.fullchain.pem\nprivate_key_file = ${d}/${n}.key.pem\n#private_key_password = whatever`,"sudo systemctl restart freeradius"]};
 const L={nginx:"nginx",apache:"Apache",freeradius:"FreeRADIUS"};
 h+=`<div class="lnk"><h3 class="sec">Symbolisk länk</h3><div class="segc" role="group" aria-label="Tjänst">${Object.keys(T).map(k=>`<button type="button" data-plink="${k}" aria-pressed="${k===plink}">${L[k]}</button>`).join("")}</div>`;
 for(const k in T){const [d,where,conf,rel]=T[k];
  h+=`<div data-plinkp="${k}"${k===plink?"":" hidden"}><h4>Skapa länkarna</h4>${cp(`sudo mkdir -p ${d}\nsudo ln -sfn ${D}/chain.pem ${d}/${n}.fullchain.pem\nsudo ln -sfn ${D}/key.pem ${d}/${n}.key.pem`,"Kopiera kommandona")}<h4>${where}</h4>${cp(conf(d),"Kopiera konfigurationen")}<h4>Efter varje förnyelse</h4>${cp(rel,"Kopiera kommandot")}`;
  const sv=(PUBD.services||[]).find(v=>v.id===k);if(sv)h+=`<div class="svcb">${sv.actions.map(a=>`<button class="btn sm" type="button" data-svc="${k}" data-sact="${a}">${ic("refresh")}${a==="reload"?"Läs om "+sv.name:"Starta om "+sv.name}</button>`).join("")}</div>`;
  if(k==="freeradius"){h+=`<h4>Kontrollera att freerad kan läsa nyckeln</h4>${cp(`sudo -u freerad cat ${d}/${n}.key.pem > /dev/null && echo OK\nnamei -l ${D}/key.pem`,"Kopiera kommandona")}`;
   if(PUBD.pathBlock)h+=`<p class="note warn">Mappen ${PUBD.pathBlock} går inte att passera för andra användare, så freerad kommer inte åt filerna via länken. Ge mappen sökbehörighet (sudo chmod o+x ${PUBD.pathBlock}) eller flytta CA_DIR, till exempel till /opt/ca-manager/ca-data.</p>`}
  if(k==="freeradius"){const kg=m.permWant&&m.permWant.key,kn=m.permNow&&m.permNow.key;h+=`<p class="note">${kn&&(kn.user==="freerad"||kn.group==="freerad")?"Nyckeln ägs av freerad, så FreeRADIUS kan läsa den.":kg&&kg.group?"Nyckeln har gruppen "+kg.group+". Användaren freerad måste vara medlem i den gruppen, annars ange freerad som ägare eller grupp under Åtgärder.":"Nyckeln kan bara läsas av ägaren "+(kn?kn.user:PUBD.runUser||"")+". FreeRADIUS läser filerna som användaren freerad. Ange freerad som ägare eller grupp för nyckeln under Åtgärder."}</p>`}
  h+=`</div>`}
 return h+`<p class="note">Filerna skrivs om på samma sökväg vid varje förnyelse, så länkarna pekar alltid på det aktuella certifikatet. Tjänsten behöver läsas om efter förnyelsen för att börja använda det.</p></div>`}
function pstatusBox(m){
 if(m.state==="awaiting_dns"){const recs=((m.order||{}).auths||[]).filter(a=>a.type==="dns-01"&&a.status==="pending");
  return `<div class="stepbox"><h3>Lägg in TXT-posterna</h3><p>${recs.length===1?"Skapa den här TXT-posten hos din DNS-leverantör och tryck sedan Fortsätt verifieringen.":"Skapa de här TXT-posterna hos din DNS-leverantör och tryck sedan Fortsätt verifieringen. Har två poster samma namn ska båda finnas samtidigt."}</p>
  ${recs.map((a,n)=>`<div class="txtrec"><span class="tl">Namn</span><span class="tv mono">${esc(a.txt_name)}</span><button class="btn icon sm ghost" type="button" data-copy="${esc(a.txt_name)}" data-msg="Kopierat." aria-label="Kopiera namnet" title="Kopiera">${ic("copy")}</button><span class="tl">Värde</span><span class="tv mono">${esc(a.txt_value)}</span><button class="btn icon sm ghost" type="button" data-copy="${esc(a.txt_value)}" data-msg="Kopierat." aria-label="Kopiera värdet" title="Kopiera">${ic("copy")}</button><span class="tl">Typ</span><span class="tv">TXT, TTL 60–300 sekunder</span><span></span><span class="tl">I DNS</span><span class="tv" id="uvis${n}">Inte kontrollerad</span><span></span></div>`).join("")}
  <div class="arow"><button class="btn" type="button" id="ucheck">${ic("search")}Kontrollera DNS</button><button class="btn pri" type="button" id="ucont">${ic("check")}Fortsätt verifieringen</button><button class="btn warn" type="button" id="ucancel">${ic("x")}Avbryt beställningen</button></div></div>`}
 if(PBUSY.includes(m.state)){const st=["ordering","validating","issuing"],i=st.indexOf(m.state);
  const hint={"dns-cloudflare":"TXT-posterna skapas i Cloudflare och kontrolleras i DNS innan utfärdaren verifierar. Det kan ta några minuter.","dns-loopia":"TXT-posterna skapas hos Loopia och kontrolleras på Loopias namnservrar innan utfärdaren verifierar. Loopia publicerar ändringar med fördröjning, så det kan ta upp till "+Math.round(PUBD.loopiaWait/60)+" minuter.","http-builtin":"Hanteraren svarar på port "+PUBD.httpPort+" medan verifieringen pågår.","http-webroot":"Verifieringsfilerna ligger i "+(m.webroot||"")+"/.well-known/acme-challenge/ under verifieringen.","dns-manual":"Utfärdaren kontrollerar TXT-posterna."}[m.method];
  return `<div class="stepbox busy"><ol class="steps">${[["ordering","Beställer"],["validating","Verifierar domänerna"],["issuing","Utfärdar certifikatet"]].map((s,n)=>`<li class="${n<i?"done":n===i?"now":""}"><span class="dot"></span>${s[1]}</li>`).join("")}</ol><p>${esc(hint)}</p></div>`}
 if(m.state==="failed")return `<div class="act danger"><h3>${m.notAfter?"Förnyelsen misslyckades":"Beställningen misslyckades"}</h3><p class="errtxt">${esc(m.lastError||"")}</p><div class="arow"><button class="btn" type="button" id="uretry">${ic("refresh")}Försök igen</button></div></div>`;
 if(m.state==="cancelled")return `<div class="stepbox"><h3>Beställningen avbröts</h3><p>Inget certifikat utfärdades. Du kan försöka igen eller ta bort posten.</p><div class="arow"><button class="btn" type="button" id="uretry">${ic("refresh")}Försök igen</button></div></div>`;
 if(m.renewDue&&!m.revoked)return `<div class="stepbox"><h3>Dags att förnya</h3><p>${m.method==="dns-manual"?"Certifikatet förnyas inte automatiskt eftersom DNS-posterna läggs in manuellt. Förnya nu och lägg in de nya TXT-posterna.":m.renewBlock?"Automatisk förnyelse kunde inte pausa tjänsterna utan lösenord: "+m.renewBlock+". Förnya här och ange sudo-lösenordet, eller kör hanteraren som root.":"Förnya certifikatet innan det går ut."}</p><div class="arow"><button class="btn pri" type="button" id="uretry">${ic("refresh")}Förnya nu</button></div></div>`;
 return ""}
function pacts(m){const S=[],busy=PBUSY.includes(m.state)||m.state==="awaiting_dns",has=m.files.includes("cert.pem");
 S.push(`<div class="act"><h3>Förnya nu</h3><p>${m.method==="dns-manual"?"Ett nytt certifikat beställs med samma domäner. Du får nya TXT-poster att lägga in.":"Ett nytt certifikat beställs med samma domäner och verifieringssätt."}</p><div class="arow"><button class="btn" type="button" id="urenew"${busy?" disabled":""}>${ic("refresh")}Förnya nu</button></div></div>`);
 if(!m.revoked)S.push(`<div class="act"><h3>Automatisk förnyelse</h3><p>${m.method==="dns-manual"?"Går inte med manuell DNS-verifiering. Du får en markering när det är dags att förnya.":"Förnyas när utfärdaren föreslår det, annars när en tredjedel av giltighetstiden återstår."}</p><label class="chk" style="margin:0"><input type="checkbox" id="uauto"${m.autoRenew?" checked":""}${m.method==="dns-manual"?" disabled":""}><span>Förnya automatiskt</span></label></div>`);
 if(has&&m.files.includes("key.pem")){const hp=m.files.includes("bundle.p12");
  S.push(`<div class="act"><h3>PKCS#12</h3><p>${hp?"bundle.p12 finns. Skapa en ny för att byta lösenord eller format.":"Ingen bundle.p12 finns. Den innehåller nyckel, certifikat och hela kedjan."}</p><div class="arow"><input id="upw" type="password" placeholder="Lösenord" autocomplete="new-password" aria-label="Lösenord för PKCS#12"><select id="uleg" aria-label="Format"><option value="">Modern (AES-256)</option><option value="1">Legacy (3DES, SHA-1)</option></select><button class="btn" type="button" id="umk">${ic("pkg")}${hp?"Skapa om":"Skapa p12"}</button>${hp?`<button class="btn warn" type="button" id="udp12">${ic("trash")}Ta bort p12</button>`:""}</div></div>`)}
 if(m.method==="http-builtin")S.push(`<div class="act"><h3>Pausa tjänster under verifiering</h3><p>Tjänster som kör stoppas medan hanteraren svarar på port ${PUBD.httpPort} och startas igen direkt efteråt, även vid automatisk förnyelse. Utan root krävs sudo-lösenord vid förnyelse från panelen, och för automatisk förnyelse en sudo-regel utan lösenord.</p>${m.svcError?`<div class="warnbox">${esc(m.svcError)}</div>`:""}<div class="stopc" id="ustop">${stopBoxes("us",m.stopSvc||[])}</div><div class="arow" style="margin-top:12px"><button class="btn" type="button" id="ustopsave">Spara</button></div></div>`);
 if(has&&PUBD.permOk){const w=m.permWant||{cert:{},key:{}},n=m.permNow||{},row=(k,t,f)=>{const x=w[k]||{},c=n[k];
   return`<div class="permk"><h4>${t} <span class="muted" style="font-weight:400">${f}</span>${c?`<span class="now">${esc(c.user)}:${esc(c.group)} ${esc(c.mode)}</span>`:""}</h4><div class="permr"><div><label for="pu${k}">Ägare</label><input id="pu${k}" list="dlusers" value="${esc(x.user||"")}" placeholder="${esc(c?c.user:"oförändrad")}" autocomplete="off" spellcheck="false"></div><div><label for="pg${k}">Grupp</label><input id="pg${k}" list="dlgroups" value="${esc(x.group||"")}" placeholder="${esc(c?c.group:"oförändrad")}" autocomplete="off" spellcheck="false"></div><div><label for="pm${k}">Rättigheter</label><input id="pm${k}" value="${esc(x.mode||"")}" inputmode="numeric" maxlength="4" autocomplete="off"></div></div></div>`};
  S.push(`<div class="act"><h3>Ägare och rättigheter</h3><p>Tillämpas direkt och igen efter varje förnyelse. Tomma fält för ägare och grupp lämnar dem oförändrade. Ändringar som kräver root frågar efter sudo-lösenord.</p>${m.permPending?`<div class="warnbox">${m.permError?esc(m.permError):"Rättigheterna är inte tillämpade, eftersom det kräver sudo. Tillämpa dem nu."}</div>`:""}${row("cert","Certifikat och kedja","cert.pem, chain.pem")}${row("key","Nyckel","key.pem, bundle.p12")}
   <datalist id="dlusers">${(PUBD.users||[]).map(u=>`<option value="${esc(u)}">`).join("")}</datalist><datalist id="dlgroups">${(PUBD.groups||[]).map(g=>`<option value="${esc(g)}">`).join("")}</datalist>
   ${n.managerCanRead===false?'<p class="note" style="margin:10px 0 0">Hanteraren kan inte läsa nyckeln med nuvarande inställning, så PKCS#12 kan inte skapas. Förnyelse fungerar ändå.</p>':""}<div class="arow" style="margin-top:12px"><button class="btn pri" type="button" id="uperm">Spara och tillämpa</button>${m.permPending?'<button class="btn" type="button" id="uapply">Tillämpa nu</button>':""}</div></div>`)}
 if(has&&!m.revoked)S.push(`<div class="act danger"><h3>Återkalla hos utfärdaren</h3><p>Går inte att ångra. Tjänster som använder certifikatet slutar fungera tills de får ett nytt.</p><div class="arow"><select id="ursn" aria-label="Orsak">${Object.keys(PRS).map(k=>`<option value="${k}">${PRS[k]}</option>`).join("")}</select><button class="btn danger" type="button" id="urev"${busy?" disabled":""}>${ic("ban")}Återkalla</button></div></div>`);
 S.push(`<div class="act danger"><h3>Ta bort</h3><p>Certifikat, nyckel och historik tas bort från hanteraren. Certifikatet återkallas inte hos utfärdaren.</p><div class="arow"><button class="btn danger" type="button" id="udel"${PBUSY.includes(m.state)?" disabled":""}>${ic("trash")}Ta bort</button></div></div>`);
 return S.join("")}
function pdetail(){const el=$("#pdetail"),m=pitem(psel);
 if(!m){el.innerHTML=`<div class="dempty">${ic("globe","big")}<h3>Inget valt</h3><p>Välj ett publikt certifikat för detaljer, filer och åtgärder.</p></div>`;if(view==="public")closeSheet();return}
 if(!m.files.includes("cert.pem")&&pdtab==="txt")pdtab="info";const[s,c]=pst(m);
 const T=[["info","Översikt"],["act","Åtgärder"]];if(m.files.includes("cert.pem"))T.push(["dist","Distribution"],["txt","openssl"]);if(!m.files.includes("cert.pem")&&pdtab==="dist")pdtab="info";
 el.innerHTML=`<div class="dbar"><button class="btn ghost" type="button" id="uback">${ic("chevl")}<span>Tillbaka</span></button><span class="dbt cn">${esc(m.domains[0])}</span><button class="btn icon ghost" type="button" id="umore2" aria-haspopup="menu" aria-expanded="false" aria-label="Fler åtgärder">${ic("more")}</button></div>
 <div class="dhead">${pseal(m)}<div class="dtitle"><div class="kline">Publikt certifikat · ${esc(m.providerName)}</div><h2>${esc(m.domains[0])}</h2><div class="pills"><span class="pill s-${c}">${s}</span>${m.domains.length>1?`<span class="flag fe">+${m.domains.length-1} domäner</span>`:""}${m.test?'<span class="flag">Test</span>':""}${m.permPending?'<span class="flag fw">Rättigheter väntar</span>':""}${m.autoRenew&&!m.revoked?'<span class="flag fe">Förnyas automatiskt</span>':""}</div></div><button class="btn icon ghost dmore" type="button" id="umore" aria-haspopup="menu" aria-expanded="false" aria-label="Fler åtgärder">${ic("more")}</button></div>
 <div class="dtabs" role="tablist">${T.map(t=>`<button class="tab" type="button" role="tab" data-pdt="${t[0]}" aria-selected="${pdtab===t[0]}">${t[1]}</button>`).join("")}</div>
 <div class="dbody">${pdtab==="info"?pstatusBox(m)+pfacts(m):pdtab==="act"?pacts(m):pdtab==="dist"?distBox("pub:"+m.id):`<div class="txtw"><button class="btn sm" type="button" id="ucptxt">${ic("copy")}Kopiera</button><pre class="ossl" id="utxt">Läser med openssl…</pre></div>`}</div>`;
 const ring=el.querySelector(".ring");if(ring)requestAnimationFrame(()=>requestAnimationFrame(()=>{ring.style.strokeDashoffset=ring.dataset.off}));
 menuBtn($("#umore"),()=>pctxItems(m));menuBtn($("#umore2"),()=>pctxItems(m));$("#uback").onclick=()=>closeSheet();
 const B=(id,fn)=>{const e=$(id);if(e)e.onclick=fn};
 B("#ucheck",async()=>{const b=$("#ucheck");b.disabled=true;try{const r=await api("/api/public/checkdns",{id:m.id});r.records.forEach((x,n)=>{const e=$("#uvis"+n);if(e){e.textContent=x.visible?"Syns":"Syns inte än";e.className="tv "+(x.visible?"vis-ok":"vis-no")}});
  toast(r.records.every(x=>x.visible)?"Alla TXT-poster syns i DNS.":"Alla TXT-poster syns inte än. Det kan ta några minuter.",r.records.every(x=>x.visible)?"ok":"bad")}catch(e){if(!e.auth)toast(e.message,"bad")}b.disabled=false});
 B("#ucont",()=>pgo("continue",{id:m.id},"Verifieringen har startat."));
 B("#ucancel",async()=>{if(await ask({title:"Avbryta beställningen?",body:"Inget certifikat utfärdas. Du kan ta bort TXT-posterna hos din DNS-leverantör.",ok:"Avbryt beställningen",danger:true}))pgo("cancel",{id:m.id},"Beställningen avbröts.")});
 B("#uretry",()=>pgo("renew",{id:m.id},"En ny beställning har startat."));B("#urenew",()=>pgo("renew",{id:m.id},"En ny beställning har startat."));
 const ua=$("#uauto");if(ua)ua.onchange=()=>pgo("autorenew",{id:m.id,on:ua.checked},ua.checked?"Automatisk förnyelse påslagen.":"Automatisk förnyelse avslagen.");
 B("#umk",async()=>{if(!$("#upw").value){toast("Ange ett lösenord för PKCS#12.","bad");$("#upw").focus();return}
  if(m.files.includes("bundle.p12")&&!await ask({title:"Ersätta bundle.p12?",body:"Den befintliga PKCS#12-filen för "+m.cn+" skrivs över.",ok:"Ersätt"}))return;
  pgo("p12",{id:m.id,p12pw:$("#upw").value,p12legacy:$("#uleg").value==="1"},"PKCS#12 skapad för "+m.cn+".")});
 B("#udp12",async()=>{if(await ask({title:"Ta bort bundle.p12?",body:"Certifikat och nyckel för "+m.cn+" finns kvar, och du kan skapa en ny p12 senare.",ok:"Ta bort",danger:true}))pgo("delp12",{id:m.id},"PKCS#12-filen togs bort.")});
 B("#ustopsave",()=>pgo("stopsvc",{id:m.id,stop:stopSel("#ustop")},"Inställningen har sparats."));
 B("#uperm",async()=>{const v=k=>({user:$("#pu"+k).value.trim(),group:$("#pg"+k).value.trim(),mode:$("#pm"+k).value.trim()}),body={id:m.id,cert:v("cert"),key:v("key")};
  for(const k of ["cert","key"])if(!/^0?[0-7]{3}$/.test(body[k].mode)){toast("Rättigheterna ska anges som tre siffror 0–7, till exempel "+(k==="key"?"640":"644")+".","bad");$("#pm"+k).focus();return}
  if(parseInt(body.key.mode,8)&4&&!await ask({title:"Göra nyckeln läsbar för alla?",body:"Med "+body.key.mode+" kan alla användare på datorn läsa den privata nyckeln för "+m.cn+".",ok:"Spara ändå",danger:true}))return;
  const b=$("#uperm");b.disabled=true;try{const r=await sapi("/api/public/perm",body,"Att ändra ägare för filerna kräver root-behörighet.");await loadPub(true);if(r)toast("Rättigheterna för "+m.cn+" har tillämpats.")}catch(e){if(!e.auth)toast(e.message,"bad");await loadPub(true)}if($("#uperm"))$("#uperm").disabled=false});
 B("#uapply",async()=>{try{const r=await sapi("/api/public/applyperm",{id:m.id},"Att ändra ägare för filerna kräver root-behörighet.");await loadPub(true);if(r)toast("Rättigheterna för "+m.cn+" har tillämpats.")}catch(e){if(!e.auth)toast(e.message,"bad")}});
 B("#urev",()=>doPRevoke(m,$("#ursn").value));B("#udel",()=>doPDelete(m));
 if(pdtab==="dist")distLoad();
 if(pdtab==="txt"){B("#ucptxt",()=>copy($("#utxt").textContent,"Utskriften kopierades."));
  api("/api/public/detail?id="+encodeURIComponent(m.id)).then(t=>{if(psel===m.id&&$("#utxt"))$("#utxt").textContent=t.text}).catch(e=>{if($("#utxt"))$("#utxt").textContent=e.message})}}
async function pgo(a,body,msg){try{const r=await sapi("/api/public/"+a,body,"Att pausa tjänsterna under verifieringen kräver root-behörighet.");if(r===null)return null;await loadPub(true);if(msg)toast(msg);
 if(["renew","continue"].includes(a)){clearTimeout(ptimer);ptimer=setTimeout(()=>loadPub(true),800)}
 try{D.audit=(await api("/api/audit")).items;renderLog();tabs(scope().it)}catch(x){}return r}catch(e){if(!e.auth)toast(e.message,"bad");return null}}
async function doPRevoke(m,reason){if(await ask({title:"Återkalla "+m.cn+"?",body:"Certifikatet återkallas hos "+m.providerName+". Orsak: "+PRS[reason]+". Det går inte att ångra.",ok:"Återkalla",danger:true,typeName:m.cn}))pgo("revoke",{id:m.id,reason},m.cn+" återkallades hos utfärdaren.")}
async function doPDelete(m){if(await ask({title:"Ta bort "+m.cn+"?",body:"Certifikat, nyckel och historik tas bort från hanteraren. Certifikatet återkallas inte hos utfärdaren.",ok:"Ta bort",danger:true,typeName:m.files.includes("cert.pem")&&!m.revoked?m.cn:null})){const r=await pgo("delete",{id:m.id},m.cn+" togs bort.");if(r){psel=null;pdetail()}}}
function pfocus(m,s){psel=m.id;pdtab=s==="txt"?"txt":(s?"act":"info");setView("public");renderPub();openSheet();if(s&&s!=="txt"){const e=$(s);if(e){e.scrollIntoView({block:"center"});e.focus()}}}
function pctxItems(m){const busy=PBUSY.includes(m.state)||m.state==="awaiting_dns",its=[{head:m.cn}];
 if(m.state==="awaiting_dns")its.push({label:"Visa TXT-posterna",icon:"search",run:()=>pfocus(m)},"-");
 if(!busy)its.push({label:"Förnya nu",icon:"refresh",run:()=>pgo("renew",{id:m.id},"En ny beställning har startat.")});
 m.files.forEach(f=>its.push({label:"Ladda ner "+f,icon:"download",run:()=>dl(`/pubfiles/${m.id}/${f}`)}));
 if(m.fp)its.push("-",{label:"Kopiera fingeravtryck",icon:"copy",run:()=>copy(m.fp,"Fingeravtrycket kopierades.")});
 if(m.files.includes("cert.pem"))its.push({label:"Visa openssl-utskrift",icon:"file",run:()=>pfocus(m,"txt")});
 if(m.files.includes("key.pem"))its.push({label:m.files.includes("bundle.p12")?"Skapa om PKCS#12…":"Skapa PKCS#12…",icon:"pkg",run:()=>pfocus(m,"#upw")});
 its.push("-");if(m.files.includes("cert.pem")&&!m.revoked)its.push({label:"Återkalla hos utfärdaren…",icon:"ban",danger:true,run:()=>pfocus(m,"#ursn")});
 its.push({label:"Ta bort…",icon:"trash",danger:true,disabled:PBUSY.includes(m.state),run:()=>doPDelete(m)});return its}
function pmark(id){const mm=pitem(id);if(mm&&psel!==id&&(mm.state==="awaiting_dns"||PBUSY.includes(mm.state)||mm.state==="failed"))pdtab="info";psel=id;$$("#publist .row").forEach(x=>{const on=x.dataset.pid===id;x.classList.toggle("sel",on);x.setAttribute("aria-selected",on)});pdetail()}
function ppick(id){pmark(id);if(isPhone())openSheet();else if(innerWidth<1180)$("#pdetail").scrollIntoView({block:"start",behavior:"smooth"})}
/* new public certificate dialog */
const isIP=v=>/^\d{1,3}(\.\d{1,3}){3}$/.test(v)||(/^[0-9a-f:.]+$/i.test(v)&&v.includes(":"));
const ipOk=()=>$("#pprov").value==="custom"||/short/i.test($("#pprof").value||"");
function pipCheck(auto){const hasIP=pdoms.some(isIP),h=$("#pipH");h.classList.remove("bad");
 if(!hasIP){h.hidden=true;return true}
 if(auto&&!/short/i.test($("#pprof").value||"")){const o=[...$("#pprof").options].find(x=>/short/i.test(x.value));if(o){$("#pprof").value=o.value;h.hidden=false;h.textContent="Profilen "+o.value+" valdes eftersom certifikatet innehåller en IP-adress. Certifikatet gäller i ungefär 6 dagar och förnyas automatiskt.";return true}}
 if(ipOk()){if(auto!==false&&h.hidden){h.hidden=false;h.textContent="Certifikat med IP-adress gäller i ungefär 6 dagar och förnyas automatiskt."}return true}
 h.hidden=false;h.classList.add("bad");h.textContent=$("#pprofW").hidden?"Utfärdaren erbjuder ingen profil för IP-adresser. Ta bort IP-adressen eller välj en annan utfärdare.":"IP-adresser kräver profilen shortlived. Välj den under Profil.";return false}
function ptags(){$("#pdoms").querySelectorAll(".tag").forEach(t=>t.remove());pdoms.forEach((s,n)=>{const t=document.createElement("span");t.className="tag";
 t.innerHTML=`<em>${s.startsWith("*.")?"wildcard":isIP(s)?"IP":"DNS"}</em>${esc(s)}<button type="button" aria-label="Ta bort ${esc(s)}">${ic("x")}</button>`;t.querySelector("button").onclick=()=>{pdoms.splice(n,1);ptags();pmethUpd();$("#pdomin").focus()};$("#pdoms").insertBefore(t,$("#pdomin"))})}
function paddDom(){$("#pdomin").value.split(/[\s,;]+/).map(v=>v.trim().toLowerCase().replace(/\.$/,"")).filter(Boolean).map(v=>v.replace(/^\[(.*)\]$/,"$1")).forEach(v=>{if(!pdoms.includes(v))pdoms.push(v)});$("#pdomin").value="";ptags();pmethUpd();pipCheck(true)}
function setPMeth(k){pmeth=k;$$("#pmeth .kc").forEach(b=>b.setAttribute("aria-pressed",b.dataset.m===k));$("#pwebW").hidden=k!=="http-webroot";$("#pportH").hidden=k!=="http-builtin";$("#pstopW").hidden=k!=="http-builtin";
 const man=k==="dns-manual";$("#pauto").disabled=man;if(man)$("#pauto").checked=false;else if(!pautoTouched)$("#pauto").checked=PUBD.autoRenew;
 $("#pautoH").textContent=man?"Manuell DNS-verifiering kan inte förnyas automatiskt. Du får en markering när det är dags.":"Förnyas när utfärdaren föreslår det, annars när en tredjedel av giltighetstiden återstår."}
function httpLabels(){const p=PUBD.httpPort||80;ML["http-builtin"]="HTTP på port "+p;MDESC["http-builtin"]="Hanteraren svarar själv på port "+p+" under verifieringen.";
 const b=$('#pmeth .kc[data-m="http-builtin"]');if(b){b.querySelector("b").textContent=ML["http-builtin"];b.querySelector(".d").textContent=MDESC["http-builtin"]}}
function pdefMeth(){return PUBD.cloudflare?"dns-cloudflare":PUBD.loopia?"dns-loopia":"dns-manual"}
function pmethUpd(){const wild=pdoms.some(d=>d.startsWith("*.")),ip=pdoms.some(isIP);
 $$("#pmeth .kc").forEach(b=>{const m=b.dataset.m,off=(m==="dns-cloudflare"&&!PUBD.cloudflare)||(m==="dns-loopia"&&!PUBD.loopia)||(wild&&m.startsWith("http"))||(ip&&m.startsWith("dns"));b.disabled=off;
  b.title=m==="dns-cloudflare"&&!PUBD.cloudflare?"Sätt CLOUDFLARE_API_TOKEN överst i filen":m==="dns-loopia"&&!PUBD.loopia?"Sätt LOOPIA_API_USER och LOOPIA_API_PASSWORD överst i filen":wild&&m.startsWith("http")?"Wildcard kräver DNS-verifiering":ip&&m.startsWith("dns")?"IP-adresser kräver HTTP-verifiering":""});
 if(wild&&pmeth.startsWith("http"))setPMeth(pdefMeth());else if(ip&&pmeth.startsWith("dns"))setPMeth("http-builtin")}
async function pprovChange(){const id=$("#pprov").value;$("#pprovh").textContent="Hämtar uppgifter från utfärdaren…";$("#pprofW").hidden=true;$("#pprof").innerHTML='<option value="">Standard</option>';$("#pagreeW").hidden=false;$("#ptos").removeAttribute("href");
 try{const r=await api("/api/public/provider?id="+encodeURIComponent(id));if($("#pprov").value!==id)return;
  $("#pagreeW").hidden=!!r.account;if(r.tos)$("#ptos").href=r.tos;const pr=Object.entries(r.profiles||{});
  if(pr.length){$("#pprofW").hidden=false;$("#pprof").innerHTML='<option value="">Standard</option>'+pr.map(([k,v])=>`<option value="${esc(k)}">${esc(k)}: ${esc(String(v).slice(0,70))}</option>`).join("")}
  $("#pprovh").textContent=r.account?"Det finns redan ett ACME-konto hos utfärdaren.":"Ett ACME-konto skapas vid första beställningen.";pipCheck(true)}
 catch(e){if(!e.auth)$("#pprovh").textContent=e.message}}
document.addEventListener("change",e=>{if(e.target&&(e.target.id==="pprof"))pipCheck(false)});
function openPub(){const ps=PUBD.providers||[];
 $("#pprov").innerHTML=ps.map(p=>{const off=!p.available||(p.eab&&!p.eabOk);return`<option value="${p.id}"${off?" disabled":""}>${esc(p.name)}${p.eab&&!p.eabOk?" (kräver EAB-nycklar)":!p.available?" (inte inställd)":""}</option>`}).join("");
 const def=ps.find(p=>p.id===PUBD.default&&p.available&&(!p.eab||p.eabOk))||ps.find(p=>p.available&&(!p.eab||p.eabOk));if(def)$("#pprov").value=def.id;
 pdoms=[];ptags();$("#pdomin").value="";$("#pweb").value=PUBD.webroot||"";$("#palg").value="P-256";$("#pagree").checked=false;$("#perr").textContent="";pautoTouched=false;
 $("#pportH").textContent="Port "+PUBD.httpPort+" måste vara ledig på den här datorn och nåbar från internet för alla domänerna.";
 $("#pstop").innerHTML=stopBoxes("ps",PUBD.stopDefault||[]);$("#pstopH").textContent="Tjänster som kör stoppas medan hanteraren behöver port "+PUBD.httpPort+" och startas igen direkt efteråt, även vid automatisk förnyelse.";
 $("#pemailH").textContent=PUBD.email?"Kontaktadress för kontot: "+PUBD.email:"Ingen kontaktadress är inställd. Sätt ACME_EMAIL överst i filen för att få viktiga meddelanden från utfärdaren.";
 pmethUpd();setPMeth(pdefMeth());$("#dPub").showModal();$("#pdomin").focus();pprovChange()}
function stopBoxes(px,sel){return (PUBD.services||[]).map(v=>`<label class="chk"><input type="checkbox" data-stop="${v.id}" id="${px}_${v.id}"${sel.includes(v.id)?" checked":""}><span>${esc(v.name)}</span></label>`).join("")||'<span class="muted">Inga tjänster är inställda i SERVICES.</span>'}
const stopSel=sel=>$$(sel+" [data-stop]").filter(x=>x.checked).map(x=>x.dataset.stop);
async function pubNow(){if(!pipCheck(true)){toast($("#pipH").textContent,"bad");return}paddDom();const b=$("#pgo");$("#perr").textContent="";
 if(!pdoms.length){$("#perr").textContent="Ange minst ett domännamn.";return}
 if(!$("#pagreeW").hidden&&!$("#pagree").checked){$("#perr").textContent="Godkänn utfärdarens villkor för att skapa ett ACME-konto.";return}
 b.disabled=true;b.textContent="Beställer…";
 try{const r=await sapi("/api/public/order",{provider:$("#pprov").value,domains:pdoms,method:pmeth,webroot:$("#pweb").value,alg:$("#palg").value,profile:$("#pprof").value||"",autoRenew:$("#pauto").checked,agree:$("#pagree").checked,stopSvc:pmeth==="http-builtin"?stopSel("#pstop"):[]},"Att pausa tjänsterna under verifieringen kräver root-behörighet.");
  if(!r){b.disabled=false;b.textContent="Beställ certifikat";return}
  psel=r.id;pdtab="info";$("#dPub").close();setView("public");await loadPub(true);openSheet();toast("Beställningen har skickats. Följ förloppet i detaljvyn.");clearTimeout(ptimer);ptimer=setTimeout(()=>loadPub(true),800)}
 catch(e){$("#perr").textContent=e.message}b.disabled=false;b.textContent="Beställ certifikat"}

/* ---------- detail view ---------- */
function info(i,is){const live=!i.deleted,R=[],add=(k,v)=>R.push(`<dt>${k}</dt><dd>${v}</dd>`);
 add("Typ",esc(KIND[i.kind]+(i.kind==="csr"?" för "+KIND[i.ctype].toLowerCase()+"certifikat":""))+" · "+esc(i.alg));
 add("Utfärdare",is?`<button class="link" type="button" data-goto="${is.id}">${esc(is.cn)}</button>`:i.kind==="csr"?"Ej signerad":i.kind==="root"?"Självsignerad":"Ej kopplad, CA:n finns inte i appen");
 if(i.org||i.cc)add("Organisation",esc([i.org,i.cc].filter(Boolean).join(", ")));
 if(i.email)add("E-post",esc(i.email)+(i.emailInherited?` <span class="muted">ärvd från ${esc(is?is.cn:"överordnad CA")}</span>`:""));
 if(i.ipsec)add("Profil","IPsec, identifierad via EKU");
 if(i.notAfter){const d=left(i);add("Giltigt till",fmt(i.notAfter)+(live&&!i.revoked?` <span class="muted">${d>=0?d+" dagar kvar":"gick ut för "+(-d)+" dagar sedan"}</span>`:""))}
 if(i.revoked)add("Återkallad",fmt(i.revokedAt)+", "+esc(RS[i.reason]||i.reason));
 if(i.deleted)add("Raderad",fmt(i.deletedAt)+' <span class="muted">Certifikat och nycklar är borttagna.</span>');
 if(isCA(i)&&live)add("CRL",i.crlUntil?"Giltig till "+fmt(i.crlUntil):"Ingen skapad");
 if(i.serial)add("Serienummer",`<span class="mono fp">${esc(i.serial)}</span>`);
 if(i.fp)add("SHA-256",`<span class="mono fp">${esc(i.fp)}</span><button class="btn icon sm ghost" type="button" data-copy="${esc(i.fp)}" aria-label="Kopiera fingeravtryck" title="Kopiera">${ic("copy")}</button>`);
 let h=`<dl class="facts">${R.join("")}</dl>`;
 if(i.sans.length)h+=`<h3 class="sec">Alternativa namn</h3><div class="sans">${i.sans.map(s=>`<span class="san"><em>${typ(s)}</em>${esc(s)}</span>`).join("")}</div>`;
 if(i.files.length)h+=`<h3 class="sec">Filer</h3><div class="files">${i.files.map(f=>`<a class="fileln" href="/files/${i.id}/${f}" download>${ic(f==="bundle.p12"?"pkg":"file")}<span><b>${f}</b><span>${FDESC[f]||""}</span></span>${ic("download")}</a>`).join("")}</div>`;
 const ch=D.items.filter(x=>x.issuer===i.id);
 if(ch.length)h+=`<h3 class="sec">Utfärdat av denna CA</h3><div class="sans">${ch.map(x=>`<button class="san link" type="button" data-goto="${x.id}" style="text-decoration:none;color:var(--ink)"><span class="g k-${x.kind}"></span>${esc(x.cn)}</button>`).join("")}</div>`;
 return h}
const issOpts=pick=>{const g={};activeCAs().forEach(c=>(g[rootOf(c)]=g[rootOf(c)]||[]).push(c));return Object.keys(g).map(k=>`<optgroup label="Träd: ${esc((item(k)||{}).cn)}">${g[k].map(c=>`<option value="${c.id}"${c.id===pick?" selected":""}>${esc(c.cn)}</option>`).join("")}</optgroup>`).join("")};
const crlSel=id=>{const d=CFG.defaults.crlDays,L=CRLD.some(c=>c[0]===d)?CRLD:CRLD.concat([[d,d+" dagar"]]).sort((a,b)=>a[0]-b[0]);return`<select id="${id}" aria-label="CRL:ns giltighet">${L.map(c=>`<option value="${c[0]}"${c[0]===d?" selected":""}>${c[1]}</option>`).join("")}</select>`};
function acts(i){const live=!i.deleted,ca=isCA(i),S=[];
 if(ca&&live&&!i.revoked)S.push(`<div class="act"><h3>Utfärda från denna CA</h3><p>Öppnar formuläret med ${esc(i.cn)} förvald som utfärdare.</p><div class="arow"><button class="btn" type="button" data-issue="server">${ic("plus")}Servercertifikat</button><button class="btn" type="button" data-issue="client">${ic("plus")}Klientcertifikat</button>${i.kind==="root"?`<button class="btn" type="button" data-issue="sub">${ic("plus")}Underordnad CA</button>`:""}</div></div>`);
 if(i.kind==="csr"&&live){const hasKey=i.files.includes("key.pem"),pickCA=activeCAs().some(c=>c.id===trs)?trs:"";
  S.push(`<div class="act"><h3>Signera CSR</h3><p>Certifikatet flyttas in under vald CA när det är signerat.</p><div class="grid2"><div class="f"><label for="sis">Utfärdare</label><select id="sis">${issOpts(pickCA)||'<option value="">Ingen aktiv CA</option>'}</select></div><div class="f"><label for="sct">Typ</label><select id="sct"><option value="server"${i.ctype==="server"?" selected":""}>Servercertifikat</option><option value="client"${i.ctype==="client"?" selected":""}>Klientcertifikat</option></select></div><div class="f"><label for="sdy">Giltighet</label><select id="sdy"><option value="90">90 dagar</option><option value="365" selected>1 år</option><option value="397">397 dagar</option><option value="730">2 år</option><option value="1825">5 år</option></select></div>${hasKey?`<div class="f"><label for="spw">PKCS#12-lösenord, valfritt</label><input id="spw" type="password" autocomplete="new-password"></div><div class="f"><label for="sleg">PKCS#12-format</label><select id="sleg"><option value="">Modern (AES-256)</option><option value="1">Legacy (3DES, SHA-1)</option></select></div>`:""}<div class="f full"><label class="chk" style="margin:0"><input type="checkbox" id="sip"${i.ipsecWant?" checked":""}><span>IPsec-profil</span></label><label class="chk"><input type="checkbox" id="sem"><span>Ärv e-post från CA <em id="shint"></em></span></label></div></div><div class="arow" style="margin-top:14px"><button class="btn pri" type="button" id="sgn">${ic("pen")}Signera</button></div></div>`)}
 if(live&&i.kind!=="csr"&&i.files.includes("key.pem")){const has=i.files.includes("bundle.p12");
  S.push(`<div class="act"><h3>PKCS#12</h3><p>${has?"bundle.p12 finns. Skapa en ny för att byta lösenord eller format.":"Ingen bundle.p12 finns. Den innehåller nyckel, certifikat och hela kedjan."}</p>${i.revoked?"":`<div class="arow"><input id="ppw" type="password" placeholder="Lösenord" autocomplete="new-password" aria-label="Lösenord för PKCS#12"><select id="pleg" aria-label="Format"><option value="">Modern (AES-256)</option><option value="1">Legacy (3DES, SHA-1)</option></select><button class="btn" type="button" id="pmk">${ic("pkg")}${has?"Skapa om":"Skapa p12"}</button>${has?`<button class="btn warn" type="button" id="pdel">${ic("trash")}Ta bort p12</button>`:""}</div>`}${i.revoked&&has?`<div class="arow"><button class="btn warn" type="button" id="pdel">${ic("trash")}Ta bort p12</button></div>`:""}</div>`)}
 if(ca&&live)S.push(`<div class="act"><h3>CRL</h3><p>${i.crlUntil?"Nuvarande CRL gäller till "+fmt(i.crlUntil)+".":"Ingen CRL skapad än."} Lägg ut den nya crl.pem på RADIUS-servern eller gatewayen efter varje ändring.</p><div class="arow">${crlSel("crl2")}<button class="btn" type="button" id="crlb">${ic("refresh")}Förnya CRL</button>${i.files.includes("crl.pem")?`<button class="btn warn" type="button" id="dcrl">${ic("trash")}Ta bort CRL</button>`:""}</div></div>`);
 if(live&&!i.revoked&&i.kind!=="csr")S.push(`<div class="act danger"><h3>Återkalla</h3><p>Går inte att ångra.${i.issuer?" Utfärdarens crl.pem uppdateras direkt.":" En rot-CA markeras bara som återkallad, eftersom ingen kan publicera en CRL för den."}</p><div class="arow"><select id="rsn" aria-label="Orsak">${Object.keys(RS).map(k=>`<option value="${k}">${RS[k]}</option>`).join("")}</select>${i.issuer?crlSel("crl"):""}<button class="btn danger" type="button" id="rev">${ic("ban")}Återkalla</button></div></div>`);
 if(live){const k=desc(i.id).length;S.push(`<div class="act danger"><h3>${i.kind==="csr"?"Ta bort CSR":"Ta bort med filer"}</h3><p>${i.kind==="csr"?"CSR:n och dess nyckel raderas direkt.":"Certifikat, nyckel, kedja och p12 raderas från disk. Posten blir kvar som raderad"+(k?`, och ${k} underordnade certifikat raderas samtidigt.`:".")}</p><div class="arow"><button class="btn danger" type="button" id="del">${ic("trash")}Ta bort</button></div></div>`)}
 else S.push(`<div class="act"><h3>Rensa från listan</h3><p>Tar bort den raderade posten helt. Händelseloggen behåller sin rad.</p><div class="arow"><button class="btn" type="button" id="pur">${ic("trash")}Rensa från listan</button></div></div>`);
 return S.join("")}
function detail(){const el=$("#detail"),i=item(sel);
 if(!i){lastSeal=null;if(view!=="public")closeSheet();el.innerHTML=`<div class="dempty">${ic("shield","big")}<h3>Inget valt</h3><p>Välj ett certifikat i kedjan för detaljer, filer och åtgärder. Högerklicka på en rad för snabbmenyn.</p></div>`;return}
 const live=!i.deleted;if(!live&&dtab==="txt")dtab="info";const[s,c]=st(i),is=item(i.issuer);
 const T=[["info","Översikt"],["act","Åtgärder"]];const dok=live&&i.kind!=="csr"&&(i.files||[]).includes("cert.pem");if(dok)T.push(["dist","Distribution"]);if(live)T.push(["txt","openssl"]);if(!dok&&dtab==="dist")dtab="info";
 el.innerHTML=`<div class="dbar"><button class="btn ghost" type="button" id="dback">${ic("chevl")}<span>Tillbaka</span></button><span class="dbt cn">${esc(i.cn)}</span><button class="btn icon ghost" type="button" id="dmore2" aria-haspopup="menu" aria-expanded="false" aria-label="Fler åtgärder">${ic("more")}</button></div><div class="dhead">${seal(i)}<div class="dtitle"><div class="kline">${esc(KIND[i.kind])}${i.imported?" · importerad":""}</div><h2>${esc(i.cn)}</h2><div class="pills"><span class="pill s-${c}">${s}</span>${i.ipsec&&i.kind!=="csr"?'<span class="flag">IPsec</span>':""}${i.emailInherited?'<span class="flag fe">E-post ärvd</span>':""}</div></div><button class="btn icon ghost dmore" type="button" id="dmore" aria-haspopup="menu" aria-expanded="false" aria-label="Fler åtgärder">${ic("more")}</button></div>
 <div class="dtabs" role="tablist">${T.map(t=>`<button class="tab" type="button" role="tab" data-dt="${t[0]}" aria-selected="${dtab===t[0]}">${t[1]}</button>`).join("")}</div>
 <div class="dbody">${dtab==="info"?info(i,is):dtab==="act"?acts(i):dtab==="dist"?distBox("priv:"+i.id):`<div class="txtw"><button class="btn sm" type="button" id="cptxt">${ic("copy")}Kopiera</button><pre class="ossl" id="txt">Läser med openssl…</pre></div>`}</div>`;
 const ring=el.querySelector(".ring");if(ring)requestAnimationFrame(()=>requestAnimationFrame(()=>{ring.style.strokeDashoffset=ring.dataset.off}));
 menuBtn($("#dmore"),()=>ctxItems(i));menuBtn($("#dmore2"),()=>ctxItems(i));$("#dback").onclick=()=>closeSheet();
 const B=(id,fn)=>{const e=$(id);if(e)e.onclick=fn};
 el.querySelectorAll("[data-issue]").forEach(b=>b.onclick=()=>openForm(b.dataset.issue,i.id));
 B("#rev",()=>doRevoke(i,$("#rsn").value,$("#crl")?+$("#crl").value:CFG.defaults.crlDays));
 B("#del",()=>doDelete(i));B("#pur",()=>doPurge(i));
 B("#crlb",()=>go("/api/crl",{id:i.id,crldays:+$("#crl2").value},"CRL förnyad för "+i.cn+"."));
 B("#dcrl",async()=>{if(await ask({title:"Ta bort CRL för "+i.cn+"?",body:"Listan över återkallade certifikat finns kvar i CA:n. Du kan skapa en ny CRL med Förnya CRL.",ok:"Ta bort CRL",danger:true}))go("/api/delcrl",{id:i.id},"CRL-filen togs bort.")});
 B("#pmk",async()=>{if(!$("#ppw").value){toast("Ange ett lösenord för PKCS#12.","bad");$("#ppw").focus();return}
  if(i.files.includes("bundle.p12")&&!await ask({title:"Ersätta bundle.p12?",body:"Den befintliga PKCS#12-filen för "+i.cn+" skrivs över.",ok:"Ersätt"}))return;
  go("/api/p12",{id:i.id,p12pw:$("#ppw").value,p12legacy:$("#pleg").value==="1"},"PKCS#12 skapad för "+i.cn+".")});
 B("#pdel",async()=>{if(await ask({title:"Ta bort bundle.p12?",body:"Certifikat och nyckel för "+i.cn+" finns kvar, och du kan skapa en ny p12 senare.",ok:"Ta bort",danger:true}))go("/api/delp12",{id:i.id},"PKCS#12-filen togs bort.")});
 if($("#sis")){const sv=()=>{const ca=item($("#sis").value),has=!!(ca&&ca.email);$("#sem").checked=has;$("#sem").disabled=!has;$("#shint").textContent=has?ca.email:"CA:n saknar e-post"};$("#sis").onchange=sv;sv()}
 B("#sgn",()=>{if(!$("#sis").value){toast("Det finns ingen aktiv CA att signera med.","bad");return}
  go("/api/sign",{id:i.id,issuer:$("#sis").value,ctype:$("#sct").value,days:+$("#sdy").value,p12pw:$("#spw")?$("#spw").value:"",p12legacy:$("#sleg")?$("#sleg").value==="1":false,ipsec:$("#sip").checked,inheritEmail:$("#sem").checked},
   "CSR:n signerades och flyttades in i trädet.",()=>{const ca=item($("#sis").value);if(ca)trs=rootOf(ca);dtab="info"})});
 if(dtab==="dist")distLoad();
 if(dtab==="txt"){B("#cptxt",()=>copy($("#txt").textContent,"Utskriften kopierades."));
  if(txt[i.id])$("#txt").textContent=txt[i.id];
  else api("/api/detail?id="+encodeURIComponent(i.id)).then(t=>{txt[i.id]=t.text;if(sel===i.id&&$("#txt"))$("#txt").textContent=t.text}).catch(e=>{if($("#txt"))$("#txt").textContent=e.message})}}
async function doRevoke(i,reason,crldays){if(await askFor(i,{title:"Återkalla "+i.cn+"?",body:"Orsak: "+RS[reason]+". Det går inte att ångra."+(i.issuer?" Utfärdarens crl.pem uppdateras.":""),ok:"Återkalla",danger:true}))go("/api/revoke",{id:i.id,reason,crldays},i.cn+" återkallades.")}
async function doDelete(i){const k=desc(i.id).length;
 if(await askFor(i,{title:i.kind==="csr"?"Ta bort CSR:n för "+i.cn+"?":"Ta bort "+i.cn+"?",body:i.kind==="csr"?"CSR:n och dess nyckel raderas permanent.":"Certifikat och nycklar raderas"+(k?", liksom "+k+" underordnade certifikat":"")+". Posten blir kvar i listan som raderad.",ok:"Ta bort",danger:true}))
  go("/api/delete",{id:i.id,cascade:true},i.kind==="csr"?"CSR:n togs bort.":i.cn+" togs bort med sina filer.",()=>{if(i.kind==="csr")sel=null})}
async function doPurge(i){if(await ask({title:"Rensa "+i.cn+" från listan?",body:"Posten försvinner helt. Händelseloggen behåller sin rad.",ok:"Rensa",danger:true}))go("/api/purge",{id:i.id},i.cn+" rensades från listan.",()=>{sel=null})}
function focusAct(i,s){sel=i.id;dtab="act";select(i.id);const e=$(s);if(e){e.scrollIntoView({block:"center"});e.focus()}}
function ctxItems(i){const live=!i.deleted,its=[{head:i.cn}];
 if(isCA(i)&&live&&!i.revoked){its.push({label:"Utfärda servercertifikat",icon:"plus",run:()=>openForm("server",i.id)},{label:"Utfärda klientcertifikat",icon:"plus",run:()=>openForm("client",i.id)});if(i.kind==="root")its.push({label:"Utfärda underordnad CA",icon:"plus",run:()=>openForm("sub",i.id)});its.push("-")}
 if(i.kind==="csr"&&live)its.push({label:"Signera CSR…",icon:"pen",run:()=>focusAct(i,"#sis")},"-");
 i.files.forEach(f=>its.push({label:"Ladda ner "+f,icon:"download",run:()=>dl(`/files/${i.id}/${f}`)}));
 if(i.files.length)its.push("-");
 if(i.fp)its.push({label:"Kopiera fingeravtryck",icon:"copy",run:()=>copy(i.fp,"Fingeravtrycket kopierades.")});
 if(live)its.push({label:"Visa openssl-utskrift",icon:"file",run:()=>{dtab="txt";select(i.id)}});
 if(isCA(i)&&live)its.push({label:"Förnya CRL…",icon:"refresh",run:()=>focusAct(i,"#crl2")});
 if(live&&i.kind!=="csr"&&i.files.includes("key.pem")&&!i.revoked)its.push({label:i.files.includes("bundle.p12")?"Skapa om PKCS#12…":"Skapa PKCS#12…",icon:"pkg",run:()=>focusAct(i,"#ppw")});
 its.push("-");
 if(live&&!i.revoked&&i.kind!=="csr")its.push({label:"Återkalla…",icon:"ban",danger:true,run:()=>focusAct(i,"#rsn")});
 if(live)its.push({label:i.kind==="csr"?"Ta bort CSR…":"Ta bort med filer…",icon:"trash",danger:true,run:()=>doDelete(i)});
 else its.push({label:"Rensa från listan…",icon:"trash",danger:true,run:()=>doPurge(i)});
 return its}

/* ---------- new certificate ---------- */
function setKind(k){kind=k;$$("#seg .kc").forEach(b=>b.setAttribute("aria-pressed",b.dataset.k===k));
 const ca=k==="root"||k==="sub";$("#issW").style.display=k==="root"?"none":"";$("#sanW").style.display=ca?"none":"";
 $("#cnL").textContent=k==="server"?"Namn (CN), t.ex. värdnamn":k==="client"?"Namn på användare eller enhet (CN)":"Namn på CA (CN)";
 $("#sanL").textContent=k==="server"?"Alternativa namn och IP-adresser (SAN)":"E-post eller namn (valfritt)";
 $("#alg").innerHTML=(k==="root"?["P-384","P-521","P-256"]:["P-256","P-384","RSA-2048","RSA-3072"]).map(a=>`<option>${a}</option>`).join("");$("#alg").value=k==="root"?CFG.defaults.rootAlg:CFG.defaults.alg;
 $("#days").value=DAYS[k];$("#wcW").style.display=k==="server"?"":"none";$("#ipW").style.display=k==="server"||k==="client"?"":"none";
 $("#emOwn").style.display=ca?"":"none";$("#emIW").style.display=k==="root"?"none":"";$("#dNewT").textContent=k==="root"?"Nytt träd (rot-CA)":"Nytt certifikat";pre(true);upd()}
function auto(id,v){const e=$(id);if(e.value===""||e.value===e.dataset.auto){e.value=v||"";e.dataset.auto=v||""}}
function pre(reset){const is=kind==="root"?null:item($("#iss").value);auto("#org",is&&is.org||CFG.defaults.org);auto("#cc",is&&is.cc||CFG.defaults.cc);
 if(kind!=="root"&&(reset||!$("#emI").dataset.touched))$("#emI").checked=!!(is&&is.email);
 if(kind==="root"&&$("#em").value===$("#em").dataset.auto){$("#em").value="";$("#em").dataset.auto=""}emU()}
function emU(){const is=item($("#iss").value),on=kind!=="root"&&$("#emI").checked,ca=kind==="root"||kind==="sub";$("#em").disabled=on&&ca;
 if(on&&ca){$("#em").value=is&&is.email||"";$("#em").dataset.auto=$("#em").value}
 $("#emH").textContent=on?(is&&is.email?(ca?"Ärvs från "+is.cn+".":is.email+" läggs till som e-post i SAN, ärvd från "+is.cn+"."):"Utfärdaren har ingen e-postadress"+(ca?". Avmarkera för att ange en egen.":".")):""}
function upd(){const d=+$("#days").value,is=item($("#iss").value);$$("#pre button").forEach(b=>b.setAttribute("aria-pressed",+b.dataset.d===d));
 if(!(d>0)){$("#endd").textContent="";return}const end=new Date(Date.now()+d*864e5);let t="Går ut "+fmt(end)+".";
 if(kind!=="root"&&is&&end>new Date(is.notAfter))t+=" Kortas till utfärdarens slutdatum "+fmt(is.notAfter)+".";$("#endd").textContent=t}
function chips(){$("#chips").querySelectorAll(".tag").forEach(t=>t.remove());sans.forEach((s,n)=>{const t=document.createElement("span");t.className="tag";
 t.innerHTML=`<em>${typ(s)}</em>${esc(s)}<button type="button" aria-label="Ta bort ${esc(s)}">${ic("x")}</button>`;t.querySelector("button").onclick=()=>{sans.splice(n,1);chips();$("#sanin").focus()};$("#chips").insertBefore(t,$("#sanin"))})}
function addSan(){const v=$("#sanin").value.trim().replace(/,$/,"");if(v&&!sans.includes(v))sans.push(v);$("#sanin").value="";chips()}
function openForm(k,iss){const cas=activeCAs();
 $("#iss").innerHTML=issOpts("");
 if(!iss){const s=item(sel),ok=x=>x&&cas.some(c=>c.id===x.id);if(ok(s))iss=s.id;else if(s&&ok(item(s.issuer)))iss=s.issuer;else if(cas.some(c=>c.id===trs))iss=trs}
 if(iss)$("#iss").value=iss;
 ["#org","#cc","#em"].forEach(x=>{$(x).value="";$(x).dataset.auto=""});delete $("#emI").dataset.touched;
 sans=[];chips();$("#wc").checked=false;$("#ips").checked=false;$("#cn").value="";$("#pw").value="";$("#p12f").value="";$("#p12d").open=false;$("#err").textContent="";
 $$("#seg .kc").forEach(b=>{const need=b.dataset.k!=="root";b.disabled=need&&!cas.length;b.title=b.disabled?"Skapa eller importera en CA först":""});
 if(k&&k!=="root"&&!cas.length)k="root";setKind(k||(cas.length?"server":"root"));$("#dNew").showModal();$("#cn").focus()}
async function issueNow(){addSan();const b=$("#go");b.disabled=true;b.textContent="Skapar…";$("#err").textContent="";
 try{const r=await api("/api/issue",{kind,cn:$("#cn").value,org:$("#org").value,cc:$("#cc").value,alg:$("#alg").value,days:+$("#days").value,sans,issuer:$("#iss").value,p12pw:$("#pw").value,wildcard:$("#wc").checked,ipsec:$("#ips").checked,email:$("#em").value,inheritEmail:kind!=="root"&&$("#emI").checked,p12legacy:$("#p12f").value==="1"});
  sel=r.id;flt="all";q="";$("#q").value="";dtab="info";if(kind==="root")trs=r.id;$("#pw").value="";$("#dNew").close();await load();setView("tree");openSheet();toast(($("#cn").value||"Certifikatet")+" utfärdades.")}
 catch(e){$("#err").textContent=e.message}b.disabled=false;b.textContent="Skapa med openssl"}

/* ---------- import and CSR ---------- */
const rd=(f,bin)=>new Promise((ok,no)=>{const r=new FileReader();r.onerror=()=>no(new Error("Kunde inte läsa filen "+f.name));r.onload=()=>{if(!bin)return ok(r.result);let s="";for(const b of new Uint8Array(r.result))s+=String.fromCharCode(b);ok(btoa(s))};bin?r.readAsArrayBuffer(f):r.readAsText(f)});
function resetDrops(scopeEl){scopeEl.querySelectorAll(".drop").forEach(z=>{const inp=z.querySelector("input");inp.value="";z.classList.remove("has");z.querySelector(".dn").textContent=z.dataset.def})}
function setFmt(f){fmtImp=f;$$("#ifmt button").forEach(b=>b.setAttribute("aria-pressed",b.dataset.v===f));$("#ipem").hidden=f!=="pem";$("#ip12").hidden=f!=="p12"}
function openImp(){resetDrops($("#dImp"));["#ikpw","#ip12pw"].forEach(x=>$(x).value="");$("#ictype").value="";$("#ierr").textContent="";setFmt("pem");$("#dImp").showModal()}
async function importNow(){const b=$("#igo"),pem=fmtImp==="pem",f=id=>$(id).files[0];$("#ierr").textContent="";
 try{if(pem&&(!f("#icert")||!f("#ikey")))throw new Error("Välj både certifikat och privat nyckel.");if(!pem&&!f("#ip12f"))throw new Error("Välj en PKCS#12-fil.");
  b.disabled=true;b.textContent="Importerar…";
  const body=pem?{format:"pem",cert:await rd(f("#icert")),key:await rd(f("#ikey")),chain:f("#ichain")?await rd(f("#ichain")):"",keypw:$("#ikpw").value,ctype:$("#ictype").value}:{format:"p12",ctype:$("#ictype").value,p12:await rd(f("#ip12f"),true),p12pw:$("#ip12pw").value};
  const r=await api("/api/import",body);sel=r.id;trs=r.id;flt="all";dtab="info";$("#dImp").close();await load();setView("tree");openSheet();
  toast(((item(r.id)||{}).cn||"Certifikatet")+" importerades."+(r.linked?" "+r.linked+" certifikat kopplades in under sin utfärdande CA.":""))}
 catch(e){$("#ierr").textContent=e.message}b.disabled=false;b.textContent="Importera"}
function setCmode(m){cmode=m;$$("#cmode button").forEach(b=>b.setAttribute("aria-pressed",b.dataset.v===m));$("#cnew").hidden=m!=="new";$("#cimp").hidden=m!=="imp";$("#cgo").textContent=m==="new"?"Skapa CSR":"Importera CSR";$("#dCsrT").textContent=m==="new"?"Ny CSR":"Importera CSR"}
function openCsr(m){resetDrops($("#dCsr"));["#ccn","#csan","#ckpw"].forEach(x=>$(x).value="");$("#corg").value=CFG.defaults.org;$("#ccc").value=CFG.defaults.cc;$("#calg").value=CFG.defaults.alg;$("#cips").checked=false;$("#cerr").textContent="";setCmode(m||"new");$("#dCsr").showModal();if(cmode==="new")$("#ccn").focus()}
async function csrNow(){const b=$("#cgo"),n=cmode==="new";$("#cerr").textContent="";
 try{let url,body;
  if(n){url="/api/csr";body={ctype:$("#cct").value,cn:$("#ccn").value,org:$("#corg").value,cc:$("#ccc").value,alg:$("#calg").value,ipsec:$("#cips").checked,sans:$("#csan").value.split(/[\s,;]+/).filter(Boolean)}}
  else{const f=$("#cfile").files[0],k=$("#ckey").files[0];if(!f)throw new Error("Välj en CSR-fil.");url="/api/csrimport";body={ctype:$("#cct").value,csr:await rd(f),key:k?await rd(k):"",keypw:$("#ckpw").value}}
  b.disabled=true;const r=await api(url,body);sel=r.id;trs="_csr";flt="all";dtab="act";$("#dCsr").close();await load();setView("tree");openSheet();toast(n?"CSR skapad. Signera den under Åtgärder.":"CSR importerad. Signera den under Åtgärder.")}
 catch(e){$("#cerr").textContent=e.message}b.disabled=false}
async function linkAll(){try{const r=await api("/api/link",{});await load();toast(r.linked?r.linked+" certifikat kopplades in under sin utfärdande CA.":"Inga ej kopplade certifikat kunde matchas mot en CA i appen.")}catch(e){toast(e.message,"bad")}}
async function clearCsr(){const n=D.items.filter(i=>i.kind==="csr").length;if(!n){toast("Det finns inga väntande CSR.");return}
 if(await ask({title:"Rensa alla väntande CSR?",body:n+" CSR raderas med sina nycklar. Det går inte att ångra.",ok:"Rensa alla",danger:true}))go("/api/csrclear",{},r=>r.cleared+" CSR rensades.",()=>{if(item(sel)&&item(sel).kind==="csr")sel=null})}

/* ---------- command palette ---------- */
const pal={items:[],act:0};
function palItems(){const A=[["Nytt certifikat","plus",()=>openForm(),"N"],["Nytt träd (rot-CA)","shield",()=>openForm("root")],["Ny CSR","pen",()=>openCsr("new")],["Importera certifikat","upload",openImp],["Importera CSR","upload",()=>openCsr("imp")],["Matcha ihop träd","link",linkAll],
 ["Nytt publikt certifikat","globe",openPub],["Visa förtroendekedja","tree",()=>setView("tree")],["Visa publika certifikat","globe",()=>setView("public")],["Visa filer","folder",()=>setView("files")],["Visa händelselogg","log",()=>setView("log")],["Ladda ner händelselogg","download",dlLog],["Tjänster: läs om eller starta om","refresh",openSvc],["SSH-nycklar och distribution","upload",()=>openKeys()],["Rensa alla väntande CSR","trash",clearCsr],
 ["Ljust tema","sun",()=>setTheme("light")],["Mörkt tema","moon",()=>setTheme("dark")],["Följ systemets tema","monitor",()=>setTheme("system")]].concat([["English","globe",()=>setLang("en",true)],["Svenska","globe",()=>setLang("sv",true)]]).concat(CFG.auth?[["Logga ut","logout",logout]]:[]).map(a=>({g:"Kommandon",label:a[0],icon:a[1],run:a[2],hint:a[3]}));
 const C=D.items.slice().sort((a,b)=>(!!a.deleted)-(!!b.deleted)||a.cn.localeCompare(b.cn,"sv")).map(i=>({g:"Certifikat",label:i.cn,icon:"shield",sub:KIND[i.kind]+" · "+st(i)[0],key:[i.sans.join(" "),i.serial,i.id].join(" "),run:()=>select(i.id)}))
  .concat(PUBD.items.map(m=>({g:"Certifikat",label:m.cn,icon:"globe",sub:"Publikt · "+pst(m)[0],key:[m.domains.join(" "),m.serial||"",m.providerName].join(" "),run:()=>{psel=m.id;setView("public");renderPub();openSheet()}})));
 return A.concat(C)}
function palRender(){const t=$("#pq").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
 pal.items=palItems().filter(x=>t.every(w=>(x.label+" "+(x.key||"")+" "+(x.sub||"")).toLowerCase().includes(w))).slice(0,60);pal.act=0;palDraw()}
function palDraw(){let g="",h="";pal.items.forEach((x,n)=>{if(x.g!==g){g=x.g;h+=`<div class="pg" role="presentation">${g}</div>`}
  h+=`<div class="po" role="option" id="po${n}" data-n="${n}" aria-selected="${n===pal.act}">${ic(x.icon)}<span>${esc(x.label)}</span>${x.sub?`<span class="ps">${esc(x.sub)}</span>`:x.hint?`<kbd class="ps">${x.hint}</kbd>`:""}</div>`});
 $("#plist").innerHTML=h||'<div class="pg">Inga träffar</div>';$("#pq").setAttribute("aria-activedescendant",pal.items.length?"po"+pal.act:"");const a=$("#po"+pal.act);if(a)a.scrollIntoView({block:"nearest"})}
function palRun(n){const x=pal.items[n];if(!x)return;$("#dPal").close();x.run()}
function openPal(){Menu.close(false);$("#pq").value="";palRender();$("#dPal").showModal();$("#pq").focus()}

/* ---------- wiring ---------- */
$("#logo").innerHTML=logo();$("#kk").textContent=kbdK;
$("#mNew").innerHTML=ic("plus")+'<span class="bl">Ny</span>'+ic("chev","chev");
$("#mTools").innerHTML=ic("tools")+'<span class="bl">Verktyg</span>'+ic("chev","chev");
$("#dllogb").innerHTML=ic("download")+"Ladda ner logg";
$$(".xbtn").forEach(b=>b.innerHTML=ic("x"));$$(".dz").forEach(z=>z.outerHTML=ic("file"));
themeIcon();
const newItems=()=>[{label:"Nytt certifikat",icon:"plus",hint:isPhone()||view==="public"?"":"N",run:()=>openForm()},{label:"Nytt träd (rot-CA)",icon:"shield",run:()=>openForm("root")},{label:"Nytt publikt certifikat",icon:"globe",hint:view==="public"&&!isPhone()?"N":"",run:openPub},{label:"Ny CSR",icon:"pen",run:()=>openCsr("new")},"-",{label:"Importera certifikat",icon:"upload",run:openImp},{label:"Importera CSR",icon:"upload",run:()=>openCsr("imp")}];
const moreItems=()=>{const t=theme();return[{label:"Filer",icon:"folder",run:()=>setView("files")},{label:"Sök och kommandon",icon:"search",run:openPal},{label:"Matcha ihop träd",icon:"link",run:linkAll},{label:"Ladda ner händelselogg",icon:"download",run:dlLog},{label:"Tjänster",icon:"refresh",run:openSvc},{label:"SSH-nycklar och distribution",icon:"upload",run:()=>openKeys()},{label:"Rensa alla väntande CSR",icon:"trash",danger:true,disabled:!D.items.some(i=>i.kind==="csr"),run:clearCsr},
 "-",{head:"Tema"},{label:"Ljust",checked:t==="light",run:()=>setTheme("light")},{label:"Mörkt",checked:t==="dark",run:()=>setTheme("dark")},{label:"Följ systemet",checked:t==="system",run:()=>setTheme("system")},
 "-",{head:"Språk"},{label:"English",checked:LANG==="en",run:()=>setLang("en",true)},{label:"Svenska",checked:LANG==="sv",run:()=>setLang("sv",true)}].concat(CFG.auth?["-",{head:"Inloggad som "+(CFG.user||"")},{label:"Logga ut",icon:"logout",run:logout}]:[])};
menuBtn($("#mNew"),newItems);menuBtn($("#bNew"),newItems);menuBtn($("#bMore"),moreItems);
$$(".bi").forEach(x=>x.outerHTML=ic(x.dataset.i));
$("#bnav").addEventListener("click",e=>{const b=e.target.closest("[data-v]");if(b){setView(b.dataset.v);scrollTo({top:0})}});
let lpT=null,lpFired=false,lpXY=null;
$("#tree").addEventListener("touchstart",e=>{const r=e.target.closest(".row");lpFired=false;clearTimeout(lpT);if(!r||e.target.closest(".more")||e.touches.length>1)return;
 lpXY=[e.touches[0].clientX,e.touches[0].clientY];lpT=setTimeout(()=>{if(document.querySelector(".menu"))return;lpFired=true;try{navigator.vibrate&&navigator.vibrate(12)}catch(x){}
  mark(r.dataset.id);Menu.show(ctxItems(item(r.dataset.id)),{x:lpXY[0],y:lpXY[1]})},520)},{passive:true});
$("#tree").addEventListener("touchmove",e=>{if(lpXY&&Math.hypot(e.touches[0].clientX-lpXY[0],e.touches[0].clientY-lpXY[1])>10)clearTimeout(lpT)},{passive:true});
$("#tree").addEventListener("touchend",e=>{clearTimeout(lpT);if(lpFired){e.preventDefault();lpFired=false}});
$("#tree").addEventListener("touchcancel",()=>clearTimeout(lpT));
menuBtn($("#mTools"),()=>[{label:"Tjänster",icon:"refresh",run:openSvc},{label:"SSH-nycklar och distribution",icon:"upload",run:()=>openKeys()},"-",{label:"Matcha ihop träd",icon:"link",run:linkAll},{label:"Ladda ner händelselogg",icon:"download",run:dlLog},{label:"Sök och kommandon",icon:"search",hint:kbdK,run:openPal},"-",{label:"Rensa alla väntande CSR",icon:"trash",danger:true,disabled:!D.items.some(i=>i.kind==="csr"),run:clearCsr}]);
menuBtn($("#mTheme"),()=>{const t=theme();return[{head:"Tema"},{label:"Ljust",checked:t==="light",run:()=>setTheme("light")},{label:"Mörkt",checked:t==="dark",run:()=>setTheme("dark")},{label:"Följ systemet",checked:t==="system",run:()=>setTheme("system")}]});
$("#cmdk").onclick=openPal;
$("#seg").innerHTML=["root","sub","server","client"].map(k=>`<button type="button" class="kc k-${k}" data-k="${k}" aria-pressed="false"><span class="g k-${k}"></span><b>${KIND[k]}</b><span class="d">${KDESC[k]}</span></button>`).join("");
$("#seg").onclick=e=>{const b=e.target.closest(".kc");if(b&&!b.disabled)setKind(b.dataset.k)};
$("#pre").innerHTML=PRE.map(p=>`<button type="button" data-d="${p[1]}">${p[0]}</button>`).join("");
$("#pre").onclick=e=>{const b=e.target.closest("[data-d]");if(b){$("#days").value=b.dataset.d;upd()}};
$("#days").oninput=upd;$("#iss").onchange=()=>{pre(false);upd()};
$("#emI").onchange=()=>{$("#emI").dataset.touched="1";if(!$("#emI").checked)$("#em").value="";emU()};
$("#sanin").onkeydown=e=>{if(e.key==="Enter"||e.key===","||e.key===" "){e.preventDefault();addSan()}else if(e.key==="Backspace"&&!$("#sanin").value&&sans.length){sans.pop();chips()}};
$("#sanin").onblur=addSan;$("#go").onclick=issueNow;$("#cn").onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();issueNow()}};
$("#ifmt").onclick=e=>{const b=e.target.closest("[data-v]");if(b)setFmt(b.dataset.v)};$("#igo").onclick=importNow;
$("#cmode").onclick=e=>{const b=e.target.closest("[data-v]");if(b)setCmode(b.dataset.v)};$("#cgo").onclick=csrNow;
$$(".drop").forEach(z=>{const inp=z.querySelector("input"),dn=z.querySelector(".dn");z.dataset.def=dn.textContent;
 inp.addEventListener("change",()=>{const f=inp.files[0];z.classList.toggle("has",!!f);dn.textContent=f?f.name+" ("+Math.max(1,Math.round(f.size/1024))+" kB)":z.dataset.def});
 z.addEventListener("dragover",e=>{e.preventDefault();z.classList.add("over")});z.addEventListener("dragleave",()=>z.classList.remove("over"));
 z.addEventListener("drop",e=>{e.preventDefault();z.classList.remove("over");if(e.dataTransfer.files.length){inp.files=e.dataTransfer.files;inp.dispatchEvent(new Event("change"))}})});
$("#pnewb").innerHTML=ic("globe")+'<span class="bl">Nytt publikt certifikat</span>';
$("#ptrees").onclick=e=>{if(e.target.closest("[data-pv]"))setView("public")};
const pfclick=e=>{const b=e.target.closest("[data-pf]");if(b){pflt=pflt===b.dataset.pf?"all":b.dataset.pf;renderPub()}};$("#pbar").onclick=pfclick;$("#publeg").onclick=pfclick;
$("#pubq").oninput=()=>{pq=$("#pubq").value;renderPub()};$("#pubq").onkeydown=e=>{if(e.key==="Escape"&&$("#pubq").value){e.preventDefault();$("#pubq").value="";pq="";renderPub()}};
$("#publist").addEventListener("click",e=>{const mb=e.target.closest(".more");if(mb){e.stopPropagation();const m=pitem(mb.dataset.pctx);if(Menu.isOpen(mb))return Menu.close(true);pmark(m.id);Menu.show(pctxItems(m),{btn:mb});return}
 const r=e.target.closest(".row");if(r){if(lpFired){lpFired=false;return}ppick(r.dataset.pid)}});
$("#publist").addEventListener("contextmenu",e=>{const r=e.target.closest(".row");if(!r)return;e.preventDefault();if(document.querySelector(".menu"))return;lpFired=true;pmark(r.dataset.pid);Menu.show(pctxItems(pitem(r.dataset.pid)),{x:e.clientX,y:e.clientY})});
$("#publist").addEventListener("keydown",e=>{const r=e.target.closest(".row");if(!r)return;const rows=$$("#publist .row"),ix=rows.indexOf(r);
 if(e.key==="ArrowDown"){e.preventDefault();(rows[ix+1]||r).focus()}else if(e.key==="ArrowUp"){e.preventDefault();(rows[ix-1]||r).focus()}
 else if((e.key==="Enter"||e.key===" ")&&e.target===r){e.preventDefault();ppick(r.dataset.pid)}
 else if(e.key==="ContextMenu"||(e.shiftKey&&e.key==="F10")){e.preventDefault();pmark(r.dataset.pid);const b=r.getBoundingClientRect();Menu.show(pctxItems(pitem(r.dataset.pid)),{x:b.left+40,y:b.bottom})}});
$("#publist").addEventListener("touchstart",e=>{const r=e.target.closest(".row");lpFired=false;clearTimeout(lpT);if(!r||e.target.closest(".more")||e.touches.length>1)return;
 lpXY=[e.touches[0].clientX,e.touches[0].clientY];lpT=setTimeout(()=>{if(document.querySelector(".menu"))return;lpFired=true;try{navigator.vibrate&&navigator.vibrate(12)}catch(x){}pmark(r.dataset.pid);Menu.show(pctxItems(pitem(r.dataset.pid)),{x:lpXY[0],y:lpXY[1]})},520)},{passive:true});
$("#publist").addEventListener("touchmove",e=>{if(lpXY&&Math.hypot(e.touches[0].clientX-lpXY[0],e.touches[0].clientY-lpXY[1])>10)clearTimeout(lpT)},{passive:true});
$("#publist").addEventListener("touchend",e=>{clearTimeout(lpT);if(lpFired){e.preventDefault()}});
$("#pdetail").addEventListener("click",e=>{const pl=e.target.closest("[data-plink]");if(pl){plink=pl.dataset.plink;try{localStorage.setItem("ca-plink",plink)}catch(x){}
  $$("#pdetail [data-plink]").forEach(b=>b.setAttribute("aria-pressed",b===pl));$$("#pdetail [data-plinkp]").forEach(x=>x.hidden=x.dataset.plinkp!==plink);return}
 const t=e.target.closest("[data-pdt]");if(t){pdtab=t.dataset.pdt;pdetail();const nb=$(`#pdetail [data-pdt="${pdtab}"]`);if(nb)nb.focus()}});
$("#pmeth").innerHTML=["dns-manual","dns-cloudflare","dns-loopia","http-webroot","http-builtin"].map(k=>`<button type="button" class="kc k-pub" data-m="${k}" aria-pressed="false"><b>${ML[k]}</b><span class="d">${MDESC[k]}</span></button>`).join("");
$("#pmeth").onclick=e=>{const b=e.target.closest(".kc");if(b&&!b.disabled)setPMeth(b.dataset.m)};
$("#pdomin").onkeydown=e=>{if(e.key==="Enter"||e.key===","||e.key===" "){e.preventDefault();paddDom()}else if(e.key==="Backspace"&&!$("#pdomin").value&&pdoms.length){pdoms.pop();ptags();pmethUpd()}};
$("#pdomin").onblur=paddDom;$("#pdomin").onpaste=()=>setTimeout(paddDom,0);
$("#pprov").onchange=pprovChange;$("#pauto").onchange=()=>{pautoTouched=true};$("#pgo").onclick=pubNow;
$("#trees").onclick=e=>{const b=e.target.closest("[data-t]");if(b){trs=b.dataset.t;flt="all";if(view!=="tree")setView("tree");render()}};
const fclick=e=>{const b=e.target.closest("[data-f]");if(b){flt=flt===b.dataset.f?"all":b.dataset.f;if(view!=="tree")setView("tree");renderHealth(scope().it);renderTree(scope().it)}};
$("#hbar").onclick=fclick;$("#hleg").onclick=fclick;
$("#vtabs").onclick=e=>{const b=e.target.closest("[data-v]");if(b)setView(b.dataset.v)};
$("#vtabs").onkeydown=e=>{if(e.key!=="ArrowRight"&&e.key!=="ArrowLeft")return;const v=["tree","public","files","log"],n=(v.indexOf(view)+(e.key==="ArrowRight"?1:3))%4;setView(v[n]);$(`#vtabs [data-v="${v[n]}"]`).focus()};
$("#q").oninput=()=>{q=$("#q").value;renderTree(scope().it)};
$("#q").onkeydown=e=>{if(e.key==="Escape"&&$("#q").value){e.preventDefault();$("#q").value="";q="";renderTree(scope().it)}};
$("#logf").onchange=renderLog;
$("#tree").addEventListener("click",e=>{const m=e.target.closest(".more");if(m){e.stopPropagation();const i=item(m.dataset.ctx);if(Menu.isOpen(m))return Menu.close(true);mark(i.id);Menu.show(ctxItems(i),{btn:m});return}
 const r=e.target.closest(".row");if(r)pick(r.dataset.id)});
$("#tree").addEventListener("contextmenu",e=>{const r=e.target.closest(".row");if(!r)return;e.preventDefault();if(document.querySelector(".menu"))return;lpFired=true;clearTimeout(lpT);mark(r.dataset.id);Menu.show(ctxItems(item(r.dataset.id)),{x:e.clientX,y:e.clientY})});
$("#tree").addEventListener("keydown",e=>{const r=e.target.closest(".row");if(!r)return;const rows=$$("#tree .row"),ix=rows.indexOf(r);
 if(e.key==="ArrowDown"){e.preventDefault();(rows[ix+1]||r).focus()}else if(e.key==="ArrowUp"){e.preventDefault();(rows[ix-1]||r).focus()}
 else if((e.key==="Enter"||e.key===" ")&&e.target===r){e.preventDefault();pick(r.dataset.id)}
 else if(e.key==="ContextMenu"||(e.shiftKey&&e.key==="F10")){e.preventDefault();pick(r.dataset.id);const b=r.getBoundingClientRect();Menu.show(ctxItems(item(r.dataset.id)),{x:b.left+40,y:b.bottom})}});
$("#detail").addEventListener("click",e=>{const t=e.target.closest("[data-dt]");if(t){dtab=t.dataset.dt;detail();const nb=$(`#detail [data-dt="${dtab}"]`);if(nb)nb.focus()}});
const ACT={newpub:()=>openPub(),newroot:()=>openForm("root"),import:openImp,clearcsr:clearCsr,dllog:dlLog};
document.addEventListener("click",e=>{const cl=e.target.closest("[data-close]");if(cl){cl.closest("dialog").close();return}
 const a=e.target.closest("[data-act]");if(a&&ACT[a.dataset.act]){ACT[a.dataset.act]();return}
 const g=e.target.closest("[data-goto]");if(g){select(g.dataset.goto);return}
 const pg=e.target.closest("[data-pgoto]");if(pg){psel=pg.dataset.pgoto;pdtab="info";setView("public");renderPub();openSheet();return}
 if(e.target.closest("[data-preset]")){pflt="all";pq="";$("#pubq").value="";renderPub();return}
 const cp=e.target.closest("[data-copy]");if(cp){copy(cp.dataset.copy,cp.dataset.msg||"Fingeravtrycket kopierades.");return}
 if(e.target.closest("[data-reset]")){flt="all";q="";$("#q").value="";render()}});
$("#pq").oninput=palRender;
$("#pq").onkeydown=e=>{if(e.key==="ArrowDown"){e.preventDefault();if(pal.items.length){pal.act=(pal.act+1)%pal.items.length;palDraw()}}else if(e.key==="ArrowUp"){e.preventDefault();if(pal.items.length){pal.act=(pal.act-1+pal.items.length)%pal.items.length;palDraw()}}else if(e.key==="Enter"){e.preventDefault();palRun(pal.act)}};
$("#plist").onclick=e=>{const o=e.target.closest(".po");if(o)palRun(+o.dataset.n)};
$("#plist").onmousemove=e=>{const o=e.target.closest(".po");if(o&&+o.dataset.n!==pal.act){pal.act=+o.dataset.n;$$("#plist .po").forEach(x=>x.setAttribute("aria-selected",+x.dataset.n===pal.act))}};
$("#dPal").addEventListener("click",e=>{if(e.target===$("#dPal"))$("#dPal").close()});
document.addEventListener("keydown",e=>{const tg=(e.target.tagName||"").toLowerCase(),typing=["input","select","textarea"].includes(tg)||e.target.isContentEditable,dlg=document.querySelector("dialog[open]");
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){e.preventDefault();if(!$("#login").hidden)return;if($("#dPal").open)$("#dPal").close();else if(!dlg)openPal();return}
 if(e.key==="Escape"&&!dlg&&!document.querySelector(".menu")&&document.body.classList.contains("sheet")){e.preventDefault();closeSheet();return}
 if(typing||dlg||e.ctrlKey||e.metaKey||e.altKey||document.querySelector(".menu")||!$("#login").hidden)return;
 if(e.key==="n"||e.key==="N"){e.preventDefault();view==="public"?openPub():openForm()}else if(e.key==="/"){e.preventDefault();setView("tree");$("#q").focus()}});
function showLogin(msg){Menu.close(false);$$("dialog[open]").forEach(d=>d.close());$(".app").hidden=true;$("#login").hidden=false;
 $("#lmsg").textContent=msg||"Logga in för att hantera certifikat.";$("#lerr").textContent="";$("#lp").value="";
 if(!$("#lu").value&&CFG.user)$("#lu").value=CFG.user;($("#lu").value?$("#lp"):$("#lu")).focus()}
function showApp(){$("#login").hidden=true;$(".app").hidden=false;userBtn()}
function userBtn(){const b=$("#mUser");b.hidden=!CFG.auth;if(CFG.auth)b.innerHTML=`<span class="av">${esc((CFG.user||"?").slice(0,1).toUpperCase())}</span>`}
async function logout(){try{await api("/api/logout",{})}catch(e){}CFG.loggedIn=false;D={items:[],audit:[]};sel=null;showLogin("Du är utloggad.")}
$("#loginForm").addEventListener("submit",async e=>{e.preventDefault();const b=$("#lgo");$("#lerr").textContent="";
 if(!$("#lu").value||!$("#lp").value){$("#lerr").textContent="Fyll i användarnamn och lösenord.";return}
 b.disabled=true;b.textContent="Loggar in…";
 try{const r=await api("/api/login",{user:$("#lu").value,password:$("#lp").value});CFG.loggedIn=true;CFG.user=r.user||$("#lu").value;$("#lp").value="";showApp();await load();setView(view)}
 catch(x){$("#lerr").textContent=x.message;$("#lp").select()}
 b.disabled=false;b.textContent="Logga in"});
menuBtn($("#mUser"),()=>[{head:"Inloggad som "+(CFG.user||"")},{label:"Logga ut",icon:"logout",run:logout}]);
$("#llogo").innerHTML=logo();
$("#mLang").onclick=()=>setLang(LANG==="en"?"sv":"en",true);$("#lLang").onclick=()=>setLang(LANG==="en"?"sv":"en",true);langBtn();
async function boot(){try{const r=await fetch("/api/config");CFG=await r.json();DAYS=CFG.defaults.days;if(!lsGet("ca-lang")&&CFG.lang)setLang(CFG.lang)}
 catch(e){showApp();toast("Kunde inte nå servern. Kontrollera att ca_server.py körs.","bad");return}
 if(CFG.auth&&!CFG.loggedIn){showLogin();return}
 showApp();tabs({reduce:()=>0});load()}
syncThemeColor();boot();
</script>
</body></html>
"""


# ────────────────────────────── Start ───────────────────────────────────────────────────────
if __name__ == "__main__":
    if not shutil.which("openssl"):
        sys.exit("openssl was not found in PATH")
    if not ADMIN_PASSWORD and LISTEN_HOST not in LOCAL_HOSTS:
        sys.exit("Set ADMIN_PASSWORD at the top of the file before the manager listens on anything other than 127.0.0.1.")
    migrate()
    pub_recover()
    for _pid in os.listdir(PUB): pub_perms_bg(os.path.join(PUB, _pid))
    threading.Thread(target=renew_loop, daemon=True).start()
    _dist_init()
    threading.Thread(target=dist_loop, daemon=True).start()
    shown = f"[{LISTEN_HOST}]" if ":" in LISTEN_HOST else LISTEN_HOST
    print(f"CA manager running on http://{shown}:{LISTEN_PORT}  (data in {BASE}, Ctrl+C to quit)")
    print(f"Sign-in: {'on, user ' + ADMIN_USER if ADMIN_PASSWORD else 'off (access from this computer only)'}")
    if ADMIN_PASSWORD and LISTEN_HOST not in LOCAL_HOSTS:
        print("Tip: put the manager behind HTTPS (e.g. nginx) so the password and cookie are not sent unencrypted.")
    srv = (type("S6", (http.server.ThreadingHTTPServer,), {"address_family": __import__("socket").AF_INET6}) if ":" in LISTEN_HOST else http.server.ThreadingHTTPServer)((LISTEN_HOST, LISTEN_PORT), H)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")

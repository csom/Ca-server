# CA Manager

A self-contained web interface for running your own certificate authority — root and intermediate CAs, server and client certificates, CSRs, revocation and CRLs — plus a separate section for **public certificates** from Let's Encrypt and other free ACME CAs.

Everything lives in a single Python file. It uses only the Python standard library and calls the `openssl` command line tool in the background, so it runs anywhere Python and OpenSSL are available, including a Raspberry Pi.

> **Status:** Tested against OpenSSL 3.0 and Python 3.13 with headless Chrome (desktop and mobile viewports), a local RFC 8555 mock ACME server and test doubles of the OpenSSH client. It has **not** been verified against live Let's Encrypt, ZeroSSL, Google Trust Services, the Cloudflare or Loopia APIs, a real OpenSSH server, or physical phones. Use `letsencrypt-staging` first.

---

## Features

### Private CA

- **Multiple trees** – manage several independent root CAs side by side, each with its own intermediates and leaf certificates
- **Certificate types** – root CA, intermediate CA (with path length constraint), server and client certificates
- **Keys** – elliptic curve (P-256, P-384, P-521) or RSA (2048, 3072); roots default to P-384
- **Names** – Common Name plus Subject Alternative Names (DNS and IP), wildcards (`*.example.com`). The CN is always included in the SAN.
- **Validity** – presets or a custom number of days per certificate type
- **IPsec profile** – optional IKE/IPsec EKU. Certificates with the profile are flagged in the tree, and imported certificates are detected automatically.
- **Email** – an email address set on a CA is inherited by its sub-CAs and leaf certificates
- **Smart forms** – organisation, country and email are prefilled from the chosen CA. The issuing CA is preselected from the item you have selected in the tree.
- **Revocation and CRL** – revoke with a reason, generate or renew the CRL with selectable validity, delete a CRL
- **Delete and purge** – revoked and deleted certificates stay visible (struck through) until you purge them from the interface
- **PKCS#12** – create or delete a `.p12` for any certificate after issuance, as modern (AES-256) or legacy (PBE-SHA1-3DES, for older Windows, Android and network gear)
- **Import** – existing CAs, server and client certificates as PEM cert/key/chain or `.p12`. Imported certificates are **automatically linked into the right tree** when their issuer is known. Certificates without a known issuer go to an *Unlinked certificates* group.
- **CSR** – create a CSR with a private key, import external CSRs, export them, and sign them with any CA so the result lands in the tree. Pending CSRs can be cleared.
- **Downloads** – certificate, key, chain, full chain, CRL and `.p12` files for every item
- **Audit log** – an append-only JSON-lines log of every issue, import, revocation, deletion and sign-in, viewable and downloadable in the UI
- **Safety** – confirmation dialogs for destructive actions. Deleting or revoking a CA requires typing its name.

### Public certificates (ACME)

- **Providers** – Let's Encrypt, Let's Encrypt staging, ZeroSSL (EAB), Google Trust Services (EAB), or any custom ACME directory (e.g. step-ca, Pebble)
- **Five validation methods:**

  | Method | How it works | Auto-renew |
  |---|---|---|
  | DNS-01 manual | Shows the TXT records to create. The *Check DNS* button verifies them before you continue. | No – flagged as *Renewal due* |
  | DNS-01 Cloudflare | Creates the TXT records through the Cloudflare API, waits until they are visible, then removes them | Yes |
  | DNS-01 Loopia | Creates the TXT records through the LoopiaAPI (XML-RPC), waits until Loopia's name servers serve them, then removes the records and any subdomain it created | Yes |
  | HTTP-01 webroot | Writes the challenge file into an existing web server's document root | Yes |
  | HTTP-01 built-in | Starts a temporary responder on port 80 (or `ACME_HTTP_PORT`) only while validation runs. Can pause nginx/Apache meanwhile. | Yes |

- **Wildcards** via DNS-01
- **IP address certificates** – IPv4 and IPv6 addresses as SAN (alone or together with DNS names) when the `shortlived` profile is used. Let's Encrypt issues these since January 2026, valid for about 6 days, validated over HTTP-01 only and without a Common Name. Adding an IP selects `shortlived` automatically when the CA offers it, and DNS methods are disabled. Public CAs only accept publicly reachable addresses. A custom ACME server is not restricted by the panel.
- **Certificate profiles** – offered automatically when the CA advertises them (e.g. Let's Encrypt `classic`, `tlsserver`, `shortlived`)
- **Automatic renewal** – follows the CA's ACME Renewal Information (ARI, RFC 9773) window and falls back to renewing when one third of the lifetime remains. Renewals send `replaces` so the CA can link old and new orders.
- **Revoke, delete, `.p12`** and file downloads, the same as for private certificates
- **Server paths and symlink helpers** – each certificate shows its absolute file paths with copy buttons, plus ready-made `ln -s` commands, config lines and reload commands for nginx, Apache and FreeRADIUS
- **Owner and permissions per certificate** – set owner, group and mode for the certificate/chain and for the key/`.p12`. Defaults come from `PUBLIC_CERT_MODE` (644) and `PUBLIC_KEY_MODE` (640). They are applied right away and again after every renewal.
- **Service control** – reload or restart nginx, Apache and FreeRADIUS from the panel (Tools → Services, or the buttons in the symlink tab). The configuration test (`nginx -t`, `apache2ctl configtest`, `freeradius -XC`) runs first, and the service is left untouched if it fails.
- **Pause the web server during HTTP-01** – with the built-in responder, running services such as nginx or Apache are stopped just before the responder takes the port and started again right after, also when validation fails, at automatic renewal and after a crash or restart mid-validation. Default from `ACME_HTTP_STOP_SERVICES`, changeable per certificate.
- **sudo when needed** – when the manager doesn't run as root, actions that need root ask for the sudo password. It is passed to `sudo` on stdin for that one action and is never stored or logged.
- Interrupted orders are marked as failed on restart, so nothing hangs in a pending state

### Distribution over SSH/SCP

- **Per certificate, several targets** – every public and private certificate has a *Distribution* tab. Add one channel per target server, so the same certificate can go to several servers.
- **Two methods:**
  - **SSH** – each file is written to a temporary file and moved into place, so a service never reads half a file. The folder is created if missing. Optional `sudo` (needs a NOPASSWD rule on the target), mode per file type and owner (`user:group`).
  - **SCP** – plain `scp -p` as the target user. It also works for accounts limited to scp, and keeps the local file modes.
- **Choose files and names** – full chain, certificate, private key, issuer chain only, `.p12`. Leaf certificates default to full chain + key, and CAs to the certificate only.
- **Command afterwards** – e.g. `sudo systemctl reload nginx`, run on the target after copying
- **Schedule** – hourly, daily or weekly, plus automatically after issue/renewal (public certificates) and *Distribute now*. Scheduled runs skip unchanged certificates by default.
- **SSH keys** – generate an ed25519 key or paste an existing one (no passphrase) under *Tools → SSH keys and distribution*. The public key is shown ready for `authorized_keys`, and the private key is stored with mode 600 and never shown again.
- **Host key checking** – the manager keeps its own `known_hosts`. The first connection shows the server's fingerprint for approval, and a changed host key stops distribution until you approve the new key. `StrictHostKeyChecking=yes` and `BatchMode=yes` are always used.
- **Test connection** – checks the host key, the login, whether the target folder exists and is writable, and sudo
- **Status and log** – each channel shows *Up to date*, *New version to send* or the last error. Every run, and every change to keys or channels, is logged.

### Interface

- Single-page app with a tree overview, detail panel, context menus and a command palette (**Ctrl/⌘ K**). Shortcuts: **N** for new certificate, **/** for search.
- Dark, light or system theme
- English (default) or Swedish, switchable per user with the EN/SV button
- **Mobile layout** – bottom navigation, full-screen detail sheets (the back button closes them), bottom-sheet menus, long-press for context menus, and tables shown as cards

---

## Requirements

- Python **3.8+** (no third-party packages)
- OpenSSL **1.1.1+** command line tool (`openssl` on `PATH`)
- A modern browser
- For distribution: the OpenSSH client (`ssh`, `scp`, `ssh-keygen`, `ssh-keyscan`)

Debian/Ubuntu/Raspberry Pi OS: `sudo apt install python3 openssl openssh-client`

---

## Quick start

```bash
python3 ca_server.py
```

Open **http://127.0.0.1:8080**. Data is stored in `./ca-data`.

Without a password the manager only accepts connections from the local machine. To reach it from other computers, set `ADMIN_PASSWORD` and `LISTEN_HOST = "0.0.0.0"` at the top of the file.

Environment variables override two settings:

```bash
CA_DIR=/srv/ca PORT=9000 python3 ca_server.py
```

---

## Configuration

All settings are plain variables at the top of `ca_server.py`. They are validated on startup, and the program exits with a clear message if something is wrong.

### General

| Setting | Default | Description |
|---|---|---|
| `CA_DIR` | `"ca-data"` | Storage for certificates, keys, CRLs and the log (env `CA_DIR`) |
| `LISTEN_HOST` | `"127.0.0.1"` | `"0.0.0.0"` to listen on all interfaces (requires `ADMIN_PASSWORD`) |
| `LISTEN_PORT` | `8080` | Web port (env `PORT`) |
| `ADMIN_USER` | `"admin"` | Username |
| `ADMIN_PASSWORD` | `""` | Empty = no sign-in, localhost only |
| `SESSION_HOURS` | `8` | Session lifetime |
| `LANGUAGE` | `"en"` | Default UI language: `"en"` or `"sv"` |
| `AUDIT_LOG` | `"audit.log"` | Audit log file. A relative path is placed in `CA_DIR`. |

### Form defaults

| Setting | Default | Description |
|---|---|---|
| `DEFAULT_ORG` | `""` | Organisation prefilled for new root CAs |
| `DEFAULT_COUNTRY` | `"SE"` | Two-letter country code |
| `DEFAULT_ROOT_ALG` | `"P-384"` | Root CA key: `P-256`, `P-384`, `P-521` |
| `DEFAULT_ALG` | `"P-256"` | Other keys: `P-256`, `P-384`, `RSA-2048`, `RSA-3072` |
| `DEFAULT_DAYS` | `root 3650, sub 1825, server 397, client 365` | Default validity in days |
| `DEFAULT_CRL_DAYS` | `90` | Default CRL validity |

### Public certificates (ACME)

| Setting | Default | Description |
|---|---|---|
| `ACME_EMAIL` | `""` | Account contact address (recommended) |
| `ACME_DEFAULT_PROVIDER` | `"letsencrypt"` | `letsencrypt`, `letsencrypt-staging`, `zerossl`, `google`, `custom` |
| `ACME_CUSTOM_DIRECTORY` | `""` | Directory URL for `custom` |
| `ACME_EAB` | empty | `kid` and `hmac_key` for ZeroSSL and Google Trust Services |
| `ACME_AUTO_RENEW` | `True` | Background renewal |
| `ACME_CHECK_HOURS` | `6` | How often the renewal check runs |
| `ACME_WEBROOT` | `""` | Default webroot for HTTP-01, e.g. `/var/www/html` |
| `ACME_HTTP_HOST` | `"0.0.0.0"` | Bind address for the built-in HTTP-01 responder |
| `ACME_HTTP_PORT` | `80` | Port for the built-in responder (must be reachable from the internet) |
| `ACME_HTTP_STOP_SERVICES` | `[]` | Services from `SERVICES` to pause while the built-in responder needs the port, e.g. `["nginx"]`. Default for new certificates. |
| `CLOUDFLARE_API_TOKEN` | `""` | Token with *Zone → DNS → Edit* |
| `ACME_DNS_RESOLVERS` | `["1.1.1.1", "8.8.8.8"]` | Resolvers used to check that TXT records are visible |
| `ACME_DNS_TIMEOUT` | `300` | Max seconds to wait for Cloudflare TXT records |
| `PUBLIC_CERT_MODE` | `0o644` | Default mode for `cert.pem` and `chain.pem` of public certificates |
| `PUBLIC_KEY_MODE` | `0o640` | Default mode for `key.pem` and `bundle.p12` of public certificates |
| `PUBLIC_KEY_GROUP` | `""` | Default group for public certificate keys, e.g. `ssl-cert`. Can be overridden per certificate. |
| `SUDO_TIMEOUT` | `120` | Max seconds for a privileged command |
| `SERVICES` | nginx, Apache, FreeRADIUS | Services that can be reloaded/restarted: `unit`, allowed `actions` and the config `test` command. Use `httpd`/`radiusd` on Red Hat-based systems. |
| `LOOPIA_API_USER` | `""` | LoopiaAPI user, e.g. `name@loopiaapi` |
| `LOOPIA_API_PASSWORD` | `""` | LoopiaAPI password |
| `LOOPIA_CUSTOMER_NUMBER` | `""` | Only for resellers acting on a customer's account |
| `LOOPIA_NAMESERVERS` | `["ns1.loopia.se", "ns2.loopia.se"]` | Queried directly, so a cached "not found" from a public resolver can't delay validation |
| `LOOPIA_DNS_TIMEOUT` | `1800` | Max seconds to wait for Loopia to publish the TXT records |

### Distribution

| Setting | Default | Description |
|---|---|---|
| `SSH_BIN` / `SCP_BIN` | `"ssh"` / `"scp"` | OpenSSH client programs |
| `SSH_CONNECT_TIMEOUT` | `15` | Seconds to wait for a target server to answer |
| `DIST_TIMEOUT` | `120` | Max seconds per file copy or remote command |

**EAB credentials:**
- ZeroSSL: dashboard → Developer → EAB Credentials
- Google Trust Services: `gcloud publicca external-account-keys create`

**LoopiaAPI user:** create one in Loopia Customer Zone → Account settings → LoopiaAPI, and give it these methods: `getDomains`, `getZoneRecords`, `addZoneRecord`, `removeZoneRecord`, `addSubdomain`, `removeSubdomain`. `getDomains` is used to find the right zone. Without it, the zone is assumed to be the last two labels of the name (works for `example.se`, not for `example.co.uk`). Loopia publishes zone changes with a delay, so a Loopia order can take several minutes before the CA is asked to validate.

---

## Using public certificates in nginx, Apache or FreeRADIUS

Each public certificate lives in a fixed folder, `CA_DIR/_public/<id>/`. Renewals replace the files atomically at the **same paths**, so a symbolic link always points to the current certificate. The detail view shows the exact paths and the commands for your certificate. In general:

```bash
D=/opt/ca-manager/ca-data/_public/radius-example-com
sudo ln -sfn $D/chain.pem /etc/freeradius/3.0/certs/radius-example-com.fullchain.pem
sudo ln -sfn $D/key.pem   /etc/freeradius/3.0/certs/radius-example-com.key.pem
```

| File | Use |
|---|---|
| `chain.pem` | Certificate + intermediates (fullchain): `ssl_certificate`, `SSLCertificateFile`, `certificate_file` |
| `key.pem` | Private key (unencrypted): `ssl_certificate_key`, `SSLCertificateKeyFile`, `private_key_file` |
| `cert.pem` | The certificate alone |

- **Reload after renewal.** The service keeps the old certificate until it rereads the files. Use the reload/restart buttons in the detail view or under Tools → Services, or run `systemctl reload nginx` / `reload apache2` / `restart freeradius`.
- **Permissions.** Certificates default to 644 and keys to 640, owned by the user running the manager. nginx and Apache read them as root at startup, so that is fine. FreeRADIUS reads them as `freerad`: under *Actions → Owner and permissions*, set the key's group to `freerad` (or `ssl-cert`). The folders on the way to the files must be searchable (`x`) for the service user.
- **Renewal without sudo.** After a renewal the new files belong to the manager's user and the chosen owner/group is applied again. Changing the group only needs the manager's user to be a **member** of that group (`sudo usermod -aG freerad <user>`). Changing the *owner* to another user needs root. If the manager runs without root, the certificate is then flagged *Permissions pending* until you click *Apply now* and enter the sudo password. The simplest setup that needs no sudo at renewal: leave the owner empty, set the key group to `freerad`, and add the manager's user to that group.
- **Pausing services at automatic renewal.** Stopping and starting a service needs root. When the manager isn't root, a renewal started from the panel asks for the sudo password and keeps it in memory only until the services are running again. Automatic renewal can't ask, so it checks first with `sudo -n -l`. If it isn't allowed, the certificate is flagged *Renewal due* and nothing is stopped. Run the manager as root, or allow exactly these commands without a password, for example in `/etc/sudoers.d/ca-manager`:
  ```
  ca ALL=(root) NOPASSWD: /usr/bin/systemctl stop nginx, /usr/bin/systemctl start nginx
  ```
- **FreeRADIUS says `Failed parsing configuration item "private_key_file"`.** FreeRADIUS checks that it can open the file while reading its configuration, as `freerad`. Test with `sudo -u freerad cat /etc/freeradius/3.0/certs/<id>.key.pem > /dev/null && echo OK`, and use `namei -l` on the real path to find a folder without `x` (a `CA_DIR` under `/root` or a `700` home folder is the usual cause). The FreeRADIUS tab in the detail view warns when it finds such a folder.

---

## Distributing certificates to other servers

1. **Create a key** under *Tools → SSH keys and distribution*, and copy the public key.
2. **On the target server**, add it for the user that will receive the files:
   ```bash
   echo 'ssh-ed25519 AAAA... ca-manager@pi' >> ~/.ssh/authorized_keys
   ```
   To write into root-owned folders such as `/etc/nginx/ssl`, either give the user its own folder, or allow exactly what is needed with sudo, e.g. in `/etc/sudoers.d/ca-deploy`:
   ```
   deploy ALL=(root) NOPASSWD: /bin/sh, /usr/bin/systemctl reload nginx
   ```
   Allowing `/bin/sh` effectively gives full root. Prefer a folder the user owns plus a narrow rule for the reload command.
3. **Add a channel** on the certificate's *Distribution* tab, then click *Test connection*. Compare the fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the target and approve it.
4. **Click *Distribute now***, and set a schedule or *Send automatically after issue and renewal*.

---

## Running as a service

Example systemd unit (`/etc/systemd/system/ca-manager.service`):

```ini
[Unit]
Description=CA Manager
After=network-online.target

[Service]
User=ca
WorkingDirectory=/opt/ca-manager
ExecStart=/usr/bin/python3 /opt/ca-manager/ca_server.py
Restart=on-failure
# Only needed for the built-in HTTP-01 responder on port 80
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd -r -d /opt/ca-manager ca
sudo chown -R ca: /opt/ca-manager
sudo chmod 700 /opt/ca-manager
sudo systemctl enable --now ca-manager
```

To run it detached without systemd: `nohup python3 ca_server.py > ca.log 2>&1 &`

---

## Security notes

- **Privileged actions** – changing the owner of files, config tests and service restarts run directly when the manager is root, otherwise through `sudo`. `sudo -n` is tried first, so a `NOPASSWD` sudoers rule works without prompting. Otherwise the panel asks for the password, which is sent to the manager over the same connection as everything else, so use HTTPS or keep the panel on localhost. Only the commands in `SERVICES` and `chown`/`chmod` on the certificate's own files can be run this way.
- **Sign-in** – in-memory sessions with an `HttpOnly`, `SameSite=Strict` cookie. Passwords are compared in constant time, and each failed attempt is delayed by one second.
- **CSRF** – every POST must carry an `X-Requested-With` header
- **Headers** – strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`
- **No password = localhost only** – the server refuses to start on a non-local address without `ADMIN_PASSWORD`, and checks the `Host` header
- **No built-in HTTPS** – put it behind nginx, Caddy or similar with TLS if you reach it over a network
- **Private keys are stored unencrypted** in `CA_DIR`. Restrict permissions (`chmod 700`), back the directory up, and consider keeping the root CA offline.
- `ADMIN_PASSWORD` is stored in plain text in the script, so protect the file accordingly

---

## Data layout

```
ca-data/
├── audit.log                 # append-only JSON lines
├── <id>/                     # one folder per CA / certificate / CSR
│   ├── meta.json
│   ├── cert.pem
│   ├── key.pem
│   ├── chain.pem
│   ├── crl.pem               # CAs only
│   ├── bundle.p12            # if created
│   └── req.csr               # CSRs
├── _public/<id>/             # public (ACME) certificates
├── _acme/<provider>/         # ACME account keys
└── _dist/                    # distribution (mode 700)
    ├── channels.json
    ├── keys.json
    ├── keys/<id>, <id>.pub   # SSH keys (private key mode 600)
    └── known_hosts           # approved host keys, separate from ~/.ssh
```

Back up the whole directory. Copying it to another machine moves the entire CA.

---

## Limitations

- **CRL distribution is manual** – no CRL Distribution Point or OCSP is embedded in certificates. Copy `crl.pem` to your RADIUS server, VPN gateway etc. and renew it before it expires.
- Sessions are kept in memory and are lost on restart
- The audit log cannot be cleared from the interface (by design). Rotate or delete the file manually.
- **Let's Encrypt certificates are server-only** – the clientAuth EKU was removed in 2026. Use the private CA for client/EAP-TLS certificates.
- Let's Encrypt validity is shrinking (45 days for `tlsserver`, `classic` moving to 64 and then 45 days), so automatic renewal is strongly recommended
- DNS-01 manual certificates cannot renew automatically
- Automated DNS-01 is supported for Cloudflare and Loopia only
- Buypass is not included (its ACME service was discontinued in 2025)
- Distribution uses key-based SSH only (no passwords, no passphrase-protected keys). It has been tested against test doubles of the OpenSSH tools, not a live OpenSSH server.

---

## Project layout

```
ca_server.py   # the whole application: server, openssl wrapper, ACME client and embedded UI
README.md
```

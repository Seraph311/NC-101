# ShopShare

ShopShare is a small file portal for a computer shop's local network. It uses Python 3, Flask, SQLite, and plain HTML/CSS.

## Run it

1. From this folder, generate a self-signed certificate. Pass the server's LAN IP if automatic detection is not right:

   ```bash
   ./make_cert.sh 192.168.1.10
   ```

   The command creates `cert.pem` and `key.pem` for `shopshare.local` and that IP.
2. Enter the Nix development shell and start the app:

   ```bash
   nix develop
   python3 app.py
   ```

3. Use `https://shopshare.local:8443` or `https://<server-LAN-IP>:8443`. The hostname must resolve to the server on the client (for example, through local DNS or a hosts-file entry). `http://shopshare.local:8080` redirects to HTTPS.

Because the certificate is self-signed, browsers show a trust warning until the certificate is manually trusted. Keep the app on the shop LAN; Flask's built-in server is intended for this small local deployment, not public internet hosting.

## Default logins

On the first run with an empty users table, ShopShare creates:

| Username | Password | Role |
|---|---|---|
| `admin` | `ChangeMe123!` | Admin |
| `staff1` | `ChangeMe123!` | Staff |
| `guest1` | `ChangeMe123!` | Guest |

Change these passwords immediately. Each account is locked for five minutes after five failed login attempts.

## Folder layout

- `app.py` — Flask routes, authentication, server-side role checks, HTTPS startup, and monitor worker.
- `db.py` — SQLite schema and database operations.
- `config.py` — server and monitor host/port settings, certificate filenames, and hostname.
- `make_cert.sh` — creates the local self-signed TLS certificate and private key with OpenSSL.
- `templates/` — plain HTML pages rendered by Flask/Jinja.
- `static/style.css` — page styling.
- `storage/admin/`, `storage/staff/`, `storage/public/` — uploaded files, separated by access level.
- `shopshare.db` — created automatically; stores user accounts, audit events, and monitor checks.
- `tests/test_permissions.py` — tests using Python's built-in `unittest` and Flask's test client.
- `flake.nix` — Nix development shell providing Python, Flask, Werkzeug, and OpenSSL.

## How the requirements work

- **Authentication:** User passwords are stored as Werkzeug password hashes, not readable passwords. Flask sessions remember the logged-in user. After five failed password attempts, that account is locked for five minutes.
- **Role-based access (RBAC):** Admin can use all three folders, staff can use Staff and Public, and guests can use Public only. Each folder and management route checks the role on the server, so hiding a link does not grant or deny access by itself. Uploaded names are sanitized and final paths are checked to keep files inside their folder.
- **Audit log:** Login successes and failures, file uploads/downloads/deletes, and user changes are recorded with a timestamp, username, action, detail, and client IP. The audit page is admin-only.
- **Monitoring:** A background thread checks TCP connectivity to the configured file-server port and ShopShare's HTTPS port every 30 seconds. The admin-only `/monitor` page displays current status, 24-hour uptime, recent checks, and storage usage. Hostnames and ports are at the top of `config.py`.
- **HTTPS:** `make_cert.sh` uses OpenSSL to make a one-year self-signed certificate with DNS and LAN-IP subject names. Flask serves the app over HTTPS on port 8443. A separate listener on port 8080 only redirects requests to HTTPS.

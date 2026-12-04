# CoopTrack

CoopTrack is a JavaScript web application for tracking cooperative members,
crop prices, and produce deliveries. It uses Express, EJS, MySQL, and exact
decimal arithmetic. The MySQL driver is the `mysql` package.

## Requirements

- Node.js 20 or newer
- MySQL-compatible server (the Compose stack uses MariaDB 10.11)
- A MySQL application account with access to the `cooptrack` database

## Configure and run locally

From the project root, copy `.env.example` to `.env` and set unique values for
`MYSQL_ROOT_PASSWORD`, `MYSQL_PASSWORD`, `CLERK_TOKEN`, and `SESSION_SECRET`.
The session secret must be at least 32 bytes. Do not commit `.env`.

Import the complete `db/init.sql` file into MySQL. It creates/selects the
`cooptrack` database, defines the `farmers`, `daily_prices`, `deliveries`, and
`audit_log` tables, installs audit triggers, and inserts repeat-safe
demonstration data. It does not create a database login; for a local MySQL
installation, use an existing least-privilege `cooptrack` account and make its
password match `MYSQL_PASSWORD`.

If that account does not exist, run the following as a database administrator
after importing the schema, replacing the example password with the exact
`MYSQL_PASSWORD` value from `.env`:

```sql
CREATE USER 'cooptrack'@'127.0.0.1' IDENTIFIED BY 'replace-with-MYSQL_PASSWORD';
GRANT SELECT, INSERT, UPDATE ON cooptrack.* TO 'cooptrack'@'127.0.0.1';
```

The required `mysql` Node.js driver supports the `mysql_native_password`
authentication plugin. The local XAMPP MariaDB server and the Compose MariaDB
service are compatible. If you connect to Oracle MySQL 8.0, configure the
application account with that plugin; MySQL 8.4 disables it by default.

Then run:

```powershell
Set-Location node-app
npm ci
npm start
```

The local server listens at `http://127.0.0.1:8081` by default (8080 remains
available for Tomcat). Set `PORT` in `.env` if you need another local port.

- Farmers use `/` to sign up or log in. Signup creates a pending account; staff
  approve new accounts in `/staff` before delivery history is shown. Existing
  active farmer records can claim an account by matching their member number,
  name, and phone. The farmer portal lets members update their name, phone,
  sector, and village, while keeping the membership number staff-managed.
- Staff sign in through `/staff/login` using username `clerk` and the configured
  `CLERK_TOKEN`. The form issues a signed, HTTP-only eight-hour session cookie;
  staff can sign out from the dashboard. Basic Auth remains available for staff
  API clients. Staff can record prices and deliveries and approve pending
  accounts.
- Farmer passwords are stored as scrypt hashes. Farmer sessions are signed,
  HTTP-only, SameSite cookies with an eight-hour expiry. Set `COOKIE_SECURE=true`
  when serving through HTTPS.
- Database triggers record farmer and daily-price inserts, updates, and deletes
  in `audit_log`. Farmer accounts see their own deliveries and totals, plus
  prices and price-change history for crops in their delivery records. The
  farmer-facing history omits audit actions and database actors; staff can
  inspect the complete audit through `/api/audit`.

The app uses the least-privilege `cooptrack` database account, not MySQL's root
account.

## Run with Docker Compose

From the project root, after configuring `.env`:

```powershell
docker compose up --build -d
docker compose ps
Invoke-RestMethod http://127.0.0.1:8081/health/ready
```

The Compose setup publishes the web app at host port `8081` and initializes a
fresh MySQL data volume from `db/init.sql`. Existing named volumes are not
reinitialized automatically when the SQL file changes.

## Verify and test

```powershell
Set-Location node-app
npm test
```

- `/health/live` checks that the Node process is running.
- `/health/ready` checks connectivity to MySQL and returns HTTP 503 when the
  configured database account or database is unavailable.
- `/api/info`, `/api/farmers`, `/api/prices`, `/api/deliveries`, `/api/summary`,
  `/api/integrity`, and `/api/audit` provide the staff API. Authenticated farmer
  endpoints include `/api/farmer/deliveries` and `/api/farmer/prices`.

The default crop is Irish potato; maize and coffee are also configured. A
delivery is accepted only when a price exists for the selected crop and date.
The amount owed is calculated from the recorded weight and price and saved
alongside the price reference for later statements.

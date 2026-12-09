# Cipher AI

A security intelligence console for SOC analysts. Investigate IPs, domains, URLs, hashes and CVEs against real threat-intel sources, keep track of targets, indicators and cases, run response playbooks, and ask an AI copilot for detection rules and next steps.

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, Motion
- **Backend:** FastAPI, SQLAlchemy 2 (async), PostgreSQL, Alembic
- **AI:** Google Gemini (optional). Without a key, a built-in local engine answers from playbooks.

The frontend also works on its own: with the backend stopped it runs in **offline mode**, stores everything in the browser and labels any sample data clearly.

---

## Quick start

You need **Node 20+**, **Python 3.12+** and **PostgreSQL 16** (or Docker).

### 1. Database

With Docker:

```bash
cp .env.example .env          # set POSTGRES_PASSWORD
docker compose up -d db
```

Or use a local PostgreSQL and create a database called `cipher_db`.

### 2. Backend

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # set DATABASE_URL, JWT_SECRET_KEY, and optional API keys
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

API docs: http://localhost:8000/docs

### 3. Frontend

```bash
npm install
npm run dev
```

Open http://localhost:3000. Vite proxies `/api` to the backend on port 8000.

### All in Docker (database + API)

```bash
cp .env.example .env && cp backend/.env.example backend/.env   # edit both
docker compose up -d --build
npm install && npm run dev
```

---

## Connecting sources

Everything below is optional. Add keys to `backend/.env` and restart the backend. **Settings → Connections** in the app shows what is live.

| Source | What it adds | Key |
| --- | --- | --- |
| Google Gemini | Open-ended copilot answers, AI report summaries | `GEMINI_API_KEY` ([get one](https://aistudio.google.com/apikey)) |
| AbuseIPDB | IP abuse reports and confidence score | `ABUSEIPDB_API_KEY` |
| VirusTotal | Multi-engine verdicts for IPs, domains, hashes | `VIRUSTOTAL_API_KEY` |
| Shodan InternetDB | Open ports, CPEs and known CVEs for an IP | none |
| RDAP | Who owns an IP or domain | none |
| NVD | CVSS score and description for a CVE | none |
| DNS | Whether a domain resolves, and to what | none |

Nothing is faked: a source without a key reports **not connected**, and a source that times out reports **unreachable**. The risk score only counts sources that actually answered.

---

## What's in the app

| Screen | What it does |
| --- | --- |
| Overview | The heat strip: everything you watch, placed by risk. Open cases and recent activity. |
| Copilot | Chat. Paste an indicator to investigate it, drop a log file to extract indicators, ask for Sigma / Suricata / YARA / KQL. |
| Lookup | Check one indicator against every source. Saved history. |
| Targets | The assets and addresses you watch. Paste a list; duplicates and typos are caught. Syncs to the server when signed in. |
| Indicators | Your IOC ledger with status. Export as STIX 2.1, CSV or a firewall blocklist. |
| Cases | Timeline, linked indicators, status and severity. |
| Playbooks | Guided responses. Automatic steps run; anything that changes your records waits for your decision. |
| Reports | Turn a case into a printable incident report or Markdown. |
| Knowledge | Upload runbooks and logs. Full-text search, and the copilot quotes them. |
| Settings | Theme, connections, local data. |

**Keyboard:** `Ctrl/⌘ K` or `/` opens the command palette (paste an indicator there to look it up). `g` then a letter jumps: `g o` overview, `g c` copilot, `g l` lookup, `g t` targets, `g i` indicators, `g k` cases, `g p` playbooks, `g r` reports, `g n` knowledge.

---

## Project layout

```
src/
  app/            Shell, router, route registry, command palette, sign-in
  features/       One folder per screen
  ui/             Design-system primitives (Button, Panel, Dialog, ScoreDial…)
  state/store.tsx App state, persistence, server sync
  services/       API client, intel, copilot, local engine, targets
  lib/            Formatting, storage, target parsing
  utils/detector  Indicator extraction and normalisation (refangs 1.2.3[.]4, hxxp://)
  index.css       Design tokens (dark and light themes)
backend/
  app/api/        auth, targets, copilot + intel routes
  app/agents/     Gemini copilot
  app/intelligence/connectors.py   Threat-intel connectors and scoring
```

### Extending it

- **Add a screen:** create `src/features/<name>/<Name>Screen.tsx` and add one entry to `ROUTES` in `src/app/routes.tsx`. The sidebar, command palette, shortcuts and URL routing pick it up.
- **Add a connector:** write an `async def` in `backend/app/intelligence/connectors.py` that returns an `Evidence`, add it to `investigate()` and `connector_status()`.
- **Add a playbook:** add an entry to `PLAYBOOKS` in `src/features/playbooks/PlaybooksScreen.tsx`. Steps are `auto`, `decision` or `manual`.
- **Change the look:** every colour, radius and font is a token in `src/index.css`. The light theme is a second block of the same variables.

---

## Design system

The palette borrows from thermal imaging: **threat is heat**. Cool indigo is calm and the primary action colour; magenta, infrared and flare climb with severity; mint is the only "safe" colour. The thermal gradient is the signature element, used for risk dials, heat bars, the overview heat strip and the active nav marker.

| Token | Dark | Role |
| --- | --- | --- |
| `--bg` | `#0e1024` | Abyss, page background |
| `--bg-raised` | `#14173a` | Deck, panels |
| `--accent` | `#7b83ff` | Cold, primary actions, low severity |
| `--sev-medium` | `#c35cf5` | Warm |
| `--sev-high` | `#ff4f7b` | Hot |
| `--sev-critical` | `#ffb347` | Flare, the hottest |
| `--safe` | `#34d3a6` | Benign, success |

Type: **Bricolage Grotesque** for headings, **Schibsted Grotesk** for interface text, **IBM Plex Mono** only for indicator values (IPs, hashes, domains). Fonts are self-hosted, so the console makes no third-party requests on load.

Motion answers actions: dialogs and sheets spring in, the nav marker slides, investigation steps light up in order, risk dials count up. The overview heat strip and its slow scanline are the only ambient motion. Everything respects `prefers-reduced-motion`.

---

## Tests

```bash
cd backend && pytest          # 75 tests; needs PostgreSQL with cipher_test_db
npm run lint                  # TypeScript
npm run build
```

## Security notes

- Auth uses Argon2id password hashing, short-lived JWTs in HttpOnly cookies, refresh-token rotation, rate limiting and CSRF checks.
- Investigations are passive: Cipher queries third-party intel services and never sends traffic to the target.
- Set a long random `JWT_SECRET_KEY` and `ENVIRONMENT=production` before deploying. Production refuses weak secrets and wildcard CORS.

## Free deployment (Neon + Render + Cloudflare)

1. **Database (Neon):** create a project (Postgres 16), copy the connection string. Paste it as-is; `postgres://`, `sslmode=` and `channel_binding=` are handled automatically.
2. **API (Render):** New > Blueprint > select this repo (`render.yaml`). When asked, paste `DATABASE_URL`. Tables are created automatically on every start (`backend/start.sh` runs `alembic upgrade head`). Copy the service URL when it is live.
3. **UI (Cloudflare Workers):** connect the repo. Build command `npm run build`, deploy command `npx wrangler deploy`. In `wrangler.jsonc` set `BACKEND_URL` to your Render URL and commit.
4. In Render, set `CORS_ORIGINS` to your `*.workers.dev` address if it differs from the default in `render.yaml`.

`/api/*` is proxied by `worker/index.ts`, so the browser only talks to one domain and login cookies stay first-party.
The free Render service sleeps after 15 minutes idle; the first request afterwards takes about a minute.

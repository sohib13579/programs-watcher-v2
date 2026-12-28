# Programs Watcher

Monitors bug bounty programs on **HackerOne, Bugcrowd, Intigriti and
YesWeHack** and posts changes to a Telegram channel: new/removed programs,
scope added/removed, out-of-scope changes, program type and bounty table
changes. Based on [Alikhalkhali/programs-watcher](https://github.com/Alikhalkhali/programs-watcher)
(MIT), rewritten to run without a database.

Data comes directly from the platforms' own public APIs (`direct.py`):
YesWeHack `api.yeswehack.com`, Bugcrowd `engagements.json` + brief
changelogs, Intigriti's public programs API, and HackerOne's public
GraphQL directory. Directory data refreshes fully every check, so new
programs and platform `updated_at` bumps are caught immediately; full
scope lists refresh in rotating batches (oldest first, new programs
always included). Set `source: feed` per platform in `config.yml` to
use the [arkadiyt/bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data)
JSON instead (refreshed about every 30 minutes). The original upstream
feed (Osb0rn3/bugbounty-targets) stopped updating in April 2025, so do
not switch back to it: the watcher would run fine and report nothing.

## How it behaves

- Checks every 5 minutes (`CHECK_INTERVAL_SECONDS=300`).
- The first check only builds a baseline — it does not spam the channel
  with every existing program.
- If a data feed suddenly loses more than half its programs, that check is
  rejected as a broken feed instead of announcing hundreds of removals.
- One platform failing does not stop the others; the owner gets one alert
  when the error set changes, not one every cycle.
- Bot commands are owner-only and private-chat only. Anyone else who
  messages the bot gets no reply at all:
  - `/start` — help
  - `/status` — last check, program counts, health
  - `/check` — run a check immediately
- Notifications go to the Telegram channel; Discord webhook is optional.

## Configuration

Platforms, monitored types (RDP/VDP), specific/excluded programs and
notification switches live in `config.yml`. Secrets are environment
variables only — never commit them:

| Variable | Meaning |
|---|---|
| `TELEGRAM_BOT_TOKEN` | Bot token from @BotFather |
| `TELEGRAM_OWNER_ID` | Your numeric Telegram user id (only you get command replies) |
| `TELEGRAM_CHANNEL_ID` | Channel id (`@name` or `-100...`); the bot must be a channel admin |
| `DISCORD_WEBHOOK_URL` | Optional extra notification target |
| `CHECK_INTERVAL_SECONDS` | Default `300` |
| `STATE_PATH` | Default `data/state.json` |

## Run it

Docker (recommended for a small server / VPS / home machine):

```bash
cp .env.example .env   # fill in the values
docker compose up -d
```

Or directly:

```bash
pip install -r requirements.txt
TELEGRAM_BOT_TOKEN=... TELEGRAM_OWNER_ID=... TELEGRAM_CHANNEL_ID=... python watcher.py
python watcher.py --once        # single check, for cron-style hosting
python watcher.py --once --dry-run   # fetch + diff, print instead of sending
```

State is a single JSON file (`data/state.json`, ~1.2 MB). Keep it on a
persistent volume; losing it only means the next check re-baselines
silently.

## Free hosting notes

- **Render free web service** (no card): use the included `render.yaml`
  Blueprint (New → Blueprint → this repo), fill in the three Telegram
  variables when prompted, and deploy. The watcher serves `/health` on
  `$PORT`; ping that URL every 5–10 minutes from a free uptime service
  (e.g. cron-job.org or UptimeRobot) so the free instance does not spin
  down after 15 idle minutes. State is ephemeral on Render, so a restart
  re-baselines silently.
- **Northflank Sandbox**: always-on service, deploy this repo's
  Dockerfile, smallest compute plan is enough, attach a small persistent
  volume mounted at `/app/data`, and set the environment variables above
  as secrets. A payment method with a small balance is required for
  verification even on the free plan.
- **Oracle Cloud Always Free**: a real VM; run the Docker Compose setup.
  Signup needs a card and free capacity can be unavailable in some regions.
- Do not run the 5-minute watcher on GitHub Actions: using Actions as a
  general-purpose/serverless service violates GitHub's terms and can get
  the repository disabled.

## Tests

```bash
pip install pytest
python -m pytest tests -q
```

## License

MIT. Original project by Ali Khalkhali; see `LICENSE`.

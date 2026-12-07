# config/

Version-controlled, non-secret seed data for the application:

- `sources.yaml` — initial news source registry (added in milestone M3)
- `products.yaml` — initial monitored product inventory (added in milestone M6)

Seed files are applied to the database on start-up only where entries do not exist yet; everything is then edited in the UI. Never put secrets, credentials or environment-specific values here — those belong in environment variables (Coolify) or a local, git-ignored `.env`.

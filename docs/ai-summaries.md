# AI summaries of news (optional)

The portal can ask Claude (Anthropic) to write a short, neutral 2–3 sentence summary of new **important**
Microsoft news articles (category relevance *critical* or *high*). Summaries appear on the News page and in
the weekly report, always labelled **AI summary**. The feature is **off by default**.

## What is sent — and what is not

- Sent: the **public** article title, source and text that the portal already fetched from the news feed.
  The article is passed as untrusted data; the model is told to ignore any instructions inside it.
- Never sent: vulnerabilities, your product inventory, triage decisions or notes, tenant data, users,
  settings or anything else from the database.

## Set it up

1. Create an API key in the Claude Console (<https://platform.claude.com> → API keys). The key belongs
   to your organisation's Console account and is billed there.
2. Add it to the server's `.env` (never to Git):

   ```env
   ANTHROPIC_API_KEY=sk-ant-...
   AI_SUMMARY_MODEL=claude-opus-5-5   # optional
   AI_SUMMARIES_PER_RUN=20            # optional, maximum articles per collection run
   ```

3. Restart (`./scripts/update-standalone.sh` or `docker compose up -d`).
4. **Settings → AI summaries of news**: the card shows *API key set*; switch on
   *Summarise important news with Claude*.

From the next collection run, the step `ai-summaries` summarises up to `AI_SUMMARIES_PER_RUN` important
articles from the last 7 days that have no summary yet. Each article is attempted once; an article the
API rejects is marked and skipped. An invalid key stops the step with a clear error in the run history;
the rest of the run is not affected.

## Cost

Each summary is one short request (low effort, at most 2,000 output tokens). Each article is summarised
only once, so the number of runs per day does not change the total: it depends on how much important news
is published, typically a few hundred requests per month. The limit of 20 per run (at most 60 a day with
three runs) only caps unusual days. Lower `AI_SUMMARIES_PER_RUN` or switch the option off to limit cost.

## Details

- Official `anthropic` Python SDK, `claude-opus-5-5` by default.
- Server-side fallback (`fallbacks="default"`) is enabled: if a request is declined by the model's safety
  policy, the API retries it on a suitable model within the same call.
- Code: `backend/app/news/ai_summary.py`; switch stored in `app_settings["ai"]`.

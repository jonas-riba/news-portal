# User manual (short)

The Microsoft Intelligence Portal collects Microsoft news, vulnerabilities and cyberattacks three times a day (06:00, 12:00 and 17:00)
and shows what matters for **your** products. This page explains how to use it. Installation and
administration are in the [setup guide](setup-guide.md).

## Getting in

There is no sign-in: you open the portal through NetBird (or your VPN) and land on the dashboard.
Everyone who can reach it can use all of it.

**Your name**: set it once under *Settings → Your name* (or click *Set your name* in the menu). The browser
remembers it. It is used for *Me* when you assign a CVE, for *My items* and for *assigned to you*.

**Dark mode**: use the *System / Light / Dark* switch at the bottom of the menu. *System* follows your
computer's setting. Each browser remembers its own choice. Printed pages and PDFs always come out light.

Read marks, bookmarks and saved views are **shared**: what a colleague marks as read is read for you too.

## Your daily five minutes

1. **Open the Dashboard → *Needs your attention*.** It lists only what needs action, most urgent first:
   - red: exploited vulnerabilities nobody has assessed, overdue patches, open incidents in your tenant;
   - orange: patches due this week, Message center actions due soon, a failed or missing collection run, an
     old backup;
   - blue: unread important news, attacks in Switzerland, Germany or Austria, sources that fail, CVEs
     assigned to you, products that still need their deployed versions.

   Click a line to open the matching list. **All clear** means there is nothing to do.
2. **Work through the red lines on *Security & Vulnerabilities*** (see below).
3. **Skim the unread important news** and mark it read.
4. **Check the cyberattacks in CH/DE/AT.** Is a partner or supplier affected?

The numbers next to the menu items show the same counts, so you can see at a glance where something is waiting.

## Finding things

Press **`Ctrl K`** (Mac: `⌘ K`) or **`/`**, or click *Search…* at the top of the menu. Type:

| You type | You get |
|---|---|
| A CVE number (`CVE-2026-21311`) | That vulnerability, opened directly |
| A KB number (`KB5072033`) | The vulnerabilities that update fixes |
| A word (`exchange`, `teams`) | Matching vulnerabilities, news, cyberattacks, tenant items and products |
| A page name (`patch`, `trends`) | That page |

Use the arrow keys and press **Enter** to open a result. News and cyberattacks open the original article in a new tab.

## Security & Vulnerabilities

This page lists the CVEs that match your monitored products. The match label says how sure the portal is:
- *confirmed*: your version is affected;
- *potential*: the product is affected, but your version is unknown or not entered;
- *unconfirmed*: the product is only named in the advisory text. These are hidden by default.

**Priority or all matches:** without versions, almost every Windows CVE is a *potential* match, so the page
opens in the **Priority** view: exploited, in CISA KEV, critical, or EPSS of 10 % or more. Switch to
**All matches** to see the rest. A search or any filter shows all matches automatically.

**Fewer potential matches:** on *Monitored Products*, the card *Make the numbers exact* lists the products
that cause most potential matches. Enter the versions you run (*Enter versions*). The next matching then
shows only the CVEs that affect those versions, as *confirmed*. For products that update themselves or are
patched every month, *Kept current* is enough: CVEs whose update is older than 30 days are treated as
installed.

**Assess a vulnerability:** open it and set *Your assessment*:

| Status | Meaning |
|---|---|
| Open | Not yet assessed |
| In progress | Being assessed or patched; still counts as open risk |
| Patched | Update installed or mitigated |
| Not affected | The vulnerable component or configuration is not used |
| Risk accepted | Deliberately accepted; reopened automatically if it becomes exploited or more severe |

Add a short note (ticket number, reason), so colleagues know why.

**Owner and ticket:** in the detail, *Owner & ticket* records who handles the CVE and the ticket number or
link (*Me* fills in your name). **My items** shows the CVEs assigned to you.

**Many at once:** tick several rows. In the bar that appears, choose the new status (or *Keep status*), an
owner and/or a note, and click *Apply*.

**Priorities:** sort by *Highest risk first*. The **due date** comes from the remediation policy (defaults; you can change them in Settings):
- exploited: 7 days;
- critical: 14 days;
- high: 30 days;
- medium: 90 days;
- low: 180 days.

**EPSS** is the probability of exploitation in the next 30 days; 10 % or more is high.

**Share one vulnerability:** copy the address bar while it is open (`…/security?cve=CVE-…`) and paste it into a
ticket or chat.

## Other pages

| Page | Use it for |
|---|---|
| **Microsoft News** | New articles, tagged by product and rated by importance. *Mark all shown as read* clears the list; bookmark what you want to keep |
| **Patch Tuesday** | One Microsoft monthly release: affected products and KB numbers. **Rollout checklist**: tick a product once the update is deployed; its CVEs are then marked patched (a CVE that affects several products once all are ticked). A reminder appears in *Needs attention* if the release is still incomplete after a week |
| **Cyberattacks** | Data breaches, ransomware claims and attack reports. *DACH only* shows Switzerland, Germany and Austria. Ransomware entries are **claims by criminals, not confirmed**. One attack reported by several sources appears once; *Also reported by* links the other reports |
| **Microsoft 365 Tenant** | Service incidents and Message center posts for your own tenant (only shown when a tenant is connected) |
| **Service Status** | Are Microsoft 365 / Azure, NinjaOne, Huntress, Printix and Bitwarden working? Read from their public status pages every 5 minutes, with current incidents and maintenance. The **uptime** (24 h – 90 days) and the daily bars are measured by the portal from its own checks — the providers publish only the current state, so the history starts when the portal started checking. A red number in the menu = services with an outage right now |
| **Trends** | Is the open risk going down? New vs closed per week or month |
| **Weekly Report** | Summary for any period, for management; *Print / save as PDF* |

## Filters, time frames and views

- **Filters stay in the address**: bookmark a filtered list or send the link to a colleague.
- **Time frame**: every list has one. Choose a preset (*Last 7 days*, *Last quarter*, …) or *Custom range…*.
  Presets move with the calendar; a custom range stays fixed.
- **Saved views**: *Views → Save current filters…* keeps a filter combination under a name. Everyone sees the
  saved views.
- **Export**: on Security and Cyberattacks, *Export* downloads the current list as a CSV file. Excel opens it
  directly.

## Something looks wrong?

| You see | Meaning |
|---|---|
| *The last collection run failed* in Needs attention | The last scheduled run had a problem. Check *Collection History* |
| A CVE for a product you do not use | Remove the product or correct its versions under *Monitored Products*, or you mark the CVE *Not affected* |
| A CVE marked *potential* although you are on the latest version | Enter your deployed version under *Monitored Products*. Matches then become exact |
| The same attack twice | The reports name the organisation too differently (or are more than a week apart) to be recognised as one; each entry links to its own source |
| A source marked *broken* or *quiet* | It has failed for days, or delivered nothing new for two months. The Sources page says what to do (new address or disable) |

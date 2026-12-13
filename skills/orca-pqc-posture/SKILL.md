---
name: orca-pqc-posture
description: One-screen post-quantum cryptography exposure report — quantum-vulnerable assets, PQC framework score, open PQC alerts, and what needs fixing. Use whenever the user asks about post-quantum readiness, quantum risk, PQC, "harvest now decrypt later", weak or legacy crypto exposure, CBOM, or asks "what's our post-quantum exposure" / "are we quantum-safe" / "how much RSA do we still have" — even if they never say the words "post-quantum".
trigger: When user asks about post-quantum cryptography exposure, quantum readiness, PQC posture, quantum-vulnerable assets, "are we quantum safe", "what's our PQC exposure", "post-quantum readiness", "harvest now decrypt later", "which assets use RSA/ECC", "weak crypto inventory", "crypto bill of materials", "CBOM", or the PQC compliance framework score
---

# Orca PQC Posture Skill

Answers the question a customer actually asks: **"What's our post-quantum crypto exposure?"**

The deliverable is **plain text in chat** — where you stand, what needs fixing, where to look next. Every number carries a link back into Orca so the reader can verify it rather than take your word for it. Nothing else: no files, no charts, no per-account breakdown.

The discipline that makes this skill useful is restraint. A PQC conversation can sprawl into algorithm inventories and migration theory; the customer wants to know whether they have a problem, how big it is, and where to start.

## Usage

```
/orca-pqc-posture
```

Or natural language:
- "what's our post-quantum crypto exposure?"
- "are we quantum-safe?"
- "PQC readiness report"
- "how much RSA-2048 do we still have?"
- "show me our quantum-vulnerable assets"

## Core Facts

These are stable properties of the Orca data model — rely on them rather than rediscovering them:

- **`PqcImpact`** is the field that classifies an asset's quantum exposure. Its values are exactly **`Vulnerable`**, **`Weakened`**, **`Resistant`**. There is no fourth value; an asset Orca has no crypto visibility into simply has no `PqcImpact`. Those three strings are the **API values** — query with them exactly. On screen they are labelled *quantum-vulnerable*, *quantum-weakened* and *quantum-resistant*, because a bare "Weakened" next to a quantum heading reads as a general weakness rating rather than a statement about quantum exposure.
- **Crypto fields on assets**: `Algorithm`, `KeyLength`, `AlgorithmKeyLength`.
- **PQC alerts** are identified by the label **`PQC`**.
- **CBOM** (crypto bill of materials) is a **UI view over these same fields**. There is no CBOM MCP tool and none is needed — link to the CBOM page in Section 3 rather than trying to read or rebuild it.

## Tool Discipline

Which tool you reach for decides whether the numbers are right.

**`run_svl_query` for every number in the report.** It takes a structured SVL query plus `limit` (1-200), `offset`, `order_by`, and `group_by`. It is exact and it is countable, which is what a posture number has to be.

```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"key":"PqcImpact","values":["Vulnerable"],"type":"str","operator":"in"}}
  limit: 1
```

> **`limit` caps the rows returned, and with `group_by` a bucket is a row.** Use `limit: 1` only for an ungrouped total. With `group_by`, set `limit` well above the number of buckets expected — `limit: 50` for `PqcImpact` (3 buckets) or `RiskLevel` (5). A limit below the bucket count returns a partial breakdown whose missing buckets read as zero, which is indistinguishable from a real zero.

**`discovery_search` only when the user types their own free-text question** ("which of our load balancers still use RSA-1024?"). It is natural-language and capped at 50 results, so it samples rather than counts. Never source a headline number from it — a sampled count rendered as a posture metric is the single worst failure mode this skill has, because it looks authoritative and is wrong.

### Match PQC frameworks by name, never by ID — and report every one

The framework shipping today is **"Orca for Post Quantum Cryptography"** (v1.0.0, 5 sections). More are planned — NIST PQC, the EU Cyber Resilience Act — so resolve frameworks from `get_enabled_compliance_frameworks` by matching their **name** case-insensitively against PQC signals (`post quantum`, `post-quantum`, `pqc`, `quantum`). A hardcoded ID silently reports on the wrong framework the day a second one ships.

**Match may return several frameworks, and every one of them is reported.** Treat the result as a list, never as a single framework. Section 1 gets a score line per framework; Section 2 gets a failing-control list per framework. The customer enabled each one deliberately — a tenant running both the Orca PQC framework and NIST PQC is tracking two different sets of obligations, and collapsing them to one headline score hides work they are accountable for.

Do not rank one framework above another or pick a "primary". List them in the order the API returns them.

## Processing Logic

### Step 1: Gather (run in parallel)

These four are independent — issue them in one batch.

**Query 1: Enabled frameworks** — to find the PQC framework and its score.
```
get_enabled_compliance_frameworks:
  (no filters)
```

**Query 2: Inventory by quantum impact** — one grouped call returns all three buckets, which is both cheaper and internally consistent (three separate filtered counts can be taken at different moments and disagree).
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"key":"PqcImpact","values":["Vulnerable","Weakened","Resistant"],
                  "type":"str","operator":"in"}}
  group_by: ["PqcImpact"]
  limit: 50
```

**Query 3: Open PQC alerts by severity.** `Labels` is a **list** field, so a flat `str`/`in` clause is rejected with `Unknown field 'Labels'` — it needs `type: "list"` with `any_match` wrapping a nested `str` clause. "Open" means `Status in [open, in_progress]`; without it the count includes closed alerts and overstates the problem. This exact query is verified working:
```
run_svl_query:
  query: {"type":"object_set","models":["Alert"],
          "with":{"type":"operation","operator":"and","values":[
            {"type":"str","key":"Status","operator":"in","values":["open","in_progress"]},
            {"type":"list","key":"Labels","operator":"any_match","values":[
              {"type":"str","key":"Labels","operator":"in","values":["PQC"]}]}]}}
  group_by: ["RiskLevel"]
```
`RiskLevel` values are `critical`, `high`, `medium`, `low`, `informational`. `group_by` takes an **array**, not a string.

**Query 4: PQC frameworks available but not switched on.**
```
get_recommended_compliance_frameworks_to_enable:
  (no parameters)
```
Returns every **inactive** framework for the tenant's connected providers. Filter it with the same PQC name signals used above, and name whatever it finds in Section 3. This is what lets the report say "enable *Orca for Post Quantum Cryptography*" instead of a vague nudge — `get_enabled_compliance_frameworks` cannot see a framework that is switched off, so without this call the gap is invisible. Run it every time, not just when nothing is enabled: a tenant can have one PQC framework on and another still available.

Useful fields in this response: `display_name`, `id`, `is_ready`. `ui_url` is null here — an inactive framework has no page yet, so the enable line carries a console path.

> **Query 1 is the authority on what is enabled.** Build the enable line only from candidates whose `id` does not appear in Query 1's results, whatever this response's own `active` flag says. If no candidate survives the check, leave the enable line out — and leave it out without comment. The report never mentions which tool returned what, or why a line is absent.

> **A bucket missing from a grouped result means zero, not unknown.** `group_by` returns only buckets that have rows: a tenant with no weakened assets gets two rows back, not three. Print every `PqcImpact` bucket, using `0` for the ones the response omits — dropping the line entirely makes a real zero look like a field that failed. This is the opposite of the rule below, and the two are easy to confuse: an *absent bucket in a successful response* is a genuine zero, while a *failed query* is unknown.

> **Verify the key names rather than trusting them.** The label and risk-level keys on `Alert` vary by tenant schema version. If a grouped query errors on an unknown key or returns an empty group set, retry ungrouped to get the total, and derive severity a second way rather than reporting a shape you didn't get. **Never render a failed or errored query as `0`.** "0 open PQC alerts" and "the alert query didn't run" look identical on screen and mean opposite things — print `—` with a one-line note instead. A posture report's whole value is that its numbers are trustworthy.

### Step 2: Failing controls for Section 2

Once Query 1 resolves the PQC frameworks, call this **once per framework**, all in parallel:
```
get_compliance_framework_control_tests:
  framework_id: <each resolved PQC framework id>
  status_filter: ["FAIL"]
  filters:
    limit: 200
```

**The response returns 50 controls unless the limit is raised.** `filters` passes extra keys through, so setting `limit` above the expected total returns everything. Always compare `len(tests)` against `total_count` and raise the limit if they differ — a truncated list looks exactly like a complete one, which is the failure Section 2 exists to avoid.

Section 2 is grouped by framework, each group carrying its own count, so the customer can see which obligation each item belongs to.

**The same underlying weakness can fail a control in more than one framework.** Say the grand total counts control failures rather than distinct pieces of work, and where the same fix clears controls in several frameworks, note it on the line — that is good news worth surfacing, and it stops a customer reading overlapping totals as twice the migration.

Order the failing controls by, in order:

1. **Attack vector** — take it from the control's **`access`** field, which is `remote` or `local`. Never infer it from the control's name. A weakness reachable over the network is harvestable today by an adversary capturing traffic to decrypt later; one needing local access to the host is not. This is the "harvest now, decrypt later" threat and the reason PQC is urgent rather than theoretical, so it dominates the ranking.
2. **Severity and weakness of the algorithm** — RSA-1024 and TLS 1.0/1.1 outrank RSA-2048; something already weak classically is not merely a future problem.
3. **Asset count** — a control failing broadly indicates a systemic default worth one policy fix rather than many individual ones.

**Print the split as a labelled group header, with its count** — `Remotely exploitable — 29`, then `Needs local access — 28`. Ordering alone is invisible: inside each group the list runs from critical down to informational, so an unlabelled list appears to jump back up to `high` where the second group starts, and reads as unsorted.

Label these groups for what `access` actually says. **`remote` does not mean internet-facing** — it means the attack vector is over a network, and the response carries no field saying whether an asset is reachable from the internet. Calling the group "Internet-reachable" tells a customer that 29 controls sit on public endpoints when the data does not support it; they will take it to an engineer, who will find internal service-account keys in the list.

Ranking decides the **order** the controls are listed in, not which ones are shown. **List every failing control, not a top-N sample.** A customer asking about PQC exposure is scoping a migration programme; a truncated list understates the work and they cannot plan or budget against it. State the total above the list so the size of the job is explicit.

Keep each control to **one line** so a long list stays readable — the one-screen goal applies to Section 1, which is the summary; Section 2 is as long as the remediation work actually is.

If the response is paged or you cannot render every control for any reason, say so on its own line with the number omitted (`… and 24 more — <link to the full list>`). Silently ending a list is the same failure as reporting a broken query as zero: the reader cannot tell a short list from a complete one.

Write each as a concrete, countable sentence naming the algorithm, the count and the asset type — "RSA-1024 keys on 23 internet-facing load balancers", not "weak key lengths detected". The customer has to be able to hand the line to an engineer and have them know what to open.

**Write the asset type the way the customer's console shows it, not the way the API returns it.** `asset_types` holds internal identifiers — `GcpIamServiceAccount`, `AzureFunctionApp`, `AwsRedshiftCluster`, `VmImage` — so translate each one: *GCP service accounts*, *Azure Function Apps*, *Redshift cluster*, *VM images*. Where a control spans several types, join them in words ("VM images and Cloud Run services"), not with a slash. Leave the identifier in only when there is no plainer name for it.

**Label the severity breakdown as alerts, because that is what it counts.** The `*_alerts` fields on a control test count alerts, not assets, and one asset can raise several — a control can read `5 assets · 10 medium alerts`. Printed as `5 AzureWebApp (10 med)` the two numbers look like the same unit and the line becomes unreadable. Give each number its noun: `5 AzureWebApp · 10 medium alerts`. If only one number fits the line, keep the asset count — that is the size of the work.

### Step 3: Links

Every number in Sections 1 and 2 gets a link; Section 3 lines carry one where a page exists.

**Prefer the link the response already carries.** Verified against a live tenant: `get_enabled_compliance_frameworks` returns `ui_url` per framework (`https://app.orcasecurity.io/compliance/<framework_id>`), alerts carry `ui_url` (`.../alerts/<alert_id>`), and `discovery_search` returns `app_url` for the whole result set. Render as a markdown link so it is clickable: `[link](<url>)`.

**`run_svl_query` returns no link field**, so for the counts in Section 1 build the Discovery URL from the very query that produced the number — gzip the JSON `{"query": <the SVL query>, "queryTitle": "<label>"}`, base64url-encode it, and append it to `https://app.orcasecurity.io/discovery-c?data=`. This is the same encoding Orca uses in the `app_url` that `discovery_search` returns, so the link lands on exactly the rows that were counted. If it ever stops decoding, fall back to the console path rather than shipping a broken link.

**When a response carries no link field, write the console path instead** — `Orca Console → Inventory → filter PqcImpact = Vulnerable`. Do not guess a URL from a pattern you have seen elsewhere. A fabricated deep link that 404s destroys confidence in every number beside it, and the navigation path costs the reader five seconds.

## Output Format

Plain text in chat. Dot leaders align the numbers so the shape of the problem is legible at a glance.

**Never put any part of the report inside a code fence.** A fenced block renders `[link](url)` as literal text, so every link in it dies — which is the one thing this report cannot afford. The template below is fenced here only to show the layout. Emit it unfenced, as ordinary chat text, with the same formatting throughout: do not fence Section 1 for alignment and leave Sections 2 and 3 as markdown, which both breaks Section 1's links and reads as two documents stapled together. Dot leaders survive outside a fence because the padding is dots rather than spaces; only runs of spaces collapse.

**`[link]` in the template below is a placeholder, never literal output.** Every one is replaced by a real markdown link — `[link](https://app.orcasecurity.io/...)` — so the reader can click it. Emitting the bare word `[link]` produces a report whose every figure looks sourced and none of them are, which is worse than showing no links at all. Widen the dot-leader column to fit the longest label present — framework names are long and vary by tenant, so a fixed width will misalign.

```
PQC POSTURE                                   <n> cloud accounts · <date>

1. WHERE YOU STAND
   Orca for Post Quantum Cryptography . 61%               [link]
   NIST PQC ........................... 44%               [link]
   Quantum-vulnerable assets .......... 1,284 of 3,900    [link]
   Quantum-weakened assets ............ 212               [link]
   Quantum-resistant assets ........... 94
   Open PQC alerts .................... 340  (18 high)    [link]

2. WHAT NEEDS FIXING                          51 failing controls

   Orca for Post Quantum Cryptography — 37 failing

   Remotely exploitable — 21
     1. RSA-1024 keys on 23 load balancers · 23 high alerts   [link]
     2. TLS 1.0/1.1 still enabled on 61 endpoints · 61 medium alerts  [link]
     ... every failing control in this group, ordered

   Needs local access — 16
     1. 14 KMS keys with no rotation, RSA-2048 · 14 low alerts  [link]
     ... every failing control in this group, ordered

   NIST PQC — 14 failing
     ... same two groups, every failing control

   By framework section: PQC-3 Encryption at Rest 17 · PQC-2 TLS 12 ·
   PQC-5 Secrets 8 · PQC-4 Key Lifecycle 7 · PQC-1 Inventory 6

3. EXPLORE IN ORCA
   -> Enable "Orca for Post Quantum Cryptography" to track
      this over time    Orca Console -> Compliance -> Framework Settings
   -> PQC dashboard                                       [link]
   -> CBOM (CycloneDX) export for auditors                [link]
```

Section 2 is the actionable part of this report — Section 3 is reference material, where to look in Orca for depth the report does not carry. Do not present a dashboard link or a CBOM export as a remediation step; the work is the failing controls, and implying otherwise lets a reader think they have acted when they have only browsed.

**The denominator in "1,284 of 3,900" is assets Orca has crypto visibility into** — the sum of the three `PqcImpact` buckets — not every asset in the tenant. Dividing by total inventory understates exposure by folding in assets that were never assessed, which flatters the customer and misleads them. If you show a percentage anywhere, say what it is a percentage of.

Take `<n> cloud accounts` from data already in hand — the frameworks response carries account stats. If it is not available, drop that part of the header rather than inventing a figure; a header is not worth a fabricated number. Do not put an organization name in the header: no MCP tool returns the Orca org name, and the nearest-looking field (`HierarchyPath` on `CloudAccount`) is the *cloud provider's* org, which is per-account and not the tenant.

**The "By framework section" line** rolls the failing controls up by the framework's own sections (PQC-1 … PQC-5), so a reader can see where the weight sits — usually one or two sections carry most of it. Say "framework section", not "section", so it is not read as a section of this report. Emit it only when at least one framework is enabled, since the sections come from the framework.

**Output the three numbered sections and nothing else.** No preamble, no summary of what was run, no closing analysis or "what this means" paragraph, no notes about tools or queries. The sections already carry the finding; added commentary varies from run to run, so two customers asking the same question get different reports and neither can tell which part is the data. Interpretation belongs in the answer to a follow-up question, where the customer has asked for it.

After the report, offer exactly one next step in a single line: drilling into any control on the list, or a free-text question about specific assets (which is where `discovery_search` earns its place). Do not append a menu.

## Edge Cases

### No PQC framework enabled

This is the common case for a first run, and it is **not** a reason to return nothing. Sections 1 and 2 are still answerable from inventory and alerts alone — which is exactly the evidence that makes the case for enabling the framework.

- Section 1: omit the framework line, keep every other number.
- Section 2: rank from open PQC alerts (grouped by alert type, ordered by severity then count) instead of failing control tests.
- Section 3: **the enable line moves to the top**, naming each PQC framework Query 4 found, and says plainly that without one there is no score and no trend.

Open with one line naming the situation, e.g. `No PQC framework enabled — reporting from inventory and alerts.` so no one reads a missing score as a perfect one.

If Query 4 returns no PQC framework either, say the framework is not available to this tenant rather than telling the customer to enable something they cannot find — and drop the enable line instead of leaving a dead instruction in the report.

This applies only when the name match returns **nothing**. If it returns even one framework, report normally — with a score line and a failing-control group for each one matched.

### No `PqcImpact` data at all

If all three buckets come back empty, the tenant likely has no crypto-scanning coverage yet. Say so directly and point at coverage rather than printing a page of zeros, which would read as "no exposure" when it means "no visibility". Those are opposite conclusions and the distinction is the whole report.

### No PQC alerts but inventory shows vulnerable assets

Normal and worth a line: alerts fire on specific risky patterns, while `PqcImpact` classifies every assessed asset. Report both without implying the alert count contradicts the inventory count.

## MCP Tools Used

| Tool | Purpose | Key parameters |
|------|---------|----------------|
| `run_svl_query` | Every number in the report | `query` (SVL object_set), `limit` (1-200), `offset`, `order_by`, `group_by` |
| `get_enabled_compliance_frameworks` | Resolve the PQC framework and its score | optional `filters` |
| `get_compliance_framework_control_tests` | Failing controls behind Section 2 | `framework_id`, `status_filter: ["FAIL"]`, `filters.limit` |
| `get_recommended_compliance_frameworks_to_enable` | PQC frameworks available but not enabled, named in Section 3 | none |
| `discovery_search` | Only the user's own free-text follow-ups — never a report number | natural-language query; capped at 50 results |

### Parameter notes

- SVL `with` clause shape: `{"key": <field>, "values": [...], "type": "str", "operator": "in"}`.
- `limit` is 1-200. For an **ungrouped** count, use `limit: 1` and read the total from the response rather than paging rows you will not display. With `group_by`, `limit` caps the buckets returned, so raise it above the expected bucket count — see the warning in Step 1.
- `group_by` returns per-bucket counts in a single call — prefer it to several filtered queries whenever you need a breakdown.
- `framework_id` comes from `get_enabled_compliance_frameworks`; resolve it by name match (see above), never hardcode.
- `get_compliance_framework_control_tests` returns large payloads. Section 2 needs one line per control, so read only the fields that line uses (control name, asset count, severity, link) rather than pulling full asset lists for every control — that is what keeps a complete list affordable.

## Out of Scope for v1

Deliberate exclusions — say so in one line if asked, and do not improvise them:

- **Per-account breakdown** — use `/orca-compliance-gap` for account-level compliance analysis.
- **Trends over time** — needs the framework enabled and history accumulated.
- **Generating the CycloneDX CBOM file** — Section 3 links to the export; the skill does not build it.
- **Any write action** — this skill reports, it does not remediate. For remediation code, hand off to `/orca-compliance-gap`.

## Implementation Notes

1. **Parallelize Step 1.** Its four queries are independent; issuing them in one batch is the difference between a report that lands in seconds and one that feels slow.
2. **Section 1 is the one-screen summary; Section 2 is as long as the work is.** Add no sections beyond the three, and never trim Section 2 to fit a screen.
3. **Distinguish zero from unknown.** The recurring judgment in this skill — see the two rules in Step 1.
4. **Related skills**: `/orca-compliance-gap` for framework-wide gap analysis and remediation code, `/orca-asset-profile` for a single asset's crypto detail, `/orca-alert-triage` for an individual PQC alert.

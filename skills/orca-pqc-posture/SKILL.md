---
name: orca-pqc-posture
description: Post-quantum cryptography readiness analysis — where the organization stands, the most critical items to address, and what to do next. Draws on the PQC compliance frameworks, PQC alerts, the crypto inventory behind the CBOM, and the PQC dashboard. Use whenever the user asks about post-quantum readiness, quantum risk, PQC, "harvest now decrypt later", weak or legacy crypto exposure, CBOM, crypto agility, NIST FIPS 203/204/205, CNSA 2.0, or asks "what's our post-quantum exposure" / "are we quantum-safe" / "how much RSA do we still have" — even if they never say the words "post-quantum".
trigger: When user asks about post-quantum cryptography exposure, quantum readiness, PQC posture or analysis, quantum-vulnerable assets, "are we quantum safe", "what's our PQC exposure", "post-quantum readiness", "harvest now decrypt later", "which assets use RSA/ECC", "weak crypto inventory", "crypto bill of materials", "CBOM", crypto agility, the PQC dashboard, NIST FIPS 203/204/205, ML-KEM, ML-DSA, SLH-DSA, CNSA 2.0, or the PQC compliance framework score
---

# Orca PQC Readiness Skill

A user calls this from the Orca MCP and gets an **analysis** — not a data dump.

The analysis provides three things, in this order:

1. **A high-level overview** of where the organization stands.
2. **The most critical items** the organization should address.
3. **Suggested next steps** — remediation, exporting a report, building a dashboard, and other actions such as enabling a framework or running an agent.

It draws on four sources: the **PQC compliance frameworks**, **PQC alerts**, the **crypto inventory behind the CBOM**, and the **PQC dashboard**.

> **The analysis is the product, not the framework.** A compliance framework is one input among four. A report that is mostly a list of failing control tests has answered a different question than the one asked — the user wants to know what to do about their crypto, not how a framework scores it. Synthesize across all four sources; let the framework contribute evidence, not structure.

## Usage

```
/orca-pqc-posture
```

Or natural language:
- "analyze our post-quantum readiness"
- "what's our post-quantum crypto exposure?"
- "are we quantum-safe?"
- "how much RSA-2048 do we still have?"

## Step 0: Scope the analysis

Ask what the analysis should cover **before** running anything, unless the user's own request already named a scope ("for the Payments BU", "in our AWS prod account") — in that case use it and skip the question.

```
get_business_units_data:
  (no parameters)
```

Offer three choices in one short message:

1. **The whole organization** — all connected accounts. This is the default; if the user says "just run it" or anything equivalent, take this and proceed.
2. **Specific business units** — the user names them.
3. **Specific cloud accounts** — the user names them.

> **Do not print the business-unit list.** A large tenant can hold hundreds of them, and `get_business_units_data` returns every one in a single large payload. Dumping them buries the question. Ask the user to name what they want and match it against `name` in the response; only if they ask "what units are there?" show a list, and then filter it to something readable.

Business units come back under `global_filters` and `user_filters`, each with `id`, `name`, `bu_type` and `filter_data` (which holds `cloud_vendor_id` for account-scoped units).

Carry the chosen scope through **every** query that follows: pass it as `accounts` in the compliance tool `filters`, and add the equivalent clause to each SVL query. State the scope in the overview header so nobody reads a business-unit answer as an organization-wide one.

## Core Facts

Stable properties of the Orca data model — rely on them rather than rediscovering them.

- **`PqcImpact`** classifies an asset's quantum exposure. Values are exactly **`Vulnerable`**, **`Weakened`**, **`Resistant`**. Those are the API strings — query with them exactly. On screen, label them *quantum-vulnerable*, *quantum-weakened*, *quantum-resistant*: a bare "Weakened" under a quantum heading reads as a general weakness rating rather than a statement about quantum exposure.
- **Crypto fields** on assets: **`Algorithm`**, **`KeyLength`**, **`AlgorithmKeyLength`**. These are the CBOM.
- **PQC alerts** carry the label **`PQC`**.
- **The CBOM is a UI view over the crypto fields.** There is no CBOM MCP tool and none is needed — query the fields directly and link to the CBOM page.

> **`PqcImpact` and the CBOM are different populations. Never substitute one for the other.** Most inventory carries no `PqcImpact` at all — typically a small fraction of total assets does. The crypto-bearing set is a different fraction again, and the two overlap without matching: some assets have a `PqcImpact` and no `Algorithm`, and the reverse happens too. Count each population with its own query rather than deriving one from the other. Report the crypto inventory from `Algorithm` / `AlgorithmKeyLength` and the exposure classification from `PqcImpact`, and say which is which. Filtering the CBOM down to assets that happen to carry a `PqcImpact` silently drops crypto the user owns.

## Tool Discipline

**`run_svl_query` for every number.** It takes a structured SVL query plus `limit` (1-200), `offset`, `order_by` and `group_by`. It is exact and countable, which is what an analysis number has to be.

> **`limit` caps the rows returned, and with `group_by` a bucket is a row.** Use `limit: 1` only for an ungrouped total. With `group_by`, set `limit` well above the number of buckets expected — `limit: 50` is safe for everything here. A limit below the bucket count returns a partial breakdown whose missing buckets read as zero, indistinguishable from a real zero.

> **To filter on "this field is set", use `{"key": <field>, "type": "str", "operator": "exists"}`** with no `values` key. `not_null` is not a valid operator and `type` may not be omitted; both are rejected with a 400.

**`discovery_search` only for the user's own free-text questions** ("which load balancers still use RSA key exchange?"). It is natural-language and capped at 50 results, so it samples rather than counts. Never source an analysis number from it — a sampled count rendered as a posture metric looks authoritative and is wrong.

## Step 1: Resolve every PQC framework

There is more than one, and they are all released. Resolve against `get_enabled_compliance_frameworks` **and** `get_recommended_compliance_frameworks_to_enable`, matching on both the known IDs below and name signals.

| Framework ID | Name | What it covers |
|---|---|---|
| `orca_pqc_framework_1.0.0` | Orca for Post Quantum Cryptography | Orca's own PQC controls, 5 sections |
| `nist_fips_203` | NIST FIPS 203 | ML-KEM — key encapsulation |
| `nist_fips_204` | NIST FIPS 204 | ML-DSA — digital signatures |
| `nist_fips_205` | NIST FIPS 205 | SLH-DSA — hash-based signatures |
| `cnsa_2.0` | US Commercial National Security Algorithm Suite 2.0 | NSA requirements for national security systems |
| `cyber_resilience_act` | EU Cyber Resilience Act | EU product security obligations |

Also match any framework whose name contains `post quantum`, `post-quantum`, `pqc`, `ml-kem`, `ml-dsa`, `slh-dsa`, `fips 203`, `fips 204`, `fips 205` or `cnsa`, so a framework that ships after this was written is still found.

> **Do not match on the bare word `quantum`, and do not match on `cyber resilience` alone.** "Cyber Resilience" appears in unrelated frameworks — India's SEBI CSCRF, for one — and sweeping them in puts a user's securities-regulator obligations into a crypto migration report. Match the EU CRA by its ID.

**Report every enabled one, and name every available one that is not enabled.** Do not pick a "primary" or collapse several scores into one. A tenant running the Orca framework and CNSA 2.0 is tracking two different sets of obligations.

> **`get_enabled_compliance_frameworks` is the authority on what is enabled.** Build the "available to enable" list only from candidates whose `id` is absent from the enabled results, whatever the recommendation response's own `active` flag says. If nothing survives, say nothing — never explain in the report which tool returned what.

Useful fields: `display_name`, `id`, `is_ready`, `ui_url`. `ui_url` is null on an inactive framework, so point at `Orca Console → Compliance → Framework Settings` rather than a dead link.

## Step 2: Check coverage before reporting numbers

A PQC number is only as good as what Orca can see. Establish what is connected, and say plainly what is not.

```
run_svl_query:
  query: {"type":"object_set","models":["CloudAccount"]}
  group_by: ["CloudProvider"]
  limit: 50
```

Two coverage gaps change what the analysis means, and both are invisible unless you look:

- **Sensor-based detection.** PQC findings from running workloads need the sensor deployed. Accounts scanned without it return configuration-level crypto only.
- **AppSec / code repositories.** These appear under the `shiftleft` provider. PQC labels apply to code findings too, so a tenant with no `shiftleft` accounts is missing crypto in source, dependencies and CI entirely.

If either is absent, add one line to the overview saying so — for example *"No code repositories onboarded, so crypto in source and dependencies is not covered."* Do not report a clean number from a half-covered estate without that line; someone reading a crypto-asset count will take it as their whole CBOM.

## Step 3: Gather the numbers

Run these in parallel. All are independent.

**Exposure classification.**
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"key":"PqcImpact","values":["Vulnerable","Weakened","Resistant"],
                  "type":"str","operator":"in"}}
  group_by: ["PqcImpact"]
  limit: 50
```

**Crypto inventory — the CBOM.** Two groupings, because the second is what makes an item actionable.
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"key":"Algorithm","type":"str","operator":"exists"}}
  group_by: ["Algorithm"]
  limit: 50
```
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"key":"AlgorithmKeyLength","type":"str","operator":"exists"}}
  group_by: ["AlgorithmKeyLength"]
  limit: 50
```

`AlgorithmKeyLength` returns values like `RSA-2048`, `ECDSA-256`, `AES-256`, `SLH-DSA-SHA2-128S`. Report it as what it is — which algorithms and key lengths the estate runs on — and say what each family means:

- **Public-key algorithms** — RSA, ECDSA, ECDH, DH, at any key length. Broken by Shor's algorithm; a longer key does not help. These are what the 2030 and 2035 deadlines are about.
- **Symmetric and hash algorithms** — AES, SHA-2. Grover's algorithm halves the effective strength, so 256-bit is the right place to be and 128-bit is not. Usually nothing to do here.
- **Post-quantum algorithms** — the ML-KEM, ML-DSA and SLH-DSA families, and hybrids such as X25519MLKEM768. This is what migration moves toward.

> **Only `PqcImpact` may use the words quantum-vulnerable, quantum-weakened and quantum-resistant.** Those are Orca's classification, and re-deriving them from the algorithm name produces a report that contradicts itself: Orca marks AES-256 **Resistant**, while a textbook reading of Grover calls it *weakened*. Print the same assets under both taxonomies and the two counts disagree in adjacent paragraphs — which looks like a broken number, not a nuance. Describe the CBOM in the family terms above, give the classification counts from `PqcImpact`, and never relabel one with the other's words.

Also call out **classically weak** crypto separately — RSA-1024, SHA-1, TLS 1.0/1.1. These are breakable today without a quantum computer, so they outrank everything else no matter what the PQC timeline says.

**Open PQC alerts by severity.** `Labels` is a **list** field: a flat `str`/`in` clause is rejected with `Unknown field 'Labels'`. It needs `type: "list"` with `any_match` wrapping a nested `str` clause. "Open" means `Status in [open, in_progress]`; without it the count includes closed alerts.
```
run_svl_query:
  query: {"type":"object_set","models":["Alert"],
          "with":{"type":"operation","operator":"and","values":[
            {"type":"str","key":"Status","operator":"in","values":["open","in_progress"]},
            {"type":"list","key":"Labels","operator":"any_match","values":[
              {"type":"str","key":"Labels","operator":"in","values":["PQC"]}]}]}}
  group_by: ["RiskLevel"]
  limit: 50
```
`RiskLevel` values are `critical`, `high`, `medium`, `low`, `informational`.

**Framework trend**, for each enabled PQC framework — this is the one trend worth showing, because it is the only one with real history behind it.
```
get_compliance_trend_over_time:
  filters:
    framework_ids: [<enabled PQC framework ids>]
    datetime_filter: 30
```

**Failing controls**, once per enabled framework, in parallel. These are evidence for the critical items, not the output itself.
```
get_compliance_framework_control_tests:
  framework_id: <each enabled PQC framework id>
  status_filter: ["FAIL"]
  filters:
    limit: 200
```

> **The response returns 50 controls unless the limit is raised.** `filters` passes extra keys through. Always compare `len(tests)` against `total_count` and raise the limit if they differ — a truncated list looks exactly like a complete one.

Useful fields on a control test: `rule`, `description`, `recommendation`, `remediation_console`, `remediation_cli`, `asset_types`, `failed_assets`, `total_assets`, `access`, `impact`, `category`, `ui_url`, and the `*_alerts` severity counts.

### Two rules about zero

> **A bucket missing from a grouped result means zero, not unknown.** `group_by` returns only buckets that have rows: a tenant with no weakened assets gets two rows back, not three. Print every bucket, using `0` for the omitted ones — dropping the line makes a real zero look like a field that failed.

> **Never render a failed or errored query as `0`.** "0 open PQC alerts" and "the alert query didn't run" look identical on screen and mean opposite things. Print `—` with a one-line note instead. The whole value of this analysis is that its numbers can be trusted.

## Step 4: Prioritize against the regulatory timeline

The deadlines are what make this urgent, and they are the reason an item ranks where it does. Rank the critical items by, in order:

1. **Classically broken already** — RSA-1024, SHA-1, TLS 1.0/1.1. Not a quantum problem; a today problem.
2. **Harvest now, decrypt later** — data in transit or at rest that an adversary can capture today and decrypt once a quantum computer exists. Weight this by how long the data must stay secret: anything that must remain confidential past **2030** is already late, because it is being recorded now.
3. **Attack vector** — from the control's **`access`** field, which is `remote` or `local`. Never infer it from the control name. Remote means the weakness is reachable over a network; it does **not** mean internet-facing, and nothing in the response says whether an asset is reachable from the internet. Label it accordingly.
4. **Data sensitivity and crown-jewel status** — `IsCrownJewel` on the asset. Crypto protecting a crown jewel outranks the same crypto elsewhere.
5. **Blocking dependencies** — crypto libraries that cannot do PQC at all block every migration behind them, so they rank above individual assets even at lower severity.
6. **Breadth** — a control failing across many assets is usually one policy fix, not many.

**The timeline to reference:**

| Milestone | What changes |
|---|---|
| **Now** | NIST FIPS 203 (ML-KEM), 204 (ML-DSA) and 205 (SLH-DSA) are published standards, not drafts. Hybrid TLS is deployable today. |
| **2030** | Under NIST IR 8547, classical public-key algorithms — RSA, ECDSA, ECDH, DH — are **deprecated**. Anything still relying on them needs a plan before this. |
| **2035** | Those algorithms are **disallowed**. CNSA 2.0 requires national security systems to have completed the move. |

Tie each critical item to the milestone that applies to it. "RSA-2048 on 153 assets" is a fact; "RSA-2048 on 153 assets, deprecated in 2030 and disallowed in 2035" is a reason to act. Use the real counts from the queries above, never a figure carried over from an example.

> Take CNSA 2.0's per-category dates from the framework's own controls when it is enabled, rather than stating them from memory. The 2030/2035 pair above is NIST IR 8547 and applies generally.

## Output

Plain text in chat. No files and no charts unless the user asks for a report.

> **Never put any part of the analysis inside a code fence.** A fenced block renders `[link](url)` as literal text, so every link in it dies. Emit it as ordinary chat text with consistent formatting throughout — do not fence one section for alignment and leave the rest as markdown, which breaks that section's links and reads as two documents stapled together.

> **Every number carries a link** back to the Orca page holding the data, rendered as a real markdown link. A bare `[link]` placeholder in the output makes every figure look sourced when none are, which is worse than no links at all.

Open with a single line of scope and date — what was analyzed, how many accounts, when. No preamble beyond that, and no notes about which tools ran or what they returned.

### 1. Overview

A short paragraph in plain language saying where the organization stands, then the numbers behind it:

- **Each enabled PQC framework**, with its score and 30-day trend.
- **Crypto inventory** from the CBOM — the total, then the breakdown by algorithm and key length, grouped into public-key, symmetric/hash and post-quantum families, with the leading algorithms named.
- **Exposure classification** from `PqcImpact` — quantum-vulnerable, quantum-weakened and quantum-resistant counts. This is the only place those three words appear.
- **Classically weak crypto**, counted separately.
- **Open PQC alerts**, with the severity split.
- **Coverage gaps**, if Step 2 found any.

The paragraph is the part a leader reads. Say what the numbers mean together — for example that visibility is good but migration has barely started, or that exposure is concentrated in one area — rather than restating them.

> **Say what a percentage is a percentage of.** A figure like "164 of 259" counts assets Orca has classified, not the whole estate. Dividing by total inventory folds in everything never assessed, which understates exposure and flatters the reader.

### 2. The most critical items

**Five or so items**, each one a real piece of work rather than a control test. Each carries:

- **What it is** — concrete and countable, naming the algorithm, the count and the asset type.
- **Scope** — how many assets, and what kind.
- **Why it matters** — the exposure and the deadline that applies.
- **Where to see it** — links to the alerts, Discovery, CBOM or compliance page behind it.

An item usually groups several failing controls, alerts and CBOM rows that share one fix. Grouping them is the analysis; listing them separately is not.

Call out a **quick win** when one exists — a configuration change that closes a disproportionate number of alerts.

> **Write asset types the way the console shows them, not the way the API returns them.** `asset_types` holds internal identifiers — `GcpIamServiceAccount`, `AzureFunctionApp`, `AwsRedshiftCluster`, `VmImage`. Translate them: *GCP service accounts*, *Azure Function Apps*, *Redshift cluster*, *VM images*. Join several in words, not with a slash.

> **Label alert counts as alerts.** The `*_alerts` fields count alerts, not assets, and one asset can raise several. Give each number its noun — `5 Azure Web Apps · 10 medium alerts` — so the two are not read as the same unit.

Do not list every failing control here. End the section with one line stating the total — *"These group 57 failing controls across 2 frameworks; ask for the full list if you want it"* — so the reader knows the depth exists without the analysis becoming a dump.

### 3. Next steps

Three parts, in this order.

**A transition plan.** Phase the work against the timeline from Step 4, with a "done when" for each phase so progress is measurable. Keep it to a few phases — hygiene and quick wins first, then the blocking dependencies, then the migration itself.

**Remediation and mitigation.** For each critical item: the fix, and what reduces exposure *until* the fix lands. The mitigation matters because most PQC migration is slow, and a user who cannot act this quarter still needs something to do. Take the fix from the control's `recommendation`, `remediation_console` and `remediation_cli` fields rather than writing it from scratch.

**Actions the skill can take or point to.** Offer these; do not perform any of them without the user asking.

| Offer | How |
|---|---|
| Export this analysis as a report | Rendered in chat as Markdown, PDF or DOCX by the client. It is not saved into Orca. |
| Drill into any item | `discovery_search` or `run_svl_query` for the assets behind it |
| Build a custom dashboard | Give the Discovery query behind each number so the user can pin it as a widget. Point at `Orca Console → Dashboards`, and at the PQC dashboard for the ready-made view. |
| Enable a PQC framework | Name the ones Step 1 found available but not enabled. `Orca Console → Compliance → Framework Settings` |
| Mark crown jewels | `mark_asset_as_crown_jewel` |
| Create a business unit to track the migration | `create_business_unit` |
| Act on PQC alerts | `update_alert_status`, `snooze_alert`, `add_alert_comment`, `change_alert_score`, `verify_alert` |
| Run an Orca agent on a PQC alert | `list_applicable_agents` first, then `run_agent` |

> **Every one of these is an offer.** This skill analyzes; it does not change the tenant on its own. Ask before calling anything that writes — marking a crown jewel, creating a business unit, changing an alert, running an agent — and say what it will do. Someone who asked "where do we stand on PQC" did not ask you to edit their inventory.

### The PQC dashboard

Link to it in the overview and again under next steps — it is the visual version of this analysis, and one of the four sources it draws on. The dashboard carries widgets this analysis does not reproduce, a migration timeline and a fixes view among them, so point the user at it rather than rebuilding them in chat.

Where a dashboard widget corresponds to a number in the overview, give the Discovery query behind it so the user can pin the same widget into a dashboard of their own.

## Links

**Prefer the link a response already carries.** `get_enabled_compliance_frameworks` returns `ui_url` per framework (`https://app.orcasecurity.io/compliance/<framework_id>`), control tests return `ui_url`, alerts return `ui_url` (`.../alerts/<alert_id>`), and `discovery_search` returns `app_url` for a whole result set.

> **Copy each `ui_url` verbatim from the record it belongs to.** Never hand-assemble a control link from the pattern, never edit the control id inside one, and never reuse the link from the line above. A control test's `ui_url` already encodes its own section and side-panel id; retyping it produces links that open the wrong control, or that are malformed and open nothing. Both failures look fine in the text and are only caught by clicking, which is exactly when a reader stops trusting the numbers beside them.

**`run_svl_query` returns no link field**, so build the Discovery URL from the very query that produced the number: gzip the JSON `{"query": <the SVL query>, "queryTitle": "<label>"}`, base64url-encode it, and append it to `https://app.orcasecurity.io/discovery-c?data=`. This is the same encoding Orca uses in `app_url`, so the link lands on exactly the rows that were counted. These are the queries the user can also pin as dashboard widgets.

**Where no link exists, write the console path** — `Orca Console → Inventory → filter PqcImpact = Vulnerable`. Never guess a URL from a pattern seen elsewhere: a deep link that 404s destroys confidence in every number beside it.

## Edge Cases

**No PQC framework enabled.** Not a reason to return nothing — the overview and the critical items still come from the CBOM and the alerts, and that evidence is exactly the case for enabling one. Open with a line naming the situation so a missing score is not read as a perfect one, and put "enable a framework" first under next steps, naming the ones Step 1 found.

**No PQC framework available either.** Say it is not available to this tenant rather than telling the user to enable something they cannot find, and drop the line.

**No `PqcImpact` data at all.** The tenant likely has no crypto scanning yet. Say so and point at coverage rather than printing zeros — "no exposure" and "no visibility" are opposite conclusions and the distinction is the whole analysis.

**CBOM empty but `PqcImpact` populated, or the reverse.** Report what exists and name what is missing. The two come from different collection paths, so one can be ahead of the other.

**No PQC alerts but the CBOM shows vulnerable crypto.** Normal and worth a line: alerts fire on specific risky patterns, while the CBOM inventories everything. Report both without implying they contradict.

## MCP Tools Used

| Tool | Purpose |
|---|---|
| `get_business_units_data` | Scope the analysis (Step 0) |
| `get_enabled_compliance_frameworks` | Which PQC frameworks are on, and their scores |
| `get_recommended_compliance_frameworks_to_enable` | Which PQC frameworks are available but off |
| `get_compliance_framework_control_tests` | Failing controls, as evidence for the critical items |
| `get_compliance_trend_over_time` | 30-day framework trend |
| `run_svl_query` | Every number: CBOM, exposure classification, alerts, coverage |
| `discovery_search` | Only the user's own free-text follow-ups — never an analysis number |
| `mark_asset_as_crown_jewel`, `create_business_unit`, `update_alert_status`, `snooze_alert`, `add_alert_comment`, `change_alert_score`, `verify_alert`, `list_applicable_agents`, `run_agent` | Offered under next steps; only on request |

## Out of Scope

- **Generating the CycloneDX CBOM file** — link to the export; the skill does not build it.
- **Trends other than the framework score** — alert and CBOM history is not reliable enough to chart.
- **Inventing a readiness score** — report the framework scores that exist rather than a number of your own, which cannot be verified or tracked.
- **Acting without being asked** — every write is an offer.

## Related Skills

`/orca-compliance-gap` for framework-wide gap analysis and remediation code, `/orca-asset-profile` for one asset's crypto detail, `/orca-alert-triage` for an individual PQC alert.

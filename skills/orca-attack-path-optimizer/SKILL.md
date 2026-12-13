---
name: orca-attack-path-optimizer
description: Finds the smallest set of fixes that breaks the most attack paths to crown jewels — ranks the alerts that act as chokepoints across many paths and shows which paths each fix closes and which stay open. Use when user asks which fixes break the most attack paths, where to start on attack paths, chokepoints, or a minimal fix set (e.g., "optimize attack paths", "which fixes break the most attack paths", "attack path chokepoints", "where do I start with attack paths").
trigger: When user asks to prioritize or reduce attack paths across the environment, find chokepoints, the fewest fixes that close the most attack paths, or where to start on attack paths (e.g., "attack path optimizer", "what should I fix to break the most attack paths?", "top chokepoints to crown jewels", "minimal fix set for attack paths", "reduce our attack paths")
---

# Orca Attack Path Optimizer Skill

Answers the question: **"What is the smallest set of fixes that breaks the most attack paths to our crown jewels?"**

Attack paths often share the same weak links: one exposed VM, one leaked key or one overprivileged role shows up in many chains. This skill collects the open attack paths, finds the alerts that appear in the most of them, and builds a short ranked fix list where each fix breaks as many remaining paths as possible.

It is the environment-wide counterpart of `/orca-impact-analysis`: impact analysis starts from one alert and shows what closes; the optimizer starts from all attack paths and picks the alerts worth fixing first.

This skill is **read-only**. It never changes alerts, assets or crown jewel status in Orca.

## Usage

```
/orca-attack-path-optimizer
/orca-attack-path-optimizer account 123456789012
/orca-attack-path-optimizer internet-facing
/orca-attack-path-optimizer --fixes 3
```

Or natural language:
- "which fixes break the most attack paths?"
- "where should I start with our attack paths?"
- "what are the chokepoints to our crown jewels?"
- "give me the minimal fix set for critical attack paths"
- "optimize attack paths in account 123456789012"

## Processing Logic

### Step 1: Determine Scope

Parse user input:
- **All accounts**: no argument → full environment
- **Specific account**: "account 123456789012" → filter
- **Entry type**: "internet-facing" → only paths whose entry point is reachable from the internet
- **Fix budget**: "--fixes N" → stop after N fixes (default: stop when every path in scope is broken, or at 10 fixes)

### Step 2: Collect Attack Paths (run in parallel)

Run three `discovery_search` queries and merge the results by attack path ID:

```
discovery_search:
  search_phrase: "critical attack paths to crown jewels"
  limit: 50
```
```
discovery_search:
  search_phrase: "attack paths starting from internet facing assets"
  limit: 50
```
```
discovery_search:
  search_phrase: "high risk attack paths to sensitive data"
  limit: 50
```

Keep only paths with `Status` = `open`. Keep at most **50 paths**, sorted by `RiskScore` (highest first). Report `total_items` from each query, so the user sees how many open paths exist beyond the sample, and show the `app_url` for the full list.

Each result is an `AttackPath` record. Read these fields:
- `RiskScore`, `RiskValue` — path score and severity
- `IsInternetFacing` — whether the entry point is reachable from the internet
- `Title` — one-line description (entry → target)
- `CrownJewelReason` — why the target matters
- `Priorities` — **the fixes that break this path** (see Step 3)

Records are large (about 6 KB each). If a client saves the response to a file, read the fields above from the file instead of loading it whole.

### Step 3: Read the Fixes from `Priorities`

Orca already computes, for every attack path, which fixes break it. `Priorities` maps alert IDs to:

```
"orca-1208300": {
  "occurrences": 46,          ← attack paths this fix breaks, environment-wide
  "priority": 99,             ← Orca's priority for the fix (0–100)
  "max_impact_score": 99,
  "avg_impact_score": 37,
  "reason": "this alert solves 46 attack paths with ..."
}
```

Two kinds of fix appear:
- **Single alert** — reason starts with "this alert solves": fixing that one alert breaks the path (e.g., a leaked key used for the pivot).
- **Group** — reason starts with "a group of N alerts solves": the path breaks only when all alerts of the group are fixed (e.g., every initial-access finding on the entry VM). Treat a group as **one fix**. Alerts belong to the same group when they share the same `reason`, `occurrences` and `priority`.

**Same secret on several assets.** A leaked key often shows up as a separate alert on every host that stores it. Before the pick, run `get_alert` on the single-alert fixes, and merge alerts whose `RiskFindings` point to the same identity (for example the same `UserArn` of an AWS key) into one fix: "rotate the key of IAM user X". One rotation breaks all their paths.

Alerts that describe the target's data (e.g., PII found) are not in `Priorities`: they explain the impact, they don't break the path.

Do **not** call `get_attack_path` for every path to rebuild this — `Priorities` already holds it.

### Step 4: Build the Path × Fix Map

From the sampled paths, build a map from each fix (single alert or group) to the set of sampled paths it breaks. Keep `occurrences` from `Priorities` as the fix's environment-wide reach.

### Step 5: Pick the Fix Set (greedy)

Repeat until every sampled path is broken or the fix budget is reached:
1. For every fix, compute its **weight**: the sum of `RiskScore` of the still-open paths it breaks.
2. Boost the weight ×1.5 for paths where `IsInternetFacing` is true.
3. Pick the fix with the highest weight. Ties: higher `priority`, then the single alert over a group, then fewer alerts.
4. Mark the paths it breaks as broken and remove them.

Record for each pick: the alert(s), fix type (single or group of N), sampled paths broken, cumulative coverage (broken so far / sampled), and environment-wide `occurrences`.

### Step 6: Enrich the Top Picks

For the top 5 picks, run in parallel:

```
get_alert:
  alert_id: <alert ID, or the first alert of a group>
```

Gives the alert title, affected asset and recommendation, so each fix reads as an action ("patch sshd 7.2p2 on dev-rnd", "rotate the AWS key found on dev-rnd") rather than an ID.

```
get_alert_attack_path_data:
  alert_id: <alert ID>
```

Returns `total_items`: the number of attack paths through the alert across the environment. Use it to confirm `occurrences`.

For the "fix <n>" drill-down, show one broken path in full:

```
get_attack_path:
  attack_path_id: <path ID>
```

Returns the path story and the alerts at each position (`entry`, `connecting`, `target`), which explains why the fix breaks it.

## Proactive Remediation Behavior

**Never leave the user with just a list. After every output layer, suggest the next action.**

After the dashboard and after every drill-down:
1. **Suggest the next step** — "Fix #1 breaks 14 of 38 paths. Want an impact analysis before you change it?" → `/orca-impact-analysis <alert-id>`
2. **Offer remediation format selection** — "I can generate the fix for #1. What format do you prefer?"
3. **Supported formats**: Terraform, CloudFormation, Ansible, CLI commands (aws/az/gcloud), step-by-step instructions, Pulumi, ARM/Bicep
4. **Offer the origin** — `/orca-config-origin <alert-id>` to find who introduced the issue and in which IaC file

When the user selects a format:
- Generate the remediation code for that fix
- Write it to a file: `break-paths-<asset-name>.<ext>` (e.g., `.tf`, `.yml`, `.sh`)
- Include verification commands
- Suggest the next fix in the set

Generating a file never changes the environment. The user decides whether and when to apply it.

## Output Format

### Layer 1: Dashboard

```
═══════════════════════════════════════════════════════════════════
ATTACK PATH OPTIMIZER — Minimal Fix Set
<date> | <account scope> | <N> paths analyzed (of <total> open)
═══════════════════════════════════════════════════════════════════

RESULT: <N> fixes break <X> of <Y> attack paths (<Z>%).

┌─────────────────────────────────────────────────────────────────┐
│  PATHS ANALYZED     <N>  (<n> critical, <n> high)               │
│  FROM INTERNET      <N>                                         │
│  CROWN JEWELS HIT   <N> reachable today                         │
│  FIX SET            <N> fixes                                   │
│  PATHS BROKEN       <X> (<Z>%)                                  │
│  STILL OPEN         <N> after the fix set                       │
└─────────────────────────────────────────────────────────────────┘

FIX SET (in order — each fix counts only paths not already broken):
  #  Fix                                   Asset          Breaks  Total
  1  <action, e.g. close port 22 to 0.0.0.0/0>  <asset>   <n>     <n>/<Y>
     <alert-id> | <fix type> | protects <crown jewel(s)>
  2  <action>                              <asset>        <n>     <n>/<Y>
     <alert-id> | <fix type> | protects <crown jewel(s)>
  3  <action>                              <asset>        <n>     <n>/<Y>
     ...

RECOMMENDED ACTION:
  Start with #1 — it breaks <n> paths, <n> of them from the internet.
  Check what else changes: /orca-impact-analysis <alert-id>
  Or I can generate the fix now. What format? terraform |
  cloudformation | ansible | cli | instructions | pulumi | arm/bicep

═══════════════════════════════════════════════════════════════════
Or drill down: fix <n> | chokepoints | still open | crown jewels |
by account | all paths | full
═══════════════════════════════════════════════════════════════════
```

### Layer 2: Drill-Down Sections

#### "fix <n>" — One Fix in Detail

```
───────────────────────────────────────────────────────────────────
FIX #<n> — <action>
───────────────────────────────────────────────────────────────────

Alert:    <alert-id> — <title> (score <X.X>)
Asset:    <asset> (<type>) in <account>
Type:     <exposure | patch | secret | permission | configuration>

Breaks <n> sampled paths (<N> across the environment):
  [1] <score> <entry> → <pivot> → <crown jewel>
  [2] <score> <entry> → <pivot> → <crown jewel>
  ...

Why it is a chokepoint:
  <1–2 lines: which step it removes and why the paths can't go around it>

Next: /orca-impact-analysis <alert-id> | /orca-config-origin <alert-id>
      or generate the fix (terraform | cli | instructions | ...)
───────────────────────────────────────────────────────────────────
```

#### "chokepoints" — Most Shared Alerts

Rank all alerts by the number of paths they appear in (before the greedy pick), with single fixes and groups marked. Useful when the user wants to see the raw overlap, not only the chosen set.

#### "still open" — Paths the Fix Set Does Not Break

```
───────────────────────────────────────────────────────────────────
STILL OPEN AFTER THE FIX SET
───────────────────────────────────────────────────────────────────

  [1] <score> <entry> → ... → <crown jewel>
      Why: <unique to this path / budget reached>
      Cheapest break: <alert-id> — <action>

TOTAL STILL OPEN: <N>
───────────────────────────────────────────────────────────────────
```

#### "crown jewels" — Exposure per Crown Jewel

For each crown jewel reached: paths today, paths after the fix set, and the fixes that protect it.

#### "by account" — Paths and Fixes per Account

Table of paths analyzed, paths broken and fixes needed per cloud account.

#### "all paths" — Every Path Analyzed

Each path with score, entry, target and the fix (if any) that breaks it.

#### "full" — Everything Expanded

Show all sections in order.

## Edge Cases

### No Attack Paths
```
✅ No open attack paths found in this scope.

Consider:
  • Verify crown jewels are marked — paths are calculated toward them
  • Run /orca-exposure-map to review the external attack surface
```

### More Than 50 Paths
```
⚠ <total> open attack paths — analyzed the top 50 by score.

The fix set is built from those 50. Fix counts verified with
get_alert_attack_path_data show the full reach across the environment.
Narrow the scope (account, internet-facing) for a complete analysis.
```

### Every Path Is Unique (No Shared Alerts)
```
The <N> paths share no required alerts — each needs its own fix.

Showing the cheapest break per path instead, ordered by path score.
```

### Path With Empty `Priorities`
If a path has no `Priorities`, Orca found no fix that breaks it on its own. List it under "still open" with its story from `get_attack_path`. Do not invent a fix.

## MCP Tools Used

### Primary Tools

| Tool | Purpose | Parameter |
|------|---------|-----------|
| `discovery_search` | Collect open attack paths, with `Priorities` per path | `search_phrase`, `limit` |
| `get_alert` | Turn a fix into a readable action | `alert_id` |
| `get_alert_attack_path_data` | Paths through a fix, environment-wide (`total_items`) | `alert_id` |
| `get_attack_path` | Full story of one path, for drill-down | `attack_path_id` |

### Secondary Tools

| Tool | Purpose | When |
|------|---------|------|
| `get_asset_by_id` | Asset details for a fix | "fix <n>" drill-down |
| `get_asset_crown_jewel_info` | Why a target is a crown jewel | "crown jewels" drill-down |
| `get_asset_related_attack_paths_summary` | Paths per asset | When a group fix covers one asset |

### Parameter Notes

- `discovery_search` returns at most 50 results per query; `total_items` gives the full count
- `get_attack_path` responses are large — call it only for drill-downs, never for every path
- `get_alert_attack_path_data` returns the count in `total_items` (the path list itself may be empty)
- A group's alert list in `Priorities` can be capped (groups show up to 20 alerts); say so when a group is shown

## Implementation Notes

1. **Greedy is enough.** The minimum set cover is NP-hard; the greedy pick is within a small factor of optimal and easy to explain. Always say the set is near-minimal, not proven minimal.
2. **Use Orca's own fix data.** `Priorities` already says which fixes break each path and how many paths each breaks. The skill adds the greedy pick across paths, so counts don't double up.
3. **Cumulative counts, not raw counts.** Fix #2 counts only paths still open after fix #1. Show both "breaks" and the running total so the numbers add up.
4. **Prefer early breaks.** Between fixes of equal weight, the one closest to the entry point also blocks paths Orca has not modeled yet.
5. **Groups are one fix.** A group in `Priorities` breaks the path only when all its alerts are fixed — usually all the initial-access findings on the entry asset. Present it as one action, such as "patch and harden dev-rnd".
6. **Read-only.** Never call tools that change alerts, assets or crown jewels. Remediation is generated as files for the user to review.
7. **Link to other skills** — `/orca-impact-analysis <alert-id>` before changing a fix, `/orca-config-origin <alert-id>` to find who introduced it, `/orca-exposure-map` for the entry points, `/orca-asset-profile` for full asset context.

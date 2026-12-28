---
name: orca-pqc-posture
description: Post-quantum cryptography readiness analysis — the current status of the organization's cryptography, what to fix, and what to do next. Covers cloud cryptographic assets, workload cryptographic artifacts and cryptography libraries, alongside the PQC frameworks, PQC alerts and the PQC dashboard. Use whenever the user asks about post-quantum readiness, quantum risk, PQC, "harvest now decrypt later", weak or legacy crypto exposure, CBOM, crypto agility, NIST FIPS 203/204/205, CNSA 2.0, or asks "what's our post-quantum exposure" / "are we quantum-safe" / "how much RSA do we still have" — even if they never say the words "post-quantum".
trigger: When user asks about post-quantum cryptography exposure, quantum readiness, PQC posture or analysis, quantum-vulnerable assets, "are we quantum safe", "what's our PQC exposure", "post-quantum readiness", "harvest now decrypt later", "which assets use RSA/ECC", weak or legacy crypto, SSH key strength, cryptography libraries such as OpenSSL, "crypto bill of materials", "CBOM", crypto agility, the PQC dashboard, NIST FIPS 203/204/205, ML-KEM, ML-DSA, SLH-DSA, CNSA 2.0, or the PQC compliance framework score
---

# Orca PQC Readiness Skill

The question this answers is **"what is the current status of our post quantum cryptography, and what should we fix first?"**

Deliver an analysis in four parts:

1. **Status** — where the organization stands.
2. **What to fix first** — the most critical items, ranked.
3. **Detailed analysis** — the evidence for each prioritized item mentioned in part 2.
4. **Next steps** — remediation, a transition plan, and the actions available.

> **The analysis is the product; use these sources to provide it:**
- **CBOM — cloud cryptographic assets.** Algorithms, key lengths and the `PqcImpact` split on cloud resources.
- **CBOM — workload cryptographic artifacts.** SSH keys, key pairs, authorized keys, sensitive key files and web server certificates across eight models.
- **CBOM — cryptography installed packages.** The crypto libraries running on workloads, and their versions.
- **PQC alerts.** Open alerts carrying the `PQC` label, by severity.
- **PQC-related compliance frameworks.** Score, 30-day trend and failing controls for each enabled one; the available-but-not-enabled ones by name.
- **Kubernetes versions.** Which managed clusters can negotiate hybrid post-quantum key exchange.
- **Coverage — what Orca can actually see.** Check this before trusting any number. If workload scanning is not deployed, the CBOM returns zero SSH keys: that looks clean but means blind.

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

Ask whether the analysis should be scoped to a specific account or business unit **before** running anything, unless the user's own request already named a scope ("for the Payments BU", "in our AWS prod account") — in that case use it and skip the question.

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

Carry the chosen scope through **every** query and every link that follows, in the forms below. State the scope in the header so nobody reads a business-unit answer as an organization-wide one.

**In an SVL query**, AND one of these clauses into the query's own `with`. Both are relationship clauses, so the inner condition goes under `with`, not `values` (a condition under `values` is silently ignored and the query returns the unscoped count):
```
// Cloud accounts, by the provider's own account id (CloudAccount.CloudProviderId)
{"type":"object","keys":["CloudAccount"],"models":["CloudAccount"],"operator":"has",
 "with":{"type":"str","key":"CloudProviderId","operator":"in","values":["<account id>", ...]}}

// Business units, by name (case-sensitive: names can differ only by case)
{"type":"object_set","keys":["BusinessUnits"],"models":["BusinessUnit"],"operator":"has",
 "with":{"type":"str","key":"Name","operator":"in","values":["<business unit name>"]}}
```
They work on every model this skill queries: `Inventory`, the workload models, `InstalledPackage`, `Alert` and the cluster models. For the two coverage queries in Step 2, add the same clause to `Vm`; on `CloudAccount` itself, filter `CloudProviderId` directly for an account scope. If a coverage query rejects the scope or returns the unscoped count, label that coverage line organization-wide.

A worked example, the RSA keys under 2048 bits in one business unit:
```
run_svl_query:
  query: {"type":"object_set","models":["SshKey"],
          "with":{"type":"operation","operator":"and","values":[
            {"key":"KeyType","type":"str","operator":"in","values":["RSA"]},
            {"key":"KeyLength","type":"int","operator":"lt","values":[2048]},
            {"type":"object_set","keys":["BusinessUnits"],"models":["BusinessUnit"],"operator":"has",
             "with":{"type":"str","key":"Name","operator":"in","values":["Payments"]}}]}}
  group_by: ["KeyFileName"]
  order_by: ["-COUNT"]
  limit: 200
```

**In the compliance tools**, `filters.accounts` takes the provider's account ids (the same `CloudProviderId` values), not Orca's account UUIDs, which return nothing. These tools have no business-unit filter: a `business_units` key is ignored and returns organization-wide results. For a business unit whose `filter_data` holds `cloud_vendor_id`, pass those ids as `accounts`. For any other business unit (one defined by provider, tags or a combination), report the framework scores as organization-wide and say so on the compliance line.

**In a link**, give the CBOM tab's default filter a value instead of leaving it empty (see Links):
- Accounts: `{"key":"$account","id":"def0","value":{"selection":{"<provider>":["<account id>"]}}}`, with the provider as Orca names it (`aws`, `gcp`, `azure`…).
- Business unit: `{"key":"BusinessUnits.Name","id":"def13","value":{"condition":"in","values":["<business unit name>"]}}`.

Before reporting a scoped run, compare one scoped count with the same query unscoped. If they are equal on a scope that should be smaller, the scope clause did not apply.

## Core Facts

Stable properties of the Orca data model — rely on them rather than rediscovering them.

- **`PqcImpact`** classifies a cloud asset's quantum exposure. Values are exactly **`Vulnerable`**, **`Weakened`**, **`Resistant`**. Those are the API strings — query with them exactly. On screen, label them *quantum-vulnerable*, *quantum-weakened*, *quantum-resistant*: a bare "Weakened" under a quantum heading reads as a general weakness rating rather than a statement about quantum exposure.
- **PQC alerts** carry the label **`PQC`**.
- **The CBOM has three tabs, and they are three different models.** `Orca Console → Explore → CBOM` presents **Cloud Cryptographic Assets**, **Workload Cryptographic Artifacts** and **Cryptography Installed Packages**. There is no CBOM MCP tool; query each model directly and link to the page.
- **The PQC dashboard** is a ready-made view of this data at `/dashboard/pqc`. Link to it rather than rebuilding it in text.
- **PQC frameworks are plural.** Five are available today — the Orca PQC framework, NIST FIPS 203, 204 and 205, and CNSA 2.0 — and more are planned. Resolve them all (Step 1); never assume there is one. The EU Cyber Resilience Act is related but broad, and stays out of the PQC totals (Step 1).

| CBOM tab | Page | Model | Crypto fields |
|---|---|---|---|
| Cloud Cryptographic Assets | `/cbom/cloud-cryptographic-assets` | `Inventory`, restricted to the tab's base filter (below) | `Algorithm`, `KeyLength`, `AlgorithmKeyLength`, `PqcImpact` |
| Workload Cryptographic Artifacts | `/cbom/workload-cryptographic-artifacts` | eight models, below | `KeyType`, `KeyLength`, `IsEncrypted`, `IsPrivate`, `KeyFileName`, `Sha256Fingerprint` |
| Cryptography Installed Packages | `/cbom/cryptography-installed-packages` | `InstalledPackage` | `SourcePackage`, `Name`, `Version`, `PURL`, `ReachabilityStatus` |

Pages are under `<ORCA_HOST>`, the console address for the tenant's region. Take the scheme and host from any `ui_url` or `app_url` a tool returned in this run (for example `https://app.orcasecurity.io` or `https://eu.app.orcasecurity.io`) and use it for every link you build. Only if no response carried one, use `https://app.orcasecurity.io`. Never print `<ORCA_HOST>` itself.

The cloud tab is not all of `Inventory`. Its rows are the inventory in the `Encryption and Secrets` category, minus the secret types. Every query that reports a cloud-cryptographic-assets figure starts from this clause, so that the number matches the tab the reader is sent to:
```
{"type":"operation","operator":"and","values":[
  {"type":"str","key":"NewCategory","operator":"eq","values":["Encryption and Secrets"]},
  {"type":"str","key":"Type","operator":"not_in","values":[
    "AwsSecretsManagerSecret","AzureKeyVaultSecret","GcpSecretManagerSecret",
    "AwsSystemsManagerParameter","K8sSecret","AwsApiGatewayApiKey","GcpApiKey",
    "OciIamCustomerSecretKey","OciIamAuthToken","GcpSecretManagerSecretVersion",
    "VercelAccessToken","VercelEnvironmentVariable","SupabaseFunctionSecret",
    "Base44ApiKey","Base44Secret"]}]}
```
The workload tab and the packages tab need no extra clause: their populations are exactly the queries in 3b and 3c.

The workload tab spans **eight** models, not one: `SshKey`, `AssetSshKeyPair`, `SshAuthorizedKey`, `SshAuthorizedKeyFile`, `SSHConfigurationFile`, `SensitiveKeyFile`, `AwsKeyPair` and `WebServerSslCertificate`. Querying `SshKey` alone returns a minority of the tab and under-reports the population the console shows.

> **Query all three populations, every time.** Cloud cryptographic assets are typically the *smallest* of the three, and the other two are where classically broken cryptography tends to live — short RSA SSH keys, unpatched OpenSSL. An analysis built on `Inventory` alone can report no classically weak crypto over an estate that holds a great deal of it.

> **`PqcImpact` and the crypto inventory are different populations. Never substitute one for the other.** Most inventory carries no `PqcImpact` at all. The crypto-bearing set is a different fraction again, and the two overlap without matching: some assets have a `PqcImpact` and no `Algorithm`, and the reverse happens too. Count each with its own query and say which is which. Filtering the CBOM down to assets that happen to carry a `PqcImpact` silently drops crypto the user owns. `SshKey` and `InstalledPackage` carry **no** `PqcImpact` field at all — filtering on it there is a 400.

## Tool Discipline

**`run_svl_query` for every number.** It takes a structured SVL query plus `limit` (1-200), `offset`, `order_by` and `group_by`. It is exact and countable, which is what an analysis number has to be.

> **`limit` caps the rows returned, and with `group_by` a bucket is a row.** Use `limit: 1` only for an ungrouped total. With `group_by`, set `limit` well above the number of buckets expected, up to the maximum of 200, then compare the rows returned with `total_items` and page with `offset` if they differ. The limits in the queries below are starting points, not guarantees. A limit below the bucket count returns a partial breakdown whose missing buckets read as zero, indistinguishable from a real zero.

> **To filter on "this field is set", use `{"key": <field>, "type": "str", "operator": "exists"}`** with no `values` key. `not_null` is not a valid operator and `type` may not be omitted; both are rejected with a 400.

> **`order_by: ["-COUNT"]` sorts a grouped result by bucket size.** Without it, buckets come back sorted by key, so a `limit` keeps the alphabetically first rather than the largest. Use it on every `group_by` where the big buckets are the point — which is most of them here.

**`discovery_search` only for the user's own free-text questions** ("which load balancers still use RSA key exchange?"). It is natural-language and capped at 50 results, so it samples rather than counts. Never source an analysis number from it.

> **`discovery_search` interprets a phrase into a filter of its own choosing, so never carry one into an analysis.** Asked for cryptography packages it may match on the package *name* alone, which leaves out OpenSSL, krb5, nss and gnutls. Use the explicit queries below for every count, and treat its `app_url` as a drill-down link for the user's own question.

## Step 1: Resolve every PQC framework

There is more than one, and they are all released. Resolve against `get_enabled_compliance_frameworks` **and** `get_recommended_compliance_frameworks_to_enable`, matching on both the known IDs below and name signals.

| Framework ID | Name | What it covers |
|---|---|---|
| `orca_pqc_framework_1.0.0` | Orca for Post Quantum Cryptography | Orca's own PQC controls, 5 sections |
| `nist_fips_203` | NIST FIPS 203 | ML-KEM — key encapsulation |
| `nist_fips_204` | NIST FIPS 204 | ML-DSA — digital signatures |
| `nist_fips_205` | NIST FIPS 205 | SLH-DSA — hash-based signatures |
| `cnsa_2.0` | US Commercial National Security Algorithm Suite 2.0 | NSA requirements for national security systems |
| `cyber_resilience_act` | EU Cyber Resilience Act | EU product security obligations. **Not a PQC framework:** see below |

Also match any framework whose name contains `post quantum`, `post-quantum`, `pqc`, `ml-kem`, `ml-dsa`, `slh-dsa`, `fips 203`, `fips 204`, `fips 205` or `cnsa`, so a framework that ships after this was written is still found.

> **Do not match on the bare word `quantum`, and do not match on `cyber resilience` alone.** "Cyber Resilience" appears in unrelated frameworks — India's SEBI CSCRF, for one — and sweeping them in puts a user's securities-regulator obligations into a crypto migration report. Match the EU CRA by its ID.

**Report every enabled one, and name every available one that is not enabled.** Do not pick a "primary" or collapse several scores into one.

> **Leave the EU Cyber Resilience Act out of the PQC totals.** It covers product security as a whole, and almost none of its controls are about cryptography, so its score and its hundreds of failing controls would drown the PQC results. If it is enabled, give it one line under Compliance, marked as broader than PQC, and do not fetch its failing controls or rank anything from it.

> **`get_enabled_compliance_frameworks` is the authority on what is enabled.** Build the "available to enable" list only from candidates whose `id` is absent from the enabled results, whatever the recommendation response's own `active` flag says. If nothing survives, say nothing — never explain in the report which tool returned what.

Useful fields: `display_name`, `id`, `is_ready`, `ui_url`. `ui_url` is null on an inactive framework, so link it to the framework settings page searched to its name, `/modules/compliance-frameworks-settings?search=<URL-encoded name>`, rather than a dead link.

## Step 2: Check coverage before reporting numbers

A PQC number is only as good as what Orca can see. Establish what is connected, and say plainly what is not.

```
run_svl_query:
  query: {"type":"object_set","models":["CloudAccount"]}
  group_by: ["CloudProvider"]
  limit: 50
```

Two coverage gaps change what the analysis means, and both are invisible unless you look:

- **Workload scanning.** SSH keys, key files and installed packages come from agentless workload scanning (side scanning), which reads each machine's disk. A VM that got only a light scan, whose last full scan failed, or that was never scanned contributes no keys and no packages. Check it per VM:
  ```
  run_svl_query:
    query: {"type":"object_set","models":["Vm"]}
    group_by: ["OrcaLastScanStatus.ScanType","OrcaLastScanStatus.ScanResult"]
    limit: 20
  ```
  `Full Scan` with `Pass` is covered. `Light Scan`, `Fail`, or no status at all (`null`) is not. Report the uncovered count, as in *"<N> VMs had only a light scan and <M> failed their last full scan, so their keys and packages are not in these numbers."* To list the uncovered VMs, filter on the relationship with the condition under `with` (as in Step 0's scope clauses); a condition under `values` is silently ignored. The Orca sensor is not what collects keys and packages; it adds runtime reachability for packages (3c), so do not blame missing keys or packages on a missing sensor.
- **AppSec / code repositories.** These appear under the `shiftleft` provider. PQC labels apply to code findings too, so a tenant with no `shiftleft` accounts is missing crypto in source, dependencies and CI entirely.

If either gap exists, say so in the status section, with a link to the page where it gets fixed — for example *"No [code repositories](<ORCA_HOST>/shift-left/code-repositories) onboarded, so crypto in source and dependencies is not covered."* Uncovered VMs link to the [Account Center](<ORCA_HOST>/account/cloud-accounts), where scanning is configured per account. Do not report a clean number from a half-covered estate without that line.

## Step 3: Gather the numbers

Run these in parallel. All are independent.

### 3a. Cloud cryptographic assets

`<CLOUD_TAB_BASE>` below stands for the two clauses of the cloud tab's base filter under Core Facts. Put them in the `and` alongside the query's own clause.

**The tab total.** This is the cloud line in the status section.
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"type":"operation","operator":"and","values":[<CLOUD_TAB_BASE>]}}
  group_by: ["Type"]
  order_by: ["-COUNT"]
  limit: 50
```

**Exposure classification.** This runs over the **whole** inventory, not the tab, because `PqcImpact` is set on assets outside the crypto category too. Its link goes to the Inventory page, not the CBOM.
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"key":"PqcImpact","values":["Vulnerable","Weakened","Resistant"],
                  "type":"str","operator":"in"}}
  group_by: ["PqcImpact"]
  limit: 50
```

**Algorithms and key lengths**, within the tab. The second grouping is what makes an item actionable.
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"type":"operation","operator":"and","values":[<CLOUD_TAB_BASE>,
            {"key":"Algorithm","type":"str","operator":"exists"}]}}
  group_by: ["Algorithm"]
  order_by: ["-COUNT"]
  limit: 50
```
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"type":"operation","operator":"and","values":[<CLOUD_TAB_BASE>,
            {"key":"AlgorithmKeyLength","type":"str","operator":"exists"}]}}
  group_by: ["AlgorithmKeyLength"]
  order_by: ["-COUNT"]
  limit: 50
```

**Google-managed service account keys.** GCP service account keys are often the largest cloud type, and most of them are usually `SYSTEM_MANAGED`: Google creates, rotates and holds them, and the customer cannot migrate them. Split them before counting migration work:
```
run_svl_query:
  query: {"type":"object_set","models":["Inventory"],
          "with":{"type":"operation","operator":"and","values":[<CLOUD_TAB_BASE>,
            {"key":"Type","type":"str","operator":"in","values":["GcpIamServiceAccountKey"]}]}}
  group_by: ["KeyType"]
  limit: 50
```
Rank and plan only the `USER_MANAGED` keys. Report the `SYSTEM_MANAGED` ones in one line as Google's to migrate, not the customer's, and leave them out of the RSA-2048 migration count in section 2 and the transition plan. The cloud tab total and the algorithm breakdown still include them, because the tab does.

`AlgorithmKeyLength` returns values like `RSA-2048`, `ECDSA-256`, `AES-256`, `SLH-DSA-SHA2-128S`. Group them into families and say what each means:

- **Public-key algorithms** — RSA, ECDSA, ECDH, DH, at any key length. Broken by Shor's algorithm; a longer key does not help. These are what the 2030 and 2035 deadlines are about.
- **Symmetric and hash algorithms** — AES, SHA-2. Grover's algorithm halves the effective strength, so 256-bit is the right place to be and 128-bit is not. Usually nothing to do here.
- **Post-quantum algorithms** — the ML-KEM, ML-DSA and SLH-DSA families, and hybrids such as X25519MLKEM768. This is what migration moves toward.

> **Only `PqcImpact` may use the words quantum-vulnerable, quantum-weakened and quantum-resistant.** Those are Orca's classification, and re-deriving them from the algorithm name produces a report that contradicts itself: Orca marks AES-256 **Resistant**, while a textbook reading of Grover calls it *weakened*. Print the same assets under both taxonomies and the two counts disagree in adjacent paragraphs — which looks like a broken number, not a nuance. Describe the inventory in the family terms above, give the classification counts from `PqcImpact`, and never relabel one with the other's words.

### 3b. Workload cryptographic artifacts

First the shape of the population, across all eight models:
```
run_svl_query:
  query: {"type":"object_set",
          "models":["SshKey","AssetSshKeyPair","SshAuthorizedKey","SshAuthorizedKeyFile",
                    "SSHConfigurationFile","SensitiveKeyFile","AwsKeyPair",
                    "WebServerSslCertificate"]}
  group_by: ["Type"]
  order_by: ["-COUNT"]
  limit: 20
```

Then key strength, which lives on `SshKey`:
```
run_svl_query:
  query: {"type":"object_set","models":["SshKey"],
          "with":{"key":"KeyType","type":"str","operator":"exists"}}
  group_by: ["KeyType","KeyLength"]
  order_by: ["-COUNT"]
  limit: 50
```

This is usually the largest crypto population in the tenant and the one most likely to hold something broken today. Read it for:

- **RSA below 2048 bits** — RSA-1024 is the headline. Deprecated since 2013 and considered breakable by a well-resourced attacker now, with no quantum computer involved.
- **The RSA-2048 bulk** — the 2030 migration population.
- **Ed25519 and ECDSA** — modern, still classically sound, still quantum-vulnerable.

**Unencrypted private keys.** A private key sitting at rest without a passphrase is an immediate finding whatever its algorithm, and it does not wait for a quantum computer.
```
run_svl_query:
  query: {"type":"object_set","models":["SshKey"]}
  group_by: ["IsPrivate","IsEncrypted"]
  limit: 50
```
Read the `IsPrivate: true` rows. `IsEncrypted: false` is an unprotected private key; `null` means the field was not collected, not that the key is safe — report those two separately.

**Reused key pairs.** The same `Sha256Fingerprint` on several assets means one compromise reaches all of them. Two cheap calls give the headline:
```
run_svl_query:
  query: {"type":"object_set","models":["SshKey"],
          "with":{"key":"Sha256Fingerprint","type":"str","operator":"exists"}}
  group_by: ["Sha256Fingerprint"]
  order_by: ["-COUNT"]
  limit: 10
```
The rows come back most-reused first, so the top ones are the keys worth naming. `total_items` is the number of **distinct** fingerprints — compare it with the ungrouped key total and the gap is how much reuse exists overall, a ratio near 2 meaning the average key sits on two assets.

Report both: the ratio as the headline, and the top few fingerprints with their counts as the actionable part. A fingerprint is not meaningful to a reader on its own, so name what carries it.

**Separate bundled test and sample keys before ranking.** Packages ship sample keys for their own test suites and demos: Python's test certificates, gevent, m2crypto, paramiko, gsutil, Node modules. They are often most of the RSA-1024 keys, most of the unencrypted private keys and the most-reused fingerprints, and none of them is anyone's real key. Group each finding by file path:
```
run_svl_query:
  query: {"type":"object_set","models":["SshKey"],
          "with":{"type":"operation","operator":"and","values":[
            {"key":"KeyType","type":"str","operator":"in","values":["RSA"]},
            {"key":"KeyLength","type":"int","operator":"lt","values":[2048]}]}}
  group_by: ["KeyFileName"]
  order_by: ["-COUNT"]
  limit: 200
```
Run the same grouping for the unencrypted private keys (group by `IsPrivate`, `IsEncrypted` and `KeyFileName`) and look up the path of each top reused fingerprint.

> **Page through every row of these groupings.** Bundled files repeat across machines and sort first; a real key often has a path of its own, a bucket of one at the end of the list. Stopping at 200 rows drops the keys that matter most. Compare the rows returned with `total_items` and page with `offset` until you have them all. If you cannot, say how many keys were left unclassified rather than reporting the real count as complete.

Treat a key as **bundled** when a directory in its path is `test`, `tests`, `test_data`, `testdata`, `demo`, `demos`, `example`, `examples` or `samples`, or it sits under `/usr/share/doc/`, `site-packages/`, `node_modules/` or a package cache such as `pkgs/`, or it is a placeholder such as `snakeoil`. Match whole directory names, not substrings: `/home/testuser/.ssh/authorized_keys` and `/home/alice/.ssh/test_key.pem` are real keys. A key in a home directory's `.ssh`, or any `authorized_keys` file, is always real.

Report each finding as the real count first and the bundled count after it, for example "<N> RSA-1024 keys: <n> real (authorized keys and private keys in home directories), <m> sample files bundled with packages". **Rank only the real ones** in Step 4. The bundled ones get one line under the item, since removing them from images is cheap hygiene, but they are not access risk. Name a reused fingerprint by what its file is, and drop it from the top findings when it is a bundled test file.

> **Several `SshKey` fields can be grouped but not filtered.** `IsPrivate` and `IsEncrypted` are rejected in a `with` clause with `Unknown field`, while `group_by` accepts them. Group by the field and read the rows rather than filtering on it.

### 3c. Cryptography installed packages

Orca labels these packages `cryptography`. Filter on that label and the count matches the console tab exactly.
```
run_svl_query:
  query: {"type":"object_set","models":["InstalledPackage"],
          "with":{"type":"json","key":"Labels","at_key":[[]],
                  "operator":"eq","values":["cryptography"]}}
  group_by: ["SourcePackage"]
  order_by: ["-COUNT"]
  limit: 50
```

> **`Labels` here is a `json` field with `at_key`, not a `str` or a `list`.** The `str` form is rejected with `Unknown field 'Labels'`. The `list`/`any_match` form — which is correct on `Alert` — returns a successful empty result here, so the count arrives as zero and reads as a tenant with no cryptography libraries at all. Use the `json` form above.

> **Do not substitute a hand-written list of library names.** Guessing at `openssl`, `gnutls`, `nettle` and the rest misses what Orca actually labels — `gnutls28`, `crypto-policies`, `p11-kit`, `curl` and others — and produces a number that disagrees with the console tab the reader is being sent to.

Then drill into the versions of whichever library dominates, usually OpenSSL. Keep the `cryptography` label in the query so the count matches the tab the link opens, and include every source package the library ships under (OpenSSL also appears as `openssl1.0`):

```
run_svl_query:
  query: {"type":"object_set","models":["InstalledPackage"],
          "with":{"type":"operation","operator":"and","values":[
            {"type":"json","key":"Labels","at_key":[[]],"operator":"eq","values":["cryptography"]},
            {"type":"str","key":"SourcePackage","operator":"in","values":["openssl","openssl1.0"]}]}}
  group_by: ["Version"]
  order_by: ["-COUNT"]
  limit: 200
```

> **Compare the rows returned with `total_items`.** Version strings are distribution-specific, so a large estate easily has more than 100 buckets. If `total_items` is larger than the rows returned, page with `offset` until you have them all: a missing bucket reads as zero installs on that version.

Version strings are distribution-specific (`1.0.2k-24.amzn2.0.2`, `3.3.5-3.azl3`) — read the upstream version from the front. What matters:

- **OpenSSL 1.0.x** — 1.0.1 reached end of life in December 2016, 1.0.2 in December 2019. No TLS 1.3, and no path to hybrid post-quantum key exchange. Where the distribution no longer patches it (see below), this is not a 2030 problem but unsupported software in use today.
- **OpenSSL 1.1.1** — end of life September 2023, no TLS 1.3 PQ hybrid support.
- **OpenSSL 3.0 to 3.4** — also end of life: 3.0 (the old LTS) in September 2026, 3.1 in March 2025, 3.2 in November 2025, 3.3 in April 2026, 3.4 in October 2026. Do not call these "supported" because they are 3.x.
- **OpenSSL 3.5** — the current LTS, supported until April 2030, and the first release with ML-KEM, ML-DSA and SLH-DSA built in. **This is the minimum target** for post-quantum readiness.
- **Later releases** (3.6 and the 4.x line) — non-LTS, each supported for about 13 months; 3.6 ended in November 2026.

These dates move. Check the [OpenSSL release strategy](https://openssl-library.org/policies/releasestrat/) or [endoflife.date](https://endoflife.date/openssl) when a run's date is past one of them, rather than trusting this list.

> **Upstream end of life is not the same as unpatched.** Linux distributions backport security fixes to the OpenSSL they ship for as long as the distribution release is supported: Ubuntu 22.04 and 24.04 ship OpenSSL 3.0.x and still receive security updates for it. So classify each install by **its distribution release's support**, not by the upstream dates above. Read the distribution from the `PURL` (`pkg:deb/ubuntu/…`, `pkg:deb/debian/…`, `pkg:rpm/amzn/…`, `pkg:rpm/azurelinux/…`) and the release from the version suffix (`deb9u2` is Debian 9, `amzn2` Amazon Linux 2, `el8` RHEL 8, `azl3` Azure Linux 3; for Ubuntu, the upstream version identifies the release). Then check that release's support on [endoflife.date](https://endoflife.date). The host's own `OsEndOfSupport` field on `Vm` gives the same answer for a named machine.
>
> - **Distribution release out of support** — unpatched. Rank 1: broken today.
> - **Distribution release still supported, OpenSSL below 3.5** — patched, but it cannot offer the post-quantum algorithms. Rank 4: a crypto-agility blocker.
> - **Release not identifiable** from the PURL and version — report it as support unknown, rank it 4, and say so in the detailed analysis rather than guessing rank 1.

`ReachabilityStatus` separates a library that is actually loaded from one merely present on disk. Where it is populated, say so — a reachable unpatched library outranks a dormant one.

### 3d. Kubernetes PQ key exchange

Clusters at **1.33 or later** can negotiate hybrid post-quantum key exchange; earlier versions cannot, whatever else is configured. This mirrors the PQC dashboard's clusters widget and uses its cluster list:

```
run_svl_query:
  query: {"type":"object_set",
          "models":["AliCloudAckCluster","AwsEksCluster","Cluster","GcpGkeCluster",
                    "K8sSelfManagedCluster","LinodeLkeCluster","OciOkeCluster","TencentCloudTkeCluster"],
          "with":{"type":"operation","operator":"and","values":[
            {"key":"KubernetesVersion","type":"str","operator":"exists"},
            {"key":"Type","type":"str","operator":"not_in","values":["AzureAksCluster"]}]}}
  group_by: ["Type","KubernetesVersion"]
  limit: 100
```

> **AKS is excluded, at every version.** Azure's managed API servers do not use post-quantum key exchange: an AKS 1.37 cluster refused the hybrid groups and fell back to classical X25519 in testing. The dashboard widget excludes AKS for the same reason, and the generic `Cluster` model returns AKS clusters too, which is why the clause excludes them by type. If the tenant has AKS clusters, count them separately and report them in one line as unable to do PQ key exchange until Azure ships it, not as a version upgrade the customer can make.

Report it as the split — how many clusters can do PQ key exchange and how many cannot — rather than a version list.

### 3e. PQC alerts

`Labels` is a **list** field on `Alert`: a flat `str`/`in` clause is rejected with `Unknown field 'Labels'`. It needs `type: "list"` with `any_match` wrapping a nested `str` clause. "Open" means `Status in [open, in_progress]`; without it the count includes closed alerts.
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

### 3f. Framework score, trend and failing controls

```
get_compliance_trend_over_time:
  filters:
    framework_ids: [<enabled PQC framework ids>]
    datetime_filter: 30
```

```
get_compliance_framework_control_tests:
  framework_id: <each enabled PQC framework id>
  status_filter: ["FAIL"]
  filters:
    limit: 200
```

> **The response returns 50 controls unless the limit is raised.** `filters` passes extra keys through. Always compare `len(tests)` against `total_count` and raise the limit if they differ — a truncated list looks exactly like a complete one.

**Rank only the controls about cryptography.** A control belongs in "What to fix first" when its `rule` tests an algorithm, key type or key length, a cipher suite, a TLS or SSL version, encryption in transit, a certificate, or key rotation. In the Orca PQC framework that is sections **PQC-1** (weak algorithms), **PQC-2** (TLS and transport) and **PQC-4** (key lifecycle and certificates), read from `category`. Sections **PQC-3** (encryption-at-rest governance: customer-managed keys, BYOK, HSM) and **PQC-5** (secrets and credential exposure) are mostly key governance and secrets hygiene, not cryptographic strength: give their failing counts in one line each, and rank one of their controls only when its own `rule` tests one of the properties above. NIST FIPS 203, 204 and 205 and CNSA 2.0 are about cryptography throughout.

Useful fields on a control test: `rule`, `description`, `recommendation`, `remediation_console`, `remediation_cli`, `asset_types`, `failed_assets`, `total_assets`, `access`, `impact`, `category`, `ui_url`, and the `*_alerts` severity counts.

### Two rules about zero

> **A bucket missing from a grouped result means zero, not unknown.** `group_by` returns only buckets that have rows: a tenant with no weakened assets gets two rows back, not three. Print every bucket, using `0` for the omitted ones — dropping the line makes a real zero look like a field that failed.

> **Never render a failed or errored query as `0`.** "0 open PQC alerts" and "the alert query didn't run" look identical on screen and mean opposite things. Print `—` with a one-line note instead. The whole value of this analysis is that its numbers can be trusted.

## Step 4: Rank what to fix

Rank by, in order:

1. **Classically broken already** — private keys stored unencrypted (`IsEncrypted: false`, whatever the algorithm), RSA below 2048 bits, SHA-1, TLS 1.0/1.1, cryptography libraries that no longer get security fixes (for OpenSSL, an install whose distribution release is out of support; see 3c). Count only real keys here, not the bundled test and sample keys separated in 3b. Not a quantum problem; a today problem. This is where sections 3b and 3c usually land, and it is why they are not optional.
2. **Harvest now, decrypt later** — traffic an adversary can record today and decrypt once a quantum computer exists. Transport without forward secrecy (RSA key exchange), unencrypted connections, and anything carrying data that must stay confidential past 2030.
3. **The 2030 migration** — NIST IR 8547 deprecates classical public-key cryptography in **2030** and disallows it in **2035**. CNSA 2.0 sets earlier, per-category dates for national security systems. This is the bulk RSA-2048 population.
4. **Crypto-agility blockers** — keys that cannot be rotated, platform-managed keys that cannot be re-pointed, libraries too old to ever offer PQ algorithms (OpenSSL below 3.5 on a distribution release that is still supported), and clusters on a platform that cannot do PQ key exchange (AKS). These do not expose anything by themselves; they prevent every fix above from being possible.

Within a rank, order by exposure and by breadth — how many assets one change clears.

> **`access` is not internet exposure.** A control test's `access` field distinguishes `remote` (reachable over a network) from `local`. It does not say whether an asset faces the internet. If you report exposure, take it from the asset's own `IsInternetFacing` or `Exposure` field, and otherwise say "reachable over a network" and leave it there.

## Output

**Plain text in chat by default.** The analysis's last line is always the artifact offer (see "Closing: offer the artifact" under Next steps). Build the artifact only if the user accepts.

> **Keep it short enough to be read.** Budget: status is a paragraph plus one line per bullet; what to fix is five items of about two sentences each; detailed analysis is a few lines per population; next steps is the plan, the remediation list and three or four offers. A reader who has to scroll through a wall of linked figures stops reading, and the analysis is wasted. Depth belongs behind the links, not in the text — every number is one click from the page holding the rest.

> **Never put any part of the analysis inside a code fence.** A fenced block renders `[link](url)` as literal text, so every link in it dies. Emit it as ordinary chat text with consistent formatting throughout — do not fence one section for alignment and leave the rest as markdown, which breaks that section's links and reads as two documents stapled together.

> **Every number carries a link** back to the Orca page holding the data, filtered to exactly the rows counted (see Links), rendered as a real markdown link. A bare `[link]` placeholder in the output makes every figure look sourced when none are, which is worse than no links at all.

Open with a single line of scope and date — what was analyzed, how many cloud accounts, when. The account count links to the Account Center, `/account/cloud-accounts`; a business-unit scope names the unit. No preamble beyond that, and no notes about which tools ran or what they returned.

> **Report findings, not the process of finding them.** No "I missed this in my first pass", no closing caveat about what the links do or do not point at, no account of which query produced which figure. Correct a mistake silently by stating the right answer. The reader asked where they stand, not how the work went.

### 1. Status

A short paragraph in plain language saying where the organization stands, then the numbers behind it.

Lead with the cryptography, not the framework:

- **The crypto estate** — the three CBOM populations with their counts: cloud cryptographic assets, workload cryptographic artifacts, cryptography library installs. One line each, each linked.
- **Classically broken crypto** — unencrypted private keys, RSA below 2048, unpatched cryptography libraries (see 3c), TLS 1.0/1.1. Put this high: it is the part that is breakable today.
- **Quantum exposure** — the `PqcImpact` split. This is the only place the words quantum-vulnerable, quantum-weakened and quantum-resistant appear.
- **Post-quantum adoption** — how much of the estate already runs a PQ algorithm, and the Kubernetes PQ key-exchange split.
- **Open PQC alerts**, with the severity split.
- **Compliance** — each enabled PQC framework with its score and 30-day trend, each score linked to the framework's `ui_url`, and the available-but-not-enabled ones named, each linked to the framework settings page searched to its name. **One or two lines.** It belongs here as one input among several, not as the headline.
- **Coverage gaps**, if Step 2 found any, each linked to the page that closes it.
- **The PQC dashboard** — one line linking to `/dashboard/pqc`.

> **Name the leaders, not the whole population.** A bullet gives its total and the two or three largest members, then stops. "<N> cloud cryptographic assets — RSA <a>, AES <b>, ECDSA <c>" beats a seven-item inventory the reader has to parse, and the linked page already holds the full breakdown.

The paragraph is the part a leader reads. Say what the numbers mean together — that visibility is good but migration has barely started, or that exposure is concentrated in one area — rather than restating them.

> **Say what a percentage is a percentage of.** A figure like "X of Y assessed" counts assets Orca has classified, not the whole estate. Dividing by total inventory folds in everything never assessed, which understates exposure and flatters the reader.

### 2. What to fix first

The most critical items, ranked by Step 4. Five or so, each one a real piece of work rather than a control test. Each carries:

- **What it is** — concrete and countable, naming the algorithm, the count and the asset type.
- **Scope** — how many assets, and what kind.
- **Why now** — the exposure and the deadline that applies. An item in rank 1 says plainly that it does not wait for a quantum computer.
- **Where to see it** — a link to the page holding it.

An item usually groups several failing controls, alerts, keys or packages that share one fix. Grouping them is the analysis; listing them separately is not.

> **Two sentences and at most three links per item.** An item that runs to a comma-chain of ten linked controls is the control dump this section exists to avoid, pushed into a single sentence. Name the item, its scope, and the one or two findings carrying the most weight — the rest belongs in section 3 or behind the link.

Call out a **quick win** when one exists — a configuration change that closes a disproportionate number of alerts, or one library upgrade that clears hundreds of installs.

> **Write asset types the way the console shows them, not the way the API returns them.** `asset_types` holds internal identifiers — `GcpIamServiceAccount`, `AzureFunctionApp`, `AwsRedshiftCluster`, `VmImage`. Translate them: *GCP service accounts*, *Azure Function Apps*, *Redshift cluster*, *VM images*. Join several in words, not with a slash.

> **Label alert counts as alerts.** The `*_alerts` fields count alerts, not assets, and one asset can raise several. Give each number its noun — `5 Azure Web Apps · 10 medium alerts` — so the two are not read as the same unit.

Do not list every failing control here. End the section with one line stating the total — *"These group every failing control across the enabled PQC frameworks; ask for the full list if you want it"* — so the reader knows the depth exists without the analysis becoming a dump.

### 3. Detailed analysis

**One subsection per item in section 2, in the same order and under the same name.** Section 2 says what to fix and why; this is the evidence behind each of those items, for a reader who wants to check the work or hand the item to whoever will do it.

For each item, give what section 2 had no room for:

- **The breakdown** — the counts behind the headline figure, by algorithm, key length, version or asset type, from whichever population the item came out of.
- **Where it sits** — the accounts, clusters, images or repositories carrying it, and any concentration worth naming. Link each one you name to its own page: the asset's `ui_url` (`/inventory/<asset_id>`) from the record that carries it.
- **The supporting controls and alerts** — the failing controls and alert counts that belong to this item, with their links. This is where framework detail belongs.

> **Do not reorganize the evidence by data source.** The populations are how the data was gathered, not how it gets fixed. A reader who has just been told to retire a set of RSA-1024 keys wants those keys' breakdown under that heading — not a workload-artifacts section they have to re-assemble the item from.

A framework trend, a Kubernetes split or a population count that supports no item in section 2 stays in section 1 and does not reappear here.

Keep each subsection to what the reader can act on. An item whose evidence is one line gets one line, not a table of zeros.

### 4. Next steps

Three parts, in this order.

**A transition plan.** Phase the work against the ranking from Step 4, with a "done when" for each phase so progress is measurable. A count in a phase carries the same filtered link it had in section 2, so the reader can open the list the phase clears. Hygiene and what is broken today first, then the crypto-agility blockers, then the migration itself.

**Remediation and mitigation.** For each critical item: the fix, and what reduces exposure *until* the fix lands. The mitigation matters because most PQC migration is slow, and a user who cannot act this quarter still needs something to do. Take the fix from the control's `recommendation`, `remediation_console` and `remediation_cli` fields rather than writing it from scratch, and link the control by its `ui_url`.

**What to offer next.** Close with **three or four bullets**, each one thing the user can ask for next.

> **Offer only what this run earned, and never print the whole table below.** The table is the set of things this skill can do, not a menu to show the reader. Nine standing offers is a wall, and a reader who has just absorbed a posture analysis will skip it. Pick the few that follow from what was actually found — "enable a framework" only when Step 1 found some that are off, "mark crown jewels" only when nothing vulnerable is marked, "act on alerts" only when there are alerts worth acting on. If a run earns only two, offer two.

Write each as a bullet starting with a verb, naming what the user gets:

- Pull the full list of failing controls across the <N> enabled PQC frameworks
- Enable the <N> PQC frameworks you are not tracking yet: <names>

Fill the counts and names from Step 1. Drop the first when no framework is enabled, and the second when none is available to enable.

The artifact is not one of these bullets. It gets its own closing line, below.

| Capability | How |
|---|---|
| Drill into any item | `discovery_search` or `run_svl_query` for the assets behind it |
| Build a custom dashboard | Give the Discovery query behind each number so the user can pin it as a widget. Point at `Orca Console → Dashboards`, and at `/dashboard/pqc` for the ready-made view. |
| Enable a PQC framework | Name the ones Step 1 found available but not enabled, each linked to `/modules/compliance-frameworks-settings?search=<URL-encoded name>` |
| Export the CycloneDX CBOM | Link the CBOM page, `/cbom/cloud-cryptographic-assets`, and say the Export button is there |
| Mark crown jewels | `mark_asset_as_crown_jewel` |
| Create a business unit to track the migration | `create_business_unit` |
| Act on PQC alerts | `update_alert_status`, `snooze_alert`, `add_alert_comment`, `change_alert_score`, `verify_alert` |
| Run an Orca agent on a PQC alert | `list_applicable_agents` first, then `run_agent` |

> **Every one of these is an offer.** This skill analyzes; it does not change the tenant on its own. Ask before calling anything that writes — marking a crown jewel, creating a business unit, changing an alert, running an agent — and say what it will do. Someone who asked where they stand on PQC did not ask you to edit their inventory.

### Closing: offer the artifact

End every analysis with this line, after the next-step bullets, and with nothing after it:

> Want this as a shareable dashboard? I can put it in an artifact: the headline figures, what to fix first, charts for each population and the transition plan, with every number linked to its Orca page.

Offer it once. If the user accepts, build it as described below. If the client cannot create artifacts (no artifact tool, or the user is in a terminal without one), skip the line rather than offer something you cannot deliver.

### The artifact

A one-page dashboard holding the same analysis as the chat text. It adds no new findings and leaves none out. Where a dashboard artifact type is offered (the "Data" type on claude.ai), build from it. Otherwise build a single self-contained HTML page with the same layout.

**Data.** Use a snapshot of this run's figures, not live queries, so the page shows what the analysis said. Store each figure set as its own dataset, with a title, a one-line description and a `link` to the filtered Orca page it came from. **Give every row a `url` column** holding the full filtered link for that row, the same URL its number carried in the chat text, so the page can make each bar and table row clickable. Store the ranked priorities as a dataset too, and describe it as written by Claude from the analysis, not returned by a query.

**Treat every value from the run as untrusted text.** Asset names, key file paths, account names, tags and package names are set by whoever controls the asset, and a shared page runs in the reader's browser.

- HTML-escape every such value (`&`, `<`, `>`, `"`, `'`) in text and in attributes. In script, insert values with `textContent`, never `innerHTML`.
- In data embedded in a `<script>` block, write `<` as `\u003c`, so a value cannot close the block.
- An `href` holds only an `https` URL on `<ORCA_HOST>`, with run values URL-encoded. Drop the link from anything else.

**Layout, top to bottom:**

1. **Header.** Title "Post-Quantum Cryptography Posture". Under it a subline: scope · cloud accounts and providers · date. Then a two- or three-sentence takeaway paragraph with its key figures inline.
2. **Four headline tiles.** Each has a label, one large figure and a short caption. Pick the four figures that lead section 2. Mark the captions of anything breakable today (unencrypted private keys, RSA-1024, unpatched OpenSSL) in the danger color.
3. **What to fix first.** A table of the five ranked items from Step 4: the item, its count and why it ranks there. Add a one-line "Quick win" note under it when one exists.
4. **The crypto estate.** A two-column grid of cards: SSH key strength, OpenSSL by release line (installs on an out-of-support distribution release marked, per 3c), workload cryptographic artifacts and cryptography libraries. Each card has an `h3`, a one-line note saying what to read from it, and a bar chart.
5. **Quantum exposure.** The same grid: cloud assets by quantum impact, cloud cryptographic assets by algorithm, Kubernetes clusters that can or cannot do hybrid PQ key exchange, and a table of the most-reused SSH key fingerprints.
6. **Alerts and compliance.** Open PQC alerts by severity, and failing controls by framework section with the score. Add a note naming the PQC frameworks available but not enabled.
7. **Transition plan.** Three phase cards (stop the bleeding, unblock agility, migrate), each ending with a "Done when" line.
8. **Mitigations until the fixes land.** A short list.
9. **Notes.** Small print at the bottom covering scope, coverage, the fact that quantum impact and the crypto inventory count different populations, what the percentages are taken over, and the snapshot date.

**Style.** Serif title and sans-serif body, using the artifact's theme tokens for color, size and spacing rather than fixed values, so the page works in light and dark. Use cards on a plain background, horizontal bars rather than pies, and one accent color, with the danger color only for what is breakable today. Keep the page print-safe: cards and tiles must not split across pages.

**Links.** The page has the same links as the chat text, and more of them, never fewer. Every figure is a clickable link to the same filtered CBOM, Inventory, Alerts or asset page as in the chat text (see Links): the account count in the subline, every number in the takeaway, every tile, every population total, every chart bar's value, every table count and score, and every named asset, account, control and framework. The only figure without one is the snapshot date.

- **Write each as a plain `<a href="<ORCA_HOST>/…" target="_blank" rel="noopener">`** with the full absolute URL. The artifact runs in a sandboxed frame, so a relative path, `window.open` or a click handler that navigates does not work; a plain anchor does.
- **A dataset's `link` is not a link on the page.** In a dashboard type it shows only as the dataset's source, and it points at one page for the whole set. Each figure needs its own anchor, so a drawing that writes a number writes an `<a>` around it, and a chart bar or table row takes its href from the row's `url` column.
- **The number is the anchor, not only its label.** Linking a bar's name or a table row's item while leaving its count as plain text is the usual way a dashboard ends up looking unlinked. Wrap the value itself in the `<a>`, and the label too where it names something.
- **A calculated figure links to the population it was calculated from.** A total, a share or a sum (unpatched OpenSSL installs, the quantum-vulnerable percentage, open alerts across severities) has no row and so no `url`. Give the element that draws it the link explicitly: the unpatched share goes to the packages tab filtered to the exact version strings classified as unpatched in 3c (when a string is also on a supported release, follow the shared-version rule under Links), the quantum-vulnerable share to Inventory filtered to `Vulnerable`, the alert total to the open PQC alerts with no `RiskLevel` clause (in a scoped run, to Discovery, see Links).
- **Each row's `url` filters to that row alone.** An alert-severity bar links to that one severity, not to a critical-and-high list beside a critical-only count. The rule under Links about matching the filter to the number applies row by row.
- **Make links look like links.** An underline in the border color reads as no link at all. Underline anchors in a visible muted color, thicken it on hover, and use a dotted underline on numbers so figures read as clickable without turning the page blue.
- **The layout above says nothing about links.** A dashboard built from it can show every figure without one, which is the failure to avoid. Take the layout from it and the links from this list.
- **Check before publishing.** Count the anchors in the page against the figures it shows. A figure without an anchor is a bug, so fix it before handing the page over.

After publishing, give the user the link and two lines: the page is private until they share it, and the figures are a snapshot from this run.

## Links

**Send every number to the CBOM or the Inventory page, filtered to the rows it counts.** "<N> RSA-1024 keys" links to the workload tab showing those <N> keys, not to the whole tab and not to Discovery. A reader who clicks a figure should land on a list whose count is that figure, in the product view the CBOM already built. Discovery is the fallback, only for a figure no page can filter to.

All paths below are under `<ORCA_HOST>` (see Core Facts).

| Destination | Use it for | How to link |
|---|---|---|
| Cloud cryptographic assets | The cloud crypto line, and section 3a | `/cbom/cloud-cryptographic-assets` |
| Workload cryptographic artifacts | The workload line, and section 3b | `/cbom/workload-cryptographic-artifacts` |
| Cryptography installed packages | The libraries line, and section 3c | `/cbom/cryptography-installed-packages` |
| PQC alerts | The alert counts | `/alerts` with the filter below; Discovery in a scoped run |
| The PQC dashboard | The status section, and again under next steps | `/dashboard/pqc` |
| A compliance framework | Each framework score | `ui_url` from `get_enabled_compliance_frameworks` |
| A single failing control | Each item in the detailed analysis | `ui_url` from the control test |
| A specific number | Any count in the analysis | The CBOM tab or Inventory page with a `filters` parameter, below; Discovery only as the fallback |
| One asset, account, cluster or image | A named asset in the detailed analysis, a reused key's host, a cluster on an old version | The record's `ui_url`, `/inventory/<asset_id>` |
| Connected cloud accounts | The account count in the opening line, VMs not covered by workload scanning | `/account/cloud-accounts` (Account Center) |
| Code repositories | The coverage gap when no `shiftleft` accounts exist | `/shift-left/code-repositories` |
| A framework that is not enabled | Each one named under Compliance, and the "enable a framework" offer | `/modules/compliance-frameworks-settings?search=<URL-encoded name>` |

**Filtered CBOM and Inventory links.** Every one of these pages reads a `filters` query parameter: a URL-encoded JSON array of filter clauses, the same shape as the alerts link below. Append `?filters=<url-encoded array>` to the page path.

- **A clause** is `{"key": <field>, "id": <id>, "value": {"condition": <op>, "values": [...]}}`. Use the predefined id where the field has one (`$account` `def0`, `Type` `def7`, `BusinessUnits.Name` `def13`, `PqcImpact` `def14`) and any unique short string otherwise.
- **Conditions:** `in` for a list of string values, `eq` for one value or a boolean, `lt` / `lte` / `gt` / `gte` for a number such as `KeyLength`. Values are the exact strings the grouped query returned (`RSA-2048`, `Vulnerable`), never retyped or re-cased.
- **On a CBOM tab, also include that tab's default filters**, as `{"key", "id"}` with no `value`, ahead of your own. In a scoped run, the `$account` or `BusinessUnits.Name` default carries the scope's value instead (see Step 0), so the page opens on the same population the query counted. The page normally writes them into the URL itself, and leaving them out can drop them from the filter bar:
  - Cloud: `$account` `def0`, `BusinessUnits.Name` `def13`, `Type` `def7`, `PqcImpact` `def14`
  - Workload: `$account` `def0`, `BusinessUnits.Name` `def13`, `PqcImpact` `def14`
  - Packages: `$account` `def0`, `BusinessUnits.Name` `def13`, `Name` (any id)
- **The Inventory page** fills in its own defaults, so give only your clauses. In a scoped run, that includes the scope clause from Step 0.

**Pick the page whose population is the query's population.** Each page applies its own base and your clauses narrow it, so the link matches the count only when the query had the same base:

| The number came from | Link to | Clauses to add |
|---|---|---|
| 3a, the tab total or an `Algorithm` / `AlgorithmKeyLength` bucket | `/cbom/cloud-cryptographic-assets` | That bucket, e.g. `AlgorithmKeyLength` `in ["RSA-2048"]`; none for the total |
| 3a, a `PqcImpact` bucket (whole inventory) | `/inventory` | `PqcImpact` `in [<the bucket>]` |
| 3b, a workload model or key strength | `/cbom/workload-cryptographic-artifacts` | `Type` `in ["SshKey"]`, plus `KeyType` and `KeyLength` as counted |
| 3b, a reused key | `/cbom/workload-cryptographic-artifacts` | `Sha256Fingerprint` `eq <fingerprint>` |
| 3c, a library or a version | `/cbom/cryptography-installed-packages` | `SourcePackage` `in` every source package counted (`["openssl","openssl1.0"]` for OpenSSL), plus `Version` `in [...]` for a version bucket |
| 3d, the Kubernetes split | `/inventory` | `Type` `in` the cluster types counted (never `AzureAksCluster`), plus `KubernetesVersion` `in [<the versions on that side of 1.33>]` |
| 3e, PQC alerts | `/alerts`; Discovery in a scoped run | The alerts link below |

Example: the RSA-2048 bucket of the cloud tab links to `/cbom/cloud-cryptographic-assets?filters=` followed by the URL-encoded form of:
```json
[{"key":"$account","id":"def0"},{"key":"BusinessUnits.Name","id":"def13"},
 {"key":"Type","id":"def7"},{"key":"PqcImpact","id":"def14"},
 {"key":"AlgorithmKeyLength","id":"akl1","value":{"condition":"in","values":["RSA-2048"]}}]
```
And the quantum-vulnerable count links to `/inventory?filters=` followed by the encoded form of:
```json
[{"key":"PqcImpact","id":"def14","value":{"condition":"in","values":["Vulnerable"]}}]
```

> **`IsPrivate` and `IsEncrypted` cannot go in a filter**, here any more than in a `with` clause (see 3b). Link the unencrypted-private-key figure to the workload tab filtered to `Type` `in ["SshKey"]`, and say the split is in the key's detail.

**Shared OpenSSL versions.** The same version string can ship on both a supported and an unsupported distribution release, and a `SourcePackage` plus `Version` link then lists both. Group that version by `PURL` to separate them, and link the unpatched count to Discovery, built from a query that also filters on the unpatched `PURL` values. If the `PURL` does not separate them either, count those installs as support unknown (see 3c), not as unpatched.

**The PQC alerts link.** `/alerts?viewId=default&filters=<url-encoded JSON array>`. Each clause is `{"key": <field>, "id": <any unique string>, "value": {"condition": <op>, "values": [...]}}`. For open PQC alerts at every severity — which is what the alert count covers — the array is:

```json
[{"key":"Status","id":"def4","value":{"condition":"in","values":["open","in_progress"]}},
 {"key":"Labels","id":"pqc1","value":{"condition":"any_match/in","values":["PQC"]}}]
```

In a scoped run this array is not enough: it opens every open PQC alert in the organization. Link a scoped alert count to Discovery instead, built from the scoped query as described under the Discovery fallback. A grouped query covers every severity, so for a single severity (a row, a chart bar or a subset) remove the `group_by` and add that `RiskLevel` clause to the query before encoding it.

> **Match the link's filter to the number beside it.** A link that filters to critical, high and medium sits happily next to a total that includes low and informational, and opens on a smaller list than the figure promised. If the text gives one number for all open PQC alerts, the link carries no `RiskLevel` clause; if it gives a severity subset, the link filters to exactly that subset.

**Prefer the link a response already carries.** `get_enabled_compliance_frameworks` returns `ui_url` per framework (`<ORCA_HOST>/compliance/<framework_id>`), control tests return `ui_url`, alerts return `ui_url` (`.../alerts/<alert_id>`), inventory assets return `ui_url` (`.../inventory/<asset_id>`), and `discovery_search` returns `app_url` for a whole result set.

> **Copy each `ui_url` verbatim from the record it belongs to.** Never hand-assemble a control link from the pattern, never edit the control id inside one, and never reuse the link from the line above. A control test's `ui_url` already encodes its own section and side-panel id; retyping it produces links that open the wrong control, or that are malformed and open nothing. Both failures look fine in the text and are only caught by clicking, which is exactly when a reader stops trusting the numbers beside them.

**The Discovery fallback**, for a figure no page above can filter to. `run_svl_query` returns no link field, so build the Discovery URL from the very query that produced the number: gzip the JSON `{"query": <the SVL query>, "queryTitle": "<label>"}`, base64url-encode it, and append it to `<ORCA_HOST>/discovery-c?data=`. This is the same encoding Orca uses in `app_url`, so the link lands on exactly the rows that were counted. These are also the queries the user can pin as dashboard widgets.

> **Where no path is known, write the console path and stop.** Every destination above has a known path. For anything else, write the console navigation rather than guessing a URL: a deep link that 404s destroys confidence in every number beside it.

## The PQC dashboard

One of the sources this analysis draws on, and the visual version of it. Link to it in the status section and again under next steps.

Its widgets are: PQC alerts by category, PQC alerts over time, top non-PQC cloud assets by risk, cloud assets by PQC impact, clusters by PQ key-exchange capability, and reused key pairs. Sections 3a, 3d and 3e cover the same ground in text. The two it adds — alerts over time, and the ranked reused key pairs — are worth pointing the user at rather than rebuilding in chat.

## Edge Cases

**No PQC framework enabled.** Not a reason to return nothing — the status and critical items come from the CBOM and the alerts, and that evidence is exactly the case for enabling one. Open with a line naming the situation so a missing score is not read as a perfect one, and put "enable a framework" first under next steps, naming the ones Step 1 found, each linked to the framework settings page.

**No PQC framework available either.** Say it is not available to this tenant rather than telling the user to enable something they cannot find, and drop the line.

**No `PqcImpact` data at all.** The tenant likely has no crypto scanning yet. Say so and point at coverage, linking the Account Center, rather than printing zeros — "no exposure" and "no visibility" are opposite conclusions and the distinction is the whole analysis.

**One CBOM population empty and another full.** Normal, and worth a line. Cloud cryptographic assets come from configuration scanning; workload artifacts and packages come from workload scanning. An empty workload population usually means workload scanning did not cover the machines (light scans only, or failed full scans), not that the estate has no SSH keys — check Step 2 before reporting it as zero, and link the Account Center beside the line.

**No PQC alerts but the CBOM shows vulnerable crypto.** Normal and worth a line: alerts fire on specific risky patterns, while the CBOM inventories everything. Report both without implying they contradict, each with its own link: the alerts link (Discovery in a scoped run) with its zero, the CBOM tab with its count.

## MCP Tools Used

| Tool | Purpose |
|---|---|
| `get_business_units_data` | Scope the analysis (Step 0) |
| `get_enabled_compliance_frameworks` | Which PQC frameworks are on, and their scores |
| `get_recommended_compliance_frameworks_to_enable` | Which PQC frameworks are available but off |
| `get_compliance_framework_control_tests` | Failing controls, as evidence |
| `get_compliance_trend_over_time` | 30-day framework trend |
| `run_svl_query` | Every number: all three CBOM populations, exposure classification, Kubernetes, alerts, coverage |
| `discovery_search` | Only the user's own free-text follow-ups — never an analysis number |
| `mark_asset_as_crown_jewel`, `create_business_unit`, `update_alert_status`, `snooze_alert`, `add_alert_comment`, `change_alert_score`, `verify_alert`, `list_applicable_agents`, `run_agent` | Offered under next steps; only on request |

## Out of Scope

- **Generating the CycloneDX CBOM file** — link to the export; the skill does not build it.
- **Trends other than the framework score** — alert and CBOM history is not reliable enough to chart.
- **Inventing a readiness score** — report the framework scores that exist rather than a number of your own, which cannot be verified or tracked.
- **Acting without being asked** — every write is an offer.

## Related Skills

`/orca-compliance-gap` for framework-wide gap analysis and remediation code, `/orca-asset-profile` for one asset's crypto detail, `/orca-alert-triage` for an individual PQC alert.

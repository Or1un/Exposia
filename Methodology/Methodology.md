# Methodology

This document explains **how Exposia reasons**: the pipeline architecture, the algorithmic choices, then each module, with its role, inputs and outputs, logic and limitations. The code remains the reference; this document provides the keys to read and critique it.

Exposia produces an **analyst-free awareness report**: it describes an organization's exposure as seen from the Internet, prioritizes it, and suggests good practices. It is neither a penetration test nor an audit.

## Vocabulary: six information statuses

Every piece of information in the report has one of these statuses. They are ordered by their **distance from the original observation**, that is, by the transformations the information has gone through (matching, calculation, model, choice, convention). This is not a confidence scale: each status has its own strengths and its own limits.

| Status | Definition | Examples in Exposia | Origin |
|---|---|---|---|
| **Observed** | a value collected as is from a source | a discovered subdomain, a DNS resolution, a published SPF, DMARC or DKIM record, a service reported by a source, published CVSS and EPSS values | D1.1, D1.2 |
| **Inferred** | a conclusion drawn from an observed fact | a CVE associated with a version advertised in a banner | D1.1 (Shodan) |
| **Estimated** | a calculation or a presumption | the qualification and overall criticality (§3), the presumed internal/external nature, the email rating | D1.1, D1.2, D2 |
| **Modeled** | a scenario built from rules and matrices | an attack scenario (§3.2), a threat profile (D3) | D1.1, D3 |
| **Recommended** | a proposed action | a mitigation measure | D2 |
| **Simulated** | an order of magnitude computed from conventions | the expected annual loss, a measure's loss reduction (part 5) | Q1 |

**Two levels for the same value.** A published value is observed, but what it expresses may itself be an estimate made by its source. An EPSS score is observed (Exposia takes it as FIRST publishes it), whereas the exploitation probability it represents is FIRST's estimate; likewise, a CVSS score is observed, whereas the severity it describes is an assessment. Exposia never alters these values: it combines them (§3.1), and that calculation is what carries the "estimated" status.

Two consequences. First, each status has its own limits, which do not boil down to a degree of confidence: an observed value may be incomplete or outdated (Shodan reports what it has already collected, as of its date); an inferred CVE may be a false positive (backported fix); an estimated criticality depends on adjustable weights; a modeled scenario is a typical case and not an incident; a recommended measure may be very well founded, yet remains a good practice and not a proven fix; a simulation is fully reproducible while depending on fragile assumptions. Second, the report makes these statuses visible: "presumed nature", "typical" scenarios, measures presented as good practices, amounts presented as simulated orders of magnitude.

## 1. Design principles

| Principle | What it changes in practice |
|---|---|
| **Passive** | No exploitation requests and no port scanning. Sources are published certificates, public DNS, Shodan, NVD, EPSS, ExploitDB and PoC-in-GitHub. |
| **Decoupled stages** | Modules communicate through files (CSV, JSON) in `Result/<campaign>/data/`, never by calling each other. A stage can be rerun on its own. |
| **Knowledge outside the code** | Ports, services, attack paths, measures, CDN ranges and threat matrices are editable CSV files in `Parameters/`. Adapting Exposia means editing files. |
| **Determinism** | Same data, same result: stable sorting, randomness seeded by a hash (§3.1). External sources change; the computation does not. |
| **Non-destructive** | Intermediate PDFs are kept (`--clean` deletes them); the final CSV view is written to a new file. |
| **Single source of truth** | Paths (`exposia_paths`), API keys (`exposia_config`), console (`exposia_ui`) and PDF theme (`R0_report_theme`) are centralized. |
| **Report honesty** | Scenarios are labeled "typical", the internal/external classification "presumed", CVEs "inferred from advertised versions". |

### Accessible, backed by detail

Exposia deliberately combines an overview of risk with access to the underlying findings. The PDF offers a concise, decision-oriented reading of the external attack surface; the CSV export keeps the detail needed to examine each exposure, its vulnerabilities, its scenarios and its mitigation measures.

The overall rating is a prioritization aid, not a substitute for reviewing critical findings. This trade-off is intentional: making a security assessment accessible requires abstraction, without removing the ability to investigate the data.

## 2. Architecture

```
                 Parameters/  (CSV: ports, paths, measures, threat matrices, CVSS, CTI, quantification)
                      │
 COLLECTION (the only network steps)
   C0   CTI sync ──► local CTI database (Ransomware.live, rolling 3 years)
   domain ──► D1.1 discovery ──► Exposia_<domain>.csv, run_summary.json, software.csv
          └─► D1.2 email ──► email_auth.json (DNS: MX, SPF, DMARC, DKIM)
                      │
 ANALYSIS (offline, on the collected files)
   D1.3 ransomware claims (CTI database) ──► observed_threat.json
   D2   mitigation plan ──► enriched Exposia_<domain>.csv, ranked mitigation plan
   D3   threats (declared profile + CTI database, bounded adjustment) ──► threat_analysis_strict_*.csv
   Q1   quantification ──► quantification.json
                      │
 REPORTING            ▼
   R5 cover · R7 foreword · R6 summary · R1 threats · R2 assets · R3 risks
   R4 mitigation · R14 quantification · R8 back cover          (intermediate PDFs)
                      ▼
   R9 assembly ◄── R11 table of contents ──► Final_Report_*.pdf
   data/ ──► R13 → Exposia_<domain>_results.json ──► R12 → Exposia_<domain>_digest.md
         └─► R10 → Exposia_<domain>_presentation.csv   (last step: console summary)
```

**Execution order.** C0 → D1.1 → D1.2 → D1.3 → D2 → D3 → Q1 → R5, R7, R1, R2, R3, R4, R14, R6, R8 → R9 (with R11) → R13 → R12 → R10. The executive summary (R6) is generated after the parts it summarizes; R9 places it at the front of the report. C0 and D1.3 are skipped with `--skip-cti`, D1.2 with `--skip-email`, Q1 and R14 with `--skip-quantify`.

**Data thread.** D1.1 writes a working file `Exposia_<domain>.csv` in *exploded* format: one exposure, N attack narratives, N mitigation measures, i.e. one row per combination. D2 enriches it in place (idempotent: when rerun, it rebuilds the base rows before starting again). The R modules read it without ever modifying it. R13 writes the canonical JSON with the same functions as the report parts; R12 condenses that JSON for an AI assistant; R10 re-aggregates the working file into a readable view (one row per exposure × CVE) and prints the run summary, as the last step.

**Campaign folder.** The root of `Result/<campaign>/` only holds deliverables (PDF, presentation CSV, canonical JSON, digest). Everything else is in `data/`: working files, `run_summary.json`, caches, and `campaign.json`, which records the domain that owns the folder (so that `x.fr` never overwrites the campaign of `x.com`).

**Tags, the semantic pivot.** Attack narratives (`Ports_to_attack.csv`, CVSS steps) and measures (`mitigation_measures.csv`) do not know about each other: they share *tags* (`acces_non_authentifie`, `vol_donnees_sensibles`…). A tag without a measure would leave a scenario without a response; every tag in use must therefore have at least one measure in the catalog.

**Interactivity.** Only D3 needs input: the organization profile (sector, size, region), passed as `--secteur`, `--taille`, `--zone`; any value left out is asked for at the keyboard, and refused when there is no terminal. Accepted values are those of the matrices, listed by `--help`. The ASM rating is never entered: it comes from D1.1, and D3 stops if it is missing. `--skip-threat` skips the step.

## 3. Cross-cutting algorithms

### 3.1 Qualifying an exposure

Each row (an exposure, possibly with a CVE) receives a qualification of **Critical, High, Medium or Low**. Four cases:

| Known service | CVE | Calculation |
|---|---|---|
| yes | yes | `base × service multiplier`, then exploit, EPSS and KEV floors |
| no | yes | `base` alone, then exploit, EPSS and KEV floors |
| yes | no | service criticality alone: CRITIQUE or HAUTE → Medium; MOYENNE or FAIBLE → Low |
| no | no | Low (score 0.1) |

```
base = 0.60 × EPSS + 0.25 × (CVSS / 10) + 0.15 × exp(−age / 8)
```

- `age`: years elapsed since the CVE's year (factor floor: 0.05).
- Service multiplier: CRITIQUE 1.3; HAUTE 1.1; MOYENNE 1.0; FAIBLE 0.8. Score capped at 1.
- Thresholds: **Critical ≥ 0.75; High ≥ 0.55; Medium ≥ 0.35; otherwise Low.**

(Service criticality levels CRITIQUE / HAUTE / MOYENNE / FAIBLE are the values used in `services_list.csv`: critical / high / medium / low.)

*Why this weighting.* EPSS, the observed probability of exploitation, weighs the most: a 9.8 flaw that is never exploited is less urgent than an 8.1 flaw exploited at scale. CVSS measures severity; age adds slight weight to recent flaws. These weights are a **design choice, not a standard**, to be validated against real cases.

**"Public exploit" floor.** A CVE for which at least one public exploit is referenced (ExploitDB or PoC-in-GitHub) is never qualified below a floor that depends on its severity: **High if CVSS ≥ 7, Medium otherwise** (an unknown CVSS counts as 0). The floor raises a qualification, never lowers it, and only applies to rows carrying a CVE.

*Why this floor.* The existence of a public exploit is an observed fact, whereas EPSS is an estimate. Without this floor, an old, critical flaw that is exploitable off the shelf but has a low EPSS could end up as Low (for example CVSS 9.8, EPSS 0.02, a 2016 CVE on a HAUTE service: score 0.33). It then had only one narrative and no measure. The floor is conditioned on CVSS so that a minor flaw with a mere PoC is not raised to High (for example CVSS 4.2, EPSS 0.002, one referenced exploit). The rules are configurable (`EXPLOIT_FLOOR_RULES` in `exposia_scoring.py`); an empty list disables the floor.

**"EPSS" floor.** A CVE outside KEV whose EPSS exceeds **10%** is at least **High**. EPSS already weighs 60% of the formula: this floor only catches CVEs pulled down by CVSS or age while observed activity is real (on the test datasets, one CVE in thirty: EPSS 0.198, Medium → High).

**"KEV" floor.** A CVE listed in CISA's Known Exploited Vulnerabilities catalog is an emergency: exploitation is observed, not estimated. It is **Critical**, except an isolated privilege escalation, which is **High**:

| Condition (KEV CVE) | Floor |
|---|---|
| network or adjacent vector (`AV:N`, `AV:A`), or unknown vector | Critical |
| changed scope (`S:C`): container or hypervisor escape, whatever the vector | Critical |
| local or physical vector on a CRITIQUE service (administration, database…) | Critical |
| local or physical vector, with a network-vector CVE exposed on the same host (IP): chaining | Critical |
| other cases: local or physical vector, unchanged scope, non-critical service, no network entry point | High |

*Why this nuance.* Exposia looks at the perimeter from the Internet: a privilege escalation needs initial access. It stays Critical as soon as that access is plausible (network CVE on the host), the machine is sensitive, or the flaw crosses a security boundary. Both floors raise a qualification, never lower it, and add to the exploit floor. KEV is an accelerator, **never a clean bill of health**: a CVE missing from the catalog is not deemed unexploited. Rules and thresholds: `Modules/exposia_scoring.py`.

### 3.2 Attack narrative: three steps, one cap

A CVE's narrative follows the CVSS vector and reads as three sentences: **Reconnaissance → Exploitation → Impact**.

1. *Reconnaissance*: AV component (network, adjacent, local…) → `CVSS_step1.csv`.
2. *Exploitation*: AC + PR + UI combination → `CVSS_step2.csv`. For high complexity (AC:H), the text states that the attack requires favorable circumstances (interception position, race condition, configuration): that is what AC:H means, and it applies equally to Terrapin (interception) and regreSSHion (race condition).
3. *Impact*: C/I/A triplet → `CVSS_step3.csv`, with a criticality; if the Scope is changed (S:C), `CVSS_step3_attenuation.csv` adds one level.

Each step provides a text and tags. In addition to the CVE narrative, the exposed service receives **generic scenarios** (PORT type) drawn from `Ports_to_attack.csv`. The number of narratives is capped by qualification:

| Qualification | Narratives per exposure |
|---|---|
| Critical | 3 |
| High | 2 |
| Medium | 1 |
| Low | 1 if CVE, otherwise 0 |

A CVE narrative comes first; PORT scenarios fill in the rest. They are chosen by a **deterministic** draw: the seed is an MD5 hash of the exposure's metadata (and not `hash()`, which is randomized per process). Two runs therefore yield the same scenarios.

**Every exposure produces at least one row.** When no narrative is available, the exposure is kept without a narrative (type `NONE`). This is the case for a Low without a CVE, but also for a known service without a CVE whose port has no attack path in `Ports_to_attack.csv`. It thus remains visible in the asset inventory and in the report's counts.

### 3.3 Overall domain criticality

A single rating, shown on the cover and passed to D3 as the ASM rating:

```
score = (0.4 × mean CVSS + 0.3 × mean EPSS × 10 + 0.2 × ln(1 + exploits) + 0.1 × mean qualification × 10)
        × (1 + 0.05 × ln(1 + services per IP)) × (1 + 0.05 × ln(1 + vulnerabilities per IP))
```

Qualification weights: Critical 1.0; High 0.7; Medium 0.4; Low 0.1. Thresholds: **< 3 Low; < 6 Medium; < 9 High; ≥ 9 Critical.**

The rating is an average, so a critical asset gets diluted. **Floor: as soon as one exposure is Critical, the overall rating is never lower than High.**

### 3.4 Report scenarios and figures

A **scenario** is a pair (CVE or service, attack text). The executive summary reports the number of *distinct* scenarios; each asset's "Applicable scenarios" column counts those that concern it, and their sum can exceed the total: the same generic scenario applies to several assets. The CVE is part of the uniqueness key: two CVEs with identical text remain two scenarios.

### 3.5 Reading metrics, not absolute truth

CVSS, EPSS, KEV and the Exposia rating are **reading grids**: each answers a different question and none settles the matter alone.

| Metric | What it says | What it does not say |
|---|---|---|
| CVSS | the technical severity of a flaw | whether it is exploited, or whether it matters in *your* context |
| EPSS | an estimated probability of exploitation | an observed exploitation |
| KEV (CISA) | exploitation observed in the wild | your system's exposure, or flaws not yet catalogued |
| Exposia rating | a reading order for the perimeter | an actual risk level |

The volume of published CVEs is growing, which makes filtering both more necessary and more fragile. Exposia therefore combines CVSS and EPSS (§3.1), raised by three floors: "public exploit", EPSS and **KEV**. The latter raises an exposure on evidence of exploitation rather than estimate; its absence does not mean absence of exploitation.

## 4. Data modules (D)

### D1.1: discovery and qualification

| | |
|---|---|
| **Input** | a domain; `services_list.csv`, `Ports_to_attack.csv`, `CVSS_step*.csv`; optional API keys |
| **Output** | `Exposia_<domain>.csv`, `run_summary.json` (overall criticality, metrics), intermediate files (`resultats_shodan.csv`, `cve_identifies.csv`…) |

**Discovery.** crt.sh (Certificate Transparency logs) provides the names; Cert Spotter takes over if it does not respond. A local cache avoids querying crt.sh again, since it rate-limits per IP and blocks on abuse (the module handles 429 errors and waits). Names are cleaned: wildcards (`*.`), invalid characters, out-of-domain names. Each name is resolved via DNS.

**Services and CVEs.** Shodan, per IP, provides open ports and the CVEs advertised in banners. These CVEs are **inferred from software versions**: a backported fix can make them wrong. For each CVE: CVSS and vector from NVD, EPSS from FIRST, public exploits from ExploitDB (index downloaded once per run) and PoC-in-GitHub. Exploit links are deduplicated so that a CVE's exploit count matches the report's count of unique exploits. Without an NVD key, the limit of 5 requests per 30 s implies about 6 s per CVE; with a key, 0.7 s.

**Independent sources.** EPSS, PoC-in-GitHub and ExploitDB are queried separately: an outage of one never erases data from the others. A CVE is always kept; an unavailable source simply leaves its field empty (EPSS set to `#N/A`, or no exploit link from that source). A per-source summary is displayed at the end of the lookup. Note: a missing EPSS counts as 0 in the qualification (§3.1) and removes the row from the overall rating calculation (§3.3).

**CDN edge servers.** Behind a CDN, the resolved IPs belong to the provider's edge servers, shared by all its customers. The ports they open (2052, 2053, 2082, 2086, 8080, 8443, 8880…) and the CVEs Shodan reports on them describe the CDN, not the organization; left untreated, they inflated the service count (spurious "uncategorized" or "P2P" categories) and, through sheer volume, the ranking of measures. An IP is recognized as a CDN edge if it belongs to a range, or an AS, listed in `Parameters/cdn_ranges.csv` (columns `Fournisseur;Plage`, i.e. provider;range, the range being a network or an AS number). The ASN comes from the Shodan response already collected, with no extra request; it covers addresses missing from the published lists (addresses brought by a CDN customer, known as *BYOIP*, public resolvers). For a subdomain served by a CDN, D1.1 keeps only **one exposure per standard web port (80, 443)**, without CVEs, attached to a representative IP (the lowest, IPv4 first). The `Hosting` column is then set to `CDN <provider>`, otherwise `Direct`. The summary (affected subdomains and edge servers) is recorded in `run_summary.json`. What remains visible is what depends on the organization: the application served behind the CDN.

**Services entrusted to third parties.** A subdomain served by a CDN or a platform (SaaS, hosted shop: Shopify was added to `cdn_ranges.csv`) belongs to a provider: the organization does not patch its software, it governs its security. D2 collapses these rows to one per exposure (`collapse_third_party`), with the `THIRD_PARTY` path type, no attack narrative, and links them to measure **MIT-SUPPLY-001** (govern the security of services entrusted to third parties; NIS2 point d, ISO 5.19, 5.20, 5.23). Part 2 flags them with a "Third party" badge; the digest groups them separately.

**Detected software.** During Shodan collection, D1.1 writes `software.csv` (`IP Address;Port;Product;Version`) when the banner names a product. The PDF does not show it (strategic layer); the CSV export (`product`, `version` columns), the JSON (`exposures[].software`) and the digest carry it. An empty field is no proof that no software runs: the banner may be silent.

**Provider edge CVEs.** CVEs that Shodan reports on a CDN edge server are not attributed to the organisation: often inferred from banners shared by every customer, they describe the provider, which patches them on its own. Since v19, D1.1 sets them aside at collection time (no exploit lookup, no NVD call) and records them in `cdn_cves.csv`. They remain **provider information**: `provider_cves` in the JSON (1.6.0), a section and a line under MIT-SUPPLY-001 in the digest (2.7.0), `PROVIDER_CVE` rows with no qualification in the CSV export, and half a sentence under the asset matrix (part 2). They count neither in the qualification, the global rating, the scenarios nor the quantification; they justify asking the provider for its patching delay (supply-chain risk, NIS2 21(2)(d)).

**Special addresses.** A subdomain may resolve to an address that is not an exposed asset of the organisation (`Modules/exposia_addresses.py`): a **private** or non-routable address (10/8, 172.16/12, 192.168/16, 100.64/10, loopback, link-local) published in public DNS, unreachable from the Internet but revealing the internal addressing plan (Low finding, host classified internal); or the **public address of a third party** listed in `Parameters/special_addresses.csv` (public DNS resolvers: 1.1.1.1, 8.8.8.8, 9.9.9.9…), where Shodan describes the third party, not the organisation. Neither is sent to Shodan nor creates an exposure; `Hosting` is `Private` or `Third-party <operator>`, and the report lists them separately (part 2, "Special addresses").

**IP count.** "IP addresses" means **directly hosted public IPs**. Private IPs published in DNS, third-party IPs and CDN edge servers (with the number of subdomains served) are counted separately, in the report, the digest, the JSON (`summary.counts`) and the console.

**Internal/external classification.** A *presumption* based on subdomain keywords (`admin`, `dev`, `staging`…), and on ports and services that are usually internal. Displayed as "presumed nature", it no longer weights the score, but it orders the asset matrix (part 2: services presumed sensitive come first). Container and orchestration interfaces are included: services `kubelet`, `kubernetes`, `etcd`, `docker` and ports 2375, 2376, 2379, 2380, 6443, 10250, 10255. Without them, an exposed kubelet API would rank behind web applications whose name contains `adm` or `staging`. These criteria are currently hard-coded in D1.1 (`INTERNAL_SUBDOMAIN_KEYWORDS`, `INTERNAL_SERVICE_KEYWORDS`, `INTERNAL_PORTS`); they are meant to become a column of `services_list.csv`, in keeping with the "knowledge outside the code" principle.

**Key takeaway.** D1.1, D1.2 and C0 (CTI database sync) are the only modules that access the network; everything downstream is computed offline from their files. Request details are in §7.

### D1.2: email authentication

| | |
|---|---|
| **Input** | the domain; `email_auth_rules.csv` (findings), `email_dkim_selectors.csv` (common DKIM selectors) |
| **Output** | `email_auth.json` (statuses, records, findings, errors); `email_dns` source added to `run_summary.json` |

**What is read.** Three public records state who may send email on behalf of a domain: **SPF** (authorised servers), **DKIM** (message signing) and **DMARC** (what happens to messages that fail). D1.2 reads them in DNS with passive queries (`dnspython`, system resolver): SOA, MX and TXT of the domain, TXT of `_dmarc.<domain>`, TXT of the domains included by SPF, TXT of `<selector>._domainkey.<domain>` for common selectors. No connection is made to mail servers. The domain assessed is the registered domain (`www.example.co.uk` → `example.co.uk`), whose DMARC policy covers the subdomains.

**A lack of result is not proof.** Each query is classified: answer, negative DNS answer (the name or record does not exist: *absent*), or failure (timeout, SERVFAIL: *undetermined*). Only a negative answer supports an absence finding. First of all, D1.2 reads the domain's SOA: if the resolver cannot answer for the zone (filtered or offline resolver, or one that answers NXDOMAIN to everything), no finding is produced and email is "not assessed". If only SPF or DMARC could not be read, the result is partial: the rating shown is a minimum. DKIM: a domain's selector is not published; finding nothing among common selectors leaves DKIM "undetermined", never "absent".

**Findings.** The rules live in `Parameters/email_auth_rules.csv`: one code per finding, with its severity, its tag and its FR / EN texts (finding, recommendation). Thresholds (10 DNS lookups for SPF, 1,024 and 2,048 bits for DKIM keys) live in `exposia_scoring.py`.

| Check | Findings (default severity) |
|---|---|
| SPF | missing (High; Medium for a domain with no MX); several records (High); `+all` (Critical); `?all` (High); neither `all` nor `redirect` (Medium); `~all` (Low); more than 10 DNS lookups (Medium); `ptr` (Low); unknown term (Medium) |
| DMARC | missing (High; Medium with no MX); several records or invalid (High); `p=none` (Medium); `pct` < 100 (Medium); `p=quarantine` (Low); `sp=none` (Medium); no `rua` (Low) |
| DKIM | RSA key < 1,024 bits (High); < 2,048 bits (Low); test mode `t=y` (Low) |

A domain with no MX (or a null MX) receives no email; it should still be locked down (`v=spf1 -all`, `p=reject`), otherwise it can be used for spoofing. **Email rating** = most severe finding; no finding on a fully assessed domain: Low. This rating is the "impersonation" index of the canonical JSON (§5); it does not change the domain's technical criticality (§3.3) nor the ASM rating read by D3.

**Sending provider missing from SPF.** `Parameters/email_senders.csv` (`Fournisseur;SPF;RUA;DKIM`) lists common sending platforms (Brevo, Mailchimp, SendGrid, Mailjet, Postmark, Zoho, Amazon SES, SparkPost) with their SPF include, DMARC report domain and distinctive DKIM selectors. When a clue (`rua` address, DKIM selector found) reveals a platform the SPF does not authorize, the `SENDER_NOT_IN_SPF` finding (Low) is raised: hardening the DMARC policy would then block its legitimate mail. Only provider-specific selectors are kept, to avoid false positives.

### C0 and D1.3: observed threat (ransomware claims)

| | |
|---|---|
| **Input** | local database `Parameters/CTI/ransomware_live.sqlite` (filled by C0), concordances `sector_concordance.csv` and `country_zone.csv` |
| **Output** | `observed_threat.json` (claims; D3 adds the context); `ransomware_live` source in `run_summary.json` |

**Local database (C0).** `Modules/C_CTI/C0_cti_sync.py` is the only module of this component that accesses the network: it mirrors from Ransomware.live (PRO API) the victims claimed over the last 3 years, calendar month by calendar month, then writes the observed matrices M1.2 (sectors) and M7.2 (regions). The database is never versioned. The pipeline checks its state without network access (`--check`) and offers to initialise or update it (`--cti-sync` does so without asking). No information about the analysed domain is sent to the source.

**Claims (D1.3), binary rule.** D1.3 searches the local database, without network access, for victims whose registered domain is the analysed one, and for those whose normalised name matches (company name given with `--name`, otherwise the name taken from the domain) with no known domain. Window: exactly 3 years before the database date. Three outcomes: **claim on the domain** (warning at the top of the summary), **possible match on the name only** (to verify, possible namesake), **no claim** (not proof). A claim is not a confirmed incident: it changes no criticality. It is the "observed threat" index of the canonical JSON, with no level.

**Context (D3), not part of the index.** Over the last 12 months, D3 computes the share of victims in the organisation's sector and region, derives an observed level (thresholds `CTI_M1_LEVELS`, `CTI_M7_LEVELS`) and adjusts by **one step at most** the "Organized crime" row of M1 and M7 only, above `CTI_MIN_SAMPLE` victims and when the sector concordance allows it. This context remains an analysis: it informs the threat profile (part 1), it is not part of the index.

### D2: mitigation plan

| | |
|---|---|
| **Input** | `Exposia_<domain>.csv`, `email_auth.json` (D1.2, optional), `mitigation_measures.csv` |
| **Output** | the same file, enriched; `mitigation_prioritization_enhanced.csv`; `email_auth_mitigations.csv` (email finding → measures); counter in `run_summary.json` |

**Selection.** Measures are matched by tag, then filtered according to the exposure's qualification:

| Qualification | Priorities kept | Types kept |
|---|---|---|
| Critical | all | preventive, detective, corrective |
| High | CRITIQUE, HAUTE | preventive + a single detective one |
| Medium | CRITIQUE, HAUTE | preventive |
| Low | none (except CVE baseline) | none (except CVE baseline) |

A vulnerability is handled according to **its own** qualification. A perimeter containing only Low is treated as Medium, so that a few good practices are still proposed. The Medium level is deliberately restricted: a tag without a measure at this level is covered by the higher levels, which keeps the plan readable. Duplicate measures are removed.

**Email findings.** D2 aggregates D1.2 findings with D1.1 exposures. A finding has no port and no CVE: it carries a tag (`usurpation_email_dmarc`…) linked to the `MIT-EMAIL-*` measures through the same tag → measure chain, and it is filtered by its severity like an exposure (table above). It is not written to `Exposia_<domain>.csv`, which remains the list of network exposures: its measures enter the ranking (`email_findings` column of the prioritization) and the finding → measures link is written to `email_auth_mitigations.csv`. Finding severities count towards the overall treatment level (all-Low perimeter). Without `email_auth.json`, D2 behaves exactly as before.

**CVE baseline.** A row carrying a CVE is never left without a measure. If filtering keeps none (CVE qualified Low, or CVE without tags because it only has a CVSS v2 vector or no NVD data), it receives the patch management measure (`MIT-VULN-001`). Fixing a CVE means, first and foremost, updating the software. The list is configurable (`CVE_BASELINE_MITIGATION_IDS` in D2); an identifier missing from `mitigation_measures.csv` is reported and ignored. Generic (PORT) scenarios and exposures without a CVE are not affected.

**Catalog.** `mitigation_measures.csv` holds 196 measures: 118 preventive, 70 detective and 8 corrective. Six corrective resilience measures (`MIT-RESIL-001` to `006`: offline immutable backups, recovery plan, server rebuild, degraded mode, incident response, data breach handling) address the heaviest impacts (`infection_malware`, `compromission_infrastructure`, `compromission_serveur`, `deni_service`, `compromission_donnees`, `exfiltration_donnees`). Like every corrective measure, they are only proposed for a Critical exposure. The `Efficacité` column (Élevée / Moyenne / Faible, i.e. high / medium / low) gives a measure's expected effect, following an expert-judgment grid:

| Efficacy | Rule | Examples | Count |
|---|---|---|---|
| High | removes the exposure or directly blocks a class of exploitation | disabling a service or anonymous access, MFA, automated patching, prepared queries, execution allow-listing, isolation, anti-DDoS, DMARC at p=reject, offline backups | 37 |
| Medium | reduces likelihood or impact without closing the exposure | hardening, RBAC, encryption, WAF, SIEM, IDS, rebuild plan | 122 |
| Low | brings visibility or hygiene, with no direct effect on the exposure | inventory, neutral banners, generic error pages, reputation monitoring, phishing simulation, DMARC reports | 37 |

**Ranking measures.**

```
composite  = risk × effectiveness × feasibility
  risk          : Critical 4, High 3, Medium 2, Low 1
  effectiveness : priority CRITIQUE 4, HAUTE 3, MOYENNE 2, FAIBLE 1
  feasibility   : difficulty Faible (low) 4, Moyen (medium) 3, Élevé (high) 2, Très élevé (very high) 1
exposure = (subdomain, port, CVE, email finding)
final score = maximum composite × ln(1 + distinct exposures) × (1 + 0.1 × (attack types − 1))
```

A measure's **level** is set by the most severe exposure it addresses; **coverage** (number of distinct exposures) breaks ties. Two choices, corrected after a real-world test:

- *Distinct exposures, not rows.* The working file is exploded (one row per narrative, per IP, per measure). Counting rows favored generic measures applied to a replicated service (CDN, DNS round-robin). The IP is not part of the key: a subdomain served by several addresses remains one exposure.
- *Maximum, not average.* The average diluted a measure addressing a critical CVE among minor ones, and favored a generic measure applied to many medium exposures. In the real case, an awareness measure with no associated vulnerability ranked ahead of patch management, while an exploited critical CVE was exposed.

The `avg_composite_score` column of `mitigation_prioritization_enhanced.csv` keeps its name for compatibility but contains the maximum composite; `exposure_count` gives the number of distinct exposures.

*Catalog efficacy versus ranking effectiveness.* The ranking above does not use the `Efficacité` column: its "effectiveness" term remains the measure's priority, so the order of measures is unchanged. The `Efficacité` column feeds the indicative quantification (planned after the regulatory lens), where it sets the reduction in frequency (preventive measure) or in downtime (corrective measure; half the effect for a detective measure).

### D3: threat modeling

| | |
|---|---|
| **Input** | sector, size, region (options or keyboard); ASM rating (D1.1); `Threat_matrices/M1..M7` matrices |
| **Output** | `threat_analysis_*.csv`, one row per retained motivation, with `Score_Acteur` |

Inspired by the EBIOS RM taxonomy: 8 risk sources (State-sponsored, Organized crime, Terrorist, Activist, Specialized outfit, Amateur, Avenger, Malicious/pathological), 6 motivations. For each actor:

1. **M1**: relevance of the actor to the sector; "Not relevant" excludes it.
2. **M2**: the actor's motivation level for each of the 6 motivations.
3. **M3**: the actor's resources depending on the motivation.
4. **M4**: motivation × resources → threat relevance.
5. Only "Very relevant" and "Quite relevant" motivations are **kept**; with no motivation kept, the actor is dropped.
6. Score: `Score_Acteur = Σ (M1 relevance × motivation × M4 relevance) × (M5 / 3) × (M6 / 3) × (M7 / 3)`.

Matrices M5 (ASM rating), M6 (size) and M7 (region) apply weights from "Negligible" (0) to "Very high" (5); 3 is neutral. A zero weight cancels the score and removes the actor.

Levels (read by R1): **Critical ≥ 300; High ≥ 120; Moderate ≥ 40; otherwise Low.** These thresholds were calibrated on the distribution of the 7,424 possible actor/profile pairs; they should be recalibrated if the matrices change.

*The matrices are expert judgments, editable, not statistical measurements.*

### Q1: indicative financial quantification

| | |
|---|---|
| **Input** | profile (sector, size) and technical surface index in `run_summary.json`; plan measures (D2); `Parameters/Quantification/*.csv`; type, efficacy, difficulty and tags of measures (`mitigation_measures.csv`) |
| **Output** | `quantification.json`: three calculations, sensitivity, assumptions used, measure values; **simulated** status |

Module computed **by default**, offline, can be turned off with `--skip-quantify`. It translates the exposure into a **financial order of magnitude** to inform a decision, without claiming to measure. With `--skip-quantify`, a quantification left from an earlier run is removed; a Q1 failure does not stop the pipeline.

**Model.** Classic annualized loss expectancy (ALE), inspired by FAIR, over three **mutually exclusive** scenarios so that no incident is counted twice: ransomware (encryption, with or without exfiltration), data breach (exfiltration without encryption), outage (cyber-caused downtime other than ransomware).

```
daily loss  = turnover (or budget) ÷ sector activity days
ransomware  = daily loss × IT-dependent share × downtime + recovery + data flat amount × sector factor × 0.6
data breach = recovery + data flat amount × sector factor
outage      = daily loss × IT-dependent share × downtime + recovery
frequency   = min(base rate(size, scenario) × multiplier(technical surface index), 0.90)
ALE         = Σ loss per incident × frequency
```

Multiplier: Low 0.8; Medium 1.0; High 1.3; Critical 1.6. No separate KEV multiplier: a KEV CVE already makes the exposure Critical. The base rate depends on size only: the sector already weighs in the loss per incident. A ransomware claim is reported separately, outside the calculation. For sectors without turnover (Government, Education, Defence), the operating budget is the reference and the loss reads as a valued loss of public service.

**Three deterministic calculations**, with no random draw: favourable (low values), central (central values), unfavourable (all high assumptions combined, a worst case *within* the model and not a probability). Each can be redone with a calculator from the assumptions table. **Sensitivity**: each parameter is pushed alone to its high value; its share relates the increase obtained to the sum of the increases of all assumptions ("share of total sensitivity", rounded to 5 points; cross effects between assumptions are not allocated); the three most influential are shown.

**Value of a measure**, on the central ALE and in isolation (values do not add up). Measures are linked to scenarios through their tags (`tag_scenario.csv`); reconnaissance and email-spoofing tags are not linked (spoofing fraud will be a separate scenario). A preventive measure lowers the frequency of its scenarios, a corrective one the operating loss and recovery, a detective one the operating loss and data-related costs with half the effect of a corrective one. The size of the effect follows the `Efficacité` column (`measure_effects.csv`). The implementation cost is approximated from the difficulty and the size (`acs_costs.csv`), then spread over `cost_years` years (3 by convention, `model_constants.csv`) to be compared with an annual loss. Since v12, measures are presented by **reduction / annual cost ratio** ("×1.4"; central = mode ÷ mode, low = min ÷ max, high = max ÷ min): an aid for choosing between measures, not a verdict. A ratio below ×1 only says that, in this model, the avoided loss alone does not justify the measure; the net value (reduction minus annual cost) stays in the JSON.

**Display.** Amounts rounded to two significant figures (€8,420 → €8,400; €3,874,000 → €3.9M), in k and M above €10,000; assumptions remain shown as entered and the JSON keeps exact amounts. Displayed amounts are recomputed in the rendering language.

**Parameters.** Every value in `Parameters/Quantification/` is an Exposia convention or a public order of magnitude, with its origin: `size_profile.csv` (turnover, recovery and data flat amount by size; turnover bounds from Recommendation 2003/361/EC and French decree 2008-1354), `sector_profile.csv` (activity days, IT dependency, data factor, downtimes; "analogy" rows to be validated), `base_rates.csv`, `measure_effects.csv`, `acs_costs.csv`, `acs_difficulty.csv`, `model_constants.csv`, `tag_scenario.csv`, `sources.csv` (CESIN, Verizon DBIR, IBM Cost of a Data Breach excluding lost business, ANSSI).

## 5. Report modules (R)

Every part of the report follows **the same structure**, so the reader can find their way: an "In plain terms" box (the essentials in three sentences), a short "Methodology", a matrix or table, then the detail. The executive summary is enough to make a decision; the parts provide the detail. All modules share the `R0_report_theme` theme: a style change is made in one place.

**Language.** Every deliverable (PDF, CSV, JSON, digest) is produced in the language of the run, French by default, English with `--lang en`. Each module declares its fixed texts in both languages side by side. Reference texts (attack narratives, measures, indicators) are translated in a `<column>_EN` column next to the French one, in the same `Parameters/` files; the working file keeps the French text, replaced at rendering time by its translation. An already collected campaign can therefore be rendered in English without a new collection. Codes in the canonical JSON do not depend on the language; its texts and its `labels` table follow `run.lang`.

| Module | Role | Methodological choice |
|---|---|---|
| **R5** cover | Organization, domain, date, overall criticality | Criticality comes from D1.1 (§3.3). |
| **R7** foreword | "What this report says, and what it does not" | Fixed text: it describes the method and its limits, not the results. |
| **R11** table of contents | Clickable table of contents | Page numbers are only known at assembly: R9 calls R11 after counting pages. |
| **R6** executive summary | "From threat to mitigation": three actor → asset → vector → measure chains | See below. |
| **R1** part 1, threats | Who attacks, and why | Ranks actors by `Score_Acteur` (D3), with their profile (number of motivations). Ties are broken by the order of matrix M1 (state-sponsored, organized crime…), and an actor's motivations at equal score by the order of matrix M2; R6 applies the same rule. |
| **R2** part 2, assets | What perimeter is exposed | Subdomains, services, categories; classification shown as "presumed nature". "Email" section at the end of the part (D1.2): observed state of MX, SPF, DMARC and DKIM, findings, recommendations and measures; "not assessed" if DNS did not answer. |
| **R3** part 3, risks | What impacts | Top 10 assets: qualification, then the service's business impact (criticality from `services_list.csv`), then EPSS; typical scenarios; one scenario card (the two most critical, a CVE from the KEV catalog first at equal qualification) on the first asset that carries scenarios. Impact breaks ties between assets without CVEs (zero EPSS): at equal qualification, a critical administration service ranks ahead of a web application. |
| **R4** part 4, mitigation | What to do in practice | Measures presented as awareness **good practices**: fixing a CVE means updating the software, and the report says so at the start of the part. |
| **R8** back cover | Closing, confidentiality | Same background as the cover: the two form a pair. |
| **R9** assembly | PDF merging, page numbering, bookmarks | Fixed order; cover and back cover excluded from numbering; source PDFs kept by default. |
| **R10** presentation view | Readable CSV deliverable | One row per exposure × CVE: highest qualification in the group, deduplicated narratives, folded measures (count, IDs, maximum priority). |
| **R12** AI digest | Markdown for an AI assistant | Reads the canonical JSON only: same figures, exposure order, scenarios and measure ranking as the report. Hierarchical (asset → service → CVE), deduplicated (each narrative and measure described once, then referenced), with the status of every piece of information and the qualification rule generated from `exposia_scoring`. External values are checked against a strict format before being written. |
| **R13** canonical JSON | Results for other tools | `Exposia_<domain>_results.json`, computed by the same functions as the report parts (same figures and "In short" texts by construction). Stable codes instead of labels; catalogs of hosts, exposures (subdomain, port), scenarios, mitigations and actors referenced by ID; collection sources from D1.1 and D1.2. Three indices read separately, with no consolidated score (`summary.indices`): technical surface (D1.1 criticality), impersonation (D1.2 email), observed threat (ransomware claim, binary, D1.3). Email detail in `impersonation.email_auth`. Format: `schema/results.schema.json` (JSON Schema), version 1.6.0 (additions only: an earlier document remains valid; 1.2.0 adds the NIS2 / ISO 27001 references, `frameworks` and `mitigations[].frameworks`; 1.3.0 adds `quantification`, null with `--skip-quantify`; 1.4.0 adds `quantification.measures[].cost_project` and `ratio`, `cost` becoming the spread annual cost; 1.5.0 adds `exposures[].software` (detected product and version, or null) and `threat_chains[].loss_scenario`). |
| **R14** part 5, quantification | What could it cost? | Produced by default (absent with `--skip-quantify`). One page: "In short" (cost of an incident, central annual loss and range, main scenario, number of measures with a ROI above ×1), a discreet "simulated orders of magnitude" note, a five-line methodology, the three measures with the best **return on investment (ROI)** = avoided annual loss ÷ annual cost (implementation spread over `cost_years`), and a black-swan reminder. Formulas, frequencies and losses per scenario, assumptions and sensitivity are in the digest and the CSV export (`[ROI ×…]` in the measure detail). The summary gives the cost of an incident and the number of complementary measures with a ROI above ×1. |

**Report order:** cover, foreword, table of contents, executive summary, parts 1 to 5 (part 5, quantification, is absent with `--skip-quantify`), back cover.

**Editorial line (v13).** The PDF is the strategic layer: it asserts and goes from the general to the specific. The executive summary opens with the exposure level, then the concentration of vulnerabilities, the attackers, the cost of an incident and the priority measure; each threat chain shows its potential cost per incident (quantification scenario derived from the CVSS vector: ransomware, outage or data breach); the "black swans" close the summary. Parts 1 to 5 keep only the essentials: a verdict and a table for observed ransomware activity, a "yes / partly / no" answer for email, the top 10 rows of the asset and risk matrices, one scenario card, the top 5 measures, a one-page quantification. The foreword states that the technical detail (CVEs, records, assumptions, NIS2 / ISO mappings) is in the CSV export and the digest. The report goes from about 30 to about twenty pages.

**R6, email.** A sentence in the "In short" box points to the Email section of part 2 only from the High rating (fake emails possible in the domain's name); below that, the summary stays focused on the essentials.

**R6, building the chains.** The three most critical distinct CVEs (qualification, then listing in the KEV catalog, then EPSS, as in part 3). The actor is the highest-ranked one from D3 with a motivation matching the impact: confidentiality → financial gain or espionage, availability → disruption of operations, integrity → influence. The impact reuses the CVE narrative; the measure is one that addresses it (CRITIQUE first), varied from one scenario to the next.

**A single priority order.** The executive summary's "Focus on priority measures" takes the first three measures from D2's ranking (`final_score`), the same as the matrix and the "priority measure" of part 4. Previously it listed the measures cited in the chains, so the summary and part 4 did not recommend the same measure first. The chains still keep a measure specific to each CVE.

**NIS2 and ISO 27001 references.** Each catalog measure is linked, in `Parameters/frameworks_mapping.csv`, to one or more points of Article 21(2) of the NIS2 Directive (EU) 2022/2555 (points a to j) and to one to three controls of Annex A of ISO/IEC 27001:2022. Since v13, the PDF only states, in the part 4 methodology, that the measures fit NIS2 (Article 21) and ISO/IEC 27001; the per-measure detail, the number of measures per NIS2 point and the ISO controls touched are in the JSON, the digest and the CSV export. This lens is **informative**: it links the plan to an existing approach, without assessing compliance or whether the organization is in scope, and a point with little coverage (policies, suppliers, assessment of measures) simply cannot be observed from the Internet. The mapping targets the directive rather than its French transposition, adopted in December 2026, whose implementing texts are still to be published. ISO labels are written for Exposia (`Parameters/frameworks_labels.csv`): the copyrighted text of the standard is not reproduced, and control numbers are enough to look it up.

**Report security.** All external data (names from certificates, banners, CVE texts) is escaped before entering the HTML.

## 6. Support

| File | Role |
|---|---|
| `run_pipeline.sh` | Orchestrator: chains the steps (D1.1, D1.2 → D3, R5 → R9, then R13, R12, R10), options `--skip-*`, `--continue-on-error`, `--clean`, `--events`, `--lang`. |
| `exposia_paths.py` | Single directory tree, campaign name (registered domain, without public suffix), owner marker `data/campaign.json`. |
| `exposia_scoring.py` | Qualification weights, thresholds and floors (exploit, EPSS, KEV), actor levels: single source for D1.1, the report and the digest. |
| `exposia_quant.py` | Indicative quantification: reads `Parameters/Quantification/`, three calculations, sensitivity, measure values, two-significant-figure rounding, FR / EN labels. Pure functions, no network. |
| `exposia_frameworks.py` | Indicative mapping of measures to NIS2 (Article 21(2)) and ISO/IEC 27001:2022 (Annex A): references of a measure, number of measures per point for a plan. |
| `exposia_vocab.py` | Stable codes and FR / EN labels (severities, actors, categories…) for the report and the canonical JSON; category codes in `Parameters/service_categories.csv` and `mitigation_categories.csv`. |
| `exposia_i18n.py` | Language of the deliverables (`EXPOSIA_LANG`, set by `--lang`): fixed texts, translation of reference texts through their `_EN` columns, number, percentage and date formats. |
| `exposia_events.py` | Progress events (`--events`, JSON Lines in `data/events.jsonl`) for a tool that drives Exposia: steps, loop progress, snapshots of what each D1.1 phase found, source status (retries, errors). Inactive without the option; a write error never stops the run. Two families of figures with distinct names: raw collection counters (`count`, root domain and CDN edge IPs included) and, once CDN edges are set aside, the consolidated figures (`consolidated`), equal to those of the report and the canonical JSON. |
| `exposia_cti.py` | Ransomware CTI component, without network: record normalisation, local database, claims (binary rule) and sector / region context. |
| `exposia_email.py` | Email authentication, without network: evaluation of the DNS records read by D1.2 (pure functions, tested offline) and reading of the result for D2, R2, R6, R12 and R13. |
| `exposia_config.py` | API keys: environment variables, otherwise `config.yaml`. Never as arguments. |
| `exposia_ui.py` | Console display (colors, statuses, progress bars); disabled when output is redirected. |

## 7. Network flows and transmitted data

All outbound traffic comes from `D1.1_asset_discovery_assessment.py`, `D1.2_email_auth.py` (DNS only) and `C0_cti_sync.py` (Ransomware.live, CTI database sync; D1.3 and D3 read it offline). Reports are rendered offline: embedded fonts, no remote resources.

### 7.1 Requests sent

| Service | Request | Data sent | Key | Role |
|---|---|---|---|---|
| **crt.sh** | `GET crt.sh/?q=%25.<domain>&output=json` (then `q=<domain>`) | the domain | no | subdomains |
| **Cert Spotter** | `GET api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names` | the domain | no | crt.sh fallback |
| **DNS** | `getaddrinfo(<subdomain>)` | each subdomain found | no | IP addresses |
| **Ransomware.live (C0)** | `/validate`, `/victims/?year=YYYY&month=M` per month to update | none (nothing about the analysed domain) | yes (PRO API) | claimed victims (3-year mirror) |
| **DNS (email, D1.2)** | `SOA`, `MX`, `TXT <domain>`, `TXT _dmarc.<domain>`, `TXT` of the domains included by SPF, `TXT <selector>._domainkey.<domain>` (about thirty common selectors) | the registered domain | no | SPF, DMARC, DKIM |
| **Shodan** | `api.info()` (key check), then `api.host(<ip>)` per IP | each IP | **yes** (`SHODAN_API_KEY` or `api_keys.shodan`) | ports, banners, advertised CVEs, ASN |
| **NVD** | `GET services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` | a CVE identifier | optional (`NVD_API_KEY` or `api_keys.nvd`), in the `apiKey` header | CVSS, vector, description |
| **EPSS (FIRST)** | `GET api.first.org/data/v1/epss?cve=<CVE>` | a CVE identifier | no | exploitation probability |
| **PoC-in-GitHub** | `GET poc-in-github.motikan2010.net/api/v1/?cve_id=<CVE>` | a CVE identifier | no | public exploits |
| **ExploitDB** | `GET` of the `files_exploits.csv` file (GitLab), once per run | nothing (download) | no | CVE → exploit mapping |
| **KEV (CISA)** | `GET` of the `known_exploited_vulnerabilities.json` catalog (cisa.gov, then CISA's GitHub mirror), at most once a day | nothing (download) | no | actively exploited CVEs |

Nothing else is sent: no report content, no organization name, no sector, no D3 answers. Keys are only sent to their own service, never as command-line arguments.

### 7.2 What this implies

- **No interaction with the services in scope**, except **DNS queries** (subdomain resolution, email records): they go through your resolver and may reach the domain's authoritative name servers. This is the only contact, indirect, with the targeted infrastructure. No port is probed, no banner is read directly: Shodan returns what it has already collected.
- **Third parties learn that you are interested in the domain**: crt.sh and Cert Spotter receive the domain name, Shodan the IPs, NVD, EPSS and PoC-in-GitHub the relevant CVEs. Testing a perimeter that is not yours therefore leaves traces with these services.
- **Without a Shodan key**, the scan is skipped: the report contains subdomains and IPs, without CVEs. `--resolve-ips` limits the run to DNS resolution.
- **Without an NVD key**, the analysis remains complete but slow: about 6 s per CVE (the service's public limit, 5 requests per 30 s) versus 0.7 s with a key. D1.1 displays a duration estimate.
- **Local caches**: the subdomain list (`crtsh_cache_<domain>.json`) and the KEV catalog (`kev_cache.json`, 24 h) are kept in `Result/<campaign>/data/`; they avoid querying crt.sh and CISA on every run. Offline, a stale KEV cache is used with a warning; with no cache at all, the KEV status stays unknown and the KEV floor is not applied.
- **Identification**: NVD receives `User-Agent: CVE-Analyzer-Tool/1.0`; other JSON requests use a generic agent (`Mozilla/5.0`).

### 7.3 Terms of use

Exposia ships no third-party data; each user queries the services with their own key and remains responsible for complying with their terms. Points of attention:

| Service | What to check |
|---|---|
| Shodan | personal key, plan quotas, data redistribution restrictions (data not redistributed by Exposia) |
| NVD | rate limits, mandatory non-endorsement notice (included in the README) |
| EPSS | FIRST citation |
| CVSS | property of FIRST; the Exposia score is not an official CVSS score |
| crt.sh, Cert Spotter | free services with no guarantee; per-IP rate limiting, queueing is handled (wait on 429) |
| ExploitDB, PoC-in-GitHub | public data; links only in reports |

### 7.4 Responsible use

Exposia is designed for your own perimeter or for a perimeter for which you have written authorization. Even when passive, collection is reconnaissance: the owner's authorization remains the rule.

## 8. Known limitations

- **Passive and third-party:** data is incomplete and sometimes lags behind reality; a reported CVE may be a false positive.
- **Observed threat:** claims published by the groups on their leak sites (Ransomware.live), not verified; a victim who paid or was not published does not appear. Claim frequencies, not attack rates. Matching by domain or by name: a company name different from the domain is only found with `--name`.
- **Email:** only the registered domain is assessed (not each subdomain). DKIM is only looked up among common selectors: a signature using another selector is not seen. The finding concerns the published configuration, not what receiving servers actually do (many enforce DMARC, not all). The SPF lookup count does not follow macros.
- **CDN:** only CDNs and platforms listed in `cdn_ranges.csv` are recognized (Cloudflare and Shopify provided). Another CDN (Akamai, Fastly, CloudFront…) still inflates the count until it is added, by range or by ASN. A genuine origin exposure on a CDN IP (rare) would be reduced to ports 80 and 443.
- **Hard-coded "internal" criteria:** the keywords and ports that define a service presumed sensitive are in D1.1's code, unlike the rest of the reference data. Adapting them requires modifying D1.1 until they are moved into `services_list.csv`.
- **Measure ranking:** the maximum raises a measure tied to a single severe exposure; coverage only breaks ties afterwards. A very generic measure stays high if it touches a critical exposure.
- **KEV:** CISA's catalog only lists exploitation it has documented; a missing CVE is not deemed safe. Chaining only looks at the same host: an entry point on a neighbouring host does not count. CVSS v2 has no scope: for older CVEs, only the vector applies.
- **Exploit floor:** a referenced public exploit is not always functional (incomplete PoC, wrong version); the floor can therefore over-rank a CVE. Conditioning it on CVSS limits the effect to severe flaws. The CVSS used is the one reported by Shodan, which may differ from NVD's.
- **Calibration:** weights (0.60 / 0.25 / 0.15), thresholds (0.35 / 0.55 / 0.75), exploit floor (High if CVSS ≥ 7, Medium otherwise), EPSS floor (10%), KEV floor and matrices M1..M7 are design choices, open to empirical validation.
- **Quantification:** illustrative and conventional; two organizations with the same profile get similar results. Short outages are probably underestimated (loss proportional to duration), some cases are not modelled (catch-up, penalties, seasonality), efficacy and cost of measures are expert judgments, no actuarial or insurance value.
- **NIS2 / ISO 27001 references:** correspondences set by expert judgment, measure by measure; a measure may contribute to several points, and a correspondence says nothing about the level of implementation.
- **Decision aid:** the report is not an audit and does not replace a penetration test.

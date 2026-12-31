# Exposia

🇫🇷 [Version FR](README.fr.md)

**Exposia turns a domain name into a structured view of external cyber exposure, illustrative attack scenarios, and prioritized remediation actions — deterministic, rule-based, with no AI-generated analysis.**

It collects passive public data, applies a documented methodology, and produces a PDF report for decision-makers plus a CSV export for analysts. The methodology is explicit and documented: key business parameters are configurable, while scoring formulas, assumptions and limitations are open to inspection.

Exposia is meant for security awareness and decision support. It is neither a penetration-testing tool nor an exhaustive audit.

> **Responsible use.** Assess only domains you own or are explicitly authorized to assess. Passive reconnaissance still queries third-party services, and DNS resolution can indirectly reach the domain's authoritative name servers. Reports describe a real organization's exposure: treat them as confidential.

## What you get

For each domain, a `Result/<name>/` folder (`<name>` is the registered domain without its suffix, e.g. `example` for `example.com`) with:

- `Rapport_Final_*.pdf` (`Final_Report_*.pdf` in English): the strategic reading, for decision-makers, in about twenty pages. A straight-to-the-point summary (exposure level, vulnerabilities, attackers, cost of an incident, priority), then five parts: threats, assets, risks, measures, quantification;
- `Exposia_*_presentation.csv`: the technical detail, one row per exposure × CVE (advertised software, hosting, attack narrative, measures, ROI), plus email findings and CVEs reported on a provider's edge servers;
- `Exposia_*_results.json`: canonical results for other tools: summary figures, the report's "In short" texts, chart data and catalogs of hosts, exposures, scenarios, mitigations and actors, with stable codes instead of labels ([schema](schema/results.schema.json));
- `Exposia_*_digest.md`: the same analysis condensed for an AI assistant (Markdown, about three times smaller than the CSV);
- `data/`: intermediate CSV and PDF files, kept for inspection.

Deliverables (report, CSV, JSON, digest) are generated in French by default, in English with `--lang en`; console messages stay in French. The pipeline is documented in [Methodology.md](Methodology/Methodology.md), available in English and French.

### Example output

The [`Result/Example_EN/`](Result/Example_EN/) directory contains a complete set of deliverables: PDF report, CSV export, digest and canonical JSON ([French version](Result/Exemple_FR/)).

All data in this example is entirely fictional, except the ransomware context (share of victims by sector and region), taken from a real Ransomware.live snapshot. The organization, assets, vulnerabilities, threat profiles, and attack scenarios have been invented solely to demonstrate the final output. They do not represent an assessment of any real organization and must not be interpreted as verified security findings.

## Key features

- **Passive discovery**: subdomains from Certificate Transparency, DNS resolution, services and banners reported by Shodan.
- **Services entrusted to third parties**: assets served by a CDN or a platform (Cloudflare, Shopify…) are flagged as third party and handled through supplier management; CVEs seen on the provider's edge servers are kept as information, outside the analysis.
- **Email**: domain authentication (SPF, DMARC, DKIM) and a plain answer to "can someone send email in your name?".
- **Observed ransomware activity**: claims targeting the domain and how much the sector and region are targeted (Ransomware.live), which adjusts the organized crime profile by one step at most.
- **Vulnerability qualification**: potential CVEs for reported versions, prioritized by EPSS, CVSS, age and service criticality.
- **Rule-based attack scenarios**: illustrative narratives derived from CVSS vectors and exposed services.
- **Threat modeling**: threat profiles from configurable matrices (sector, size, region), inspired by EBIOS RM.
- **Mitigation guidance**: security practices ranked by risk, efficacy and feasibility.
- **Indicative quantification**: cost of an incident, expected annual loss (favourable, central and unfavourable scenarios) and return on investment (ROI) of each measure, with every assumption shown and adjustable. Simulated orders of magnitude, no actuarial value.
- **NIS2 and ISO 27001 references**: each measure is linked to the points of NIS2 Article 21(2) and to ISO/IEC 27001:2022 Annex A controls it contributes to. Indicative only: not a compliance assessment.
- **Configurable**: ports, services, attack mappings, measures and matrices are CSV files in `Parameters/`.

## Installation

Python 3.10 or later.

```bash
git clone https://github.com/Or1un/Exposia/ && cd Exposia
pip install -r requirements.txt
chmod +x run_pipeline.sh
```

WeasyPrint needs system libraries (Pango). See its [installation guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html).

### API keys

```bash
cp config.example.yaml config.yaml && chmod 600 config.yaml
```

Set `api_keys.shodan`, `api_keys.nvd` and, for the ransomware component, `api_keys.ransomware_live`, or use the `SHODAN_API_KEY`, `NVD_API_KEY` and `RANSOMWARE_LIVE_API_KEY` environment variables (they take precedence). On a virtual machine shared folder (VirtualBox `vboxsf`), `chmod` has no effect: prefer environment variables or install Exposia outside the share.

- Without a Shodan key, the vulnerability scan is skipped (asset discovery only).
- Without an NVD key, analysis takes about 6 s per CVE instead of 0.7 s. [Free key](https://nvd.nist.gov/developers/request-an-api-key).

`config.yaml` is excluded from the repository by `.gitignore`. Keys are never passed on the command line.

## Usage

```bash
./run_pipeline.sh -d example.com
```

| Option | Effect |
|---|---|
| `--lang fr\|en` | Language of the deliverables (default: `fr`). An existing campaign can be rendered in the other language without a new collection: `--skip-discovery --skip-mitigation --skip-threat --lang en` |
| `--secteur`, `--taille`, `--zone` | Organization profile for threat modeling, so the run asks nothing (values: `./run_pipeline.sh --help`, English labels accepted too: `Healthcare`, `SME`, `Western_Europe`); any value left out is asked for |
| `--skip-threat` | Skip threat modeling |
| `--skip-quantify` | Skip the indicative financial quantification (part 5 of the report: simulated orders of magnitude of the expected annual loss, by scenario, and loss reduction per measure), computed by default |
| `--skip-email` | Skip email authentication (D1.2) |
| `--skip-cti` | Skip the ransomware CTI component (C0, D1.3) |
| `--cti-sync` | Update the CTI database without asking |
| `--name <name>` | Company name, for claims without a domain (repeatable) |
| `--skip-discovery --skip-mitigation` | Regenerate the report from existing data |
| `--resolve-ips` | Resolve IPs without a vulnerability scan |
| `--clean` | Remove intermediate PDFs |
| `--continue-on-error` | Keep going if a stage fails |
| `--events` | Write progress events (JSON Lines) to `Result/<name>/data/events.jsonl` for a tool that drives Exposia: steps, loop progress, raw and consolidated counters, per-phase snapshots, source status; format in `Modules/exposia_events.py` |

`./run_pipeline.sh --help` lists every option.

## How it works

1. **D1.1**: discover subdomains and IPs, then services and CVEs; compute exposure and domain-level scores.
2. **D1.2**: read the email authentication setup (SPF, DMARC, DKIM) in public DNS and derive findings on possible domain spoofing.
3. **D1.3**: look up in a local database (Ransomware.live, synced by C0) whether the domain is among the victims claimed by a ransomware group; binary result, no effect on criticality.
4. **D2**: associate each finding (D1.1 exposures, D1.2 email findings) with mitigation measures and rank them.
5. **D3**: model relevant threat profiles from contextual inputs and matrices.
6. **Q1**: estimate orders of magnitude of loss (per incident and per year) and the ROI of measures, from the declared profile.
7. **R modules**: generate and assemble the PDF report, the CSV export and the canonical JSON, computed by the same functions as the report.

Modules exchange CSV and JSON files, so each stage can be inspected and rerun on its own. **Only D1.1, D1.2 and C0 access external services** (D1.2: DNS queries only; C0: CTI database sync, sending nothing about the analysed domain); the later stages work on the collected data.

Scoring combines EPSS, CVSS, vulnerability age and service criticality. **It is not an official CVSS score.** The weights and thresholds are design choices, not industry standards or statistically validated measures.

Each finding is labeled according to its epistemic status: observed (source-reported data), inferred (such as a potential CVE match based on a reported version), estimated (heuristic scores or classifications), modeled (scenarios and threat profiles), or recommended (mitigation measures). A potential vulnerability is not a confirmed one, and a modeled scenario is not an incident. Details, algorithms and per-module notes are in [Methodology.md](Methodology/Methodology.md).

## Data sources

Exposia queries these services at run time, with your own keys. No third-party data is redistributed with the repository. You remain responsible for complying with each service's terms. The requests sent and the data shared with each service are listed in [Methodology.md](Methodology/Methodology.md).

- [crt.sh](https://crt.sh) and [Cert Spotter](https://sslmate.com/certspotter): certificate transparency
- [Shodan](https://www.shodan.io): exposed services (data © Shodan). Shodan reports what it has already collected; Exposia does not scan ports.
- [NVD](https://nvd.nist.gov): CVSS scores. *This product uses the NVD API but is not endorsed or certified by the NVD.*
- [EPSS](https://www.first.org/epss) (FIRST): exploitation probability
- [CVE](https://www.cve.org): CVE® is a registered trademark of The MITRE Corporation
- [CVSS](https://www.first.org/cvss): property of FIRST.Org, Inc., used with permission. Exposia's score is not an official CVSS score.
- [ExploitDB](https://gitlab.com/exploit-database/exploitdb) and [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub): public exploit references and proof-of-concept links. Exposia downloads ExploitDB's public index to match CVEs; it does not download exploit code or proof-of-concept payloads.
- [Ransomware.live](https://www.ransomware.live) (PRO API, optional): victims claimed by ransomware groups, mirrored in a local database (C0); used to check whether the domain is among claimed victims (D1.3) and, aggregated by sector and region over 12 months, to adjust the organized crime profile by one step at most (D3). Without a key, the local copy is not synced: the ransomware component uses an existing copy, or is reported as not assessed.
- Public DNS (system resolver): the domain's MX, SPF, DMARC and DKIM records (D1.2); no connection to mail servers.
- Threat taxonomy inspired by [EBIOS RM](https://cyber.gouv.fr) (ANSSI), with no affiliation or endorsement.

## Limitations

- **Passive reading**: Exposia sees what sources publish (certificates, DNS, Shodan), at a point in time. No result is not proof of no risk.
- **Potential false positives**: CVEs are inferred from advertised versions; a backported fix can make them wrong. Confirm on the host.
- **Providers**: only CDNs and platforms listed in `Parameters/cdn_ranges.csv` are recognized; another provider can inflate the counts.
- **Design choices**: weights, thresholds, threat matrices and quantification conventions are expert judgements, open to calibration, not standards.
- **Declared profile**: threats and amounts depend on the sector, size and region entered; an inaccurate profile changes those parts.
- **KEV is an accelerator, not a clearance**: a CVE in CISA's catalog is raised to Critical, but a CVE missing from it is not deemed unexploited.
- **No substitute for a professional assessment**: not a penetration test, an audit or a compliance assessment.

## Contributing

Issues and pull requests are welcome!

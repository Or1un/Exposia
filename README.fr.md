# Exposia

🇬🇧 [English version](README.md)

**Exposia transforme un nom de domaine en une vue structurée de son exposition cyber externe, avec des scénarios d'attaque illustratifs et des actions de remédiation priorisées. Son approche est déterministe, fondée sur des règles explicites, sans analyse générée par IA.**

Il collecte des données publiques de façon passive, applique une méthodologie documentée et produit un rapport PDF pour les décideurs, ainsi qu'un export CSV pour les analystes. La méthodologie est explicite et documentée : les principaux paramètres métier sont configurables, et les formules de score, hypothèses et limites peuvent être examinées.

Exposia sert à la sensibilisation à la sécurité et à l'aide à la décision. Ce n'est ni un outil de test d'intrusion ni un audit exhaustif.

> **Usage responsable.** N'évaluez que des domaines qui vous appartiennent ou pour lesquels vous disposez d'une autorisation explicite. La reconnaissance passive interroge tout de même des services tiers, et la résolution DNS peut atteindre indirectement les serveurs de noms faisant autorité du domaine. Les rapports décrivent l'exposition d'une organisation réelle : traitez-les comme confidentiels.

## Ce que vous obtenez

Pour chaque domaine, un dossier `Result/<nom>/` (`<nom>` est le domaine enregistré sans son suffixe, par exemple `example` pour `example.com`) contenant :

- `Rapport_Final_*.pdf` (`Final_Report_*.pdf` en anglais) : la lecture stratégique, pour les décideurs, en une vingtaine de pages. Une synthèse qui va droit au but (niveau d'exposition, vulnérabilités, attaquants, coût d'un incident, priorité), puis cinq parties : menaces, actifs, risques, mesures, quantification ;
- `Exposia_*_presentation.csv` : le détail technique, une ligne par exposition × CVE (logiciel annoncé, hébergement, récit d'attaque, mesures, ROI), complété des constats de messagerie et des CVE signalées sur les frontaux d'un fournisseur ;
- `Exposia_*_results.json` : les résultats canoniques pour d'autres outils : chiffres de synthèse, « En clair » du rapport, données des visuels et catalogues des hôtes, expositions, scénarios, mesures et acteurs, avec des codes stables plutôt que des libellés ([schéma](schema/results.schema.json)) ;
- `Exposia_*_digest.md` : la même analyse condensée pour un assistant IA (Markdown, environ trois fois plus compact que le CSV) ;
- `data/` : fichiers CSV et PDF intermédiaires, conservés pour examen.

Les livrables (rapport, CSV, JSON, digest) sont générés en français par défaut, en anglais avec `--lang en` ; les messages de la console restent en français. Le pipeline est décrit dans [Methodologie.md](Methodology/Methodologie.fr.md).

### Exemple de rendu

Le dossier [`Result/Exemple_FR/`](Result/Exemple_FR/) contient un exemple complet des livrables : rapport PDF, export CSV, digest et JSON canonique ([version anglaise](Result/Example_EN/)).

Toutes les données de cet exemple sont entièrement fictives, à l'exception du contexte ransomware (part des victimes par secteur et par zone), tiré d'un instantané réel de Ransomware.live. L'organisation, les actifs, les vulnérabilités, les profils de menace et les scénarios présentés ont été inventés uniquement pour illustrer le rendu final. Ils ne correspondent à aucune analyse d'une organisation réelle et ne doivent pas être interprétés comme des résultats de sécurité vérifiés.

## Fonctionnalités principales

- **Découverte passive** : sous-domaines issus de la transparence des certificats, résolution DNS, services et bannières signalés par Shodan.
- **Services confiés à des tiers** : les actifs servis par un CDN ou une plateforme (Cloudflare, Shopify…) sont signalés comme tiers et traités par la gestion du fournisseur ; les CVE vues sur ses frontaux sont conservées comme information, hors analyse.
- **Messagerie** : authentification du domaine (SPF, DMARC, DKIM) et réponse simple à « peut-on envoyer des emails en votre nom ? ».
- **Activité ransomware observée** : revendications visant le domaine et ciblage du secteur et de la zone (Ransomware.live), qui ajuste d'un cran au plus le profil du crime organisé.
- **Qualification des vulnérabilités potentielles** : rapprochement des versions annoncées avec des CVE, puis priorisation selon l'EPSS, le CVSS, l'âge de la vulnérabilité et la criticité du service. Un seuil minimal de sévérité s'applique lorsqu'une référence d'exploit public est identifiée ; cette règle est configurable et peut conduire à une surestimation si la preuve de concept ne correspond pas à la version concernée ou n'est pas exploitable dans le contexte observé.
- **Scénarios d'attaque fondés sur des règles** : récits illustratifs dérivés des vecteurs CVSS et des services exposés.
- **Modélisation des menaces** : profils de menace issus de matrices configurables (secteur, taille, zone), inspirés d'EBIOS RM.
- **Recommandations de remédiation** : bonnes pratiques de sécurité classées selon le risque, l'efficacité et la faisabilité.
- **Quantification indicative** : coût d'un incident, perte annuelle attendue (scénarios favorable, central et défavorable) et retour sur investissement (ROI) de chaque mesure, avec toutes les hypothèses affichées et ajustables. Ordres de grandeur simulés, sans valeur actuarielle.
- **Repères NIS2 et ISO 27001** : chaque mesure est reliée aux points de l'article 21, paragraphe 2, de NIS2 et aux mesures de l'annexe A de l'ISO/IEC 27001:2022 auxquels elle contribue. Correspondances indicatives, qui ne valent pas évaluation de conformité.
- **Configurable** : ports, services, correspondances d'attaque, mesures et matrices sont des fichiers CSV dans `Parameters/`.

## Installation

Python 3.10 ou supérieur.

```bash
git clone https://github.com/Or1un/Exposia/ && cd Exposia
pip install -r requirements.txt
chmod +x run_pipeline.sh
```

WeasyPrint nécessite des bibliothèques système (Pango). Voir son [guide d'installation](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html).

### Clés API

```bash
cp config.example.yaml config.yaml && chmod 600 config.yaml
```

Renseignez `api_keys.shodan`, `api_keys.nvd` et, pour la brique ransomware, `api_keys.ransomware_live`, ou utilisez les variables d'environnement `SHODAN_API_KEY`, `NVD_API_KEY` et `RANSOMWARE_LIVE_API_KEY` (elles sont prioritaires). Sur un dossier partagé de machine virtuelle (VirtualBox `vboxsf`), `chmod` est sans effet : préférez les variables d'environnement ou installez Exposia hors du partage.

- Sans clé Shodan, la découverte des sous-domaines et la résolution DNS restent disponibles, mais l'analyse des services et des CVE fondée sur Shodan est ignorée.
- Sans clé NVD, l'analyse prend environ 6 s par CVE au lieu de 0,7 s. [Clé gratuite](https://nvd.nist.gov/developers/request-an-api-key).

`config.yaml` est exclu du dépôt par `.gitignore`. Les clés ne sont jamais passées en ligne de commande.

## Utilisation

```bash
./run_pipeline.sh -d example.com
```

| Option | Effet |
|---|---|
| `--lang fr\|en` | Langue des livrables (défaut : `fr`). Une campagne existante se rend dans l'autre langue sans nouvelle collecte : `--skip-discovery --skip-mitigation --skip-threat --lang en` |
| `--secteur`, `--taille`, `--zone` | Profil de l'organisation pour la modélisation des menaces, pour un run sans aucune saisie (valeurs : `./run_pipeline.sh --help`, libellés anglais acceptés aussi : `Healthcare`, `SME`, `Western_Europe`) ; une valeur omise est demandée au clavier |
| `--skip-threat` | Ignore la modélisation des menaces |
| `--skip-quantify` | Ignore la quantification financière indicative (partie 5 du rapport : ordres de grandeur simulés de la perte annuelle attendue, par scénario, et réduction de perte par mesure), calculée par défaut |
| `--skip-email` | Ignore l'authentification de la messagerie (D1.2) |
| `--skip-cti` | Ignore la brique CTI ransomware (C0, D1.3) |
| `--cti-sync` | Met à jour la base CTI sans poser de question |
| `--name <nom>` | Raison sociale, pour les revendications sans domaine (répétable) |
| `--skip-discovery --skip-mitigation` | Régénère le rapport à partir des données existantes |
| `--resolve-ips` | Résout les IP sans analyse de vulnérabilités |
| `--clean` | Supprime les PDF intermédiaires |
| `--continue-on-error` | Continue si une étape échoue |
| `--events` | Écrit les événements de progression (JSON Lines) dans `Result/<nom>/data/events.jsonl`, pour un outil qui pilote Exposia : étapes, avancement des boucles, compteurs bruts et consolidés, instantanés par phase, état des sources ; format dans `Modules/exposia_events.py` |

`./run_pipeline.sh --help` liste toutes les options.

## Fonctionnement

1. **D1.1** : découvre les sous-domaines et les IP, puis les services et les CVE ; calcule les scores par exposition et pour le domaine.
2. **D1.2** : lit dans le DNS public la configuration d'authentification de la messagerie (SPF, DMARC, DKIM) et en tire des constats d'usurpation possible du domaine.
3. **D1.3** : cherche dans une base locale (Ransomware.live, synchronisée par C0) si le domaine figure parmi les victimes revendiquées par un groupe de ransomware ; résultat binaire, sans effet sur la criticité.
4. **D2** : associe chaque constat (expositions de D1.1, constats messagerie de D1.2) à des mesures de remédiation et les classe.
5. **D3** : modélise les profils de menace pertinents à partir d'éléments de contexte et de matrices.
6. **Q1** : chiffre des ordres de grandeur de perte (par incident et par an) et le ROI des mesures, à partir du profil déclaré.
7. **Modules R** : génèrent et assemblent le rapport PDF, l'export CSV et le JSON canonique, calculé par les mêmes fonctions que le rapport.

Les modules échangent des fichiers CSV et JSON : chaque étape peut être examinée et relancée seule. **Seuls D1.1, D1.2 et C0 accèdent à des services externes** (D1.2 : requêtes DNS seulement ; C0 : synchronisation de la base CTI, sans rien transmettre sur le domaine analysé) ; les étapes suivantes travaillent sur les données collectées.

Le score combine l'EPSS, le CVSS, l'âge de la vulnérabilité et la criticité du service. **Ce n'est pas un score CVSS officiel.** Les pondérations et les seuils sont des choix de conception, ni des standards du secteur ni des mesures validées statistiquement.

Chaque constat est étiqueté selon son statut épistémique : observé (donnée rapportée par une source), déduit (par exemple une CVE potentielle associée à une version annoncée), estimé (scores ou classifications heuristiques), modélisé (scénarios et profils de menace) ou recommandé (mesures de remédiation). Une vulnérabilité potentielle n'est pas une vulnérabilité confirmée, et un scénario modélisé n'est pas un incident. Le détail, les algorithmes et les notes par module sont dans [Methodologie.md](Methodology/Methodologie.fr.md).

## Sources de données

Exposia interroge ces services à l'exécution, avec vos propres clés. Aucune donnée tierce n'est redistribuée avec le dépôt. Vous restez responsable du respect des conditions de chaque service. Les requêtes émises et les données transmises à chaque service sont listées dans [Methodologie.md](Methodology/Methodologie.fr.md).

- [crt.sh](https://crt.sh) et [Cert Spotter](https://sslmate.com/certspotter) : transparence des certificats
- [Shodan](https://www.shodan.io) : services exposés (données © Shodan). Shodan restitue ce qu'il a déjà collecté ; Exposia ne scanne aucun port.
- [NVD](https://nvd.nist.gov) : scores CVSS. *This product uses the NVD API but is not endorsed or certified by the NVD.* (Ce produit utilise l'API NVD mais n'est ni approuvé ni certifié par le NVD.)
- [EPSS](https://www.first.org/epss) (FIRST) : probabilité d'exploitation
- [CVE](https://www.cve.org) : CVE® est une marque déposée de The MITRE Corporation
- [CVSS](https://www.first.org/cvss) : propriété de FIRST.Org, Inc., utilisé avec autorisation. Le score d'Exposia n'est pas un score CVSS officiel.
- [ExploitDB](https://gitlab.com/exploit-database/exploitdb) et [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) : références d'exploits publics et liens vers des preuves de concept. Exposia télécharge l'index public d'ExploitDB pour faire correspondre les CVE ; il ne télécharge ni code d'exploit ni charge utile de preuve de concept.
- [Ransomware.live](https://www.ransomware.live) (API PRO, optionnelle) : victimes revendiquées par les groupes de ransomware, recopiées dans une base locale (C0) ; sert à vérifier si le domaine figure parmi les victimes revendiquées (D1.3) et, agrégées par secteur et par zone sur 12 mois, à ajuster d'un cran au plus le profil du crime organisé (D3). Sans clé, la copie locale n'est pas synchronisée : la brique ransomware utilise une copie existante, ou est signalée comme non évaluée.
- DNS public (résolveur du système) : enregistrements MX, SPF, DMARC et DKIM du domaine (D1.2) ; aucune connexion aux serveurs de messagerie.
- Taxonomie des menaces inspirée d'[EBIOS RM](https://cyber.gouv.fr) (ANSSI), sans affiliation ni approbation.

## Limites

- **Lecture passive** : Exposia voit ce que publient les sources (certificats, DNS, Shodan), à date. Une absence de résultat n'est pas une preuve d'absence de risque.
- **Faux positifs possibles** : les CVE sont déduites des versions annoncées ; un correctif rétroporté peut les rendre fausses. À confirmer sur l'hôte.
- **Fournisseurs** : seuls les CDN et plateformes listés dans `Parameters/cdn_ranges.csv` sont reconnus ; un autre fournisseur peut gonfler le décompte.
- **Choix de conception** : pondérations, seuils, matrices de menace et conventions de la quantification sont des jugements d'expert, ouverts au calibrage, pas des standards.
- **Profil déclaratif** : menaces et montants dépendent du secteur, de la taille et de la zone saisis ; un profil inexact change ces parties.
- **KEV accélère, sans disculper** : une CVE du catalogue CISA passe en Critical, mais une CVE absente n'est pas réputée non exploitée.
- **Ne remplace pas une évaluation professionnelle** : ni test d'intrusion, ni audit, ni évaluation de conformité.

## Contribuer

Les issues et pull requests sont les bienvenues!

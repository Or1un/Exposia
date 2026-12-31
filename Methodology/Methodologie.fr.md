# Méthodologie

Ce document explique **comment Exposia raisonne** : l'architecture du pipeline, les choix d'algorithmique, puis chaque module, avec son rôle, ses entrées et sorties, sa logique et ses limites. Le code reste la référence ; ici on donne les clés pour le lire et le critiquer.

Exposia produit un rapport de **sensibilisation sans analyste** : il décrit l'exposition d'une organisation vue d'Internet, la hiérarchise, et propose des bonnes pratiques. Ce n'est ni un test d'intrusion ni un audit.

## Vocabulaire : six statuts d'information

Chaque information du rapport relève d'un de ces statuts. Ils sont rangés selon leur **distance à l'observation initiale**, c'est-à-dire selon les transformations que l'information a subies (rapprochement, calcul, modèle, choix, convention). Ce n'est pas une échelle de confiance : chaque statut a ses propres forces et ses propres limites.

| Statut | Définition | Exemples dans Exposia | Origine |
|---|---|---|---|
| **Observé** | une donnée relevée telle quelle auprès d'une source | un sous-domaine découvert, une résolution DNS, un enregistrement SPF, DMARC ou DKIM publié, un service signalé par une source, les valeurs CVSS et EPSS publiées | D1.1, D1.2 |
| **Déduit** | une conclusion tirée d'un fait observé | une CVE associée à une version annoncée dans une bannière | D1.1 (Shodan) |
| **Estimé** | un calcul ou une présomption | la qualification et la criticité globale (§3), la nature interne/externe présumée, le niveau de la messagerie | D1.1, D1.2, D2 |
| **Modélisé** | un scénario construit à partir de règles et de matrices | un scénario d'attaque (§3.2), un profil de menace (D3) | D1.1, D3 |
| **Recommandé** | une action proposée | une mesure de mitigation | D2 |
| **Simulé** | un ordre de grandeur calculé à partir de conventions | la perte annuelle attendue, la réduction de perte d'une mesure (partie 5) | Q1 |

**Deux niveaux pour une même valeur.** Une valeur publiée est observée, mais ce qu'elle exprime peut être lui-même une estimation faite par sa source. Un score EPSS est observé (Exposia le reprend tel que FIRST le publie), alors que la probabilité d'exploitation qu'il représente est une estimation de FIRST ; de même, un score CVSS est observé, alors que la gravité qu'il décrit est une évaluation. Exposia ne retouche jamais ces valeurs : il les combine (§3.1), et c'est ce calcul qui relève du statut « estimé ».

Deux conséquences. D'abord, chaque statut a ses limites propres, qui ne se réduisent pas à un degré de confiance : une donnée observée peut être incomplète ou dépassée (Shodan restitue ce qu'il a déjà collecté, à sa date) ; une CVE déduite peut être un faux positif (correctif rétroporté) ; une criticité estimée dépend de pondérations modifiables ; un scénario modélisé est un cas type et non un incident ; une mesure recommandée peut être très solidement fondée, mais reste une bonne pratique et non un correctif prouvé ; une simulation est entièrement reproductible tout en dépendant d'hypothèses fragiles. Ensuite, le rapport rend ces statuts lisibles : « nature présumée », scénarios « types », mesures présentées comme bonnes pratiques, montants présentés comme ordres de grandeur simulés.

## 1. Principes de conception

| Principe | Ce que ça change concrètement |
|---|---|
| **Passif** | Aucune requête d'exploitation ni scan de ports. Les sources sont les certificats publiés, le DNS public, Shodan, NVD, EPSS, ExploitDB et PoC-in-GitHub. |
| **Étages découplés** | Les modules communiquent par fichiers (CSV, JSON) dans `Result/<campagne>/data/`, jamais par appels entre eux. Un étage peut être relancé seul. |
| **Connaissance hors du code** | Ports, services, chemins d'attaque, mesures, plages de CDN et matrices de menaces sont des CSV éditables dans `Parameters/`. Adapter Exposia, c'est éditer des fichiers. |
| **Déterminisme** | À données identiques, résultat identique : tris stables, aléa initialisé par une empreinte (§3.1). Les sources externes évoluent, pas le calcul. |
| **Non destructif** | Les PDF intermédiaires sont conservés (`--clean` les supprime) ; la vue CSV finale est écrite dans un nouveau fichier. |
| **Une seule source de vérité** | Chemins (`exposia_paths`), clés API (`exposia_config`), console (`exposia_ui`) et thème PDF (`R0_report_theme`) sont centralisés. |
| **Honnêteté du rapport** | Les scénarios sont dits « types », la classification interne/externe « présumée », les CVE « déduites des versions annoncées ». |

### Accessible, adossé au détail

Exposia associe volontairement une vue d'ensemble du risque et l'accès aux constats sous-jacents. Le PDF offre une lecture concise, orientée décision, de la surface d'attaque externe ; l'export CSV conserve le détail nécessaire pour examiner chaque exposition, ses vulnérabilités, ses scénarios et ses mesures de mitigation.

La note globale est une aide à la priorisation, pas un substitut à l'examen des constats critiques. Ce compromis est voulu : rendre une évaluation de sécurité accessible suppose d'abstraire, sans retirer la possibilité d'investiguer les données.

## 2. Architecture

```
                 Parameters/  (CSV : ports, chemins, mesures, matrices de menace, CVSS, CTI, quantification)
                      │
 COLLECTE (seules étapes réseau)
   C0   synchronisation CTI ──► base CTI locale (Ransomware.live, 3 ans glissants)
   domaine ──► D1.1 découverte ──► Exposia_<domaine>.csv, run_summary.json, software.csv
           └─► D1.2 messagerie ──► email_auth.json (DNS : MX, SPF, DMARC, DKIM)
                      │
 ANALYSE (hors ligne, sur les fichiers collectés)
   D1.3 revendications ransomware (base CTI) ──► observed_threat.json
   D2   plan de mesures ──► Exposia_<domaine>.csv enrichi, plan de mesures priorisé
   D3   menaces (profil déclaré + base CTI, ajustement borné) ──► threat_analysis_strict_*.csv
   Q1   quantification ──► quantification.json
                      │
 RESTITUTION          ▼
   R5 couverture · R7 avant-propos · R6 synthèse · R1 menaces · R2 actifs · R3 risques
   R4 mesures · R14 quantification · R8 4ᵉ de couverture          (PDF intermédiaires)
                      ▼
   R9 assemblage ◄── R11 sommaire ──► Rapport_Final_*.pdf
   data/ ──► R13 → Exposia_<domaine>_results.json ──► R12 → Exposia_<domaine>_digest.md
         └─► R10 → Exposia_<domaine>_presentation.csv   (dernière étape : synthèse console)
```

**Ordre d'exécution.** C0 → D1.1 → D1.2 → D1.3 → D2 → D3 → Q1 → R5, R7, R1, R2, R3, R4, R14, R6, R8 → R9 (avec R11) → R13 → R12 → R10. La synthèse (R6) est générée après les parties qu'elle résume ; R9 la place en tête du rapport. C0 et D1.3 sont ignorés avec `--skip-cti`, D1.2 avec `--skip-email`, Q1 et R14 avec `--skip-quantify`.

**Fil conducteur de données.** D1.1 écrit un fichier de travail `Exposia_<domaine>.csv` au format *explosé* : une exposition, N récits d'attaque, N mesures de mitigation, soit une ligne par combinaison. D2 l'enrichit sur place (idempotent : relancé, il reconstitue les lignes de base avant de recommencer). Les modules R le lisent sans jamais le modifier. R13 écrit le JSON canonique avec les mêmes fonctions que les parties du rapport ; R12 condense ce JSON pour un assistant IA ; R10 ré-agrège le fichier de travail en une vue lisible (une ligne par exposition × CVE) et affiche la synthèse du run, en dernière étape.

**Dossier de campagne.** La racine de `Result/<campagne>/` ne contient que les livrables (PDF, CSV de présentation, JSON canonique, digest). Tout le reste est dans `data/` : fichiers de travail, `run_summary.json`, caches, et `campaign.json`, qui enregistre le domaine propriétaire du dossier (pour que `x.fr` n'écrase jamais la campagne de `x.com`).

**Le tag, pivot sémantique.** Les récits d'attaque (`Ports_to_attack.csv`, étapes CVSS) et les mesures (`mitigation_measures.csv`) ne se connaissent pas : ils partagent des *tags* (`acces_non_authentifie`, `vol_donnees_sensibles`…). Un tag sans mesure laisserait un scénario sans réponse ; chaque tag utilisé doit donc avoir au moins une mesure au catalogue.

**Interactivité.** Seule D3 a besoin d'une saisie : le profil de l'organisation (secteur, taille, zone), passé par `--secteur`, `--taille`, `--zone` ; une valeur omise est demandée au clavier, et refusée sans terminal. Les valeurs acceptées sont celles des matrices, listées par `--help`. La note ASM n'est jamais saisie : elle vient de D1.1, et D3 s'arrête si elle manque. `--skip-threat` saute l'étape.

## 3. Algorithmes transverses

### 3.1 Qualification d'une exposition

Chaque ligne (exposition, éventuellement avec une CVE) reçoit une qualification **Critical, High, Medium ou Low**. Quatre cas :

| Service connu | CVE | Calcul |
|---|---|---|
| oui | oui | `base × multiplicateur de service`, puis planchers exploit, EPSS et KEV |
| non | oui | `base` seule, puis planchers exploit, EPSS et KEV |
| oui | non | criticité du service seule : CRITIQUE ou HAUTE → Medium ; MOYENNE ou FAIBLE → Low |
| non | non | Low (score 0,1) |

```
base = 0,60 × EPSS + 0,25 × (CVSS / 10) + 0,15 × exp(−âge / 8)
```

- `âge` : années écoulées depuis l'année de la CVE (plancher du facteur : 0,05).
- Multiplicateur de service : CRITIQUE 1,3 ; HAUTE 1,1 ; MOYENNE 1,0 ; FAIBLE 0,8. Score plafonné à 1.
- Seuils : **Critical ≥ 0,75 ; High ≥ 0,55 ; Medium ≥ 0,35 ; sinon Low.**

*Pourquoi cette pondération.* EPSS, la probabilité d'exploitation observée, pèse le plus : une faille 9,8 jamais exploitée est moins urgente qu'une faille 8,1 exploitée à grande échelle. CVSS mesure la gravité, l'âge ajoute un léger poids aux failles récentes. Ces poids sont un **choix de conception, pas un standard**, à valider sur des cas réels.

**Plancher « exploit public ».** Une CVE pour laquelle au moins un exploit public est référencé (ExploitDB ou PoC-in-GitHub) n'est jamais qualifiée sous un plancher qui dépend de sa gravité : **High si CVSS ≥ 7, Medium sinon** (un CVSS inconnu compte pour 0). Le plancher relève une qualification, il ne l'abaisse jamais, et ne s'applique qu'aux lignes portant une CVE.

*Pourquoi ce plancher.* L'existence d'un exploit public est un fait observé, alors que l'EPSS est une estimation. Sans ce plancher, une faille ancienne et critique, exploitable clé en main mais à EPSS bas, pouvait finir en Low (par exemple CVSS 9,8, EPSS 0,02, CVE de 2016 sur un service HAUTE : score 0,33). Elle n'avait alors qu'un récit et aucune mesure. Le plancher est conditionné au CVSS pour ne pas porter en High une faille mineure dotée d'un simple PoC (par exemple CVSS 4,2, EPSS 0,002, un exploit référencé). Les règles sont réglables (`EXPLOIT_FLOOR_RULES` dans `exposia_scoring.py`) ; une liste vide désactive le plancher.

**Plancher « EPSS ».** Une CVE absente du KEV dont l'EPSS dépasse **10 %** est au moins **High**. L'EPSS pèse déjà 60 % de la formule : ce plancher ne rattrape que les CVE que le CVSS ou l'âge tirent vers le bas alors que l'activité observée est réelle (sur les jeux de test, une CVE sur trente : EPSS 0,198, Medium → High).

**Plancher « KEV ».** Une CVE inscrite au catalogue de la CISA des vulnérabilités activement exploitées (*Known Exploited Vulnerabilities*) est une urgence : l'exploitation est constatée, pas estimée. Elle est **Critical**, sauf une élévation de privilèges isolée, qui est **High** :

| Condition (CVE du KEV) | Plancher |
|---|---|
| vecteur réseau ou adjacent (`AV:N`, `AV:A`), ou vecteur inconnu | Critical |
| portée modifiée (`S:C`) : évasion de conteneur ou d'hyperviseur, quel que soit le vecteur | Critical |
| vecteur local ou physique sur un service de criticité CRITIQUE (administration, base de données…) | Critical |
| vecteur local ou physique, et une CVE de vecteur réseau exposée sur le même hôte (IP) : chaînage | Critical |
| autres cas : vecteur local ou physique, portée inchangée, service non critique, aucune porte d'entrée réseau | High |

*Pourquoi cette nuance.* Exposia regarde le périmètre depuis Internet : une élévation de privilèges suppose un premier accès. Elle reste Critical dès que ce premier accès est plausible (CVE réseau sur l'hôte), que la machine est sensible, ou que la faille franchit une frontière de sécurité. Les deux planchers relèvent une qualification, ne l'abaissent jamais, et s'ajoutent au plancher exploit. Le KEV est un accélérateur, **jamais un certificat d'innocuité** : une CVE absente du catalogue n'est pas réputée non exploitée. Règles et seuils : `Modules/exposia_scoring.py`.

### 3.2 Récit d'attaque : trois étapes, un plafond

Le récit d'une CVE suit le vecteur CVSS et se lit en trois phrases : **Reconnaissance → Exploitation → Impact**.

1. *Reconnaissance* : composante AV (réseau, adjacent, local…) → `CVSS_step1.csv`.
2. *Exploitation* : combinaison AC + PR + UI → `CVSS_step2.csv`. Pour une complexité élevée (AC:H), le texte précise que l'attaque suppose des circonstances favorables (position d'interception, course critique, configuration) : c'est le sens de AC:H, et il vaut aussi bien pour Terrapin (interception) que pour regreSSHion (course critique).
3. *Impact* : triplet C/I/A → `CVSS_step3.csv`, avec une criticité ; si le Scope est modifié (S:C), `CVSS_step3_attenuation.csv` ajoute un niveau.

Chaque étape fournit un texte et des tags. En plus du récit de la CVE, le service exposé reçoit des **scénarios génériques** (type PORT) tirés de `Ports_to_attack.csv`. Le nombre de récits est plafonné par qualification :

| Qualification | Récits par exposition |
|---|---|
| Critical | 3 |
| High | 2 |
| Medium | 1 |
| Low | 1 si CVE, sinon 0 |

Un récit CVE passe en premier, les scénarios PORT complètent. Ils sont choisis par un tirage **déterministe** : la graine est une empreinte MD5 des métadonnées de l'exposition (et non `hash()`, randomisé à chaque processus). Deux exécutions donnent donc les mêmes scénarios.

**Chaque exposition produit au moins une ligne.** Quand aucun récit n'est disponible, l'exposition est conservée sans récit (type `NONE`). C'est le cas d'un Low sans CVE, mais aussi d'un service connu sans CVE dont le port n'a pas de chemin d'attaque dans `Ports_to_attack.csv`. Elle reste ainsi visible dans l'inventaire des actifs et dans les décomptes du rapport.

### 3.3 Criticité globale du domaine

Une note unique, affichée en couverture et transmise à D3 comme note ASM :

```
score = (0,4 × CVSS moyen + 0,3 × EPSS moyen × 10 + 0,2 × ln(1 + exploits) + 0,1 × qualification moyenne × 10)
        × (1 + 0,05 × ln(1 + services par IP)) × (1 + 0,05 × ln(1 + vulnérabilités par IP))
```

Poids de qualification : Critical 1,0 ; High 0,7 ; Medium 0,4 ; Low 0,1. Seuils : **< 3 Low ; < 6 Medium ; < 9 High ; ≥ 9 Critical.**

La note est une moyenne, donc un actif critique y est dilué. **Plancher : dès qu'une exposition est Critical, la note globale n'est jamais inférieure à High.**

### 3.4 Scénarios et chiffres du rapport

Un **scénario** est un couple (CVE ou service, texte d'attaque). La synthèse annonce le nombre de scénarios *distincts* ; la colonne « Scénarios applicables » de chaque actif compte ceux qui le concernent, et leur somme peut dépasser le total : un même scénario générique concerne plusieurs actifs. La CVE fait partie de la clé d'unicité : deux CVE au texte identique restent deux scénarios.

### 3.5 Des métriques de lecture, pas une vérité absolue

CVSS, EPSS, KEV et la note d'Exposia sont des **grilles de lecture** : chacune répond à une question différente et aucune ne tranche seule.

| Métrique | Ce qu'elle dit | Ce qu'elle ne dit pas |
|---|---|---|
| CVSS | la gravité technique d'une faille | si elle est exploitée, ni si elle compte dans *votre* contexte |
| EPSS | une probabilité d'exploitation estimée | une exploitation constatée |
| KEV (CISA) | une exploitation constatée dans la nature | l'exposition de votre système, ni les failles pas encore cataloguées |
| Note Exposia | un ordre de lecture pour le périmètre | un niveau de risque réel |

Le volume de CVE publiées augmente, ce qui rend le filtrage plus nécessaire et plus fragile. Exposia combine donc CVSS et EPSS (§3.1), relevés par trois planchers : « exploit public », EPSS et **KEV**. Ce dernier fait remonter une exposition sur la preuve d'exploitation et non sur l'estimation ; son absence ne vaut pas absence d'exploitation.

## 4. Modules de données (D)

### D1.1 : découverte et qualification

| | |
|---|---|
| **Entrée** | un domaine ; `services_list.csv`, `Ports_to_attack.csv`, `CVSS_step*.csv` ; clés API facultatives |
| **Sortie** | `Exposia_<domaine>.csv`, `run_summary.json` (criticité globale, métriques), fichiers intermédiaires (`resultats_shodan.csv`, `cve_identifies.csv`…) |

**Découverte.** crt.sh (journaux de transparence des certificats) donne les noms ; Cert Spotter prend le relais s'il ne répond pas. Un cache local évite de réinterroger crt.sh, qui limite le débit par IP et bloque en cas d'abus (le module gère les erreurs 429 et attend). Les noms sont nettoyés : jokers (`*.`), caractères invalides, hors du domaine. Chaque nom est résolu en DNS.

**Services et CVE.** Shodan, par IP, donne les ports ouverts et les CVE annoncées dans les bannières. Ces CVE sont **déduites des versions logicielles** : un correctif rétroporté peut les rendre fausses. Pour chaque CVE : CVSS et vecteur depuis NVD, EPSS depuis FIRST, exploits publics depuis ExploitDB (index téléchargé une fois par run) et PoC-in-GitHub. Les liens d'exploit sont dédoublonnés, pour que le nombre d'exploits d'une CVE corresponde au décompte d'exploits uniques du rapport. Sans clé NVD, la limite de 5 requêtes par 30 s impose environ 6 s par CVE ; avec une clé, 0,7 s.

**Sources indépendantes.** EPSS, PoC-in-GitHub et ExploitDB sont interrogés séparément : la panne de l'un n'efface jamais les données des autres. Une CVE est toujours conservée ; une source indisponible laisse simplement son champ vide (EPSS à `#N/A`, ou aucun lien d'exploit de cette source). Un bilan par source est affiché en fin de recherche. À noter : un EPSS manquant compte pour 0 dans la qualification (§3.1) et retire la ligne du calcul de la note globale (§3.3).

**Frontaux de CDN.** Derrière un CDN, les IP résolues sont celles des frontaux du fournisseur, partagées par tous ses clients. Les ports qu'ils ouvrent (2052, 2053, 2082, 2086, 8080, 8443, 8880…) et les CVE qu'y signale Shodan décrivent le CDN, pas l'organisation ; sans traitement, ils gonflaient le décompte des services (catégories « non catégorisé » ou « P2P » fantaisistes) et, par le volume, le classement des mesures. Une IP est reconnue comme frontal de CDN si elle appartient à une plage, ou à un AS, listé dans `Parameters/cdn_ranges.csv` (colonnes `Fournisseur;Plage`, la plage étant un réseau ou un numéro d'AS). L'ASN vient de la réponse Shodan déjà collectée, sans requête supplémentaire ; il couvre les adresses absentes des listes publiées (adresses apportées par un client du CDN, dites *BYOIP*, résolveur public). Pour un sous-domaine servi par un CDN, D1.1 ne garde qu'**une exposition par port web standard (80, 443)**, sans CVE, rattachée à une IP représentative (la plus petite, IPv4 d'abord). La colonne `Hosting` vaut alors `CDN <fournisseur>`, sinon `Direct`. Le bilan (sous-domaines et frontaux concernés) est inscrit dans `run_summary.json`. Ce qui reste visible est ce qui dépend de l'organisation : l'application servie derrière le CDN.

**Services confiés à des tiers.** Un sous-domaine servi par un CDN ou une plateforme (SaaS, boutique hébergée : Shopify a été ajouté à `cdn_ranges.csv`) relève d'un prestataire : l'organisation n'en corrige pas les logiciels, elle en encadre la sécurité. D2 réduit ces lignes à une par exposition (`collapse_third_party`), avec le type de chemin `THIRD_PARTY`, sans récit d'attaque, et les rattache à la mesure **MIT-SUPPLY-001** (encadrer la sécurité des services confiés à des tiers ; NIS2 point d, ISO 5.19, 5.20, 5.23). La partie 2 les signale par un badge « Tiers » ; le digest les regroupe à part.

**Logiciel détecté.** Pendant la collecte Shodan, D1.1 écrit `software.csv` (`IP Address;Port;Product;Version`) lorsque la bannière nomme un produit. Le PDF ne l'affiche pas (couche stratégique) ; l'export CSV (colonnes `product`, `version`), le JSON (`exposures[].software`) et le digest le reprennent. Un champ vide n'est pas une preuve d'absence de logiciel : la bannière peut être muette.

**CVE des frontaux du fournisseur.** Les CVE que Shodan signale sur un frontal de CDN ne sont pas attribuées à l'organisation : souvent déduites de bannières partagées par tous les clients, elles décrivent le fournisseur, qui les corrige seul. Depuis la v19, D1.1 les écarte dès la collecte (ni recherche d'exploit ni appel NVD) et les inscrit dans `cdn_cves.csv`. Elles restent une **information fournisseur** : `provider_cves` dans le JSON (1.6.0), une section et une ligne sous MIT-SUPPLY-001 dans le digest (2.7.0), des lignes `PROVIDER_CVE` sans qualification dans l'export CSV, et une demi-phrase sous la matrice des actifs (partie 2). Elles ne comptent ni dans la qualification, ni dans le niveau global, ni dans les scénarios, ni dans la quantification ; elles justifient de demander au fournisseur son délai de correction (risque de chaîne d'approvisionnement, NIS2 21(2)(d)).

**Adresses particulières.** Un sous-domaine peut résoudre vers une adresse qui n'est pas un actif exposé de l'organisation (`Modules/exposia_addresses.py`) : une **adresse privée** ou non routable (10/8, 172.16/12, 192.168/16, 100.64/10, loopback, lien local) publiée dans le DNS public, injoignable depuis Internet mais révélatrice du plan d'adressage interne (constat Low, hôte classé interne) ; ou l'**adresse publique d'un tiers** listée dans `Parameters/special_addresses.csv` (résolveurs DNS publics : 1.1.1.1, 8.8.8.8, 9.9.9.9…), où Shodan décrit le tiers et non l'organisation. Ni l'une ni l'autre n'est envoyée à Shodan ni ne crée d'exposition ; `Hosting` vaut `Private` ou `Third-party <opérateur>`, et le rapport les liste à part (partie 2, « Adresses particulières »).

**Décompte des IP.** « Adresses IP » désigne les **IP publiques hébergées en direct**. Les IP privées publiées dans le DNS, les IP de tiers et les frontaux de CDN (avec le nombre de sous-domaines servis) sont comptés à part, dans le rapport, le digest, le JSON (`summary.counts`) et la console.

**Classification interne/externe.** Une *présomption* fondée sur des mots-clés du sous-domaine (`admin`, `dev`, `staging`…), des ports et des services d'ordinaire internes. Affichée comme « nature présumée », elle ne pondère plus le score, mais elle ordonne la matrice des actifs (partie 2 : les services présumés sensibles passent en tête). Les interfaces de conteneurs et d'orchestration en font partie : services `kubelet`, `kubernetes`, `etcd`, `docker` et ports 2375, 2376, 2379, 2380, 6443, 10250, 10255. Sans elles, une API kubelet exposée passait derrière les applications web dont le nom contient `adm` ou `staging`. Ces critères sont pour l'instant codés en dur dans D1.1 (`INTERNAL_SUBDOMAIN_KEYWORDS`, `INTERNAL_SERVICE_KEYWORDS`, `INTERNAL_PORTS`) ; ils ont vocation à devenir une colonne de `services_list.csv`, pour rester dans la logique « connaissance hors du code ».

**Choix à retenir.** D1.1, D1.2 et C0 (synchronisation de la base CTI) sont les seuls modules qui accèdent au réseau ; tout ce qui suit est calculé hors ligne à partir de leurs fichiers. Le détail des requêtes est au §7.

### D1.2 : authentification de la messagerie

| | |
|---|---|
| **Entrée** | le domaine ; `email_auth_rules.csv` (constats), `email_dkim_selectors.csv` (sélecteurs DKIM courants) |
| **Sortie** | `email_auth.json` (statuts, enregistrements, constats, erreurs) ; source `email_dns` ajoutée à `run_summary.json` |

**Ce qui est lu.** Trois enregistrements publics disent qui a le droit d'envoyer des emails au nom d'un domaine : **SPF** (serveurs autorisés), **DKIM** (signature des messages) et **DMARC** (sort des messages qui échouent). D1.2 les lit dans le DNS, par requêtes passives (`dnspython`, résolveur du système) : SOA, MX et TXT du domaine, TXT de `_dmarc.<domaine>`, TXT des domaines inclus par le SPF, TXT de `<sélecteur>._domainkey.<domaine>` pour les sélecteurs courants. Aucune connexion aux serveurs de messagerie. Le domaine évalué est le domaine enregistré (`www.exemple.co.uk` → `exemple.co.uk`), celui dont la politique DMARC couvre les sous-domaines.

**Une absence de résultat n'est pas une preuve.** Chaque requête est classée : réponse, réponse négative du DNS (le nom ou l'enregistrement n'existe pas : *absent*), ou échec (délai dépassé, SERVFAIL : *indéterminé*). Seule une réponse négative fonde un constat d'absence. Avant tout, D1.2 lit le SOA du domaine : si le résolveur ne sait pas répondre pour la zone (résolveur filtré, hors ligne, qui répond NXDOMAIN à tout), aucun constat n'est produit et la messagerie est « non évaluée ». Si SPF ou DMARC seulement n'a pas pu être lu, le résultat est partiel : le niveau affiché est un minimum. DKIM : le sélecteur d'un domaine n'est pas publié ; ne rien trouver parmi les sélecteurs courants laisse DKIM « non déterminé », jamais « absent ».

**Constats.** Les règles sont dans `Parameters/email_auth_rules.csv` : un code par constat, avec sa sévérité, son tag et ses textes FR / EN (constat, recommandation). Les seuils (10 requêtes DNS pour le SPF, 1 024 et 2 048 bits pour les clés DKIM) sont dans `exposia_scoring.py`.

| Contrôle | Constats (sévérité de départ) |
|---|---|
| SPF | absent (High ; Medium pour un domaine sans MX) ; plusieurs enregistrements (High) ; `+all` (Critical) ; `?all` (High) ; ni `all` ni `redirect` (Medium) ; `~all` (Low) ; plus de 10 requêtes DNS (Medium) ; `ptr` (Low) ; terme inconnu (Medium) |
| DMARC | absent (High ; Medium sans MX) ; plusieurs enregistrements ou invalide (High) ; `p=none` (Medium) ; `pct` < 100 (Medium) ; `p=quarantine` (Low) ; `sp=none` (Medium) ; sans `rua` (Low) |
| DKIM | clé RSA < 1 024 bits (High) ; < 2 048 bits (Low) ; mode test `t=y` (Low) |

Un domaine sans MX (ou à MX nul) ne reçoit pas d'email ; il doit néanmoins être verrouillé (`v=spf1 -all`, `p=reject`), sinon il sert à usurper. **Niveau de la messagerie** = constat le plus sévère ; aucun constat sur un domaine entièrement évalué : Low. Ce niveau est l'indice « usurpation » du JSON canonique (§5) ; il ne modifie pas la criticité technique du domaine (§3.3) ni la note ASM lue par D3.

**Fournisseur d'envoi absent du SPF.** `Parameters/email_senders.csv` (`Fournisseur;SPF;RUA;DKIM`) liste des plateformes d'envoi courantes (Brevo, Mailchimp, SendGrid, Mailjet, Postmark, Zoho, Amazon SES, SparkPost) avec leur inclusion SPF, leur domaine de rapports DMARC et leurs sélecteurs DKIM distinctifs. Quand un indice (adresse `rua`, sélecteur DKIM trouvé) révèle une plateforme que le SPF n'autorise pas, le constat `SENDER_NOT_IN_SPF` (Low) est émis : durcir la politique DMARC bloquerait alors ses envois légitimes. Seuls des sélecteurs propres à un fournisseur sont retenus, pour éviter les faux positifs.

### C0 et D1.3 : menace observée (revendications de ransomware)

| | |
|---|---|
| **Entrée** | base locale `Parameters/CTI/ransomware_live.sqlite` (remplie par C0), concordances `sector_concordance.csv` et `country_zone.csv` |
| **Sortie** | `observed_threat.json` (revendications ; D3 y ajoute le contexte) ; source `ransomware_live` dans `run_summary.json` |

**Base locale (C0).** `Modules/C_CTI/C0_cti_sync.py` est le seul module de la brique à accéder au réseau : il recopie depuis Ransomware.live (API PRO) les victimes revendiquées des 3 dernières années, mois calendaire par mois calendaire, puis écrit les matrices observées M1.2 (secteurs) et M7.2 (zones). La base n'est jamais versionnée. Le pipeline vérifie son état sans réseau (`--check`) et propose de l'initialiser ou de la mettre à jour (`--cti-sync` pour le faire sans question). Aucune information sur le domaine analysé n'est transmise à la source.

**Revendications (D1.3), règle binaire.** D1.3 cherche dans la base locale, sans réseau, les victimes dont le domaine enregistré est celui analysé, et celles dont le nom normalisé correspond (raison sociale donnée par `--name`, sinon nom tiré du domaine) sans domaine connu. Fenêtre : exactement 3 ans avant la date de la base. Trois issues : **revendication sur le domaine** (avertissement en tête de la synthèse), **correspondance possible sur le nom seul** (à vérifier, homonymie possible), **aucune revendication** (ce n'est pas une preuve). Une revendication n'est pas un incident confirmé : elle ne modifie aucune criticité. C'est l'indice « menace observée » du JSON canonique, sans niveau.

**Contexte (D3), hors indice.** Sur les 12 derniers mois, D3 calcule la part des victimes du secteur et de la zone de l'organisation, en déduit un niveau observé (seuils `CTI_M1_LEVELS`, `CTI_M7_LEVELS`) et ajuste d'**un cran au plus** la seule ligne « Crime organisé » de M1 et de M7, au-delà de `CTI_MIN_SAMPLE` victimes et si la concordance de secteur l'autorise. Ce contexte reste une analyse : il éclaire le profil de menace (partie 1), il n'entre pas dans l'indice.

### D2 : plan de mitigation

| | |
|---|---|
| **Entrée** | `Exposia_<domaine>.csv`, `email_auth.json` (D1.2, facultatif), `mitigation_measures.csv` |
| **Sortie** | le même fichier enrichi ; `mitigation_prioritization_enhanced.csv` ; `email_auth_mitigations.csv` (constat messagerie → mesures) ; compteur dans `run_summary.json` |

**Sélection.** Les mesures sont retrouvées par tag, puis filtrées selon la qualification de l'exposition :

| Qualification | Priorités retenues | Types retenus |
|---|---|---|
| Critical | toutes | préventif, détectif, curatif |
| High | CRITIQUE, HAUTE | préventif + une seule détective |
| Medium | CRITIQUE, HAUTE | préventif |
| Low | aucune (sauf socle CVE) | aucun (sauf socle CVE) |

Une vulnérabilité est traitée selon **sa propre** qualification. Un périmètre qui ne compte que du Low est traité comme Medium, pour proposer tout de même quelques bonnes pratiques. Le niveau Medium est volontairement restreint : un tag sans mesure à ce niveau est couvert par les niveaux supérieurs, ce qui garde le plan lisible. Les doublons de mesure sont retirés.

**Constats messagerie.** D2 agrège les constats de D1.2 avec les expositions de D1.1. Un constat n'a ni port ni CVE : il porte un tag (`usurpation_email_dmarc`…) relié aux mesures `MIT-EMAIL-*` par la même chaîne tag → mesure, et il est filtré selon sa sévérité comme une exposition (tableau ci-dessus). Il n'est pas écrit dans `Exposia_<domaine>.csv`, qui reste la liste des expositions réseau : ses mesures entrent dans le classement (colonne `email_findings` de la priorisation) et le lien constat → mesures est écrit dans `email_auth_mitigations.csv`. Les sévérités des constats comptent dans le niveau de traitement global (périmètre « tout Low »). Sans `email_auth.json`, D2 se comporte exactement comme avant.

**Socle CVE.** Une ligne qui porte une CVE ne reste jamais sans mesure. Si le filtrage n'en retient aucune (CVE qualifiée Low, ou CVE sans tags parce qu'elle n'a qu'un vecteur CVSS v2 ou pas de données NVD), elle reçoit la mesure de gestion des correctifs (`MIT-VULN-001`). Corriger une CVE, c'est d'abord mettre à jour le logiciel. La liste est réglable (`CVE_BASELINE_MITIGATION_IDS` dans D2) ; un identifiant absent de `mitigation_measures.csv` est signalé et ignoré. Les scénarios génériques (PORT) et les expositions sans CVE ne sont pas concernés.

**Catalogue.** `mitigation_measures.csv` compte 196 mesures : 118 préventives, 70 détectives et 8 curatives. Six mesures curatives de résilience (`MIT-RESIL-001` à `006` : sauvegardes hors ligne et immuables, plan de reprise, reconstruction des serveurs, mode dégradé, réponse à incident, gestion d'une fuite de données) répondent aux impacts les plus lourds (`infection_malware`, `compromission_infrastructure`, `compromission_serveur`, `deni_service`, `compromission_donnees`, `exfiltration_donnees`). Comme toute mesure curative, elles ne sont proposées que pour une exposition Critical. La colonne `Efficacité` (Élevée, Moyenne, Faible) donne l'effet attendu d'une mesure, selon une grille de jugement d'expert :

| Efficacité | Règle | Exemples | Effectif |
|---|---|---|---|
| Élevée | supprime l'exposition ou bloque directement une classe d'exploitation | désactiver un service ou un accès anonyme, MFA, correctifs automatisés, requêtes préparées, liste blanche d'exécution, cloisonnement, anti-DDoS, DMARC à p=reject, sauvegardes hors ligne | 37 |
| Moyenne | réduit la probabilité ou l'impact sans fermer l'exposition | durcissement, RBAC, chiffrement, WAF, SIEM, IDS, plan de reconstruction | 122 |
| Faible | apporte de la visibilité ou de l'hygiène, sans effet direct sur l'exposition | inventaire, bannières neutres, pages d'erreur génériques, veille de réputation, simulation d'hameçonnage, rapports DMARC | 37 |

**Classement des mesures.**

```
composite  = risque × efficacité × faisabilité
  risque      : Critical 4, High 3, Medium 2, Low 1
  efficacité  : priorité CRITIQUE 4, HAUTE 3, MOYENNE 2, FAIBLE 1
  faisabilité : difficulté Faible 4, Moyen 3, Élevé 2, Très élevé 1
exposition = (sous-domaine, port, CVE, constat messagerie)
score final = composite maximal × ln(1 + expositions distinctes) × (1 + 0,1 × (types d'attaque − 1))
```

Le **niveau** d'une mesure est fixé par l'exposition la plus grave qu'elle traite ; la **couverture** (nombre d'expositions distinctes) départage. Deux choix, corrigés après un test réel :

- *Expositions distinctes, pas lignes.* Le fichier de travail est explosé (une ligne par récit, par IP, par mesure). Compter les lignes faisait gagner les mesures génériques appliquées à un service répliqué (CDN, round-robin DNS). L'IP ne fait pas partie de la clé : un sous-domaine servi par plusieurs adresses reste une exposition.
- *Maximum, pas moyenne.* La moyenne diluait une mesure traitant une CVE critique parmi des CVE mineures, et favorisait une mesure générique appliquée à beaucoup d'expositions moyennes. Sur le cas réel, une mesure de sensibilisation sans vulnérabilité associée passait devant la gestion des correctifs, alors qu'une CVE critique exploitée était exposée.

La colonne `avg_composite_score` de `mitigation_prioritization_enhanced.csv` garde son nom pour compatibilité mais contient le composite maximal ; `exposure_count` donne le nombre d'expositions distinctes.

*Efficacité du catalogue et efficacité du classement.* Le classement ci-dessus n'utilise pas la colonne `Efficacité` : son terme « efficacité » reste la priorité de la mesure, pour que l'ordre des mesures ne change pas. La colonne `Efficacité` sert à la quantification indicative (étape prévue après le prisme réglementaire), où elle fixe la réduction de fréquence (mesure préventive) ou de durée d'arrêt (mesure curative ; moitié de l'effet pour une mesure détective).

### D3 : modélisation des menaces

| | |
|---|---|
| **Entrée** | secteur, taille, zone (options ou saisie) ; note ASM (D1.1) ; matrices `Threat_matrices/M1..M7` |
| **Sortie** | `threat_analysis_*.csv`, une ligne par motivation retenue, avec `Score_Acteur` |

Inspirée de la taxonomie d'EBIOS RM : 8 sources de risque (Étatique, Crime organisé, Terroriste, Activiste, Officine, Amateur, Vengeur, Malveillant), 6 motivations. Pour chaque acteur :

1. **M1** : pertinence de l'acteur pour le secteur ; « Not relevant » l'exclut.
2. **M2** : niveau de motivation de l'acteur, pour chacune des 6 motivations.
3. **M3** : ressources de l'acteur selon la motivation.
4. **M4** : motivation × ressources → pertinence de la menace.
5. Seules les motivations « Very relevant » et « Quite relevant » sont **conservées** ; sans motivation retenue, l'acteur disparaît.
6. Score : `Score_Acteur = Σ (pertinence M1 × motivation × pertinence M4) × (M5 / 3) × (M6 / 3) × (M7 / 3)`.

Les matrices M5 (note ASM), M6 (taille) et M7 (zone) pondèrent de « Négligeable » (0) à « Très élevé » (5) ; 3 est neutre. Une pondération nulle annule le score et retire l'acteur.

Niveaux (lus par R1) : **Critique ≥ 300 ; Élevé ≥ 120 ; Modéré ≥ 40 ; sinon Faible.** Ces seuils ont été calibrés sur la distribution des 7 424 couples acteur/profil possibles ; à recalibrer si les matrices évoluent.

*Les matrices sont des jugements d'expert, modifiables, pas des mesures statistiques.*

### Q1 : quantification financière indicative

| | |
|---|---|
| **Entrée** | profil (secteur, taille) et indice de surface technique dans `run_summary.json` ; mesures du plan (D2) ; `Parameters/Quantification/*.csv` ; type, efficacité, difficulté et tags des mesures (`mitigation_measures.csv`) |
| **Sortie** | `quantification.json` : trois calculs, sensibilité, hypothèses retenues, valeur des mesures ; statut **simulé** |

Module calculé **par défaut**, hors ligne, désactivable par `--skip-quantify`. Il traduit l'exposition en **ordre de grandeur financier** pour éclairer un arbitrage, sans prétendre mesurer. Avec `--skip-quantify`, une quantification restée d'un run précédent est retirée ; un échec de Q1 n'arrête pas le pipeline.

**Modèle.** Perte annuelle attendue (ALE) classique, inspirée de FAIR, sur trois scénarios **exclusifs**, pour qu'aucun incident ne soit compté deux fois : rançongiciel (chiffrement, avec ou sans exfiltration), fuite de données (exfiltration sans chiffrement), indisponibilité (arrêt d'origine cyber hors rançongiciel).

```
perte journalière = chiffre d'affaires (ou budget) ÷ base de jours du secteur
rançongiciel      = perte journalière × part dépendante du SI × durée d'arrêt + reprise + forfait données × facteur du secteur × 0,6
fuite de données  = reprise + forfait données × facteur du secteur
indisponibilité   = perte journalière × part dépendante du SI × durée d'arrêt + reprise
fréquence         = min(taux de base(taille, scénario) × multiplicateur(indice de surface technique), 0,90)
ALE               = Σ perte par incident × fréquence
```

Multiplicateur : Low 0,8 ; Medium 1,0 ; High 1,3 ; Critical 1,6. Pas de multiplicateur KEV séparé : une CVE du KEV fait déjà passer l'exposition en Critical. Le taux de base ne dépend que de la taille : le secteur pèse déjà dans la perte par incident. Une revendication de rançongiciel reste signalée à part, hors calcul. Pour les secteurs sans chiffre d'affaires (Gouvernement, Éducation, Défense), le budget de fonctionnement sert de référence et la perte se lit comme une perte de service public valorisée.

**Trois calculs déterministes**, sans tirage aléatoire : favorable (valeurs basses), central (valeurs centrales), défavorable (cumul des hypothèses hautes, un pire cas *dans* le modèle et non une probabilité). Chaque calcul se refait à la calculatrice depuis le tableau des hypothèses. **Sensibilité** : chaque paramètre est poussé seul à sa valeur haute ; sa part rapporte la hausse obtenue à la somme des hausses de toutes les hypothèses (« part de la sensibilité totale », arrondie à 5 points ; les effets croisés entre hypothèses n'y sont pas répartis) ; on affiche les trois plus influentes.

**Valeur d'une mesure**, sur l'ALE central et isolément (les valeurs ne s'additionnent pas). Le lien mesure → scénario passe par les tags (`tag_scenario.csv`) ; les tags de reconnaissance et d'usurpation de messagerie n'y sont pas reliés (la fraude par usurpation sera un scénario à part). Une mesure préventive réduit la fréquence de ses scénarios, une mesure curative la perte d'exploitation et la reprise, une mesure détective la perte d'exploitation et les coûts liés aux données avec la moitié de l'effet d'une curative. L'ampleur suit la colonne `Efficacité` (`measure_effects.csv`). Le coût de mise en œuvre est approché par la difficulté et la taille (`acs_costs.csv`), puis étalé sur `cost_years` ans (3 par convention, `model_constants.csv`) pour être comparé à une perte annuelle. Depuis la v12, les mesures sont présentées par **rapport réduction / coût annuel** (« ×1,4 » ; central = mode ÷ mode, bas = min ÷ max, haut = max ÷ min) : une aide au choix entre mesures, pas un verdict. Un rapport sous ×1 dit seulement que, dans ce modèle, la perte évitée seule ne justifie pas la mesure ; la valeur nette (réduction moins coût annuel) reste dans le JSON.

**Affichage.** Montants arrondis à deux chiffres significatifs (8 420 € → 8 400 € ; 3 874 000 € → 3,9 M€), en k€ et M€ au-delà de 10 000 € ; les hypothèses restent affichées telles que saisies et le JSON garde les montants exacts. Les montants affichés sont recalculés dans la langue du rendu.

**Paramètres.** Toutes les valeurs de `Parameters/Quantification/` sont des conventions Exposia ou des ordres de grandeur publics, avec leur origine : `size_profile.csv` (chiffre d'affaires, reprise et forfait données par taille ; bornes de chiffre d'affaires d'après la recommandation 2003/361/CE et le décret 2008-1354), `sector_profile.csv` (base de jours, dépendance au SI, facteur données, durées d'arrêt ; lignes « analogie » à valider), `base_rates.csv`, `measure_effects.csv`, `acs_costs.csv`, `acs_difficulty.csv`, `model_constants.csv`, `tag_scenario.csv`, `sources.csv` (CESIN, Verizon DBIR, IBM Cost of a Data Breach hors perte d'activité, ANSSI).

## 5. Modules de rapport (R)

Chaque partie du rapport suit la **même structure**, pour que le lecteur s'y repère : un encadré « En clair » (l'essentiel en trois phrases), une « Méthodologie » courte, une matrice ou un tableau, puis le détail. La synthèse suffit pour décider ; les parties apportent le détail. Tous les modules partagent le thème de `R0_report_theme` : un changement de style se fait en un seul endroit.

**Langue.** Tous les livrables (PDF, CSV, JSON, digest) sont produits dans la langue du run, le français par défaut, l'anglais avec `--lang en`. Chaque module déclare ses textes fixes dans les deux langues, côte à côte. Les textes des référentiels (récits d'attaque, mesures, indicateurs) sont traduits dans une colonne `<colonne>_EN` voisine de la colonne française, dans les mêmes fichiers de `Parameters/` ; le fichier de travail garde le texte français, remplacé au rendu par sa traduction. Une campagne déjà collectée se rend donc en anglais sans nouvelle collecte. Les codes du JSON canonique ne dépendent pas de la langue ; ses textes et sa table `labels` suivent `run.lang`.

| Module | Rôle | Choix méthodologique |
|---|---|---|
| **R5** couverture | Organisation, domaine, date, criticité globale | La criticité vient de D1.1 (§3.3). |
| **R7** avant-propos | « Ce que ce rapport dit, et ce qu'il ne dit pas » | Texte fixe : il décrit la méthode et ses limites, pas les résultats. |
| **R11** sommaire | Table des matières cliquable | Les numéros de page ne sont connus qu'à l'assemblage : R9 appelle R11 après avoir compté les pages. |
| **R6** synthèse | « De la menace à la mitigation » : trois chaînes acteur → actif → vecteur → mesure | Voir ci-dessous. |
| **R1** partie 1, menaces | Qui attaque, et pourquoi | Classe les acteurs par `Score_Acteur` (D3), avec leur profil (nombre de motivations). À score égal, l'ordre de la matrice M1 départage les acteurs (Étatique, Crime organisé…), et celui de la matrice M2 les motivations d'un même acteur ; R6 applique la même règle. |
| **R2** partie 2, actifs | Quel périmètre est exposé | Sous-domaines, services, catégories ; classification affichée comme « nature présumée ». Section « Messagerie » en fin de partie (D1.2) : état observé de MX, SPF, DMARC et DKIM, constats, recommandations et mesures ; « non évaluée » si le DNS n'a pas répondu. |
| **R3** partie 3, risques | Quels impacts | Top 10 des actifs : qualification, puis impact métier du service (criticité de `services_list.csv`), puis EPSS ; scénarios types ; une carte de scénarios (les deux plus critiques, une CVE du catalogue KEV d'abord à qualification égale) sur le premier actif qui en porte. L'impact départage les actifs sans CVE (EPSS nul) : à qualification égale, un service d'administration critique passe devant une application web. |
| **R4** partie 4, mitigation | Que faire concrètement | Mesures présentées comme **bonnes pratiques** de sensibilisation : corriger une CVE, c'est mettre à jour le logiciel, et le rapport le dit en tête de partie. |
| **R8** quatrième de couverture | Clôture, confidentialité | Même fond que la couverture : les deux forment une paire. |
| **R9** assemblage | Fusion des PDF, numérotation, signets | Ordre fixe ; couverture et quatrième exclues de la numérotation ; PDF sources conservés par défaut. |
| **R10** vue présentation | Livrable CSV lisible | Une ligne par exposition × CVE : qualification la plus élevée du groupe, récits dédupliqués, mesures repliées (nombre, IDs, priorité maximale). |
| **R12** digest IA | Markdown pour un assistant IA | Lit uniquement le JSON canonique : mêmes chiffres, même ordre des expositions, mêmes scénarios et même classement des mesures que le rapport. Hiérarchique (actif → service → CVE), dédoublonné (chaque récit et chaque mesure décrits une fois, puis cités), avec le statut de chaque information et la règle de qualification générée depuis `exposia_scoring`. Les valeurs d'origine externe sont contrôlées contre un format strict avant d'être écrites. |
| **R13** JSON canonique | Résultats pour d'autres outils | `Exposia_<domaine>_results.json`, calculé par les mêmes fonctions que les parties du rapport (mêmes chiffres et mêmes « En clair » par construction). Codes stables plutôt que libellés ; catalogues des hôtes, expositions (sous-domaine, port), scénarios, mesures et acteurs, cités par identifiant ; sources de collecte reprises de D1.1 et D1.2. Trois indices lus séparément, sans score consolidé (`summary.indices`) : surface technique (criticité D1.1), usurpation (messagerie D1.2), menace observée (revendication de ransomware, binaire, D1.3). Messagerie détaillée dans `impersonation.email_auth`. Format : `schema/results.schema.json` (JSON Schema), version 1.6.0 (ajouts seulement : un document antérieur reste valide ; la 1.2.0 ajoute les repères NIS2 / ISO 27001, `frameworks` et `mitigations[].frameworks` ; la 1.3.0 ajoute `quantification`, null avec `--skip-quantify` ; la 1.4.0 ajoute `quantification.measures[].cost_project` et `ratio`, `cost` devenant le coût annuel étalé ; la 1.5.0 ajoute `exposures[].software` (logiciel et version détectés, ou null) et `threat_chains[].loss_scenario`). |
| **R14** partie 5, quantification | Combien cela pourrait-il coûter ? | Produite par défaut (absente avec `--skip-quantify`). Une page : « En clair » (coût d'un incident, perte annuelle centrale et fourchette, scénario principal, nombre de mesures dont le ROI dépasse ×1), une note discrète « ordres de grandeur simulés », une méthodologie en cinq lignes, les trois mesures au meilleur **retour sur investissement (ROI)** = perte annuelle évitée ÷ coût annuel (mise en œuvre étalée sur `cost_years`), et un rappel des cygnes noirs. Formules, fréquences et pertes par scénario, hypothèses et sensibilité sont dans le digest et l'export CSV (`[ROI ×…]` dans le détail des mesures). La synthèse donne le coût d'un incident et le nombre de mesures complémentaires au ROI supérieur à ×1. |

**Ordre du rapport :** couverture, avant-propos, sommaire, synthèse, parties 1 à 5 (la partie 5, quantification, est absente avec `--skip-quantify`), quatrième de couverture.

**Ligne éditoriale (v13).** Le PDF est la couche stratégique : il affirme et va du général au particulier. La synthèse s'ouvre sur le niveau d'exposition, puis la concentration des vulnérabilités, les attaquants, le coût d'un incident et la mesure prioritaire ; chaque chaîne de menace affiche son coût potentiel par incident (scénario de la quantification déduit du vecteur CVSS : rançongiciel, indisponibilité ou fuite de données) ; les « cygnes noirs » ferment la synthèse. Les parties 1 à 5 ne gardent que l'essentiel : un verdict et un tableau pour l'activité ransomware observée, une réponse « oui / en partie / non » pour la messagerie, les 10 premières lignes des matrices d'actifs et de risques, une carte de scénarios, les 5 premières mesures, une page de quantification. L'avant-propos annonce que le détail technique (CVE, enregistrements, hypothèses, correspondances NIS2 / ISO) est dans l'export CSV et le digest. Le rapport passe d'environ 30 à une vingtaine de pages.

**R6, messagerie.** Une phrase de l'encadré « En clair » renvoie à la section Messagerie de la partie 2 seulement à partir du niveau High (faux emails possibles au nom du domaine) : en dessous, la synthèse reste centrée sur l'essentiel.

**R6, construction des chaînes.** Les trois CVE distinctes les plus critiques (qualification, puis inscription au catalogue KEV, puis EPSS, comme en partie 3). L'acteur est le mieux classé de D3 dont une motivation correspond à l'impact : confidentialité → lucratif ou espionnage, disponibilité → entrave au fonctionnement, intégrité → influence. L'impact reprend le récit de la CVE ; la mesure est une mesure qui la traite (CRITIQUE d'abord), variée d'un scénario à l'autre.

**Un seul ordre de priorité.** Le « Focus sur les mesures prioritaires » de la synthèse reprend les trois premières mesures du classement de D2 (`final_score`), le même que la matrice et la « mesure prioritaire » de la partie 4. Auparavant, il listait les mesures citées dans les chaînes, si bien que la synthèse et la partie 4 ne recommandaient pas la même mesure en premier. Les chaînes, elles, gardent une mesure propre à chaque CVE.

**Repères NIS2 et ISO 27001.** Chaque mesure du catalogue est rattachée, dans `Parameters/frameworks_mapping.csv`, à un ou plusieurs points de l'article 21, paragraphe 2, de la directive NIS2 (UE) 2022/2555 (points a à j) et à une à trois mesures de l'annexe A de l'ISO/IEC 27001:2022. Depuis la v13, le PDF se contente de dire, dans la méthodologie de la partie 4, que les mesures s'inscrivent dans NIS2 (article 21) et l'ISO/IEC 27001 ; le détail par mesure, le nombre de mesures par point NIS2 et les mesures ISO touchées sont dans le JSON, le digest et l'export CSV. Ce prisme est **informatif** : il relie le plan à une démarche existante, sans évaluer la conformité ni l'assujettissement de l'organisation, et un point peu couvert (politiques, fournisseurs, évaluation des mesures) ne s'observe tout simplement pas depuis Internet. La correspondance porte sur la directive plutôt que sur sa transposition française, adoptée en décembre 2026, dont les textes d'application restent à paraître. Les intitulés ISO sont rédigés pour Exposia (`Parameters/frameworks_labels.csv`) : le texte de la norme, protégé, n'est pas reproduit, et les numéros suffisent à s'y reporter.

**Sécurité des rapports.** Toutes les données externes (noms issus des certificats, bannières, textes de CVE) sont échappées avant d'entrer dans le HTML.

## 6. Support

| Fichier | Rôle |
|---|---|
| `run_pipeline.sh` | Orchestrateur : enchaîne les étapes (D1.1, D1.2 → D3, R5 → R9, puis R13, R12, R10), options `--skip-*`, `--continue-on-error`, `--clean`, `--events`, `--lang`. |
| `exposia_paths.py` | Arborescence unique, nom de campagne (domaine enregistré, sans suffixe public), marqueur de propriété `data/campaign.json`. |
| `exposia_scoring.py` | Poids, seuils et planchers de qualification (exploit, EPSS, KEV), niveaux des acteurs : source unique pour D1.1, le rapport et le digest. |
| `exposia_quant.py` | Quantification indicative : lecture de `Parameters/Quantification/`, trois calculs, sensibilité, valeur des mesures, arrondi à deux chiffres significatifs, libellés FR / EN. Fonctions pures, sans réseau. |
| `exposia_frameworks.py` | Correspondances indicatives mesure → NIS2 (article 21, paragraphe 2) et ISO/IEC 27001:2022 (annexe A) : références d'une mesure, nombre de mesures par point pour un plan. |
| `exposia_vocab.py` | Codes stables et libellés FR / EN (sévérités, acteurs, catégories…) pour le rapport et le JSON canonique ; codes des catégories dans `Parameters/service_categories.csv` et `mitigation_categories.csv`. |
| `exposia_i18n.py` | Langue des livrables (`EXPOSIA_LANG`, fixée par `--lang`) : textes fixes, traduction des textes de référentiel par leurs colonnes `_EN`, formats des nombres, pourcentages et dates. |
| `exposia_events.py` | Événements de progression (`--events`, JSON Lines dans `data/events.jsonl`) pour un outil qui pilote Exposia : étapes, avancement des boucles, instantanés de ce que chaque phase de D1.1 a trouvé, état des sources (nouvelles tentatives, erreurs). Inactif sans l'option ; une erreur d'écriture n'arrête jamais le run. Deux familles de chiffres aux noms distincts : les compteurs bruts de la collecte (`count`, domaine racine et frontaux CDN compris) et, une fois les frontaux CDN écartés, les chiffres consolidés (`consolidated`), égaux à ceux du rapport et du JSON canonique. |
| `exposia_cti.py` | Brique CTI ransomware, sans réseau : normalisation des fiches, base locale, revendications (règle binaire) et contexte secteur / zone. |
| `exposia_email.py` | Authentification de la messagerie, sans réseau : évaluation des enregistrements DNS lus par D1.2 (fonctions pures, testées hors ligne) et lecture du résultat pour D2, R2, R6, R12 et R13. |
| `exposia_config.py` | Clés API : variables d'environnement, sinon `config.yaml`. Jamais en argument. |
| `exposia_ui.py` | Affichage console (couleurs, statuts, barres) ; désactivé si la sortie est redirigée. |

## 7. Flux réseau et données transmises

Tout le trafic sortant vient de `D1.1_asset_discovery_assessment.py`, de `D1.2_email_auth.py` (DNS seulement) et de `C0_cti_sync.py` (Ransomware.live, synchronisation de la base CTI ; D1.3 et D3 la lisent hors ligne). Les rapports sont rendus hors ligne : polices embarquées, aucune ressource distante.

### 7.1 Requêtes émises

| Service | Requête | Donnée envoyée | Clé | Rôle |
|---|---|---|---|---|
| **crt.sh** | `GET crt.sh/?q=%25.<domaine>&output=json` (puis `q=<domaine>`) | le domaine | non | sous-domaines |
| **Cert Spotter** | `GET api.certspotter.com/v1/issuances?domain=<domaine>&include_subdomains=true&expand=dns_names` | le domaine | non | secours de crt.sh |
| **DNS** | `getaddrinfo(<sous-domaine>)` | chaque sous-domaine trouvé | non | adresses IP |
| **Ransomware.live (C0)** | `/validate`, `/victims/?year=AAAA&month=M` par mois à mettre à jour | aucune (rien sur le domaine analysé) | oui (API PRO) | victimes revendiquées (miroir de 3 ans) |
| **DNS (messagerie, D1.2)** | `SOA`, `MX`, `TXT <domaine>`, `TXT _dmarc.<domaine>`, `TXT` des domaines inclus par le SPF, `TXT <sélecteur>._domainkey.<domaine>` (une trentaine de sélecteurs courants) | le domaine enregistré | non | SPF, DMARC, DKIM |
| **Shodan** | `api.info()` (test de clé), puis `api.host(<ip>)` par IP | chaque IP | **oui** (`SHODAN_API_KEY` ou `api_keys.shodan`) | ports, bannières, CVE annoncées, ASN |
| **NVD** | `GET services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` | un identifiant CVE | facultative (`NVD_API_KEY` ou `api_keys.nvd`), en en-tête `apiKey` | CVSS, vecteur, description |
| **EPSS (FIRST)** | `GET api.first.org/data/v1/epss?cve=<CVE>` | un identifiant CVE | non | probabilité d'exploitation |
| **PoC-in-GitHub** | `GET poc-in-github.motikan2010.net/api/v1/?cve_id=<CVE>` | un identifiant CVE | non | exploits publics |
| **ExploitDB** | `GET` du fichier `files_exploits.csv` (GitLab), une fois par exécution | rien (téléchargement) | non | correspondance CVE → exploit |
| **KEV (CISA)** | `GET` du catalogue `known_exploited_vulnerabilities.json` (cisa.gov, puis le miroir GitHub de la CISA), au plus une fois par jour | rien (téléchargement) | non | CVE activement exploitées |

Rien d'autre n'est envoyé : ni contenu du rapport, ni nom d'organisation, ni secteur, ni réponses de D3. Les clés ne transitent que vers leur service, jamais en argument de ligne de commande.

### 7.2 Ce que ça implique

- **Pas d'interaction avec les services du périmètre**, sauf les **requêtes DNS** (résolution des sous-domaines, enregistrements de messagerie) : elles passent par votre résolveur et peuvent atteindre les serveurs de noms faisant autorité du domaine. C'est le seul contact, indirect, avec l'infrastructure ciblée. Aucun port n'est sondé, aucune bannière n'est lue en direct : Shodan restitue ce qu'il a déjà collecté.
- **Les tiers apprennent que vous vous intéressez au domaine** : crt.sh et Cert Spotter reçoivent le nom de domaine, Shodan les IP, NVD, EPSS et PoC-in-GitHub les CVE concernées. Tester un périmètre qui n'est pas le vôtre laisse donc des traces chez ces services.
- **Sans clé Shodan**, le scan est ignoré : le rapport contient les sous-domaines et IP, sans CVE. `--resolve-ips` limite l'exécution à la résolution DNS.
- **Sans clé NVD**, l'analyse reste complète mais lente : environ 6 s par CVE (limite publique du service, 5 requêtes par 30 s) contre 0,7 s avec une clé. D1.1 affiche une estimation de durée.
- **Caches locaux** : la liste des sous-domaines (`crtsh_cache_<domaine>.json`) et le catalogue KEV (`kev_cache.json`, 24 h) sont conservés dans `Result/<campagne>/data/` ; ils évitent de réinterroger crt.sh et la CISA à chaque exécution. Sans réseau, un cache KEV périmé est utilisé avec un avertissement ; sans aucun cache, le statut KEV reste inconnu et le plancher KEV n'est pas appliqué.
- **Identification** : NVD reçoit `User-Agent: CVE-Analyzer-Tool/1.0` ; les autres requêtes JSON se présentent avec un agent générique (`Mozilla/5.0`).

### 7.3 Conditions d'utilisation

Exposia n'embarque aucune donnée tierce ; chaque utilisateur interroge les services avec sa propre clé et reste responsable de respecter leurs conditions. Points d'attention :

| Service | À vérifier |
|---|---|
| Shodan | clé personnelle, quotas du plan, restrictions de redistribution des données (non redistribuées par Exposia) |
| NVD | limites de débit, mention obligatoire de non-approbation (reprise dans le README) |
| EPSS | citation de FIRST |
| CVSS | propriété de FIRST ; le score d'Exposia n'est pas un score CVSS officiel |
| crt.sh, Cert Spotter | services gratuits sans garantie ; limitation de débit par IP, la file d'attente est gérée (attente sur 429) |
| ExploitDB, PoC-in-GitHub | données publiques ; liens uniquement dans les rapports |

### 7.4 Usage responsable

Exposia est conçu pour votre propre périmètre ou pour un périmètre pour lequel vous avez une autorisation écrite. Même passive, la collecte relève de la reconnaissance : l'autorisation du propriétaire reste la règle.

## 8. Limites connues

- **Passif et tiers :** les données sont incomplètes et parfois en retard sur la réalité ; une CVE signalée peut être un faux positif.
- **Menace observée :** revendications publiées par les groupes sur leurs sites de fuite (Ransomware.live), non vérifiées ; une victime qui a payé ou n'a pas été publiée n'y figure pas. Fréquences de revendication, pas taux d'attaque. Correspondance par domaine ou par nom : une raison sociale différente du domaine n'est trouvée qu'avec `--name`.
- **Messagerie :** seul le domaine enregistré est évalué (pas chaque sous-domaine). DKIM n'est cherché que parmi des sélecteurs courants : une signature avec un autre sélecteur n'est pas vue. Le constat porte sur la configuration publiée, pas sur ce que font réellement les serveurs destinataires (beaucoup appliquent DMARC, pas tous). Le décompte des requêtes SPF ne suit pas les macros.
- **CDN :** seuls les CDN et plateformes listés dans `cdn_ranges.csv` sont reconnus (Cloudflare et Shopify fournis). Un autre CDN (Akamai, Fastly, CloudFront…) gonfle encore le décompte tant qu'il n'y est pas ajouté, par plage ou par ASN. Une vraie exposition d'origine sur une IP de CDN (rare) serait réduite aux ports 80 et 443.
- **Critères « interne » codés en dur :** les mots-clés et ports qui définissent un service présumé sensible sont dans le code de D1.1, contrairement au reste du référentiel. Les adapter demande de modifier D1.1 tant qu'ils ne sont pas portés dans `services_list.csv`.
- **Classement des mesures :** le maximum fait remonter une mesure liée à une seule exposition grave ; la couverture ne départage qu'ensuite. Une mesure très générique reste haute si elle touche une exposition critique.
- **KEV :** le catalogue de la CISA ne recense que l'exploitation qu'elle a documentée ; une CVE absente n'est pas réputée sûre. Le chaînage ne regarde que le même hôte : une porte d'entrée sur un hôte voisin ne compte pas. Le CVSS v2 n'a pas de portée : pour les CVE anciennes, seul le vecteur s'applique.
- **Plancher exploit :** un exploit public référencé n'est pas toujours fonctionnel (PoC incomplet, mauvaise version) ; le plancher peut donc surclasser une CVE. Le conditionner au CVSS limite l'effet aux failles graves. Le CVSS utilisé est celui que rapporte Shodan, qui peut différer de celui de NVD.
- **Calibrage :** pondérations (0,60 / 0,25 / 0,15), seuils (0,35 / 0,55 / 0,75), plancher exploit (High si CVSS ≥ 7, Medium sinon), plancher EPSS (10 %), plancher KEV et matrices M1..M7 sont des choix de conception, ouverts à validation empirique.
- **Quantification :** illustrative et conventionnelle ; deux organisations de même profil obtiennent des résultats proches. Arrêts courts probablement sous-estimés (perte proportionnelle à la durée), cas non modélisés (rattrapage, pénalités, saisonnalité), efficacité et coût des mesures fixés par jugement d'expert, aucune valeur actuarielle ni assurantielle.
- **Repères NIS2 / ISO 27001 :** correspondances établies par jugement d'expert, mesure par mesure ; une même mesure peut contribuer à plusieurs points et une correspondance ne dit rien du niveau de mise en œuvre.
- **Aide à la décision :** le rapport n'est pas un audit et ne remplace pas un test d'intrusion.

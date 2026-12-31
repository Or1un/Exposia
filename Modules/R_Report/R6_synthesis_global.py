#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Générateur de Rapport Synthèse Globale PDF - Partie 5"""

import csv
from html import escape as esc
import os
import glob
from datetime import datetime
from collections import defaultdict, Counter
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import exposia_paths
import exposia_vocab as vocab
from exposia_ui import ModernUI
import R0_report_theme as report_theme

import copy
import exposia_i18n as i18n
import exposia_email
import exposia_scoring as scoring
import exposia_cti
import exposia_quant
import json
from exposia_i18n import tr

_NA = ('', '#N/A', 'N/A', 'None', 'nan', 'No data')

T = {
    'title_tag': ("Synth&egrave;se globale", "Global summary"),
    'kicker': ("Synth&egrave;se", "Summary"),
    'claim_title': ("Revendication de ransomware", "Ransomware claim"),
    'claim_body': ("Le domaine <b>{domain}</b> figure parmi les victimes revendiqu&eacute;es par un groupe de ransomware sur son site de fuite. Une revendication n'est pas un incident confirm&eacute;, mais elle appelle une <b>v&eacute;rification imm&eacute;diate</b> avec vos &eacute;quipes et, le cas &eacute;ch&eacute;ant, l'activation de votre proc&eacute;dure de gestion de crise.",
                   "The domain <b>{domain}</b> appears among the victims claimed by a ransomware group on its leak site. A claim is not a confirmed incident, but it calls for <b>immediate verification</b> with your teams and, where relevant, activating your crisis management procedure."),
    'possible_title': ("Correspondance possible &agrave; v&eacute;rifier", "Possible match to verify"),
    'possible_body': ("Une victime revendiqu&eacute;e porte un nom proche de votre organisation, sans domaine associ&eacute;&nbsp;: il peut s'agir d'une homonymie. &Agrave; v&eacute;rifier, sans effet sur la criticit&eacute;.",
                      "A claimed victim bears a name close to your organisation, with no associated domain: it may be a namesake. To be verified, with no effect on criticality."),
    'claim_line': ("{date} &middot; groupe {group} &middot; &laquo;&nbsp;{name}&nbsp;&raquo;",
                   "{date} &middot; group {group} &middot; &ldquo;{name}&rdquo;"),
    'claim_src': ("Source&nbsp;: Ransomware.live, base du {snap} (revendications publi&eacute;es par les groupes, non v&eacute;rifi&eacute;es).",
                  "Source: Ransomware.live, database of {snap} (claims published by the groups, not verified)."),
    'title': ("De la menace &agrave; la mitigation", "From threat to mitigation"),
    'method': ("""    <p>Notre d&eacute;marche croise quatre volets compl&eacute;mentaires pour vous donner une vision claire et hi&eacute;rarchis&eacute;e de vos risques&nbsp;:</p>
    <ul>
      <li><b>Threat Modeling</b> &mdash; identification des <b>attaquants les plus cr&eacute;dibles</b> selon votre profil.</li>
      <li><b>Asset Discovery</b> &mdash; cartographie de votre <b>p&eacute;rim&egrave;tre expos&eacute;</b> (sous-domaines, services, ports).</li>
      <li><b>Risk Assessment</b> &mdash; mise en &eacute;vidence des <b>vuln&eacute;rabilit&eacute;s exploitables</b> et des <b>sc&eacute;narios d'attaque types</b>.</li>
      <li><b>Mitigation Plan</b> &mdash; s&eacute;lection et classement des <b>bonnes pratiques</b> les plus utiles.</li>
    </ul>
    <p>Chaque cha&icirc;ne ci-dessous relie une vuln&eacute;rabilit&eacute; prioritaire &agrave; un profil d'attaquant dont les motivations sont compatibles avec les impacts envisag&eacute;s, pour rendre le sc&eacute;nario et la r&eacute;ponse &agrave; y apporter plus concrets.</p>""",
               """    <p>Our approach combines four complementary strands to give you a clear, prioritised view of your risks:</p>
    <ul>
      <li><b>Threat Modeling</b> &mdash; identifying the <b>most credible attackers</b> given your profile.</li>
      <li><b>Asset Discovery</b> &mdash; mapping your <b>exposed perimeter</b> (subdomains, services, ports).</li>
      <li><b>Risk Assessment</b> &mdash; highlighting <b>exploitable vulnerabilities</b> and <b>typical attack scenarios</b>.</li>
      <li><b>Mitigation Plan</b> &mdash; selecting and ranking the most useful <b>good practices</b>.</li>
    </ul>
    <p>Each chain below links a priority vulnerability to an attacker profile whose motivations are consistent with the potential impacts, to make the scenario and the response to it more concrete.</p>"""),
    'cost': ("Co&ucirc;t potentiel&nbsp;: <b>{v}</b> par incident ({sc})", "Potential cost: <b>{v}</b> per incident ({sc})"),
    'swan_ttl': ("Au-del&agrave; du mod&egrave;le&nbsp;: cygnes noirs", "Beyond the model: black swans"),
    'swan': ("Les crises les plus graves naissent d'&eacute;v&eacute;nements qu'aucune hypoth&egrave;se n'anticipe&nbsp;: d&eacute;faillance d'un fournisseur critique, attaques en cascade, crises simultan&eacute;es. Aucun chiffrage ne les borne&nbsp;: la r&eacute;ponse est la <b>continuit&eacute; d'activit&eacute;</b> (plans de reprise, mode d&eacute;grad&eacute;, exercices de crise).",
             "The most serious crises stem from events no assumption anticipates: failure of a critical supplier, cascading attacks, simultaneous crises. No figure bounds them: the answer is <b>business continuity</b> (recovery plans, degraded mode, crisis exercises)."),
    'chains': ("Cha&icirc;nes de menaces", "Threat chains"),
    'no_chain': ("Aucune cha&icirc;ne de menace significative identifi&eacute;e.", "No significant threat chain identified."),
    'focus': ("Focus sur les mesures prioritaires", "Focus on the priority measures"),
    'no_focus': ("Aucune mesure prioritaire associ&eacute;e.", "No associated priority measure."),
    'scenario': ("Sc&eacute;nario", "Scenario"),
    'actor': ("Acteur", "Actor"), 'asset': ("Actif", "Asset"), 'vector': ("Vecteur", "Vector"),
    'mitigation': ("Mitigation", "Mitigation"),
    'good_practice': ("Bonne pratique", "Good practice"),
    'covers_short': ("Couvre {n} vuln.", "Covers {n} vuln."),
    'no_measure': ("Mesure non définie", "Undefined measure"),
    'default_impact': ("il peut compromettre votre système d'information", "the attacker can compromise your information system"),
    'remedy': ("La première mesure consiste à <strong>mettre à jour le logiciel concerné</strong>&nbsp;; "
               "la mesure <strong>{mid}</strong> (&laquo;&nbsp;{measure}&nbsp;&raquo;) "
               "contribue à réduire durablement ce type de risque.",
               "The first measure is to <strong>update the affected software</strong>; "
               "measure <strong>{mid}</strong> (&ldquo;{measure}&rdquo;) helps durably reduce this type of risk."),
    'remedy_update': ("La première mesure consiste à <strong>mettre à jour le logiciel concerné</strong>.",
                      "The first measure is to <strong>update the affected software</strong>."),
    'narr': ("Un acteur de type <strong>{actor}</strong> "
             "(motivation&nbsp;: <strong>{motivation}</strong>) cible <strong>{sub}</strong> "
             "({ip}:{port}). En exploitant la vulnérabilité "
             "<strong>{cve}</strong> sur votre <strong>{cat}</strong>, {impact}. {remedy}",
             "A threat actor of the <strong>{actor}</strong> type "
             "(motivation: <strong>{motivation}</strong>) targets <strong>{sub}</strong> "
             "({ip}:{port}). By exploiting vulnerability "
             "<strong>{cve}</strong> on your <strong>{cat}</strong> service, {impact}. {remedy}"),
}
SEV_TEXT = {'Critical': ('Critique', 'Critical'), 'High': ('Élevé', 'High'),
            'Medium': ('Moyen', 'Medium'), 'Low': ('Faible', 'Low')}

IMPACT_TO_MOTIVATIONS = {
    'C': ['Lucratif', 'Espionnage'],
    'A': ['Entrave au fonctionnement'],
    'I': ['Influence', 'Entrave au fonctionnement'],
}

QUALIF_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
PRIORITY_ORDER = {'CRITIQUE': 0, 'HAUTE': 1, 'MOYENNE': 2, 'FAIBLE': 3}

FOCUS_SIZE = 3


def _float(value, default=0.0):
    try:
        return float(str(value).strip().replace(',', '.'))
    except (TypeError, ValueError):
        return default


def claims_callout_html(data_dir='.'):
    """Encadré de tête : revendication visant le domaine, ou correspondance possible. Vide sinon."""
    doc = exposia_cti.read_observed(data_dir) or {}
    status = exposia_cti.claim_status(doc)
    if status not in ('domain', 'name'):
        return ''
    found = doc['claims']
    strong = status == 'domain'
    shown = [c for c in found if c.get('match') == 'domain'] if strong else found
    lines = ''.join('<li>' + tr(T, 'claim_line', date=esc(str(c.get('published_at') or '—')),
                                group=esc(str(c.get('group') or '?')), name=esc(str(c.get('name') or '')))
                    + '</li>' for c in shown[:3])
    snap = esc(str(doc.get('snapshot') or '')[:10])
    if strong:
        color, title, body = '#D8434C', tr(T, 'claim_title'), tr(T, 'claim_body', domain=esc(str(doc.get('domain') or '')))
    else:
        color, title, body = '#E0A94A', tr(T, 'possible_title'), tr(T, 'possible_body')
    return (f'\n  <div class="callout" style="border-left:4px solid {color}; background:#FFF6F5;">'
            f'<div class="ttl" style="color:{color};">{title}</div><p>{body}</p>'
            f'<ul style="margin:2mm 0 1mm 5mm; font-size:9pt;">{lines}</ul>'
            f'<p style="font-size:8pt; color:#8A90AC;">{tr(T, "claim_src", snap=snap)}</p></div>\n')


T_LEVEL = {
    'line': ("<b>Niveau {lvl}</b>{score}&nbsp;: gravit&eacute; des vuln&eacute;rabilit&eacute;s (CVSS), probabilit&eacute; d'exploitation (EPSS), exploits publics et qualification des expositions. Seuils 3, 6 et 9&nbsp;; une seule exposition critique suffit &agrave; le porter &agrave; &eacute;lev&eacute;.",
             "<b>{lvl} level</b>{score}: severity of vulnerabilities (CVSS), likelihood of exploitation (EPSS), public exploits and qualification of exposures. Thresholds 3, 6 and 9; a single critical exposure is enough to make it high."),
    'score': (" (score {s}/10)", " (score {s}/10)"),
    'line_none': ("<b>Niveau {lvl}</b>&nbsp;: aucune vuln&eacute;rabilit&eacute; connue sur les services expos&eacute;s, donc pas de note de vuln&eacute;rabilit&eacute;s. Une seule exposition critique suffirait &agrave; le porter &agrave; &eacute;lev&eacute;.",
                  "<b>{lvl} level</b>: no known vulnerability on the exposed services, hence no vulnerability score. A single critical exposure would be enough to make it high."),
}


def _global_rating(data_dir='.'):
    """Code du niveau global (run_summary.json de D1.1) : critical, high, medium, low ou None."""
    try:
        with open(os.path.join(data_dir, 'run_summary.json'), encoding='utf-8') as f:
            return vocab.code('severity', json.load(f).get('criticality_rating'))
    except (OSError, ValueError):
        return None


def global_level_html(data_dir='.'):
    """Ligne de justification du niveau global (couverture) : note ASM de D1 et seuils."""
    try:
        with open(os.path.join(data_dir, 'run_summary.json'), encoding='utf-8') as f:
            rs = json.load(f)
    except (OSError, ValueError):
        return ''
    code = vocab.code('severity', rs.get('criticality_rating'))
    if not code:
        return ''
    level = vocab.label('severity', code, i18n.lang())
    try:
        score = float(rs.get('criticality_score'))
    except (TypeError, ValueError):
        score = None
    score_txt = tr(T_LEVEL, 'score', s=i18n.number(score, 1)) if score is not None and 1 <= score <= 10 else ''
    if not score_txt and code == 'low':
        return f'\n  <p class="global-level">{tr(T_LEVEL, "line_none", lvl=esc(level))}</p>'
    return f'\n  <p class="global-level">{tr(T_LEVEL, "line", lvl=esc(level), score=score_txt)}</p>'


def _load_quantification(data_dir):
    """quantification.json (Q1) localisé dans la langue du run ; None si absent."""
    path = os.path.join(data_dir, 'quantification.json')
    try:
        with open(path, encoding='utf-8') as f:
            return exposia_quant.localize(json.load(f), i18n.lang())
    except (OSError, ValueError, KeyError):
        return None


class SynthesisGlobalPDFGenerator:
    def __init__(self):
        self.config = {
            'actor_icons': {
                'Étatique': '🏛️',
                'Crime organisé': '💰',
                'Terroriste': '💥',
                'Activiste': '✊',
                'Officine': '🕵️',
                'Amateur': '🔰',
                'Vengeur': '😠',
                'Malveillant': '🎭'
            },
            'actor_characteristics': {
                'Étatique': {
                    'sophistication': 'Très élevée',
                    'resources': 'Illimitées',
                    'probability': 'Très élevée'
                },
                'Crime organisé': {
                    'sophistication': 'Élevée',
                    'resources': 'Importantes',
                    'probability': 'Élevée'
                },
                'Terroriste': {
                    'sophistication': 'Moyenne à élevée',
                    'resources': 'Importantes',
                    'probability': 'Variable'
                },
                'Activiste': {
                    'sophistication': 'Moyenne à élevée',
                    'resources': 'Importantes',
                    'probability': 'Très élevée'
                },
                'Officine': {
                    'sophistication': 'Élevée',
                    'resources': 'Importantes',
                    'probability': 'Modérée'
                },
                'Amateur': {
                    'sophistication': 'Faible à moyenne',
                    'resources': 'Significatives',
                    'probability': 'Élevée'
                },
                'Vengeur': {
                    'sophistication': 'Moyenne',
                    'resources': 'Significatives',
                    'probability': 'Élevée'
                },
                'Malveillant': {
                    'sophistication': 'Variable',
                    'resources': 'Significatives',
                    'probability': 'Élevée'
                }
            }
        }

    def find_csv_files(self):
        """Trouve automatiquement les fichiers CSV nécessaires dans le répertoire courant."""
        chemin_repertoire = os.getcwd()

        motif_threat = os.path.join(chemin_repertoire, "threat_analysis_*.csv")
        motif_exposia = os.path.join(chemin_repertoire, "Exposia_*.csv")
        motif_mitigation = os.path.join(chemin_repertoire, "mitigation_prioritization_enhanced.csv")

        threat_files = glob.glob(motif_threat)
        exposia_files = [f for f in glob.glob(motif_exposia) if not f.endswith('_presentation.csv')]
        mitigation_files = glob.glob(motif_mitigation)

        if not threat_files:
            raise FileNotFoundError(f"Aucun fichier threat_analysis_*.csv trouvé dans {chemin_repertoire}")
        if not exposia_files:
            raise FileNotFoundError(f"Aucun fichier Exposia_*.csv trouvé dans {chemin_repertoire}")
        if not mitigation_files:
            raise FileNotFoundError(f"Fichier mitigation_prioritization_enhanced.csv non trouvé dans {chemin_repertoire}")

        threat_file = max(threat_files, key=os.path.getmtime)
        exposia_file = max(exposia_files, key=os.path.getmtime)
        mitigation_file = mitigation_files[0]

        return threat_file, exposia_file, mitigation_file

    def load_threat_data(self, threat_file):
        """Charge les données de threat modeling"""
        threat_data = []
        try:
            with open(threat_file, 'r', encoding='utf-8', newline='') as csvfile:
                reader = csv.DictReader(csvfile, delimiter=';')
                for row in reader:
                    threat_data.append(row)

            return threat_data

        except Exception as e:
            raise Exception(f"Erreur lors du chargement {threat_file}: {str(e)}")

    EXPOSIA_ALIASES = {
        "Vulnerability (CVE)": "cve",
        "Exposia - Qualification": "exposia_qualification",
        "CVSS Score": "cvss_score",
        "CVSS_Vector": "cvss_vector",
        "EPSS Score": "epss_score",
        "Subdomain": "subdomain",
        "IP Address": "ip_address",
        "Port": "port",
        "Catégorie": "category",
        "Internal_External_Classification": "classification",
        "Impact": "impact",
        "Attack_Path_Type": "attack_path_type",
    }

    def load_exposia_data(self, exposia_file):
        """Charge les données Exposia"""
        exposia_data = []
        try:
            with open(exposia_file, 'r', encoding='utf-8', newline='') as csvfile:
                reader = csv.DictReader(csvfile, delimiter=';')

                for row in reader:
                    for expected, actual in self.EXPOSIA_ALIASES.items():
                        if expected not in row:
                            row[expected] = (row.get(actual) or "")
                    exposia_data.append(row)

            return exposia_data

        except Exception as e:
            raise Exception(f"Erreur lors du chargement {exposia_file}: {str(e)}")

    def load_mitigation_data(self, mitigation_file):
        """Charge les données de mitigation"""
        mitigation_data = []
        try:
            with open(mitigation_file, 'r', encoding='utf-8', newline='') as csvfile:
                reader = csv.DictReader(csvfile, delimiter=';')
                for row in reader:
                    mitigation_data.append(row)

            return mitigation_data

        except Exception as e:
            raise Exception(f"Erreur lors du chargement {mitigation_file}: {str(e)}")

    def process_threat_actors(self, threat_data):
        """Traite les acteurs de menace avec priorisation."""

        def convert_to_score(value):
            conversion = {
                "Very relevant": 5, "Quite relevant": 4, "Moderately relevant": 3,
                "Not really relevant": 2, "Not relevant": 0,
                "High": 5, "Quite": 4, "Poor": 2, "Very low": 1,
                "Unlimited": 5, "Important": 4, "Significant": 3, "Limited": 2
            }
            return conversion.get(value, 0)

        actor_groups = defaultdict(list)
        for row in threat_data:
            actor_groups[row['Threat_Actor']].append(row)

        weighted = bool(actor_groups) and all(
            _float(r.get('Score_Acteur'), None) is not None for rows in actor_groups.values() for r in rows
        )

        processed_actors = []
        for actor, motivations in actor_groups.items():
            max_score = 0
            best_motivation = None

            for motivation in motivations:
                motivation_score = convert_to_score(motivation['Niveau_Motivation_Matrice2'])
                resources_score = convert_to_score(motivation['Resources_Matrice3'])
                probability_score = convert_to_score(motivation['Probabilite_Occurrence_Matrice4'])

                individual_score = motivation_score * resources_score * probability_score

                if individual_score > max_score or (
                        best_motivation is not None and individual_score == max_score
                        and vocab.rank('motivation', motivation['Motivation'])
                        < vocab.rank('motivation', best_motivation['Motivation'])):
                    max_score = individual_score
                    best_motivation = motivation

            motivation_count = len(motivations)
            if motivation_count >= 4:
                threat_profile = "Multi-objectifs"
            elif motivation_count == 3:
                threat_profile = "Triple-menace"
            elif motivation_count == 2:
                threat_profile = "Double finalité"
            else:
                threat_profile = "Ciblé"

            processed_actors.append({
                'actor': actor,
                'max_score': max_score,
                'rank_score': _float(motivations[0].get('Score_Acteur')) if weighted else max_score,
                'primary_motivation': best_motivation['Motivation'] if best_motivation else '',
                'motivations': [m['Motivation'] for m in motivations],
                'threat_profile': threat_profile,
                'motivation_count': motivation_count
            })

        processed_actors.sort(key=lambda x: (-(x['rank_score'] or 0), vocab.rank('actor', x['actor'])))

        return processed_actors

    def process_exposia_vulnerabilities(self, exposia_data):
        """Traite les vulnérabilités Exposia avec priorisation et agrégation des assets"""

        valid_vulns = []
        for row in exposia_data:
            cve = row.get('Vulnerability (CVE)', '').strip()
            if cve and cve not in _NA:
                valid_vulns.append(row)

        def sort_key(vuln):
            qualification_rank = QUALIF_ORDER.get(vuln.get('Exposia - Qualification', 'Low'), 999)
            kev = str(vuln.get('kev', '') or vuln.get('KEV', '')).strip().lower() in ('yes', 'true', '1', 'oui')
            return (qualification_rank, not kev, -_float(vuln.get('EPSS Score')), -_float(vuln.get('CVSS Score')))

        valid_vulns.sort(key=sort_key)

        return {
            'raw_data': valid_vulns,
            'all_data': exposia_data,
            'total_vulns': len(valid_vulns)
        }

    def match_mitigations_to_cves(self, mitigation_data, cves):
        """Associe toutes les mesures de mitigation aux CVE (priorité CRITIQUE d'abord, puis score)"""

        cve_set = set(cves)
        cve_mitigation_map = {}

        ordered = sorted(
            mitigation_data,
            key=lambda m: (PRIORITY_ORDER.get(str(m.get('priority', '')).strip().upper(), 9),
                           -_float(m.get('final_score')))
        )
        for mitigation in ordered:
            treated_cves = mitigation.get('treated_cves', '')
            if treated_cves:
                cve_list = [cve.strip() for cve in treated_cves.split(',') if cve.strip()]
                for cve in cve_list:
                    if cve in cve_set:
                        cve_mitigation_map.setdefault(cve, []).append(mitigation)

        return cve_mitigation_map

    @staticmethod
    def _impacted_components(vector):
        """Composantes C / I / A à impact élevé d'un vecteur CVSS (v3 : H ; v2 : C)."""
        parts = dict(p.split(':', 1) for p in str(vector or '').split('/') if ':' in p)
        return [k for k in ('C', 'A', 'I') if parts.get(k) in ('H', 'C')]

    @classmethod
    def loss_scenario(cls, vector):
        """Scénario de la partie 5 que la CVE illustre, d'après les composantes à"""
        comps = set(cls._impacted_components(vector))
        if {'C', 'I', 'A'} <= comps:
            return 'ransomware'
        if 'A' in comps and 'C' not in comps:
            return 'outage'
        if 'C' in comps:
            return 'data_breach'
        return None

    ACTOR_DIVERSITY_MIN_RATIO = 0.25

    def select_actor(self, threat_actors, vuln, used_actors=()):
        """Acteur dont une motivation correspond à l'impact de la CVE."""
        wanted = []
        for comp in self._impacted_components(vuln.get('CVSS_Vector', '')):
            for motivation in IMPACT_TO_MOTIVATIONS[comp]:
                if motivation not in wanted:
                    wanted.append(motivation)

        def first_match(candidates):
            for actor in candidates:
                for motivation in wanted:
                    if motivation in actor['motivations']:
                        return actor, motivation
            return None

        top_score = threat_actors[0]['rank_score'] if threat_actors else 0
        fresh = [a for a in threat_actors
                 if a['actor'] not in used_actors
                 and a['rank_score'] >= self.ACTOR_DIVERSITY_MIN_RATIO * top_score]
        choice = first_match(fresh) or first_match(threat_actors)
        if choice:
            return choice
        top = threat_actors[0]
        return top, top['primary_motivation']

    def _cve_impact_text(self, cve, rows):
        """Récit d'impact de la CVE (ligne de type CVE), ou None."""
        for row in rows:
            if row.get('Vulnerability (CVE)') != cve:
                continue
            if str(row.get('Attack_Path_Type', '')).strip().upper() not in ('', 'CVE'):
                continue
            impact = str(row.get('Impact', '') or '').strip()
            if impact and impact not in _NA:
                return impact
        return None

    def create_attack_paths(self, threat_actors, exposia_vulns, cve_mitigations):
        """Crée les chemins d'attaque complets avec des mesures de mitigation diversifiées"""

        attack_paths = []
        used_mitigations = set()
        used_actors = set()

        if not threat_actors:
            return attack_paths

        unique_vulns = {}
        for vuln in exposia_vulns:
            cve = vuln.get('Vulnerability (CVE)', '')
            if cve not in unique_vulns:
                unique_vulns[cve] = vuln

        top_vulns = list(unique_vulns.values())[:3]

        for i, vuln in enumerate(top_vulns):
            cve = vuln.get('Vulnerability (CVE)', '')

            selected_actor, motivation = self.select_actor(threat_actors, vuln, used_actors)
            used_actors.add(selected_actor['actor'])

            mitigations = cve_mitigations.get(cve, [])

            mitigation = None
            for mit in mitigations:
                mit_id = mit.get('mitigation_id', 'N/A')
                if mit_id not in used_mitigations:
                    mitigation = mit
                    used_mitigations.add(mit_id)
                    break

            if mitigation is None and mitigations:
                mitigation = mitigations[0]

            attack_path = {
                'rank': i + 1,
                'cve': cve,
                'loss_scenario': self.loss_scenario(vuln.get('CVSS_Vector', '')),
                'asset': {
                    'subdomain': vuln.get('Subdomain', ''),
                    'ip': vuln.get('IP Address', ''),
                    'port': self._format_port(vuln.get('Port', '')),
                    'classification': vuln.get('Internal_External_Classification', ''),
                    'category': vuln.get('Catégorie', '')
                },
                'vulnerability': {
                    'cve': cve,
                    'cvss': vuln.get('CVSS Score', ''),
                    'qualification': vuln.get('Exposia - Qualification', ''),
                    'category': vuln.get('Catégorie', ''),
                    'impact': self._cve_impact_text(cve, exposia_vulns)
                },
                'actor': {
                    'name': selected_actor['actor'],
                    'motivation': motivation,
                    'profile': selected_actor['threat_profile'],
                    'characteristics': self.config['actor_characteristics'].get(selected_actor['actor'], {})
                },
                'mitigation': {
                    'id': mitigation.get('mitigation_id', 'N/A') if mitigation else 'N/A',
                    'measure': mitigation.get('organizational_measure', 'Mesure non définie') if mitigation else 'Mesure non définie',
                    'cve_count': mitigation.get('cve_count', '0') if mitigation else '0'
                }
            }
            attack_paths.append(attack_path)

        return attack_paths

    def calculate_statistics(self, threat_actors, exposia_vulns, mitigation_data, attack_paths):
        """Calcule les statistiques pour la synthèse exécutive"""

        unique_cves = set()
        for vuln in exposia_vulns['raw_data']:
            cve = vuln.get('Vulnerability (CVE)', '').strip()
            if cve and cve not in _NA:
                unique_cves.add(cve)

        unique_ips = set()
        for vuln in exposia_vulns['all_data']:
            ip = vuln.get('IP Address', '').strip()
            if ip and ip.lower() not in ['no ip found', 'n/a', '', 'none', 'null', 'no data', '#n/a']:
                unique_ips.add(ip)

        def _svc_port(p):
            sp = str(p).strip()
            try:
                return str(int(float(sp)))
            except Exception:
                return sp
        distinct_services = set()
        for vuln in exposia_vulns['all_data']:
            ip = (vuln.get('IP Address', '') or '').strip()
            port = (vuln.get('Port', '') or '').strip()
            if (ip and ip.lower() not in ['no ip found', 'n/a', '', 'none', 'null', 'no data', '#n/a']
                    and port and port.lower() not in ['#n/a', 'n/a', '', 'none', 'null']):
                distinct_services.add((ip, _svc_port(port)))

        vuln_services, kev_cves = set(), set()
        for vuln in exposia_vulns['raw_data']:
            cve = (vuln.get('Vulnerability (CVE)', '') or '').strip()
            ip = (vuln.get('IP Address', '') or '').strip()
            if not cve or cve in _NA:
                continue
            if ip and ip.lower() not in ['no ip found', 'n/a', 'none', 'null', 'no data', '#n/a']:
                vuln_services.add((ip, _svc_port(vuln.get('Port', ''))))
            if str(vuln.get('kev', '')).strip().lower() in ('yes', 'true', '1', 'oui'):
                kev_cves.add(cve)

        host_cves = defaultdict(set)
        for vuln in exposia_vulns['raw_data']:
            cve = (vuln.get('Vulnerability (CVE)', '') or '').strip()
            host = (vuln.get('Subdomain', '') or '').strip()
            if cve and cve not in _NA and host:
                host_cves[host].add(cve)
        vuln_hosts = sorted(host_cves, key=lambda h: (-len(host_cves[h]), h))

        critical_assets = 0
        for vuln in exposia_vulns['raw_data']:
            qualification = vuln.get('Exposia - Qualification', '')
            if qualification in ['Critical', 'High']:
                critical_assets += 1

        top_actor_types = [actor['actor'] for actor in threat_actors[:3]]

        category_counter = Counter()
        for vuln in exposia_vulns['raw_data'][:10]:
            category = vuln.get('Catégorie', '').strip()
            if category:
                category_counter[category] += 1

        top_categories = [cat for cat, _ in category_counter.most_common(3)]

        return {
            'total_actors': len(threat_actors),
            'total_ips': len(unique_ips),
            'total_services': len(distinct_services),
            'total_cves': len(unique_cves),
            'vuln_services': len(vuln_services),
            'kev_cves': len(kev_cves),
            'total_mitigations': len(mitigation_data),
            'top_paths': len(attack_paths),
            'critical_assets': critical_assets,
            'top_actor_types': ', '.join(top_actor_types),
            'top_actor': threat_actors[0]['actor'] if threat_actors else None,
            'vuln_hosts': vuln_hosts,
            'top_measure': self.priority_measures(mitigation_data, 1)[0] if mitigation_data else None,
            'top_categories': ', '.join(top_categories),
            'qualification_level': attack_paths[0]['vulnerability']['qualification'] if attack_paths else 'N/A'
        }

    def get_level_class(self, qualification):
        """Retourne la classe CSS basée sur la qualification"""
        mapping = {
            'Critical': 'critical',
            'High': 'high',
            'Medium': 'medium',
            'Low': 'low'
        }
        return mapping.get(qualification, 'low')


    def get_pdf_css(self):
        """CSS = système Exposia partagé + spécifique à la synthèse."""
        return report_theme.get_exposia_css() + """
        .stats { margin-bottom: 7mm; }
        .global-level { font-size:8.5pt; color:#6A7191; line-height:1.5; margin:-4mm 0 6mm; }

        .chain-card { border:1px solid #E7E9F4; border-radius:3mm; overflow:hidden; margin-bottom:6mm; page-break-inside:avoid; }
        .chain-head { background:#F5F6FD; padding:3mm 5mm; border-bottom:1px solid #E7E9F4; display:flex; align-items:center; }
        .chain-head .sc { font-size:10pt; font-weight:700; color:#20263F; margin-right:3mm; }
        .chain-head .chain-cost { margin-left:auto; font-size:8.8pt; color:#454B68; }
        .chain-head .chain-cost b { color:#D8434C; font-weight:700; }
        .callout.swan { background:#F7F7F9; border-color:#E2E3EA; margin-top:0; page-break-inside:avoid; }
        .callout.swan .ttl { color:#454B68; }
        .callout.swan p { font-size:9.5pt; }
        .chain-body { padding:4.5mm 5mm; }
        .chain { display:flex; align-items:stretch; margin-bottom:4.5mm; }
        .chain-el { flex:1; background:#FAFBFE; border:1px solid #EFF1F8; border-radius:2mm; padding:3mm 2mm; text-align:center; }
        .chain-el .cl { font-size:7pt; font-weight:700; letter-spacing:.8pt; text-transform:uppercase; color:#4B47C9; margin-bottom:1.6mm; }
        .chain-el .cm { font-size:9pt; font-weight:700; color:#20263F; word-break:break-word; }
        .chain-el .cd { font-size:7.5pt; color:#8A90AC; margin-top:1mm; word-break:break-word; }
        .chain-arrow { flex:none; display:flex; align-items:center; padding:0 1.5mm; color:#B9BCE8; font-size:12pt; font-weight:700; }
        .chain-narr { font-size:9.5pt; line-height:1.6; color:#3A4160; margin:0; }
        .chain-narr strong { color:#20263F; font-weight:600; }

        .fm-card { border:1px solid #E7E9F4; border-radius:3mm; overflow:hidden; margin-bottom:4mm; page-break-inside:avoid; }
        .fm-head { background:#F5F6FD; padding:2.8mm 5mm; border-bottom:1px solid #E7E9F4; display:flex; justify-content:space-between; align-items:baseline; }
        .fm-head .fid { font-size:10pt; font-weight:700; color:#4B47C9; }
        .fm-head .fcov { font-size:8.5pt; font-weight:600; color:#6A7191; }
        .fm-body { padding:3.5mm 5mm; font-size:9.5pt; color:#20263F; font-weight:600; line-height:1.5; }
        .prose ul { margin:2mm 0 1mm; padding-left:6mm; }
        .prose li { margin-bottom:1.4mm; }
"""

    @staticmethod
    def _format_port(port):
        """'80.0' -> '80' (ports stockés en float par pandas dans le fichier enrichi)."""
        sp = str(port).strip()
        try:
            return str(int(float(sp)))
        except (TypeError, ValueError):
            return sp

    @classmethod
    def _esc_deep(cls, obj):
        """Échappe récursivement toutes les chaînes d'une structure (données injectées dans le HTML)."""
        if isinstance(obj, str):
            return esc(obj)
        if isinstance(obj, dict):
            return {k: cls._esc_deep(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [cls._esc_deep(v) for v in obj]
        return obj

    @staticmethod
    def _lower_first(text):
        """'Il peut…' -> 'il peut…' pour l'insérer en milieu de phrase."""
        text = str(text).strip().rstrip('.')
        return text[:1].lower() + text[1:] if text else text

    @staticmethod
    def priority_measures(mitigation_data, limit=FOCUS_SIZE):
        """Mesures prioritaires : les `limit` premières du classement de D2"""
        ranked = sorted(mitigation_data, key=lambda m: -_float(m.get('final_score')))
        return ranked[:limit]

    @staticmethod
    def build_in_short(stats):
        """Encadré « En clair » de la synthèse, en entonnoir : verdict (niveau"""
        seg = report_theme.seg
        en = i18n.is_en()
        n_act, n_cves = stats['total_actors'], stats['total_cves']
        n_svc, n_mit = stats['total_services'], stats['total_mitigations']
        n_vs, n_kev = stats.get('vuln_services') or n_svc, stats.get('kev_cves') or 0
        hosts = stats.get('vuln_hosts') or []
        rating = stats.get('global_rating')
        top_actor = stats.get('top_actor')
        top = stats.get('top_measure')
        quant = stats.get('quantification')
        pl = i18n.plural if en else None

        p1 = []
        if rating:
            lvl = vocab.label('severity', rating, 'en' if en else 'fr').upper()
            p1 += [seg("Your exposure level is " if en else "Votre niveau d'exposition est "), seg(f"{lvl}.", True), seg(" ")]
        if n_cves:
            if en:
                where = ("A single exposed service carries " if n_vs == 1 else
                         f"{n_vs} of your {n_svc} exposed services concentrate " if n_vs < n_svc else
                         f"Your {n_svc} exposed {pl(n_svc, 'service')} carry ")
                p1 += [seg(where), seg(f"{n_cves} {pl(n_cves, 'vulnerability', 'vulnerabilities')}", True)]
                if n_kev:
                    p1 += [seg(", including "), seg(f"{n_kev} actively exploited (KEV)", True)]
                p1.append(seg(". "))
            else:
                s_v = 's' if n_cves > 1 else ''
                where = ("Un seul service exposé concentre " if n_vs == 1 else
                         f"{n_vs} de vos {n_svc} services exposés concentrent " if n_vs < n_svc else
                         f"Vos {n_svc} services exposés portent " if n_svc > 1 else "Votre service exposé porte ")
                p1 += [seg(where), seg(f"{n_cves} vulnérabilité{s_v}", True)]
                if n_kev:
                    p1 += [seg(", dont "), seg(f"{n_kev} activement exploitée{'s' if n_kev > 1 else ''} (KEV)", True)]
                p1.append(seg(". "))
        else:
            p1.append(seg(f"No known vulnerability is identified on your {n_svc} exposed {pl(n_svc, 'service')}. " if en else
                          f"Aucune vulnérabilité connue n'est identifiée sur vos {n_svc} services exposés. "))
        if n_act:
            actor = i18n.label('actor', top_actor) if top_actor else None
            if en:
                p1 += [seg(f"{n_act} attacker {pl(n_act, 'profile')}", True),
                       seg(" can exploit them" if n_cves else " match your profile")]
                p1 += ([seg(", led by the "), seg(actor.lower() if actor else '', True), seg(" profile. ")] if actor else [seg(". ")])
            else:
                p1 += [seg(f"{n_act} profil{'s' if n_act > 1 else ''} d'attaquants", True),
                       seg(" peuvent s'en saisir" if n_cves else " correspondent à votre profil")]
                p1 += ([seg(", "), seg(actor[:1].lower() + actor[1:] if actor else '', True), seg(" en tête. ")] if actor else [seg(". ")])
        if quant:
            cen = quant['cases']['central']
            sles = [d['sle'] for d in cen['scenarios'].values()]
            lang = 'en' if en else 'fr'
            rng = exposia_quant.money_range({'min': min(sles), 'max': max(sles)}, lang)
            if en:
                p1 += [seg("An incident would cost "), seg(rng, True), seg(".")]
            else:
                p1 += [seg("Un incident coûterait "), seg(rng, True), seg(".")]

        p2 = []
        if n_cves:
            target = (', '.join(hosts[:2]) if 0 < len(hosts) <= 2 else None)
            if en:
                p2 += [seg("Priority: ", True),
                       seg(f"update the software on {target}" if target else "update the software of the most exposed services", True)]
            else:
                p2 += [seg("Priorité\u00a0: ", True),
                       seg(f"mettre à jour les logiciels de {target}" if target else "mettre à jour les logiciels des services les plus exposés", True)]
            tid = top.get('mitigation_id', '') if top else ''
            if tid.startswith('MIT-VULN-'):
                p2.append(seg(f" ({tid})."))
            elif tid:
                p2.append(seg(f"; first measure of the plan: {tid}." if en else f"\u00a0; première mesure du plan\u00a0: {tid}."))
            else:
                p2.append(seg("."))
            extra = n_mit - 1 if top else n_mit
        else:
            extra = n_mit - 1 if top else n_mit
            if top:
                m = i18n.text(top.get('organizational_measure', ''))
                p2 += [seg("Priority: " if en else "Priorité\u00a0: ", True), seg(m[:1].lower() + m[1:], True),
                       seg(f" ({top.get('mitigation_id', '')}).")]
        roi = 0
        if quant:
            top_id = top.get('mitigation_id') if top else None
            roi = sum(1 for m in quant.get('measures', []) if m.get('ratio') and m['ratio']['mode'] >= 1
                      and m.get('mitigation_id') != top_id)
        if extra > 0:
            roi = min(roi, extra)
            if en:
                p2 += [seg(" "), seg(f"{extra} other {pl(extra, 'measure')}", True),
                       seg(" durably reduce the exposure (part 4)")]
                p2 += ([seg(", including "), seg(f"{roi} with the best return on investment", True), seg(" (part 5).")]
                       if roi else [seg(".")])
            else:
                p2 += [seg(" "), seg(f"{extra} autre{'s' if extra > 1 else ''} mesure{'s' if extra > 1 else ''}", True),
                       seg(f" {'réduisent' if extra > 1 else 'réduit'} durablement l'exposition (partie 4)")]
                p2 += ([seg(", dont "), seg(f"{roi} au meilleur retour sur investissement", True), seg(" (partie 5).")]
                       if roi else [seg(".")])

        paragraphs = [p for p in (p1, p2) if p] + SynthesisGlobalPDFGenerator._email_paragraphs(stats)
        facts = {'actors': n_act, 'cves': n_cves, 'services': n_svc, 'mitigations': n_mit,
                 'email_auth_level': SynthesisGlobalPDFGenerator._email_fact(stats),
                 'ale_central': SynthesisGlobalPDFGenerator._quant_fact(stats),
                 'exposure_level': rating, 'kev_cves': n_kev, 'vulnerable_services': n_vs if n_cves else 0,
                 'top_mitigation': top.get('mitigation_id') if top else None}
        return {'paragraphs': paragraphs, 'facts': facts}

    @staticmethod
    def _quant_fact(stats):
        """Perte annuelle attendue centrale (montant exact arrondi au centime) ; None si absente (--skip-quantify)."""
        doc = stats.get('quantification')
        return round(doc['cases']['central']['total'], 2) if doc else None


    @staticmethod
    def _email_fact(stats):
        """Niveau de la messagerie (code) dans les faits de « En clair » ; None si non évaluée."""
        result = stats.get('email_auth')
        return vocab.code('severity', result.get('level')) if result and result.get('level') else None

    @staticmethod
    def _email_paragraphs(stats):
        """Phrase « messagerie » de l'encadré, seulement à partir de High : un faux"""
        result = stats.get('email_auth')
        if not (result and result.get('level') and scoring.at_least(result['level'], 'High')):
            return []
        seg = report_theme.seg
        shown = exposia_email.level_text(result['level'])
        if i18n.is_en():
            return [[seg("Your email lets anyone send fake emails in your name", True),
                     seg(f" ({shown} rating, part 2).")]]
        return [[seg("Votre messagerie permet d'envoyer de faux emails à votre nom", True),
                 seg(f" (niveau {shown}, partie 2).")]]

    def build_data(self, attack_paths, stats, mitigation_data):
        """Bloc parts.synthesis du JSON canonique : « En clair », chaînes de menaces, focus (codes)."""
        def _port(value):
            try:
                return int(float(value))
            except (TypeError, ValueError):
                return None
        chains = [{
            'rank': path['rank'],
            'severity': vocab.code('severity', path['vulnerability']['qualification']) or 'low',
            'actor': vocab.code('actor', path['actor']['name']),
            'motivation': vocab.code('motivation', path['actor']['motivation']),
            'exposure_id': f"{path['asset']['subdomain']}:{_port(path['asset']['port'])}",
            'cve': path['cve'],
            'loss_scenario': path.get('loss_scenario'),
            'impact': i18n.text(path['vulnerability']['impact']) if path['vulnerability']['impact'] else None,
            'mitigation_id': None if path['mitigation']['id'] in ('', 'N/A') else path['mitigation']['id'],
        } for path in attack_paths]
        return {'in_short': self.build_in_short(stats),
                'visuals': {'threat_chains': chains,
                            'focus': [{'mitigation_id': m.get('mitigation_id', '')}
                                      for m in self.priority_measures(mitigation_data)]}}

    def compute(self):
        """Calculs de la synthèse depuis le dossier courant : (attack_paths, stats, mitigation_data)."""
        threat_file, exposia_file, mitigation_file = self.find_csv_files()
        threat_actors = self.process_threat_actors(self.load_threat_data(threat_file))
        exposia_vulns = self.process_exposia_vulnerabilities(self.load_exposia_data(exposia_file))
        mitigation_data = self.load_mitigation_data(mitigation_file)
        cves = [vuln.get('Vulnerability (CVE)', '') for vuln in exposia_vulns['raw_data']]
        cve_mitigations = self.match_mitigations_to_cves(mitigation_data, cves)
        attack_paths = self.create_attack_paths(threat_actors, exposia_vulns['raw_data'], cve_mitigations)
        stats = self.calculate_statistics(threat_actors, exposia_vulns, mitigation_data, attack_paths)
        stats['email_auth'] = exposia_email.load_result('.')
        stats['quantification'] = _load_quantification('.')
        stats['global_rating'] = _global_rating('.')
        return attack_paths, stats, mitigation_data

    def generate_html_content(self, attack_paths, stats, mitigation_data):
        """Génère le contenu HTML de la synthèse (système de design Exposia)."""
        try:
            org = os.path.basename(os.path.dirname(os.path.abspath(os.getcwd())))
        except Exception:
            org = ""
        org_disp = esc(org.capitalize()) if org else "—"

        sev_map = {'Critical': 'sev-critical', 'High': 'sev-high', 'Medium': 'sev-medium', 'Low': 'sev-low'}
        sev_disp = {k: i18n.pick(*v) for k, v in SEV_TEXT.items()}

        chains_html = ""
        for i, path in enumerate(attack_paths):
            if i18n.is_en():
                path = copy.deepcopy(path)
                path['actor']['name'] = i18n.label('actor', path['actor']['name'])
                path['actor']['motivation'] = i18n.label('motivation', path['actor']['motivation'])
                path['vulnerability']['category'] = i18n.label('service_category', path['vulnerability']['category'])
                if path['vulnerability']['impact']:
                    path['vulnerability']['impact'] = i18n.text(path['vulnerability']['impact'])
                measure = path['mitigation']['measure']
                path['mitigation']['measure'] = tr(T, 'no_measure') if measure == 'Mesure non définie' else i18n.text(measure)
            path = self._esc_deep(path)
            mid = path['mitigation']['id']
            q = path['vulnerability']['qualification']
            sev_cls = sev_map.get(q, 'sev-low')
            sev_txt = sev_disp.get(q, q)
            impact = path['vulnerability']['impact']
            impact_txt = self._lower_first(impact) if impact else tr(T, 'default_impact')
            if mid != 'N/A':
                remedy = tr(T, 'remedy', mid=mid, measure=path['mitigation']['measure'])
            else:
                remedy = tr(T, 'remedy_update')
            narr = tr(T, 'narr', actor=path['actor']['name'], motivation=path['actor']['motivation'].lower(),
                      sub=path['asset']['subdomain'], ip=path['asset']['ip'], port=path['asset']['port'],
                      cve=path['vulnerability']['cve'], cat=path['vulnerability']['category'],
                      impact=impact_txt, remedy=remedy)
            cov = path['mitigation']['cve_count']
            cov_txt = tr(T, 'covers_short', n=cov) if str(cov).strip() not in ('', '0') else tr(T, 'good_practice')
            cost_html = ''
            quant = stats.get('quantification')
            if quant and path.get('loss_scenario'):
                sc = path['loss_scenario']
                lang = 'en' if i18n.is_en() else 'fr'
                value = quant['cases']['central']['scenarios'][sc]['sle_display']
                cost_html = (f'<span class="chain-cost">{tr(T, "cost", v=esc(value), sc=esc(exposia_quant.LABELS[lang][sc].lower()))}</span>')
            chains_html += f"""
  <div class="chain-card">
    <div class="chain-head"><span class="sc">{tr(T, 'scenario')} {i + 1}</span><span class="sev-badge {sev_cls}">{sev_txt}</span>{cost_html}</div>
    <div class="chain-body">
      <div class="chain">
        <div class="chain-el"><div class="cl">{tr(T, 'actor')}</div><div class="cm">{path['actor']['name']}</div><div class="cd">{path['actor']['motivation']}</div></div>
        <div class="chain-arrow">&rarr;</div>
        <div class="chain-el"><div class="cl">{tr(T, 'asset')}</div><div class="cm">{path['asset']['subdomain']}</div><div class="cd">{path['asset']['ip']}:{path['asset']['port']}</div></div>
        <div class="chain-arrow">&rarr;</div>
        <div class="chain-el"><div class="cl">{tr(T, 'vector')}</div><div class="cm">{path['vulnerability']['category']}</div><div class="cd">{path['vulnerability']['cve']}</div></div>
        <div class="chain-arrow">&rarr;</div>
        <div class="chain-el"><div class="cl">{tr(T, 'mitigation')}</div><div class="cm">{mid}</div><div class="cd">{cov_txt}</div></div>
      </div>
      <p class="chain-narr">{narr}</p>
    </div>
  </div>"""

        focus_html = ""
        for measure in self.priority_measures(mitigation_data):
            measure_id = esc(str(measure.get('mitigation_id', '')))
            measure_text = esc(i18n.text(measure.get('organizational_measure', tr(T, 'no_measure'))))
            try:
                n_cve = int(_float(measure.get('cve_count'), 0))
            except (TypeError, ValueError):
                n_cve = 0
            if n_cve > 0 and i18n.is_en():
                cov_txt = f"Covers {n_cve} {i18n.plural(n_cve, 'vulnerability', 'vulnerabilities')}"
            elif n_cve > 0:
                cov_txt = f"Couvre {n_cve} vuln&eacute;rabilit&eacute;{'s' if n_cve > 1 else ''}"
            else:
                cov_txt = tr(T, 'good_practice')
            focus_html += f"""
  <div class="fm-card">
    <div class="fm-head"><span class="fid">{measure_id}</span><span class="fcov">{cov_txt}</span></div>
    <div class="fm-body">{measure_text}</div>
  </div>"""

        in_short = self.build_in_short(stats)

        html = f"""<!DOCTYPE html>
<html lang="{i18n.lang()}">
<head><meta charset="UTF-8"><title>{tr(T, 'title_tag')}</title></head>
<body>
  {report_theme.doc_header(org_disp)}

  <div class="kicker">{tr(T, 'kicker')}</div>
  <div class="part-title">{tr(T, 'title')}</div>
  <div class="rule"></div>
{claims_callout_html('.')}
  <div class="callout">
    <div class="ttl">{tr(report_theme.T, 'in_short')}</div>
    {report_theme.render_in_short(in_short['paragraphs'])}
  </div>{global_level_html('.')}

  <div class="callout swan"><div class="ttl">{tr(T, 'swan_ttl')}</div><p>{tr(T, 'swan')}</p></div>

  <div class="xsection"><span class="t">{tr(report_theme.T, 'methodology')}</span></div>
  <div class="prose">
{tr(T, 'method')}
  </div>

  <div class="xsection" style="page-break-before: always;"><span class="t">{tr(T, 'chains')}</span></div>
  {chains_html if chains_html else '<p class="prose" style="color:#8A90AC;font-style:italic;">' + tr(T, 'no_chain') + '</p>'}

  <div class="xsection"><span class="t">{tr(T, 'focus')}</span></div>
  {focus_html if focus_html else '<p class="prose" style="color:#8A90AC;font-style:italic;">' + tr(T, 'no_focus') + '</p>'}
</body>
</html>"""
        return html

    def generate_pdf_report(self, attack_paths, stats, mitigation_data):
        """Génère le rapport PDF avec WeasyPrint"""

        from weasyprint import HTML, CSS
        from weasyprint.text.fonts import FontConfiguration
        try:
            html_content = self.generate_html_content(attack_paths, stats, mitigation_data)

            font_config = FontConfiguration()

            css_content = self.get_pdf_css()

            html_doc = HTML(string=html_content)
            css_doc = CSS(string=css_content, font_config=font_config)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            pdf_filename = f"synthesis_global_report_{timestamp}.pdf"

            html_doc.write_pdf(pdf_filename, stylesheets=[css_doc], font_config=font_config)

            ModernUI.status(f"PDF généré avec succès: {pdf_filename}", "success")
            return pdf_filename

        except Exception as e:
            ModernUI.status(f"Erreur lors de la génération PDF: {str(e)}", "error")
            raise

    def generate_report(self):
        """Fonction principale qui orchestrate la génération du rapport PDF"""
        try:

            try:
                from weasyprint import HTML
            except ImportError:
                ModernUI.status("WeasyPrint non installé. Installation requise:", "error")
                print("   pip install weasyprint")
                raise ImportError("WeasyPrint requis pour la génération PDF")

            attack_paths, stats, mitigation_data = self.compute()

            pdf_filename = self.generate_pdf_report(attack_paths, stats, mitigation_data)


            return pdf_filename

        except Exception as e:
            ModernUI.status(f"Erreur: {str(e)}", "error")
            raise

def main():
    """Point d'entrée : résout le dossier data/ de la campagne puis génère la synthèse."""
    import argparse
    ap = argparse.ArgumentParser(description="Rapport de synthèse globale (Partie 5).")
    ap.add_argument("-r", "--result-dir", default=None, help="Dossier de campagne.")
    ap.add_argument("--domain", default=None, help="Domaine analysé.")
    args = ap.parse_args()

    data_dir = exposia_paths.resolve_data_dir(args.result_dir, args.domain)
    os.chdir(data_dir)

    generator = SynthesisGlobalPDFGenerator()
    generator.generate_report()


if __name__ == "__main__":
    main()

def build_synthesis_data(data_dir='.'):
    """parts.synthesis du JSON canonique, calculé depuis le dossier data/ d'une campagne."""
    cwd = os.getcwd()
    try:
        os.chdir(data_dir)
        generator = SynthesisGlobalPDFGenerator()
        return generator.build_data(*generator.compute())
    finally:
        os.chdir(cwd)

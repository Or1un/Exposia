#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Générateur de Rapport Mitigation Plan PDF - Partie 4"""

import csv
from html import escape as esc
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import exposia_paths
import exposia_vocab as vocab
import exposia_quant
import json
from exposia_ui import ModernUI
import R0_report_theme as report_theme
import os
import glob
from datetime import datetime
from collections import Counter

import exposia_i18n as i18n
from exposia_i18n import tr

T = {
    'title_tag': ("Rapport Mitigation Plan", "Mitigation Plan report"),
    'kicker': ("Partie 4 &middot; Mitigation", "Part 4 &middot; Mitigation"),
    'title': ("Que faire concr&egrave;tement&nbsp;?", "What should you actually do?"),
    'method': ("Les mesures d&eacute;coulent des <b>sc&eacute;narios d'attaque</b> associ&eacute;s &agrave; vos services expos&eacute;s et &agrave; vos vuln&eacute;rabilit&eacute;s. Elles sont class&eacute;es par la <b>gravit&eacute; des expositions trait&eacute;es</b>, leur priorit&eacute;, leur <b>facilit&eacute; de mise en &oelig;uvre</b> et le nombre d'expositions couvertes. Ce sont des bonnes pratiques qui compl&egrave;tent la mise &agrave; jour de vos logiciels&nbsp;; elles s'inscrivent dans les exigences de <b>NIS2</b> (article 21) et de l'<b>ISO/IEC&nbsp;27001</b>.",
               "The measures stem from the <b>attack scenarios</b> associated with your exposed services and vulnerabilities. They are ranked by the <b>severity of the exposures addressed</b>, their priority, their <b>ease of implementation</b> and the number of exposures covered. They are good practices that complement updating your software; they fit the requirements of <b>NIS2</b> (Article 21) and <b>ISO/IEC&nbsp;27001</b>."),
    'categories': ("R&eacute;partition par cat&eacute;gorie", "Breakdown by category"),
    'matrix': ("Matrice de priorisation des mesures", "Measure prioritization matrix"),
    'th': ("<th>Rang</th><th>ID</th><th>Mesure</th><th>Cat&eacute;gorie</th><th class=\"center\">CVE</th><th class=\"center\">Priorit&eacute;</th><th class=\"center\">Difficult&eacute;</th>",
           "<th>Rank</th><th>ID</th><th>Measure</th><th>Category</th><th class=\"center\">CVE</th><th class=\"center\">Priority</th><th class=\"center\">Difficulty</th>"),
    'matrix_top': ("Les {k} premi&egrave;res mesures sur {n}&nbsp;; plan complet dans l'export CSV et le digest.",
                   "Top {k} of {n} measures; full plan in the CSV export and the digest."),
    'matrix_note': ("Une mesure &laquo;&nbsp;&Eacute;lev&eacute;e&nbsp;&raquo; qui couvre beaucoup d'expositions peut pr&eacute;c&eacute;der une mesure &laquo;&nbsp;Critique&nbsp;&raquo; plus cibl&eacute;e.",
                    "A &ldquo;High&rdquo; measure covering many exposures may precede a narrower &ldquo;Critical&rdquo; one."),
    'focus': ("Focus sur les mesures prioritaires", "Focus on the priority measures"),
    'complementary': ("<b>Mesure compl&eacute;mentaire&nbsp;:</b>", "<b>Complementary measure:</b>"),
    'foot': ("Priorit&eacute;&nbsp;: {p} &nbsp;&bull;&nbsp; Difficult&eacute;&nbsp;: {d} &nbsp;&bull;&nbsp; Type&nbsp;: <b>{t}</b>",
             "Priority: {p} &nbsp;&bull;&nbsp; Difficulty: {d} &nbsp;&bull;&nbsp; Type: <b>{t}</b>"),
    'email_cover': ("<b>Messagerie&nbsp;:</b> r&eacute;pond &agrave; {n} constat{s} de la section Messagerie (partie 2).",
                    "<b>Email:</b> addresses {n} finding{s} of the Email section (part 2)."),
    'email_cell': ("Messagerie", "Email"),
    'loss': ("<b>Perte &eacute;vit&eacute;e&nbsp;:</b> environ {r} par an pour un co&ucirc;t d'environ {c} par an (ROI {x}, partie 5)",
             "<b>Avoided loss:</b> about {r} per year for a cost of about {c} per year (ROI {x}, part 5)"),
    'good_practice': ("<b>Bonne pratique</b> issue des sc&eacute;narios d'attaque types sur vos services expos&eacute;s.",
                      "<b>Good practice</b> drawn from the typical attack scenarios on your exposed services."),
}


def _lower_first_measure(text):
    """'Établir une procédure…' -> 'établir une procédure…' (sigle en tête conservé : 'MFA …')."""
    text = str(text).strip()
    return text if text[:2].isupper() else text[:1].lower() + text[1:]


MATRIX_SIZE = 5


class MitigationPlanPDFGenerator:
    def __init__(self, data_dir=None, output_dir=None):
        self.data_dir = data_dir or "."
        self.output_dir = output_dir or self.data_dir
        self.config = {
            'priority_colors': {
                'CRITIQUE': '#e74c3c',
                'HAUTE': '#f39c12',
                'MOYENNE': '#f1c40f',
                'FAIBLE': '#95a5a6'
            },
            'difficulty_colors': {
                'Faible': '#2ecc71',
                'Moyen': '#f39c12',
                'Élevé': '#e74c3c',
                'Très Élevé': '#8e44ad'
            }
        }

    @staticmethod
    def _cve_count(measure):
        """Nombre de CVE couvertes par une mesure (0 si absent / illisible)."""
        try:
            return int(float(measure.get('cve_count', 0) or 0))
        except (TypeError, ValueError):
            return 0

    def find_csv_files(self):
        """Trouve les fichiers CSV nécessaires dans self.data_dir."""
        motif_exposia = os.path.join(self.data_dir, "Exposia_*.csv")
        motif_mitigation = os.path.join(self.data_dir, "mitigation_prioritization_enhanced.csv")

        exposia_files = glob.glob(motif_exposia)
        mitigation_files = glob.glob(motif_mitigation)

        abs_dir = os.path.abspath(self.data_dir)
        if not exposia_files:
            raise FileNotFoundError(f"Aucun fichier Exposia_*.csv trouvé dans {abs_dir}")
        if not mitigation_files:
            raise FileNotFoundError(
                f"Fichier mitigation_prioritization_enhanced.csv non trouvé dans {abs_dir}")

        exposia_files = sorted(exposia_files, key=os.path.getmtime, reverse=True)
        return exposia_files, mitigation_files

    def load_mitigation_data(self, mitigation_file):
        """Charge les données de priorisation des mesures"""
        mitigation_data = []
        try:
            with open(mitigation_file, 'r', encoding='utf-8', newline='') as csvfile:
                reader = csv.DictReader(csvfile, delimiter=';')
                for row in reader:
                    mitigation_data.append(row)

            return mitigation_data

        except Exception as e:
            raise Exception(f"Erreur lors du chargement {mitigation_file}: {str(e)}")

    def load_exposia_data(self, exposia_file):
        """Charge les données Exposia pour statistiques complémentaires"""
        exposia_data = []
        try:
            with open(exposia_file, 'r', encoding='utf-8-sig', newline='') as csvfile:
                header = csvfile.readline()
                csvfile.seek(0)
                delimiter = '\t' if header.count('\t') > header.count(';') else ';'
                reader = csv.DictReader(csvfile, delimiter=delimiter)

                for row in reader:
                    exposia_data.append(row)

            return exposia_data

        except Exception as e:
            ModernUI.status(f"Avertissement - Données Exposia: {str(e)}", "warning")
            return []

    def calculate_statistics(self, mitigation_data, exposia_data):
        """Calcule les statistiques dynamiques pour la synthèse"""
        stats = {}

        type_counts = Counter(vocab.code('mitigation_type', row['mitigation_type'])
                              for row in mitigation_data if row['mitigation_type'])
        total_measures = len(mitigation_data)

        stats['total_measures'] = total_measures
        stats['type_distribution'] = {
            'Préventif': type_counts.get('preventive', 0),
            'Détectif': type_counts.get('detective', 0),
            'Curatif': type_counts.get('corrective', 0)
        }

        stats['type_percentages'] = {}
        for type_name, count in stats['type_distribution'].items():
            percentage = round((count / total_measures) * 100) if total_measures > 0 else 0
            stats['type_percentages'][type_name] = percentage

        category_counts = Counter(row['category'] for row in mitigation_data if row['category'])
        stats['category_distribution'] = dict(category_counts)
        stats['category_percentages'] = {}
        for category, count in category_counts.items():
            percentage = round((count / total_measures) * 100) if total_measures > 0 else 0
            stats['category_percentages'][category] = percentage

        unique_cves = set()
        for row in mitigation_data:
            treated_cves = row.get('treated_cves', '')
            if treated_cves:
                cves = [cve.strip() for cve in treated_cves.split(',') if cve.strip()]
                unique_cves.update(cves)

        stats['unique_cves_count'] = len(unique_cves)

        identified_cves = set()
        for row in exposia_data:
            cve = str(row.get('cve', row.get('Vulnerability (CVE)', '')) or '').strip()
            if cve and cve not in ('#N/A', 'None', 'No data', 'nan'):
                identified_cves.add(cve)
        stats['identified_cves_count'] = len(identified_cves) or len(unique_cves)

        sorted_measures = sorted(mitigation_data, key=lambda x: float(x.get('final_score', 0)), reverse=True)
        stats['top_measures'] = sorted_measures[:3]
        stats['top_measure'] = sorted_measures[0] if sorted_measures else None

        stats['total_available_measures'] = total_measures


        return stats

    def get_pdf_css(self):
        """CSS = système Exposia partagé + spécifique au plan de mitigation."""
        return report_theme.get_exposia_css() + """

        .xtable.measures { table-layout: fixed; }
        .xtable.measures th, .xtable.measures td { padding:2.1mm 2.2mm; font-size:8.3pt; word-break:break-word; }
        .xtable.measures .sev-badge, .xtable.measures .diff-badge { font-size:7.5pt; padding:1mm 2.8mm; white-space:nowrap; }
        .xtable.measures th { font-size:7.5pt; }

        .diff-badge { display:inline-block; padding:1mm 3mm; border-radius:20px; font-size:7.5pt; font-weight:700; letter-spacing:.5pt; text-transform:uppercase; }
        .diff-faible { background:#E6F4E6; color:#4A8A3E; }
        .diff-moyen { background:#FBF0DC; color:#B9812B; }
        .diff-eleve { background:#FBE7E8; color:#C23E45; }
        .diff-tres-eleve { background:#EFE9F6; color:#7A4F9E; }

        .mit-card { border:1px solid #E7E9F4; border-radius:3mm; overflow:hidden; margin-bottom:5mm; page-break-inside:avoid; }
        .mit-head { background:#F5F6FD; padding:3mm 5mm; border-bottom:1px solid #E7E9F4; }
        .mit-head .mn { font-size:10.5pt; font-weight:700; color:#20263F; }
        .mit-head .mid { font-size:8.5pt; font-weight:600; color:#4B47C9; margin-left:2mm; }
        .mit-body { padding:4mm 5mm; }
        .mit-body p { font-size:9.5pt; line-height:1.55; color:#3A4160; margin:0 0 2.5mm; }
        .mit-body p:last-child { margin-bottom:0; }
        .mit-body b { color:#20263F; }
        .mit-foot { font-size:8.5pt; color:#6A7191; }
        .mit-foot b { color:#20263F; }
        .table-note { font-size:8pt; color:#8A90AC; margin-top:2.5mm; line-height:1.5; }
"""

    @staticmethod
    def build_in_short(stats):
        """Encadré « En clair » : 1) la correction des vulnérabilités passe par les"""
        seg = report_theme.seg
        tp, top = stats['type_percentages'], stats['top_measure']
        nb_cves = stats['identified_cves_count']
        if i18n.is_en():
            return MitigationPlanPDFGenerator._build_in_short_en(stats)
        if nb_cves:
            s_ = 's' if nb_cves > 1 else ''
            p1 = [seg("Les "), seg(f"{nb_cves} vulnérabilité{s_}", True),
                  seg(f" {'se corrigent' if nb_cves > 1 else 'se corrige'} d'abord par les "),
                  seg("mises à jour éditeur", True), seg(", en commençant par les services les plus exposés.")]
        else:
            p1 = [seg("Maintenir vos logiciels à jour reste la première protection\u00a0: "),
                  seg("appliquez les mises à jour éditeur", True), seg(" dès leur publication.")]
        nb = stats['total_measures']
        if nb:
            pl = 's' if nb > 1 else ''
            p2 = [seg(f"{nb} mesure{pl} complémentaire{pl}", True),
                  seg(f" {'réduisent' if nb > 1 else 'réduit'} durablement votre exposition, "),
                  seg(f"préventives à {tp['Préventif']}\u00a0%", True), seg(".")]
            if top:
                p2 += [seg(" La mesure prioritaire consiste à "),
                       seg(_lower_first_measure(top.get('organizational_measure', '')), True),
                       seg(f" ({top.get('mitigation_id', '')}).")]
        else:
            p2 = [seg("Aucune mesure spécifique ne ressort de l'analyse\u00a0: votre exposition est limitée. "
                      "Refaites une analyse régulièrement pour vous assurer qu'elle le reste.")]
        return {'paragraphs': [p1, p2], 'facts': MitigationPlanPDFGenerator._facts(stats)}

    @staticmethod
    def _facts(stats):
        tp, top = stats['type_percentages'], stats['top_measure']
        return {'cves': stats['identified_cves_count'], 'mitigations': stats['total_measures'],
                'preventive_pct': tp['Préventif'], 'detective_pct': tp['Détectif'], 'corrective_pct': tp['Curatif'],
                'top_mitigation': top.get('mitigation_id') if top else None}

    @staticmethod
    def _build_in_short_en(stats):
        """« In brief » en anglais : mêmes cas, mêmes chiffres que la version française."""
        seg, pl = report_theme.seg, i18n.plural
        tp, top = stats['type_percentages'], stats['top_measure']
        nb_cves = stats['identified_cves_count']
        if nb_cves:
            one = nb_cves == 1
            p1 = [seg("The "), seg(f"{nb_cves} {pl(nb_cves, 'vulnerability', 'vulnerabilities')}", True),
                  seg(f" {'is' if one else 'are'} fixed first by "), seg("vendor updates", True),
                  seg(", starting with the most exposed services.")]
        else:
            p1 = [seg("Keeping your software up to date remains the first line of defense: "),
                  seg("apply vendor updates", True), seg(" as soon as they are released.")]
        nb = stats['total_measures']
        if nb:
            one = nb == 1
            p2 = [seg(f"{nb} complementary {pl(nb, 'measure')}", True),
                  seg(f" durably {'reduces' if one else 'reduce'} your exposure, "),
                  seg(f"{tp['Préventif']}% preventive", True), seg(".")]
            if top:
                p2 += [seg(" The top-priority measure is to "),
                       seg(_lower_first_measure(i18n.text(top.get('organizational_measure', ''))), True),
                       seg(f" ({top.get('mitigation_id', '')}).")]
        else:
            p2 = [seg("No specific measure stands out from the analysis: your exposure is limited. "
                      "Run a new analysis regularly to make sure it stays that way.")]
        return {'paragraphs': [p1, p2], 'facts': MitigationPlanPDFGenerator._facts(stats)}

    def build_data(self, mitigation_data, stats):
        """Bloc parts.mitigations du JSON canonique : « En clair » et données des visuels (codes)."""
        total = stats['total_measures'] or 1
        types = {vocab.code('mitigation_type', k): {'count': v, 'percentage': round(v / stats['total_measures'] * 100, 1)
                                                    if stats['total_measures'] else 0.0}
                 for k, v in stats['type_distribution'].items()}
        cats = sorted(stats['category_distribution'].items(), key=lambda x: x[1], reverse=True)
        return {
            'in_short': self.build_in_short(stats),
            'visuals': {
                'type_distribution': types,
                'category_distribution': [{'category': vocab.code('mitigation_category', name), 'count': count,
                                           'percentage': round(count / total * 100, 1)} for name, count in cats],
                'priority_matrix': [{
                    'rank': rank, 'mitigation_id': m.get('mitigation_id', ''), 'cve_count': self._cve_count(m),
                    'priority': vocab.code('severity', m.get('priority')) or 'low',
                    'difficulty': vocab.code('difficulty', m.get('implementation_difficulty')),
                } for rank, m in enumerate(mitigation_data[:MATRIX_SIZE], 1)],
                'focus': [{'mitigation_id': m.get('mitigation_id', '')} for m in stats['top_measures']],
            },
        }

    def generate_html_content(self, mitigation_data, stats):
        """Génère le contenu HTML (système de design Exposia)."""
        try:
            org = os.path.basename(os.path.dirname(os.path.abspath(self.data_dir)))
        except Exception:
            org = ""
        org_disp = esc(org.capitalize()) if org else "—"

        prio_class = {'CRITIQUE': 'sev-critical', 'HAUTE': 'sev-high', 'MOYENNE': 'sev-medium', 'FAIBLE': 'sev-low'}
        prio_disp = {'CRITIQUE': 'Critique', 'HAUTE': 'Haute', 'MOYENNE': 'Moyenne', 'FAIBLE': 'Faible'}
        diff_class = {'FAIBLE': 'diff-faible', 'MOYEN': 'diff-moyen', 'ÉLEVÉ': 'diff-eleve',
                      'ELEVE': 'diff-eleve', 'TRÈS ÉLEVÉ': 'diff-tres-eleve', 'TRES ELEVE': 'diff-tres-eleve'}
        diff_disp = {'FAIBLE': 'Faible', 'MOYEN': 'Moyen', 'ÉLEVÉ': 'Élevé',
                     'ELEVE': 'Élevé', 'TRÈS ÉLEVÉ': 'Très élevé', 'TRES ELEVE': 'Très élevé'}

        if i18n.is_en():
            prio_disp = {'CRITIQUE': 'Critical', 'HAUTE': 'High', 'MOYENNE': 'Medium', 'FAIBLE': 'Low'}
            diff_disp = {k: vocab.label('difficulty', vocab.code('difficulty', v), 'en', fallback=v)
                         for k, v in diff_disp.items()}

        def prio_badge(measure):
            p = (measure.get('priority', '') or '').upper()
            return f'<span class="sev-badge {prio_class.get(p, "sev-low")}">{prio_disp.get(p, prio_disp["FAIBLE"])}</span>'

        def diff_badge(measure):
            d = (measure.get('implementation_difficulty', '') or '').upper()
            return f'<span class="diff-badge {diff_class.get(d, "diff-moyen")}">{diff_disp.get(d, esc(d.title()))}</span>'

        def _email_findings(measure):
            try:
                return int(float(measure.get('email_findings', 0) or 0))
            except (TypeError, ValueError):
                return 0

        def coverage_cell(measure):
            n = self._cve_count(measure)
            if not n and _email_findings(measure):
                return tr(T, 'email_cell')
            return str(n) if n else '&mdash;'

        def coverage_sentence(measure):
            n = self._cve_count(measure)
            n_mail = _email_findings(measure)
            if not n and n_mail:
                plural = 's' if (n_mail != 1 if i18n.is_en() else n_mail > 1) else ''
                return tr(T, 'email_cover', n=n_mail, s=plural)
            if n and i18n.is_en():
                return f"<b>{n} {i18n.plural(n, 'vulnerability', 'vulnerabilities')}</b> addressed by this measure."
            if n:
                return f"<b>{n} vuln&eacute;rabilit&eacute;{'s' if n > 1 else ''}</b> concern&eacute;e{'s' if n > 1 else ''} par cette mesure."
            return tr(T, 'good_practice')


        quant_doc = None
        try:
            with open(os.path.join(self.data_dir, 'quantification.json'), encoding='utf-8') as f:
                quant_doc = exposia_quant.localize(json.load(f), i18n.lang())
        except (OSError, ValueError, KeyError):
            quant_doc = None
        quant_by_id = {m['mitigation_id']: m for m in (quant_doc or {}).get('measures', [])}

        def loss_line(measure):
            m = quant_by_id.get(str(measure.get('mitigation_id', '')))
            if not m:
                return ''
            cost = m['cost']['display']['mode'] if m.get('cost') else '&mdash;'
            ratio = (m.get('ratio') or {}).get('mode_display') or '&mdash;'
            return f'\n      <p class="mit-foot">{tr(T, "loss", r=esc(m["reduction"]["display"]["mode"]), c=esc(cost), x=esc(ratio))}</p>'

        rows = ""
        for index, measure in enumerate(mitigation_data[:MATRIX_SIZE]):
            rank_cls = ' r1' if index == 0 else ''
            rows += f"""
      <tr><td><span class="rank{rank_cls}">{index + 1}</span></td><td><strong>{esc(str(measure.get('mitigation_id', '')))}</strong></td><td>{esc(i18n.text(measure.get('organizational_measure', '')))}</td><td>{esc(i18n.label('mitigation_category', measure.get('category', '')))}</td><td class="center">{coverage_cell(measure)}</td><td class="center">{prio_badge(measure)}</td><td class="center">{diff_badge(measure)}</td></tr>"""

        focus = ""
        for measure in stats['top_measures']:
            focus += f"""
  <div class="mit-card">
    <div class="mit-head"><span class="mn">{esc(i18n.text(measure.get('organizational_measure', '')))}</span><span class="mid">{esc(str(measure.get('mitigation_id', '')))}</span></div>
    <div class="mit-body">
      <p>{coverage_sentence(measure)}</p>
      <p>{tr(T, 'complementary')} {esc(i18n.text(measure.get('technical_measure', '')))}</p>
      <p class="mit-foot">{tr(T, 'foot', p=prio_badge(measure), d=diff_badge(measure), t=esc(i18n.label('mitigation_type', measure.get('mitigation_type', ''))))}</p>{loss_line(measure)}
    </div>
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

  <div class="callout">
    <div class="ttl">{tr(report_theme.T, 'in_short')}</div>
    {report_theme.render_in_short(in_short['paragraphs'])}
  </div>

  <div class="xsection"><span class="t">{tr(report_theme.T, 'methodology')}</span></div>
  <p class="prose">{tr(T, 'method')}</p>

  <div class="xsection"><span class="t">{tr(T, 'matrix')}</span></div>
  <table class="xtable measures">
    <colgroup><col style="width:8%"><col style="width:13%"><col style="width:33%"><col style="width:14%"><col style="width:7%"><col style="width:12%"><col style="width:13%"></colgroup>
    <thead><tr>{tr(T, 'th')}</tr></thead>
    <tbody>{rows}
    </tbody>
  </table>
  <p class="table-note">{tr(T, 'matrix_top', k=min(MATRIX_SIZE, len(mitigation_data)), n=len(mitigation_data))} {tr(T, 'matrix_note')}</p>

  <div class="xsection" style="page-break-before: always;"><span class="t">{tr(T, 'focus')}</span></div>
  {focus}
</body>
</html>"""
        return html

    def generate_pdf_report(self, mitigation_data, stats):
        """Génère le rapport PDF avec WeasyPrint"""

        from weasyprint import HTML, CSS
        from weasyprint.text.fonts import FontConfiguration
        try:
            html_content = self.generate_html_content(mitigation_data, stats)

            font_config = FontConfiguration()

            css_content = self.get_pdf_css()

            html_doc = HTML(string=html_content)
            css_doc = CSS(string=css_content, font_config=font_config)

            output_directory = self.output_dir

            os.makedirs(output_directory, exist_ok=True)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            pdf_filename = os.path.join(output_directory, f"mitigation_plan_report_{timestamp}.pdf")

            html_doc.write_pdf(pdf_filename, stylesheets=[css_doc], font_config=font_config)

            ModernUI.status(f"PDF généré avec succès: {pdf_filename}", "success")
            return pdf_filename

        except Exception as e:
            ModernUI.status(f"Erreur lors de la génération PDF: {str(e)}", "error")
            raise

    def generate_report(self):
        """Fonction principale qui orchestre la génération du rapport PDF"""
        try:

            try:
                from weasyprint import HTML
            except ImportError:
                ModernUI.status("WeasyPrint non installé. Installation requise:", "error")
                print("   pip install weasyprint")
                raise ImportError("WeasyPrint requis pour la génération PDF")

            exposia_files, mitigation_files = self.find_csv_files()
            exposia_file = exposia_files[0]
            mitigation_file = mitigation_files[0]

            mitigation_data = self.load_mitigation_data(mitigation_file)
            exposia_data = self.load_exposia_data(exposia_file)

            stats = self.calculate_statistics(mitigation_data, exposia_data)

            pdf_filename = self.generate_pdf_report(mitigation_data, stats)


            return pdf_filename

        except Exception as e:
            ModernUI.status(f"Erreur: {str(e)}", "error")
            raise

def main():
    """Point d'entrée du script"""
    import argparse
    parser = argparse.ArgumentParser(description="Génère le rapport PDF Mitigation Plan.")
    parser.add_argument("-r", "--result-dir", default=None,
                        help="Dossier de campagne (ex. Result/exemple). "
                             "Par défaut : campagne la plus récente sous Result/.")
    parser.add_argument("-d", "--data-dir", default=None,
                        help="Répertoire des CSV d'entrée (défaut : dossier courant)")
    parser.add_argument("-o", "--output-dir", default=None,
                        help="Répertoire de sortie du PDF (défaut : identique à --data-dir)")
    args = parser.parse_args()

    data_dir = args.data_dir or exposia_paths.resolve_data_dir(args.result_dir, None)
    os.chdir(data_dir)
    generator = MitigationPlanPDFGenerator(data_dir='.', output_dir='.')
    generator.generate_report()

if __name__ == "__main__":
    main()

def build_mitigations_data(data_dir='.'):
    """parts.mitigations du JSON canonique, calculé depuis le dossier data/ d'une campagne."""
    generator = MitigationPlanPDFGenerator(data_dir=data_dir, output_dir=data_dir)
    exposia_files, mitigation_files = generator.find_csv_files()
    mitigation_data = generator.load_mitigation_data(mitigation_files[0])
    stats = generator.calculate_statistics(mitigation_data, generator.load_exposia_data(exposia_files[0]))
    return generator.build_data(mitigation_data, stats)

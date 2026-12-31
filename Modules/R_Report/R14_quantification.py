#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R14_quantification.py — Partie 5 du rapport : quantification financière indicative."""

import argparse
import csv
import json
import os
import sys
from datetime import datetime
from html import escape as esc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import exposia_paths
import exposia_i18n as i18n
from exposia_i18n import tr
import exposia_quant as quant
from exposia_ui import ModernUI
import R0_report_theme as report_theme

INPUT = 'quantification.json'

T = {
    'title_tag': ("Quantification indicative", "Indicative quantification"),
    'kicker': ("Partie 5 &middot; Quantification", "Part 5 &middot; Quantification"),
    'title': ("Combien cela pourrait-il co&ucirc;ter&nbsp;?", "What could it cost?"),
    'mes_title': ("Mesures au meilleur retour sur investissement (ROI)", "Measures with the best return on investment (ROI)"),
    'warn': ("<b>Ordres de grandeur simul&eacute;s</b>, fond&eacute;s sur des conventions sectorielles et votre profil d&eacute;clar&eacute;&nbsp;: ils aident &agrave; arbitrer, sans mesurer votre situation r&eacute;elle (sauvegardes, assurance, organisation).",
             "<b>Simulated orders of magnitude</b>, based on sector conventions and your declared profile: they support decisions without measuring your actual situation (backups, insurance, organisation)."),
    'method': ("Trois types d'incidents exclusifs (ran&ccedil;ongiciel, fuite de donn&eacute;es, indisponibilit&eacute;) sont chiffr&eacute;s &agrave; partir de votre secteur et de votre taille&nbsp;: perte d'exploitation, remise en service et co&ucirc;ts li&eacute;s aux donn&eacute;es. Leur fr&eacute;quence annuelle part d'un taux de base sectoriel, relev&eacute; selon le niveau d'exposition de votre surface. La perte annuelle est le co&ucirc;t d'un incident multipli&eacute; par sa fr&eacute;quence. Le <b>ROI</b> d'une mesure rapporte la perte annuelle qu'elle &eacute;vite &agrave; son co&ucirc;t annuel (mise en &oelig;uvre &eacute;tal&eacute;e sur {y}&nbsp;ans). Calcul d&eacute;terministe&nbsp;; hypoth&egrave;ses, formules et sensibilit&eacute; sont dans le digest et l'export CSV.",
               "Three exclusive incident types (ransomware, data breach, outage) are costed from your sector and size: operating loss, recovery and data-related costs. Their annual frequency starts from a sector base rate, raised according to the exposure level of your surface. The annual loss is the cost of an incident multiplied by its frequency. A measure's <b>ROI</b> relates the annual loss it avoids to its annual cost (implementation spread over {y} years). Deterministic calculation; assumptions, formulas and sensitivity are in the digest and the CSV export."),
    'mes_th': ("<th>Mesure</th><th class=\"center\">Perte &eacute;vit&eacute;e (par an)</th><th class=\"center\">Co&ucirc;t annuel estim&eacute;</th><th class=\"center\">ROI</th>",
               "<th>Measure</th><th class=\"center\">Avoided loss (per year)</th><th class=\"center\">Estimated annual cost</th><th class=\"center\">ROI</th>"),
    'mes_note': ("ROI = perte &eacute;vit&eacute;e &divide; co&ucirc;t annuel, sc&eacute;nario central. Chaque mesure est &eacute;valu&eacute;e <b>isol&eacute;ment</b>&nbsp;: les valeurs <b>ne s'additionnent pas</b>. Un ROI inf&eacute;rieur &agrave; &times;1 ne disqualifie pas une mesure (conformit&eacute;, sc&eacute;narios non mod&eacute;lis&eacute;s).",
                 "ROI = avoided loss &divide; annual cost, central scenario. Each measure is assessed <b>in isolation</b>: values <b>do not add up</b>. A ROI below &times;1 does not rule a measure out (compliance, scenarios not modelled)."),
    'swan_note': ("<b>Au-del&agrave; du mod&egrave;le</b>&nbsp;: les crises les plus graves (fournisseur critique d&eacute;faillant, attaques en cascade) ne sont born&eacute;es par aucun chiffrage&nbsp;; elles rel&egrave;vent de la continuit&eacute; d'activit&eacute; (voir la synth&egrave;se).",
                  "<b>Beyond the model</b>: the most serious crises (failing critical supplier, cascading attacks) are bounded by no figure; they call for business continuity (see the summary)."),
    'total': ("Total", "Total"),
    'swan_ttl': ("Au-del&agrave; du mod&egrave;le&nbsp;: cygnes noirs", "Beyond the model: black swans"),
    'swan': ("Les crises les plus graves naissent souvent d'&eacute;v&eacute;nements qu'aucune hypoth&egrave;se n'anticipait&nbsp;: d&eacute;faillance d'un fournisseur critique, attaque en cascade, crises simultan&eacute;es. Le sc&eacute;nario d&eacute;favorable n'en est pas une borne. La r&eacute;ponse rel&egrave;ve de la continuit&eacute; d'activit&eacute;&nbsp;: plans de continuit&eacute; et de reprise, fonctionnement en mode d&eacute;grad&eacute;, exercices de crise.",
             "The most serious crises often stem from events no assumption anticipated: failure of a critical supplier, cascading attacks, simultaneous crises. The unfavourable scenario does not bound them. The answer lies in business continuity: continuity and recovery plans, degraded-mode operation, crisis exercises."),
    'limits': ("""<ul>
<li><b>Illustratif</b>&nbsp;: deux organisations de m&ecirc;me profil obtiennent des r&eacute;sultats proches, quelle que soit leur r&eacute;alit&eacute; interne.</li>
<li><b>Valeurs conventionnelles</b>&nbsp;: chiffre d'affaires, dur&eacute;es, forfaits, taux de base et effets des mesures sont des conventions ou des ordres de grandeur publics.</li>
<li><b>Arr&ecirc;ts courts sous-estim&eacute;s</b>&nbsp;: la perte d'exploitation est proportionnelle &agrave; la dur&eacute;e, alors que les premi&egrave;res heures co&ucirc;tent souvent davantage (p&eacute;nalit&eacute;s, transactions perdues)&nbsp;; un arr&ecirc;t long peut faire partir des clients, ce que le mod&egrave;le ne capte pas.</li>
<li><b>Cas non mod&eacute;lis&eacute;s</b>&nbsp;: rattrapage de production ou facturation diff&eacute;r&eacute;e (perte surestim&eacute;e), p&eacute;nalit&eacute;s contractuelles (perte sous-estim&eacute;e), saisonnalit&eacute;.</li>
<li><b>Secteurs non marchands</b>&nbsp;: le budget de fonctionnement sert de r&eacute;f&eacute;rence&nbsp;; la perte calcul&eacute;e est une valorisation, pas une perte comptable.</li>
<li><b>Mesures</b>&nbsp;: efficacit&eacute; et co&ucirc;t sont des jugements d'expert&nbsp;; les valeurs ne s'additionnent pas.</li>
<li><b>Aucune valeur actuarielle ni assurantielle.</b> Montants arrondis &agrave; deux chiffres significatifs&nbsp;: ils donnent un ordre de grandeur.</li>
</ul>""",
               """<ul>
<li><b>Illustrative</b>: two organisations with the same profile get similar results, whatever their internal reality.</li>
<li><b>Conventional values</b>: turnover, durations, flat amounts, base rates and measure effects are conventions or public orders of magnitude.</li>
<li><b>Short outages underestimated</b>: operating loss is proportional to duration, while the first hours often cost more (penalties, lost transactions); a long outage may drive customers away, which the model does not capture.</li>
<li><b>Cases not modelled</b>: production catch-up or deferred billing (loss overestimated), contractual penalties (loss underestimated), seasonality.</li>
<li><b>Non-market sectors</b>: the operating budget is used as reference; the computed loss is a valuation, not an accounting loss.</li>
<li><b>Measures</b>: efficacy and cost are expert judgements; values do not add up.</li>
<li><b>No actuarial or insurance value.</b> Amounts rounded to two significant figures: they give an order of magnitude.</li>
</ul>"""),
}


def load(data_dir):
    path = os.path.join(data_dir, INPUT)
    if not os.path.exists(path):
        return None
    with open(path, encoding='utf-8') as f:
        return quant.localize(json.load(f), i18n.lang())


def measure_texts(data_dir):
    """Texte organisationnel des mesures du plan (mitigation_prioritization_enhanced.csv)."""
    path = os.path.join(data_dir, 'mitigation_prioritization_enhanced.csv')
    try:
        with open(path, encoding='utf-8', newline='') as f:
            return {r['mitigation_id']: r.get('organizational_measure', '') for r in csv.DictReader(f, delimiter=';')}
    except OSError:
        return {}


def build_in_short(doc, lang=None):
    """Encadré « En clair » (segments) et faits utilisés."""
    lang = lang or i18n.lang()
    seg = report_theme.seg
    c = doc['cases']
    L = quant.LABELS['en' if lang == 'en' else 'fr']
    main = L[doc['main_scenario']].lower()
    top = doc['sensitivity'][0] if doc['sensitivity'] else None
    cen = c['central']['scenarios']
    rated = [m for m in doc.get('measures', []) if m.get('ratio')]
    above = sum(1 for m in rated if m['ratio']['mode'] >= 1)
    per = sorted(((L[sc].lower(), cen[sc]['sle'], cen[sc]['sle_display']) for sc in quant.SCENARIOS), key=lambda t: -t[1])
    rng = quant.money_range({'min': per[-1][1], 'max': per[0][1]}, 'en' if lang == 'en' else 'fr')
    art = {'ransomware': 'le ', 'data_breach': 'la ', 'outage': "l'"}[doc['main_scenario']]
    if lang == 'en':
        p1 = [seg("An incident would cost you "), seg(rng, True), seg(" depending on its type. Weighted by how often it is likely to occur, the risk amounts to about "),
              seg(f"{c['central']['total_display']} per year", True),
              seg(f" ({doc['range_display']} depending on the assumptions), mostly from "), seg(main, True), seg(".")]
        p3 = []
        if rated:
            p3 = [seg(f"{above} of the {len(rated)}", True), seg(" costed measures " + ("saves" if above == 1 else "save") + " more than " + ("it costs" if above == 1 else "they cost")),
                  seg(": the best returns are listed below." if above else ".")]
        if doc.get('observed_claim') == 'domain':
            (p3 or p1).append(seg(" A ransomware claim targets your domain: it is reported in the summary and is not part of this calculation."))
    else:
        p1 = [seg("Un incident vous coûterait "), seg(rng, True), seg(" selon sa nature. Rapporté à sa fréquence probable, le risque représente environ "),
              seg(f"{c['central']['total_display']} par an", True),
              seg(f" ({doc['range_display']} selon les hypothèses), porté surtout par " + art), seg(main, True), seg(".")]
        p3 = []
        if rated:
            p3 = [seg(f"{above} des {len(rated)}", True), seg(" mesures chiffrées " + ("rapporte plus qu'elle ne coûte" if above == 1 else "rapportent plus qu'elles ne coûtent")),
                  seg("\u00a0: les meilleurs retours sont ci-dessous." if above else ".")]
        if doc.get('observed_claim') == 'domain':
            (p3 or p1).append(seg(" Une revendication de rançongiciel vise votre domaine : elle est signalée en synthèse et n'entre pas dans ce calcul."))
    facts = {'ale_central': round(c['central']['total'], 2), 'ale_favorable': round(c['favorable']['total'], 2),
             'ale_unfavorable': round(c['unfavorable']['total'], 2), 'main_scenario': doc['main_scenario'],
             'top_assumption': top['parameter'] if top else None,
             'measures_ratio_above_1': above, 'measures_costed': len(rated)}
    return {'paragraphs': [x for x in (p1, p3) if x], 'facts': facts}


def ranked_measures(doc, top=3):
    """Mesures chiffrées, de la meilleure à la moins bonne (rapport central, puis rang du plan)."""
    rated = [m for m in doc.get('measures', []) if m.get('ratio')]
    return sorted(rated, key=lambda m: (-m['ratio']['mode'], m['rank']))[:top]


def _years(doc):
    return next((a['mode'] for a in doc.get('assumptions', []) if a['name'] == 'cost_years'), 3)


def generate_html(doc, data_dir, org_disp):
    lang = i18n.lang()
    in_short = build_in_short(doc, lang)
    years = quant._fmt_number(_years(doc), lang)

    texts = measure_texts(data_dir)
    mes = ''
    for m in ranked_measures(doc):
        label = i18n.text(texts.get(m['mitigation_id'], '')) or ''
        cost = esc(m['cost']['display']['mode']) if m.get('cost') else '&mdash;'
        mes += (f"<tr><td><strong>{esc(m['mitigation_id'])}</strong><br><span class=\"small\">{esc(label)}</span></td>"
                f"<td class=\"center\">{esc(m['reduction']['display']['mode'])}</td>"
                f"<td class=\"center\">{cost}</td>"
                f"<td class=\"center\"><strong>{esc(m['ratio']['mode_display'])}</strong></td></tr>")
    mes_section = '' if not mes else f"""
  <div class="xsection"><span class="t">{tr(T, 'mes_title')}</span></div>
  <table class="xtable quant mes">
    <colgroup><col style="width:56%"><col style="width:16%"><col style="width:16%"><col style="width:12%"></colgroup>
    <thead><tr>{tr(T, 'mes_th')}</tr></thead><tbody>{mes}</tbody>
  </table>
  <p class="table-note">{tr(T, 'mes_note')}</p>"""


    return f"""<!DOCTYPE html>
<html lang="{lang}">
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
  <p class="global-level">{tr(T, 'warn')}</p>

  <div class="xsection"><span class="t">{tr(report_theme.T, 'methodology')}</span></div>
  <p class="prose">{tr(T, 'method').replace('{y}', years)}</p>
{mes_section}

  <p class="swan-note">{tr(T, 'swan_note')}</p>
</body>
</html>"""


def css():
    return report_theme.get_exposia_css() + """
    .xtable.quant.mes td { padding:1.9mm 2.6mm; }
    .xtable.quant.mes td .small { font-size:7pt; }
    .global-level { font-size:8.5pt; color:#6A7191; line-height:1.5; margin:-4mm 0 6mm; }
    .swan-note { font-size:8pt; color:#6A7191; line-height:1.45; margin-top:3mm; border-left:3px solid #E2E3EA; padding-left:3mm; }
    .xtable.quant { table-layout: fixed; }
    .xtable.quant th, .xtable.quant td { padding:2.6mm 2.6mm; font-size:8.5pt; word-break:break-word; }
    .xtable.quant th { font-size:7.2pt; }
    .small { font-size:7.5pt; color:#6A7191; }
    .table-note { font-size:8pt; color:#8A90AC; margin-top:2.5mm; line-height:1.5; }
"""


def main(argv=None):
    ap = argparse.ArgumentParser(description="Partie 5 du rapport : quantification indicative (absente avec --skip-quantify).")
    ap.add_argument('-r', '--result-dir', default=None, help="Dossier de campagne.")
    ap.add_argument('-d', '--data-dir', default=None, help="Dossier data/ de la campagne.")
    args = ap.parse_args(argv)
    data_dir = args.data_dir or exposia_paths.resolve_data_dir(args.result_dir, None)
    doc = load(data_dir)
    if doc is None:
        ModernUI.status("Pas de quantification pour cette campagne (--skip-quantify ou échec de Q1) : partie 5 non produite.", "info")
        return 0
    from weasyprint import HTML, CSS
    from weasyprint.text.fonts import FontConfiguration
    org = os.path.basename(os.path.dirname(os.path.abspath(data_dir)))
    org_disp = esc(org.capitalize()) if org else "—"
    fonts = FontConfiguration()
    out = os.path.join(data_dir, f"quantification_report_{datetime.now():%Y%m%d_%H%M%S}.pdf")
    HTML(string=generate_html(doc, data_dir, org_disp)).write_pdf(
        out, stylesheets=[CSS(string=css(), font_config=fonts)], font_config=fonts)
    ModernUI.status(f"PDF généré avec succès: {os.path.basename(out)}", "success")
    return 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exposia_quant.py — Quantification financière indicative (cadrage §3)."""

import csv
import math
import os

import exposia_paths

SCENARIOS = ('ransomware', 'data_breach', 'outage')
CASES = ('favorable', 'central', 'unfavorable')
_POINT = {'favorable': 'min', 'central': 'mode', 'unfavorable': 'max'}
SEVERITIES = ('Low', 'Medium', 'High', 'Critical')

SENSITIVITY_PARAMS = ('ca', 'dep_si', 'arret_ransom', 'arret_indispo', 'recovery', 'data_base',
                      'aro_ransomware', 'aro_data_breach', 'aro_outage')

LABELS = {
    'fr': {
        'ransomware': "Rançongiciel", 'data_breach': "Fuite de données", 'outage': "Indisponibilité",
        'ca': "Chiffre d'affaires annuel", 'budget': "Budget annuel de fonctionnement",
        'dep_si': "Part de l'activité dépendante du SI", 'arret_ransom': "Durée d'arrêt (rançongiciel)",
        'arret_indispo': "Durée d'arrêt (indisponibilité)", 'recovery': "Coûts de reprise par incident",
        'data_base': "Forfait des coûts liés aux données", 'facteur_donnees': "Facteur de sensibilité des données du secteur",
        'base_jours': "Base de jours d'activité par an",
        'aro_ransomware': "Fréquence de base (rançongiciel)", 'aro_data_breach': "Fréquence de base (fuite de données)",
        'aro_outage': "Fréquence de base (indisponibilité)",
        'multiplier': "Multiplicateur de fréquence (indice de surface technique)", 'aro_cap': "Plafond de fréquence annuelle",
        'double_extortion_share': "Part des coûts liés aux données retenue pour un rançongiciel",
        'cost_years': "Durée d'étalement du coût d'une mesure",
    },
    'en': {
        'ransomware': "Ransomware", 'data_breach': "Data breach", 'outage': "Outage",
        'ca': "Annual turnover", 'budget': "Annual operating budget",
        'dep_si': "Share of activity dependent on IT", 'arret_ransom': "Downtime (ransomware)",
        'arret_indispo': "Downtime (outage)", 'recovery': "Recovery costs per incident",
        'data_base': "Data-related costs (flat amount)", 'facteur_donnees': "Sector data sensitivity factor",
        'base_jours': "Activity days per year",
        'aro_ransomware': "Base frequency (ransomware)", 'aro_data_breach': "Base frequency (data breach)",
        'aro_outage': "Base frequency (outage)",
        'multiplier': "Frequency multiplier (technical surface index)", 'aro_cap': "Annual frequency cap",
        'double_extortion_share': "Share of data-related costs retained for ransomware",
        'cost_years': "Spreading period of a measure's cost",
    },
}


class QuantError(Exception):
    """Paramètres absents ou profil inconnu."""


def _rows(base, name):
    with open(os.path.join(base, name), encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter=';'))


def _num(text):
    text = str(text if text is not None else '').strip().replace(',', '.')
    return float(text) if text else None


def _triplet(row, prefix):
    return {k: _num(row[f"{prefix}_{k}"]) for k in ('min', 'mode', 'max')}


def load_params(parameters_dir=None):
    """Tables de Parameters/Quantification/ en dictionnaires (lève QuantError si un fichier manque)."""
    base = os.path.join(parameters_dir or exposia_paths.parameters_dir(), 'Quantification')
    try:
        sizes = {r['taille']: {**{p: _triplet(r, p) for p in ('ca', 'recovery', 'data_base')},
                               'origin_ca': r.get('origine_ca', ''), 'origin_costs': r.get('origine_forfaits', '')}
                 for r in _rows(base, 'size_profile.csv')}
        sectors = {}
        for r in _rows(base, 'sector_profile.csv'):
            sectors[r['secteur']] = {
                'reference': (r.get('reference') or 'ca').strip(), 'base_jours': _num(r['base_jours']),
                'dep_si': _triplet(r, 'dep_si'), 'facteur_donnees': _num(r['facteur_donnees']),
                'arret_ransom': _triplet(r, 'arret_ransom'), 'arret_indispo': _triplet(r, 'arret_indispo'),
                'origin': r.get('origine', ''),
            }
        rates = {}
        for r in _rows(base, 'base_rates.csv'):
            rates.setdefault(r['taille'], {})[r['scenario']] = {**_triplet(r, 'aro'), 'origin': r.get('origine', '')}
        effects = {}
        for r in _rows(base, 'measure_effects.csv'):
            effects.setdefault(r['levier'], {})[r['efficacite']] = {k: _num(r[k]) for k in ('min', 'mode', 'max')}
        acs = {}
        for r in _rows(base, 'acs_costs.csv'):
            acs.setdefault(r['classe'], {})[r['taille']] = {k: _num(r[k]) for k in ('min', 'mode', 'max')}
        acs_class = {r['difficulte'].strip(): r['classe'].strip() for r in _rows(base, 'acs_difficulty.csv')}
        constants = {r['nom']: _num(r['valeur']) for r in _rows(base, 'model_constants.csv')}
        tag_scenario = {}
        for r in _rows(base, 'tag_scenario.csv'):
            tag_scenario.setdefault(r['tag'].strip(), set()).add(r['scenario'].strip())
        sources = _rows(base, 'sources.csv')
    except (OSError, KeyError, ValueError) as e:
        raise QuantError(f"paramètres de quantification illisibles ({base}) : {e}")
    return {'sizes': sizes, 'sectors': sectors, 'rates': rates, 'effects': effects, 'acs': acs,
            'acs_class': acs_class, 'constants': constants, 'tag_scenario': tag_scenario, 'sources': sources}


def multiplier(params, surface_level):
    """Multiplicateur de fréquence lié à l'indice de surface technique (Medium si inconnu)."""
    level = str(surface_level or 'Medium').strip().capitalize()
    level = level if level in SEVERITIES else 'Medium'
    return params['constants'][f"multiplier_{level.lower()}"], level


def _values(params, sector, size, point, overrides=None):
    """Jeu de valeurs pour un point (min / mode / max), avec d'éventuels paramètres forcés."""
    s, z, r = params['sectors'][sector], params['sizes'][size], params['rates'][size]
    v = {'ca': z['ca'][point], 'recovery': z['recovery'][point], 'data_base': z['data_base'][point],
         'dep_si': s['dep_si'][point], 'arret_ransom': s['arret_ransom'][point],
         'arret_indispo': s['arret_indispo'][point],
         'aro_ransomware': r['ransomware'][point], 'aro_data_breach': r['data_breach'][point],
         'aro_outage': r['outage'][point]}
    for name, p in (overrides or {}).items():
        v[name] = _values(params, sector, size, p)[name]
    return v


def evaluate(params, sector, size, surface_level, point='mode', overrides=None):
    """Un calcul complet : détail par scénario et ALE total, montants exacts."""
    if sector not in params['sectors']:
        raise QuantError(f"secteur sans profil de quantification : {sector}")
    if size not in params['sizes'] or size not in params['rates']:
        raise QuantError(f"taille sans profil de quantification : {size}")
    s, c = params['sectors'][sector], params['constants']
    v = _values(params, sector, size, point, overrides)
    mult, _ = multiplier(params, surface_level)
    day = v['ca'] / s['base_jours']
    data = v['data_base'] * s['facteur_donnees']
    parts = {
        'ransomware': {'operating_loss': day * v['dep_si'] * v['arret_ransom'], 'recovery': v['recovery'],
                       'data_costs': data * c['double_extortion_share']},
        'data_breach': {'operating_loss': 0.0, 'recovery': v['recovery'], 'data_costs': data},
        'outage': {'operating_loss': day * v['dep_si'] * v['arret_indispo'], 'recovery': v['recovery'],
                   'data_costs': 0.0},
    }
    out, total = {}, 0.0
    for sc in SCENARIOS:
        aro = min(v[f"aro_{sc}"] * mult, c['aro_cap'])
        sle = sum(parts[sc].values())
        out[sc] = {**parts[sc], 'sle': sle, 'aro': aro, 'ale': sle * aro}
        total += sle * aro
    return {'scenarios': out, 'total': total}


def cases(params, sector, size, surface_level):
    """Les trois calculs déterministes."""
    return {case: evaluate(params, sector, size, surface_level, _POINT[case]) for case in CASES}


def sensitivity(params, sector, size, surface_level, top=3):
    """Chaque paramètre poussé seul à son max (puis à son min), les autres au mode."""
    central = evaluate(params, sector, size, surface_level, 'mode')['total']
    rows = []
    for name in SENSITIVITY_PARAMS:
        hi = evaluate(params, sector, size, surface_level, 'mode', {name: 'max'})['total'] - central
        lo = evaluate(params, sector, size, surface_level, 'mode', {name: 'min'})['total'] - central
        rows.append({'parameter': name, 'delta_high': hi, 'delta_low': lo})
    total = sum(max(r['delta_high'], 0.0) for r in rows) or 1.0
    for r in rows:
        r['share'] = max(r['delta_high'], 0.0) / total
    rows.sort(key=lambda r: (-r['share'], r['parameter']))
    return rows[:top] if top else rows


def assumptions(params, sector, size, surface_level, lang='fr'):
    """Tableau « Hypothèses retenues » : valeurs telles que saisies, avec leur origine."""
    s, z, r, c = params['sectors'][sector], params['sizes'][size], params['rates'][size], params['constants']
    L = LABELS['en' if lang == 'en' else 'fr']
    mult, level = multiplier(params, surface_level)
    ref = 'budget' if s['reference'] == 'budget' else 'ca'
    rows = [
        ('ca', L[ref], 'EUR', z['ca'], z['origin_ca']),
        ('dep_si', L['dep_si'], 'ratio', s['dep_si'], s['origin']),
        ('arret_ransom', L['arret_ransom'], 'days', s['arret_ransom'], s['origin']),
        ('arret_indispo', L['arret_indispo'], 'days', s['arret_indispo'], s['origin']),
        ('recovery', L['recovery'], 'EUR', z['recovery'], z['origin_costs']),
        ('data_base', L['data_base'], 'EUR', z['data_base'], z['origin_costs']),
    ]
    rows += [(f"aro_{sc}", L[f"aro_{sc}"], 'per_year', {k: r[sc][k] for k in ('min', 'mode', 'max')}, r[sc]['origin'])
             for sc in SCENARIOS]
    single = [('base_jours', L['base_jours'], 'days', s['base_jours'], s['origin']),
              ('facteur_donnees', L['facteur_donnees'], 'factor', s['facteur_donnees'], s['origin']),
              ('multiplier', f"{L['multiplier']} : {level}" if lang != 'en' else f"{L['multiplier']}: {level}",
               'factor', mult, 'convention'),
              ('aro_cap', L['aro_cap'], 'per_year', c['aro_cap'], 'convention'),
              ('double_extortion_share', L['double_extortion_share'], 'ratio', c['double_extortion_share'], 'convention'),
              ('cost_years', L['cost_years'], 'years', cost_years(params), 'convention')]
    out = [{'name': n, 'label': lab, 'unit': u, 'min': t['min'], 'mode': t['mode'], 'max': t['max'], 'origin': o}
           for n, lab, u, t, o in rows]
    out += [{'name': n, 'label': lab, 'unit': u, 'min': val, 'mode': val, 'max': val, 'origin': o}
            for n, lab, u, val, o in single]
    return out


def measure_value(params, central, size, measure):
    """Réduction de perte attendue d'une mesure, sur l'ALE central seulement."""
    scenarios = sorted({sc for t in measure.get('tags', []) for sc in params['tag_scenario'].get(t, ())},
                       key=SCENARIOS.index)
    if not scenarios:
        return None
    kind = str(measure.get('type') or '').strip()
    eff = str(measure.get('efficacy') or 'Moyenne').strip()
    factor = params['constants']['detective_factor']
    if kind == 'Préventif':
        rates, base = params['effects']['aro'][eff], {sc: central['scenarios'][sc]['ale'] for sc in scenarios}
    else:
        rates = params['effects']['impact'][eff]
        comp = ('operating_loss', 'recovery') if kind == 'Curatif' else ('operating_loss', 'data_costs')
        scale = 1.0 if kind == 'Curatif' else factor
        base = {sc: central['scenarios'][sc]['aro'] * scale * sum(central['scenarios'][sc][k] for k in comp)
                for sc in scenarios}
    reduction = {k: sum(base.values()) * rates[k] for k in ('min', 'mode', 'max')}
    cost_class = params['acs_class'].get(str(measure.get('difficulty') or '').strip())
    project = dict(params['acs'][cost_class][size]) if cost_class else None
    years = cost_years(params)
    cost = {k: v / years for k, v in project.items()} if project else None
    net = ({'min': reduction['min'] - cost['max'], 'mode': reduction['mode'] - cost['mode'],
            'max': reduction['max'] - cost['min']} if cost else None)
    return {'mitigation_id': measure['id'], 'scenarios': scenarios, 'lever': 'frequency' if kind == 'Préventif' else 'impact',
            'reduction': reduction, 'cost_class': cost_class, 'cost_project': project, 'cost': cost, 'net': net,
            'ratio': ratio(reduction, cost)}


def cost_years(params):
    """Durée d'étalement du coût de mise en œuvre (3 ans par convention, au moins 1)."""
    return max(1.0, params['constants'].get('cost_years', 3.0))


def ratio(reduction, cost):
    """Rapport réduction / coût annuel : central = mode / mode, bas = min / max,"""
    if not cost or not cost.get('mode'):
        return None
    return {'min': reduction['min'] / cost['max'] if cost['max'] else None,
            'mode': reduction['mode'] / cost['mode'],
            'max': reduction['max'] / cost['min'] if cost['min'] else None}


def round_sig(value, digits=2):
    """Arrondi à deux chiffres significatifs (8 420 -> 8 400 ; 3 874 000 -> 3 900 000)."""
    if not value:
        return 0.0
    magnitude = math.floor(math.log10(abs(value)))
    factor = 10 ** (magnitude - digits + 1)
    q = abs(value) / factor
    return math.copysign(math.floor(q + 0.5) * factor, value)


def _fmt_number(x, lang, decimals=0):
    text = f"{x:,.{decimals}f}"
    if lang == 'en':
        return text
    return text.replace(',', '\u00a0').replace('.', ',')


def money(value, lang='fr'):
    """Montant lisible, deux chiffres significatifs : « 8 400 € », « 140 k€ », « 3,9 M€ »"""
    v = round_sig(value)
    sign = '-' if v < 0 else ''
    v = abs(v)
    for limit, div, unit_fr, unit_en in ((1e9, 1e9, 'Md€', 'bn'), (1e6, 1e6, 'M€', 'M'), (1e4, 1e3, 'k€', 'k')):
        if v >= limit:
            q = v / div
            dec = 0 if q >= 10 or float(q).is_integer() else 1
            num = _fmt_number(q, lang, dec)
            return f"{sign}€{num}{unit_en}" if lang == 'en' else f"{sign}{num} {unit_fr}"
    num = _fmt_number(v, lang)
    return f"{sign}€{num}" if lang == 'en' else f"{sign}{num} €"


def money_range(rng, lang='fr'):
    """« 2 400 € à 6 100 € » / « €2,400 to €6,100 » ; une seule valeur si les bornes s'arrondissent pareil."""
    lo, hi = money(rng['min'], lang), money(rng['max'], lang)
    return lo if lo == hi else (f"{lo} to {hi}" if lang == 'en' else f"{lo} à {hi}")


def ratio_display(value, lang='fr'):
    """« ×1,4 » / « ×1.4 » ; « <×0,1 » et « >×10 » aux extrémités ; « — » si non calculable."""
    if value is None:
        return '—'
    if value < 0.1:
        return '<×0,1' if lang != 'en' else '<×0.1'
    if value >= 10:
        return '>×10'
    v = math.floor(value * 10 + 0.5) / 10
    return f"×{_fmt_number(v, lang, 1)}"


def share_display(share):
    """Part arrondie à 5 points : 0,68 -> 70 (%)."""
    return int(5 * round(share * 100 / 5))


def _range_fields(rng, lang):
    rng['display'] = {k: money(rng[k], lang) for k in ('min', 'mode', 'max')}
    rng['range_display'] = money_range(rng, lang)


def origin_text(origin, lang='fr'):
    """Origine d'une hypothèse dans la langue du rendu. Le JSON garde le texte"""
    origin = str(origin or '')
    if lang != 'en' or not origin or origin == 'convention':
        return origin
    import exposia_i18n
    return exposia_i18n._load().get(origin, origin)


def localize(doc, lang='fr'):
    """Recalcule les montants affichés et les libellés d'un quantification.json dans"""
    lang = 'en' if lang == 'en' else 'fr'
    L = LABELS[lang]
    budget = (doc.get('profile') or {}).get('reference') == 'budget'
    for case in doc['cases'].values():
        case['total_display'] = money(case['total'], lang)
        for d in case['scenarios'].values():
            d['ale_display'], d['sle_display'] = money(d['ale'], lang), money(d['sle'], lang)
    doc['range_display'] = money_range({'min': doc['cases']['favorable']['total'],
                                        'max': doc['cases']['unfavorable']['total']}, lang)
    for s in doc.get('sensitivity', []):
        s['label'] = L['budget'] if (s['parameter'] == 'ca' and budget) else L.get(s['parameter'], s['parameter'])
    for a in doc.get('assumptions', []):
        name = a['name']
        if name == 'ca':
            a['label'] = L['budget' if budget else 'ca']
        elif name == 'multiplier':
            level = doc.get('surface_index') or ''
            a['label'] = f"{L['multiplier']}: {level}" if lang == 'en' else f"{L['multiplier']} : {level}"
        elif name in L:
            a['label'] = L[name]
        a['origin'] = origin_text(a.get('origin', ''), lang)
    for m in doc.get('measures', []):
        _range_fields(m['reduction'], lang)
        if m.get('cost'):
            _range_fields(m['cost'], lang)
        if m.get('cost_project'):
            _range_fields(m['cost_project'], lang)
        if m.get('net'):
            m['net']['mode_display'] = money(m['net']['mode'], lang)
        if m.get('ratio'):
            m['ratio']['mode_display'] = ratio_display(m['ratio']['mode'], lang)
    doc['lang'] = lang
    return doc

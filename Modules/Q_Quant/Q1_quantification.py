#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Q1_quantification.py — Quantification financière indicative d'une campagne."""

import argparse
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import exposia_paths
import exposia_i18n as i18n
import exposia_quant as quant
import exposia_cti
from exposia_ui import ModernUI

OUTPUT = 'quantification.json'
QUANT_VERSION = '1.1.0'


def _json(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def load_catalog(parameters_dir=None):
    """mitigation_measures.csv -> {id: {type, efficacy, difficulty, tags}} (une mesure = un tag)."""
    path = os.path.join(parameters_dir or exposia_paths.parameters_dir(), 'mitigation_measures.csv')
    out = {}
    with open(path, encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f, delimiter=';'):
            mid = (r.get('ID Mitigation') or '').strip()
            entry = out.setdefault(mid, {'type': (r.get('Type') or '').strip(),
                                         'efficacy': (r.get('Efficacité') or 'Moyenne').strip(),
                                         'difficulty': (r.get('Difficulté_implémentation') or '').strip(),
                                         'tags': []})
            tag = (r.get('Tag Attack Path') or '').strip()
            if tag and tag not in entry['tags']:
                entry['tags'].append(tag)
    return out


def load_plan(data_dir):
    path = os.path.join(data_dir, 'mitigation_prioritization_enhanced.csv')
    if not os.path.exists(path):
        return []
    with open(path, encoding='utf-8', newline='') as f:
        return [(r.get('mitigation_id') or '').strip() for r in csv.DictReader(f, delimiter=';')]


def _rng(rng, lang):
    return {'min': rng['min'], 'mode': rng['mode'], 'max': rng['max'],
            'display': {k: quant.money(rng[k], lang) for k in ('min', 'mode', 'max')},
            'range_display': quant.money_range(rng, lang)}


def build(data_dir, lang=None, parameters_dir=None):
    """Document quantification.json (dict) ; lève quant.QuantError si le profil manque."""
    lang = lang or i18n.lang()
    summary = _json(os.path.join(data_dir, 'run_summary.json')) or {}
    profile = summary.get('threat_profile') or {}
    sector, size = profile.get('secteur'), profile.get('taille')
    if not sector or not size:
        raise quant.QuantError("profil absent de run_summary.json (secteur, taille) : lancez d'abord D3")
    surface = summary.get('criticality_rating') or 'Medium'
    params = quant.load_params(parameters_dir)
    mult, level = quant.multiplier(params, surface)
    calc = quant.cases(params, sector, size, level)
    central = calc['central']

    out_cases = {}
    for case, res in calc.items():
        out_cases[case] = {
            'total': res['total'], 'total_display': quant.money(res['total'], lang),
            'scenarios': {sc: {**{k: v for k, v in d.items()},
                               'ale_display': quant.money(d['ale'], lang), 'sle_display': quant.money(d['sle'], lang)}
                          for sc, d in res['scenarios'].items()},
        }

    labels = quant.LABELS['en' if lang == 'en' else 'fr']
    sens = [{'parameter': r['parameter'], 'label': labels[r['parameter']] if r['parameter'] != 'ca' or
             params['sectors'][sector]['reference'] != 'budget' else labels['budget'],
             'share': r['share'], 'share_display': quant.share_display(r['share']),
             'delta_high': r['delta_high'], 'delta_low': r['delta_low']}
            for r in quant.sensitivity(params, sector, size, level)]

    catalog = load_catalog(parameters_dir)
    measures, unlinked = [], []
    for rank, mid in enumerate(load_plan(data_dir), 1):
        info = catalog.get(mid)
        value = quant.measure_value(params, central, size, {'id': mid, **info}) if info else None
        if value is None:
            unlinked.append(mid)
            continue
        measures.append({
            'mitigation_id': mid, 'rank': rank, 'scenarios': value['scenarios'], 'lever': value['lever'],
            'type': info['type'], 'efficacy': info['efficacy'],
            'reduction': _rng(value['reduction'], lang),
            'cost_class': value['cost_class'],
            'cost': _rng(value['cost'], lang) if value['cost'] else None,
            'cost_project': _rng(value['cost_project'], lang) if value['cost_project'] else None,
            'net': ({**value['net'], 'mode_display': quant.money(value['net']['mode'], lang)} if value['net'] else None),
            'ratio': ({**value['ratio'], 'mode_display': quant.ratio_display(value['ratio']['mode'], lang)}
                      if value['ratio'] else None),
        })

    claim = exposia_cti.claim_status(_json(os.path.join(data_dir, 'observed_threat.json')))
    return {
        'version': QUANT_VERSION, 'status': 'simulated', 'currency': 'EUR', 'lang': lang,
        'profile': {'sector': sector, 'size': size, 'reference': params['sectors'][sector]['reference']},
        'surface_index': level, 'multiplier': mult,
        'cases': out_cases,
        'range_display': quant.money_range({'min': calc['favorable']['total'], 'max': calc['unfavorable']['total']}, lang),
        'main_scenario': max(quant.SCENARIOS, key=lambda sc: central['scenarios'][sc]['ale']),
        'sensitivity': sens,
        'assumptions': quant.assumptions(params, sector, size, level, lang),
        'measures': measures,
        'unlinked_measures': unlinked,
        'observed_claim': claim,
        'sources': params['sources'],
    }


def write(doc, data_dir):
    path = os.path.join(data_dir, OUTPUT)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(doc, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write('\n')
    os.replace(tmp, path)
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(description="Quantification financière indicative (simulée) d'une campagne.")
    ap.add_argument('-r', '--result-dir', default=None, help="Dossier de campagne (ex. Result/exemple).")
    ap.add_argument('-d', '--data-dir', default=None, help="Dossier data/ de la campagne.")
    args = ap.parse_args(argv)
    try:
        data_dir = args.data_dir or exposia_paths.resolve_data_dir(args.result_dir, None)
        doc = build(data_dir)
        write(doc, data_dir)
    except quant.QuantError as e:
        ModernUI.status(f"Quantification non calculée : {e}", "error")
        return 2
    except (OSError, ValueError, KeyError) as e:
        ModernUI.status(f"Quantification non calculée : {e}", "error")
        return 1
    c = doc['cases']
    ModernUI.status(f"Quantification (indicative, simulée) : perte annuelle attendue centrale {c['central']['total_display']} "
                    f"(de {c['favorable']['total_display']} à {c['unfavorable']['total_display']}) ; "
                    f"{len(doc['measures'])} mesure(s) valorisée(s)", "success")
    return 0


if __name__ == '__main__':
    sys.exit(main())

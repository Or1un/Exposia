#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exposia_frameworks.py — Correspondances indicatives entre les mesures du"""

import csv
import os

import exposia_paths

NIS2 = 'nis2'
ISO27001 = 'iso27001'
FRAMEWORKS = (NIS2, ISO27001)
NIS2_CODES = tuple('abcdefghij')
ISO27001_TOTAL = 93

_COLUMN = {NIS2: 'NIS2', ISO27001: 'ISO27001'}
_cache = {}


def _iso_key(code):
    try:
        return tuple(int(x) for x in str(code).split('.'))
    except ValueError:
        return (999, str(code))


def sort_codes(framework, codes):
    """Ordre naturel : a < b … pour NIS2, 5.9 < 5.15 < 8.2 pour ISO."""
    codes = set(codes)
    return sorted(codes, key=_iso_key) if framework == ISO27001 else sorted(codes)


def load(parameters_dir=None):
    """(mapping, labels) : mapping[mid] = {nis2: [...], iso27001: [...]} ; labels[fw][code] = (fr, en)."""
    base = parameters_dir or exposia_paths.parameters_dir()
    if base in _cache:
        return _cache[base]
    mapping, labels = {}, {NIS2: {}, ISO27001: {}}
    try:
        with open(os.path.join(base, 'frameworks_mapping.csv'), encoding='utf-8', newline='') as f:
            for row in csv.DictReader(f, delimiter=';'):
                mid = (row.get('ID Mitigation') or '').strip()
                if mid:
                    mapping[mid] = {fw: sort_codes(fw, [c.strip() for c in (row.get(col) or '').split(',') if c.strip()])
                                    for fw, col in _COLUMN.items()}
        with open(os.path.join(base, 'frameworks_labels.csv'), encoding='utf-8', newline='') as f:
            for row in csv.DictReader(f, delimiter=';'):
                fw = {'NIS2': NIS2, 'ISO27001': ISO27001}.get((row.get('Référentiel') or '').strip())
                if fw:
                    labels[fw][row['Code'].strip()] = (row.get('Libellé', '').strip(), row.get('Libellé_EN', '').strip())
    except OSError:
        mapping, labels = {}, {NIS2: {}, ISO27001: {}}
    _cache[base] = (mapping, labels)
    return mapping, labels


def refs(mid, parameters_dir=None):
    """Correspondances d'une mesure ({nis2: [], iso27001: []} si inconnue)."""
    mapping, _ = load(parameters_dir)
    return mapping.get(mid, {NIS2: [], ISO27001: []})


def coverage(mids, parameters_dir=None):
    """Pour un ensemble de mesures : nombre de mesures par point NIS2 et par contrôle"""
    mapping, _ = load(parameters_dir)
    counts = {NIS2: {c: 0 for c in NIS2_CODES}, ISO27001: {}}
    for mid in dict.fromkeys(mids):
        for fw in FRAMEWORKS:
            for code in mapping.get(mid, {}).get(fw, []):
                counts[fw][code] = counts[fw].get(code, 0) + 1
    iso = {c: n for c, n in counts[ISO27001].items() if n}
    return {
        NIS2: {'counts': counts[NIS2], 'covered': sum(1 for n in counts[NIS2].values() if n),
               'total': len(NIS2_CODES)},
        ISO27001: {'counts': {c: iso[c] for c in sort_codes(ISO27001, iso)}, 'covered': len(iso),
                   'total': ISO27001_TOTAL},
    }


def label(framework, code, lang='fr', parameters_dir=None):
    _, labels = load(parameters_dir)
    pair = labels.get(framework, {}).get(code)
    return (pair[1] if lang == 'en' else pair[0]) if pair else ''



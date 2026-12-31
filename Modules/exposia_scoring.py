#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exposia_scoring.py — Constantes de notation partagées (source unique)."""


QUALIF_WEIGHTS = {'epss': 0.60, 'cvss': 0.25, 'age': 0.15}
TEMPORAL_DECAY_YEARS = 8.0
TEMPORAL_FLOOR = 0.05

SERVICE_MULTIPLIERS = {'CRITIQUE': 1.3, 'HAUTE': 1.1, 'MOYENNE': 1.0, 'FAIBLE': 0.8}

QUALIF_THRESHOLDS = (('Critical', 0.75), ('High', 0.55), ('Medium', 0.35))

SERVICE_ONLY_QUALIF = {'CRITIQUE': 'Medium', 'HAUTE': 'Medium', 'MOYENNE': 'Low', 'FAIBLE': 'Low'}

EXPLOIT_FLOOR_RULES = ((7.0, 'High'), (0.0, 'Medium'))

QUALIFICATION_ORDER = ('Low', 'Medium', 'High', 'Critical')

EPSS_FLOOR = (0.10, 'High')

KEV_FLOOR_DEFAULT = 'Critical'
KEV_FLOOR_ISOLATED_LOCAL = 'High'
KEV_CRITICAL_SERVICE = 'CRITIQUE'


def raise_to(qualification, floor):
    """Relève une qualification à un plancher, sans jamais l'abaisser."""
    if floor not in QUALIFICATION_ORDER or qualification not in QUALIFICATION_ORDER:
        return qualification
    if QUALIFICATION_ORDER.index(qualification) < QUALIFICATION_ORDER.index(floor):
        return floor
    return qualification


def parse_cvss_vector(vector):
    """(vecteur d'attaque, portée) d'un vecteur CVSS v2 ou v3 :"""
    parts = {}
    for item in str(vector or '').split('/'):
        if ':' in item:
            key, value = item.split(':', 1)
            parts[key.strip()] = value.strip().upper()
    av = parts.get('AV')
    scope = parts.get('S')
    return (av if av in ('N', 'A', 'L', 'P') else None,
            scope if scope in ('U', 'C') else None)


def epss_floor(epss):
    """Plancher EPSS d'une CVE (None si le seuil n'est pas dépassé ou EPSS inconnu)."""
    threshold, level = EPSS_FLOOR
    try:
        return level if float(epss) > threshold else None
    except (TypeError, ValueError):
        return None


def kev_floor(vector, service_criticality, host_has_network_cve):
    """Plancher d'une CVE inscrite au KEV :"""
    av, scope = parse_cvss_vector(vector)
    if av is None or av in ('N', 'A') or scope == 'C':
        return KEV_FLOOR_DEFAULT
    if str(service_criticality or '').strip().upper() == KEV_CRITICAL_SERVICE:
        return KEV_FLOOR_DEFAULT
    if host_has_network_cve:
        return KEV_FLOOR_DEFAULT
    return KEV_FLOOR_ISOLATED_LOCAL


def qualification_from_score(score):
    """Score final (plafonné à 1) -> Critical / High / Medium / Low."""
    for level, threshold in QUALIF_THRESHOLDS:
        if score >= threshold:
            return level
    return 'Low'


ACTOR_SCORE_THRESHOLDS = {'critical': 300, 'high': 120, 'medium': 40}


def actor_level(score, thresholds=ACTOR_SCORE_THRESHOLDS):
    """Score_Acteur -> 'critical' / 'high' / 'medium' / 'low'."""
    if score >= thresholds['critical']:
        return 'critical'
    if score >= thresholds['high']:
        return 'high'
    if score >= thresholds['medium']:
        return 'medium'
    return 'low'


SPF_MAX_LOOKUPS = 10

DKIM_MIN_BITS = 1024
DKIM_RECOMMENDED_BITS = 2048


def max_level(levels):
    """Niveau le plus sévère d'une liste (Low…Critical) ; None si la liste est vide."""
    known = [lv for lv in levels if lv in QUALIFICATION_ORDER]
    return max(known, key=QUALIFICATION_ORDER.index) if known else None


def at_least(level, threshold):
    """Vrai si level atteint threshold (échelle Low…Critical)."""
    return (level in QUALIFICATION_ORDER and threshold in QUALIFICATION_ORDER
            and QUALIFICATION_ORDER.index(level) >= QUALIFICATION_ORDER.index(threshold))


CTI_ACTOR = 'Crime organisé'

CTI_MIRROR_YEARS = 3
CTI_WINDOW_MONTHS = 12
CTI_RECENT_MONTHS = 2
CTI_MAX_AGE_DAYS = 7
CTI_MIN_SAMPLE = 30

CTI_M1_SCALE = ('Not relevant', 'Quite relevant', 'Very relevant')
CTI_M7_SCALE = ('Très faible', 'Faible', 'Neutre', 'Élevé', 'Très élevé')

CTI_M1_LEVELS = ((0.08, 'Very relevant'), (0.03, 'Quite relevant'), (0.0, 'Not relevant'))
CTI_M7_LEVELS = ((0.30, 'Très élevé'), (0.10, 'Élevé'), (0.03, 'Neutre'), (0.0, 'Faible'))


def cti_level(share, rules):
    """Niveau observé d'une part (0..1) selon une table CTI_*_LEVELS ; None si part inconnue."""
    if share is None:
        return None
    for threshold, level in rules:
        if share >= threshold:
            return level
    return rules[-1][1] if rules else None


def cti_bounded(value, observed, scale):
    """Valeur d'expert déplacée d'un cran au plus vers le niveau observé. Valeur ou"""
    if value not in scale or observed not in scale:
        return value
    i, j = scale.index(value), scale.index(observed)
    return scale[i + (j > i) - (j < i)]

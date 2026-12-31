#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exposia_cti.py — Brique CTI ransomware : base locale et requêtes pures."""

import csv
import os
import re
import sqlite3
import unicodedata
from datetime import date, datetime, timezone

import exposia_paths
import exposia_scoring as scoring

SOURCE = 'ransomware_live'
SOURCE_LABEL = 'Ransomware.live'
NORMALIZATION_VERSION = '1'
DB_FILE = 'ransomware_live.sqlite'
CTI_DIR = 'CTI'
SECTOR_FILE = 'sector_concordance.csv'
ZONE_FILE = 'country_zone.csv'
M12_FILE = 'M1.2_observed_sector.csv'
M72_FILE = 'M7.2_observed_zone.csv'
UNKNOWN_SECTORS = {'', 'not found', 'unknown', 'n/a', 'none'}

_LEGAL_FORMS = {
    'sa', 'sas', 'sasu', 'sarl', 'eurl', 'sci', 'scs', 'snc', 'inc', 'incorporated', 'llc', 'llp', 'lp', 'ltd',
    'limited', 'plc', 'corp', 'corporation', 'co', 'company', 'gmbh', 'ag', 'kg', 'ug', 'spa', 'srl', 'sl',
    'bv', 'nv', 'oy', 'ab', 'as', 'aps', 'pty', 'pte', 'bhd', 'sdn', 'kk', 'sro', 'zoo', 'doo', 'ooo',
}
_DATE_RE = re.compile(r'^(\d{4})-(\d{2})-(\d{2})')


def cti_path(name):
    return exposia_paths.parameter(CTI_DIR, name)


def db_path():
    return cti_path(DB_FILE)


def load_sector_concordance(path=None):
    """{secteur Exposia: {'cti_sector', 'quality', 'adjust'}}."""
    out = {}
    with open(path or cti_path(SECTOR_FILE), encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f, delimiter=';'):
            sector = (row.get('Secteur') or '').strip()
            if not sector:
                continue
            out[sector] = {'cti_sector': (row.get('Secteur_CTI') or '').strip(),
                           'quality': (row.get('Qualité') or '').strip(),
                           'adjust': (row.get('Ajustement') or '').strip().lower() in ('oui', 'yes', 'true', '1')}
    return out


def load_country_zones(path=None):
    """{code ISO-2: zone Exposia}."""
    out = {}
    with open(path or cti_path(ZONE_FILE), encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f, delimiter=';'):
            code = (row.get('Pays') or '').strip().upper()
            if code:
                out[code] = (row.get('Zone') or '').strip()
    return out


def normalize_name(name):
    """Nom comparable : minuscules, sans accents ni ponctuation, sans forme juridique."""
    text = unicodedata.normalize('NFKD', str(name or '')).encode('ascii', 'ignore').decode().lower()
    text = text.replace('.', '')
    words = [w for w in re.split(r'[^a-z0-9]+', text) if w]
    while words and words[-1] in _LEGAL_FORMS:
        words.pop()
    return ' '.join(words)


def normalize_domain(website):
    """Site web -> domaine enregistré ('https://www.ex.co.uk/x' -> 'ex.co.uk') ; '' si inexploitable."""
    text = str(website or '').strip().lower()
    if not text or ' ' in text:
        return ''
    host = exposia_paths.normalize_domain(text)
    if not host or '.' not in host or host.endswith('.onion') or re.fullmatch(r'[\d.:]+', host):
        return ''
    registered = exposia_paths._registered_domain(host)
    return registered if '.' in registered else ''


def _first(raw, *keys):
    for key in keys:
        value = raw.get(key)
        if value not in (None, '', [], {}):
            return value
    return None


def _day(value):
    match = _DATE_RE.match(str(value or ''))
    return f"{match.group(1)}-{match.group(2)}-{match.group(3)}" if match else None


def normalize_record(raw, synced_at, zones=None):
    """Fiche de la source -> schéma Exposia (dict), ou None si inexploitable (pas de"""
    if not isinstance(raw, dict):
        return None
    name = _first(raw, 'victim', 'post_title', 'name', 'title')
    published = _day(_first(raw, 'discovered', 'published', 'date', 'attackdate'))
    if not name or not published:
        return None
    group = str(_first(raw, 'group', 'group_name', 'gang') or '').strip().lower()
    country = str(_first(raw, 'country', 'country_code') or '').strip().upper()
    country = country if re.fullmatch(r'[A-Z]{2}', country) else ''
    sector = str(_first(raw, 'activity', 'sector', 'industry') or '').strip()
    domain = normalize_domain(_first(raw, 'website', 'domain', 'url_victim'))
    name_norm = normalize_name(name)
    source_id = str(_first(raw, 'id', 'uuid') or '').strip()
    url = _first(raw, 'url', 'permalink')
    url = url if isinstance(url, str) and url.startswith('https://www.ransomware.live/') else None
    key = f"{SOURCE}:{source_id}" if source_id else f"{SOURCE}:{group}|{name_norm}|{published}"
    zones = zones if zones is not None else load_country_zones()
    return {
        'key': key, 'source': SOURCE, 'source_id': source_id or None,
        'name': str(name).strip()[:300], 'name_norm': name_norm, 'domain': domain,
        'country': country, 'zone': zones.get(country, ''), 'sector_src': sector,
        'published_at': published, 'attack_at': _day(_first(raw, 'attackdate', 'attack_date')),
        'grp': group, 'status': 'claimed', 'url': url, 'synced_at': synced_at,
    }


SCHEMA = """
CREATE TABLE IF NOT EXISTS victims (
    key TEXT PRIMARY KEY, source TEXT, source_id TEXT, name TEXT, name_norm TEXT, domain TEXT,
    country TEXT, zone TEXT, sector_src TEXT, published_at TEXT, attack_at TEXT, grp TEXT,
    status TEXT, url TEXT, synced_at TEXT);
CREATE INDEX IF NOT EXISTS victims_domain ON victims(domain);
CREATE INDEX IF NOT EXISTS victims_name ON victims(name_norm);
CREATE INDEX IF NOT EXISTS victims_published ON victims(published_at);
CREATE TABLE IF NOT EXISTS months (source TEXT, month TEXT, synced_at TEXT, count INTEGER,
    PRIMARY KEY (source, month));
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""


def connect(path=None, create=False):
    """Connexion à la base ; None si elle n'existe pas (et create=False)."""
    path = path or db_path()
    if not create and not os.path.exists(path):
        return None
    if create:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    if create:
        conn.executescript(SCHEMA)
    return conn


def get_meta(conn, key, default=None):
    row = conn.execute('SELECT v FROM meta WHERE k = ?', (key,)).fetchone()
    return row['v'] if row else default


def status(path=None, today=None):
    """État de la base, sans réseau : {'exists', 'last_sync', 'age_days', 'victims',"""
    conn = connect(path)
    if conn is None:
        return {'exists': False, 'last_sync': None, 'age_days': None, 'victims': 0, 'months': 0}
    try:
        last = get_meta(conn, 'last_sync')
        victims = conn.execute('SELECT COUNT(*) FROM victims').fetchone()[0]
        months = conn.execute('SELECT COUNT(*) FROM months').fetchone()[0]
        window_start = get_meta(conn, 'window_start')
    finally:
        conn.close()
    age = None
    if last:
        today = today or datetime.now(timezone.utc).date()
        age = (today - date.fromisoformat(last[:10])).days
    return {'exists': True, 'last_sync': last, 'age_days': age, 'victims': victims, 'months': months,
            'window_start': window_start}


def month_add(year, month, delta):
    index = year * 12 + (month - 1) + delta
    return index // 12, index % 12 + 1


def mirror_months(today, years=scoring.CTI_MIRROR_YEARS):
    """Mois calendaires du miroir, du plus ancien au mois courant inclus ('YYYY-MM')."""
    return [f"{y:04d}-{m:02d}" for y, m in
            (month_add(today.year, today.month, -k) for k in range(years * 12, -1, -1))]


def months_to_fetch(today, synced, full=False, years=scoring.CTI_MIRROR_YEARS,
                    recent=scoring.CTI_RECENT_MONTHS):
    """Mois à télécharger : absents de la base, plus les `recent` derniers (toujours)."""
    wanted = mirror_months(today, years)
    if full:
        return wanted
    keep = set(wanted[-recent:]) if recent else set()
    return [m for m in wanted if m not in synced or m in keep]


def claims(domain, names=(), path=None, since=None):
    """Revendications visant l'organisation, dans la base locale. Correspondance sur"""
    conn = connect(path)
    if conn is None:
        return None
    registered = normalize_domain(domain)
    norm_names = sorted({n for n in (normalize_name(x) for x in names) if n})
    floor = since or '0000-00-00'
    found = {}
    try:
        if registered:
            for row in conn.execute('SELECT * FROM victims WHERE domain = ? AND published_at >= ?',
                                    (registered, floor)):
                found[row['key']] = ('domain', row)
        for norm in norm_names:
            for row in conn.execute("SELECT * FROM victims WHERE name_norm = ? AND (domain = '' OR domain IS NULL) "
                                    "AND published_at >= ?", (norm, floor)):
                found.setdefault(row['key'], ('name', row))
    finally:
        conn.close()
    out = [{'match': match, 'status': row['status'], 'name': row['name'], 'group': row['grp'] or None,
            'published_at': row['published_at'], 'country': row['country'] or None,
            'sector': row['sector_src'] or None, 'url': row['url']}
           for match, row in found.values()]
    out.sort(key=lambda c: c['published_at'] or '', reverse=True)
    out.sort(key=lambda c: c['match'] != 'domain')
    return out


def _window(conn, months=scoring.CTI_WINDOW_MONTHS):
    """(début inclus, fin incluse) de la fenêtre, ancrée sur la dernière synchronisation."""
    last = get_meta(conn, 'last_sync')
    end = date.fromisoformat(last[:10]) if last else datetime.now(timezone.utc).date()
    y, m = month_add(end.year, end.month, -months)
    start = date(y, m, min(end.day, 28))
    return start.isoformat(), end.isoformat()


def observed(path=None, months=scoring.CTI_WINDOW_MONTHS):
    """Effectifs de la fenêtre, dans la taxonomie de la source :"""
    conn = connect(path)
    if conn is None:
        return None
    try:
        start, end = _window(conn, months)
        rows = conn.execute('SELECT sector_src, zone FROM victims WHERE published_at > ? AND published_at <= ?',
                            (start, end)).fetchall()
    finally:
        conn.close()
    sectors, zones = {}, {}
    for row in rows:
        sector = (row['sector_src'] or '').strip()
        if sector.lower() not in UNKNOWN_SECTORS:
            sectors[sector] = sectors.get(sector, 0) + 1
        if row['zone']:
            zones[row['zone']] = zones.get(row['zone'], 0) + 1
    return {'window': [start, end], 'sectors': dict(sorted(sectors.items())), 'zones': dict(sorted(zones.items())),
            'n_sector_known': sum(sectors.values()), 'n_zone_known': sum(zones.values()), 'total': len(rows)}


def _top_groups(conn, start, end, where, params, limit=3):
    sql = (f"SELECT grp, COUNT(*) AS n FROM victims WHERE published_at > ? AND published_at <= ? "
           f"AND grp != '' {where} GROUP BY grp ORDER BY n DESC, grp LIMIT ?")
    return [{'group': r['grp'], 'victims': r['n']} for r in conn.execute(sql, (start, end, *params, limit))]


def context(secteur, zone, matrix_m1=None, matrix_m7=None, path=None):
    """Contexte CTI pour un profil (secteur et zone Exposia) et ajustements bornés"""
    obs = observed(path)
    if obs is None:
        return None
    concordance = load_sector_concordance().get(secteur)
    cti_sector = concordance['cti_sector'] if concordance else None

    sector_block = {'sector': secteur, 'cti_sector': cti_sector,
                    'quality': concordance['quality'] if concordance else None,
                    'adjust_allowed': bool(concordance and concordance['adjust']),
                    'victims': obs['sectors'].get(cti_sector, 0) if cti_sector else 0,
                    'base': obs['n_sector_known']}
    zone_block = {'zone': zone, 'victims': obs['zones'].get(zone, 0), 'base': obs['n_zone_known']}

    adjustments = []
    for block, matrix, value, rules, scale, allowed in (
            (sector_block, 'M1', matrix_m1, scoring.CTI_M1_LEVELS, scoring.CTI_M1_SCALE, sector_block['adjust_allowed']),
            (zone_block, 'M7', matrix_m7, scoring.CTI_M7_LEVELS, scoring.CTI_M7_SCALE, True)):
        base = block['base']
        block['share'] = round(block['victims'] / base, 4) if base else None
        known = block['share'] is not None and (matrix != 'M1' or cti_sector)
        block['observed_level'] = scoring.cti_level(block['share'], rules) if known else None
        reason = None
        if not known:
            reason = 'no_data'
        elif block['victims'] < scoring.CTI_MIN_SAMPLE:
            reason = 'small_sample'
        elif not allowed:
            reason = 'not_allowed'
        retained = value if (reason or value is None) else scoring.cti_bounded(value, block['observed_level'], scale)
        adjustments.append({'matrix': matrix, 'actor': scoring.CTI_ACTOR,
                            'row': secteur if matrix == 'M1' else zone,
                            'matrix_value': value, 'observed_level': block['observed_level'],
                            'retained_value': retained, 'victims': block['victims'],
                            'reason': reason or ('adjusted' if retained != value else 'confirmed')})

    conn = connect(path)
    try:
        start, end = obs['window']
        groups, scope = [], None
        if cti_sector:
            groups, scope = _top_groups(conn, start, end, 'AND sector_src = ? AND zone = ?', (cti_sector, zone)), 'sector_zone'
            if sum(g['victims'] for g in groups) < 5:
                groups, scope = _top_groups(conn, start, end, 'AND sector_src = ?', (cti_sector,)), 'sector'
        if not groups:
            groups, scope = _top_groups(conn, start, end, 'AND zone = ?', (zone,)), 'zone'
        trend = None
        if cti_sector:
            e = date.fromisoformat(end)
            y, m = month_add(e.year, e.month, -6)
            mid = date(y, m, min(e.day, 28)).isoformat()
            q = 'SELECT COUNT(*) FROM victims WHERE sector_src = ? AND published_at > ? AND published_at <= ?'
            recent = conn.execute(q, (cti_sector, mid, end)).fetchone()[0]
            before = conn.execute(q, (cti_sector, start, mid)).fetchone()[0]
            trend = {'last_6_months': recent, 'previous_6_months': before}
        last_sync = get_meta(conn, 'last_sync')
    finally:
        conn.close()
    return {'source': SOURCE, 'snapshot': last_sync, 'window': obs['window'],
            'window_months': scoring.CTI_WINDOW_MONTHS, 'total': obs['total'],
            'sector': sector_block, 'zone': zone_block, 'top_groups': groups, 'top_groups_scope': scope,
            'sector_trend': trend, 'adjustments': adjustments}


def export_observed_matrices(path=None, out_dir=None):
    """Écrit M1.2 (secteurs de la source) et M7.2 (zones) dans Parameters/CTI/ :"""
    obs = observed(path)
    if obs is None:
        return None
    out_dir = out_dir or exposia_paths.parameter(CTI_DIR)
    written = []
    for name, counts, base, rules in ((M12_FILE, obs['sectors'], obs['n_sector_known'], scoring.CTI_M1_LEVELS),
                                      (M72_FILE, obs['zones'], obs['n_zone_known'], scoring.CTI_M7_LEVELS)):
        target = os.path.join(out_dir, name)
        with open(target, 'w', encoding='utf-8', newline='') as f:
            w = csv.writer(f, delimiter=';')
            w.writerow(['Valeur', 'Victimes', 'Part', f'Niveau_{scoring.CTI_ACTOR}', 'Fenêtre'])
            for key, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
                share = n / base if base else 0
                w.writerow([key, n, f"{share:.4f}", scoring.cti_level(share, rules), f"{obs['window'][0]}..{obs['window'][1]}"])
        written.append(target)
    return written


def read_observed(data_dir):
    """data/observed_threat.json d'une campagne (None s'il n'existe pas)."""
    import json
    path = os.path.join(data_dir, 'observed_threat.json')
    if not os.path.exists(path):
        return None
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def claim_status(observed_doc):
    """Indice « menace observée », binaire (décision du 16/12) :"""
    if not observed_doc or observed_doc.get('claims') is None:
        return None
    found = observed_doc['claims']
    if any(c.get('match') == 'domain' for c in found):
        return 'domain'
    return 'name' if found else 'none'

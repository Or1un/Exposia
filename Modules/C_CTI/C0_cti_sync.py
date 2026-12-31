#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""C0_cti_sync.py — Synchronisation de la base CTI ransomware (Ransomware.live, API PRO)."""

import argparse
import os
import sys
import time
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODULES = os.path.dirname(_HERE)
if _MODULES not in sys.path:
    sys.path.insert(0, _MODULES)

import exposia_config
import exposia_cti as cti
import exposia_scoring as scoring
from exposia_ui import ModernUI

BASE_URL = 'https://api-pro.ransomware.live'
USER_AGENT = 'Exposia-CTI-sync/1.0 (+https://github.com/Or1un/Exposia)'
PAUSE_S = 1.0
TIMEOUT_S = 60
RETRY_WAITS = (5, 15, 45)


class SyncError(Exception):
    pass


def _session(key):
    import requests
    session = requests.Session()
    session.headers.update({'X-API-KEY': key, 'Accept': 'application/json', 'User-Agent': USER_AGENT})
    return session


def _get(session, path, params=None):
    """GET JSON avec nouvelles tentatives sur 429 / 5xx. Lève SyncError sinon."""
    import requests
    url = BASE_URL + path
    for attempt, wait in enumerate((0,) + RETRY_WAITS):
        if wait:
            time.sleep(wait)
        try:
            response = session.get(url, params=params, timeout=TIMEOUT_S)
        except requests.RequestException as e:
            if attempt == len(RETRY_WAITS):
                raise SyncError(f"{path} : {type(e).__name__}")
            continue
        if response.status_code in (401, 403):
            raise SyncError(f"{path} : clé refusée (HTTP {response.status_code})")
        if response.status_code == 429 or response.status_code >= 500:
            if attempt == len(RETRY_WAITS):
                raise SyncError(f"{path} : HTTP {response.status_code}")
            retry_after = response.headers.get('Retry-After', '')
            if retry_after.isdigit():
                time.sleep(min(int(retry_after), 120))
            continue
        if response.status_code == 404:
            return []
        if response.status_code != 200:
            raise SyncError(f"{path} : HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError:
            raise SyncError(f"{path} : réponse non JSON")
    raise SyncError(f"{path} : échec")


def extract_list(payload):
    """Liste de fiches d'une réponse : liste nue, ou dict enveloppant une liste."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ('victims', 'data', 'results', 'items'):
            if isinstance(payload.get(key), list):
                return payload[key]
        lists = [v for v in payload.values() if isinstance(v, list) and (not v or isinstance(v[0], dict))]
        if len(lists) == 1:
            return lists[0]
    return []


def _utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def check(today=None):
    """Code de --check et message (aucun réseau)."""
    st = cti.status(today=today)
    has_key = bool(exposia_config.get_api_key('ransomware_live'))
    if not st['exists'] or not st['last_sync']:
        return (10 if has_key else 12), st
    if st['age_days'] is not None and st['age_days'] > scoring.CTI_MAX_AGE_DAYS:
        return 11, st
    return 0, st


def sync(full=False, now=None, session=None):
    """Synchronisation incrémentale (ou complète). Renvoie un bilan (dict)."""
    key = exposia_config.get_api_key('ransomware_live')
    if not key and session is None:
        raise SyncError("clé absente : api_keys.ransomware_live (config.yaml) ou RANSOMWARE_LIVE_API_KEY")
    session = session or _session(key)
    now = now or _utc_now()
    today = now.date()
    synced_at = now.strftime('%Y-%m-%dT%H:%M:%SZ')

    _get(session, '/validate')
    zones = cti.load_country_zones()
    conn = cti.connect(create=True)
    try:
        synced = {r['month'] for r in conn.execute('SELECT month FROM months WHERE source = ?', (cti.SOURCE,))}
        todo = cti.months_to_fetch(today, synced, full=full)
        ModernUI.status(f"Base CTI : {len(todo)} mois à télécharger "
                        f"({'complet' if full or not synced else 'incrémental'})", "info")
        fetched = skipped = 0
        for month in todo:
            year, mon = int(month[:4]), int(month[5:])
            records = extract_list(_get(session, '/victims/', {'year': year, 'month': mon}))
            rows = [r for r in (cti.normalize_record(x, synced_at, zones) for x in records) if r]
            skipped += len(records) - len(rows)
            with conn:
                conn.execute("DELETE FROM victims WHERE source = ? AND substr(published_at, 1, 7) = ?",
                             (cti.SOURCE, month))
                conn.executemany(
                    'INSERT OR REPLACE INTO victims VALUES (:key, :source, :source_id, :name, :name_norm, :domain, '
                    ':country, :zone, :sector_src, :published_at, :attack_at, :grp, :status, :url, :synced_at)', rows)
                conn.execute('INSERT OR REPLACE INTO months VALUES (?, ?, ?, ?)',
                             (cti.SOURCE, month, synced_at, len(rows)))
            fetched += len(rows)
            ModernUI.status(f"  {month} : {len(rows)} fiche(s)", "info")
            time.sleep(PAUSE_S)
        window_start = cti.mirror_months(today)[0]
        with conn:
            conn.execute('DELETE FROM victims WHERE substr(published_at, 1, 7) < ?', (window_start,))
            conn.execute('DELETE FROM months WHERE month < ?', (window_start,))
            for k, v in (('last_sync', synced_at), ('source', cti.SOURCE), ('window_start', window_start),
                         ('mirror_years', str(scoring.CTI_MIRROR_YEARS)),
                         ('normalization_version', cti.NORMALIZATION_VERSION)):
                conn.execute('INSERT OR REPLACE INTO meta VALUES (?, ?)', (k, v))
        total = conn.execute('SELECT COUNT(*) FROM victims').fetchone()[0]
    finally:
        conn.close()
    written = cti.export_observed_matrices()
    return {'months': len(todo), 'records': fetched, 'ignored': skipped, 'total': total,
            'last_sync': synced_at, 'matrices': [os.path.basename(p) for p in written or []]}


def inspect():
    """Noms et types des champs de la fiche la plus récente (aucune valeur affichée)."""
    key = exposia_config.get_api_key('ransomware_live')
    if not key:
        raise SyncError("clé absente")
    records = extract_list(_get(_session(key), '/victims/recent'))
    if not records:
        print("Aucune fiche reçue.")
        return
    first = records[0]
    print(f"{len(records)} fiches ; champs de la première :")
    for k, v in sorted(first.items()):
        print(f"  {k}: {type(v).__name__}")
    probe = cti.normalize_record(first, 'inspect')
    print("Normalisation :", "ok" if probe else "ÉCHEC (nom ou date introuvable)")
    if probe:
        print("  champs renseignés :", ', '.join(k for k, v in sorted(probe.items()) if v))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Synchronise la base CTI ransomware locale (Ransomware.live).")
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--check', action='store_true', help="État de la base, sans réseau (code de sortie)")
    group.add_argument('--full', action='store_true', help="Re-télécharge tout le miroir")
    group.add_argument('--inspect', action='store_true', help="Champs d'une fiche récente (vérification)")
    args = parser.parse_args(argv)

    if args.check:
        code, st = check()
        print(f"status={ {0: 'fresh', 10: 'missing', 11: 'stale', 12: 'missing_nokey'}[code] } "
              f"age_days={st['age_days'] if st['age_days'] is not None else ''} "
              f"victims={st['victims']} last_sync={st['last_sync'] or ''}")
        return code
    try:
        if args.inspect:
            inspect()
            return 0
        bilan = sync(full=args.full)
    except SyncError as e:
        ModernUI.status(f"Synchronisation CTI impossible : {e}", "error")
        return 2 if 'clé' in str(e) else 1
    except ImportError:
        ModernUI.status("requests absent (pip install -r requirements.txt)", "error")
        return 1
    ModernUI.status(f"Base CTI à jour ({bilan['last_sync']}) : {bilan['total']} victimes sur "
                    f"{scoring.CTI_MIRROR_YEARS} ans, {bilan['records']} fiches reçues"
                    + (f", {bilan['ignored']} ignorées (nom ou date absents)" if bilan['ignored'] else ''), "success")
    ModernUI.status(f"Matrices observées : {', '.join(bilan['matrices'])} — données {cti.SOURCE_LABEL}", "info")
    return 0


if __name__ == '__main__':
    sys.exit(main())

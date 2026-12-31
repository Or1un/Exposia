#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D1.3_ransomware_claims.py — Menace observée : revendications de ransomware."""

import argparse
import json
import os
import sys as _sys
from datetime import date

_sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import exposia_paths
import exposia_cti as cti
import exposia_events
import exposia_scoring as scoring
from exposia_ui import ModernUI

RESULT_FILE = 'observed_threat.json'


def window_start(snapshot):
    """Date de début de la fenêtre : même jour, CTI_MIRROR_YEARS ans plus tôt (29/02 -> 28/02)."""
    end = date.fromisoformat(snapshot[:10])
    year = end.year - scoring.CTI_MIRROR_YEARS
    try:
        return end.replace(year=year).isoformat()
    except ValueError:
        return end.replace(year=year, day=28).isoformat()


def default_names(domain):
    """Nom déduit du domaine (« exemple » pour exemple.co.uk), à défaut de raison sociale."""
    name, _suffix = exposia_paths.split_domain(domain)
    return [name] if name else []


def run(domain, data_dir, names=(), db=None):
    """Cherche les revendications et écrit observed_threat.json ; renvoie le document."""
    registered = cti.normalize_domain(domain) or domain
    st = cti.status(path=db)
    names = list(dict.fromkeys([n for n in names if n] or default_names(registered)))
    doc = {'domain': registered, 'snapshot': st.get('last_sync'), 'window': None,
           'names': names, 'claims': None, 'context': None}
    if st['exists'] and st['last_sync']:
        since = window_start(st['last_sync'])
        doc['window'] = {'from': since, 'to': st['last_sync'][:10]}
        doc['claims'] = cti.claims(registered, names, path=db, since=since) or []
    path = os.path.join(data_dir, RESULT_FILE)
    with open(path + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(doc, f, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(path + '.tmp', path)
    status = cti.claim_status(doc)
    entry = {'status': 'ok' if status is not None else 'unavailable', 'retrieved_at': doc['snapshot']}
    update_run_summary(data_dir, entry)
    exposia_events.emit('source', source='ransomware_live', claim=status, **entry)
    return doc


def update_run_summary(data_dir, entry):
    """Source « ransomware_live » ajoutée au bloc « sources » de run_summary.json (écrit par D1.1)."""
    path = os.path.join(data_dir, 'run_summary.json')
    try:
        with open(path, encoding='utf-8') as f:
            summary = json.load(f)
    except (OSError, ValueError):
        summary = {}
    summary.setdefault('sources', {})['ransomware_live'] = entry
    try:
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(summary, f, ensure_ascii=False)
    except OSError as e:
        ModernUI.status(f"Mise à jour run_summary.json impossible : {e}", "warning")


def _report(doc):
    status = cti.claim_status(doc)
    if status is None:
        ModernUI.status("Base CTI ransomware absente : menace observée non évaluée "
                        "(Modules/C_CTI/C0_cti_sync.py pour l'initialiser)", "info")
        return
    on_domain = sum(1 for c in doc['claims'] if c['match'] == 'domain')
    possible = len(doc['claims']) - on_domain
    w = doc['window']
    msg = (f"Revendications ransomware : {on_domain} sur le domaine, {possible} possible(s) (nom seul) — "
           f"base du {doc['snapshot'][:10]}, fenêtre {w['from']} → {w['to']}")
    ModernUI.status(msg, "warning" if on_domain else "success")
    for c in doc['claims'][:5]:
        ModernUI.status(f"  {c['published_at']} · {c['group'] or '?'} · {c['name']} ({c['match']})",
                        "warning" if c['match'] == 'domain' else "info")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Revendications de ransomware visant le domaine (base locale).")
    parser.add_argument('domain', help="Domaine analysé")
    parser.add_argument('--name', action='append', default=[],
                        help="Raison sociale ou nom d'usage (répétable) ; défaut : nom tiré du domaine")
    args = parser.parse_args(argv)
    domain = exposia_paths.normalize_domain(args.domain)
    if not domain or '.' not in domain:
        ModernUI.status(f"Domaine invalide : « {args.domain} »", "error")
        return 2
    doc = run(domain, exposia_paths.data_dir(args.domain), names=args.name)
    _report(doc)
    return 0


if __name__ == '__main__':
    _sys.exit(main())

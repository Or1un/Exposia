#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D1.2_email_auth.py — Authentification de la messagerie : SPF, DMARC, DKIM."""

import argparse
import json
import os
import sys as _sys
import time

_sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import exposia_paths
import exposia_email as email
import exposia_events
from exposia_ui import ModernUI

SOURCE_NAME = 'email_dns'
MAX_SPF_DEPTH = 10


def _utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class DnsClient:
    """Requêtes DNS passives ; réponse classée ok / absent / error."""

    def __init__(self, timeout=5.0, resolver=None):
        if resolver is None:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            resolver.lifetime = float(timeout)
            resolver.timeout = min(float(timeout), 2.5)
        self.resolver = resolver
        self.errors = []
        self.queries = 0

    def query(self, name, rtype, check):
        """('ok', [valeurs]) | ('absent', []) | ('error', message)."""
        import dns.exception
        import dns.resolver
        self.queries += 1
        try:
            answer = self.resolver.resolve(name, rtype, raise_on_no_answer=True)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return 'absent', []
        except dns.exception.Timeout:
            return self._error(check, name, rtype, 'timeout')
        except dns.resolver.NoNameservers:
            return self._error(check, name, rtype, 'servfail')
        except dns.exception.DNSException as e:
            return self._error(check, name, rtype, type(e).__name__)
        values = []
        for rdata in answer:
            if rtype == 'TXT':
                values.append(b''.join(rdata.strings).decode('utf-8', 'replace'))
            elif rtype == 'MX':
                values.append((int(rdata.preference), rdata.exchange.to_text().rstrip('.').lower()))
            else:
                values.append(rdata.to_text())
        return 'ok', values

    def _error(self, check, name, rtype, message):
        self.errors.append({'check': check, 'query': f"{name} {rtype}", 'error': message})
        return 'error', message


def spf_lookup_count(client, domain, record, depth=0, visited=None):
    """Requêtes DNS qu'exige un enregistrement SPF (RFC 7208, §4.6.4), inclusions"""
    visited = set() if visited is None else visited
    visited.add(domain)
    info = email.spf_summary(record)
    total = info['lookup_terms']
    targets = list(info['includes']) + ([info['redirect']] if info['redirect'] else [])
    for target in targets:
        if total > email.scoring.SPF_MAX_LOOKUPS:
            return total
        if depth >= MAX_SPF_DEPTH or target in visited or '%' in target:
            continue
        status, values = client.query(target, 'TXT', 'spf')
        if status == 'error':
            return None
        records = [v for v in values if email.is_spf(v)]
        if len(records) != 1:
            continue
        sub = spf_lookup_count(client, target, records[0], depth + 1, visited)
        if sub is None:
            return None
        total += sub
    return total


def collect(domain, client, selectors):
    """Observations DNS brutes pour exposia_email.evaluate()."""
    raw = {'domain': domain, 'checked_at': _utc(), 'zone': 'error',
           'mx': {'status': 'error', 'hosts': []}, 'spf': {'status': 'error', 'records': []},
           'spf_lookups': None, 'dmarc': {'status': 'error', 'records': []},
           'dkim': {'tested': 0, 'errors': 0, 'keys': []}, 'errors': client.errors}

    status, _ = client.query(domain, 'SOA', 'zone')
    if status != 'ok':
        if status == 'absent':
            client.errors.append({'check': 'zone', 'query': f"{domain} SOA", 'error': 'no_soa'})
        return raw
    raw['zone'] = 'ok'

    status, values = client.query(domain, 'MX', 'mx')
    if status == 'ok':
        hosts = [h for _, h in values]
        null_mx = len(values) == 1 and values[0][1] in ('', '.')
        raw['mx'] = {'status': 'null_mx' if null_mx else 'present', 'hosts': [] if null_mx else hosts}
    else:
        raw['mx'] = {'status': status, 'hosts': []}

    status, values = client.query(domain, 'TXT', 'spf')
    raw['spf'] = {'status': status, 'records': [v for v in values if email.is_spf(v)]}
    if status == 'ok' and len(raw['spf']['records']) == 1:
        raw['spf_lookups'] = spf_lookup_count(client, domain, raw['spf']['records'][0])

    status, values = client.query(f"_dmarc.{domain}", 'TXT', 'dmarc')
    raw['dmarc'] = {'status': status, 'records': [v for v in values if email.is_dmarc(v)]}

    keys, errors = [], 0
    for selector in exposia_events.track(selectors, 'dkim_selectors'):
        status, values = client.query(f"{selector}._domainkey.{domain}", 'TXT', 'dkim')
        if status == 'error':
            errors += 1
            continue
        for value in values:
            tags = email.dkim_tags(value)
            if 'p' in tags:
                keys.append({'selector': selector, 'record': value})
                break
    raw['dkim'] = {'tested': len(selectors), 'errors': errors, 'keys': keys}
    return raw


def registered_domain(domain):
    name, suffix = exposia_paths.split_domain(domain)
    return f"{name}.{suffix}" if suffix else name


def update_run_summary(data_dir, result):
    """Ajoute la source « email_dns » au bloc « sources » de run_summary.json (créé si absent)."""
    path = os.path.join(data_dir, 'run_summary.json')
    try:
        with open(path, encoding='utf-8') as f:
            summary = json.load(f)
    except (OSError, ValueError):
        summary = {}
    entry = {'status': result['status'], 'retrieved_at': result.get('checked_at'), 'errors': len(result['errors'])}
    summary.setdefault('sources', {})[SOURCE_NAME] = entry
    summary['email_auth_level'] = result.get('level')
    try:
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(summary, f, ensure_ascii=False)
    except OSError as e:
        ModernUI.status(f"Mise à jour run_summary.json impossible : {e}", "warning")
    exposia_events.emit('source', source=SOURCE_NAME, **entry)
    return entry


def write_result(data_dir, result):
    path = os.path.join(data_dir, email.RESULT_FILE)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write('\n')
    os.replace(tmp, path)
    return path


def run(domain, data_dir, client=None, timeout=5.0):
    """Collecte, évalue et écrit le résultat ; renvoie le résultat (dict)."""
    client = client or DnsClient(timeout=timeout)
    selectors = email.load_selectors()
    raw = collect(domain, client, selectors)
    result = email.evaluate(raw)
    write_result(data_dir, result)
    update_run_summary(data_dir, result)
    exposia_events.count('email_findings', len(result['findings']))
    return result


def _report(result):
    labels = {'present': 'présent', 'absent': 'absent', 'multiple': 'plusieurs enregistrements',
              'invalid': 'invalide', 'error': 'indéterminé (requête en échec)', 'found': 'clé(s) trouvée(s)',
              'not_found': 'non déterminé (aucun sélecteur courant)', 'null_mx': 'MX nul'}
    if result['status'] == 'unavailable':
        ModernUI.status("DNS indisponible pour ce domaine : messagerie non évaluée (aucun constat).", "warning")
        return
    for check in ('mx', 'spf', 'dmarc', 'dkim'):
        block = result[check]
        extra = ''
        if check == 'spf' and block.get('all'):
            n = block.get('lookups')
            extra = f" ({block['all']}" + (f", {n} requête{'s' if n > 1 else ''} DNS" if n is not None else '') + ")"
        elif check == 'dmarc' and block.get('policy'):
            extra = f" (p={block['policy']})"
        elif check == 'dkim' and block.get('keys'):
            extra = ' (' + ', '.join(k['selector'] for k in block['keys']) + ')'
        ModernUI.status(f"{check.upper():<6} {labels.get(block['status'], block['status'])}{extra}", "info")
    for f in result['findings']:
        ModernUI.status(f"[{f['severity']}] {f['code']}", "warning" if f['severity'] in ('High', 'Critical') else "info")
    level = result['level'] or 'indéterminé'
    ModernUI.status(f"Niveau messagerie : {level} ({result['status']})", "success")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Authentification de la messagerie (SPF, DMARC, DKIM).")
    parser.add_argument('domain', help="Domaine analysé (le domaine enregistré est évalué)")
    parser.add_argument('--timeout', type=float, default=5.0, help="Délai maximal par requête DNS (s)")
    args = parser.parse_args(argv)

    try:
        import dns.resolver
    except ImportError:
        ModernUI.status("dnspython absent (pip install -r requirements.txt) : messagerie non évaluée.", "error")
        return 1

    domain = registered_domain(exposia_paths.normalize_domain(args.domain))
    if not domain or '.' not in domain:
        ModernUI.status(f"Domaine invalide : « {args.domain} »", "error")
        return 2
    data_dir = exposia_paths.data_dir(args.domain)
    ModernUI.status(f"Messagerie de {domain} (SPF, DMARC, DKIM)", "info")
    result = run(domain, data_dir, timeout=args.timeout)
    _report(result)
    return 0


if __name__ == '__main__':
    _sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exposia_addresses.py — Adresses particulières et décompte des IP. Sans réseau."""

import csv
import ipaddress
import os

SPECIAL_FILE = 'special_addresses.csv'
PRIVATE, THIRD_PARTY = 'private', 'third_party'
HOSTING_PRIVATE = 'Private'
HOSTING_THIRD_PARTY = 'Third-party'
_NA = {'', '#n/a', 'n/a', 'nan', 'none', 'null', 'no data', 'no ip found'}

_special = None


def _parameter(name):
    try:
        import exposia_paths
        return exposia_paths.parameter(name)
    except Exception:
        return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'Parameters', name)


def load_special(path=None):
    """[(réseau, opérateur, (usage FR, usage EN))] depuis special_addresses.csv ; [] si absent."""
    global _special
    if _special is not None and path is None:
        return _special
    out = []
    try:
        with open(path or _parameter(SPECIAL_FILE), encoding='utf-8-sig', newline='') as f:
            for row in csv.DictReader(f, delimiter=';'):
                try:
                    out.append((ipaddress.ip_network((row.get('Plage') or '').strip(), strict=False),
                                (row.get('Opérateur') or '').strip(),
                                ((row.get('Usage') or '').strip(), (row.get('Usage_EN') or row.get('Usage') or '').strip())))
                except ValueError:
                    continue
    except OSError:
        pass
    if path is None:
        _special = out
    return out


def _addr(ip):
    text = str(ip or '').strip()
    if text.lower() in _NA:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def is_ip(ip):
    return _addr(ip) is not None


_DOC_NETS = tuple(ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32'))


def kind(ip):
    """'private', 'third_party' ou None (adresse publique ordinaire, ou pas une IP)."""
    addr = _addr(ip)
    if addr is None:
        return None
    if not addr.is_global and not any(addr in net for net in _DOC_NETS if addr.version == net.version):
        return PRIVATE
    if any(addr.version == net.version and addr in net for net, _, _ in load_special()):
        return THIRD_PARTY
    return None


def third_party(ip):
    """(opérateur, (usage FR, usage EN)) d'une adresse de tiers, ou None."""
    addr = _addr(ip)
    if addr is None:
        return None
    for net, operator, usage in load_special():
        if addr.version == net.version and addr in net:
            return operator, usage
    return None


def hosting_label(ip):
    """Valeur de la colonne Hosting pour une adresse particulière, ou None."""
    k = kind(ip)
    if k == PRIVATE:
        return HOSTING_PRIVATE
    if k == THIRD_PARTY:
        return f"{HOSTING_THIRD_PARTY} {third_party(ip)[0]}".strip()
    return None


def _get(row, *keys):
    for key in keys:
        if key in row and row[key] is not None:
            return str(row[key]).strip()
    return ''


def special_hosts(rows):
    """[{'host', 'ip', 'kind', 'operator', 'usage', 'usage_en'}] des sous-domaines vers une adresse particulière (triés)."""
    seen = {}
    for row in rows:
        ip = _get(row, 'IP Address', 'ip_address')
        host = _get(row, 'Subdomain', 'subdomain')
        k = kind(ip)
        if not k or not host:
            continue
        operator, usage = third_party(ip) or ('', ('', ''))
        seen[(host, ip)] = {'host': host, 'ip': ip, 'kind': k, 'operator': operator or None,
                            'usage': usage[0] or None, 'usage_en': usage[1] or None}
    return [seen[k] for k in sorted(seen, key=lambda hk: (seen[hk]['kind'], hk[0], hk[1]))]


def ip_counts(rows, run_summary=None):
    """{'public', 'private', 'third_party', 'cdn_edge', 'cdn_subdomains'} — voir l'en-tête."""
    public, private, other = set(), set(), set()
    cdn_seen = set()
    for row in rows:
        ip = _get(row, 'IP Address', 'ip_address')
        if not is_ip(ip):
            continue
        k = kind(ip)
        if k == PRIVATE:
            private.add(ip)
        elif k == THIRD_PARTY:
            other.add(ip)
        elif _get(row, 'Hosting', 'hosting').upper().startswith('CDN'):
            cdn_seen.add(ip)
        else:
            public.add(ip)
    rs = run_summary or {}
    try:
        cdn_edge = int(rs.get('cdn_edge_ips'))
    except (TypeError, ValueError):
        cdn_edge = len(cdn_seen)
    try:
        cdn_subdomains = int(rs.get('cdn_subdomains'))
    except (TypeError, ValueError):
        cdn_subdomains = None
    return {'public': len(public), 'private': len(private), 'third_party': len(other),
            'cdn_edge': cdn_edge, 'cdn_subdomains': cdn_subdomains}


CDN_CVE_FILE = 'cdn_cves.csv'


def load_provider_cves(data_dir):
    """CVE que Shodan signale sur les frontaux d'un fournisseur (CDN, plateforme)."""
    import csv
    import os
    import re
    path = os.path.join(data_dir or '.', CDN_CVE_FILE)
    by_provider = {}
    try:
        with open(path, encoding='utf-8', newline='') as f:
            for r in csv.DictReader(f, delimiter=';'):
                cve = str(r.get('CVE') or '').strip().upper()
                if not re.fullmatch(r'CVE-\d{4}-\d{4,7}', cve):
                    continue
                provider = re.sub(r'[^A-Za-z0-9 ._-]', '', str(r.get('Provider') or '')).strip()[:40] or 'CDN'
                try:
                    cvss = round(float(r.get('CVSS Score')), 1)
                    cvss = cvss if 0 <= cvss <= 10 else None
                except (TypeError, ValueError):
                    cvss = None
                entry = by_provider.setdefault(provider, {})
                if cve not in entry or (entry[cve] is None and cvss is not None):
                    entry[cve] = cvss
    except OSError:
        return []
    out = []
    for provider in sorted(by_provider):
        cves = sorted(by_provider[provider].items(), key=lambda kv: (-(kv[1] or 0), kv[0]))
        out.append({'provider': provider, 'cve_count': len(cves),
                    'cves': [{'cve': c, 'cvss': s} for c, s in cves]})
    return out

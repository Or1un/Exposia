#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exposia_email.py — Authentification de la messagerie (SPF, DMARC, DKIM) :"""

import base64
import csv
import json
import os
import re

import exposia_scoring as scoring

RESULT_FILE = 'email_auth.json'
MITIGATIONS_FILE = 'email_auth_mitigations.csv'
RULES_FILE = 'email_auth_rules.csv'
SELECTORS_FILE = 'email_dkim_selectors.csv'
SENDERS_FILE = 'email_senders.csv'

CHECKS = ('spf', 'dmarc', 'dkim')

RESULT_FORMAT = 1


def _parameter(name):
    try:
        import exposia_paths
        return exposia_paths.parameter(name)
    except Exception:
        return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'Parameters', name)


_rules = None


def load_rules(path=None):
    """{code: {check, severity, tag, finding: (fr, en), recommendation: (fr, en)}}."""
    global _rules
    if _rules is not None and path is None:
        return _rules
    rules = {}
    with open(path or _parameter(RULES_FILE), encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f, delimiter=';'):
            code = (row.get('Code') or '').strip()
            if not code:
                continue
            rules[code] = {
                'check': (row.get('Contrôle') or '').strip().lower(),
                'severity': (row.get('Sévérité') or '').strip().capitalize(),
                'tag': (row.get('Tag') or '').strip(),
                'finding': ((row.get('Constat') or '').strip(), (row.get('Constat_EN') or '').strip()),
                'recommendation': ((row.get('Recommandation') or '').strip(),
                                   (row.get('Recommandation_EN') or '').strip()),
            }
    if path is None:
        _rules = rules
    return rules


def load_selectors(path=None):
    """Sélecteurs DKIM courants (ordre du fichier, sans doublon)."""
    seen = []
    try:
        with open(path or _parameter(SELECTORS_FILE), encoding='utf-8-sig', newline='') as f:
            for row in csv.DictReader(f, delimiter=';'):
                s = (row.get('Sélecteur') or '').strip().lower()
                if s and re.fullmatch(r'[a-z0-9._-]+', s) and s not in seen:
                    seen.append(s)
    except OSError:
        pass
    return seen


_senders = None


def load_senders(path=None):
    """Services d'envoi connus : [{name, spf: [...], rua: [...], dkim: [...]}] (Parameters/email_senders.csv)."""
    global _senders
    if _senders is not None and path is None:
        return _senders
    out = []
    try:
        with open(path or _parameter(SENDERS_FILE), encoding='utf-8-sig', newline='') as f:
            for row in csv.DictReader(f, delimiter=';'):
                split = lambda v: [x.strip().lower() for x in (v or '').split(',') if x.strip()]
                name = (row.get('Fournisseur') or '').strip()
                if name:
                    out.append({'name': name, 'spf': split(row.get('SPF')), 'rua': split(row.get('RUA')),
                                'dkim': split(row.get('DKIM'))})
    except OSError:
        pass
    if path is None:
        _senders = out
    return out


def senders_missing_from_spf(spf_record, rua, selectors, senders=None):
    """Services d'envoi repérés (domaine des rapports DMARC rua, ou sélecteur DKIM"""
    record = (spf_record or '').lower()
    rua_domains = {re.sub(r'!\d+[kmgt]?$', '', m.split('@', 1)[1].strip()).strip('.')
                   for m in re.split(r'[,\s]+', (rua or '').lower()) if '@' in m}
    found = {str(x).lower() for x in selectors or []}
    missing = []
    for sender in senders if senders is not None else load_senders():
        by_rua = any(d == r or d.endswith('.' + r) for d in rua_domains for r in sender['rua'])
        by_dkim = bool(found & set(sender['dkim']))
        if not (by_rua or by_dkim):
            continue
        if not any(token in record for token in sender['spf']):
            missing.append(sender['name'])
    return missing


_SPF_MECHANISMS = ('all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists')
_SPF_LOOKUP_TERMS = ('include', 'a', 'mx', 'ptr', 'exists')
_SPF_TERM_RE = re.compile(r'^([+\-~?]?)([a-z0-9]+)([:/=].*)?$', re.I)


def is_spf(txt):
    return re.match(r'^v=spf1(\s|$)', str(txt or '').strip(), re.I) is not None


def is_dmarc(txt):
    return re.match(r'^v\s*=\s*DMARC1\s*(;|$)', str(txt or '').strip(), re.I) is not None


def spf_terms(record):
    """Termes d'un enregistrement SPF, sans la version : [(qualificatif, nom, valeur)]."""
    out = []
    for raw in str(record or '').split()[1:]:
        m = _SPF_TERM_RE.match(raw)
        if not m:
            out.append(('', raw.lower(), None))
            continue
        qual, name, rest = m.group(1), m.group(2).lower(), m.group(3)
        if rest and rest.startswith('='):
            out.append(('=', name, rest[1:]))
        else:
            out.append((qual or '+', name, rest[1:] if rest and rest.startswith(':') else rest))
    return out


def spf_summary(record):
    """{'all': '-all' | '~all' | '?all' | '+all' | None, 'redirect': domaine | None,"""
    info = {'all': None, 'redirect': None, 'ptr': False, 'unknown': [], 'includes': [], 'lookup_terms': 0}
    for qual, name, value in spf_terms(record):
        if qual == '=':
            if name == 'redirect' and value:
                info['redirect'] = value.strip().lower().rstrip('.')
                info['lookup_terms'] += 1
            continue
        if name not in _SPF_MECHANISMS:
            info['unknown'].append(name)
            continue
        if name == 'all':
            info['all'] = f"{qual}all"
        elif name == 'ptr':
            info['ptr'] = True
        if name == 'include' and value:
            info['includes'].append(value.strip().lower().rstrip('.'))
        if name in _SPF_LOOKUP_TERMS:
            info['lookup_terms'] += 1
    return info


def dmarc_tags(record):
    """{'v': 'DMARC1', 'p': 'reject', …} ; clés en minuscules, valeurs sans espaces autour."""
    tags = {}
    for part in str(record or '').split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            k = k.strip().lower()
            if k and k not in tags:
                tags[k] = v.strip()
    return tags


def dkim_tags(record):
    return dmarc_tags(record)


def _der_read(buf, i):
    """(tag, contenu, position suivante) d'un élément DER ; ValueError si tronqué."""
    if i + 2 > len(buf):
        raise ValueError('DER tronqué')
    tag, length = buf[i], buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > len(buf):
            raise ValueError('longueur DER invalide')
        length = int.from_bytes(buf[i:i + n], 'big')
        i += n
    if i + length > len(buf):
        raise ValueError('DER tronqué')
    return tag, buf[i:i + length], i + length


def rsa_key_bits(p_value):
    """Taille (bits) d'une clé publique RSA DKIM (p=, base64 : SubjectPublicKeyInfo"""
    try:
        der = base64.b64decode(re.sub(r'\s+', '', str(p_value or '')), validate=True)
        tag, body, _ = _der_read(der, 0)
        if tag != 0x30:
            return None
        t1, v1, j = _der_read(body, 0)
        if t1 == 0x02:
            modulus = v1
        elif t1 == 0x30:
            t2, v2, _ = _der_read(body, j)
            if t2 != 0x03 or not v2:
                return None
            t3, v3, _ = _der_read(v2[1:], 0)
            if t3 != 0x30:
                return None
            t4, v4, _ = _der_read(v3, 0)
            if t4 != 0x02:
                return None
            modulus = v4
        else:
            return None
        bits = int.from_bytes(modulus, 'big').bit_length()
        return bits or None
    except (ValueError, TypeError, base64.binascii.Error):
        return None


def _finding(rules, code, detail=None):
    rule = rules.get(code)
    if rule is None:
        return None
    return {'code': code, 'check': rule['check'], 'severity': rule['severity'],
            'tag': rule['tag'], 'detail': detail}


def evaluate(raw, rules=None):
    """Observations DNS (produites par D1.2) -> résultat de la brique."""
    rules = rules or load_rules()
    findings = []

    def add(code, detail=None):
        f = _finding(rules, code, detail)
        if f and not any(x['code'] == code for x in findings):
            findings.append(f)

    domain = raw.get('domain')
    errors = list(raw.get('errors') or [])
    result = {
        'format': RESULT_FORMAT, 'domain': domain, 'checked_at': raw.get('checked_at'),
        'status': 'unavailable', 'level': None, 'mail_domain': None,
        'mx': {'status': 'error', 'hosts': []},
        'spf': {'status': 'error', 'record': None, 'all': None, 'lookups': None},
        'dmarc': {'status': 'error', 'record': None, 'policy': None, 'subdomain_policy': None,
                  'pct': None, 'rua': None},
        'dkim': {'status': 'error', 'selectors_tested': 0, 'keys': []},
        'findings': findings, 'errors': errors,
    }
    if raw.get('zone') != 'ok':
        return result

    mx = raw.get('mx') or {}
    mx_status = mx.get('status') if mx.get('status') in ('present', 'absent', 'null_mx') else 'error'
    result['mx'] = {'status': mx_status, 'hosts': sorted(mx.get('hosts') or [])}
    no_mail = mx_status in ('absent', 'null_mx')
    result['mail_domain'] = None if mx_status == 'error' else not no_mail

    spf = raw.get('spf') or {}
    if spf.get('status') == 'error':
        result['spf']['status'] = 'error'
    else:
        records = [r for r in (spf.get('records') or []) if is_spf(r)]
        if not records:
            result['spf']['status'] = 'absent'
            add('SPF_MISSING_NOMAIL' if no_mail else 'SPF_MISSING')
        elif len(records) > 1:
            result['spf'].update(status='multiple', record=' | '.join(records))
            add('SPF_MULTIPLE')
        else:
            record = records[0]
            info = spf_summary(record)
            lookups = raw.get('spf_lookups')
            result['spf'].update(status='present', record=record, all=info['all'],
                                 lookups=lookups if isinstance(lookups, int) else None)
            if info['all'] == '+all':
                add('SPF_PASS_ALL')
            elif info['all'] == '?all':
                add('SPF_NEUTRAL_ALL')
            elif info['all'] == '~all':
                add('SPF_SOFTFAIL')
            elif info['all'] is None and not info['redirect']:
                add('SPF_NO_ALL')
            if isinstance(lookups, int) and lookups > scoring.SPF_MAX_LOOKUPS:
                add('SPF_TOO_MANY_LOOKUPS', str(lookups))
            if info['ptr']:
                add('SPF_PTR')
            if info['unknown']:
                add('SPF_SYNTAX', ', '.join(info['unknown'][:5]))

    dmarc = raw.get('dmarc') or {}
    if dmarc.get('status') == 'error':
        result['dmarc']['status'] = 'error'
    else:
        records = [r for r in (dmarc.get('records') or []) if is_dmarc(r)]
        if not records:
            result['dmarc']['status'] = 'absent'
            add('DMARC_MISSING_NOMAIL' if no_mail else 'DMARC_MISSING')
        elif len(records) > 1:
            result['dmarc'].update(status='multiple', record=' | '.join(records))
            add('DMARC_MULTIPLE')
        else:
            tags = dmarc_tags(records[0])
            policy = tags.get('p', '').lower()
            sp = tags.get('sp', '').lower() or None
            try:
                pct = int(tags['pct']) if 'pct' in tags else 100
            except ValueError:
                pct = None
            result['dmarc'].update(record=records[0], pct=pct, rua=bool(tags.get('rua')),
                                   subdomain_policy=sp if sp in ('none', 'quarantine', 'reject') else None)
            if policy not in ('none', 'quarantine', 'reject'):
                result['dmarc']['status'] = 'invalid'
                add('DMARC_INVALID')
            else:
                result['dmarc'].update(status='present', policy=policy)
                if policy == 'none':
                    add('DMARC_P_NONE')
                elif policy == 'quarantine':
                    add('DMARC_QUARANTINE')
                if policy != 'none' and pct is not None and pct < 100:
                    add('DMARC_PARTIAL', f"pct={pct}")
                if policy != 'none' and sp == 'none':
                    add('DMARC_SP_NONE')
                if not tags.get('rua'):
                    add('DMARC_NO_RUA')

    dkim = raw.get('dkim') or {}
    tested, dkim_errors = int(dkim.get('tested') or 0), int(dkim.get('errors') or 0)
    keys = []
    for item in dkim.get('keys') or []:
        tags = dkim_tags(item.get('record'))
        p_value = tags.get('p', '')
        key_type = (tags.get('k') or 'rsa').lower()
        revoked = p_value == ''
        bits = rsa_key_bits(p_value) if key_type == 'rsa' and not revoked else None
        testing = 'y' in [x.strip().lower() for x in tags.get('t', '').split(':')]
        keys.append({'selector': item.get('selector'), 'key_type': key_type, 'key_bits': bits,
                     'testing': testing, 'revoked': revoked})
        if revoked:
            continue
        if bits is not None and bits < scoring.DKIM_MIN_BITS:
            add('DKIM_WEAK_KEY', f"{item.get('selector')} ({bits} bits)")
        elif bits is not None and bits < scoring.DKIM_RECOMMENDED_BITS:
            add('DKIM_KEY_1024', f"{item.get('selector')} ({bits} bits)")
        if testing:
            add('DKIM_TESTING', item.get('selector'))
    if keys:
        dkim_status = 'found'
    elif tested and dkim_errors >= tested:
        dkim_status = 'error'
    else:
        dkim_status = 'not_found'
    result['dkim'] = {'status': dkim_status, 'selectors_tested': tested, 'keys': keys}

    if result['spf']['status'] == 'present':
        rua = dmarc_tags(result['dmarc']['record']).get('rua', '') if result['dmarc'].get('record') else ''
        missing = senders_missing_from_spf(result['spf']['record'], rua, [k['selector'] for k in keys])
        if missing:
            add('SENDER_NOT_IN_SPF', ', '.join(missing))

    evaluated = [result['spf']['status'] != 'error', result['dmarc']['status'] != 'error']
    result['status'] = 'ok' if all(evaluated) and mx_status != 'error' else ('partial' if any(evaluated) else 'unavailable')
    if result['status'] == 'unavailable':
        result['findings'] = []
        return result
    order = scoring.QUALIFICATION_ORDER
    findings.sort(key=lambda f: (-order.index(f['severity']) if f['severity'] in order else 1,
                                 CHECKS.index(f['check']) if f['check'] in CHECKS else 9, f['code']))
    worst = scoring.max_level(f['severity'] for f in findings)
    if worst:
        result['level'] = worst
    elif result['status'] == 'ok':
        result['level'] = 'Low'
    return result


def load_result(data_dir='.'):
    """Contenu de data/email_auth.json, ou None (D1.2 non exécuté ou fichier illisible)."""
    path = os.path.join(data_dir, RESULT_FILE)
    try:
        with open(path, encoding='utf-8') as f:
            doc = json.load(f)
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def load_mitigation_links(data_dir='.'):
    """{code de constat: [ID de mesure…]} écrit par D2 ; {} si absent."""
    links = {}
    try:
        with open(os.path.join(data_dir, MITIGATIONS_FILE), encoding='utf-8', newline='') as f:
            for row in csv.DictReader(f, delimiter=';'):
                code, mid = (row.get('finding') or '').strip(), (row.get('mitigation_id') or '').strip()
                if code and mid and mid not in links.setdefault(code, []):
                    links[code].append(mid)
    except OSError:
        pass
    return links


def _pick(pair):
    import exposia_i18n as i18n
    fr, en = pair
    return en if i18n.is_en() and en else fr


def finding_text(code):
    rule = load_rules().get(code)
    return _pick(rule['finding']) if rule else code


def recommendation_text(code):
    rule = load_rules().get(code)
    return _pick(rule['recommendation']) if rule else ''


def index(result):
    """Indice « usurpation » : {'level': 'High' | None, 'status': 'evaluated'|'partial'|'not_evaluated'}."""
    if not result or result.get('status') not in ('ok', 'partial'):
        return {'level': None, 'status': 'not_evaluated'}
    return {'level': result.get('level'), 'status': 'evaluated' if result['status'] == 'ok' else 'partial'}


LEVEL_TEXT = {'Critical': ('Critique', 'Critical'), 'High': ('Élevé', 'High'),
              'Medium': ('Moyen', 'Medium'), 'Low': ('Faible', 'Low')}

_STATE_TEXT = {
    'present': ("présent", "present"), 'absent': ("absent", "absent"),
    'multiple': ("plusieurs enregistrements", "several records"), 'invalid': ("invalide", "invalid"),
    'error': ("indéterminé (requête DNS en échec)", "undetermined (DNS query failed)"),
    'null_mx': ("MX nul : le domaine refuse les emails", "null MX: the domain refuses email"),
    'found': ("clé(s) trouvée(s)", "key(s) found"),
    'not_found': ("non déterminé : aucun sélecteur courant trouvé", "undetermined: no common selector found"),
}


def level_text(level):
    return _pick(LEVEL_TEXT[level]) if level in LEVEL_TEXT else '—'


def record_text(check, result):
    block = (result or {}).get(check) or {}
    if check == 'mx':
        return ', '.join(block.get('hosts') or []) or None
    return block.get('record') or None

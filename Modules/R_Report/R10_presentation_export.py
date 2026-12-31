#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R10_presentation_export.py — Vue « présentation » de l'export Exposia."""

import argparse
import glob
import json
import os
import sys

import pandas as pd

try:
    _sys_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _sys_dir not in sys.path:
        sys.path.insert(0, _sys_dir)
    import exposia_paths
except Exception:
    exposia_paths = None

try:
    import exposia_addresses
except Exception:
    exposia_addresses = None

try:
    import exposia_i18n as i18n
except Exception:
    i18n = None

try:
    from exposia_ui import ModernUI
except Exception:
    class ModernUI:
        @staticmethod
        def status(message, state="info"):
            print(f"[{state}] {message}")

        @staticmethod
        def section(title):
            print(f"\n── {title} ──")

        @staticmethod
        def section_end():
            print()

        @staticmethod
        def print_result(title, value, unit=""):
            print(f"  • {title}: {value}{unit}")


QUALIF_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
PRIORITY_RANK = {'CRITIQUE': 4, 'HAUTE': 3, 'MOYENNE': 2, 'FAIBLE': 1,
                 'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}

LEVEL_EN = {'CRITIQUE': 'CRITICAL', 'HAUTE': 'HIGH', 'MOYENNE': 'MEDIUM', 'FAIBLE': 'LOW'}
TEXT_COLS = ('reconnaissance', 'exploitation', 'impact', 'organizational_measure')

LIST_SEP = ' | '

PASSTHROUGH_COLS = [
    'domain', 'subdomain', 'ip_address', 'port', 'classification', 'hosting',
    'service', 'category', 'cve', 'cve_year', 'cvss_score', 'cvss_version',
    'cvss_vector', 'epss_score', 'exploits_count', 'exploit_references',
    'kev', 'kev_date_added', 'kev_ransomware',
    'business_impact', 'exposia_qualification',
]

GROUP_KEY = ['subdomain', 'ip_address', 'port', 'cve']

NA_TOKENS = {'', '#n/a', 'n/a', 'none', 'no data', 'nan'}

RATING_LABELS = {'critical': 'Critique', 'high': 'Élevé', 'medium': 'Moyen', 'low': 'Faible'}


def _is_empty(value):
    """Vrai pour une cellule vide / marqueur d'absence."""
    return str(value).strip().lower() in NA_TOKENS


def find_exposia_csv(data_dir):
    """Dernier Exposia_*.csv du dossier, en excluant une éventuelle vue présentation."""
    candidates = [
        f for f in glob.glob(os.path.join(data_dir, 'Exposia_*.csv'))
        if not f.endswith('_presentation.csv')
    ]
    if not candidates:
        raise FileNotFoundError(
            f"Aucun fichier Exposia_*.csv trouvé dans {os.path.abspath(data_dir)}")
    return max(candidates, key=os.path.getmtime)


def fold_attack_paths(group):
    """Replie les chemins d'attaque d'un couple exposition×CVE."""
    seen, paths, types = set(), [], []
    for _, row in group.iterrows():
        recon, expl, imp = row['reconnaissance'], row['exploitation'], row['impact']
        if _is_empty(recon) and _is_empty(expl) and _is_empty(imp):
            continue
        key = (recon, expl, imp)
        if key in seen:
            continue
        seen.add(key)
        paths.append(key)
        t = str(row.get('attack_path_type', '')).strip()
        if t and t not in types:
            types.append(t)

    if not paths:
        return '', 0, '', '', ''

    if len(paths) == 1:
        r, e, i = paths[0]
        return LIST_SEP.join(types), 1, r, e, i

    recon = LIST_SEP.join(f"[{n}] {p[0]}" for n, p in enumerate(paths, 1))
    expl = LIST_SEP.join(f"[{n}] {p[1]}" for n, p in enumerate(paths, 1))
    imp = LIST_SEP.join(f"[{n}] {p[2]}" for n, p in enumerate(paths, 1))
    return LIST_SEP.join(types), len(paths), recon, expl, imp


MEASURE_RATIO = {}


def fold_mitigations(group):
    """Replie les mesures de mitigation d'un couple exposition×CVE."""
    seen, measures = set(), []
    for _, row in group.iterrows():
        mid = str(row.get('mitigation_id', '')).strip()
        if _is_empty(mid) or mid in seen:
            continue
        seen.add(mid)
        measures.append({
            'id': mid,
            'priority': str(row.get('priority', '')).strip(),
            'org': str(row.get('organizational_measure', '')).strip(),
        })

    if not measures:
        return 0, '', '', ''

    measures.sort(key=lambda m: PRIORITY_RANK.get(m['priority'].upper(), 0), reverse=True)
    ids = ', '.join(m['id'] for m in measures)
    priority_max = measures[0]['priority']
    colon = ': ' if i18n is not None and i18n.is_en() else ' : '
    def _ratio(mid):
        r = MEASURE_RATIO.get(mid)
        return f" [{r}]" if r else ''
    detail = LIST_SEP.join(
        (f"{m['id']} ({m['priority']}){colon}{m['org']}" if m['org'] else f"{m['id']} ({m['priority']})") + _ratio(m['id'])
        for m in measures
    )
    return len(measures), ids, priority_max, detail


def max_qualification(group):
    """Qualification la plus élevée d'un groupe (Critical > High > Medium > Low)."""
    quals = [str(q).strip() for q in group['exposia_qualification'] if str(q).strip() in QUALIF_ORDER]
    if not quals:
        return str(group['exposia_qualification'].iloc[0])
    return min(quals, key=lambda q: QUALIF_ORDER[q])


def translate(df):
    """Livrable dans la langue du run : en anglais, catégories, niveaux et textes"""
    if i18n is None or not i18n.is_en():
        return df
    df = df.copy()
    df['category'] = df['category'].map(lambda v: i18n.label('service_category', v) if v else v)
    for col in ('business_impact', 'priority'):
        df[col] = df[col].map(lambda v: LEVEL_EN.get(str(v).strip().upper(), v))
    for col in TEXT_COLS:
        df[col] = df[col].map(lambda v: i18n.text(v) if v else v)
    return df


def build_presentation(df):
    """Construit le DataFrame de présentation à partir du CSV de travail."""
    df = df.fillna('')
    for col in PASSTHROUGH_COLS + ['reconnaissance', 'exploitation', 'impact',
                                   'attack_path_type', 'mitigation_id',
                                   'priority', 'organizational_measure']:
        if col not in df.columns:
            df[col] = ''
    df = translate(df)

    port_rows = df['attack_path_type'].astype(str).str.strip().str.upper() == 'PORT'
    if port_rows.any():
        for col in ['cve', 'cve_year', 'cvss_score', 'cvss_version', 'cvss_vector',
                    'epss_score', 'exploit_references', 'kev', 'kev_date_added', 'kev_ransomware']:
            df.loc[port_rows, col] = ''
        df.loc[port_rows, 'exploits_count'] = '0'

    records = []
    for _, group in df.groupby(GROUP_KEY, dropna=False, sort=False):
        base = group.iloc[0]
        rec = {col: base[col] for col in PASSTHROUGH_COLS}
        rec['exposia_qualification'] = max_qualification(group)

        types, n_paths, recon, expl, imp = fold_attack_paths(group)
        rec['attack_path_types'] = types
        rec['attack_paths_count'] = n_paths
        rec['reconnaissance'] = recon
        rec['exploitation'] = expl
        rec['impact'] = imp

        n_mit, ids, prio_max, detail = fold_mitigations(group)
        rec['mitigation_count'] = n_mit
        rec['mitigation_ids'] = ids
        rec['mitigation_priority_max'] = prio_max
        rec['mitigations'] = detail

        records.append(rec)

    out = pd.DataFrame.from_records(records)

    out['_q'] = out['exposia_qualification'].map(QUALIF_ORDER).fillna(99)
    out['_e'] = pd.to_numeric(out['epss_score'], errors='coerce').fillna(-1)
    out = out.sort_values(['_q', '_e'], ascending=[True, False]).drop(columns=['_q', '_e'])
    return out.reset_index(drop=True)


def _format_duration(seconds):
    """Secondes -> 'HH:MM:SS'."""
    seconds = max(0, int(round(float(seconds))))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def _norm_port(value):
    """Normalise un port : '443.0' -> '443' ; renvoie None si non numérique."""
    v = str(value).strip()
    try:
        return str(int(float(v)))
    except (ValueError, TypeError):
        return None


def compute_kpis(df, out, run_summary=None):
    """Valeurs clés de synthèse, aux définitions alignées sur R2 :"""
    d = df.fillna('')
    NA = ['', '#N/A', 'N/A', 'None', 'nan']
    NA_IP = NA + ['No IP found']

    domain = str(d['domain'].iloc[0]).strip() if 'domain' in d and len(d) else ''

    sub = d['subdomain'].astype(str).str.strip()
    n_subdomains = sub[~sub.isin(NA) & (sub != domain)].nunique()

    ip = d['ip_address'].astype(str).str.strip()
    all_ips = set(ip[~ip.isin(NA_IP)])

    port_n = d['port'].map(_norm_port)
    valid = d[~ip.isin(NA_IP) & port_n.notna()].copy()
    valid['_port'] = port_n[valid.index]
    services = valid[['ip_address', '_port']].drop_duplicates()
    cat = valid['category'].astype(str).str.strip()
    n_categories = cat[~cat.isin(NA)].nunique()

    is_internal = valid['classification'].astype(str).str.strip().str.upper() == 'INTERNAL'
    sensitive = valid[is_internal][['ip_address', '_port']].drop_duplicates()

    cve = d['cve'].astype(str).str.strip()
    n_cves = cve[~cve.isin(NA)].nunique()

    exploits = set()
    for raw in d['exploit_references'].astype(str):
        raw = raw.strip()
        if not raw or raw in ('#N/A', 'None', 'nan'):
            continue
        for part in raw.split(','):
            p = part.strip()
            if p and p.lower() != 'no unique public exploit found':
                exploits.add(p)

    ip_counts = (exposia_addresses.ip_counts(d.to_dict('records'), run_summary)
                 if exposia_addresses else None)
    return {
        'subdomains': int(n_subdomains),
        'total_ips': ip_counts['public'] if ip_counts else len(all_ips),
        'ip_counts': ip_counts,
        'services': len(services),
        'sensitive_services': len(sensitive),
        'categories': int(n_categories),
        'cves': int(n_cves),
        'exploits': len(exploits),
    }


def load_global_rating(data_dir):
    """Criticité globale du domaine : criticality_rating de run_summary.json (écrit"""
    try:
        with open(os.path.join(data_dir, 'run_summary.json'), encoding='utf-8') as f:
            rating = str(json.load(f).get('criticality_rating') or '').strip().lower()
    except (OSError, ValueError):
        return None
    return RATING_LABELS.get(rating)


def print_summary(kpis, elapsed_seconds=None, global_rating=None):
    """Affiche la section de synthèse (même chrome que R1..R9)."""
    ModernUI.section("SYNTHÈSE")
    ModernUI.print_result("Sous-domaines découverts", kpis['subdomains'])
    c = kpis.get('ip_counts')
    detail = []
    if c and c['private']:
        detail.append(f"{c['private']} privée(s) publiée(s) dans le DNS")
    if c and c['third_party']:
        detail.append(f"{c['third_party']} de tiers")
    if c and c['cdn_edge']:
        detail.append(f"{c['cdn_edge']} frontaux CDN"
                      + (f" pour {c['cdn_subdomains']} sous-domaines" if c.get('cdn_subdomains') else ''))
    ModernUI.print_result("Adresses IP publiques", f"{kpis['total_ips']}" + (f" (+ {', '.join(detail)})" if detail else ''))
    ModernUI.print_result("Services exposés", f"{kpis['services']} ({kpis['categories']} catégories)")
    ModernUI.print_result("Services présumés sensibles", kpis['sensitive_services'])
    ModernUI.print_result("CVE uniques", kpis['cves'])
    ModernUI.print_result("Exploits publics", kpis['exploits'])
    ModernUI.print_result("Criticité globale", global_rating or "non disponible (run_summary.json absent)")
    if elapsed_seconds is not None:
        ModernUI.print_result("Temps de traitement", _format_duration(elapsed_seconds))
    ModernUI.section_end()


def resolve_output_path(in_path, explicit_output):
    """Emplacement du livrable : à la RACINE de la campagne, à côté du Rapport_Final"""
    if explicit_output:
        return explicit_output
    in_dir = os.path.dirname(os.path.abspath(in_path))
    campaign_root = os.path.dirname(in_dir) if os.path.basename(in_dir) == 'data' else in_dir
    base = os.path.basename(in_path)[:-4]
    return os.path.join(campaign_root, base + '_presentation.csv')


def load_software(data_dir):
    """(ip, port) -> (produit, version) annoncés dans les bannières (data/software.csv de D1.1)."""
    path = os.path.join(data_dir, 'software.csv')
    if not os.path.exists(path):
        return {}
    sw = pd.read_csv(path, sep=';', dtype=str).fillna('')
    return {(r['IP Address'].strip(), _norm_port(r['Port'])): (r['Product'].strip(), r['Version'].strip())
            for _, r in sw.iterrows()}


def load_ratios(data_dir):
    """mitigation_id -> « réduction / coût ×2,0 » (quantification.json de Q1), vide sans Q1."""
    try:
        with open(os.path.join(data_dir, 'quantification.json'), encoding='utf-8') as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return {}
    en = i18n is not None and i18n.is_en()
    label = 'ROI'
    out = {}
    for m in doc.get('measures', []):
        r = (m.get('ratio') or {}).get('mode')
        if r is None:
            continue
        try:
            import exposia_quant
            shown = exposia_quant.ratio_display(r, 'en' if en else 'fr')
        except Exception:
            shown = f"x{r:.1f}"
        out[m['mitigation_id']] = f"{label} {shown}"
    return out


def email_rows(data_dir, columns):
    """Constats messagerie (D1.2) en lignes du CSV : enregistrement observé, constat,"""
    try:
        import exposia_email
    except Exception:
        return []
    result = exposia_email.load_result(data_dir)
    if not result or result.get('status') not in ('ok', 'partial'):
        return []
    links = exposia_email.load_mitigation_links(data_dir)
    en = i18n is not None and i18n.is_en()
    rows = []
    for f in result.get('findings') or []:
        code, check = f.get('code'), f.get('check') or ''
        record = exposia_email.record_text(check, result) if check in ('spf', 'dmarc') else ''
        rec = {c: '' for c in columns}
        detail = f" ({f['detail']})" if f.get('detail') else ''
        rec.update({
            'domain': result.get('domain') or '', 'subdomain': result.get('domain') or '',
            'service': check.upper(), 'category': 'Email' if en else 'Messagerie',
            'exposia_qualification': f.get('severity') or '', 'attack_path_types': 'EMAIL',
            'attack_paths_count': 1, 'reconnaissance': record or '',
            'impact': exposia_email.finding_text(code) + detail,
            'exploitation': exposia_email.recommendation_text(code),
            'mitigation_count': len(links.get(code, [])), 'mitigation_ids': ', '.join(links.get(code, [])),
        })
        rows.append(rec)
    return rows


def provider_cve_rows(data_dir, columns, domain):
    """CVE signalées sur les frontaux d'un fournisseur (CDN) : une ligne par"""
    try:
        import exposia_addresses
    except Exception:
        return []
    en = i18n is not None and i18n.is_en()
    note = ("CVE reported by Shodan on the provider's shared edge servers: describes the provider, not the "
            "organisation; not counted in the analysis. Confirm with the provider (patching delay)." if en else
            "CVE signalée par Shodan sur les frontaux partagés du fournisseur : elle décrit le fournisseur, pas "
            "l'organisation ; non comptée dans l'analyse. À confirmer auprès du fournisseur (délai de correction).")
    rows = []
    for pv in exposia_addresses.load_provider_cves(data_dir):
        for c in pv['cves']:
            rec = {col: '' for col in columns}
            rec.update({
                'domain': domain, 'hosting': f"CDN {pv['provider']}",
                'category': 'Third party' if en else 'Tiers',
                'cve': c['cve'], 'cve_year': c['cve'][4:8],
                'cvss_score': '' if c['cvss'] is None else c['cvss'],
                'attack_path_types': 'PROVIDER_CVE', 'impact': note,
                'mitigation_count': 1, 'mitigation_ids': 'MIT-SUPPLY-001',
            })
            rows.append(rec)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Génère la vue présentation (exposition×CVE) d'un export Exposia. "
                    "Livrable déposé à la racine de la campagne, à côté du rapport final.")
    parser.add_argument('-r', '--result-dir', default=None,
                        help="Dossier de campagne (ex. Result/exemple). "
                             "Par défaut : campagne la plus récente sous Result/ "
                             "(nécessite exposia_paths).")
    parser.add_argument('-i', '--input', default=None,
                        help="Fichier Exposia_*.csv explosé (défaut : le plus récent du data-dir)")
    parser.add_argument('-d', '--data-dir', default=None,
                        help="Dossier contenant l'entrée Exposia_*.csv (défaut : data/ de la campagne)")
    parser.add_argument('-o', '--output', default=None,
                        help="Fichier de sortie (défaut : racine de campagne / "
                             "<entrée>_presentation.csv)")
    parser.add_argument('--elapsed', type=float, default=None,
                        help="Durée de traitement du pipeline en secondes (passée par "
                             "run_pipeline.sh, hors étape interactive D3) ; affichée dans la synthèse.")
    args = parser.parse_args(argv)

    if args.input:
        in_path = args.input
    else:
        data_dir = args.data_dir
        if data_dir is None and exposia_paths is not None:
            data_dir = exposia_paths.resolve_data_dir(args.result_dir, None)
        in_path = find_exposia_csv(data_dir or '.')

    out_path = resolve_output_path(in_path, args.output)

    df = pd.read_csv(in_path, sep=';', dtype=str)
    ModernUI.status(f"Lecture du fichier de travail : {os.path.basename(in_path)} "
                    f"({len(df)} lignes)", "info")

    data_dir_in = os.path.dirname(os.path.abspath(in_path))
    MEASURE_RATIO.clear()
    MEASURE_RATIO.update(load_ratios(data_dir_in))
    out = build_presentation(df)
    software = load_software(data_dir_in)
    if software:
        keys = list(zip(out['ip_address'].astype(str).str.strip(), out['port'].map(_norm_port)))
        out.insert(out.columns.get_loc('service') + 1, 'product', [software.get(k, ('', ''))[0] for k in keys])
        out.insert(out.columns.get_loc('product') + 1, 'version', [software.get(k, ('', ''))[1] for k in keys])
    else:
        out.insert(out.columns.get_loc('service') + 1, 'product', '')
        out.insert(out.columns.get_loc('product') + 1, 'version', '')
    with_cve = int((out['cve'].astype(str).str.strip() != '').sum())
    mail = email_rows(data_dir_in, list(out.columns))
    if mail:
        out = pd.concat([out, pd.DataFrame(mail, columns=out.columns)], ignore_index=True)
    dom = str(out['domain'].dropna().iloc[0]) if len(out) and 'domain' in out else ''
    prov = provider_cve_rows(data_dir_in, list(out.columns), dom)
    if prov:
        out = pd.concat([out, pd.DataFrame(prov, columns=out.columns)], ignore_index=True)
    out.to_csv(out_path, sep=';', index=False, encoding='utf-8-sig')

    ModernUI.status(f"Vue présentation écrite : {os.path.basename(out_path)} "
                    f"({len(out)} lignes ; {with_cve} exposition×CVE avec CVE"
                    + (f" ; {len(prov)} CVE de frontaux fournisseur, hors analyse" if prov else '') + ")", "success")

    data_dir = os.path.dirname(os.path.abspath(in_path))
    try:
        with open(os.path.join(data_dir, 'run_summary.json'), encoding='utf-8') as f:
            run_summary = json.load(f)
    except (OSError, ValueError):
        run_summary = None
    print_summary(compute_kpis(df, out, run_summary), args.elapsed, load_global_rating(data_dir))
    return 0


if __name__ == '__main__':
    sys.exit(main())

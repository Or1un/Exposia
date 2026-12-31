#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Générateur de Rapport Asset Discovery PDF - Partie 1"""

import csv
from html import escape as esc
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import exposia_paths
import exposia_vocab as vocab
import exposia_i18n as i18n
from exposia_i18n import tr
import exposia_email
import exposia_addresses
from exposia_ui import ModernUI
import R0_report_theme as report_theme
import json
import os
import glob
from datetime import datetime
from collections import Counter


T = {
    'title_tag': ("Rapport Asset Discovery", "Asset Discovery report"),
    'kicker': ("Partie 2 &middot; Actifs", "Part 2 &middot; Assets"),
    'title': ("Quel est votre p&eacute;rim&egrave;tre expos&eacute;&nbsp;?", "What is your exposed perimeter?"),
    'method': ("Notre d&eacute;couverte repose exclusivement sur des <b>m&eacute;thodes passives et non intrusives</b>, sans aucun impact sur vos syst&egrave;mes&nbsp;: analyse des certificats SSL publics, r&eacute;solution DNS et examen des services expos&eacute;s &agrave; partir de donn&eacute;es ouvertes. Chaque service est cat&eacute;goris&eacute; et qualifi&eacute; selon sa <b>nature pr&eacute;sum&eacute;e</b>&nbsp;: <b>sensible</b> lorsqu'il s'agit d'un type de service habituellement r&eacute;serv&eacute; &agrave; un usage interne, <b>standard</b> sinon. Son <b>impact potentiel sur votre activit&eacute;</b> est ensuite estim&eacute; selon sa criticit&eacute; et son exposition. En clair&nbsp;: un inventaire <b>complet et actionnable</b>, obtenu sans jamais toucher &agrave; votre production.",
               "Our discovery relies exclusively on <b>passive, non-intrusive methods</b>, with no impact on your systems: analysis of public SSL certificates, DNS resolution and review of exposed services based on open data. Each service is categorised and qualified according to its <b>presumed nature</b>: <b>sensitive</b> when it is a type of service usually reserved for internal use, <b>standard</b> otherwise. Its <b>potential impact on your business</b> is then estimated from its criticality and exposure. In short: a <b>complete and actionable</b> inventory, obtained without ever touching your production."),
    'matrix': ("Matrice de d&eacute;couverte des actifs", "Asset discovery matrix"),
    'th': ("<th>Rang</th><th>Sous-domaine</th><th>Service</th><th>Cat&eacute;gorie</th><th class=\"center\">Nature pr&eacute;sum&eacute;e</th><th class=\"center\">Impact</th>",
           "<th>Rank</th><th>Subdomain</th><th>Service</th><th>Category</th><th class=\"center\">Presumed nature</th><th class=\"center\">Impact</th>"),
    'note': ("Nature pr&eacute;sum&eacute;e&nbsp;: d&eacute;duite du type de service (port, protocole, nom du sous-domaine). &laquo;&nbsp;Sensible&nbsp;&raquo; signale un service habituellement r&eacute;serv&eacute; &agrave; un usage interne, &agrave; confirmer avec vos &eacute;quipes.",
             "Presumed nature: inferred from the type of service (port, protocol, subdomain name). &ldquo;Sensitive&rdquo; flags a service usually reserved for internal use, to be confirmed with your teams."),
    'sensitive': ("Sensible", "Sensitive"),
    'third_party': ("Tiers", "Third party"),
    'third_note': ("&laquo;&nbsp;Tiers&nbsp;&raquo;&nbsp;: service servi par un h&eacute;bergeur ou un CDN (Cloudflare, Shopify&hellip;)&nbsp;; sa s&eacute;curit&eacute; rel&egrave;ve en partie du prestataire, ce qui se traite par le contrat et le suivi du fournisseur.",
                   "&ldquo;Third party&rdquo;: service delivered by a host or CDN (Cloudflare, Shopify&hellip;); its security partly lies with the provider, which is handled through the contract and supplier monitoring."),
    'prov_note': ("Shodan signale aussi {n}&nbsp;CVE sur les frontaux de {p}&nbsp;: elles concernent le fournisseur, ne sont pas compt&eacute;es ici et sont &agrave; confirmer aupr&egrave;s de lui (d&eacute;tail&nbsp;: export CSV et digest).",
                  "Shodan also reports {n}&nbsp;CVE(s) on the {p} edge servers: they concern the provider, are not counted here and should be confirmed with it (detail: CSV export and digest)."),
    'standard': ("Standard", "Standard"),
}
T_MAIL = {
    'title': ("Messagerie&nbsp;: peut-on envoyer des emails en votre nom&nbsp;?",
              "Email: can someone send email in your name?"),
    'intro': ("SPF, DKIM et DMARC disent aux destinataires quels serveurs peuvent envoyer des emails en votre nom. Mal r&eacute;gl&eacute;s, ils laissent passer de faux emails&nbsp;: hame&ccedil;onnage de vos clients, fraude au pr&eacute;sident, fausses factures.",
              "SPF, DKIM and DMARC tell recipients which servers may send email in your name. Misconfigured, they let fake emails through: phishing of your customers, CEO fraud, fake invoices."),
    'level': ("Niveau de la messagerie&nbsp;:", "Email rating:"),
    'v_yes': ("Oui.", "Yes."), 'v_partly': ("Oui, en partie.", "Partly."), 'v_no': ("Non, pour l'essentiel.", "Largely no."),
    'action': ("Action&nbsp;:", "Action:"),
    'senders': ("Avant de durcir la politique, v&eacute;rifiez que tous vos services d'envoi sont d&eacute;clar&eacute;s&nbsp;: au moins l'un d'eux semble absent du SPF.",
                "Before tightening the policy, check that all your sending services are declared: at least one of them seems missing from SPF."),
    'detail_note': ("Enregistrements SPF, DKIM et DMARC et liste des constats&nbsp;: digest et export CSV.",
                    "SPF, DKIM and DMARC records and list of findings: digest and CSV export."),
    'level_partial': (" (minimum&nbsp;: une partie des contr&ocirc;les n'a pas pu &ecirc;tre lue)",
                      " (minimum: some checks could not be read)"),
    'findings': ("Constats", "Findings"),
    'no_finding': ("Aucun constat&nbsp;: SPF et DMARC sont publi&eacute;s et restrictifs.",
                   "No finding: SPF and DMARC are published and restrictive."),
    'unavailable': ("<b>Messagerie non &eacute;valu&eacute;e</b>&nbsp;: le DNS n'a pas r&eacute;pondu de fa&ccedil;on exploitable pour ce domaine lors de l'analyse. Une absence de r&eacute;sultat n'est pas une preuve&nbsp;: aucun constat n'est donc tir&eacute;.",
                    "<b>Email not assessed</b>: DNS did not return a usable answer for this domain during the analysis. A lack of result is not proof, so no finding is drawn."),
    'note': ("Une requ&ecirc;te DNS en &eacute;chec n'est jamais lue comme une absence. DKIM&nbsp;: le s&eacute;lecteur d'un domaine n'est pas publi&eacute;&nbsp;; Exposia teste les s&eacute;lecteurs courants et, s'il n'en trouve aucun, laisse DKIM &laquo;&nbsp;non d&eacute;termin&eacute;&nbsp;&raquo; (vos emails peuvent &ecirc;tre sign&eacute;s avec un autre s&eacute;lecteur). Les identifiants renvoient au catalogue des mesures, class&eacute;es avec les autres dans le plan de mitigation.",
             "A failed DNS query is never read as an absence. DKIM: a domain's selector is not published; Exposia tests common selectors and, if it finds none, leaves DKIM &ldquo;undetermined&rdquo; (your emails may be signed with another selector). The identifiers refer to the measure catalogue, ranked with the others in the mitigation plan."),
    'check': {'mx': ("R&eacute;ception (MX)", "Receiving (MX)"), 'spf': ("SPF", "SPF"),
              'dmarc': ("DMARC", "DMARC"), 'dkim': ("DKIM", "DKIM")},
}

T_ADDR = {
    'title': ("Adresses particuli&egrave;res", "Special addresses"),
    'intro': ("Ces sous-domaines ne pointent pas vers un actif expos&eacute; de l'organisation&nbsp;: une adresse <b>priv&eacute;e</b> publi&eacute;e dans le DNS public est injoignable depuis Internet mais d&eacute;voile le plan d'adressage interne&nbsp;; une adresse publique d'un <b>tiers</b> (r&eacute;solveur DNS public&hellip;) d&eacute;crit ce tiers, pas vous. Aucune n'est interrog&eacute;e dans Shodan ni compt&eacute;e comme exposition.",
              "These subdomains do not point to an exposed asset of the organisation: a <b>private</b> address published in public DNS cannot be reached from the Internet but reveals the internal addressing plan; a public address belonging to a <b>third party</b> (public DNS resolver&hellip;) describes that third party, not you. None is looked up in Shodan or counted as an exposure."),
    'th': ("<th class=\"center\">S&eacute;v&eacute;rit&eacute;</th><th>Sous-domaine</th><th>Adresse</th><th>Constat</th>",
           "<th class=\"center\">Severity</th><th>Subdomain</th><th>Address</th><th>Finding</th>"),
    'low': ("Faible", "Low"),
    'private': ("Adresse interne publi&eacute;e dans le DNS public&nbsp;: &agrave; retirer de la zone publique (DNS interne ou vue s&eacute;par&eacute;e).",
                "Internal address published in public DNS: remove it from the public zone (internal DNS or split view)."),
    'third': ("Adresse d'un tiers ({operator}, {usage})&nbsp;: aucun service observ&eacute; n'est attribu&eacute; &agrave; l'organisation&nbsp;; v&eacute;rifier l'usage de cet enregistrement.",
              "Third-party address ({operator}, {usage}): no observed service is attributed to the organisation; check what this record is for."),
}

IMPACT_LABELS = {'CRITIQUE': ('Critique', 'Critical'), 'HAUTE': ('Haute', 'High'), 'MOYENNE': ('Moyenne', 'Medium')}


class AssetDiscoveryPDFGenerator:
    def _provider_note(self):
        """Demi-phrase sur les CVE des frontaux fournisseur (information, hors analyse)."""
        prov = exposia_addresses.load_provider_cves(self.data_dir)
        if not prov:
            return ''
        n = sum(p['cve_count'] for p in prov)
        names = ', '.join(esc(p['provider']) for p in prov)
        return ' ' + tr(T, 'prov_note').replace('{n}', str(n)).replace('{p}', names)

    def __init__(self, data_dir=None):
        self.data_dir = data_dir or "."
        self.config = {
            'classification_colors': {
                'INTERNAL': '#e74c3c',
                'EXTERNAL': '#2ecc71'
            },
            'impact_colors': {
                'CRITIQUE': '#e74c3c',
                'HAUTE': '#f39c12',
                'MOYENNE': '#f1c40f',
                'LOW': '#95a5a6'
            },
            'rank_emojis': ['🥇', '🥈', '🥉', '4', '5', '6', '7', '8', '9', '10']
        }

    def find_csv_file(self):
        """Trouve le fichier Exposia_*.csv le plus récent dans self.data_dir."""
        motif = os.path.join(self.data_dir, "Exposia_*.csv")
        csv_files = glob.glob(motif)

        if not csv_files:
            raise FileNotFoundError(
                f"Aucun fichier Exposia_*.csv trouvé dans {os.path.abspath(self.data_dir)}")

        latest_file = max(csv_files, key=os.path.getmtime)
        return latest_file

    def load_csv_data(self, filename):
        """Charge et parse les données CSV."""
        aliases = {
            'Domain': ['Domain', 'domain'],
            'Subdomain': ['Subdomain', 'subdomain'],
            'IP Address': ['IP Address', 'ip_address'],
            'Port': ['Port', 'port'],
            'Catégorie': ['Catégorie', 'category'],
            'Internal_External_Classification': ['Internal_External_Classification', 'classification'],
            'Impact business / opérationnel': ['Impact business / opérationnel', 'business_impact'],
        }
        try:
            best = None
            for delimiter in (';', ',', '\t'):
                with open(filename, 'r', encoding='utf-8-sig', newline='') as csvfile:
                    reader = csv.DictReader(csvfile, delimiter=delimiter)
                    fieldnames = reader.fieldnames or []
                    resolved, missing = {}, []
                    for canon, options in aliases.items():
                        found = next((o for o in options if o in fieldnames), None)
                        if found:
                            resolved[canon] = found
                        else:
                            missing.append(canon)
                    if not missing:
                        data = []
                        for row in reader:
                            for canon, actual in resolved.items():
                                if canon != actual:
                                    row[canon] = row.get(actual)
                            data.append(row)
                        return data
                    if best is None or len(missing) < best[0]:
                        best = (len(missing), delimiter, fieldnames, missing)

            raise ValueError(
                "Colonnes requises introuvables (ni noms d'affichage ni noms internes). "
                f"Meilleur essai (délimiteur '{best[1]}') — manquantes : "
                f"{', '.join(best[3])}. Colonnes détectées : {best[2]}"
            )
        except Exception as e:
            raise Exception(f"Erreur lors de la lecture du CSV: {str(e)}")

    def process_data(self, csv_data):
        """Traite les données CSV avec agrégation et priorisation"""

        valid_data = []
        for row in csv_data:
            if (row.get('IP Address') and
                row['IP Address'] not in ['No IP found', '#N/A', '', 'None'] and
                row.get('Port') and
                row['Port'] not in ['#N/A', '', 'None']):
                valid_data.append(row)


        stats = self.calculate_statistics(csv_data, valid_data)

        top_assets = self.prioritize_assets(valid_data)

        return {
            'stats': stats,
            'top_assets': top_assets,
            'valid_data': valid_data,
            'raw_data': csv_data
        }

    @staticmethod
    def _format_port(port):
        """Normalise un port pour l'affichage : '21.0' -> '21'."""
        s = str(port).strip()
        try:
            return str(int(float(s)))
        except (ValueError, TypeError):
            return s

    def calculate_statistics(self, csv_data, valid_data):
        """Calcule les statistiques pour l'Asset Discovery"""
        stats = {}

        _NA = ('', '#N/A', 'N/A', 'None', 'nan')
        _NA_IP = _NA + ('No IP found',)

        stats['domain'] = csv_data[0]['Domain'] if csv_data else "Unknown"
        root_domain = str(stats['domain']).strip()

        unique_subdomains = set()
        for row in csv_data:
            sub = str(row.get('Subdomain', '')).strip()
            if sub and sub not in _NA and sub != root_domain:
                unique_subdomains.add(sub)
        stats['total_subdomains'] = len(unique_subdomains)

        stats['ip_counts'] = exposia_addresses.ip_counts(csv_data, self._run_summary())
        stats['special_hosts'] = exposia_addresses.special_hosts(csv_data)
        internal_ips = set()
        all_ips = set()
        for row in csv_data:
            ip = str(row.get('IP Address', '')).strip()
            if not ip or ip in _NA_IP or exposia_addresses.kind(ip):
                continue
            if str(row.get('Hosting', row.get('hosting', ''))).strip().upper().startswith('CDN'):
                continue
            all_ips.add(ip)
            if str(row.get('Internal_External_Classification', '')).strip().upper() == 'INTERNAL':
                internal_ips.add(ip)
        external_ips = all_ips - internal_ips

        stats['total_ips'] = len(all_ips)
        stats['internal_ips'] = len(internal_ips)
        stats['external_ips'] = len(external_ips)

        seen_services = set()
        unique_services = []
        for row in valid_data:
            key = (str(row.get('IP Address', '')).strip(),
                   self._format_port(row.get('Port')))
            if key not in seen_services:
                seen_services.add(key)
                unique_services.append(row)

        stats['distinct_services'] = len(unique_services)

        sensitive_services = {
            (str(row.get('IP Address', '')).strip(), self._format_port(row.get('Port')))
            for row in valid_data
            if str(row.get('Internal_External_Classification', '')).strip().upper() == 'INTERNAL'
        }
        stats['sensitive_services'] = len(sensitive_services)

        categories = []
        uncategorized = 0
        for row in unique_services:
            cat = row.get('Catégorie')
            if cat and str(cat).strip() not in _NA:
                categories.append(cat)
            else:
                uncategorized += 1

        category_counter = Counter(categories)
        stats['service_categories'] = len(category_counter)

        total_services = len(unique_services)
        stats['category_distribution'] = [
            {
                'name': cat,
                'count': count,
                'percentage': (count / total_services * 100) if total_services > 0 else 0
            }
            for cat, count in category_counter.most_common()
        ]
        if uncategorized > 0:
            stats['category_distribution'].append({
                'name': 'Non catégorisé',
                'count': uncategorized,
                'percentage': (uncategorized / total_services * 100) if total_services > 0 else 0
            })

        stats['internal_percentage'] = (len(internal_ips) / len(all_ips) * 100) if all_ips else 0

        return stats

    def prioritize_assets(self, valid_data):
        """Priorise les assets : services présumés sensibles d'abord, puis par impact"""
        priority_map = {
            ('INTERNAL', 'CRITIQUE'): 1,
            ('INTERNAL', 'HAUTE'): 2,
            ('EXTERNAL', 'CRITIQUE'): 3,
            ('EXTERNAL', 'HAUTE'): 4,
            ('INTERNAL', 'MOYENNE'): 5,
            ('EXTERNAL', 'MOYENNE'): 6,
            ('INTERNAL', 'LOW'): 7,
            ('EXTERNAL', 'LOW'): 8,
        }

        for row in valid_data:
            classification = row.get('Internal_External_Classification', '').upper()
            impact = row.get('Impact business / opérationnel', 'LOW').upper()
            row['priority'] = priority_map.get((classification, impact), 99)

        sorted_assets = sorted(valid_data, key=lambda x: x['priority'])
        groups = {}
        for a in sorted_assets:
            key = (a.get('Subdomain'), self._format_port(a.get('Port')))
            ip = str(a.get('IP Address', '')).strip()
            if key not in groups:
                entry = dict(a)
                entry['ip_addresses'] = []
                groups[key] = entry
            if ip and ip not in groups[key]['ip_addresses']:
                groups[key]['ip_addresses'].append(ip)
        self.rows_total = len(groups)
        return list(groups.values())[:10]

    @staticmethod
    def _format_endpoint(ip, port):
        """Adresse:port lisible ; IPv6 entre crochets ([2620:127:f00f:e::]:443)."""
        host = f"[{ip}]" if ':' in ip else ip
        return f"{host}:{port}"

    def get_pdf_css(self):
        """CSS = système Exposia partagé + spécifique à l'asset discovery."""
        return report_theme.get_exposia_css() + """
        .cls-badge { display:inline-block; padding:1.1mm 3.4mm; border-radius:20px; font-size:8pt; font-weight:700; letter-spacing:.8pt; text-transform:uppercase; }
        .cls-internal { background:#4B47C9; color:#fff; }
        .cls-external { background:#EEF0FA; color:#6A7191; }
        .cls-third { background:#FFF1E6; color:#B9652B; }
        .mail-verdict p { font-size:10pt; line-height:1.6; margin:0 0 2mm; }
        .mail-verdict p:last-child { margin-bottom:0; }
        .xtable.assets { table-layout: fixed; }
        .xtable.assets th, .xtable.assets td { padding:2.8mm 3mm; font-size:9pt; word-break:break-word; }
        .xtable.assets th { font-size:8pt; }
        .table-note { font-size:8pt; color:#8A90AC; margin-top:2.5mm; line-height:1.5; }
        .ip-more { display:block; font-size:7.5pt; color:#8A90AC; margin-top:.6mm; }
        .xtable.mail { table-layout: fixed; margin-bottom: 2mm; }
        .xtable.mail th, .xtable.mail td { padding:2.6mm 3mm; font-size:8.6pt; word-break:break-word; vertical-align:top; }
        .xtable.mail th { font-size:8pt; }
        .mail-rec { font-family:'DejaVu Sans Mono', monospace; font-size:7.6pt !important; color:#4A5070; }
        .mail-na { color:#6A7191; }
"""

    @staticmethod
    def build_in_short(stats):
        """Encadré « En clair » : paragraphes de segments, et chiffres utilisés."""
        if i18n.is_en():
            return AssetDiscoveryPDFGenerator._build_in_short_en(stats)
        seg = report_theme.seg
        n_uncat = sum(c['count'] for c in stats['category_distribution'] if c['name'] == 'Non catégorisé')
        uncat = (f", dont {n_uncat} service{'s' if n_uncat > 1 else ''} "
                 f"non catégorisé{'s' if n_uncat > 1 else ''}") if n_uncat else ""
        para = [seg("Votre périmètre comprend "), seg(f"{stats['total_subdomains']} sous-domaines", True),
                seg(" et "), seg(f"{stats['distinct_services']} services distincts", True),
                seg(", répartis en "), seg(f"{stats['service_categories']} catégories", True),
                seg(f"{uncat}. ")]
        nb_sens = stats['sensitive_services']
        if nb_sens:
            pl = 's' if nb_sens > 1 else ''
            para += [seg("Parmi eux, "), seg(f"{nb_sens} service{pl} présumé{pl} sensible{pl}", True),
                     seg(f" (administration, transfert de fichiers, base de données…)\u00a0: "
                         f"généralement destiné{pl} à un usage interne, il{pl} "
                         f"mérite{'nt' if nb_sens > 1 else ''} une vérification de "
                         f"{'leur' if nb_sens > 1 else 'son'} accessibilité depuis Internet.")]
        else:
            para.append(seg("Aucun service habituellement réservé à un usage interne "
                            "(administration, transfert de fichiers, base de données) n'a été "
                            "repéré sur votre périmètre exposé."))
        facts = {'subdomains': stats['total_subdomains'], 'services': stats['distinct_services'],
                 'service_categories': stats['service_categories'], 'sensitive_services': nb_sens,
                 'uncategorized_services': n_uncat}
        return {'paragraphs': [para], 'facts': facts}

    @staticmethod
    def _build_in_short_en(stats):
        """« In brief » en anglais : mêmes chiffres, mêmes faits que la version française."""
        seg, pl = report_theme.seg, i18n.plural
        n_uncat = sum(c['count'] for c in stats['category_distribution'] if c['name'] == 'Non catégorisé')
        uncat = f", including {n_uncat} uncategorised {pl(n_uncat, 'service')}" if n_uncat else ""
        n_sub, n_srv, n_cat = stats['total_subdomains'], stats['distinct_services'], stats['service_categories']
        para = [seg("Your perimeter includes "), seg(f"{n_sub} {pl(n_sub, 'subdomain')}", True),
                seg(" and "), seg(f"{n_srv} distinct {pl(n_srv, 'service')}", True),
                seg(", spread across "), seg(f"{n_cat} {pl(n_cat, 'category', 'categories')}", True),
                seg(f"{uncat}. ")]
        nb_sens = stats['sensitive_services']
        if nb_sens:
            one = nb_sens == 1
            para += [seg("Among them, "), seg(f"{nb_sens} presumed sensitive {pl(nb_sens, 'service')}", True),
                     seg(" (administration, file transfer, database…): usually intended for internal use, "
                         + ("it deserves a check of its" if one else "they deserve a check of their")
                         + " accessibility from the Internet.")]
        else:
            para.append(seg("No service usually reserved for internal use (administration, file transfer, "
                            "database) was spotted on your exposed perimeter."))
        facts = {'subdomains': n_sub, 'services': n_srv, 'service_categories': n_cat,
                 'sensitive_services': nb_sens, 'uncategorized_services': n_uncat}
        return {'paragraphs': [para], 'facts': facts}

    def build_data(self, processed_data):
        """Bloc parts.assets du JSON canonique : « En clair » et données des visuels (codes)."""
        stats, top = processed_data['stats'], processed_data['top_assets']
        matrix = []
        for rank, asset in enumerate(top, 1):
            host = str(asset.get('Subdomain', '')).strip()
            port = self._format_port(asset.get('Port', ''))
            matrix.append({
                'rank': rank, 'exposure_id': f"{host}:{port}", 'host': host, 'port': int(port),
                'ips': list(asset.get('ip_addresses') or [asset.get('IP Address')]),
                'category': vocab.code('service_category', asset.get('Catégorie')),
                'nature': vocab.code('nature', asset.get('Internal_External_Classification')) or 'standard',
                'business_impact': vocab.code('severity', asset.get('Impact business / opérationnel')),
            })
        return {
            'in_short': self.build_in_short(stats),
            'visuals': {
                'key_figures': {'subdomains': stats['total_subdomains'], 'services': stats['distinct_services'],
                                'service_categories': stats['service_categories'],
                                'sensitive_services': stats['sensitive_services'], 'ips': stats['total_ips'],
                                'internal_ips': stats['internal_ips'], 'external_ips': stats['external_ips'],
                                'private_ips': stats['ip_counts']['private'],
                                'third_party_ips': stats['ip_counts']['third_party'],
                                'cdn_edge_ips': stats['ip_counts']['cdn_edge'],
                                'cdn_subdomains': stats['ip_counts']['cdn_subdomains']},
                'category_distribution': [
                    {'category': None if c['name'] == 'Non catégorisé' else vocab.code('service_category', c['name']),
                     'count': c['count'], 'percentage': round(c['percentage'], 1)}
                    for c in stats['category_distribution']],
                'discovery_matrix': matrix,
            },
        }

    def generate_html_content(self, processed_data):
        """Génère le contenu HTML (système de design Exposia)."""
        stats = processed_data['stats']
        top_assets = processed_data['top_assets']

        try:
            org = os.path.basename(os.path.dirname(os.path.abspath(self.data_dir)))
        except Exception:
            org = ""
        org_disp = esc(org.capitalize()) if org else "—"

        imp_map = {'CRITIQUE': 'sev-critical', 'HAUTE': 'sev-high', 'MOYENNE': 'sev-medium'}
        n_third = 0
        assets_rows = ""
        for index, asset in enumerate(top_assets):
            subdomain = esc(str(asset.get('Subdomain', 'N/A')))
            port = self._format_port(asset.get('Port', 'N/A'))
            ips = asset.get('ip_addresses') or [asset.get('IP Address', 'N/A')]
            endpoint = esc(self._format_endpoint(ips[0], port))
            if len(ips) > 1:
                others = len(ips) - 1
                endpoint += (f'<span class="ip-more">+{others} autre{"s" if others > 1 else ""} '
                             f'adresse{"s" if others > 1 else ""}</span>') if not i18n.is_en() else \
                            f'<span class="ip-more">+{others} other {i18n.plural(others, "address", "addresses")}</span>'
            category = asset.get('Catégorie', 'Non catégorisé')
            if category in ['#N/A', '', 'None', None]:
                category = 'Non catégorisé'
            if i18n.is_en():
                category = vocab.label('service_category', vocab.code('service_category', category), 'en',
                                       fallback='Uncategorised') if category != 'Non catégorisé' else 'Uncategorised'
            classification = asset.get('Internal_External_Classification', '').upper()
            impact = asset.get('Impact business / opérationnel', 'LOW').upper()
            cls_class = 'cls-internal' if classification == 'INTERNAL' else 'cls-external'
            cls_text = tr(T, 'sensitive') if classification == 'INTERNAL' else (tr(T, 'standard') if classification == 'EXTERNAL' else '&mdash;')
            hosting = str(asset.get('Hosting', asset.get('hosting', '')) or '').strip()
            if hosting.upper().startswith('CDN') and classification != 'INTERNAL':
                cls_class, cls_text = 'cls-third', tr(T, 'third_party')
                n_third += 1
            imp_class = imp_map.get(impact, 'sev-low')
            imp_text = i18n.pick(*IMPACT_LABELS.get(impact, ('Faible', 'Low')))
            rank_cls = ' r1' if index == 0 else ''
            assets_rows += f"""
      <tr><td><span class="rank{rank_cls}">{index + 1}</span></td><td><strong>{subdomain}</strong></td><td>{endpoint}</td><td>{esc(str(category))}</td><td class="center"><span class="cls-badge {cls_class}">{cls_text}</span></td><td class="center"><span class="sev-badge {imp_class}">{imp_text}</span></td></tr>"""

        in_short = self.build_data(processed_data)['in_short']

        html = f"""<!DOCTYPE html>
<html lang="{i18n.lang()}">
<head><meta charset="UTF-8"><title>{tr(T, 'title_tag')}</title></head>
<body>
  {report_theme.doc_header(org_disp)}

  <div class="kicker">{tr(T, 'kicker')}</div>
  <div class="part-title">{tr(T, 'title')}</div>
  <div class="rule"></div>

  <div class="callout">
    <div class="ttl">{tr(report_theme.T, 'in_short')}</div>
    {report_theme.render_in_short(in_short['paragraphs'])}
  </div>

  <div class="xsection"><span class="t">{tr(report_theme.T, 'methodology')}</span></div>
  <p class="prose">{tr(T, 'method')}</p>

  <div class="xsection" style="page-break-before: always;"><span class="t">{tr(T, 'matrix')}</span></div>
  <table class="xtable assets">
    <colgroup><col style="width:7%"><col style="width:28%"><col style="width:20%"><col style="width:14%"><col style="width:16%"><col style="width:15%"></colgroup>
    <thead><tr>{tr(T, 'th')}</tr></thead>
    <tbody>{assets_rows}
    </tbody>
  </table>
  <p class="table-note">{report_theme.rows_note(len(top_assets), getattr(self, 'rows_total', len(top_assets)))} {tr(T, 'note')}{(' ' + tr(T, 'third_note')) if n_third else ''}{self._provider_note()}</p>

{self.special_addresses_html(stats)}
{self.email_section_html()}
</body>
</html>"""
        return html

    def _run_summary(self):
        try:
            with open(os.path.join(self.data_dir, 'run_summary.json'), encoding='utf-8') as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def special_addresses_html(self, stats):
        """Bloc « Adresses particulières » : IP privées publiées dans le DNS, IP de tiers. Vide sinon."""
        hosts = stats.get('special_hosts') or []
        if not hosts:
            return ''
        rows = ''
        for h in hosts:
            if h['kind'] == exposia_addresses.PRIVATE:
                badge = f'<span class="sev-badge sev-low">{tr(T_ADDR, "low")}</span>'
                what = tr(T_ADDR, 'private')
            else:
                badge = '&mdash;'
                usage = h['usage_en'] if i18n.is_en() else h['usage']
                what = tr(T_ADDR, 'third', operator=esc(h['operator'] or '?'), usage=esc(usage or ''))
            rows += (f'\n      <tr><td class="center">{badge}</td><td><strong>{esc(h["host"])}</strong></td>'
                     f'<td class="mail-rec">{esc(h["ip"])}</td><td>{what}</td></tr>')
        return f"""
  <div class="xsection"><span class="t">{tr(T_ADDR, 'title')}</span></div>
  <p class="prose">{tr(T_ADDR, 'intro')}</p>
  <table class="xtable mail">
    <colgroup><col style="width:11%"><col style="width:30%"><col style="width:15%"><col style="width:44%"></colgroup>
    <thead><tr>{tr(T_ADDR, 'th')}</tr></thead>
    <tbody>{rows}
    </tbody>
  </table>"""

    def email_section_html(self):
        """Section « Messagerie » (fin de partie 2), en verdict : oui / en partie / non,"""
        result = exposia_email.load_result(self.data_dir)
        if not result:
            return ''
        sev_cls = {'Critical': 'sev-critical', 'High': 'sev-high', 'Medium': 'sev-medium', 'Low': 'sev-low'}
        head = (f'\n  <div class="mail-block" style="page-break-inside: avoid; break-inside: avoid;">'
                f'\n  <div class="xsection"><span class="t">{tr(T_MAIL, "title")}</span></div>'
                f'\n  <p class="prose">{tr(T_MAIL, "intro")}</p>')
        if result.get('status') not in ('ok', 'partial'):
            return head + f'\n  <p class="prose mail-na">{tr(T_MAIL, "unavailable")}</p>\n  </div>'
        level = result.get('level') or 'Low'
        findings = result.get('findings') or []
        worst = findings[0] if findings else None
        verdict = tr(T_MAIL, {'Critical': 'v_yes', 'High': 'v_yes', 'Medium': 'v_partly'}.get(level, 'v_no'))
        reason = esc(exposia_email.finding_text(worst['code'])) if worst else tr(T_MAIL, 'no_finding')
        badge = f'<span class="sev-badge {sev_cls.get(level, "sev-low")}">{esc(exposia_email.level_text(level))}</span>'
        action = (f'<p><b>{tr(T_MAIL, "action")}</b> {esc(exposia_email.recommendation_text(worst["code"]))}</p>'
                  if worst and level != 'Low' else '')
        senders = (f'<p>{tr(T_MAIL, "senders")}</p>'
                   if any(f.get('code') == 'SENDER_NOT_IN_SPF' for f in findings) else '')
        partial = tr(T_MAIL, 'level_partial') if result.get('status') == 'partial' else ''
        return head + f"""
  <div class="callout mail-verdict">
    <p>{badge}{partial} &nbsp;<b>{verdict}</b> {reason}</p>{action}{senders}
  </div>
  <p class="table-note">{tr(T_MAIL, 'detail_note')}</p>
  </div>"""

    def generate_pdf_report(self, processed_data):
        """Génère le rapport PDF avec WeasyPrint"""

        from weasyprint import HTML, CSS
        from weasyprint.text.fonts import FontConfiguration
        try:
            html_content = self.generate_html_content(processed_data)

            font_config = FontConfiguration()

            css_content = self.get_pdf_css()

            html_doc = HTML(string=html_content)
            css_doc = CSS(string=css_content, font_config=font_config)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            pdf_filename = f"asset_discovery_report_{timestamp}.pdf"

            html_doc.write_pdf(pdf_filename, stylesheets=[css_doc], font_config=font_config)

            ModernUI.status(f"PDF généré avec succès: {pdf_filename}", "success")
            return pdf_filename

        except Exception as e:
            ModernUI.status(f"Erreur lors de la génération PDF: {str(e)}", "error")
            raise

    def generate_report(self):
        """Fonction principale qui orchestre la génération du rapport PDF"""
        try:

            try:
                from weasyprint import HTML
            except ImportError:
                ModernUI.status("WeasyPrint non installé. Installation requise:", "error")
                print("   pip install weasyprint")
                raise ImportError("WeasyPrint requis pour la génération PDF")

            csv_file = self.find_csv_file()

            csv_data = self.load_csv_data(csv_file)

            processed_data = self.process_data(csv_data)

            pdf_filename = self.generate_pdf_report(processed_data)


            return pdf_filename

        except Exception as e:
            ModernUI.status(f"Erreur: {str(e)}", "error")
            raise

def main():
    """Point d'entrée du script"""
    import argparse
    parser = argparse.ArgumentParser(description="Génère le rapport PDF Asset Discovery.")
    parser.add_argument("-r", "--result-dir", default=None,
                        help="Dossier de campagne (ex. Result/exemple). "
                             "Par défaut : campagne la plus récente sous Result/.")
    parser.add_argument("-d", "--data-dir", default=None,
                        help="Répertoire contenant Exposia_*.csv (défaut : dossier courant)")
    args = parser.parse_args()

    data_dir = args.data_dir or exposia_paths.resolve_data_dir(args.result_dir, None)
    os.chdir(data_dir)
    generator = AssetDiscoveryPDFGenerator(data_dir='.')
    generator.generate_report()

if __name__ == "__main__":
    main()

def build_assets_data(data_dir='.'):
    """parts.assets du JSON canonique, calculé depuis le dossier data/ d'une campagne."""
    generator = AssetDiscoveryPDFGenerator(data_dir=data_dir)
    return generator.build_data(generator.process_data(generator.load_csv_data(generator.find_csv_file())))

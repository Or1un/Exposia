#!/usr/bin/env bash

set -uo pipefail

if [[ -t 1 ]]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
    C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_BLUE=$'\033[34m'
else
    C_RESET=''; C_BOLD=''; C_DIM=''; C_RED=''; C_GREEN=''; C_YELLOW=''; C_BLUE=''
fi
log_info() { echo -e "${C_BLUE}•${C_RESET} $*"; }
log_ok()   { echo -e "${C_GREEN}✓${C_RESET} $*"; }
log_warn() { echo -e "${C_YELLOW}⚠${C_RESET} $*"; }
log_err()  { echo -e "${C_RED}✗${C_RESET} $*" >&2; }
log_step() { echo -e "\n${C_BOLD}${C_BLUE}»${C_RESET} ${C_BOLD}$*${C_RESET}"; }
emit_event() {
    [[ -n "${EXPOSIA_EVENTS:-}" ]] || return 0
    "$PYTHON_BIN" "$MODULES_DIR/exposia_events.py" "$@" 2>/dev/null || true
}

DOMAIN=""
SECTEUR=""
TAILLE=""
ZONE=""
RESOLVE_IPS=false
SKIP_THREAT=false
SKIP_DISCOVERY=false
SKIP_EMAIL=false
QUANTIFY=true
SKIP_CTI=false
CTI_SYNC=false
ORG_NAMES=()
SKIP_MITIGATION=false
SKIP_REPORT=false
SKIP_PRESENTATION=false
CLEAN=false
CONTINUE_ON_ERROR=false
EVENTS=false
LANG_OUT="${EXPOSIA_LANG:-fr}"
CAMPAIGN=""
EXPOSIA_EVENTS=""
PYTHON_BIN="${PYTHON_BIN:-python3}"

profile_help() {
    local d3
    d3="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/Modules/D_Data/D3_threat_modeling.py"
    "$PYTHON_BIN" -c '
import importlib.util, sys, textwrap
spec = importlib.util.spec_from_file_location("d3", sys.argv[1])
d3 = importlib.util.module_from_spec(spec); spec.loader.exec_module(d3)
opts = d3.profile_options()
rows = [("--secteur <secteur>", "Secteur d\x27activité", "secteur"),
        ("--taille <taille>", "Taille", "taille"),
        ("--zone <zone>", "Zone géographique", "zone")]
pad = " " * 27
for flag, label, key in rows:
    values = ", ".join(o.replace(" ", "_") for o in opts[key])
    lines = textwrap.wrap(label + " : " + values, 52, break_on_hyphens=False)
    print(f"      {flag:<21}{lines[0]}")
    for line in lines[1:]:
        print(pad + line)
' "$d3" 2>/dev/null && return
    cat <<EOF
      --secteur <secteur>  Secteur d'activité
      --taille <taille>    Taille
      --zone <zone>        Zone géographique
                           Valeurs : lignes de M1, colonnes de M6 et M7
                           (Parameters/Threat_matrices/)
EOF
}

usage() {
    cat <<EOF
${C_BOLD}run_pipeline.sh${C_RESET} — orchestrateur Exposia

Usage : ./run_pipeline.sh -d <domaine> [options]

Options principales :
  -d, --domain <domaine>   Domaine à analyser (obligatoire, sauf --skip-discovery)
      --resolve-ips        Résout les IPs et ignore le scan de vulnérabilités
      --lang <fr|en>       Langue des livrables : rapport PDF, CSV, JSON, digest (défaut : fr)

Profil de l'organisation (D3) — sans ces options, D3 les demande au clavier.
Casse et accents indifférents ; « _ » à la place des espaces (Europe_Ouest) ;
libellés anglais acceptés aussi (Healthcare, SME, Western_Europe) :
$(profile_help)

Contrôle du pipeline :
      --skip-threat        Ignore D3 (modélisation des menaces)
      --skip-discovery     Ignore D1.1 et D1.2 (collecte : découverte d'actifs, messagerie)
      --skip-email         Ignore D1.2 (authentification de la messagerie)
      --skip-cti           Ignore la brique CTI ransomware (C0, D1.3 ; D3 garde les matrices d'expert)
      --cti-sync           Met à jour la base CTI sans poser de question (C0)
      --name <nom>         Raison sociale, pour chercher les revendications sans domaine (répétable)
      --skip-mitigation    Ignore D2 (enrichissement mitigations)
      --skip-quantify      Ignore la quantification financière indicative (Q1, partie 5 du
                           rapport ; ordres de grandeur simulés, calculés par défaut)
      --skip-report        Ignore R1..R9 (génération du rapport PDF)
      --skip-presentation  Ignore R10 (vue présentation CSV et synthèse console)
      --clean              Supprime les PDF intermédiaires après assemblage
      --continue-on-error  Poursuit même si une étape échoue
      --events             Écrit les événements de progression (JSON Lines) dans
                           Result/<campagne>/data/events.jsonl, pour une interface qui pilote
                           Exposia (format : Modules/exposia_events.py)
  -h, --help               Affiche cette aide

Clés API (Shodan, NVD, Ransomware.live) : variables SHODAN_API_KEY / NVD_API_KEY /
RANSOMWARE_LIVE_API_KEY, sinon config.yaml à la racine du projet.

Variable d'environnement :
  PYTHON_BIN    Interpréteur Python (défaut : python3)

Exemples :
  ./run_pipeline.sh -d exemple.com
  ./run_pipeline.sh -d exemple.com --secteur Finance --taille PME --zone Europe_Ouest  # sans saisie
  ./run_pipeline.sh -d exemple.com --lang en                           # livrables en anglais
  ./run_pipeline.sh -d exemple.com --skip-threat
  ./run_pipeline.sh -d exemple.com --skip-discovery --skip-mitigation  # rapport seul
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -d|--domain)         DOMAIN="${2:-}"; shift 2 ;;
        --secteur)           SECTEUR="${2:-}"; shift 2 ;;
        --taille)            TAILLE="${2:-}"; shift 2 ;;
        --zone)              ZONE="${2:-}"; shift 2 ;;
        -k|--shodan-key)
            log_err "Option $1 supprimée : renseignez la clé dans config.yaml (api_keys.shodan)."
            exit 2 ;;
        --resolve-ips)       RESOLVE_IPS=true; shift ;;
        --skip-threat)       SKIP_THREAT=true; shift ;;
        --skip-discovery)    SKIP_DISCOVERY=true; shift ;;
        --skip-email)        SKIP_EMAIL=true; shift ;;
        --skip-quantify)     QUANTIFY=false; shift ;;
        --skip-cti)          SKIP_CTI=true; shift ;;
        --cti-sync)          CTI_SYNC=true; shift ;;
        --name)              ORG_NAMES+=("${2:-}"); shift 2 ;;
        --skip-mitigation)   SKIP_MITIGATION=true; shift ;;
        --skip-report)       SKIP_REPORT=true; shift ;;
        --skip-presentation) SKIP_PRESENTATION=true; shift ;;
        --clean)             CLEAN=true; shift ;;
        --continue-on-error) CONTINUE_ON_ERROR=true; shift ;;
        --events)            EVENTS=true; shift ;;
        --lang)              LANG_OUT="${2:-}"; shift 2 ;;
        -h|--help)           usage; exit 0 ;;
        *) log_err "Option inconnue : $1"; echo; usage; exit 2 ;;
    esac
done

LANG_OUT="$(tr '[:upper:]' '[:lower:]' <<<"$LANG_OUT")"
case "$LANG_OUT" in
    fr|en) ;;
    *) log_err "--lang : « $LANG_OUT » inconnue (valeurs : fr, en)."; exit 2 ;;
esac
EXPOSIA_LANG="$LANG_OUT"
export EXPOSIA_LANG

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULES_DIR="$SCRIPT_DIR/Modules"
D_DIR="$MODULES_DIR/D_Data"
R_DIR="$MODULES_DIR/R_Report"
Q_DIR="$MODULES_DIR/Q_Quant"
PARAMS_DIR="$SCRIPT_DIR/Parameters"

log_step "Vérifications préalables"

command -v "$PYTHON_BIN" >/dev/null 2>&1 || { log_err "Python introuvable : '$PYTHON_BIN'"; exit 1; }
log_ok "Python : $("$PYTHON_BIN" --version 2>&1)"
log_ok "Langue des livrables : $EXPOSIA_LANG"

for d in "$MODULES_DIR" "$D_DIR" "$R_DIR"; do
    [[ -d "$d" ]] || { log_err "Dossier manquant : $d"; exit 1; }
done
log_ok "Arborescence Modules/ conforme"

if [[ ! -d "$PARAMS_DIR" ]]; then
    log_warn "Dossier Parameters/ introuvable : $PARAMS_DIR"
    log_info "D1.1, D1.2 et D2 échoueront sans leurs fichiers de référence."
else
    log_ok "Parameters/ trouvé"
fi

if [[ "$SKIP_DISCOVERY" == false && -z "$DOMAIN" ]]; then
    read -r -p "$(echo -e "${C_YELLOW}Domaine à analyser : ${C_RESET}")" DOMAIN
    [[ -n "$DOMAIN" ]] || { log_err "Aucun domaine fourni (utilisez -d, ou --skip-discovery)."; exit 1; }
fi

if [[ -n "$DOMAIN" ]]; then
    CAMPAIGN="$("$PYTHON_BIN" -c 'import sys; sys.path.insert(0, sys.argv[1]); import exposia_paths; print(exposia_paths.main_domain(sys.argv[2]))' "$MODULES_DIR" "$DOMAIN")" \
        || { log_err "Nom de campagne impossible à déterminer pour « $DOMAIN »."; exit 1; }
    RESULT_DIR="$SCRIPT_DIR/Result/$CAMPAIGN"
    log_ok "Campagne : $CAMPAIGN  ($RESULT_DIR)"
else
    RESULT_DIR=""
    log_info "Aucun domaine : les étapes R utiliseront la campagne la plus récente."
fi

d3_profile_args=()
[[ -n "$SECTEUR" ]] && d3_profile_args+=(--secteur "$SECTEUR")
[[ -n "$TAILLE" ]] && d3_profile_args+=(--taille "$TAILLE")
[[ -n "$ZONE" ]] && d3_profile_args+=(--zone "$ZONE")
PROFILE_COMPLETE=false
[[ -n "$SECTEUR" && -n "$TAILLE" && -n "$ZONE" ]] && PROFILE_COMPLETE=true
if [[ "$SKIP_THREAT" == false && ${#d3_profile_args[@]} -gt 0 ]]; then
    "$PYTHON_BIN" -c 'import importlib.util, sys
spec = importlib.util.spec_from_file_location("d3", sys.argv[1])
d3 = importlib.util.module_from_spec(spec); spec.loader.exec_module(d3)
sys.exit(d3.validate_cli(sys.argv[2:]))' "$D_DIR/D3_threat_modeling.py" "${d3_profile_args[@]}" \
        || { log_err "Profil invalide (voir ci-dessus)."; exit 2; }
    log_ok "Profil D3 valide"
fi

if [[ "$SKIP_DISCOVERY" == false ]]; then
    cfg_out="$("$PYTHON_BIN" "$MODULES_DIR/exposia_config.py" 2>&1)"
    cfg_rc=$?
    case "$cfg_rc" in
        0)
            log_ok "Configuration des clés API chargée"
            if [[ "$RESOLVE_IPS" == false ]] && ! grep -q "^shodan=ok" <<<"$cfg_out"; then
                log_warn "Clé Shodan absente (SHODAN_API_KEY ou config.yaml, api_keys.shodan) : scan de vulnérabilités ignoré."
            fi
            if [[ "$RESOLVE_IPS" == false ]] && ! grep -q "^nvd=ok" <<<"$cfg_out"; then
                log_warn "Clé NVD absente (NVD_API_KEY ou config.yaml, api_keys.nvd) : ~6 s par CVE."
            fi
            perm="$(grep "^PERM " <<<"$cfg_out" | cut -d' ' -f2-)"
            [[ -n "$perm" ]] && log_warn "$perm"
            ;;
        2)
            log_warn "config.yaml introuvable ($SCRIPT_DIR/config.yaml ; modèle : config.example.yaml) : scan Shodan ignoré, NVD sans clé."
            ;;
        *)
            log_err "config.yaml illisible : ${cfg_out#ERREUR }"
            exit 1
            ;;
    esac
fi

PIPELINE_RC=0
PIPELINE_START=$(date +%s)
D3_SECONDS=0

EVENTS_DIR="$RESULT_DIR"
if [[ "$EVENTS" == true && -z "$EVENTS_DIR" ]]; then
    EVENTS_DIR="$("$PYTHON_BIN" -c 'import sys; sys.path.insert(0, sys.argv[1]); import exposia_paths; print(exposia_paths.latest_domain_dir() or "")' "$MODULES_DIR" 2>/dev/null)"
    [[ -z "$CAMPAIGN" && -n "$EVENTS_DIR" ]] && CAMPAIGN="$(basename "$EVENTS_DIR")"
fi
EXPOSIA_RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-${CAMPAIGN:-campagne}"
export EXPOSIA_RUN_ID
if [[ "$EVENTS" == true ]]; then
    if [[ -z "$EVENTS_DIR" ]]; then
        log_warn "--events : aucune campagne trouvée, événements non écrits."
    elif mkdir -p "$EVENTS_DIR/data" && : > "$EVENTS_DIR/data/events.jsonl"; then
        EXPOSIA_EVENTS="$EVENTS_DIR/data/events.jsonl"
        export EXPOSIA_EVENTS
        log_info "Événements : $EXPOSIA_EVENTS"
    else
        log_warn "--events : $EVENTS_DIR/data/events.jsonl impossible à créer, événements non écrits."
    fi
fi
emit_event run_started "domain=${DOMAIN}" "campaign=${CAMPAIGN}" "lang=${EXPOSIA_LANG}"
on_exit() {
    local rc=$? outputs="" f
    if [[ -n "$EXPOSIA_EVENTS" ]]; then
        if [[ -n "$EVENTS_DIR" ]]; then
            for f in "$EVENTS_DIR"/Rapport_Final_*.pdf "$EVENTS_DIR"/Final_Report_*.pdf "$EVENTS_DIR"/Exposia_*_results.json \
                     "$EVENTS_DIR"/Exposia_*_digest.md "$EVENTS_DIR"/Exposia_*_presentation.csv; do
                [[ -e "$f" && "$(stat -c %Y "$f")" -ge "$PIPELINE_START" ]] || continue
                case "$f" in
                    *.pdf) outputs+="report:$(basename "$f")," ;;
                    *_results.json) outputs+="results:$(basename "$f")," ;;
                    *_digest.md) outputs+="digest:$(basename "$f")," ;;
                    *_presentation.csv) outputs+="presentation:$(basename "$f")," ;;
                esac
            done
        fi
        emit_event run_finished "status=$([[ $rc -eq 0 ]] && echo ok || echo failed)" "rc=$rc" \
            "duration_s=$(( $(date +%s) - PIPELINE_START ))" "campaign_dir=${EVENTS_DIR}" "outputs=${outputs%,}"
    fi
}
trap on_exit EXIT
run_step() {
    local label="$1"; shift
    local step="" arg t0
    for arg in "$@"; do
        [[ "$arg" =~ /([CDQR][0-9]+(\.[0-9]+)?)_[^/]*\.py$ ]] && { step="${BASH_REMATCH[1]}"; break; }
    done
    export EXPOSIA_STEP="$step"
    emit_event step_started "step=$step"
    t0=$(date +%s)
    if "$@"; then
        emit_event step_finished "step=$step" status=ok rc=0 "duration_s=$(( $(date +%s) - t0 ))"
        log_ok "$label terminé"
    else
        local rc=$?
        emit_event step_finished "step=$step" status=failed "rc=$rc" "duration_s=$(( $(date +%s) - t0 ))"
        log_err "$label a échoué (code $rc)"
        PIPELINE_RC=$rc
        if [[ "$CONTINUE_ON_ERROR" == false ]]; then
            log_info "Arrêt du pipeline (--continue-on-error pour poursuivre)."
            exit "$rc"
        fi
        return "$rc"
    fi
}

res_args=()
[[ -n "$RESULT_DIR" ]] && res_args=(--result-dir "$RESULT_DIR")

CTI_SCRIPT="$MODULES_DIR/C_CTI/C0_cti_sync.py"
if [[ "$SKIP_DISCOVERY" == false && "$SKIP_CTI" == false && -f "$CTI_SCRIPT" ]]; then
    cti_out="$("$PYTHON_BIN" "$CTI_SCRIPT" --check 2>/dev/null)"
    cti_rc=$?
    cti_months="$("$PYTHON_BIN" -c 'import sys; sys.path.insert(0, sys.argv[1]); import exposia_scoring as s; print(s.CTI_MIRROR_YEARS * 12 + 1)' "$MODULES_DIR" 2>/dev/null || echo 37)"
    cti_do=false
    case "$cti_rc" in
        0)  log_ok "Base CTI ransomware à jour (${cti_out##*last_sync=})"
            [[ "$CTI_SYNC" == true ]] && cti_do=true ;;
        10|11)
            if [[ "$CTI_SYNC" == true ]]; then
                cti_do=true
            elif [[ -t 0 ]]; then
                if [[ "$cti_rc" == 10 ]]; then
                    read -r -p "Base CTI ransomware absente. L'initialiser maintenant (~${cti_months} appels à Ransomware.live) ? [o/N] " cti_answer
                else
                    cti_age="${cti_out#*age_days=}"; cti_age="${cti_age%% *}"
                    read -r -p "Base CTI ransomware ancienne (${cti_age:-?} jours). La mettre à jour (quelques appels) ? [o/N] " cti_answer
                fi
                [[ "$cti_answer" =~ ^[oOyY] ]] && cti_do=true
            else
                log_info "Base CTI ransomware absente ou ancienne : --cti-sync pour la mettre à jour."
            fi ;;
        12) log_info "Brique CTI inactive : clé Ransomware.live absente (RANSOMWARE_LIVE_API_KEY ou api_keys.ransomware_live)." ;;
        *)  log_warn "État de la base CTI illisible (code $cti_rc) : brique CTI ignorée pour ce run." ;;
    esac
    if [[ "$cti_do" == true ]]; then
        log_step "C0 — cti_sync (Ransomware.live)"
        run_step "Synchronisation CTI" "$PYTHON_BIN" "$CTI_SCRIPT"
    fi
fi

if [[ "$SKIP_DISCOVERY" == true ]]; then
    log_step "D1.1 — asset_discovery_assessment ${C_DIM}(ignoré)${C_RESET}"
    emit_event step_skipped step=D1.1 reason=option
else
    log_step "D1.1 — asset_discovery_assessment"
    d1_args=("$DOMAIN")
    [[ "$RESOLVE_IPS" == true ]] && d1_args+=(--resolve-ips)
    run_step "Asset discovery" "$PYTHON_BIN" "$D_DIR/D1.1_asset_discovery_assessment.py" "${d1_args[@]}"
fi

if [[ "$SKIP_DISCOVERY" == true || "$SKIP_EMAIL" == true ]]; then
    log_step "D1.2 — email_auth ${C_DIM}(ignoré)${C_RESET}"
    emit_event step_skipped step=D1.2 reason=option
else
    log_step "D1.2 — email_auth ${C_DIM}(SPF, DMARC, DKIM)${C_RESET}"
    run_step "Messagerie" "$PYTHON_BIN" "$D_DIR/D1.2_email_auth.py" "$DOMAIN"
fi

if [[ "$SKIP_DISCOVERY" == true || "$SKIP_CTI" == true ]]; then
    log_step "D1.3 — ransomware_claims ${C_DIM}(ignoré)${C_RESET}"
    emit_event step_skipped step=D1.3 reason=option
else
    log_step "D1.3 — ransomware_claims ${C_DIM}(base CTI locale)${C_RESET}"
    d13_args=("$DOMAIN")
    for org_name in ${ORG_NAMES[@]+"${ORG_NAMES[@]}"}; do d13_args+=(--name "$org_name"); done
    run_step "Revendications ransomware" "$PYTHON_BIN" "$D_DIR/D1.3_ransomware_claims.py" "${d13_args[@]}"
fi

if [[ "$SKIP_MITIGATION" == true ]]; then
    log_step "D2 — mitigation_plan ${C_DIM}(ignoré)${C_RESET}"
    emit_event step_skipped step=D2 reason=option
else
    log_step "D2 — mitigation_plan"
    run_step "Mitigation plan" "$PYTHON_BIN" "$D_DIR/D2_mitigation_plan.py" ${res_args[@]+"${res_args[@]}"}
fi

if [[ "$SKIP_THREAT" == true ]]; then
    log_step "D3 — threat_modeling ${C_DIM}(ignoré)${C_RESET}"
    emit_event step_skipped step=D3 reason=option
else
    if [[ "$PROFILE_COMPLETE" == true ]]; then
        log_step "D3 — threat_modeling ${C_DIM}(profil : $SECTEUR, $TAILLE, $ZONE)${C_RESET}"
    else
        log_step "D3 — threat_modeling ${C_DIM}(interactif)${C_RESET}"
    fi
    d3_args=(${res_args[@]+"${res_args[@]}"} ${d3_profile_args[@]+"${d3_profile_args[@]}"})
    [[ -n "$DOMAIN" && -z "$RESULT_DIR" ]] && d3_args+=(--domain "$DOMAIN")
    _d3_t0=$(date +%s)
    run_step "Threat modeling" "$PYTHON_BIN" "$D_DIR/D3_threat_modeling.py" ${d3_args[@]+"${d3_args[@]}"}
    [[ "$PROFILE_COMPLETE" == false ]] && D3_SECONDS=$(( $(date +%s) - _d3_t0 ))
fi

Q_DATA="$("$PYTHON_BIN" -c 'import sys; sys.path.insert(0, sys.argv[1]); import exposia_paths
print(exposia_paths.resolve_data_dir(sys.argv[2] or None, None))' "$MODULES_DIR" "${RESULT_DIR:-}" 2>/dev/null)"
if [[ "$QUANTIFY" == true ]]; then
    log_step "Q1 — quantification ${C_DIM}(indicative, simulée)${C_RESET}"
    export EXPOSIA_STEP=Q1
    emit_event step_started step=Q1
    _q_t0=$(date +%s)
    if "$PYTHON_BIN" "$Q_DIR/Q1_quantification.py" ${res_args[@]+"${res_args[@]}"}; then
        emit_event step_finished step=Q1 status=ok rc=0 "duration_s=$(( $(date +%s) - _q_t0 ))"
        log_ok "Quantification terminée"
    else
        _q_rc=$?
        emit_event step_finished step=Q1 status=failed "rc=$_q_rc" "duration_s=$(( $(date +%s) - _q_t0 ))"
        log_warn "Quantification non calculée (code $_q_rc) : le rapport sera produit sans partie 5."
        [[ -n "$Q_DATA" ]] && rm -f "$Q_DATA/quantification.json" "$Q_DATA"/quantification_report_*.pdf
    fi
else
    emit_event step_skipped step=Q1 reason=option
    if [[ -n "$Q_DATA" ]] && compgen -G "$Q_DATA/quantification*" >/dev/null; then
        rm -f "$Q_DATA/quantification.json" "$Q_DATA"/quantification_report_*.pdf
        log_info "Quantification d'un run précédent retirée (--skip-quantify ; relancer sans cette option pour la recalculer)."
    fi
fi

if [[ "$SKIP_REPORT" == true ]]; then
    log_step "R1..R9 — génération du rapport ${C_DIM}(ignorée)${C_RESET}"
    for s in R5 R7 R1 R2 R3 R4 R14 R6 R8 R9; do emit_event step_skipped "step=$s" reason=option; done
else
    log_step "R5 — cover_page ${C_DIM}(page de garde)${C_RESET}"
    r5_args=(${res_args[@]+"${res_args[@]}"})
    [[ -n "$DOMAIN" ]] && r5_args+=(--domain "$DOMAIN")
    run_step "Page de garde" "$PYTHON_BIN" "$R_DIR/R5_cover_page.py" ${r5_args[@]+"${r5_args[@]}"}

    log_step "R7 — disclaimer ${C_DIM}(avant-propos)${C_RESET}"
    run_step "Avant-propos" "$PYTHON_BIN" "$R_DIR/R7_disclaimer.py" ${res_args[@]+"${res_args[@]}"}

    for step in "R1_threat_modeling:Rapport menaces" \
                "R2_Asset_discovery:Rapport asset discovery" \
                "R3_Risk_assessment:Rapport risques" \
                "R4_mitigation:Rapport mitigation" \
                "R14_quantification:Quantification indicative" \
                "R6_synthesis_global:Synthèse globale" \
                "R8_back_cover:Quatrième de couverture"; do
        script="${step%%:*}"; label="${step##*:}"
        log_step "${script%%_*} — ${script#*_}"
        run_step "$label" "$PYTHON_BIN" "$R_DIR/$script.py" ${res_args[@]+"${res_args[@]}"}
    done

    log_step "R9 — Global_report ${C_DIM}(assemblage)${C_RESET}"
    r9_args=(${res_args[@]+"${res_args[@]}"})
    [[ "$CLEAN" == true ]] && r9_args+=(--clean)
    run_step "Assemblage" "$PYTHON_BIN" "$R_DIR/R9_Global_report.py" ${r9_args[@]+"${r9_args[@]}"}
fi

log_step "R13 — results_json ${C_DIM}(JSON canonique)${C_RESET}"
R13_OK=false
run_step "JSON canonique" "$PYTHON_BIN" "$R_DIR/R13_results_json.py" ${res_args[@]+"${res_args[@]}"} && R13_OK=true

if [[ "$R13_OK" == true ]]; then
    log_step "R12 — llm_digest ${C_DIM}(digest pour assistant IA)${C_RESET}"
    run_step "Digest IA" "$PYTHON_BIN" "$R_DIR/R12_llm_digest.py" ${res_args[@]+"${res_args[@]}"}
else
    log_step "R12 — llm_digest ${C_DIM}(ignoré : R13 a échoué)${C_RESET}"
    emit_event step_skipped step=R12 reason=dependency_failed
fi

if [[ "$SKIP_PRESENTATION" == true ]]; then
    log_step "R10 — presentation_export ${C_DIM}(ignoré)${C_RESET}"
    emit_event step_skipped step=R10 reason=option
else
    log_step "R10 — presentation_export ${C_DIM}(vue exposition×CVE)${C_RESET}"
    ELAPSED=$(( $(date +%s) - PIPELINE_START - D3_SECONDS ))
    [[ "$ELAPSED" -lt 0 ]] && ELAPSED=0
    r10_args=(${res_args[@]+"${res_args[@]}"} --elapsed "$ELAPSED")
    run_step "Vue présentation" "$PYTHON_BIN" "$R_DIR/R10_presentation_export.py" "${r10_args[@]}"
fi

echo
if [[ "$PIPELINE_RC" -eq 0 ]]; then
    log_ok "${C_BOLD}Pipeline terminé avec succès.${C_RESET}"
else
    log_warn "${C_BOLD}Pipeline terminé avec des erreurs (code $PIPELINE_RC).${C_RESET}"
fi
[[ -n "$RESULT_DIR" ]] && log_info "Campagne : $RESULT_DIR"
exit "$PIPELINE_RC"

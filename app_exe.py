"""ExeGuard : détecteur de malwares Windows (.exe / .dll).

Fichiers de l'interface :
  app_exe.py            -> la logique (pages, analyse, journal)
  style.css             -> TOUT le design (couleurs, fond, barre de navigation, carte d'envoi...)
  .streamlit/config.toml-> réglages Streamlit (thème de base, taille max d'envoi, adresse du serveur)
  assets/               -> logos (logo_exeguard_nav.png / logo_exeguard.png) et favicons
  modele_pe.joblib      -> modèle créé par le notebook Malware_PE_classification.ipynb
"""
import io
import os
import html
import base64
import hashlib
import datetime
import joblib
import pandas as pd
import pefile
import streamlit as st
from PIL import Image

BASE = os.path.dirname(os.path.abspath(__file__))
MODELE = os.path.join(BASE, "modele_pe.joblib")
CSS = os.path.join(BASE, "style.css")
LOGO = os.path.join(BASE, "assets", "logo_exeguard_nav.png")
LOGO_ORIG = os.path.join(BASE, "assets", "logo_exeguard.png")
FAVICON = os.path.join(BASE, "assets", "favicon_exeguard_web.png")
FAVICON_ORIG = os.path.join(BASE, "assets", "favicon_exeguard.png")
JOURNAL = os.path.join(BASE, "journal_exeguard.csv")
NOTIFS = os.path.join(BASE, "notifications.log")
ENTETE_OCTETS = 1024 * 1024        # seul l'en-tête du fichier est lu (1 Mo suffit)
PAGES_VALIDES = ("analyse", "dashboard", "historique")

_icone_chemin = FAVICON if os.path.exists(FAVICON) else (FAVICON_ORIG if os.path.exists(FAVICON_ORIG) else None)
st.set_page_config(
    page_title="ExeGuard — Détecteur de Malwares",
    page_icon=Image.open(_icone_chemin) if _icone_chemin else "🛡️",
    layout="centered",
)

# ------------------------------------------------------------------ DESIGN
@st.cache_data
def charger_css(chemin, mtime):
    with open(chemin, encoding="utf-8") as f:
        return f.read()


if os.path.exists(CSS):
    st.markdown(f"<style>{charger_css(CSS, os.path.getmtime(CSS))}</style>", unsafe_allow_html=True)

ICONES = {
    "danger": "<svg viewBox='0 0 24 24'><path d='M12 3l9 16H3z'/><path d='M12 10v4'/><path d='M12 17.5v.01'/></svg>",
    "ok": "<svg viewBox='0 0 24 24'><path d='M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z'/><path d='M8.5 12l2.5 2.5 4.5-5'/></svg>",
}
LOGO_SECOURS = ("<svg viewBox='0 0 64 64'><defs><linearGradient id='g' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='#3b82f6'/>"
                "<stop offset='1' stop-color='#22d3ee'/></linearGradient></defs><path d='M32 4L55 12V30C55 45 45 55 32 60C19 55 9 45 9 30V12Z' fill='url(#g)'/>"
                "<path d='M32 9L50 15.5V30C50 42 42 50.5 32 55C22 50.5 14 42 14 30V15.5Z' fill='#0c1630'/></svg>")


@st.cache_data
def logo_html(chemin, mtime, recadrer=False):
    if not chemin or not os.path.exists(chemin):
        return f"{LOGO_SECOURS}<span>ExeGuard</span>"
    if recadrer:
        im = Image.open(chemin).convert("RGBA")
        bbox = im.getbbox()
        if bbox:
            im = im.crop(bbox)
        h = 120
        w = max(1, round(im.width * (h / im.height)))
        im = im.resize((w, h), Image.LANCZOS)
        buf = io.BytesIO()
        im.save(buf, format="PNG", optimize=True)
        donnees = buf.getvalue()
    else:
        with open(chemin, "rb") as f:
            donnees = f.read()
    return f"<img alt='ExeGuard' src='data:image/png;base64,{base64.b64encode(donnees).decode()}'/>"


def changer_page(cle):
    st.session_state.page = cle
    st.query_params["page"] = cle


def barre_navigation(page):
    chemin_logo = LOGO if os.path.exists(LOGO) else (LOGO_ORIG if os.path.exists(LOGO_ORIG) else None)
    recadrer = chemin_logo == LOGO_ORIG
    mtime_logo = os.path.getmtime(chemin_logo) if chemin_logo else 0.0

    col_brand, col_a, col_d, col_h, col_status = st.columns([1.8, 2.2, 1.2, 1.8, 1.6])
    with col_brand:
        st.markdown(f"<div class='brand'>{logo_html(chemin_logo, mtime_logo, recadrer)}</div>", unsafe_allow_html=True)
    with col_a:
        st.button(
            "Analyser un fichier .exe",
            key="nav_analyse",
            type="primary" if page == "analyse" else "secondary",
            on_click=changer_page,
            args=("analyse",),
        )
    with col_d:
        st.button(
            "Dashboard",
            key="nav_dashboard",
            type="primary" if page == "dashboard" else "secondary",
            on_click=changer_page,
            args=("dashboard",),
        )
    with col_h:
        st.button(
            "Historique & Logs",
            key="nav_historique",
            type="primary" if page == "historique" else "secondary",
            on_click=changer_page,
            args=("historique",),
        )
    with col_status:
        st.markdown("<div class='status'><span class='dot'></span>Pour votre sécurité</div>", unsafe_allow_html=True)


def pied_de_page():
    st.markdown("<div class='footer'>Analyse statique instantanée  •  Sécurité et confidentialité garanties  •  0% exécution de code</div>",
                unsafe_allow_html=True)


# ------------------------------------------------------------------ MODÈLE
@st.cache_resource
def charger_modele():
    return joblib.load(MODELE)


def extraire_caracteristiques(entete):
    """Prétraitement : lit l'en-tête d'un .exe/.dll (sans l'exécuter) et renvoie les 8 caractéristiques du modèle."""
    pe = pefile.PE(data=entete, fast_load=True)
    opt = pe.OPTIONAL_HEADER
    return {
        "AddressOfEntryPoint": opt.AddressOfEntryPoint,
        "MajorLinkerVersion": opt.MajorLinkerVersion,
        "MajorImageVersion": opt.MajorImageVersion,
        "MajorOperatingSystemVersion": opt.MajorOperatingSystemVersion,
        "DllCharacteristics": opt.DllCharacteristics,
        "SizeOfStackReserve": opt.SizeOfStackReserve,
        "NumberOfSections": pe.FILE_HEADER.NumberOfSections,
        "ResourceSize": opt.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]].Size,
    }


def predire(sauvegarde, caracteristiques):
    X = pd.DataFrame([caracteristiques])[sauvegarde["caracteristiques"]]
    modele = sauvegarde["modele"]
    risque = float(modele.predict_proba(X)[0][1])          # probabilité estimée « malware »
    verdict = "MALWARE" if modele.predict(X)[0] == 1 else "NON-MALWARE"
    return verdict, risque


def empreinte_sha256(tampon):
    h = hashlib.sha256()
    for debut in range(0, len(tampon), 8 * 1024 * 1024):
        h.update(tampon[debut:debut + 8 * 1024 * 1024])
    return h.hexdigest()


def taille_lisible(n):
    for unite in ("o", "Ko", "Mo", "Go"):
        if n < 1024 or unite == "Go":
            return f"{n:.0f} {unite}" if unite == "o" else f"{n:.1f} {unite}"
        n /= 1024


# ------------------------------------------------------------------ JOURNAL
COLONNES = ["date", "fichier", "taille_octets", "sha256", "verdict", "risque"]


def lire_journal():
    if not os.path.exists(JOURNAL):
        return pd.DataFrame(columns=COLONNES)
    return pd.read_csv(JOURNAL, parse_dates=["date"])


def enregistrer(nom, taille, sha, verdict, risque):
    ligne = pd.DataFrame([{"date": datetime.datetime.now(), "fichier": nom, "taille_octets": taille,
                           "sha256": sha, "verdict": verdict, "risque": round(risque, 3)}])
    ligne.to_csv(JOURNAL, mode="a", header=not os.path.exists(JOURNAL), index=False)


def envoyer_notification(message, icone="🚨"):
    # Simulation : en production, on appellerait ici une API d'envoi de SMS
    with open(NOTIFS, "a", encoding="utf-8") as f:
        f.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} | {message}\n")
    st.toast(message, icon=icone)


# ------------------------------------------------------------------ PAGES
def carte_resultat(nom, taille, sha, verdict, risque, caracteristiques, notifie, deja):
    malware = verdict == "MALWARE"
    classe, icone = ("danger", ICONES["danger"]) if malware else ("safe", ICONES["ok"])
    titre = "Fichier dangereux probable" if malware else "Aucune caractéristique de malware détectée"
    sous = ("Ce fichier présente les caractéristiques d'un logiciel malveillant." if malware
            else "Ce fichier ressemble aux programmes légitimes connus du modèle.")
    conseil = ("<b>Que faire ?</b> Ne l'ouvrez pas et ne l'installez pas. Supprimez-le ou isolez-le, prévenez l'administrateur "
               "et faites-le vérifier (par exemple sur VirusTotal)." if malware else
               "Ce n'est pas une garantie à 100 % : le modèle se trompe parfois. En cas de doute, faites vérifier le fichier.")
    peu_sur = ("<div class='warnbox'><b>Résultat peu sûr :</b> ce fichier ressemble à la fois à un programme légitime et à un malware. "
               "Faites-le vérifier par une autre méthode avant de décider.</div>") if 0.3 <= risque <= 0.7 else ""
    note = ("<div class='notice'>Alerte envoyée (simulation de SMS) et enregistrée dans Historique &amp; Logs.</div>" if notifie and malware else
            "<div class='notice'>Notification envoyée et enregistrée dans Historique &amp; Logs.</div>" if notifie else
            "<div class='notice'>Ce fichier a déjà été analysé : aucun doublon enregistré.</div>" if deja else "")
    st.markdown(
        f"<div class='result {classe}'><div class='result-head'><div class='badge'>{icone}</div><div><h3>{titre}</h3><p class='sub'>{sous}</p></div></div>"
        f"<div class='gauge'><div style='width:{max(risque * 100, 2):.0f}%'></div></div>"
        f"<div class='gauge-label'><span>Indice de risque estimé</span><b>{risque:.0%}</b></div>{peu_sur}"
        f"<div class='advice'>{conseil}</div>"
        f"<dl class='facts'><dt>Fichier</dt><dd>{html.escape(nom)}</dd><dt>Taille</dt><dd>{taille_lisible(taille)}</dd>"
        f"<dt>SHA-256</dt><dd class='mono'>{sha}</dd></dl>{note}</div>", unsafe_allow_html=True)
    with st.expander("Comprendre ce résultat"):
        st.markdown(
            f"- Le fichier **{nom}** n'a **pas été exécuté** : seul son « en-tête » (sa carte d'identité technique) a été lu.\n"
            "- Le modèle compare 8 informations de cet en-tête (taille des ressources, nombre de sections, point d'entrée…) "
            "à celles de milliers de programmes connus.\n"
            "- Pendant nos tests sur des fichiers jamais vus, il avait raison environ **96 fois sur 100**.\n"
            "- Il peut donc se tromper, et un malware bien déguisé peut ressembler à un programme légitime.")
        st.dataframe(pd.DataFrame([caracteristiques]).T.rename(columns={0: "valeur lue"}), width="stretch")


def page_analyse():
    st.markdown("<div class='hero'><h1>Détecteur de malwares Windows</h1><p>Analyse statique de fichiers .exe et .dll : "
                "le détecteur détermine s'il est malveillant ou non. Le fichier n'est jamais exécuté.</p></div>", unsafe_allow_html=True)
    fichier = st.file_uploader("Fichier à analyser", type=["exe", "dll"], label_visibility="collapsed")

    if fichier is not None:
        tampon = fichier.getbuffer()
        try:
            caracteristiques = extraire_caracteristiques(bytes(tampon[:ENTETE_OCTETS]))
        except pefile.PEFormatError:
            st.error("Ce fichier n'est pas un exécutable Windows valide : impossible de l'analyser.")
        else:
            sha = empreinte_sha256(tampon)
            verdict, risque = predire(charger_modele(), caracteristiques)
            journal = lire_journal()
            deja = bool((journal["sha256"] == sha).any()) if len(journal) else False
            notifie = False
            if not deja:
                enregistrer(fichier.name, fichier.size, sha, verdict, risque)
                if verdict == "MALWARE":
                    envoyer_notification(f"Alerte : {fichier.name} détecté comme MALWARE", icone="🚨")
                else:
                    envoyer_notification(f"Info : {fichier.name} classé NON-MALWARE", icone="✅")
                notifie = True
            carte_resultat(fichier.name, fichier.size, sha, verdict, risque, caracteristiques, notifie, deja)
    pied_de_page()


def page_dashboard():
    st.markdown("<div class='page-title'><h1>Dashboard</h1><p>Vue d'ensemble des fichiers analysés</p></div>", unsafe_allow_html=True)
    j = lire_journal()
    if j.empty:
        st.markdown("<div class='empty'>Aucun fichier analysé pour le moment.</div>", unsafe_allow_html=True)
        return pied_de_page()
    n, m = len(j), int((j["verdict"] == "MALWARE").sum())
    s = n - m
    st.markdown(f"<div class='cards'><div class='card'><div class='k'>Fichiers analysés</div><div class='v'>{n}</div></div>"
                f"<div class='card red'><div class='k'>Malwares détectés</div><div class='v'>{m}</div></div>"
                f"<div class='card green'><div class='k'>Fichiers légitimes</div><div class='v'>{s}</div></div></div>", unsafe_allow_html=True)
    st.markdown(f"<div class='panel'><h4>Répartition des verdicts</h4><div class='split'><div class='m' style='width:{m / n * 100:.1f}%'></div>"
                f"<div class='s' style='width:{s / n * 100:.1f}%'></div></div><div class='legend'><span><i style='background:#f0566a'></i>Malware ({m})</span>"
                f"<span><i style='background:#47ca79'></i>Légitime ({s})</span></div></div>", unsafe_allow_html=True)
    st.markdown("<div class='sect'>Analyses par jour</div>", unsafe_allow_html=True)
    par_jour = (j.groupby([j["date"].dt.date, "verdict"]).size().unstack(fill_value=0)
                .reindex(columns=["MALWARE", "NON-MALWARE"], fill_value=0))
    st.bar_chart(par_jour, color=["#f0566a", "#47ca79"])
    st.caption("Répartition par type de malware : non disponible, le jeu de données ne contient que les classes légitime / malware.")
    pied_de_page()


def page_historique():
    st.markdown("<div class='page-title'><h1>Historique &amp; Logs</h1><p>Analyses effectuées et alertes envoyées</p></div>", unsafe_allow_html=True)
    j = lire_journal()
    if j.empty:
        st.markdown("<div class='empty'>Aucune analyse enregistrée.</div>", unsafe_allow_html=True)
    else:
        choix = st.radio("Filtrer", ["Tous", "MALWARE", "NON-MALWARE"], horizontal=True, label_visibility="collapsed")
        vue = j if choix == "Tous" else j[j["verdict"] == choix]
        vue_triee = vue.sort_values("date", ascending=False)
        st.dataframe(vue_triee, width="stretch", hide_index=True,
                     column_order=["date", "fichier", "verdict", "risque", "sha256"])
        export = vue_triee[["date", "fichier", "taille_octets", "verdict", "risque", "sha256"]].copy()
        export["date"] = export["date"].dt.strftime("%Y-%m-%d %H:%M:%S")
        csv_excel = export.to_csv(index=False, sep=";", decimal=",").encode("utf-8-sig")
        st.download_button("Télécharger le journal (CSV)", csv_excel, "journal_exeguard.csv", "text/csv;charset=utf-8")
    st.markdown("<div class='sect' style='margin-top:22px'>Journal des notifications</div>", unsafe_allow_html=True)
    if os.path.exists(NOTIFS):
        with open(NOTIFS, encoding="utf-8") as f:
            st.code("".join(f.readlines()[-30:]) or "Aucune notification.", language=None)
    else:
        st.caption("Aucune notification envoyée pour le moment.")
    pied_de_page()


# ------------------------------------------------------------------ ROUTAGE
if "page" not in st.session_state:
    _initial = st.query_params.get("page", "analyse")
    st.session_state.page = _initial if _initial in PAGES_VALIDES else "analyse"

page = st.session_state.page
barre_navigation(page)
{"analyse": page_analyse, "dashboard": page_dashboard, "historique": page_historique}[page]()

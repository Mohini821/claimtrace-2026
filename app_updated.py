"""
ClaimTrace 2026 · Evidence-first, privacy-safe claim denial investigation copilot.

Synthetic hackathon demo only. No real payer submission, coverage decision,
medical advice, legal advice, or automated appeal submission.
Uploaded files are processed in memory only and are not persisted.
PHI entered by users is masked in the UI and excluded from downloadable records.

--- v2 IMPROVEMENTS (additive only; original behavior preserved) ---
1. OCR / text extraction for uploaded PDF & image denial letters (graceful fallback).
2. Paste-to-case results can now be promoted into the Investigation workspace
   as a live, editable case (closes the loop between the two tabs).
3. Uploaded documents can be attached as evidence to the selected case and
   update the Evidence Truth Check automatically.
4. Analytics tab now aggregates LIVE session data (dynamic cases, decisions,
   prevention rules) on top of the synthetic baseline.
5. NEW Guardrail tab: pre-submission claim check that enforces the active
   prevention rules and blocks/guards a simulated claim submission.
6. Deadline date input now defaults to today + case deadline_days (no more
   "0 days / broken" first load).
7. Appeal-readiness indicator now reflects the actually selected case.

--- v3 IMPROVEMENTS ---
 8. Template-based appeal / correction LETTER generator (no API key needed).
 9. "Load sample denial letter" button for instant demos.
10. Stronger PHI masking: patient/member names, addresses, DOB, member IDs.
11. 9 denial codes (16, 252, 197, 15, 27, 29, 45, 50, 97). CARC 252 label fixed
    (252 = documentation required; authorization-absent is 197 / 15).
12. "Attach as evidence" now really updates the Evidence Truth Check.
13. Analytics no longer double counts saved decisions.
14. Guardrail covers auth, documentation, eligibility, timely filing, coding.
15. Multi-language core interface: English, Hindi, Marathi, Gujarati, Bengali,
    Tamil, Telugu, Punjabi, Spanish and Hinglish (specialist details fall back to English).
16. Browser read-aloud and optional consent-based voice-to-text in the selected language.
17. Original ClaimTrace path-and-evidence logo mark replaces the generic shield.
18. Hinglish toggle translates section headings and key buttons.
19. Bug fixes: AUTH regex matched the word "Authorization"; empty analyze
    click; duplicate prevention rules; unique live case ids; utcnow() warning.

--- v4 FIXES ---
20. Upload limit is now 3 MB (code check + .streamlit/config.toml so the widget
    also says 3 MB instead of Streamlit's default 200 MB).
21. Read-aloud rewritten (also moved from the removed st.components.v1.html
    to st.iframe): waits for browser voices, picks a matching voice,
    reads in chunks, shows a clear status/error message (no more silent button).
22. Voice typing: Hinglish -> Roman script (en-IN), long recordings are split
    into chunks, clear error messages, duplicate protection, transcript cleanup
    (CARC/RARC/AUTH codes, numbers, payer names, spoken punctuation), and the
    literal "\\n" bug when appending text is fixed.
"""

import hashlib
import io
import json
import re
import wave
from datetime import datetime, date, timedelta, timezone

import pandas as pd
import streamlit as st
try:
    import streamlit.components.v1 as components
except Exception:  # newer Streamlit may drop this module
    components = None

try:
    import speech_recognition as sr
    SPEECH_TO_TEXT_AVAILABLE = True
    SPEECH_IMPORT_ERROR = ""
except Exception as _speech_err:
    sr = None
    SPEECH_TO_TEXT_AVAILABLE = False
    SPEECH_IMPORT_ERROR = repr(_speech_err)

st.set_page_config(
    page_title="ClaimTrace 2026 · Evidence-first Claim Investigation",
    page_icon="🧭",
    layout="wide",
    initial_sidebar_state="expanded",
)

APP_VERSION = "2026.1"
APP_YEAR = 2026
MAX_UPLOAD_MB = 3
ALLOWED_UPLOAD_TYPES = {"pdf", "png", "jpg", "jpeg"}

PHI_PATTERNS = [
    (re.compile(r"\b((?:Patient Name|Member Name|Subscriber Name|Insured Name|Patient|Member|Subscriber|Insured)\s*[:\-]\s*)[^\n,;]{2,60}", re.I), r"\1[REDACTED-NAME]"),
    (re.compile(r"\b(?:Member|Subscriber|Policy|Insurance|Insured)\s*(?:ID|No\.?|Number|#)[:\s#-]*[A-Za-z0-9-]{4,}\b", re.I), "[REDACTED-MEMBER-ID]"),
    (re.compile(r"\b(?:DOB|Date of Birth)[:\s#-]*(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|[A-Za-z]{3,9}\.? \d{1,2},? \d{4})", re.I), "[REDACTED-DOB]"),
    (re.compile(r"\b\d{1,5}\s+[A-Za-z0-9.\s]{2,40}?\s(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct)\b\.?", re.I), "[REDACTED-ADDRESS]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED-SSN]"),
    (re.compile(r"\bMRN[:\s#-]*[A-Za-z0-9-]{4,}\b", re.I), "[REDACTED-MRN]"),
    (re.compile(r"\bPatient ID[:\s#-]*[A-Za-z0-9-]{3,}\b", re.I), "[REDACTED-PATIENT-ID]"),
    (re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Master|Smt|Shri)\.?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}\b"), "[REDACTED-NAME]"),
    (re.compile(r"\b\d{4}\s\d{4}\s\d{4}\b"), "[REDACTED-ID-NUMBER]"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), "[REDACTED-DATE]"),
    (re.compile(r"\b\d{1,2}/\d{1,2}/\d{2,4}\b"), "[REDACTED-DATE]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"(?<![\d:-])(?:\+\d{1,3}[\s.-]?\d{5}[\s.-]?\d{5}|(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4})(?![\d:-])"), "[REDACTED-PHONE]"),
]


def redact_phi(text):
    if not text:
        return ""
    masked = text
    for pattern, replacement in PHI_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def safe_filename(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:80]


def file_fingerprint(content):
    return hashlib.sha256(content).hexdigest()[:16]


def now_utc():
    """Timezone-safe replacement for the deprecated datetime.utcnow()."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# Shared language -> speech locale map. Hinglish is written in Roman script, so
# both the speech recogniser and the read-aloud voice use Indian English (en-IN).
LOCALE_MAP = {
    "English": "en-IN", "Hindi": "hi-IN", "Marathi": "mr-IN", "Gujarati": "gu-IN",
    "Bengali": "bn-IN", "Tamil": "ta-IN", "Telugu": "te-IN", "Punjabi": "pa-IN",
    "Spanish": "es-ES", "Hinglish": "en-IN",
}

_DIGIT_WORDS = {
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_PAYER_NAMES = {
    "blue shield": "BlueShield", "blueshield": "BlueShield", "aetna": "Aetna",
    "united health": "UnitedHealth", "unitedhealth": "UnitedHealth", "cigna": "Cigna",
    "humana": "Humana", "medicare": "Medicare", "medicaid": "Medicaid",
}


def clean_transcript(text):
    """Light, rule-based cleanup of dictated text (safe for any language)."""
    t = " ".join((text or "").split())
    if not t:
        return ""

    # spoken punctuation / commands
    t = re.sub(r"\s*\b(?:new line|next line)\b\s*", "\n", t, flags=re.I)
    t = re.sub(r"\s*\bfull stop\b\s*", ". ", t, flags=re.I)
    t = re.sub(r"\s*\bcomma\b\s*", ", ", t, flags=re.I)
    t = re.sub(r"\s*\bcolon\b\s*", ": ", t, flags=re.I)
    t = re.sub(r"\s*\bquestion mark\b\s*", "? ", t, flags=re.I)

    # "one nine seven" -> "197"
    word_re = "|".join(_DIGIT_WORDS)
    t = re.sub(
        rf"\b(?:{word_re})(?:\s+(?:{word_re}))+\b",
        lambda m: "".join(_DIGIT_WORDS[w.lower()] for w in m.group(0).split()),
        t, flags=re.I,
    )

    # denial-code vocabulary
    t = re.sub(r"\br\s*a\s*r\s*c\b", "RARC", t, flags=re.I)
    t = re.sub(r"\bc\s*a\s*r\s*c\b", "CARC", t, flags=re.I)
    t = re.sub(r"\bCARC\s*[:#-]?\s*(\d)(?:\s+(\d))?(?:\s+(\d))?\b",
               lambda m: "CARC " + "".join(g for g in m.groups() if g), t)
    t = re.sub(r"\bRARC\s*[:#-]?\s*([A-Za-z])\s*(\d)\s*(\d)(?:\s*(\d))?\b",
               lambda m: "RARC " + m.group(1).upper() + "".join(g for g in m.groups()[1:] if g), t)
    t = re.sub(r"\bauth(?:[\s-]+([A-Za-z]+))?[\s-]+(\d{2,})\b",
               lambda m: "AUTH-" + (m.group(1).upper() + "-" if m.group(1) else "") + m.group(2),
               t, flags=re.I)

    # payer names and money
    for spoken, proper in _PAYER_NAMES.items():
        t = re.sub(rf"\b{spoken}\b", proper, t, flags=re.I)
    t = re.sub(r"\b(\d[\d,]*(?:\.\d+)?)\s+dollars?\b", r"$\1", t, flags=re.I)

    # tidy spacing and capitalise sentence starts
    t = re.sub(r"\s+([.,:?!])", r"\1", t)
    t = re.sub(r"[ \t]{2,}", " ", t).strip()
    t = re.sub(r"(^|[.!?]\s+|\n)([a-z])", lambda m: m.group(1) + m.group(2).upper(), t)
    return t


def wav_duration_seconds(wav_bytes):
    try:
        with wave.open(io.BytesIO(wav_bytes)) as w:
            return w.getnframes() / float(w.getframerate())
    except Exception:
        return None


def transcribe_wav(wav_bytes, locale, chunk_seconds=30, max_chunks=4):
    """Google's free recogniser is unreliable on long clips, so send 30 s chunks."""
    recognizer = sr.Recognizer()
    parts = []
    with sr.AudioFile(io.BytesIO(wav_bytes)) as source:
        for _ in range(max_chunks):
            chunk = recognizer.record(source, duration=chunk_seconds)
            if len(chunk.frame_data) == 0:
                break
            try:
                parts.append(recognizer.recognize_google(chunk, language=locale))
            except sr.UnknownValueError:
                continue  # silence / unclear chunk
    return " ".join(p for p in parts if p).strip()


# ---------------------------------------------------------------------------
# IMPROVEMENT 1 · OCR / text extraction for uploads (optional dependencies,
# graceful fallback so the demo never crashes without them installed).
# ---------------------------------------------------------------------------
try:
    import pytesseract
    from PIL import Image
    OCR_AVAILABLE = True
except Exception:
    OCR_AVAILABLE = False

try:
    from pypdf import PdfReader
    PDF_AVAILABLE = True
except Exception:
    PDF_AVAILABLE = False


def extract_text_from_upload(content, ext):
    """Best-effort in-memory text extraction. Returns (text, method)."""
    if ext in {"png", "jpg", "jpeg"}:
        if not OCR_AVAILABLE:
            return "", "OCR unavailable (install pytesseract + Pillow)"
        try:
            image = Image.open(io.BytesIO(content))
            return pytesseract.image_to_string(image), "OCR (pytesseract)"
        except Exception as e:
            return "", f"OCR failed: {e}"
    if ext == "pdf":
        if not PDF_AVAILABLE:
            return "", "PDF text extraction unavailable (install pypdf)"
        try:
            reader = PdfReader(io.BytesIO(content))
            text = "\n".join((page.extract_text() or "") for page in reader.pages[:20])  # cap pages for demo speed
            return text, "PDF text layer (pypdf)"
        except Exception as e:
            return "", f"PDF extraction failed: {e}"
    return "", "Unsupported"


def extract_denial_fields(text):
    """Rule-based demo extraction. This is not a production-grade medical/NLP system."""
    text = text or ""
    masked = redact_phi(text)

    carc = re.search(r"\bCARC[:\s#-]*([0-9]{1,3})\b", text, re.I)
    rarc = re.search(r"\bRARC[:\s#-]*([A-Z]{1}[0-9]{2,3})\b", text, re.I)
    amount = re.search(r"(?:\$|USD\s*)([0-9,]+(?:\.[0-9]{2})?)", text)
    # Needs a digit so the plain word "Authorization" is not mistaken for a reference.
    auth = re.search(r"\b(AUTH[-\s]?(?=[A-Z0-9-]*\d)[A-Z0-9-]{3,})\b", text, re.I)
    payer = re.search(
        r"\b(BlueShield|Aetna|UnitedHealth|Cigna|Humana|Medicare|Medicaid)\b",
        text,
        re.I,
    )

    detected_code = carc.group(1) if carc else None
    profile_code = detected_code if detected_code in DENIAL_CODES else None
    lowered = text.lower()
    if not profile_code and ("authorization" in lowered or "precertification" in lowered):
        profile_code = "197"  # authorization-style denial inferred from wording

    risk = "Medium"
    root_cause = "Denial details require reviewer verification."
    prevention = "Retain the denial notice, claim snapshot, and supporting evidence before correction or appeal."
    if profile_code:
        prof = DENIAL_CODES[profile_code]
        root_cause = prof["root_cause"]
        prevention = prof["prevention"]
        risk = prof["risk"]

    return {
        "masked_text": masked,
        "carc": detected_code or "Not detected",
        "inferred_code": profile_code,
        "rarc": rarc.group(1).upper() if rarc else "Not detected",
        "amount": amount.group(1).replace(",", "") if amount else "Not detected",
        "payer": {"blueshield": "BlueShield", "unitedhealth": "UnitedHealth"}.get(payer.group(1).lower(), payer.group(1).title()) if payer else "Not detected",
        "authorization": auth.group(1).upper().replace(" ", "-") if auth else "Not detected",
        "root_cause": root_cause,
        "prevention_rule": prevention,
        "risk": risk,
    }


# ---------------------------------------------------------------------------
# IMPROVEMENT 2 · Turn an extracted denial into a live investigation case.
# ---------------------------------------------------------------------------
def build_dynamic_case(extracted, source_label="Pasted denial text"):
    carc = extracted["carc"] if extracted["carc"] != "Not detected" else (extracted.get("inferred_code") or "16")
    code_info = DENIAL_CODES.get(carc, {
        "title": "Denial under investigation",
        "common_evidence": ["Payer denial notice", "Claim snapshot", "Supporting documentation", "Deadline source"],
    })
    amount_raw = extracted["amount"]
    try:
        amount_val = float(amount_raw)
    except (TypeError, ValueError):
        amount_val = 0.0
    case_id = f"CT-L{len(st.session_state.dynamic_cases) + 1:03d}"
    now = now_utc().strftime("%Y-%m-%d %H:%M")
    return {
        "case_id": case_id,
        "payer": extracted["payer"] if extracted["payer"] != "Not detected" else "Unknown payer",
        "carc": carc,
        "rarc": extracted["rarc"] if extracted["rarc"] != "Not detected" else "—",
        "amount": amount_val,
        "deadline_days": 7,
        "risk": extracted["risk"],
        "root_cause": extracted["root_cause"],
        "required_documents": code_info.get("common_evidence", ["Denial notice", "Claim snapshot"]),
        "prevention_rule": extracted["prevention_rule"],
        "auto_conflict": "Structured from pasted/uploaded denial text; reviewer must verify each evidence item.",
        "source": source_label,
        "events": [
            (now, "Case created", f"Structured from {source_label}", "neutral"),
            ("Pending", "Evidence review", "Reviewer must verify each evidence item", "pending"),
            ("Pending", "Action decision", "Correction or appeal · human approval required", "pending"),
        ],
        "versions": [
            ("v1 · Submitted", "Original submitted claim (as pasted/received)", now),
            ("v2 · Proposed draft", "Awaiting reviewer evidence verification", "Not submitted · reviewer draft"),
        ],
    }


if "language" not in st.session_state:
    st.session_state.language = "English"
if st.session_state.get("language") not in {"English", "Hindi", "Marathi"}:
    st.session_state.language = "English"
if "dynamic_cases" not in st.session_state:
    st.session_state.dynamic_cases = {}
if "case_evidence_files" not in st.session_state:
    st.session_state.case_evidence_files = {}

LANG = {
    "English": {
        "app_title": "ClaimTrace",
        "app_subtitle": "Evidence-first, privacy-safe claim denial investigation and prevention copilot",
        "nav": ["Investigation", "Denial Intelligence", "Analytics", "Guardrail", "Privacy & Trust", "About"],
        "paste_placeholder": "Paste claim notes, denial text, or authorization details. PHI is masked in the interface.",
        "analyze": "Analyze safely",
        "upload": "Upload denial letter or supporting document",
        "upload_help": "PDF, PNG, JPG or JPEG only. Maximum 3 MB. File contents remain in browser memory for this demo.",
        "deadline": "Appeal / correction deadline",
        "risk": "Priority risk",
        "root_cause": "Likely root cause",
        "prevention": "Prevention rule",
    },
    "Hinglish": {
        "app_title": "ClaimTrace",
        "app_subtitle": "Evidence-first, privacy-safe claim investigation aur denial prevention copilot",
        "nav": ["Investigation", "Denial Intelligence", "Analytics", "Guardrail", "Privacy & Trust", "About"],
        "paste_placeholder": "Claim notes, denial text ya authorization details paste karo. PHI interface mein mask ho jayega.",
        "analyze": "Safely analyze karo",
        "upload": "Denial letter ya supporting document upload karo",
        "upload_help": "Sirf PDF, PNG, JPG ya JPEG. Maximum 3 MB. File demo ke liye browser memory mein rehti hai.",
        "deadline": "Appeal / correction deadline",
        "risk": "Priority risk",
        "root_cause": "Possible root cause",
        "prevention": "Prevention rule",
    },
}

EXTRA_LANG = {
    "English": {
        "sec_investigation": "Investigation workspace",
        "sec_root": "Root-cause hypothesis",
        "sec_black": "Claim Black Box",
        "sec_evidence": "Evidence Truth Check",
        "sec_versions": "Claim version comparison",
        "sec_decision": "Human decision",
        "save": "Save privacy-safe decision record",
        "sec_letter": "Draft letter (template-based)",
        "load_sample": "Load sample denial letter",
        "sec_readiness": "Appeal-readiness estimate",
        "sec_analytics": "Denial analytics",
        "sec_guardrail": "Pre-submission guardrail",
    },
    "Hinglish": {
        "sec_investigation": "Investigation workspace",
        "sec_root": "Root-cause ka andaza",
        "sec_black": "Claim Black Box (poori timeline)",
        "sec_evidence": "Evidence ki sachchai check",
        "sec_versions": "Claim versions ki tulna",
        "sec_decision": "Human reviewer ka decision",
        "save": "Privacy-safe decision record save karo",
        "sec_letter": "Draft letter (template-based)",
        "load_sample": "Sample denial letter load karo",
        "sec_readiness": "Appeal-readiness ka andaza",
        "sec_analytics": "Denial analytics",
        "sec_guardrail": "Submission se pehle guardrail",
    },
}
for _lang_name, _extra in EXTRA_LANG.items():
    LANG[_lang_name].update(_extra)

# Core interface translations. Any untranslated specialist terminology safely
# falls back to English rather than displaying a misleading machine translation.
CORE_TRANSLATIONS = {
    "Hindi": {
        "app_subtitle": "सबूत-आधारित, गोपनीयता-सुरक्षित क्लेम जाँच और रोकथाम सहायक",
        "nav": ["जाँच", "अस्वीकृति जानकारी", "विश्लेषण", "पहले जाँचें", "गोपनीयता और भरोसा", "परिचय"],
        "paste_placeholder": "क्लेम नोट्स, अस्वीकृति का टेक्स्ट या अनुमति की जानकारी यहाँ लिखें। निजी जानकारी छिपाई जाएगी।",
        "analyze": "सुरक्षित जाँच करें", "upload": "अस्वीकृति पत्र या सहायक दस्तावेज़ अपलोड करें",
        "deadline": "अपील / सुधार की अंतिम तारीख", "risk": "प्राथमिकता जोखिम",
        "root_cause": "संभावित मुख्य कारण", "prevention": "रोकथाम का नियम",
        "sec_investigation": "जाँच कार्यक्षेत्र", "sec_root": "मुख्य कारण का अनुमान",
        "sec_black": "क्लेम की पूरी समय-रेखा", "sec_evidence": "सबूत की जाँच",
        "sec_versions": "क्लेम के अलग-अलग संस्करण", "sec_decision": "मानव समीक्षक का निर्णय",
        "save": "सुरक्षित निर्णय रिकॉर्ड सेव करें", "sec_letter": "पत्र का ड्राफ्ट",
        "load_sample": "नमूना अस्वीकृति पत्र खोलें", "sec_readiness": "अपील तैयारी का अनुमान",
        "sec_analytics": "अस्वीकृति विश्लेषण", "sec_guardrail": "सबमिट करने से पहले जाँच",
    },
    "Marathi": {
        "app_subtitle": "पुराव्यावर आधारित, गोपनीयता जपणारी क्लेम तपासणी आणि प्रतिबंध सहाय्यक",
        "nav": ["तपासणी", "नकार माहिती", "विश्लेषण", "आधीची तपासणी", "गोपनीयता आणि विश्वास", "माहिती"],
        "paste_placeholder": "क्लेम नोट्स, नकाराचा मजकूर किंवा परवानगीची माहिती येथे टाका. वैयक्तिक माहिती लपवली जाईल.",
        "analyze": "सुरक्षित तपासणी करा", "upload": "नकारपत्र किंवा सहाय्यक कागदपत्र अपलोड करा",
        "deadline": "अपील / दुरुस्तीची अंतिम तारीख", "risk": "प्राधान्य जोखीम",
        "root_cause": "संभाव्य मुख्य कारण", "prevention": "प्रतिबंध नियम",
        "sec_investigation": "तपासणी कार्यक्षेत्र", "sec_root": "मुख्य कारणाचा अंदाज",
        "sec_black": "क्लेमची संपूर्ण वेळरेषा", "sec_evidence": "पुराव्याची तपासणी",
        "sec_versions": "क्लेमच्या आवृत्त्यांची तुलना", "sec_decision": "मानवी परीक्षकाचा निर्णय",
        "save": "सुरक्षित निर्णय नोंद जतन करा", "sec_letter": "पत्राचा मसुदा",
        "load_sample": "नमुना नकारपत्र उघडा", "sec_readiness": "अपील तयारीचा अंदाज",
        "sec_analytics": "नकार विश्लेषण", "sec_guardrail": "सबमिट करण्यापूर्वी तपासणी",
    },
    "Gujarati": {"app_subtitle":"પુરાવા આધારિત અને ગોપનીયતા સુરક્ષિત ક્લેમ તપાસ સહાયક",
        "nav":["તપાસ","નકાર માહિતી","વિશ્લેષણ","પહેલાં તપાસો","ગોપનીયતા અને વિશ્વાસ","વિશે"],
        "analyze":"સુરક્ષિત રીતે તપાસો","deadline":"અપીલ / સુધારાની છેલ્લી તારીખ","risk":"પ્રાથમિક જોખમ",
        "root_cause":"શક્ય મુખ્ય કારણ","prevention":"બચાવનો નિયમ","sec_investigation":"તપાસ કાર્યસ્થળ",
        "sec_evidence":"પુરાવાની તપાસ","sec_decision":"માનવીય સમીક્ષકનો નિર્ણય","sec_analytics":"નકાર વિશ્લેષણ",
        "sec_guardrail":"સબમિટ કરતાં પહેલાં તપાસ"},
    "Bengali": {"app_subtitle":"প্রমাণভিত্তিক ও গোপনীয়তা-সুরক্ষিত ক্লেইম তদন্ত সহায়ক",
        "nav":["তদন্ত","প্রত্যাখ্যান তথ্য","বিশ্লেষণ","আগে যাচাই","গোপনীয়তা ও আস্থা","পরিচিতি"],
        "analyze":"নিরাপদে বিশ্লেষণ করুন","deadline":"আপিল / সংশোধনের শেষ তারিখ","risk":"অগ্রাধিকার ঝুঁকি",
        "root_cause":"সম্ভাব্য মূল কারণ","prevention":"প্রতিরোধের নিয়ম","sec_investigation":"তদন্ত কর্মক্ষেত্র",
        "sec_evidence":"প্রমাণ যাচাই","sec_decision":"মানব পর্যালোচকের সিদ্ধান্ত","sec_analytics":"প্রত্যাখ্যান বিশ্লেষণ",
        "sec_guardrail":"জমা দেওয়ার আগে যাচাই"},
    "Tamil": {"app_subtitle":"ஆதார அடிப்படையிலான, தனியுரிமை பாதுகாப்பான கோரிக்கை ஆய்வு உதவியாளர்",
        "nav":["ஆய்வு","நிராகரிப்பு தகவல்","பகுப்பாய்வு","முன் சரிபார்ப்பு","தனியுரிமை மற்றும் நம்பிக்கை","பற்றி"],
        "analyze":"பாதுகாப்பாக ஆய்வு செய்","deadline":"மேல்முறையீடு / திருத்த இறுதி நாள்","risk":"முன்னுரிமை ஆபத்து",
        "root_cause":"சாத்தியமான முக்கிய காரணம்","prevention":"தடுப்பு விதி","sec_investigation":"ஆய்வு பகுதி",
        "sec_evidence":"ஆதார சரிபார்ப்பு","sec_decision":"மனித ஆய்வாளரின் முடிவு","sec_analytics":"நிராகரிப்பு பகுப்பாய்வு",
        "sec_guardrail":"சமர்ப்பிக்கும் முன் சரிபார்ப்பு"},
    "Telugu": {"app_subtitle":"ఆధారాలతో, గోప్యతను కాపాడుతూ క్లెయిమ్ పరిశీలన సహాయకం",
        "nav":["పరిశీలన","తిరస్కరణ సమాచారం","విశ్లేషణ","ముందస్తు తనిఖీ","గోప్యత మరియు నమ్మకం","గురించి"],
        "analyze":"సురక్షితంగా విశ్లేషించండి","deadline":"అప్పీల్ / సవరణ చివరి తేదీ","risk":"ప్రాధాన్యత ప్రమాదం",
        "root_cause":"సంభావ్య ప్రధాన కారణం","prevention":"నివారణ నియమం","sec_investigation":"పరిశీలన స్థలం",
        "sec_evidence":"ఆధారాల తనిఖీ","sec_decision":"మానవ సమీక్షకుడి నిర్ణయం","sec_analytics":"తిరస్కరణ విశ్లేషణ",
        "sec_guardrail":"సమర్పించే ముందు తనిఖీ"},
    "Punjabi": {"app_subtitle":"ਸਬੂਤ-ਅਧਾਰਿਤ ਅਤੇ ਗੋਪਨੀਯਤਾ-ਸੁਰੱਖਿਅਤ ਕਲੇਮ ਜਾਂਚ ਸਹਾਇਕ",
        "nav":["ਜਾਂਚ","ਇਨਕਾਰ ਜਾਣਕਾਰੀ","ਵਿਸ਼ਲੇਸ਼ਣ","ਪਹਿਲਾਂ ਜਾਂਚੋ","ਗੋਪਨੀਯਤਾ ਅਤੇ ਭਰੋਸਾ","ਬਾਰੇ"],
        "analyze":"ਸੁਰੱਖਿਅਤ ਜਾਂਚ ਕਰੋ","deadline":"ਅਪੀਲ / ਸੋਧ ਦੀ ਆਖਰੀ ਮਿਤੀ","risk":"ਤਰਜੀਹੀ ਜੋਖਮ",
        "root_cause":"ਸੰਭਾਵੀ ਮੁੱਖ ਕਾਰਨ","prevention":"ਬਚਾਅ ਨਿਯਮ","sec_investigation":"ਜਾਂਚ ਕਾਰਜਖੇਤਰ",
        "sec_evidence":"ਸਬੂਤ ਦੀ ਜਾਂਚ","sec_decision":"ਮਨੁੱਖੀ ਸਮੀਖਿਆਕਾਰ ਦਾ ਫੈਸਲਾ","sec_analytics":"ਇਨਕਾਰ ਵਿਸ਼ਲੇਸ਼ਣ",
        "sec_guardrail":"ਜਮ੍ਹਾਂ ਕਰਨ ਤੋਂ ਪਹਿਲਾਂ ਜਾਂਚ"},
    "Spanish": {"app_subtitle":"Asistente de investigación de reclamaciones basado en pruebas y privacidad",
        "nav":["Investigación","Inteligencia de denegaciones","Analítica","Control previo","Privacidad y confianza","Acerca de"],
        "analyze":"Analizar de forma segura","deadline":"Fecha límite de apelación / corrección","risk":"Riesgo prioritario",
        "root_cause":"Causa probable","prevention":"Regla de prevención","sec_investigation":"Área de investigación",
        "sec_evidence":"Verificación de pruebas","sec_decision":"Decisión del revisor humano","sec_analytics":"Analítica de denegaciones",
        "sec_guardrail":"Verificación antes del envío"},
}
for _name, _translations in CORE_TRANSLATIONS.items():
    LANG[_name] = dict(LANG["English"])
    LANG[_name].update(_translations)
    LANG[_name]["app_title"] = "ClaimTrace"

LANG["English"]["upload_help"] = "PDF, PNG, JPG or JPEG only. Maximum 3 MB."
LANG["Hinglish"]["upload_help"] = "Sirf PDF, PNG, JPG ya JPEG. Maximum 3 MB."

T = LANG[st.session_state.language]

st.markdown("""
<style>
:root { --ct-ink:#10243a; --ct-muted:#60758c; --ct-line:#e4ebf3; --ct-teal:#087f8c; --ct-blue:#2457d6; }
.stApp { background:linear-gradient(180deg,#f5f8fc 0%,#eef3f9 100%); color:var(--ct-ink); }
.block-container { max-width:1500px; padding-top:1.4rem; padding-bottom:3rem; }
[data-testid="stHeader"] { background:rgba(245,248,252,.88); }
.ct-card { background:rgba(255,255,255,.96); border:1px solid var(--ct-line); border-radius:18px; padding:20px 22px; box-shadow:0 8px 26px rgba(16,36,58,.055); }
.ct-title { font-size:clamp(30px,3vw,42px); line-height:1.05; font-weight:850; letter-spacing:-1.4px; color:var(--ct-ink); }
.ct-sub { color:var(--ct-muted); font-size:15px; margin-top:7px; max-width:850px; }
.ct-label { font-size:11px; font-weight:800; color:var(--ct-muted); text-transform:uppercase; letter-spacing:1.1px; }
.ct-badge { display:inline-flex; align-items:center; gap:7px; border:1px solid #b9e3e5; background:#e9f8f7; color:#086a73; border-radius:999px; padding:6px 11px; font-size:11px; font-weight:800; letter-spacing:.6px; }
.small-muted { color:var(--ct-muted); font-size:12px; }
[data-testid="stMetric"] { background:#fff; border:1px solid var(--ct-line); border-radius:15px; padding:14px 16px; box-shadow:0 5px 18px rgba(16,36,58,.04); }
[data-testid="stTabs"] button { font-weight:700; }
[data-testid="stTabs"] button[aria-selected="true"] { color:var(--ct-teal); }
.stButton>button, .stDownloadButton>button { border-radius:11px; font-weight:700; min-height:2.65rem; }
.stButton>button[kind="primary"] { background:linear-gradient(110deg,#087f8c,#2457d6); border:0; }
[data-testid="stFileUploader"] section { border-radius:14px; border:1px dashed #9db2c8; background:#fbfdff; }
[data-testid="stAlert"] { border-radius:13px; }
@media (max-width: 700px) { .block-container { padding-left:1rem; padding-right:1rem; } .ct-card { padding:15px; } }
</style>""", unsafe_allow_html=True)

CASES = {
    "CT-2041 · Authorization mismatch": {
        "payer": "BlueShield", "carc": "197", "rarc": "N54", "amount": 5990.85,
        "deadline_days": 7, "risk": "High",
        "root_cause": "Authorization reference exists in supporting record but was not transmitted in the submitted claim version.",
        "required_documents": ["Payer denial notice", "Authorization record", "Submitted claim snapshot", "Service documentation", "Deadline source"],
        "prevention_rule": "Before submission, require a non-empty authorization reference and validate it against the authorization record.",
        "auto_conflict": "Authorization reference is present in the supporting record but absent in the submitted claim version.",
        "events": [
            ("2026-11-19 09:14", "Claim submitted", "Original claim record · v1", "neutral"),
            ("2026-11-20 14:32", "Payer response", "Synthetic denial · CARC 197 / RARC N54", "warning"),
            ("2026-11-21 10:05", "Case opened", "Evidence-first investigation created", "neutral"),
            ("2026-11-22 11:40", "Authorization located", "Demo authorization reference · AUTH-DEMO-884", "success"),
            ("Pending", "Claim field comparison", "Reviewer must compare submitted authorization field", "pending"),
            ("Pending", "Action decision", "Correction or appeal · human approval required", "pending"),
        ],
        "versions": [
            ("v1 · Submitted", "Authorization reference: blank", "Submitted 2026-11-19"),
            ("v2 · Proposed draft", "Authorization reference: AUTH-DEMO-884", "Not submitted · reviewer draft"),
        ],
    },
    "CT-2032 · Documentation gap": {
        "payer": "Aetna", "carc": "16", "rarc": "M15", "amount": 2840.00,
        "deadline_days": 12, "risk": "Medium",
        "root_cause": "Supporting documentation may not establish the billed service; payer-specific remark must be reviewed.",
        "required_documents": ["Payer denial notice", "Clinical/service documentation", "Claim snapshot", "Coding justification", "Deadline source"],
        "prevention_rule": "Before submission, require linked clinical documentation for the billed service and validate coding justification.",
        "auto_conflict": "Supporting service documentation is available, but the submitted claim snapshot does not reference it.",
        "events": [
            ("2026-11-18 08:55", "Claim submitted", "Original claim record · v1", "neutral"),
            ("2026-11-19 16:20", "Payer response", "Synthetic denial · CARC 16 / RARC M15", "warning"),
            ("2026-11-20 09:10", "Case opened", "Document inventory created", "neutral"),
            ("2026-11-22 13:30", "Supporting record attached", "Demo attachment · page 2", "success"),
            ("Pending", "Remark-code verification", "Reviewer must verify payer-specific remark", "pending"),
            ("Pending", "Action decision", "Missing information or appeal · human approval required", "pending"),
        ],
        "versions": [
            ("v1 · Submitted", "Supporting detail not attached", "Submitted 2026-11-18"),
            ("v2 · Proposed draft", "Supporting record added to review packet", "Not submitted · reviewer draft"),
        ],
    },
    "CT-2018 · Eligibility mismatch": {
        "payer": "UnitedHealth", "carc": "27", "rarc": "N28", "amount": 1275.50,
        "deadline_days": 3, "risk": "High",
        "root_cause": "Coverage or eligibility status may have changed before the date of service; eligibility evidence is incomplete.",
        "required_documents": ["Payer denial notice", "Eligibility response", "Insurance card / coverage record", "Date-of-service evidence", "Deadline source"],
        "prevention_rule": "Before submission, verify active coverage for the exact date of service and retain the eligibility response.",
        "auto_conflict": "Coverage evidence is incomplete for the billed date of service; eligibility response and date-of-service record must be reconciled.",
        "events": [
            ("2026-11-24 10:02", "Claim submitted", "Original claim record · v1", "neutral"),
            ("2026-11-25 18:41", "Payer response", "Synthetic denial · CARC 27 / RARC N28", "warning"),
            ("2026-11-26 09:15", "Case opened", "Deadline is near; priority escalated", "warning"),
            ("Pending", "Eligibility evidence review", "Reviewer must verify coverage on date of service", "pending"),
            ("Pending", "Action decision", "Correction, appeal, or escalation · human approval required", "pending"),
        ],
        "versions": [
            ("v1 · Submitted", "Coverage status not evidenced", "Submitted 2026-11-24"),
            ("v2 · Proposed draft", "Eligibility evidence requested", "Not submitted · reviewer draft"),
        ],
    },
}

DENIAL_CODES = {
    "16": {
        "title": "Claim lacks information or has a submission/billing error",
        "plain_english": "Payer says required claim information may be missing, invalid, or incomplete.",
        "common_evidence": ["Denial notice", "Claim snapshot", "Supporting documentation", "Payer remark details"],
        "reason": "Documentation gap", "rule_type": "docs", "risk": "Medium",
        "root_cause": "Required claim information or supporting documentation may be missing, invalid, or incomplete.",
        "prevention": "Before submission, require linked supporting documentation and validate the coding justification.",
    },
    "252": {
        "title": "An attachment or other documentation is required to adjudicate this claim",
        "plain_english": "Payer says additional documentation or an attachment must accompany the claim.",
        "common_evidence": ["Denial notice", "Requested attachment / documentation", "Claim snapshot", "Payer remark details"],
        "reason": "Documentation gap", "rule_type": "docs", "risk": "Medium",
        "root_cause": "Payer requested an attachment or documentation that was not included with the submitted claim.",
        "prevention": "Before submission, attach the required documentation and confirm the payer's attachment requirements for this service.",
    },
    "197": {
        "title": "Precertification / authorization / notification absent",
        "plain_english": "Payer says required prior authorization was not present on the claim.",
        "common_evidence": ["Denial notice", "Authorization record", "Claim snapshot", "Service documentation"],
        "reason": "Authorization mismatch", "rule_type": "auth", "risk": "High",
        "root_cause": "Authorization evidence may exist in the supporting record but was not transmitted or matched in the submitted claim.",
        "prevention": "Before submission, require a non-empty authorization reference and validate it against the authorization record.",
    },
    "15": {
        "title": "Authorization number missing, invalid, or does not apply to the billed service/provider",
        "plain_english": "Payer says the authorization number is missing, invalid, or not valid for this service or provider.",
        "common_evidence": ["Denial notice", "Authorization record", "Claim snapshot", "Provider / service match"],
        "reason": "Authorization mismatch", "rule_type": "auth", "risk": "High",
        "root_cause": "Authorization number may be missing, mistyped, or issued for a different service or provider.",
        "prevention": "Before submission, require a non-empty authorization reference and validate it against the authorization record.",
    },
    "27": {
        "title": "Expenses incurred after coverage terminated",
        "plain_english": "Payer says coverage was not active for the billed date of service.",
        "common_evidence": ["Denial notice", "Eligibility response", "Coverage record", "Date-of-service evidence"],
        "reason": "Eligibility mismatch", "rule_type": "elig", "risk": "High",
        "root_cause": "Coverage or eligibility status may have changed before the date of service; eligibility evidence is incomplete.",
        "prevention": "Before submission, verify active coverage for the exact date of service and retain the eligibility response.",
    },
    "29": {
        "title": "The time limit for filing has expired",
        "plain_english": "Payer says the claim was received after its timely-filing limit.",
        "common_evidence": ["Denial notice", "Original submission proof / clearinghouse acceptance report", "Payer filing-limit policy", "Claim snapshot"],
        "reason": "Timely filing", "rule_type": "timely", "risk": "High",
        "root_cause": "Claim may have been submitted after the payer's filing limit, or proof of earlier timely submission was not retained.",
        "prevention": "Before submission, track the payer's filing deadline and retain proof of timely submission (clearinghouse acceptance report).",
    },
    "45": {
        "title": "Charge exceeds fee schedule / maximum allowable amount",
        "plain_english": "Payer adjusted the billed charge to its allowed amount. This is often a contractual adjustment, not a true denial.",
        "common_evidence": ["Remittance advice (ERA/EOB)", "Contracted fee schedule", "Claim snapshot"],
        "reason": "Contractual adjustment", "rule_type": "coding", "risk": "Low",
        "root_cause": "Billed charge is above the contracted or allowed amount; the difference may be a routine contractual adjustment.",
        "prevention": "Before submission, verify the contracted rate and expected reimbursement so adjustments are not mistaken for denials.",
    },
    "50": {
        "title": "Not deemed a medical necessity by the payer",
        "plain_english": "Payer says the service did not meet its medical-necessity criteria.",
        "common_evidence": ["Denial notice", "Clinical documentation", "Diagnosis / procedure linkage", "Payer medical policy"],
        "reason": "Medical necessity", "rule_type": "docs", "risk": "High",
        "root_cause": "Clinical documentation may not establish medical necessity, or diagnosis-to-procedure linkage may be incomplete.",
        "prevention": "Before submission, require clinical documentation supporting medical necessity and verify diagnosis-to-procedure linkage.",
    },
    "97": {
        "title": "Payment included in the allowance for another service (bundling)",
        "plain_english": "Payer considers this service part of another billed service.",
        "common_evidence": ["Denial notice", "Claim snapshot", "Coding justification", "Modifier documentation"],
        "reason": "Coding mismatch", "rule_type": "coding", "risk": "Medium",
        "root_cause": "Service may have been bundled with another billed service; a modifier or coding justification may be missing.",
        "prevention": "Before submission, review bundling edits and modifiers and validate the coding justification.",
    },
}


SAMPLE_DENIAL_TEXT = """BLUESHIELD HEALTH PLAN - EXPLANATION OF PAYMENT (SYNTHETIC SAMPLE)
Patient Name: Jane Demo
Member ID: BSH-99812345
DOB: 04/12/1985
Address: 221 Maple Street
Phone: +1 415 555 0142
Claim status: DENIED
Billed amount: $5,990.85
CARC 197 - Precertification/authorization/notification absent
RARC N54
Reason: Authorization reference was not found on the submitted claim.
Provider note: Authorization AUTH-DEMO-884 is on file with the provider.
Email for appeals: appeals@demo-provider.example
"""


def get_case_by_key(case_key):
    if not case_key:
        return None
    if case_key in st.session_state.dynamic_cases:
        return st.session_state.dynamic_cases[case_key]
    return CASES.get(case_key)


def load_sample_text():
    st.session_state["paste_text"] = SAMPLE_DENIAL_TEXT


def attach_evidence_cb(name, method, fingerprint, doc_label):
    """Runs before the rerun, so it may safely update widget state."""
    case_key = st.session_state.get("_last_case_key")
    case = get_case_by_key(case_key)
    if not case:
        st.session_state["attach_msg"] = ("warning", "Select an investigation case first.")
        return
    claim_id = case_key.split(" · ")[0]
    st.session_state.case_evidence_files.setdefault(claim_id, []).append(
        {"name": name, "method": method, "fingerprint": fingerprint}
    )
    docs = case["required_documents"]
    if doc_label in docs:
        status_key = f"evidence_{claim_id}_{docs.index(doc_label)}"
        if st.session_state.get(status_key, "Not checked") == "Not checked":
            st.session_state[status_key] = "Located"
    st.session_state["attach_msg"] = (
        "success",
        f"Attached to case {claim_id}. '{doc_label}' is now marked Located - "
        "open the Evidence Truth Check and set it to Verified after your review.",
    )


def build_letter(case, claim_id, decision, status_map, deadline_date, days_left, attached):
    """Template-based draft letter. No AI model and no PHI: patient fields stay as placeholders."""
    is_appeal = decision == "Prepare appeal draft"
    title = DENIAL_CODES.get(case["carc"], {}).get("title", "Denial under investigation")
    verified_items = [d for d, st_ in status_map.items() if st_ == "Verified"]
    pending_items = [f"{d} ({st_})" for d, st_ in status_map.items() if st_ != "Verified"]

    L = [
        "DRAFT FOR AUTHORIZED HUMAN REVIEW - NOT SUBMITTED",
        "",
        "[Provider / Practice Name]",
        "[Provider Address] | [Phone] | [Tax ID / NPI]",
        "",
        f"Date: {date.today():%d %B %Y}",
        f"To: {case['payer']} - {'Appeals' if is_appeal else 'Claims Correction'} Department",
        f"Re: {'Request for reconsideration' if is_appeal else 'Corrected claim / additional information'} - Claim {claim_id}",
        f"Denial code: CARC {case['carc']} / RARC {case['rarc']} - {title}",
        f"Billed amount: ${case['amount']:,.2f}",
        "Patient name / Member ID / Date of service: [enter manually in your secure system]",
        f"Deadline on file: {deadline_date:%d %B %Y} ({days_left} days from today)",
        "",
        "Dear Claims Review Team,",
        "",
    ]
    if is_appeal:
        L.append("We respectfully request reconsideration of the claim referenced above, which was denied under the code shown.")
    else:
        L.append("We are submitting corrected claim information for the claim referenced above, which was denied under the code shown.")
    L += ["", "Summary of issue (reviewer to confirm before sending):", f"  {case['root_cause']}", "",
          "Evidence reviewed and verified by our team:"]
    L += [f"  - {d}" for d in verified_items] or ["  - [No evidence items marked Verified yet]"]
    if pending_items:
        L += ["", "Evidence still pending (resolve before sending):"] + [f"  - {d}" for d in pending_items]
    if attached:
        L += ["", "Enclosed supporting files:"] + [f"  - {f['name']}" for f in attached]
    L.append("")
    if is_appeal:
        L.append("Based on the evidence above, we ask that the denial be reviewed and the claim reprocessed. "
                 "Please let us know if any additional documentation is required.")
    else:
        change = case["versions"][1][1] if len(case.get("versions", [])) > 1 else "see enclosed documentation"
        L.append(f"Proposed correction: {change}. Please reprocess the claim with this information.")
    L += ["", "Sincerely,", "[Name, Title]", "[Contact details]", "",
          "---",
          "Template-generated draft (no AI model, no PHI). Requires review and approval by an authorized human before use."]
    return "\n".join(L)


STATUS_OPTIONS = ["Not checked", "Located", "Verified", "Missing", "Conflict"]

def render_read_aloud(text_to_read, lang_name):
    """Browser-native speech. Audio stays in the user's browser (no server, no API)."""
    safe_text = json.dumps(str(text_to_read)[:5000], ensure_ascii=False).replace("</", "<\\/")
    locale = LOCALE_MAP.get(lang_name, "en-IN")
    template = """
    <div style="font-family:sans-serif">
      <div style="display:flex;gap:8px;align-items:center;margin:4px 0 4px">
        <button id="ct-speak" style="background:#12314a;color:white;border:0;border-radius:8px;padding:9px 14px;cursor:pointer">
          🔊 Read aloud / सुनकर पढ़ें
        </button>
        <button id="ct-stop" style="background:#e8eef4;color:#12314a;border:0;border-radius:8px;padding:9px 14px;cursor:pointer">
          ■ Stop
        </button>
      </div>
      <div id="ct-status" style="font-size:12px;color:#718398;min-height:16px"></div>
    </div>
    <script>
    (function () {
      var TEXT = __TEXT__;
      var LOCALE = __LOCALE__;
      var statusEl = document.getElementById('ct-status');
      var synth = window.speechSynthesis;
      function say(msg) { statusEl.textContent = msg; }

      function voicesReady() {
        return new Promise(function (resolve) {
          var v = synth.getVoices();
          if (v.length) { resolve(v); return; }
          var done = false;
          function finish() { if (!done) { done = true; resolve(synth.getVoices()); } }
          synth.addEventListener('voiceschanged', finish, { once: true });
          setTimeout(finish, 1500);
        });
      }
      function norm(l) { return (l || '').toLowerCase().replace('_', '-'); }
      function pickVoice(voices, locale) {
        var want = norm(locale), base = want.split('-')[0];
        var exact = voices.filter(function (v) { return norm(v.lang) === want; });
        var same = voices.filter(function (v) { return norm(v.lang).split('-')[0] === base; });
        var pool = exact.length ? exact : same;
        if (!pool.length) return null;
        var natural = pool.filter(function (v) { return /natural|online/i.test(v.name); });
        return natural.length ? natural[0] : pool[0];
      }
      function chunks(text) {
        var parts = text.replace(/\\s+/g, ' ').match(/[^.!?।]+[.!?।]*/g) || [text];
        var out = [], cur = '';
        parts.forEach(function (p) {
          if ((cur + p).length > 200 && cur) { out.push(cur.trim()); cur = p; } else { cur += p; }
        });
        if (cur.trim()) out.push(cur.trim());
        return out;
      }

      document.getElementById('ct-speak').onclick = async function () {
        if (!synth || typeof SpeechSynthesisUtterance === 'undefined') {
          say('This browser cannot read aloud. Please use Chrome or Edge.');
          return;
        }
        synth.cancel();
        say('Loading voice...');
        var voices = await voicesReady();
        if (!voices.length) {
          say('No speech voice found on this device. Check Windows Settings > Time & language > Speech.');
          return;
        }
        var voice = pickVoice(voices, LOCALE);
        if (!voice) {
          say('No ' + LOCALE + ' voice installed - using a default voice. Add one in Windows Settings > Time & language > Speech, or use Edge.');
          voice = pickVoice(voices, 'en-IN') || pickVoice(voices, 'en-US') || voices[0];
        }
        // Small delay: calling speak() right after cancel() is silently dropped in Chrome.
        setTimeout(function () {
          var list = chunks(TEXT);
          list.forEach(function (c, i) {
            var u = new SpeechSynthesisUtterance(c);
            if (voice) { u.voice = voice; u.lang = voice.lang; }
            u.rate = 0.95;
            u.onstart = function () { if (i === 0) say('Speaking' + (voice ? ' · ' + voice.name : '') + ' ...'); };
            u.onend = function () { if (i === list.length - 1) say(''); };
            u.onerror = function (e) {
              if (e.error !== 'canceled' && e.error !== 'interrupted') say('Speech error: ' + e.error);
            };
            synth.speak(u);
          });
          synth.resume();
        }, 150);
      };
      document.getElementById('ct-stop').onclick = function () { if (synth) { synth.cancel(); } say(''); };
    })();
    </script>
    """
    html = template.replace("__TEXT__", safe_text).replace("__LOCALE__", json.dumps(locale))
    # Streamlit 1.40.x compatibility: use the supported components.html API.
    if components is not None:
        components.html(html.strip(), height=85)
    else:
        st.caption("Read-aloud is unavailable because Streamlit components could not be loaded.")


col_lang, col_title = st.columns([1, 5])
with col_lang:
    st.session_state.language = st.selectbox(
        "Language",
        ["English", "Hindi", "Marathi"],
        index=["English", "Hindi", "Marathi"].index(st.session_state.language),
        label_visibility="collapsed",
    )
    T = LANG[st.session_state.language]
with col_title:
    st.markdown(
        "<div style='display:flex;align-items:center;gap:12px'>"
        "<svg width='42' height='42' viewBox='0 0 48 48' role='img' aria-label='ClaimTrace original mark'>"
        "<path d='M7 31 L18 17 L29 29 L41 11' fill='none' stroke='#147d92' stroke-width='3.5' stroke-linecap='round' stroke-linejoin='round'/>"
        "<circle cx='7' cy='31' r='4' fill='#12314a'/><circle cx='18' cy='17' r='4' fill='#147d92'/>"
        "<circle cx='29' cy='29' r='4' fill='#12314a'/><circle cx='41' cy='11' r='4' fill='#147d92'/>"
        "<path d='M28 39 H42' stroke='#e2a33a' stroke-width='3' stroke-linecap='round'/></svg>"
        f"<div><div style='display:flex;align-items:center;gap:10px;flex-wrap:wrap'><div class='ct-title'>{T['app_title']}</div><span class='ct-badge'>✦ 2026 EDITION · v{APP_VERSION}</span></div>"
        f"<div class='ct-sub'>{T['app_subtitle']}</div></div></div>",
        unsafe_allow_html=True,
    )

st.caption(
    "Synthetic hackathon demo · No real claims, PHI, payer submissions, coverage decisions, "
    "or legal/medical advice."
)
render_read_aloud(
    f"{T['app_title']}. {T['app_subtitle']}. " + " ".join(T["nav"]),
    st.session_state.language,
)

tabs = st.tabs(T["nav"])

# =========================================================================
# TAB 0 · Investigation workspace
# =========================================================================
with tabs[0]:
    st.markdown("### " + T["sec_investigation"])

    # IMPROVEMENT 2 · dynamic cases appear alongside the built-in cases
    all_case_keys = list(CASES.keys()) + list(st.session_state.dynamic_cases.keys())
    _pending = st.session_state.pop("_pending_case", None)
    if _pending in all_case_keys:
        st.session_state["case_select"] = _pending
    case_key = st.selectbox("Choose investigation", all_case_keys, key="case_select")
    is_dynamic = case_key in st.session_state.dynamic_cases
    case = st.session_state.dynamic_cases[case_key] if is_dynamic else CASES[case_key]
    claim_id = case_key.split(" · ")[0]
    st.session_state["_last_case_key"] = case_key

    if is_dynamic:
        st.caption(f"🆕 Live case created in this session · source: {case.get('source', 'pasted denial text')}")

    # IMPROVEMENT 6 · deadline defaults to today + case deadline_days
    default_deadline = date.today() + timedelta(days=int(case.get("deadline_days", 7)))
    deadline_date = st.date_input(
        T["deadline"],
        value=default_deadline,
        help="Set the actual correction or appeal deadline from the denial notice.",
    )
    days_left = (deadline_date - date.today()).days

    if days_left < 0:
        deadline_status = "Overdue"
        deadline_color = "red"  # status label only; Streamlit metric delta_color uses normal/inverse/off
    elif days_left <= 3:
        deadline_status = "Urgent"
        deadline_color = "orange"
    else:
        deadline_status = "On track"
        deadline_color = "green"

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Claim amount", f"${case['amount']:,.2f}")
    m2.metric("Denial code", f"CARC {case['carc']} · RARC {case['rarc']}")
    m3.metric(T["deadline"], f"{days_left} days", delta=deadline_status, delta_color="off")
    m4.metric(T["risk"], case["risk"])

    st.markdown("#### " + T["sec_root"])
    st.info(
        f"**{T['root_cause']}:** {case['root_cause']}\n\n"
        f"**{T['prevention']}:** {case['prevention_rule']}"
    )

    st.error(f"**Automatic conflict detected:** {case['auto_conflict']}")

    st.markdown("#### " + T["sec_black"])
    for event_date, title, detail, state in case["events"]:
        icon = {"success": "●", "warning": "●", "pending": "○", "neutral": "●"}.get(state, "○")
        color = {
            "success": "#13866b",
            "warning": "#c47b18",
            "pending": "#8797a8",
            "neutral": "#3a7593",
        }.get(state, "#8797a8")
        st.markdown(
            f"<div style='display:flex;gap:12px;padding:8px 0;border-bottom:1px solid #e8eef4'>"
            f"<div style='min-width:130px;color:#718398;font-size:12px'>{event_date}</div>"
            f"<div style='color:{color};font-size:12px'>{icon}</div>"
            f"<div style='flex:1'><b style='color:#20374f'>{title}</b>"
            f"<div style='color:#75879a;font-size:12px'>{detail}</div></div></div>",
            unsafe_allow_html=True,
        )

    # IMPROVEMENT 3 · uploaded documents attached to this case are shown here
    attached = st.session_state.case_evidence_files.get(claim_id, [])
    if attached:
        st.markdown("#### Attached evidence (this session)")
        for f in attached:
            st.markdown(
                f"- 📎 `{f['name']}` · {f['method']} · fingerprint `{f['fingerprint']}`"
            )

    st.markdown("#### " + T["sec_evidence"])
    status_map = {}
    for i, doc in enumerate(case["required_documents"]):
        key = f"evidence_{claim_id}_{i}"
        if key not in st.session_state:
            st.session_state[key] = "Not checked"
        a, b = st.columns([2, 1])
        a.markdown(f"**{doc}**")
        status_map[doc] = b.selectbox(
            "Status", STATUS_OPTIONS, key=key, label_visibility="collapsed"
        )

    verified = sum(v == "Verified" for v in status_map.values())
    conflicts = sum(v == "Conflict" for v in status_map.values())
    missing = sum(v == "Missing" for v in status_map.values())
    unchecked = sum(v == "Not checked" for v in status_map.values())

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Verified", verified)
    c2.metric("Missing", missing)
    c3.metric("Conflicts", conflicts)
    c4.metric("Not checked", unchecked)

    if conflicts or days_left < 0:
        st.error("HOLD FOR INVESTIGATION · Conflicting evidence or overdue deadline exists.")
    elif missing or days_left <= 3:
        st.warning("PRIORITY ACTION · Missing evidence or urgent deadline requires review.")
    elif unchecked:
        st.info("REVIEW INCOMPLETE · Continue source review.")
    elif verified == len(status_map):
        st.success("CHECKLIST COMPLETE · Human approval still required.")

    st.markdown("#### " + T["sec_versions"])
    st.dataframe(
        pd.DataFrame(case["versions"], columns=["Version", "Field / change", "State"]),
        hide_index=True,
        use_container_width=True,
    )

    st.markdown("#### " + T["sec_decision"])
    decision = st.selectbox(
        "Reviewer decision",
        [
            "No decision yet",
            "Request missing evidence",
            "Resolve evidence conflict",
            "Prepare correction draft",
            "Prepare appeal draft",
            "Escalate to supervisor",
        ],
    )
    reviewer_note = st.text_area(
        "Reviewer note",
        placeholder="Add a factual, non-PHI note for the audit trail.",
    )
    approve = st.checkbox(
        "I confirm this decision is based on reviewed evidence and requires authorized human approval."
    )

    if st.button(T["save"], type="primary"):
        if not approve:
            st.warning("Please confirm human review before saving a decision record.")
        else:
            record = {
                "case_id": claim_id,
                "payer": case["payer"],
                "denial_code": case["carc"],
                "rarc_code": case["rarc"],
                "amount_usd": case["amount"],
                "deadline_date": str(deadline_date),
                "days_left": days_left,
                "evidence_status": status_map,
                "reviewer_decision": decision,
                "reviewer_note": redact_phi(reviewer_note),
                "decision_authority": "Authorized human reviewer",
                "ai_role": "Investigation support only",
                "data_label": "Synthetic hackathon case",
                "saved_at_utc": now_utc().isoformat(),
            }
            st.session_state.setdefault("audit_log", []).append(record)
            st.success(
                "Decision saved to in-session audit trail. No external system was contacted."
            )

    if st.session_state.get("audit_log"):
        st.markdown("#### Audit trail")
        st.dataframe(
            pd.DataFrame(st.session_state["audit_log"])[
                ["case_id", "denial_code", "reviewer_decision", "decision_authority", "saved_at_utc"]
            ],
            hide_index=True,
            use_container_width=True,
        )

        audit_packet = {
            "project": "ClaimTrace",
            "generated_at_utc": now_utc().isoformat(),
            "privacy_notice": "PHI-like values are masked; this packet is for demo review only.",
            "records": st.session_state["audit_log"],
        }

        st.download_button(
            "Download investigation audit packet",
            data=json.dumps(audit_packet, indent=2),
            file_name=f"claimtrace_audit_{claim_id}.json",
            mime="application/json",
            help="Downloads a privacy-safe, reviewer-approved investigation record.",
        )

    if decision in ("Prepare correction draft", "Prepare appeal draft"):
        st.markdown("#### " + T["sec_letter"])
        if conflicts:
            st.warning("Evidence conflicts exist. Resolve them before sending anything.")
        elif verified < len(status_map):
            st.info("Not all evidence is Verified yet. The draft lists pending items; do not send until reviewed.")
        letter_text = build_letter(case, claim_id, decision, status_map, deadline_date, days_left, attached)
        letter_key = f"letter_{claim_id}_{decision}_{file_fingerprint(letter_text.encode())}"
        st.text_area("Editable draft (template-based, no PHI)", value=letter_text, height=380, key=letter_key)
        st.download_button(
            "Download draft letter (.txt)",
            data=st.session_state.get(letter_key, letter_text),
            file_name=f"claimtrace_{'appeal' if decision == 'Prepare appeal draft' else 'correction'}_{claim_id}.txt",
            mime="text/plain",
        )
        st.caption("Template only - no AI model used. Add patient details manually in your secure system. Nothing is submitted anywhere.")

# =========================================================================
# TAB 1 · Denial intelligence
# =========================================================================
with tabs[1]:
    st.markdown("### Denial intelligence")
    _flash = st.session_state.pop("_flash", None)
    if _flash:
        st.success("✅ " + _flash + " The new case is now selected there.")

    col_a, col_b = st.columns([1, 1])
    with col_a:
        code_sel = st.selectbox("CARC code", list(DENIAL_CODES.keys()))
        info = DENIAL_CODES[code_sel]
        st.markdown(f"**{info['title']}**")
        st.info(info["plain_english"])
        st.markdown("**Common evidence to collect**")
        for d in info["common_evidence"]:
            st.markdown(f"- {d}")

    with col_b:
        st.markdown("#### Paste-to-case analysis")
        _b1, _b2 = st.columns(2)
        _b1.button(T["load_sample"], on_click=load_sample_text)
        _b2.button("🗑 Clear text box", on_click=lambda: st.session_state.update(paste_text=""))
        if st.session_state.get("_voice_text_pending"):
            _spoken = st.session_state.pop("_voice_text_pending")
            _existing = st.session_state.get("paste_text", "")
            st.session_state["paste_text"] = _existing + ("\n" if _existing else "") + _spoken
        user_text = st.text_area(
            "Paste denial or claim notes",
            placeholder=T["paste_placeholder"],
            height=170,
            key="paste_text",
        )
        st.markdown("**Voice typing / बोलकर लिखें**")
        st.caption(
            "Speak in a quiet place, one clear sentence at a time (max ~2 minutes). "
            "Do not dictate real patient names, IDs, dates of birth, or other private health information."
        )
        _voice_flash = st.session_state.pop("_voice_flash", None)
        if _voice_flash:
            st.success(_voice_flash)

        VOICE_LANG_OPTIONS = {
            "Same as app language": None,
            "English (India)": "en-IN",
            "Hinglish (Roman script)": "en-IN",
            "Hindi (Devanagari)": "hi-IN",
        }
        voice_choice = st.selectbox("Speaking language", list(VOICE_LANG_OPTIONS), key="voice_lang_choice")
        voice_audio = st.audio_input("Record voice to convert into text", key="voice_audio")
        allow_online_transcription = st.checkbox(
            "I agree to send this recording to Google's speech-recognition service for transcription (demo text only).",
            key="voice_transcription_consent",
        )
        if voice_audio is not None and st.button("Convert voice to text", key="voice_to_text"):
            audio_bytes = voice_audio.getvalue()
            audio_sig = file_fingerprint(audio_bytes)
            if not allow_online_transcription:
                st.warning("Please give consent before online transcription.")
            elif not SPEECH_TO_TEXT_AVAILABLE:
                st.error(
                    "Voice typing needs the SpeechRecognition package. Run: "
                    "pip install -r requirements.txt  (Python 3.13+ also needs audioop-lts). "
                    f"Details: {SPEECH_IMPORT_ERROR}"
                )
            elif audio_sig == st.session_state.get("_last_voice_sig"):
                st.info("This recording was already added to the text box. Record again to add more.")
            else:
                _duration = wav_duration_seconds(audio_bytes)
                if _duration is not None and _duration > 120:
                    st.warning("Recording is longer than 2 minutes - only the first 2 minutes will be converted.")
                recognition_locale = VOICE_LANG_OPTIONS[voice_choice] or LOCALE_MAP.get(st.session_state.language, "en-IN")
                try:
                    with st.spinner("Converting voice to text..."):
                        recognized_text = clean_transcript(transcribe_wav(audio_bytes, recognition_locale))
                except sr.RequestError as net_error:
                    st.error(f"Could not reach Google's speech service. Check your internet connection and try again. ({net_error})")
                except Exception as voice_error:
                    st.error(f"Could not read this recording: {voice_error}")
                else:
                    if not recognized_text:
                        st.warning("No clear speech was detected. Speak a little louder and closer to the microphone, then try again.")
                    else:
                        st.session_state["_last_voice_sig"] = audio_sig
                        st.session_state["_voice_text_pending"] = recognized_text
                        st.session_state["_voice_flash"] = f"Voice converted and added to the text box: “{recognized_text[:120]}”. Review it before analysis."
                        st.rerun()

        if st.button(T["analyze"], type="primary"):
            if not user_text.strip():
                st.warning("Paste denial text first, or load the sample letter.")
            else:
                extracted = extract_denial_fields(user_text)
                st.session_state["extracted_case"] = extracted

        if st.session_state.get("extracted_case"):
            extracted = st.session_state["extracted_case"]
            st.success("Denial structured into an investigation-ready case.")

            e1, e2, e3 = st.columns(3)
            e1.metric("CARC", extracted["carc"])
            e2.metric("RARC", extracted["rarc"])
            e3.metric("Amount", f"${extracted['amount']}" if extracted["amount"] != "Not detected" else "Not detected")

            st.markdown("**Detected details**")
            st.markdown(
                f"- Payer: **{extracted['payer']}**\n"
                f"- Authorization reference: **{extracted['authorization']}**\n"
                f"- Priority risk: **{extracted['risk']}**"
            )

            st.markdown("**Likely root cause**")
            st.info(extracted["root_cause"])
            render_read_aloud(
                "Likely root cause. " + extracted["root_cause"] +
                ". Proposed prevention rule. " + extracted["prevention_rule"],
                st.session_state.language,
            )

            st.markdown("**Proposed prevention rule**")
            st.success(extracted["prevention_rule"])

            st.markdown("**PHI-masked denial text**")
            st.text_area(
                "Masked output",
                value=extracted["masked_text"],
                height=130,
                disabled=True,
            )

            # IMPROVEMENT 2 · promote the extracted case into Investigation
            if st.button("➕ Add to Investigation workspace", type="primary"):
                _sig = ("paste", hashlib.sha256(extracted["masked_text"].encode()).hexdigest()[:12])
                _seen = st.session_state.setdefault("_case_sigs", {})
                if _sig in _seen and _seen[_sig] in st.session_state.dynamic_cases:
                    st.info("This denial was already added. Opening the existing case.")
                    st.session_state["_pending_case"] = _seen[_sig]
                else:
                    new_case = build_dynamic_case(extracted, source_label="Pasted denial text")
                    new_key = f"{new_case['case_id']} · {new_case['payer']} · CARC {new_case['carc']}"
                    st.session_state.dynamic_cases[new_key] = new_case
                    _seen[_sig] = new_key
                    st.session_state["_pending_case"] = new_key
                st.session_state["_flash"] = "Case ready - see the Investigation tab."
                st.rerun()

        st.markdown("#### Document upload")
        uploaded = st.file_uploader(
            T["upload"],
            type=list(ALLOWED_UPLOAD_TYPES),
            help=T["upload_help"],
        )
        if uploaded:
            ext = uploaded.name.rsplit(".", 1)[-1].lower() if "." in uploaded.name else ""
            if ext not in ALLOWED_UPLOAD_TYPES:
                st.error("Unsupported file type. Upload only PDF, PNG, JPG, or JPEG.")
            elif uploaded.size > MAX_UPLOAD_MB * 1024 * 1024:
                st.error(f"File exceeds the {MAX_UPLOAD_MB} MB limit.")
            else:
                content = uploaded.getvalue()
                st.success(
                    f"Accepted in memory: `{safe_filename(uploaded.name)}` · "
                    f"Type: `{ext.upper()}` · Anonymous fingerprint: `{file_fingerprint(content)}`"
                )
                st.caption(
                    "The file is processed only within this demo session. "
                    "No persistent storage or external transmission is performed by this prototype."
                )

                # IMPROVEMENT 1 · extract text (OCR / PDF text layer) and analyze it
                doc_text, method = extract_text_from_upload(content, ext)
                if doc_text.strip():
                    st.markdown(f"**Extracted text** · method: `{method}`")
                    masked_doc = redact_phi(doc_text)
                    st.text_area(
                        "Extracted (PHI-masked)",
                        value=masked_doc[:4000],
                        height=150,
                        disabled=True,
                    )
                    doc_fields = extract_denial_fields(doc_text)
                    st.markdown("**Auto-structured from document**")
                    d1, d2, d3 = st.columns(3)
                    d1.metric("CARC", doc_fields["carc"])
                    d2.metric("RARC", doc_fields["rarc"])
                    d3.metric("Risk", doc_fields["risk"])
                    if st.button("➕ Create case from this document", key="doc_to_case"):
                        _sig = ("doc", file_fingerprint(content))
                        _seen = st.session_state.setdefault("_case_sigs", {})
                        if _sig in _seen and _seen[_sig] in st.session_state.dynamic_cases:
                            st.session_state["_pending_case"] = _seen[_sig]
                        else:
                            new_case = build_dynamic_case(doc_fields, source_label=f"Uploaded file · {safe_filename(uploaded.name)}")
                            new_key = f"{new_case['case_id']} · {new_case['payer']} · CARC {new_case['carc']}"
                            st.session_state.dynamic_cases[new_key] = new_case
                            _seen[_sig] = new_key
                            st.session_state["_pending_case"] = new_key
                        st.session_state["_flash"] = "Case ready - see the Investigation tab."
                        st.rerun()
                else:
                    st.info(f"No text could be extracted ({method}). For images, ensure Tesseract OCR is installed on the demo machine.")

                # IMPROVEMENT 12 · attach works even when no text could be extracted
                _cur_case = get_case_by_key(st.session_state.get("_last_case_key"))
                _doc_options = _cur_case["required_documents"] if _cur_case else []
                if _doc_options:
                    attach_doc = st.selectbox("This document is evidence for:", _doc_options, key="attach_doc_type")
                    st.button(
                        "📎 Attach as evidence to current investigation",
                        key="doc_attach",
                        on_click=attach_evidence_cb,
                        args=(safe_filename(uploaded.name), method, file_fingerprint(content), attach_doc),
                    )
                else:
                    st.info("Select an investigation case first, then attach this document as evidence.")
                _msg = st.session_state.pop("attach_msg", None)
                if _msg:
                    getattr(st, _msg[0])(_msg[1])

    st.markdown("#### " + T["sec_readiness"])
    readiness = max(0, min(100, int((verified / max(1, len(case["required_documents"]))) * 100)))
    st.progress(readiness / 100)
    st.metric("Evidence readiness", f"{readiness}%")
    st.caption(
        "This is an evidence-completeness indicator, not a prediction of appeal approval, "
        "coverage, medical necessity, or legal outcome."
    )

# =========================================================================
# TAB 2 · Analytics  (IMPROVEMENT 4 · live session data + synthetic baseline)
# =========================================================================
with tabs[2]:
    st.markdown("### " + T["sec_analytics"])

    baseline = pd.DataFrame([
        {"Denial reason": "Authorization mismatch", "Cases": 18, "Amount at risk": 48250.00, "Preventable": "High"},
        {"Denial reason": "Documentation gap", "Cases": 14, "Amount at risk": 31600.00, "Preventable": "Medium"},
        {"Denial reason": "Eligibility mismatch", "Cases": 9, "Amount at risk": 12750.50, "Preventable": "High"},
        {"Denial reason": "Coding mismatch", "Cases": 7, "Amount at risk": 9400.00, "Preventable": "Medium"},
    ])

    reason_map = {code: info["reason"] for code, info in DENIAL_CODES.items()}

    live_rows = []
    for k, c in st.session_state.dynamic_cases.items():
        live_rows.append({
            "Denial reason": reason_map.get(c["carc"], f"Other (CARC {c['carc']})"),
            "Cases": 1,
            "Amount at risk": c["amount"],
        })

    base_numeric = baseline[["Denial reason", "Cases", "Amount at risk"]]
    if live_rows:
        live_df = pd.DataFrame(live_rows).groupby("Denial reason", as_index=False).sum()
        analytics = pd.concat([base_numeric, live_df], ignore_index=True)
        analytics = analytics.groupby("Denial reason", as_index=False).sum()
        st.success(f"🔴 LIVE · {len(live_rows)} live case(s) merged into analytics.")
    else:
        analytics = base_numeric
        st.info("Analytics below show the synthetic baseline. Create live cases from the Denial Intelligence tab to see session data merged in.")

    a1, a2, a3 = st.columns(3)
    a1.metric("Total cases", int(analytics["Cases"].sum()))
    a2.metric("Amount at risk", f"${analytics['Amount at risk'].sum():,.2f}")
    a3.metric("Decisions saved (session)", len(st.session_state.get("audit_log", [])))

    st.bar_chart(analytics.set_index("Denial reason")["Cases"])
    st.dataframe(analytics, hide_index=True, use_container_width=True)

    st.markdown("#### Prevention rules created")
    if st.session_state.get("prevention_rules"):
        st.dataframe(
            pd.DataFrame(st.session_state["prevention_rules"]),
            hide_index=True,
            use_container_width=True,
        )
    else:
        st.info("No prevention rule has been created in this session yet.")

    st.caption("Uses the case currently selected in the Investigation tab.")
    if st.button("Create prevention rule from current case", type="primary"):
        rule = {
            "case_id": claim_id,
            "denial_code": case["carc"],
            "rule": case["prevention_rule"],
            "created_at_utc": now_utc().isoformat(),
            "status": "Active · human-approved governance required",
        }
        existing_rules = st.session_state.setdefault("prevention_rules", [])
        if any(r["case_id"] == claim_id for r in existing_rules):
            st.info("A prevention rule for this case already exists.")
        else:
            existing_rules.append(rule)
            st.success("Prevention rule added to the in-session prevention library.")

    st.caption("Analytics combine synthetic demo data with any live cases/decisions created in this session.")

# =========================================================================
# TAB 3 · Guardrail  (IMPROVEMENT 5 · NEW pre-submission claim check)
# =========================================================================
with tabs[3]:
    st.markdown("### " + T["sec_guardrail"])
    st.caption(
        "Simulated claim-submission check. Active prevention rules from this session are "
        "enforced before a (demo) claim is allowed to proceed. Nothing is submitted anywhere."
    )

    rules = st.session_state.get("prevention_rules", [])
    if rules:
        st.markdown(f"**{len(rules)} active prevention rule(s) in this session:**")
        for r in rules:
            st.markdown(f"- `{r['case_id']}` (CARC {r['denial_code']}): {r['rule']}")
    else:
        st.warning(
            "No prevention rules are active yet. Create one in the Analytics tab "
            "(or a default authorization rule is applied below)."
        )

    st.markdown("#### Simulated claim submission")
    g1, g2 = st.columns(2)
    with g1:
        sub_auth = st.text_input("Authorization reference", placeholder="e.g. AUTH-DEMO-884 (leave blank to test the guardrail)")
        sub_docs = st.checkbox("Supporting documentation linked to claim")
        sub_timely = st.checkbox("Submitted within payer timely-filing window")
    with g2:
        sub_elig = st.checkbox("Eligibility verified for exact date of service")
        sub_coding = st.checkbox("Coding, modifiers, bundling and contracted rate reviewed")
        sub_amount = st.number_input("Claim amount (USD)", min_value=0.0, value=1000.0, step=50.0)

    if st.button("🚦 Run pre-submission guardrail check", type="primary"):
        checks = []
        active_types = {DENIAL_CODES.get(r["denial_code"], {}).get("rule_type") for r in rules} - {None}
        if not active_types:
            active_types = {"auth"}
            st.caption("No session rules yet - default authorization rule applied.")

        if "auth" in active_types:
            checks.append(("Authorization reference present & validated", bool(sub_auth.strip()),
                           "Provide a non-empty authorization reference matching the authorization record."))
        if "docs" in active_types:
            checks.append(("Supporting documentation linked", sub_docs,
                           "Link clinical/service documentation before submission."))
        if "elig" in active_types:
            checks.append(("Eligibility verified for date of service", sub_elig,
                           "Verify active coverage for the exact date of service and retain the response."))
        if "timely" in active_types:
            checks.append(("Submitted within timely-filing window", sub_timely,
                           "Confirm the payer's filing limit, submit before it, and keep the clearinghouse acceptance proof."))
        if "coding" in active_types:
            checks.append(("Coding, modifiers and bundling reviewed", sub_coding,
                           "Review bundling edits, modifiers and the contracted rate before submission."))

        failed = [c for c in checks if not c[1]]
        if failed:
            st.error(f"🛑 CLAIM GUARDED · {len(failed)} prevention rule(s) blocked this submission.")
            for name, _, fix in failed:
                st.markdown(f"- ❌ **{name}** → {fix}")
            st.caption("Fix the flagged items and re-run the check. This guardrail is what the prevention loop enforces at submission time.")
        else:
            st.success(
                f"✅ GUARDRAIL PASSED · All {len(checks)} active prevention rule(s) satisfied. "
                f"Simulated claim of ${sub_amount:,.2f} would proceed to submission (demo only — nothing is sent)."
            )
            st.balloons()

    st.info(
        "This is the payoff of the prevention loop: every investigated denial becomes a rule that "
        "blocks the same mistake at submission time — turning rework into prevention."
    )

# =========================================================================
# TAB 4 · Privacy & Trust
# =========================================================================
with tabs[4]:
    st.markdown("### Privacy & Trust")
    st.markdown("""
    <div class='ct-card'>
      <div class='ct-label'>Privacy policy</div>
      <h3>Privacy-first by design</h3>
      <p>This demo minimizes sensitive-data exposure. It does not require account creation, does not connect to a real payer, EHR, clearinghouse, or claims system, and does not submit claims or appeals.</p>
      <ul>
        <li><b>PHI masking:</b> Likely patient identifiers, dates, emails, phone numbers, MRNs, and IDs entered in text fields are masked in the interface.</li>
        <li><b>No file persistence:</b> Uploaded PDF/image files are processed in memory for validation only and are not saved to disk.</li>
        <li><b>Optional voice typing:</b> Voice recordings are sent to Google's speech-recognition service only after the user checks the consent box. Do not dictate real patient details. The app does not save the recording.</li>
        <li><b>Read aloud:</b> Uses the browser's built-in speech feature; text is not sent to a speech service by this button.</li>
        <li><b>Minimal retention:</b> Reviewer decisions and masked notes remain only in the current browser session.</li>
        <li><b>No secrets in code:</b> API keys, if added later, must be stored in Streamlit secrets or environment variables—not committed to GitHub.</li>
        <li><b>Human control:</b> The system supports investigation; it does not make coverage, coding, medical-necessity, legal, or appeal-submission decisions.</li>
      </ul>
    </div>""", unsafe_allow_html=True)

    st.warning(
        "**Disclaimer:** ClaimTrace is a synthetic hackathon prototype. It does not provide medical, "
        "legal, coding, coverage, reimbursement, or compliance advice. It does not verify real payer "
        "rules, appeal deadlines, clinical necessity, or claim accuracy. All decisions require review "
        "by an authorized human professional."
    )

    st.markdown("#### Responsible-AI principles")
    for item in [
        "Evidence before recommendation",
        "Citations and reviewer verification",
        "Explicit uncertainty and conflict handling",
        "Human approval for consequential actions",
        "Privacy minimization and no unnecessary data retention",
        "Transparent synthetic-data labeling",
    ]:
        st.markdown(f"- ✅ {item}")

# =========================================================================
# TAB 5 · About
# =========================================================================
with tabs[5]:
    st.markdown("### About ClaimTrace")
    st.markdown("""
**Problem:** Healthcare teams often lose time reconstructing why a claim was denied, locating evidence, resolving conflicting records, and preparing defensible corrections or appeals.

**Solution:** ClaimTrace creates an evidence-first investigation workspace. It structures the denial, identifies likely root causes, detects evidence conflicts, tracks deadlines, supports human-approved next actions, and converts resolved cases into prevention rules.

**What makes it different:** It is not an automated appeal generator. It emphasizes claim forensics, evidence integrity, PHI minimization, conflict detection, deadline awareness, and prevention-loop learning.

**Boundary:** This is a synthetic prototype. It does not connect to production healthcare systems and does not make medical, legal, coverage, or reimbursement decisions.
""")

    st.markdown("#### Suggested next steps")
    for item in [
        "Connect mock EHR, clearinghouse, and document-repository APIs",
        "Add ML-based field extraction on top of the current OCR + rule-based parser",
        "Add role-based access control and immutable audit storage",
        "Add payer-rule library with versioning and effective dates",
        "Add denial-risk scoring on top of the current pre-submission guardrail",
    ]:
        st.markdown(f"- {item}")

st.divider()
st.markdown(
    "<div class='small-muted'>ClaimTrace 2026 · Synthetic hackathon prototype · Not medical, legal, "
    "coding, coverage, or reimbursement advice. No real claims or appeals are submitted.</div>",
    unsafe_allow_html=True,
)

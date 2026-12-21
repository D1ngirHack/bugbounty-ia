"""CVSS v3.1 base-score calculator (FIRST specification, no external deps).

Used by the findings API to derive a consistent score from a vector and by the
PDF report to show a transparent vulnerability-scoring breakdown.
"""
import math
import re

PREFIX_RE = re.compile(r"^CVSS:3\.[01]/", re.I)
ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
ALLOWED = {
    "AV": tuple(AV), "AC": tuple(AC), "PR": tuple(PR["U"]), "UI": tuple(UI),
    "S": ("U", "C"), "C": tuple(CIA), "I": tuple(CIA), "A": tuple(CIA),
}

LABELS = {
    "es": {
        "AV": {"N": "Red", "A": "Red adyacente", "L": "Local", "P": "Físico"},
        "AC": {"L": "Baja", "H": "Alta"},
        "PR": {"N": "Ninguno", "L": "Bajo", "H": "Alto"},
        "UI": {"N": "Ninguna", "R": "Requerida"},
        "S": {"U": "Sin cambios", "C": "Cambiado"},
        "C": {"H": "Alto", "L": "Bajo", "N": "Ninguno"},
        "I": {"H": "Alto", "L": "Bajo", "N": "Ninguno"},
        "A": {"H": "Alto", "L": "Bajo", "N": "Ninguno"},
    },
    "en": {
        "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
        "AC": {"L": "Low", "H": "High"},
        "PR": {"N": "None", "L": "Low", "H": "High"},
        "UI": {"N": "None", "R": "Required"},
        "S": {"U": "Unchanged", "C": "Changed"},
        "C": {"H": "High", "L": "Low", "N": "None"},
        "I": {"H": "High", "L": "Low", "N": "None"},
        "A": {"H": "High", "L": "Low", "N": "None"},
    },
}

METRIC_NAMES = {
    "es": {
        "AV": "Vector de ataque (AV)", "AC": "Complejidad del ataque (AC)",
        "PR": "Privilegios requeridos (PR)", "UI": "Interacción de usuario (UI)",
        "S": "Alcance (S)", "C": "Confidencialidad (C)", "I": "Integridad (I)",
        "A": "Disponibilidad (A)",
    },
    "en": {
        "AV": "Attack Vector (AV)", "AC": "Attack Complexity (AC)",
        "PR": "Privileges Required (PR)", "UI": "User Interaction (UI)",
        "S": "Scope (S)", "C": "Confidentiality (C)", "I": "Integrity (I)",
        "A": "Availability (A)",
    },
}

SEVERITIES = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "none"))


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: round up to one decimal, avoiding float artifacts."""
    i = int(round(value * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def severity_of(score) -> str:
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "info"
    for threshold, name in SEVERITIES:
        if score >= threshold:
            return name
    return "none"


def parse_vector(vector: str) -> dict:
    raw = (vector or "").strip()
    if not raw:
        return {"valid": False, "error": "Vector vacío."}
    if not PREFIX_RE.match(raw):
        return {"valid": False, "error": "El vector debe empezar por CVSS:3.1/."}
    parts = raw[PREFIX_RE.match(raw).end():].split("/")
    values = {}
    for part in parts:
        if ":" not in part:
            return {"valid": False, "error": f"Componente inválido: {part}"}
        key, val = part.split(":", 1)
        key, val = key.strip().upper(), val.strip().upper()
        if key not in ALLOWED:
            return {"valid": False, "error": f"Métrica desconocida: {key}"}
        if key in values:
            return {"valid": False, "error": f"Métrica duplicada: {key}"}
        if val not in ALLOWED[key]:
            return {"valid": False, "error": f"Valor inválido para {key}: {val}"}
        values[key] = val
    missing = [k for k in ORDER if k not in values]
    if missing:
        return {"valid": False, "error": "Faltan métricas: " + ", ".join(missing)}
    return {"valid": True, "values": {k: values[k] for k in ORDER}}


def calculate(vector: str, language: str = "es") -> dict:
    """Compute base score and full breakdown from a CVSS v3.1 vector."""
    L = LABELS.get(language, LABELS["es"])
    names = METRIC_NAMES.get(language, METRIC_NAMES["es"])
    parsed = parse_vector(vector)
    if not parsed["valid"]:
        return {"valid": False, "error": parsed["error"], "vector": (vector or "").strip()}
    v = parsed["values"]
    changed = v["S"] == "C"
    c, i, a = CIA[v["C"]], CIA[v["I"]], CIA[v["A"]]
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact < 0:
        impact = 0.0
    exploitability = 8.22 * AV[v["AV"]] * AC[v["AC"]] * PR["C" if changed else "U"][v["PR"]] * UI[v["UI"]]
    if impact <= 0:
        score = 0.0
    elif changed:
        score = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        score = _roundup(min(impact + exploitability, 10))

    weights = {
        "AV": AV[v["AV"]], "AC": AC[v["AC"]],
        "PR": PR["C" if changed else "U"][v["PR"]], "UI": UI[v["UI"]],
        "S": 1.0 if changed else 0.0, "C": c, "I": i, "A": a,
    }
    metrics = [{
        "code": k,
        "name": names[k],
        "value": v[k],
        "label": L[k][v[k]],
        "weight": round(weights[k], 4),
    } for k in ORDER]
    canonical = "CVSS:3.1/" + "/".join(f"{k}:{v[k]}" for k in ORDER)
    return {
        "valid": True,
        "vector": canonical,
        "score": score,
        "severity": severity_of(score),
        "scope_changed": changed,
        "iss": round(iss, 4),
        "impact": round(impact, 4),
        "exploitability": round(exploitability, 4),
        "metrics": metrics,
        "formula": (
            "Impacto = 7.52×(ISS−0.029) − 3.25×(ISS−0.02)^15" if changed
            else "Impacto = 6.42×ISS"
        ) + "; Explotabilidad = 8.22×AV×AC×PR×UI; "
          + ("Base = redondeo_arriba(1.08×(Impacto+Explotabilidad))" if changed
             else "Base = redondeo_arriba(Impacto+Explotabilidad)"),
    }

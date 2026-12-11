"""
Proxy Benkopay (BUFALO) - reenvía llamadas desde Apps Script hacia la API de Benko
usando la IP saliente fija de Railway, que es la que se whitelistea en Benko.

Endpoints expuestos (los únicos que tu Apps Script necesita):
  POST /benko/token             -> obtiene access_token (client_credentials)
  POST /benko/transfer          -> realiza la transferencia (cashout)
  POST /paycloud/forward        -> reenvía una llamada a la API de Paycloud/Bcloud
                                   (solo hosts y paths de la allowlist de abajo)

Seguridad:
  Todas las requests deben incluir el header "X-Proxy-Secret" con un valor
  secreto compartido, para que nadie más use tu proxy sin permiso.
"""

import os
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

# ── CONFIGURACIÓN ────────────────────────────────────────────────────────────
BENKO_AUTH_URL = "https://auth.benkopay.com/oauth2/token"
BENKO_BASE_URL = "https://api.benkopay.com/cvu/v2"

# ── PAYCLOUD / BCLOUD ────────────────────────────────────────────────────────
# Bases tal cual las usa el Apps Script (ojo: una lleva "www." y la otra no).
PAYCLOUD_BASES = {
    "api": "https://paycloud.com.ar/a/api/api/",
    "multicuenta": "https://www.paycloud.com.ar/a/multicuenta/api/",
}

# Allowlist de endpoints permitidos por servicio. Aunque alguien consiguiera el
# secreto, este proxy NO puede usarse para pegarle a ninguna otra ruta de Paycloud.
# PARA AGREGAR UN ENDPOINT NUEVO: sumarlo al set del servicio que corresponda.
PAYCLOUD_PATHS_PERMITIDOS = {
    "api": {
        "Account/Token",
    },
    "multicuenta": {
        "v1/Person/ContactNotebook/Get",
        "v2/Person/ContactNotebook/Add",
        "v1/Accounts/Transactions/Add",
        "v1/Accounts/Transactions/Confirmation",
    },
}

# Solo se reenvían estos headers hacia Paycloud (comparación sin distinguir mayúsculas).
PAYCLOUD_HEADERS_PERMITIDOS = {"authorization", "x-client_id"}

# Timeouts hacia Paycloud (se pueden cambiar con variables de entorno en Railway):
#   PAYCLOUD_TIMEOUT_CONEXION_SEG: segundos para conectar (10 por defecto)
#   PAYCLOUD_TIMEOUT_SEG: segundos esperando la respuesta (120 por defecto)
# Paycloud a veces tarda más de 1 minuto y después devuelve su propio error; el proxy tiene
# que esperar lo suficiente para poder reenviarlo tal cual. Para que gunicorn no mate el
# proceso mientras espera, arrancarlo con threads (worker gthread) y --timeout alto.
# Si el proxy se rinde antes, devuelve un 502 (ReadTimeout) que NO se reprocesa solo.
PAYCLOUD_TIMEOUT_CONEXION_SEG = int(os.environ.get("PAYCLOUD_TIMEOUT_CONEXION_SEG", "10"))
PAYCLOUD_TIMEOUT_SEG = int(os.environ.get("PAYCLOUD_TIMEOUT_SEG", "120"))

# Secreto compartido entre Apps Script y este proxy.
# Configurar como variable de entorno PROXY_SECRET en Railway.
PROXY_SECRET = os.environ.get("PROXY_SECRET", "")


def _check_auth():
    """Verifica el header secreto compartido. Devuelve None si OK, o una respuesta de error."""
    if not PROXY_SECRET:
        # Si no se configuró el secreto en Railway, no dejamos pasar nada por seguridad.
        return jsonify({"success": False, "message": "PROXY_SECRET no configurado en el servidor"}), 500
    header_secret = request.headers.get("X-Proxy-Secret", "")
    if header_secret != PROXY_SECRET:
        return jsonify({"success": False, "message": "No autorizado"}), 401
    return None


@app.route("/", methods=["GET"])
def health():
    """Endpoint simple para verificar que el servicio está arriba."""
    return jsonify({"status": "ok", "service": "bufalo-benko-proxy"}), 200


@app.route("/check-ip", methods=["GET"])
def check_ip():
    """
    Diagnóstico: muestra con qué IP saliente este servicio llega a internet.
    Usar para confirmar la IP fija antes de pasarla a Benko para whitelist.
    No requiere autenticación porque no expone nada sensible.
    """
    try:
        resp = requests.get("https://api.ipify.org?format=json", timeout=10)
        return jsonify({"outbound_ip": resp.json().get("ip")}), 200
    except requests.RequestException as e:
        return jsonify({"error": str(e)}), 502


@app.route("/benko/token", methods=["POST"])
def benko_token():
    auth_error = _check_auth()
    if auth_error:
        return auth_error

    body = request.get_json(silent=True) or {}
    client_id = body.get("client_id")
    client_secret = body.get("client_secret")
    scope = body.get("scope")

    if not client_id or not client_secret or not scope:
        return jsonify({"success": False, "message": "Faltan client_id, client_secret o scope"}), 400

    try:
        import base64
        basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()

        resp = requests.post(
            BENKO_AUTH_URL,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": f"Basic {basic}",
            },
            data={"grant_type": "client_credentials", "scope": scope},
            timeout=20,
        )
        # Devolvemos el body y status code exactos de Benko, tal cual.
        return (resp.text, resp.status_code, {"Content-Type": "application/json"})
    except requests.RequestException as e:
        return jsonify({"success": False, "message": f"Error de red hacia Benko: {str(e)}"}), 502


@app.route("/benko/transfer", methods=["POST"])
def benko_transfer():
    auth_error = _check_auth()
    if auth_error:
        return auth_error

    body = request.get_json(silent=True) or {}
    access_token = body.get("access_token")
    payload = body.get("payload")  # el body completo que Apps Script ya armaba para Benko

    if not access_token or not payload:
        return jsonify({"success": False, "message": "Faltan access_token o payload"}), 400

    try:
        resp = requests.post(
            f"{BENKO_BASE_URL}/cashout/transfer",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=30,
        )
        return (resp.text, resp.status_code, {"Content-Type": "application/json"})
    except requests.RequestException as e:
        return jsonify({"success": False, "message": f"Error de red hacia Benko: {str(e)}"}), 502


@app.route("/paycloud/forward", methods=["POST"])
def paycloud_forward():
    """
    Reenvía una llamada POST a Paycloud/Bcloud desde la IP fija de este servicio.

    Body esperado (JSON):
      {
        "service": "api" | "multicuenta",   # elige la base de URL
        "path":    "Account/Token",         # debe estar en PAYCLOUD_PATHS_PERMITIDOS
        "form":    true | false,            # true => x-www-form-urlencoded, false => JSON
        "headers": {"Authorization": "...", "X-client_id": "..."},   # opcional
        "body":    { ... }                  # payload tal cual lo armaba el Apps Script
      }

    Se devuelve el status code y el body EXACTOS de Paycloud (igual que en los
    endpoints de Benko), así Apps Script ve los mismos errores que antes.
    """
    auth_error = _check_auth()
    if auth_error:
        return auth_error

    body = request.get_json(silent=True) or {}
    service = body.get("service")
    path = body.get("path")
    es_form = bool(body.get("form"))
    headers_in = body.get("headers") or {}
    payload = body.get("body")

    if (
        not isinstance(service, str)
        or not isinstance(path, str)
        or service not in PAYCLOUD_BASES
        or path not in PAYCLOUD_PATHS_PERMITIDOS[service]
    ):
        return jsonify({"success": False, "message": "Servicio o path de Paycloud no permitido"}), 400

    if payload is None or not isinstance(payload, dict) or not isinstance(headers_in, dict):
        return jsonify({"success": False, "message": "Faltan body (objeto) o headers inválidos"}), 400

    headers_out = {
        k: str(v) for k, v in headers_in.items()
        if str(k).lower() in PAYCLOUD_HEADERS_PERMITIDOS
    }
    url = PAYCLOUD_BASES[service] + path

    try:
        if es_form:
            resp = requests.post(url, headers=headers_out, data=payload, timeout=(PAYCLOUD_TIMEOUT_CONEXION_SEG, PAYCLOUD_TIMEOUT_SEG))
        else:
            resp = requests.post(url, headers=headers_out, json=payload, timeout=(PAYCLOUD_TIMEOUT_CONEXION_SEG, PAYCLOUD_TIMEOUT_SEG))
        content_type = resp.headers.get("Content-Type", "application/json")
        return (resp.text, resp.status_code, {"Content-Type": content_type})
    except requests.RequestException as e:
        return jsonify({"success": False, "message": f"Error de red hacia Paycloud ({type(e).__name__}): {str(e)}"}), 502


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port)
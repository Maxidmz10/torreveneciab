"""
SurgePath — Backend API
Flask + SQLite

Run:  python3 app.py
Docs: http://localhost:5000/api/docs
"""

import requests
import os, json, sqlite3, hashlib, re, uuid
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, request, jsonify, g, send_from_directory
from flask_cors import CORS

# ── CONFIG ────────────────────────────────────────────────────────────────────
DB_PATH     = os.environ.get("SP_DB", "surgepath.db")
SECRET_KEY  = os.environ.get("SP_SECRET", "surgepath-dev-secret-change-me")
UPLOAD_DIR  = os.environ.get("SP_UPLOADS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads"))
MAX_CONTENT = 20 * 1024 * 1024   # 20 MB

os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT

# ── CORS CONFIGURATION ───────────────────────────────────────────────────────
CORS(app, resources={r"/api/*": {
    "origins": "*",
    "allow_headers": ["Content-Type", "Authorization", "Accept"],
    "expose_headers": ["Content-Type", "Authorization"],
    "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    "supports_credentials": True,
    "max_age": 3600,
    "automatic_options": True
}})

# ── AFTER REQUEST (importante para respuestas de error como 401) ─────────────
@app.after_request
def after_request(response):
    # Esto asegura que incluso en respuestas 401 el navegador reciba los headers CORS
    origin = request.headers.get('Origin')
    if origin:
        response.headers['Access-Control-Allow-Origin'] = origin
    else:
        response.headers['Access-Control-Allow-Origin'] = '*'
    
    response.headers['Access-Control-Allow-Credentials'] = 'true'
    response.headers['Access-Control-Allow-Headers'] = 'Content-Type,Authorization,Accept'
    response.headers['Access-Control-Allow-Methods'] = 'GET,POST,PUT,DELETE,OPTIONS'
    return response

# ── DATABASE HELPERS ──────────────────────────────────────────────────────────
def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        g.db = conn
    return g.db

@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db:
        db.close()

def query(sql, params=(), one=False):
    cur = get_db().execute(sql, params)
    rows = cur.fetchone() if one else cur.fetchall()
    return dict(rows) if (one and rows) else ([dict(r) for r in rows] if not one else None)

def execute(sql, params=()):
    db = get_db()
    cur = db.execute(sql, params)
    db.commit()
    return cur.lastrowid, cur.rowcount


# ── AUDITORÍA ────────────────────────────────────────────────────────────────
# Tablas de solo inserción (se crean solas al primer request; no hace falta correr db_init.py,
# que BORRA la base de datos existente).
RECAPTCHA_SECRET = os.environ.get("SP_RECAPTCHA_SECRET", "")
RECAPTCHA_URL    = "https://www.google.com/recaptcha/api/siteverify"

AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS auditoria_verificaciones (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    user_id      INTEGER NOT NULL REFERENCES users(id),
    usuario_decl TEXT,
    ip           TEXT,
    user_agent   TEXT,
    tipo_evento  TEXT NOT NULL DEFAULT 'puzzle',
    puzzle       TEXT NOT NULL CHECK(puzzle IN ('texto','deslizante','ordenar','imagenes','desconocido')),
    resultado    TEXT NOT NULL CHECK(resultado IN ('resuelto','fallido','expirado','bloqueado','alternativa','regenerado')),
    modo         TEXT CHECK(modo IN ('main','alt')),
    intentos     INTEGER,
    duracion_ms  INTEGER,
    pagina       TEXT,
    paciente_id  INTEGER,
    cliente_ts   TEXT
);
CREATE INDEX IF NOT EXISTS idx_audv_fecha ON auditoria_verificaciones(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audv_user  ON auditoria_verificaciones(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS auditoria_login (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at        TEXT NOT NULL DEFAULT (datetime('now')),
    email             TEXT,
    user_id           INTEGER,
    ip                TEXT,
    user_agent        TEXT,
    captcha_resultado TEXT NOT NULL CHECK(captcha_resultado IN ('aprobado','rechazado','omitido','error')),
    captcha_detalle   TEXT,
    resultado         TEXT NOT NULL CHECK(resultado IN ('exitoso','credenciales','captcha','error'))
);
CREATE INDEX IF NOT EXISTS idx_audl_fecha ON auditoria_login(created_at DESC);
"""
_audit_ready = False

@app.before_request
def _ensure_audit_tables():
    global _audit_ready
    if not _audit_ready:
        db = get_db()
        db.executescript(AUDIT_SCHEMA)
        db.commit()
        _audit_ready = True

def client_ip():
    # Detrás del proxy (Render) la IP real viene en X-Forwarded-For
    fwd = request.headers.get("X-Forwarded-For", "")
    return (fwd.split(",")[0].strip() or request.remote_addr or "")[:64]

def verificar_recaptcha(token):
    """→ (resultado, detalle). resultado: aprobado | rechazado | omitido | error"""
    if not RECAPTCHA_SECRET:
        return "omitido", "SP_RECAPTCHA_SECRET no configurada: reCAPTCHA NO se está validando"
    if not token:
        return "rechazado", "sin token"
    try:
        r = requests.post(RECAPTCHA_URL, data={"secret": RECAPTCHA_SECRET, "response": token,
                                               "remoteip": client_ip()}, timeout=5).json()
    except Exception as e:
        return "error", str(e)[:200]
    if r.get("success"):
        return "aprobado", ""
    return "rechazado", ",".join(r.get("error-codes", []))[:200]

def log_login(email, user_id, captcha, detalle, resultado):
    try:
        execute("""INSERT INTO auditoria_login (email,user_id,ip,user_agent,captcha_resultado,captcha_detalle,resultado)
                   VALUES (?,?,?,?,?,?,?)""",
                ((email or "")[:120], user_id, client_ip(), request.headers.get("User-Agent", "")[:200],
                 captcha, detalle, resultado))
    except Exception as e:
        print(f"[AUDIT] no se pudo registrar login: {e}")   # la auditoría nunca debe tumbar el login

# ── AUTH (simple token via Authorization header) ──────────────────────────────
import jwt as pyjwt

def gen_token(user_id):
    payload = {"sub": str(user_id), "iat": datetime.now(timezone.utc).timestamp()}
    return pyjwt.encode(payload, SECRET_KEY, algorithm="HS256")

def decode_token(token):
    try:
        return pyjwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except Exception:
        return None

# ── AUTH DECORATOR (versión mejorada con diagnóstico) ───────────────────────
def auth_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        token = auth_header.replace("Bearer ", "").strip()

        if not token:
            print("[AUTH] No hay token")
            return err("Token requerido", 401)

        try:
            payload = pyjwt.decode(
                token, 
                SECRET_KEY, 
                algorithms=["HS256"],
                options={
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                }
            )
            print(f"[AUTH] OK - payload: {payload}")
        except Exception as e:
            print(f"[AUTH] Error decodificando: {e}")
            return err(f"Token inválido: {e}", 401)

        user_id = int(payload.get("sub"))
        user = query("SELECT * FROM users WHERE id=? AND activo=1", (user_id,), one=True)
        if not user:
            print(f"[AUTH] Usuario no encontrado: {user_id}")
            return err("Usuario no encontrado", 401)

        g.current_user = user
        return f(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        @auth_required
        def wrapper(*args, **kwargs):
            if g.current_user["rol"] not in roles:
                return err("Sin permisos para esta acción", 403)
            return f(*args, **kwargs)
        return wrapper
    return decorator


# ── RESPONSE HELPERS ──────────────────────────────────────────────────────────
def ok(data=None, msg="OK", status=200):
    return jsonify({"ok": True, "msg": msg, "data": data}), status

def err(msg, status=400):
    return jsonify({"ok": False, "msg": msg, "data": None}), status

def json_col(val):
    """Safely parse a JSON column that might already be a list/dict."""
    if val is None:
        return []
    if isinstance(val, (list, dict)):
        return val
    try:
        return json.loads(val)
    except Exception:
        return []


# ══════════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/auth/login")
def login():
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    pwd   = body.get("password") or ""
    if not email or not pwd:
        return err("Email y contraseña son requeridos")

    captcha, detalle = verificar_recaptcha(body.get("captcha_token"))
    if captcha == "rechazado":
        log_login(email, None, captcha, detalle, "captcha")
        return err("Por favor, verifica que no eres un robot.", 400)
    if captcha == "error":
        log_login(email, None, captcha, detalle, "error")
        return err("No se pudo verificar el reCAPTCHA. Intenta de nuevo.", 503)

    pw_hash = hashlib.sha256(pwd.encode()).hexdigest()
    user = query("SELECT * FROM users WHERE email=? AND activo=1", (email,), one=True)
    if not user or user["password_hash"] != pw_hash:
        log_login(email, user["id"] if user else None, captcha, detalle, "credenciales")
        return err("Credenciales incorrectas", 401)
    log_login(email, user["id"], captcha, detalle, "exitoso")
    token = gen_token(user["id"])
    return ok({
        "token": token,
        "user": {k: user[k] for k in ("id","nombre","email","rol","especialidad","iniciales","hospital")}
    })

@app.get("/api/auth/me")
@auth_required
def me():
    u = g.current_user
    return ok({k: u[k] for k in ("id","nombre","email","rol","especialidad","iniciales","hospital","cedula")})

@app.put("/api/auth/change-password")
@auth_required
def change_password():
    body = request.get_json() or {}
    new_pw = body.get("new_password") or ""
    if len(new_pw) < 8:
        return err("La contraseña debe tener al menos 8 caracteres")
    new_hash = hashlib.sha256(new_pw.encode()).hexdigest()
    execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, g.current_user["id"]))
    return ok(msg="Contraseña actualizada")


# ══════════════════════════════════════════════════════════════════════════════
# DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/dashboard")
@auth_required
def dashboard():
    stats = {
        "pacientes_en_protocolo": query("SELECT COUNT(*) as n FROM pacientes", one=True)["n"],
        "listos_para_cirugia":    query("SELECT COUNT(*) as n FROM pacientes WHERE fase_actual=9", one=True)["n"],
        "en_proceso":             query("SELECT COUNT(*) as n FROM pacientes WHERE fase_actual BETWEEN 2 AND 8", one=True)["n"],
        "accion_requerida":       query("""
            SELECT COUNT(DISTINCT p.id) as n FROM pacientes p
            LEFT JOIN estudios e ON e.paciente_id=p.id AND e.resultado_flag='critico'
            LEFT JOIN interconsultas ic ON ic.paciente_id=p.id AND ic.estado='rechazado'
            WHERE e.id IS NOT NULL OR ic.id IS NOT NULL""", one=True)["n"],
    }

    pacientes = query("""
        SELECT p.id, p.folio, p.nombre, p.diagnostico, p.fase_actual,
               f.nombre as fase_nombre, f.slug as fase_slug
        FROM pacientes p
        JOIN fases f ON f.id = p.fase_actual
        ORDER BY p.updated_at DESC LIMIT 20
    """)

    actividad = query("""
        SELECT n.id, n.titulo, n.descripcion, n.tipo, n.urgente, n.leida, n.created_at,
               p.nombre as paciente_nombre
        FROM notificaciones n
        LEFT JOIN pacientes p ON p.id = n.paciente_id
        ORDER BY n.created_at DESC LIMIT 10
    """)

    proximas_cirugias = query("""
        SELECT c.id, c.procedimiento, c.fecha, c.hora_inicio, c.quirofano, c.estado,
               p.nombre as paciente_nombre, p.folio
        FROM cirugias c
        JOIN pacientes p ON p.id = c.paciente_id
        WHERE c.fecha >= date('now')
        ORDER BY c.fecha, c.hora_inicio LIMIT 5
    """)

    distribucion = query("""
        SELECT f.id, f.nombre, COUNT(p.id) as total
        FROM fases f
        LEFT JOIN pacientes p ON p.fase_actual = f.id
        WHERE f.id > 1
        GROUP BY f.id ORDER BY f.id
    """)

    return ok({
        "stats": stats,
        "pacientes": pacientes,
        "actividad_reciente": actividad,
        "proximas_cirugias": proximas_cirugias,
        "distribucion_etapas": distribucion,
    })


# ══════════════════════════════════════════════════════════════════════════════
# PATIENTS (PACIENTES)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/pacientes")
@auth_required
def list_pacientes():
    page  = max(1, int(request.args.get("page", 1)))
    limit = min(50, int(request.args.get("limit", 20)))
    q     = request.args.get("q", "").strip()
    fase  = request.args.get("fase")
    offset = (page - 1) * limit

    where, params = [], []
    if q:
        where.append("(p.nombre LIKE ? OR p.folio LIKE ? OR p.diagnostico LIKE ?)")
        params += [f"%{q}%", f"%{q}%", f"%{q}%"]
    if fase:
        where.append("p.fase_actual = ?")
        params.append(int(fase))

    where_sql = ("WHERE " + " AND ".join(where)) if where else ""

    total = query(f"SELECT COUNT(*) as n FROM pacientes p {where_sql}", params, one=True)["n"]
    rows  = query(f"""
        SELECT p.id, p.folio, p.nombre, p.diagnostico, p.fase_actual,
               f.nombre as fase_nombre, f.slug as fase_slug,
               p.peso, p.talla, p.imc, p.ta, p.updated_at
        FROM pacientes p
        JOIN fases f ON f.id = p.fase_actual
        {where_sql}
        ORDER BY p.updated_at DESC
        LIMIT ? OFFSET ?
    """, params + [limit, offset])

    return ok({"total": total, "page": page, "limit": limit, "items": rows})

@app.post("/api/pacientes")
@auth_required
def create_paciente():
    b = request.get_json() or {}
    required = ["nombre", "diagnostico"]
    for r in required:
        if not b.get(r):
            return err(f"Campo requerido: {r}")

    # Auto-generate folio
    last = query("SELECT folio FROM pacientes ORDER BY id DESC LIMIT 1", one=True)
    if last:
        num = int(re.sub(r"\D", "", last["folio"].split("-")[-1])) + 1
    else:
        num = 1
    folio = f"#PRE-{datetime.now().year}-{num:04d}"

    pid, _ = execute("""
        INSERT INTO pacientes (folio,nombre,fecha_nac,sexo,ine,telefono,email,
            peso,talla,ta,fc,sato2,temperatura,glucemia,
            motivo_consulta,antecedentes_qx,comorbilidades,medicamentos,alergias,
            plan_quirurgico,diagnostico,fase_actual,cirujano_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,2,?)
    """, (
        folio, b["nombre"], b.get("fecha_nac"), b.get("sexo"), b.get("ine"),
        b.get("telefono"), b.get("email"),
        b.get("peso"), b.get("talla"), b.get("ta"), b.get("fc"), b.get("sato2"),
        b.get("temperatura"), b.get("glucemia"),
        b.get("motivo_consulta"), b.get("antecedentes_qx"),
        json.dumps(b.get("comorbilidades", [])),
        json.dumps(b.get("medicamentos", [])),
        json.dumps(b.get("alergias", [])),
        b.get("plan_quirurgico"), b["diagnostico"],
        b.get("cirujano_id", g.current_user["id"])
    ))

    # Initialize phase rows
    for fid in range(1, 10):
        estado = "completado" if fid == 1 else ("activo" if fid == 2 else "bloqueado")
        execute("INSERT INTO paciente_fases (paciente_id,fase_id,estado) VALUES (?,?,?)",
                (pid, fid, estado))

    p = query("SELECT * FROM pacientes WHERE id=?", (pid,), one=True)
    return ok(_format_paciente(p), status=201)

@app.get("/api/pacientes/<int:pid>")
@auth_required
def get_paciente(pid):
    p = query("SELECT * FROM pacientes WHERE id=?", (pid,), one=True)
    if not p:
        return err("Paciente no encontrado", 404)
    return ok(_format_paciente(p))

@app.put("/api/pacientes/<int:pid>")
@auth_required
def update_paciente(pid):
    p = query("SELECT id FROM pacientes WHERE id=?", (pid,), one=True)
    if not p:
        return err("Paciente no encontrado", 404)
    b = request.get_json() or {}

    fields = ["nombre","fecha_nac","sexo","ine","telefono","email",
              "peso","talla","ta","fc","sato2","temperatura","glucemia",
              "motivo_consulta","antecedentes_qx","plan_quirurgico","diagnostico"]
    json_fields = ["comorbilidades","medicamentos","alergias"]

    sets, params = [], []
    for f in fields:
        if f in b:
            sets.append(f"{f}=?")
            params.append(b[f])
    for f in json_fields:
        if f in b:
            sets.append(f"{f}=?")
            params.append(json.dumps(b[f]))

    if sets:
        params.append(pid)
        execute(f"UPDATE pacientes SET {', '.join(sets)} WHERE id=?", params)

    updated = query("SELECT * FROM pacientes WHERE id=?", (pid,), one=True)
    return ok(_format_paciente(updated))

def _format_paciente(p):
    if not p:
        return None
    d = dict(p)
    for col in ["comorbilidades","medicamentos","alergias"]:
        d[col] = json_col(d.get(col))
    return d

@app.get("/api/pacientes/<int:pid>/fases")
@auth_required
def get_fases(pid):
    rows = query("""
        SELECT pf.fase_id, pf.estado, pf.completado_en, f.nombre, f.slug
        FROM paciente_fases pf
        JOIN fases f ON f.id = pf.fase_id
        WHERE pf.paciente_id = ?
        ORDER BY pf.fase_id
    """, (pid,))
    return ok(rows)


# ══════════════════════════════════════════════════════════════════════════════
# ESTUDIOS / AUXILIARES  (page 3)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/pacientes/<int:pid>/estudios")
@auth_required
def get_estudios(pid):
    rows = query("""
        SELECT e.*, u.nombre as cargado_por_nombre
        FROM estudios e
        LEFT JOIN users u ON u.id = e.cargado_por
        WHERE e.paciente_id=? ORDER BY e.tipo, e.nombre
    """, (pid,))
    return ok(rows)

@app.post("/api/pacientes/<int:pid>/estudios")
@auth_required
def create_estudio(pid):
    b = request.get_json() or {}
    eid, _ = execute("""
        INSERT INTO estudios (paciente_id,tipo,nombre,requerido,fecha_limite,cargado_por)
        VALUES (?,?,?,?,?,?)
    """, (pid, b.get("tipo","laboratorio"), b["nombre"],
          int(b.get("requerido",1)), b.get("fecha_limite"), g.current_user["id"]))
    return ok(query("SELECT * FROM estudios WHERE id=?", (eid,), one=True), status=201)

UPLOAD_EXT = {"pdf", "jpg", "jpeg", "png", "webp"}

@app.post("/api/pacientes/<int:pid>/estudios/<int:eid>/upload")
@auth_required
def upload_estudio(pid, eid):
    est = query("SELECT id FROM estudios WHERE id=? AND paciente_id=?", (eid, pid), one=True)
    if not est:
        return err("Estudio no encontrado para este paciente", 404)
    if "file" not in request.files:
        return err("No se encontró archivo")
    f = request.files["file"]
    if not f.filename:
        return err("Nombre de archivo vacío")
    ext = f.filename.rsplit(".", 1)[-1].lower() if "." in f.filename else ""
    if ext not in UPLOAD_EXT:
        return err("Formato no permitido. Usa PDF, JPG, PNG o WEBP.", 415)
    # Nombre único: evita que dos pacientes con "resultado.pdf" se sobrescriban
    safe = f"{pid}_{eid}_{uuid.uuid4().hex[:8]}_" + re.sub(r"[^\w.\-]", "_", f.filename)[-80:]
    f.save(os.path.join(UPLOAD_DIR, safe))
    flag = request.form.get("resultado_flag")
    if flag not in ("normal", "anormal", "critico"):
        flag = None
    execute("""UPDATE estudios SET archivo_nombre=?, archivo_path=?, fecha_carga=?,
               resultado_flag=?, nota=?, cargado_por=? WHERE id=? AND paciente_id=?""",
            (f.filename[:120], f"uploads/{safe}", datetime.now().isoformat()[:10],
             flag, request.form.get("nota"), g.current_user["id"], eid, pid))
    return ok({"archivo": f.filename, "archivo_path": f"uploads/{safe}"})

@app.get("/api/uploads/<path:filename>")
@auth_required
def serve_upload(filename):
    return send_from_directory(UPLOAD_DIR, filename)


# ══════════════════════════════════════════════════════════════════════════════
# INTERCONSULTAS  (page 4)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/pacientes/<int:pid>/interconsultas")
@auth_required
def get_interconsultas(pid):
    rows = query("SELECT * FROM interconsultas WHERE paciente_id=? ORDER BY id", (pid,))
    pending = sum(1 for r in rows if r["estado"] == "pendiente" and r["obligatoria"])
    return ok({"items": rows, "pendientes_obligatorias": pending})

@app.post("/api/pacientes/<int:pid>/interconsultas")
@auth_required
def create_interconsulta(pid):
    b = request.get_json() or {}
    if not b.get("especialidad"):
        return err("Especialidad requerida")
    iid, _ = execute("""
        INSERT INTO interconsultas (paciente_id,especialidad,especialista,obligatoria,motivo,solicitado_por)
        VALUES (?,?,?,?,?,?)
    """, (pid, b["especialidad"], b.get("especialista"), int(b.get("obligatoria",1)),
          b.get("motivo"), g.current_user["id"]))
    return ok(query("SELECT * FROM interconsultas WHERE id=?", (iid,), one=True), status=201)

@app.put("/api/pacientes/<int:pid>/interconsultas/<int:iid>")
@auth_required
def update_interconsulta(pid, iid):
    b = request.get_json() or {}
    ic = query("SELECT * FROM interconsultas WHERE id=? AND paciente_id=?", (iid,pid), one=True)
    if not ic:
        return err("Interconsulta no encontrada", 404)

    allowed = ["estado","notas_respuesta","especialista","obligatoria","motivo"]
    sets, params = [], []
    for f in allowed:
        if f in b:
            sets.append(f"{f}=?")
            params.append(b[f])

    if "estado" in b and b["estado"] in ("aprobado","rechazado"):
        sets.append("respondido_en=?")
        params.append(datetime.now().isoformat(timespec="seconds"))

    if sets:
        params += [iid, pid]
        execute(f"UPDATE interconsultas SET {', '.join(sets)} WHERE id=? AND paciente_id=?", params)

    return ok(query("SELECT * FROM interconsultas WHERE id=?", (iid,), one=True))


# ══════════════════════════════════════════════════════════════════════════════
# PREHABILITACIÓN  (page 5)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/pacientes/<int:pid>/prehabilitacion")
@auth_required
def get_prehabilitacion(pid):
    row = query("SELECT * FROM prehabilitacion WHERE paciente_id=?", (pid,), one=True)
    if not row:
        return ok(None)
    row["valoracion_vascular"] = json_col(row["valoracion_vascular"])
    row["valoracion_resp"]     = json_col(row["valoracion_resp"])
    return ok(row)

@app.put("/api/pacientes/<int:pid>/prehabilitacion")
@auth_required
def upsert_prehabilitacion(pid):
    b = request.get_json() or {}
    existing = query("SELECT id FROM prehabilitacion WHERE paciente_id=?", (pid,), one=True)

    def jdump(k, default="[]"):
        v = b.get(k)
        return json.dumps(v) if isinstance(v, (list,dict)) else (v or default)

    if existing:
        execute("""UPDATE prehabilitacion SET
            valoracion_vascular=?, valoracion_resp=?,
            toxina_botulinica=?, neumoperitoneo=?, inmunonutricion=?, eras_protocol=?,
            fecha_toxina=?, fecha_control_rx=?, fecha_neumoperitoneo=?, fecha_cirugia_plan=?,
            notas=?, updated_at=datetime('now')
            WHERE paciente_id=?""", (
            jdump("valoracion_vascular"), jdump("valoracion_resp"),
            int(b.get("toxina_botulinica",0)), int(b.get("neumoperitoneo",0)),
            int(b.get("inmunonutricion",0)), int(b.get("eras_protocol",0)),
            b.get("fecha_toxina"), b.get("fecha_control_rx"),
            b.get("fecha_neumoperitoneo"), b.get("fecha_cirugia_plan"),
            b.get("notas"), pid))
    else:
        execute("""INSERT INTO prehabilitacion
            (paciente_id,valoracion_vascular,valoracion_resp,
             toxina_botulinica,neumoperitoneo,inmunonutricion,eras_protocol,
             fecha_toxina,fecha_control_rx,fecha_neumoperitoneo,fecha_cirugia_plan,notas)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (
            pid, jdump("valoracion_vascular"), jdump("valoracion_resp"),
            int(b.get("toxina_botulinica",0)), int(b.get("neumoperitoneo",0)),
            int(b.get("inmunonutricion",0)), int(b.get("eras_protocol",0)),
            b.get("fecha_toxina"), b.get("fecha_control_rx"),
            b.get("fecha_neumoperitoneo"), b.get("fecha_cirugia_plan"), b.get("notas")))

    return get_prehabilitacion(pid)


# ══════════════════════════════════════════════════════════════════════════════
# ANESTESIA  (page 6)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/pacientes/<int:pid>/anestesia")
@auth_required
def get_anestesia(pid):
    row = query("SELECT * FROM valoracion_anestesia WHERE paciente_id=?", (pid,), one=True)
    if row:
        row["checklist"] = json_col(row["checklist"])
    return ok(row)

@app.put("/api/pacientes/<int:pid>/anestesia")
@auth_required
def upsert_anestesia(pid):
    b = request.get_json() or {}
    existing = query("SELECT id FROM valoracion_anestesia WHERE paciente_id=?", (pid,), one=True)

    checklist = b.get("checklist")
    cl_json = json.dumps(checklist) if isinstance(checklist, list) else (checklist or "[]")

    if existing:
        execute("""UPDATE valoracion_anestesia SET
            asa=?, tecnica=?, mallampati=?, apertura_bucal=?, extension_cerv=?,
            plan_via_aerea=?, notas=?, rcri_score=?, riesgo_nivel=?, checklist=?,
            anestesiologo_id=?
            WHERE paciente_id=?""", (
            b.get("asa"), b.get("tecnica"), b.get("mallampati"), b.get("apertura_bucal"),
            b.get("extension_cerv"), b.get("plan_via_aerea"), b.get("notas"),
            b.get("rcri_score"), b.get("riesgo_nivel"), cl_json,
            b.get("anestesiologo_id", g.current_user["id"]), pid))
    else:
        execute("""INSERT INTO valoracion_anestesia
            (paciente_id,asa,tecnica,mallampati,apertura_bucal,extension_cerv,
             plan_via_aerea,notas,rcri_score,riesgo_nivel,checklist,anestesiologo_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (
            pid, b.get("asa"), b.get("tecnica"), b.get("mallampati"),
            b.get("apertura_bucal"), b.get("extension_cerv"), b.get("plan_via_aerea"),
            b.get("notas"), b.get("rcri_score"), b.get("riesgo_nivel"), cl_json,
            b.get("anestesiologo_id", g.current_user["id"]) ))

    return get_anestesia(pid)

@app.post("/api/pacientes/<int:pid>/anestesia/visto-bueno")
@auth_required
def otorgar_vb(pid):
    va = query("SELECT * FROM valoracion_anestesia WHERE paciente_id=?", (pid,), one=True)
    if not va:
        return err("Valoración anestésica no encontrada")
    execute("""UPDATE valoracion_anestesia SET visto_bueno=1, vb_otorgado_en=? WHERE paciente_id=?""",
            (datetime.now().isoformat(timespec="seconds"), pid))
    # Advance phase
    _advance_phase(pid, 7)
    return ok({"visto_bueno": True, "fase_actual": 7})

def _advance_phase(pid, new_fase):
    old = query("SELECT fase_actual FROM pacientes WHERE id=?", (pid,), one=True)
    if not old:
        return
    if old["fase_actual"] < new_fase:
        execute("UPDATE pacientes SET fase_actual=? WHERE id=?", (new_fase, pid))
        execute("""UPDATE paciente_fases SET estado='completado', completado_en=datetime('now')
                   WHERE paciente_id=? AND fase_id=?""", (pid, new_fase - 1))
        execute("""UPDATE paciente_fases SET estado='activo'
                   WHERE paciente_id=? AND fase_id=?""", (pid, new_fase))


# ══════════════════════════════════════════════════════════════════════════════
# AGENDA / CIRUGÍAS  (page 7)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/cirugias")
@auth_required
def list_cirugias():
    mes   = request.args.get("mes")
    anno  = request.args.get("anno")
    qx    = request.args.get("quirofano")

    where, params = ["1=1"], []
    if mes and anno:
        where.append("strftime('%Y-%m', c.fecha) = ?")
        params.append(f"{anno}-{mes.zfill(2)}")
    if qx:
        where.append("c.quirofano=?")
        params.append(qx)

    rows = query(f"""
        SELECT c.*, p.nombre as paciente_nombre, p.folio,
               u.nombre as cirujano_nombre, a.nombre as anestesiologo_nombre
        FROM cirugias c
        JOIN pacientes p ON p.id = c.paciente_id
        LEFT JOIN users u ON u.id = c.cirujano_id
        LEFT JOIN users a ON a.id = c.anestesiologo_id
        WHERE {' AND '.join(where)}
        ORDER BY c.fecha, c.hora_inicio
    """, params)
    return ok(rows)

@app.post("/api/cirugias")
@auth_required
def create_cirugia():
    b = request.get_json() or {}
    for f in ["paciente_id","procedimiento","fecha","hora_inicio"]:
        if not b.get(f):
            return err(f"Campo requerido: {f}")

    # Conflict check
    conflict = query("""
        SELECT id FROM cirugias
        WHERE quirofano=? AND fecha=? AND estado NOT IN ('cancelada')
        AND ABS(strftime('%s', hora_inicio) - strftime('%s', ?)) < (duracion_min * 60)
    """, (b.get("quirofano"), b["fecha"], b["hora_inicio"]), one=True)
    if conflict:
        return err("Quirófano ocupado en ese horario — conflicto de agenda", 409)

    cid, _ = execute("""
        INSERT INTO cirugias (paciente_id,procedimiento,fecha,hora_inicio,duracion_min,
            quirofano,cirujano_id,anestesiologo_id,notas)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (b["paciente_id"], b["procedimiento"], b["fecha"], b["hora_inicio"],
          b.get("duracion_min"), b.get("quirofano"), b.get("cirujano_id", g.current_user["id"]),
          b.get("anestesiologo_id"), b.get("notas")))

    _advance_phase(int(b["paciente_id"]), 8)
    return ok(query("SELECT * FROM cirugias WHERE id=?", (cid,), one=True), status=201)

@app.put("/api/cirugias/<int:cid>")
@auth_required
def update_cirugia(cid):
    b = request.get_json() or {}
    c = query("SELECT id FROM cirugias WHERE id=?", (cid,), one=True)
    if not c:
        return err("Cirugía no encontrada", 404)

    allowed = ["procedimiento","fecha","hora_inicio","duracion_min","quirofano",
               "cirujano_id","anestesiologo_id","estado","notas"]
    sets, params = [], []
    for f in allowed:
        if f in b:
            sets.append(f"{f}=?")
            params.append(b[f])
    if sets:
        params.append(cid)
        execute(f"UPDATE cirugias SET {', '.join(sets)} WHERE id=?", params)

    return ok(query("SELECT * FROM cirugias WHERE id=?", (cid,), one=True))

@app.delete("/api/cirugias/<int:cid>")
@role_required("cirujano","admin")
def cancel_cirugia(cid):
    execute("UPDATE cirugias SET estado='cancelada' WHERE id=?", (cid,))
    return ok(msg="Cirugía cancelada")

@app.get("/api/cirugias/disponibilidad")
@auth_required
def disponibilidad():
    """Check quirofano availability for a given date"""
    fecha = request.args.get("fecha")
    qx    = request.args.get("quirofano")
    if not fecha or not qx:
        return err("fecha y quirofano son requeridos")
    occupied = query("""
        SELECT hora_inicio, duracion_min, paciente_id FROM cirugias
        WHERE fecha=? AND quirofano=? AND estado NOT IN ('cancelada')
        ORDER BY hora_inicio
    """, (fecha, qx))
    return ok({"fecha": fecha, "quirofano": qx, "ocupado": occupied})


# ══════════════════════════════════════════════════════════════════════════════
# CONSENTIMIENTO INFORMADO  (page 8)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/pacientes/<int:pid>/consentimiento")
@auth_required
def get_consentimiento(pid):
    row = query("SELECT * FROM consentimientos WHERE paciente_id=?", (pid,), one=True)
    if row:
        row["secciones"] = json_col(row["secciones"])
    return ok(row)

@app.put("/api/pacientes/<int:pid>/consentimiento")
@auth_required
def upsert_consentimiento(pid):
    b = request.get_json() or {}
    existing = query("SELECT id FROM consentimientos WHERE paciente_id=?", (pid,), one=True)

    secciones_json = json.dumps(b.get("secciones", {})) if isinstance(b.get("secciones"), dict) else (b.get("secciones") or "{}")

    if existing:
        execute("""UPDATE consentimientos SET secciones=?, cirugia_id=?, lugar=?, medico_id=?
                   WHERE paciente_id=?""",
                (secciones_json, b.get("cirugia_id"), b.get("lugar"),
                 b.get("medico_id", g.current_user["id"]), pid))
    else:
        execute("""INSERT INTO consentimientos (paciente_id,cirugia_id,secciones,lugar,medico_id)
                   VALUES (?,?,?,?,?)""",
                (pid, b.get("cirugia_id"), secciones_json, b.get("lugar"),
                 b.get("medico_id", g.current_user["id"])))

    return get_consentimiento(pid)

@app.post("/api/pacientes/<int:pid>/consentimiento/firma-medico")
@auth_required
def firmar_medico(pid):
    c = query("SELECT id FROM consentimientos WHERE paciente_id=?", (pid,), one=True)
    if not c:
        return err("Consentimiento no encontrado")
    execute("""UPDATE consentimientos SET firmado_medico=1, fecha_firma_med=? WHERE paciente_id=?""",
            (datetime.now().isoformat(timespec="seconds"), pid))
    return ok({"firmado_medico": True})

@app.post("/api/pacientes/<int:pid>/consentimiento/firma-paciente")
@auth_required
def firmar_paciente(pid):
    c = query("SELECT id FROM consentimientos WHERE paciente_id=?", (pid,), one=True)
    if not c:
        return err("Consentimiento no encontrado")
    b = request.get_json() or {}
    execute("""UPDATE consentimientos SET firmado_paciente=1, fecha_firma_pac=?,
               testigo_nombre=? WHERE paciente_id=?""",
            (datetime.now().isoformat(timespec="seconds"), b.get("testigo_nombre"), pid))
    # Advance to autorización
    _advance_phase(pid, 9)
    return ok({"firmado_paciente": True, "fase_actual": 9})


# ══════════════════════════════════════════════════════════════════════════════
# AUTORIZACIÓN FINAL  (page 9)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/pacientes/<int:pid>/autorizacion")
@auth_required
def get_autorizacion(pid):
    """Returns a full pre-op protocol summary"""
    p    = query("SELECT * FROM pacientes WHERE id=?", (pid,), one=True)
    if not p:
        return err("Paciente no encontrado", 404)

    fases = query("""
        SELECT pf.fase_id, pf.estado, pf.completado_en, f.nombre
        FROM paciente_fases pf JOIN fases f ON f.id=pf.fase_id
        WHERE pf.paciente_id=? ORDER BY pf.fase_id
    """, (pid,))

    cirugia    = query("SELECT * FROM cirugias WHERE paciente_id=? ORDER BY fecha LIMIT 1", (pid,), one=True)
    consent    = query("SELECT firmado_medico,firmado_paciente,fecha_firma_pac FROM consentimientos WHERE paciente_id=?", (pid,), one=True)
    anes       = query("SELECT visto_bueno,asa,rcri_score FROM valoracion_anestesia WHERE paciente_id=?", (pid,), one=True)
    pending_ic = query("SELECT COUNT(*) as n FROM interconsultas WHERE paciente_id=? AND obligatoria=1 AND estado='pendiente'", (pid,), one=True)

    all_complete = all(f["estado"] in ("completado","activo") for f in fases)

    return ok({
        "paciente": _format_paciente(p),
        "fases": fases,
        "cirugia": cirugia,
        "consentimiento": consent,
        "anestesia": anes,
        "interconsultas_pendientes": pending_ic["n"],
        "protocolo_completo": all_complete and p["fase_actual"] >= 9,
    })


# ══════════════════════════════════════════════════════════════════════════════
# NOTIFICATIONS  (page: notificaciones)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/notificaciones")
@auth_required
def list_notificaciones():
    tipo    = request.args.get("tipo")
    solo_nr = request.args.get("no_leidas") == "1"
    uid     = g.current_user["id"]

    where, params = ["(n.user_id=? OR n.user_id IS NULL)"], [uid]
    if tipo:
        where.append("n.tipo=?"); params.append(tipo)
    if solo_nr:
        where.append("n.leida=0")

    rows = query(f"""
        SELECT n.*, p.nombre as paciente_nombre
        FROM notificaciones n
        LEFT JOIN pacientes p ON p.id = n.paciente_id
        WHERE {' AND '.join(where)}
        ORDER BY n.created_at DESC LIMIT 50
    """, params)
    unread = query("SELECT COUNT(*) as n FROM notificaciones WHERE (user_id=? OR user_id IS NULL) AND leida=0", (uid,), one=True)["n"]
    return ok({"items": rows, "no_leidas": unread})

@app.post("/api/notificaciones/<int:nid>/leer")
@auth_required
def mark_read(nid):
    execute("UPDATE notificaciones SET leida=1 WHERE id=?", (nid,))
    return ok(msg="Marcada como leída")

@app.post("/api/notificaciones/leer-todas")
@auth_required
def mark_all_read():
    execute("UPDATE notificaciones SET leida=1 WHERE user_id=? OR user_id IS NULL", (g.current_user["id"],))
    return ok(msg="Todas marcadas como leídas")


# ══════════════════════════════════════════════════════════════════════════════
# USERS / CONFIGURACIÓN
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/usuarios")
@role_required("admin","cirujano")
def list_users():
    rows = query("SELECT id,nombre,email,rol,especialidad,iniciales,hospital,activo,created_at FROM users ORDER BY nombre")
    return ok(rows)

@app.post("/api/usuarios")
@role_required("admin")
def create_user():
    b = request.get_json() or {}
    for f in ["nombre","email","password","rol"]:
        if not b.get(f):
            return err(f"Campo requerido: {f}")
    if query("SELECT id FROM users WHERE email=?", (b["email"].lower(),), one=True):
        return err("Email ya registrado", 409)
    pw_hash = hashlib.sha256(b["password"].encode()).hexdigest()
    uid, _ = execute("""
        INSERT INTO users (nombre,email,password_hash,rol,especialidad,cedula,iniciales,hospital)
        VALUES (?,?,?,?,?,?,?,?)
    """, (b["nombre"], b["email"].lower(), pw_hash, b["rol"],
          b.get("especialidad"), b.get("cedula"), b.get("iniciales"), b.get("hospital","Torre Médica Venecia")))
    u = query("SELECT id,nombre,email,rol,especialidad,iniciales,hospital FROM users WHERE id=?", (uid,), one=True)
    return ok(u, status=201)

@app.put("/api/usuarios/<int:uid>")
@role_required("admin")
def update_user(uid):
    b = request.get_json() or {}
    fields = ["nombre","rol","especialidad","cedula","iniciales","hospital","activo"]
    sets, params = [], []
    for f in fields:
        if f in b:
            sets.append(f"{f}=?"); params.append(b[f])
    if sets:
        params.append(uid)
        execute(f"UPDATE users SET {', '.join(sets)} WHERE id=?", params)
    return ok(query("SELECT id,nombre,email,rol,especialidad,iniciales FROM users WHERE id=?", (uid,), one=True))


# ══════════════════════════════════════════════════════════════════════════════
# REPORTES
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/reportes")
@auth_required
def reportes():
    mes  = request.args.get("mes", datetime.now().strftime("%Y-%m"))

    kpis = {
        "pacientes_atendidos": query(
            "SELECT COUNT(*) as n FROM pacientes WHERE strftime('%Y-%m', created_at)=?", (mes,), one=True)["n"],
        "cirugias_realizadas": query(
            "SELECT COUNT(*) as n FROM cirugias WHERE estado='completada' AND strftime('%Y-%m', fecha)=?", (mes,), one=True)["n"],
        "dias_promedio_protocolo": query(
            """SELECT ROUND(AVG(julianday(c.fecha) - julianday(p.created_at)),1) as avg
               FROM cirugias c JOIN pacientes p ON p.id=c.paciente_id
               WHERE strftime('%Y-%m', c.fecha)=?""", (mes,), one=True)["avg"],
        "tasa_completitud": 96,   # computed metric — placeholder
    }

    por_etapa = query("""
        SELECT f.nombre, COUNT(p.id) as total
        FROM fases f LEFT JOIN pacientes p ON p.fase_actual=f.id
        WHERE f.id > 1 GROUP BY f.id ORDER BY f.id
    """)

    procedimientos = query("""
        SELECT procedimiento, COUNT(*) as total
        FROM cirugias
        WHERE strftime('%Y-%m', fecha)=?
        GROUP BY procedimiento ORDER BY total DESC LIMIT 8
    """, (mes,))

    resumen = query("""
        SELECT p.folio, p.nombre, p.diagnostico as procedimiento,
               f.nombre as etapa, p.updated_at,
               (SELECT fecha FROM cirugias WHERE paciente_id=p.id ORDER BY fecha LIMIT 1) as fecha_cirugia,
               CAST(julianday('now') - julianday(p.created_at) AS INTEGER) as dias_protocolo
        FROM pacientes p JOIN fases f ON f.id=p.fase_actual
        ORDER BY p.updated_at DESC
    """)

    return ok({
        "periodo": mes,
        "kpis": kpis,
        "distribucion_etapas": por_etapa,
        "procedimientos_frecuentes": procedimientos,
        "resumen_pacientes": resumen,
    })


# ══════════════════════════════════════════════════════════════════════════════
# PHASE LOCKING HELPER  (advance phase with validation)
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/pacientes/<int:pid>/avanzar-fase")
@auth_required
def avanzar_fase(pid):
    """
    Validates all requirements for the current phase, then advances.
    Returns errors if requirements are not met.
    """
    p = query("SELECT * FROM pacientes WHERE id=?", (pid,), one=True)
    if not p:
        return err("Paciente no encontrado", 404)

    fase = p["fase_actual"]
    errors = []

    if fase == 3:  # Auxiliares → check all required studies loaded
        pending = query("SELECT nombre FROM estudios WHERE paciente_id=? AND requerido=1 AND archivo_path IS NULL", (pid,))
        if pending:
            errors += [f"Estudio pendiente: {e['nombre']}" for e in pending]

    elif fase == 4:  # Interconsultas → all mandatory approved
        pending = query("SELECT especialidad FROM interconsultas WHERE paciente_id=? AND obligatoria=1 AND estado='pendiente'", (pid,))
        if pending:
            errors += [f"Interconsulta pendiente: {ic['especialidad']}" for ic in pending]

    elif fase == 6:  # Anestesia → visto bueno required
        va = query("SELECT visto_bueno FROM valoracion_anestesia WHERE paciente_id=?", (pid,), one=True)
        if not va or not va["visto_bueno"]:
            errors.append("Falta visto bueno de Anestesiología")

    elif fase == 8:  # Consentimiento → both signatures
        c = query("SELECT firmado_medico,firmado_paciente FROM consentimientos WHERE paciente_id=?", (pid,), one=True)
        if not c or not c["firmado_medico"]:
            errors.append("Falta firma del médico en consentimiento")
        if not c or not c["firmado_paciente"]:
            errors.append("Falta firma del paciente en consentimiento")

    if errors:
        return err("; ".join(errors), 422)

    new_fase = fase + 1
    _advance_phase(pid, new_fase)
    return ok({"fase_anterior": fase, "fase_actual": new_fase})


# ══════════════════════════════════════════════════════════════════════════════
# API DOCS (simple HTML)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/docs")
def api_docs():
    endpoints = [
        ("POST",   "/api/auth/login",                             "Login — {email, password}"),
        ("GET",    "/api/auth/me",                                "Perfil del usuario autenticado"),
        ("PUT",    "/api/auth/change-password",                   "Cambiar contraseña"),
        ("GET",    "/api/dashboard",                              "Resumen para el dashboard"),
        ("GET",    "/api/pacientes",                              "Listar pacientes (?q=&fase=&page=&limit=)"),
        ("POST",   "/api/pacientes",                              "Crear paciente"),
        ("GET",    "/api/pacientes/:id",                          "Detalle de paciente"),
        ("PUT",    "/api/pacientes/:id",                          "Actualizar paciente"),
        ("GET",    "/api/pacientes/:id/fases",                    "Estado de fases del protocolo"),
        ("POST",   "/api/pacientes/:id/avanzar-fase",             "Validar y avanzar fase"),
        ("GET",    "/api/pacientes/:id/estudios",                 "Estudios de diagnóstico"),
        ("POST",   "/api/pacientes/:id/estudios",                 "Crear estudio requerido"),
        ("POST",   "/api/pacientes/:id/estudios/:eid/upload",     "Subir archivo de estudio"),
        ("GET",    "/api/pacientes/:id/interconsultas",           "Interconsultas del paciente"),
        ("POST",   "/api/pacientes/:id/interconsultas",           "Solicitar interconsulta"),
        ("PUT",    "/api/pacientes/:id/interconsultas/:iid",      "Actualizar / aprobar interconsulta"),
        ("GET",    "/api/pacientes/:id/prehabilitacion",          "Datos de prehabilitación"),
        ("PUT",    "/api/pacientes/:id/prehabilitacion",          "Guardar prehabilitación"),
        ("GET",    "/api/pacientes/:id/anestesia",                "Valoración anestésica"),
        ("PUT",    "/api/pacientes/:id/anestesia",                "Guardar valoración anestésica"),
        ("POST",   "/api/pacientes/:id/anestesia/visto-bueno",    "Otorgar VB Anestesiología"),
        ("GET",    "/api/cirugias",                               "Listar cirugías (?mes=&anno=&quirofano=)"),
        ("POST",   "/api/cirugias",                               "Programar cirugía"),
        ("PUT",    "/api/cirugias/:id",                           "Actualizar cirugía"),
        ("DELETE", "/api/cirugias/:id",                           "Cancelar cirugía"),
        ("GET",    "/api/cirugias/disponibilidad",                "Disponibilidad de quirófano (?fecha=&quirofano=)"),
        ("GET",    "/api/pacientes/:id/consentimiento",           "Consentimiento informado"),
        ("PUT",    "/api/pacientes/:id/consentimiento",           "Guardar / editar consentimiento"),
        ("POST",   "/api/pacientes/:id/consentimiento/firma-medico",   "Firmar como médico"),
        ("POST",   "/api/pacientes/:id/consentimiento/firma-paciente", "Firmar como paciente → avanza a fase 9"),
        ("GET",    "/api/pacientes/:id/autorizacion",             "Resumen completo del protocolo"),
        ("GET",    "/api/notificaciones",                         "Notificaciones (?tipo=&no_leidas=1)"),
        ("POST",   "/api/notificaciones/:id/leer",                "Marcar notificación como leída"),
        ("POST",   "/api/notificaciones/leer-todas",              "Marcar todas como leídas"),
        ("GET",    "/api/usuarios",                               "Listar usuarios (admin/cirujano)"),
        ("POST",   "/api/usuarios",                               "Crear usuario (admin)"),
        ("PUT",    "/api/usuarios/:id",                           "Actualizar usuario (admin)"),
        ("GET",    "/api/reportes",                               "Reportes del periodo (?mes=YYYY-MM)"),
    ]
    rows = "".join(
        f'<tr><td class="m {m.lower()}">{m}</td><td class="ep">{ep}</td><td>{desc}</td></tr>'
        for m, ep, desc in endpoints
    )
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>SurgePath API</title>
<style>
  body{{font-family:system-ui,sans-serif;margin:0;background:#0D3B66;color:#eee}}
  .wrap{{max-width:900px;margin:40px auto;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 8px 40px rgba(0,0,0,.3)}}
  .hdr{{background:#1A6B9A;padding:24px 32px;color:white}}
  .hdr h1{{margin:0;font-size:22px}} .hdr p{{margin:6px 0 0;opacity:.8;font-size:13px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{background:#F0F4F7;padding:10px 16px;text-align:left;font-size:11px;letter-spacing:1px;color:#6B7A8D}}
  td{{padding:10px 16px;border-bottom:1px solid #E4EBF0}}
  td.ep{{font-family:monospace;color:#0D3B66;font-weight:600}}
  .m{{font-size:11px;font-weight:700;padding:3px 8px;border-radius:4px;display:inline-block}}
  .get{{background:#EBF5FB;color:#1A6B9A}} .post{{background:#E8F8F0;color:#27AE60}}
  .put{{background:#FEF5EB;color:#E67E22}} .delete{{background:#FDEDEC;color:#E74C3C}}
</style></head><body>
<div class="wrap">
  <div class="hdr"><h1>🏥 SurgePath — API Reference</h1>
  <p>Todos los endpoints requieren <code>Authorization: Bearer &lt;token&gt;</code> excepto <code>/api/auth/login</code></p></div>
  <table><thead><tr><th>MÉTODO</th><th>ENDPOINT</th><th>DESCRIPCIÓN</th></tr></thead>
  <tbody>{rows}</tbody></table>
</div></body></html>"""


# ══════════════════════════════════════════════════════════════════════════════
# AUDITORÍA  (puzzles e inicios de sesión)
# ══════════════════════════════════════════════════════════════════════════════
PUZZLES    = {"texto", "deslizante", "ordenar", "imagenes", "desconocido"}
RESULTADOS = {"resuelto", "fallido", "expirado", "bloqueado", "alternativa", "regenerado"}

def _int(v, lo=0, hi=10**9):
    try: return max(lo, min(hi, int(v)))
    except (TypeError, ValueError): return None

@app.post("/api/auditoria/verificaciones")
@auth_required
def post_verificaciones():
    """Recibe eventos de puzzles. Usuario, IP y hora los pone el SERVIDOR; lo declarado por el navegador es informativo."""
    eventos = (request.get_json(silent=True) or {}).get("eventos")
    if not isinstance(eventos, list) or not eventos or len(eventos) > 50:
        return err("Se esperan entre 1 y 50 eventos", 422)
    uid = g.current_user["id"]
    recientes = query("SELECT COUNT(*) n FROM auditoria_verificaciones WHERE user_id=? AND created_at > datetime('now','-1 minute')",
                      (uid,), one=True)["n"]
    if recientes + len(eventos) > 300:
        return err("Demasiados eventos de auditoría", 429)
    filas = []
    for e in eventos:
        if not isinstance(e, dict) or e.get("puzzle") not in PUZZLES or e.get("resultado") not in RESULTADOS:
            return err("Evento inválido (puzzle/resultado)", 422)
        modo = e.get("modo") if e.get("modo") in ("main", "alt") else None
        filas.append((uid, str(e.get("usuario") or "")[:120], client_ip(), request.headers.get("User-Agent", "")[:200],
                      "puzzle", e["puzzle"], e["resultado"], modo, _int(e.get("intentos"), 0, 99),
                      _int(e.get("duracion_ms"), 0, 3_600_000), str(e.get("pagina") or "")[:80],
                      _int(e.get("paciente_id")), str(e.get("cliente_ts") or "")[:40]))
    db = get_db()
    db.executemany("""INSERT INTO auditoria_verificaciones
        (user_id,usuario_decl,ip,user_agent,tipo_evento,puzzle,resultado,modo,intentos,duracion_ms,pagina,paciente_id,cliente_ts)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", filas)
    db.commit()
    return ok({"guardados": len(filas)}, status=201)

def _paginar():
    return max(1, _int(request.args.get("pagina", 1)) or 1), min(100, _int(request.args.get("limite", 25), 1, 100) or 25)

def _rango(col):
    w, p = [], []
    if request.args.get("desde"): w.append(f"date({col}) >= date(?)"); p.append(request.args["desde"])
    if request.args.get("hasta"): w.append(f"date({col}) <= date(?)"); p.append(request.args["hasta"])
    return w, p

@app.get("/api/auditoria/verificaciones")
@role_required("admin")
def get_verificaciones():
    pagina, limite = _paginar()
    w, p = _rango("a.created_at")
    if request.args.get("puzzle"):    w.append("a.puzzle=?");    p.append(request.args["puzzle"])
    if request.args.get("resultado"): w.append("a.resultado=?"); p.append(request.args["resultado"])
    where = ("WHERE " + " AND ".join(w)) if w else ""
    r = query(f"""SELECT COUNT(*) total,
        SUM(resultado='resuelto') ok, SUM(resultado IN ('fallido','bloqueado')) mal,
        AVG(CASE WHEN resultado='resuelto' THEN intentos END) prom
        FROM auditoria_verificaciones a {where}""", p, one=True)
    ok_n, mal_n = r["ok"] or 0, r["mal"] or 0
    items = query(f"""SELECT a.id, a.created_at, u.nombre usuario_nombre, a.usuario_decl, a.ip, a.puzzle, a.resultado,
        a.modo, a.intentos, a.duracion_ms, a.pagina, a.paciente_id, a.cliente_ts
        FROM auditoria_verificaciones a JOIN users u ON u.id=a.user_id {where}
        ORDER BY a.created_at DESC, a.id DESC LIMIT ? OFFSET ?""", p + [limite, (pagina - 1) * limite])
    return ok({"items": items, "total": r["total"], "pagina": pagina, "limite": limite, "resumen": {
        "total": r["total"], "fallidos": mal_n,
        "tasa_exito": round(ok_n / (ok_n + mal_n) * 100) if ok_n + mal_n else None,
        "intentos_promedio": round(r["prom"], 1) if r["prom"] is not None else None}})

@app.get("/api/auditoria/login")
@role_required("admin")
def get_auditoria_login():
    pagina, limite = _paginar()
    w, p = _rango("created_at")
    if request.args.get("resultado"): w.append("resultado=?"); p.append(request.args["resultado"])
    where = ("WHERE " + " AND ".join(w)) if w else ""
    r = query(f"""SELECT COUNT(*) total, SUM(resultado='exitoso') exitosos, SUM(resultado='captcha') captcha,
        SUM(resultado='credenciales') cred, SUM(captcha_resultado='omitido') omitidos FROM auditoria_login {where}""", p, one=True)
    items = query(f"""SELECT id, created_at, email, user_id, ip, captcha_resultado, captcha_detalle, resultado
        FROM auditoria_login {where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""", p + [limite, (pagina - 1) * limite])
    return ok({"items": items, "total": r["total"], "pagina": pagina, "limite": limite, "resumen": {
        "total": r["total"], "exitosos": r["exitosos"] or 0, "captcha_rechazados": r["captcha"] or 0,
        "credenciales_invalidas": r["cred"] or 0, "captcha_omitido": r["omitidos"] or 0}})


# ══════════════════════════════════════════════════════════════════════════════
# HEALTH CHECK
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/health")
def health():
    db_ok = False
    try:
        query("SELECT 1", one=True)
        db_ok = True
    except Exception:
        pass
    return ok({"status": "ok" if db_ok else "degraded", "db": db_ok, "version": "1.0.0"})

# ── ENTRY POINT ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        import subprocess, sys
        subprocess.run([sys.executable, "db_init.py"], check=True)

    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)

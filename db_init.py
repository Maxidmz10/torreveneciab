"""
SurgePath — Database Initialization & Seed
Run once: python3 db_init.py
"""
import sqlite3, hashlib, os

DB_PATH = os.environ.get("SP_DB", "surgepath.db")

SCHEMA = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- ── USERS ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre        TEXT NOT NULL,
    email         TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    rol           TEXT NOT NULL CHECK(rol IN ('cirujano','anestesiologo','enfermeria','admin')),
    especialidad  TEXT,
    cedula        TEXT,
    iniciales     TEXT,
    hospital      TEXT DEFAULT 'Torre Médica Venecia',
    activo        INTEGER DEFAULT 1,
    created_at    TEXT DEFAULT (datetime('now'))
);

-- ── PATIENTS ──────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS pacientes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    folio           TEXT UNIQUE NOT NULL,          -- #PRE-2024-0081
    nombre          TEXT NOT NULL,
    fecha_nac       TEXT,
    sexo            TEXT CHECK(sexo IN ('M','F','otro')),
    ine             TEXT,
    telefono        TEXT,
    email           TEXT,
    -- vitals snapshot
    peso            REAL,
    talla           REAL,
    imc             REAL GENERATED ALWAYS AS
                      (CASE WHEN talla > 0 THEN ROUND(peso / (talla*talla), 1) ELSE NULL END) VIRTUAL,
    ta              TEXT,
    fc              INTEGER,
    sato2           INTEGER,
    temperatura     REAL,
    glucemia        INTEGER,
    -- clinical
    motivo_consulta TEXT,
    antecedentes_qx TEXT,
    comorbilidades  TEXT,    -- JSON array
    medicamentos    TEXT,    -- JSON array
    alergias        TEXT,    -- JSON array
    plan_quirurgico TEXT,
    diagnostico     TEXT,
    -- workflow state
    fase_actual     INTEGER DEFAULT 2 REFERENCES fases(id),
    cirujano_id     INTEGER REFERENCES users(id),
    created_at      TEXT DEFAULT (datetime('now')),
    updated_at      TEXT DEFAULT (datetime('now'))
);

-- ── WORKFLOW PHASES ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS fases (
    id     INTEGER PRIMARY KEY,
    nombre TEXT NOT NULL,
    slug   TEXT NOT NULL
);

-- ── PATIENT PHASE STATUS ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS paciente_fases (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    paciente_id INTEGER NOT NULL REFERENCES pacientes(id),
    fase_id     INTEGER NOT NULL REFERENCES fases(id),
    estado      TEXT NOT NULL DEFAULT 'bloqueado'
                  CHECK(estado IN ('completado','activo','en_progreso','bloqueado')),
    completado_en TEXT,
    completado_por INTEGER REFERENCES users(id),
    UNIQUE(paciente_id, fase_id)
);

-- ── STUDIES / AUXILIARES ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS estudios (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    paciente_id   INTEGER NOT NULL REFERENCES pacientes(id),
    tipo          TEXT NOT NULL CHECK(tipo IN ('imagenologia','laboratorio','otro')),
    nombre        TEXT NOT NULL,
    requerido     INTEGER DEFAULT 1,
    archivo_nombre TEXT,
    archivo_path  TEXT,
    fecha_carga   TEXT,
    fecha_limite  TEXT,
    resultado_flag TEXT,   -- 'normal','anormal','critico'
    nota          TEXT,
    cargado_por   INTEGER REFERENCES users(id),
    created_at    TEXT DEFAULT (datetime('now'))
);

-- ── INTERCONSULTAS ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS interconsultas (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    paciente_id     INTEGER NOT NULL REFERENCES pacientes(id),
    especialidad    TEXT NOT NULL,
    especialista    TEXT,
    especialista_id INTEGER REFERENCES users(id),
    obligatoria     INTEGER DEFAULT 1,
    estado          TEXT DEFAULT 'pendiente'
                      CHECK(estado IN ('pendiente','aprobado','rechazado','en_revision')),
    motivo          TEXT,
    notas_respuesta TEXT,
    solicitado_en   TEXT DEFAULT (datetime('now')),
    respondido_en   TEXT,
    solicitado_por  INTEGER REFERENCES users(id)
);

-- ── PREHABILITATION ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS prehabilitacion (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    paciente_id     INTEGER NOT NULL REFERENCES pacientes(id),
    -- checklists stored as JSON arrays of {item, completado, fecha}
    valoracion_vascular   TEXT DEFAULT '[]',
    valoracion_resp       TEXT DEFAULT '[]',
    -- procedures flags
    toxina_botulinica     INTEGER DEFAULT 0,
    neumoperitoneo        INTEGER DEFAULT 0,
    inmunonutricion       INTEGER DEFAULT 0,
    eras_protocol         INTEGER DEFAULT 0,
    -- schedule
    fecha_toxina          TEXT,
    fecha_control_rx      TEXT,
    fecha_neumoperitoneo  TEXT,
    fecha_cirugia_plan    TEXT,
    notas                 TEXT,
    updated_at            TEXT DEFAULT (datetime('now'))
);

-- ── ANESTHESIA ASSESSMENT ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS valoracion_anestesia (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    paciente_id      INTEGER NOT NULL REFERENCES pacientes(id),
    asa              TEXT,
    tecnica          TEXT,
    mallampati       INTEGER,
    apertura_bucal   TEXT,
    extension_cerv   TEXT,
    plan_via_aerea   TEXT,
    notas            TEXT,
    rcri_score       INTEGER,
    riesgo_nivel     TEXT,
    -- checklist JSON array
    checklist        TEXT DEFAULT '[]',
    visto_bueno      INTEGER DEFAULT 0,
    vb_otorgado_en   TEXT,
    anestesiologo_id INTEGER REFERENCES users(id),
    created_at       TEXT DEFAULT (datetime('now'))
);

-- ── SURGERIES / AGENDA ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS cirugias (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    paciente_id      INTEGER NOT NULL REFERENCES pacientes(id),
    procedimiento    TEXT NOT NULL,
    fecha            TEXT NOT NULL,
    hora_inicio      TEXT NOT NULL,
    duracion_min     INTEGER,
    quirofano        TEXT,
    cirujano_id      INTEGER REFERENCES users(id),
    anestesiologo_id INTEGER REFERENCES users(id),
    estado           TEXT DEFAULT 'programada'
                       CHECK(estado IN ('programada','en_curso','completada','cancelada','urgencia')),
    notas            TEXT,
    created_at       TEXT DEFAULT (datetime('now')),
    updated_at       TEXT DEFAULT (datetime('now'))
);

-- ── INFORMED CONSENT ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS consentimientos (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    paciente_id     INTEGER NOT NULL REFERENCES pacientes(id),
    cirugia_id      INTEGER REFERENCES cirugias(id),
    -- content sections as JSON {descripcion, beneficios, riesgos, alternativas, declaracion}
    secciones       TEXT DEFAULT '{}',
    firmado_medico  INTEGER DEFAULT 0,
    fecha_firma_med TEXT,
    firmado_paciente INTEGER DEFAULT 0,
    fecha_firma_pac TEXT,
    firmado_testigo INTEGER DEFAULT 0,
    testigo_nombre  TEXT,
    lugar           TEXT,
    medico_id       INTEGER REFERENCES users(id),
    created_at      TEXT DEFAULT (datetime('now'))
);

-- ── NOTIFICATIONS ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS notificaciones (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    paciente_id INTEGER REFERENCES pacientes(id),
    tipo        TEXT CHECK(tipo IN ('alerta','aprobacion','recordatorio','info')),
    titulo      TEXT NOT NULL,
    descripcion TEXT,
    urgente     INTEGER DEFAULT 0,
    leida       INTEGER DEFAULT 0,
    created_at  TEXT DEFAULT (datetime('now'))
);

-- ── TRIGGERS ─────────────────────────────────────────────────────────
CREATE TRIGGER IF NOT EXISTS pacientes_updated
  AFTER UPDATE ON pacientes
  BEGIN
    UPDATE pacientes SET updated_at = datetime('now') WHERE id = NEW.id;
  END;

CREATE TRIGGER IF NOT EXISTS cirugias_updated
  AFTER UPDATE ON cirugias
  BEGIN
    UPDATE cirugias SET updated_at = datetime('now') WHERE id = NEW.id;
  END;
"""

PHASES = [
    (1, "Dashboard",                "dashboard"),
    (2, "Consulta Principal",       "consulta"),
    (3, "Auxiliares de Diagnóstico","auxiliares"),
    (4, "Interconsultas",           "interconsultas"),
    (5, "Prehabilitación",          "prehabilitacion"),
    (6, "VB Anestesiología",        "anestesia"),
    (7, "Agenda Quirúrgica",        "agenda"),
    (8, "Consentimiento Informado", "consentimiento"),
    (9, "Autorización Final",       "autorizacion"),
]

def hash_pw(p):
    return hashlib.sha256(p.encode()).hexdigest()

def seed(cur):
    # Users
    users = [
        (1,"Dr. Yisvanth Pérez Ponce","yperezponce@tmv.com",hash_pw("Surgepath2025!"),"cirujano","Cirugía General","8734521","YP","Torre Médica Venecia",1),
        (2,"Dr. Marco Anaya López","manaya@tmv.com",hash_pw("Anestesia2025!"),"anestesiologo","Anestesiología","3421987","MA","Torre Médica Venecia",1),
        (3,"Enf. Sandra Reyes Morales","sreyes@tmv.com",hash_pw("Enfermeria2025!"),"enfermeria","Quirófano",None,"SR","Torre Médica Venecia",1),
        (4,"Ana González Vargas","agonzalez@tmv.com",hash_pw("Admin2025!"),"admin","Agenda y Admisión",None,"AG","Torre Médica Venecia",1),
    ]
    cur.executemany("""INSERT OR IGNORE INTO users
        (id,nombre,email,password_hash,rol,especialidad,cedula,iniciales,hospital,activo)
        VALUES (?,?,?,?,?,?,?,?,?,?)""", users)

    # Phases
    cur.executemany("INSERT OR IGNORE INTO fases (id,nombre,slug) VALUES (?,?,?)", PHASES)

    import json
    # Patients
    patients = [
        (1,"#PRE-2024-0081","García Morales, Luis A.","1972-06-14","M","GAMU720614HDFRRN08","5512345678",None,
         124.6,1.74,"138/88",82,96,36.4,148,
         "Hernia incisional gigante post laparotomía, con pérdida de domicilio abdominal.",
         "Laparotomía exploradora 2018 (trauma abdominal cerrado). Colecistectomía 2015.",
         json.dumps(["HAS","DM tipo 2","Obesidad Mórbida","Dislipidemia"]),
         json.dumps(["Metformina 850mg","Losartán 50mg","Atorvastatina 40mg","Omeprazol 20mg"]),
         json.dumps(["Penicilina"]),
         "Hernioplastia con componentes de separación + malla biológica. Prehabilitación: toxina botulínica + neumoperitoneo progresivo.",
         "Hernia incisional gigante",4,1),
        (2,"#PRE-2024-0077","López Fuentes, Ana P.","1972-03-14","F","LOFP720314MDFPXN02","5587654321",None,
         68,1.62,"120/75",78,98,36.2,95,
         "Carcinoma gástrico distal estadio IIa.",
         "Ninguna relevante.",
         json.dumps(["Carcinoma gástrico distal IIa"]),
         json.dumps(["Omeprazol 40mg"]),
         json.dumps([]),
         "Gastrectomía subtotal distal laparoscópica con anastomosis en Y de Roux.",
         "Carcinoma gástrico distal",8,1),
        (3,"#PRE-2024-0079","Hernández Castro, María E.","1980-11-22","F",None,"5598765432",None,
         72,1.65,"118/76",76,99,36.5,88,
         "Esófago de Barrett con displasia de bajo grado.",
         "Ninguna.",
         json.dumps(["ERGE crónico","Esófago de Barrett"]),
         json.dumps(["Omeprazol 40mg"]),
         json.dumps([]),
         "Fundoplicatura Nissen laparoscópica.",
         "Esófago de Barrett",8,1),
        (4,"#PRE-2024-0082","Torres Vega, Roberto C.","1978-04-30","M",None,"5523456789",None,
         135,1.78,"142/90",88,95,36.7,162,
         "Obesidad mórbida grado III, síndrome metabólico.",
         "Ninguna quirúrgica.",
         json.dumps(["Obesidad mórbida gr. III","HAS","DM tipo 2","Síndrome metabólico"]),
         json.dumps(["Metformina 1000mg","Enalapril 10mg"]),
         json.dumps(["AINES"]),
         "Bypass gástrico en Y de Roux laparoscópico.",
         "Obesidad mórbida gr. III",5,1),
    ]
    cur.executemany("""INSERT OR IGNORE INTO pacientes
        (id,folio,nombre,fecha_nac,sexo,ine,telefono,email,peso,talla,ta,fc,sato2,temperatura,glucemia,
         motivo_consulta,antecedentes_qx,comorbilidades,medicamentos,alergias,plan_quirurgico,diagnostico,fase_actual,cirujano_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", patients)

    # Paciente fases
    for pid, max_fase in [(1,4),(2,8),(3,8),(4,5)]:
        for f in range(1,10):
            estado = "completado" if f < max_fase else ("activo" if f == max_fase else "bloqueado")
            cur.execute("""INSERT OR IGNORE INTO paciente_fases (paciente_id,fase_id,estado)
                VALUES (?,?,?)""", (pid,f,estado))

    # Interconsultas patient 1
    ics = [
        (1,1,"Cardiología","Dr. Ramón Estrada G.",None,1,"aprobado","Evaluación cardiovascular preoperatoria","Riesgo moderado, apto para cirugía","2025-02-22","2025-02-18"),
        (2,1,"Neumología","Dra. Carmen Ruiz P.",None,1,"aprobado","Evaluación pulmonar","FEV1 62%. Rehabilitación pulmonar recomendada","2025-02-22","2025-02-20"),
        (3,1,"Psiquiatría","Dr. Hugo Méndez L.",None,1,"pendiente","Evaluación psicológica preoperatoria",None,"2025-02-22",None),
        (4,1,"Endocrinología","Dra. Silvia Moreno V.",None,1,"aprobado","Control glucémico y optimización metabólica","Ajuste de metformina. HbA1c a seguimiento","2025-02-22","2025-02-19"),
        (5,1,"Nutrición Clínica","Lic. Patricia Arce S.",None,1,"pendiente","Plan nutricional preoperatorio",None,"2025-02-23",None),
    ]
    cur.executemany("""INSERT OR IGNORE INTO interconsultas
        (id,paciente_id,especialidad,especialista,especialista_id,obligatoria,estado,motivo,notas_respuesta,solicitado_en,respondido_en)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)""", ics)

    # Anestesia patient 1
    checklist = json.dumps([
        {"item":"Consulta principal revisada","completado":True},
        {"item":"Laboratorios vigentes","completado":True},
        {"item":"Cardiología y Neumología aprobadas","completado":True},
        {"item":"Prehabilitación documentada","completado":True},
        {"item":"Vía aérea evaluada","completado":True},
    ])
    cur.execute("""INSERT OR IGNORE INTO valoracion_anestesia
        (id,paciente_id,asa,tecnica,mallampati,apertura_bucal,extension_cerv,plan_via_aerea,notas,rcri_score,riesgo_nivel,checklist,visto_bueno,anestesiologo_id)
        VALUES (1,1,'ASA III','General Balanceada',3,'3.5 cm','Limitada',
        'Intubación con videolaringoscopio. Equipo de vía aérea difícil disponible. Ayuno: sólidos 8h, líquidos claros 2h.',
        'Paciente con alto riesgo cardiovascular y respiratorio. Optimizar HAS y glucemia pre-quirúrgica.',
        3,'moderado-alto',?,0,2)""", (checklist,))

    # Prehabilitacion patient 1
    vasc = json.dumps([
        {"item":"Eco-Doppler extremidades inferiores","completado":True},
        {"item":"Índice tobillo-brazo (ITB)","completado":True},
        {"item":"Profilaxis antitrombótica protocolizada","completado":False},
    ])
    resp = json.dumps([
        {"item":"Espirometría con difusión (DLCO)","completado":True},
        {"item":"Prueba de marcha 6 minutos","completado":False},
        {"item":"Rehabilitación pulmonar preoperatoria","completado":False},
    ])
    cur.execute("""INSERT OR IGNORE INTO prehabilitacion
        (id,paciente_id,valoracion_vascular,valoracion_resp,toxina_botulinica,neumoperitoneo,
         fecha_toxina,fecha_control_rx,fecha_neumoperitoneo,fecha_cirugia_plan)
        VALUES (1,1,?,?,1,1,'2025-03-05','2025-03-19','2025-03-22','2025-04-02')""", (vasc,resp))

    # Estudios patient 1
    est = [
        (1,1,"imagenologia","Teleradiografía de Tórax",1,None,None,None,"2025-03-05",None,None),
        (2,1,"imagenologia","TAC Abdomen",1,"TAC_Abdomen_Feb2025.pdf","uploads/TAC_Abdomen_Feb2025.pdf","2025-02-15",None,"normal",None),
        (3,1,"imagenologia","Ultrasonido Pared Abdominal",1,"Ultrasonido_Pared_Ene25.pdf","uploads/Ultrasonido_Pared_Ene25.pdf","2025-01-10",None,"normal",None),
        (4,1,"laboratorio","BH + QS + Coagulación",1,"BH_QS_Coag_Feb2025.pdf","uploads/BH_QS_Coag_Feb2025.pdf","2025-02-20",None,"normal",None),
        (5,1,"laboratorio","Glucemia + HbA1c",1,"Glucemia_HbA1c_Feb25.pdf","uploads/Glucemia_HbA1c_Feb25.pdf","2025-02-20",None,"critico","HbA1c 8.9%"),
    ]
    cur.executemany("""INSERT OR IGNORE INTO estudios
        (id,paciente_id,tipo,nombre,requerido,archivo_nombre,archivo_path,fecha_carga,fecha_limite,resultado_flag,nota)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)""", est)

    # Cirugias
    cur.execute("""INSERT OR IGNORE INTO cirugias
        (id,paciente_id,procedimiento,fecha,hora_inicio,duracion_min,quirofano,cirujano_id,anestesiologo_id,estado)
        VALUES (1,2,'Gastrectomía subtotal distal laparoscópica','2025-03-05','11:30',180,'Qx-1',1,2,'programada')""")
    cur.execute("""INSERT OR IGNORE INTO cirugias
        (id,paciente_id,procedimiento,fecha,hora_inicio,duracion_min,quirofano,cirujano_id,anestesiologo_id,estado)
        VALUES (2,3,'Fundoplicatura Nissen laparoscópica','2025-03-04','07:00',120,'Qx-3',1,2,'programada')""")

    # Consentimiento patient 2
    secciones = json.dumps({
        "descripcion":"Se realizará una gastrectomía subtotal distal laparoscópica con anastomosis en Y de Roux, con intención curativa por carcinoma gástrico distal estadio IIa. El procedimiento incluirá linfadenectomía D2 estándar.",
        "beneficios":"Control oncológico con resección R0. Mejora de calidad de vida. Expectativa de supervivencia a 5 años del 60-70% en estadio IIa.",
        "riesgos":"Sangrado intraoperatorio (5%), infección sitio quirúrgico (8%), fuga anastomótica (5-10%), conversión a cirugía abierta (10%), dumping síndrome (20-30%).",
        "alternativas":"Quimioterapia paliativa (no curativa). Manejo expectante (no recomendado). Cirugía abierta (mayor morbilidad).",
        "declaracion":"Yo, Ana Patricia López Fuentes, declaro haber comprendido la información y acepto voluntariamente someterme al procedimiento."
    })
    cur.execute("""INSERT OR IGNORE INTO consentimientos
        (id,paciente_id,cirugia_id,secciones,firmado_medico,fecha_firma_med,firmado_paciente,lugar,medico_id)
        VALUES (1,2,1,?,1,'2025-02-28 14:30',0,'Consultorio 412 · Torre Médica Venecia',1)""", (secciones,))

    # Notifications
    notifs = [
        (1,1,4,"alerta","HbA1c fuera de rango — Torres Vega","Resultado: 8.9%. Requiere ajuste antes de programar cirugía.",1,0,"2025-03-11 11:30"),
        (2,1,None,"alerta","Laboratorio vencido — Rodríguez Peña","BH y QS con más de 30 días. Renovar urgente.",1,0,"2025-03-11 09:45"),
        (3,1,1,"aprobacion","Cardiología aprobó VB — García Morales","Dr. Ramón Estrada G. otorgó visto bueno cardiológico.",0,0,"2025-03-11 09:15"),
        (4,1,1,"recordatorio","Toxina botulínica en 5 días","García Morales. Aplicación programada 05 Mar 2025.",0,0,"2025-03-11 08:00"),
        (5,1,2,"recordatorio","Consentimiento pendiente — López Fuentes","Ana P. aún no ha firmado el consentimiento. Cirugía en 5 días.",0,0,"2025-03-10 17:00"),
        (6,1,1,"aprobacion","Neumología aprobó VB — García Morales","Dra. Carmen Ruiz P. — FEV1 62%. Apto con rehab. pulmonar.",0,1,"2025-03-10 15:30"),
    ]
    cur.executemany("""INSERT OR IGNORE INTO notificaciones
        (id,user_id,paciente_id,tipo,titulo,descripcion,urgente,leida,created_at)
        VALUES (?,?,?,?,?,?,?,?,?)""", notifs)


def main():
    if os.path.exists(DB_PATH):
        print(f"[!] {DB_PATH} already exists — dropping to re-seed")
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript(SCHEMA)
    seed(cur)
    conn.commit()
    conn.close()
    print(f"[✓] Database created: {DB_PATH}")
    print("    Tables:", sqlite3.connect(DB_PATH).execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall())

if __name__ == "__main__":
    main()

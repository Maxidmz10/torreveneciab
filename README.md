# SurgePath — Backend API

Backend REST para el sistema de gestión de protocolo preoperatorio SurgePath.  
Construido con **Python · Flask · SQLite**.

---

## Stack

| Capa | Tecnología |
|------|-----------|
| Runtime | Python 3.10+ |
| Framework | Flask 3 + flask-cors |
| Base de datos | SQLite 3 (WAL mode) |
| Autenticación | JWT (PyJWT) + SHA-256 |
| Archivos | Multipart upload → carpeta `uploads/` |

---

## Instalación rápida

```bash
# 1. Clonar / extraer el proyecto
cd surgepath-backend

# 2. Instalar dependencias (sin venv — para ambientes controlados)
pip install flask flask-cors PyJWT --break-system-packages

# 3. Inicializar la base de datos con datos de prueba
python3 db_init.py

# 4. Levantar el servidor
python3 app.py
# → http://localhost:5000
```

Con **virtualenv** (recomendado en producción):
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install flask flask-cors PyJWT
python3 db_init.py
python3 app.py
```

---

## Variables de entorno

| Variable | Default | Descripción |
|----------|---------|-------------|
| `SP_DB` | `surgepath.db` | Ruta al archivo SQLite |
| `SP_SECRET` | `surgepath-dev-secret-change-me` | Clave para firmar JWT |
| `PORT` | `5000` | Puerto del servidor |

```bash
SP_DB=/data/surgepath.db SP_SECRET=mi-clave-segura python3 app.py
```

---

## Usuarios de prueba (seed)

| Email | Contraseña | Rol |
|-------|-----------|-----|
| yperezponce@tmv.com | `Surgepath2025!` | cirujano |
| manaya@tmv.com | `Anestesia2025!` | anestesiologo |
| sreyes@tmv.com | `Enfermeria2025!` | enfermeria |
| agonzalez@tmv.com | `Admin2025!` | admin |

---

## Autenticación

Todos los endpoints (excepto `/api/auth/login`) requieren el header:
```
Authorization: Bearer <token>
```

**Obtener token:**
```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"yperezponce@tmv.com","password":"Surgepath2025!"}'
```

---

## Endpoints

Documentación interactiva en: **http://localhost:5000/api/docs**

### Auth
| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/api/auth/login` | Login → devuelve token + user |
| GET | `/api/auth/me` | Perfil del usuario autenticado |
| PUT | `/api/auth/change-password` | Cambiar contraseña |

### Dashboard
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/dashboard` | Stats, pacientes activos, actividad reciente, próximas cirugías |

### Pacientes
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/pacientes` | Lista paginada (`?q=&fase=&page=&limit=`) |
| POST | `/api/pacientes` | Crear paciente (folio auto-generado) |
| GET | `/api/pacientes/:id` | Detalle completo |
| PUT | `/api/pacientes/:id` | Actualizar datos clínicos |
| GET | `/api/pacientes/:id/fases` | Estado de cada fase del protocolo |
| POST | `/api/pacientes/:id/avanzar-fase` | Validar requisitos y avanzar |

### Auxiliares de Diagnóstico (Fase 3)
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/pacientes/:id/estudios` | Estudios del paciente |
| POST | `/api/pacientes/:id/estudios` | Agregar estudio requerido |
| POST | `/api/pacientes/:id/estudios/:eid/upload` | Subir PDF/imagen del estudio |

### Interconsultas (Fase 4)
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/pacientes/:id/interconsultas` | Lista + contador de pendientes |
| POST | `/api/pacientes/:id/interconsultas` | Solicitar interconsulta |
| PUT | `/api/pacientes/:id/interconsultas/:iid` | Aprobar / rechazar / actualizar |

### Prehabilitación (Fase 5)
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/pacientes/:id/prehabilitacion` | Datos y checklists |
| PUT | `/api/pacientes/:id/prehabilitacion` | Guardar (upsert) |

### Anestesia (Fase 6)
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/pacientes/:id/anestesia` | Valoración anestésica |
| PUT | `/api/pacientes/:id/anestesia` | Guardar valoración |
| POST | `/api/pacientes/:id/anestesia/visto-bueno` | Otorgar VB → avanza a fase 7 |

### Agenda / Cirugías (Fase 7)
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/cirugias` | Listar (`?mes=3&anno=2025&quirofano=Qx-1`) |
| POST | `/api/cirugias` | Programar (valida conflictos de quirófano) |
| PUT | `/api/cirugias/:id` | Modificar |
| DELETE | `/api/cirugias/:id` | Cancelar |
| GET | `/api/cirugias/disponibilidad` | Horarios ocupados de un quirófano |

### Consentimiento Informado (Fase 8)
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/pacientes/:id/consentimiento` | Documento y estado de firmas |
| PUT | `/api/pacientes/:id/consentimiento` | Editar secciones del documento |
| POST | `/api/pacientes/:id/consentimiento/firma-medico` | Registrar firma del médico |
| POST | `/api/pacientes/:id/consentimiento/firma-paciente` | Registrar firma del paciente → avanza a fase 9 |

### Autorización Final (Fase 9)
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/pacientes/:id/autorizacion` | Resumen completo del protocolo |

### Notificaciones
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/notificaciones` | Lista (`?tipo=alerta&no_leidas=1`) |
| POST | `/api/notificaciones/:id/leer` | Marcar como leída |
| POST | `/api/notificaciones/leer-todas` | Marcar todas como leídas |

### Usuarios / Configuración
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/usuarios` | Listar (admin/cirujano) |
| POST | `/api/usuarios` | Crear usuario (admin) |
| PUT | `/api/usuarios/:id` | Actualizar (admin) |

### Reportes
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/reportes` | KPIs, distribución, procedimientos (`?mes=2025-02`) |

---

## Estructura del proyecto

```
surgepath-backend/
├── app.py          ← API principal (todos los endpoints)
├── db_init.py      ← Schema SQLite + datos de prueba
├── surgepath.db    ← Base de datos (generada por db_init.py)
├── uploads/        ← Archivos subidos (estudios)
└── README.md
```

---

## Formato de respuesta

Todas las respuestas siguen la misma estructura:

```json
{
  "ok": true,
  "msg": "OK",
  "data": { ... }
}
```

En caso de error:
```json
{
  "ok": false,
  "msg": "Descripción del error",
  "data": null
}
```

---

## Lógica de avance de fases

El protocolo es **secuencial con validaciones**:

```
1 Dashboard → 2 Consulta → 3 Auxiliares → 4 Interconsultas
→ 5 Prehabilitación → 6 Anestesia → 7 Agenda → 8 Consentimiento → 9 Autorización
```

| Transición | Validación requerida |
|-----------|---------------------|
| 3 → 4 | Todos los estudios requeridos cargados |
| 4 → 5 | Todas las interconsultas obligatorias aprobadas |
| 6 → 7 | Visto bueno de anestesiología otorgado |
| 8 → 9 | Consentimiento firmado por médico Y paciente |

---

## Producción con Gunicorn

```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 app:app
```

> **Nota:** Para producción real, considerar PostgreSQL en lugar de SQLite y almacenamiento de archivos en S3/GCS.

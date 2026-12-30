<div align="center">

**🌐 Elija el Idioma / Choose Language / Selecione o Idioma**

[![🇪🇸 Español](https://img.shields.io/badge/🇪🇸%20Español-Actual-C60B1E?style=for-the-badge)](README_ES.md)&nbsp;&nbsp;&nbsp;[![🇺🇸 English](https://img.shields.io/badge/🇺🇸%20English-README.md-005CA5?style=for-the-badge)](README.md)&nbsp;&nbsp;&nbsp;[![🇧🇷 Português](https://img.shields.io/badge/🇧🇷%20Português-README__PT.md-009C3B?style=for-the-badge)](README_PT.md)

</div>

---

<div align="center">

```
███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║██║     ██║
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚═╝     ╚═╝
               SENTINEL SOC PLATFORM
       Operaciones defensivas locales y respuesta a casos
```

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3.24%2B-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Biblioteca estándar](https://img.shields.io/badge/Runtime-Biblioteca%20estándar-444444?style=for-the-badge)
![Pruebas](https://img.shields.io/badge/Pruebas-unittest-2E7D32?style=for-the-badge)
![Interfaz](https://img.shields.io/badge/UI-JavaScript%20puro-F7DF1E?style=for-the-badge&logo=javascript&logoColor=111111)
![Persistencia](https://img.shields.io/badge/Persistencia-SQLite-1565C0?style=for-the-badge)

<br/>

> **Un espacio local de operaciones de seguridad para monitoreo defensivo sintético.**
> Ingiere eventos limitados, clasifica alertas correlacionadas y conserva evidencia de casos.

<br/>

![Archivos propios](https://img.shields.io/badge/Código%20y%20pruebas%20propios-62-005CA5?style=flat-square)
![Líneas efectivas](https://img.shields.io/badge/Líneas%20efectivas-verificadas%2010.567-009C3B?style=flat-square)
![Pruebas automatizadas](https://img.shields.io/badge/Pruebas%20automatizadas-306-2E7D32?style=flat-square)
![Dependencias de runtime](https://img.shields.io/badge/Dependencias%20externas%20de%20runtime-0-00897B?style=flat-square)

</div>

---

## 📑 Tabla de Contenidos

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

<table>
<tr><th>🏗️ Sistema</th><th>💼 Negocio</th></tr>
<tr><td><a href="#-visión-general">🌟 Visión General</a></td><td><a href="#-reglas-de-negocio">💼 Reglas de Negocio</a></td></tr>
<tr><td><a href="#️-arquitectura-del-sistema">🏗️ Arquitectura del Sistema</a></td><td><a href="#-requisitos-funcionales">✅ Requisitos Funcionales</a></td></tr>
<tr><td><a href="#️-stack-tecnológico">🛠️ Stack Tecnológico</a></td><td><a href="#-requisitos-no-funcionales">⚡ Requisitos No Funcionales</a></td></tr>
<tr><td><a href="#-patrones-de-diseño-aplicados">🎨 Patrones de Diseño Aplicados</a></td><td><a href="#-modelo-de-datos">🗄️ Modelo de Datos</a></td></tr>
<tr><td><a href="#-estructura-del-proyecto">📁 Estructura del Proyecto</a></td><td><a href="#-flujos-del-sistema">🔄 Flujos del Sistema</a></td></tr>
<tr><td><a href="#-módulos-del-sistema">📦 Módulos del Sistema</a></td><td><a href="#-seguridad">🔐 Seguridad</a></td></tr>
<tr><th>📐 Diseño</th><th>🔐 Seguridad y Operaciones</th></tr>
<tr><td><a href="#-instalación--ejecución">🚀 Instalación &amp; Ejecución</a></td><td><a href="#-pruebas-automatizadas">🧪 Pruebas Automatizadas</a></td></tr>
<tr><td><a href="#-métricas--monitoreo">📊 Métricas &amp; Monitoreo</a></td><td><a href="#️-limitaciones-conocidas">⚠️ Limitaciones Conocidas</a></td></tr>
</table>

---

</details>

## 🌟 Visión General

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

Sentinel SOC es una aplicación local de monitoreo y respuesta defensiva. Los analistas pueden ingerir eventos sintéticos o propios mediante JSON, JSON Lines, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry y Windows Event XML, GCP Audit Logs, Azure Activity Logs y OCSF. El flujo normaliza, enriquece y redacta los datos antes de guardarlos y evaluar reglas temporales.

Las alertas se pueden clasificar, marcar como falsos positivos o vincular a un caso de investigación. Los casos permiten asignación dentro de la organización, comentarios, una cronología de evidencia y adjuntos de texto pequeños que se validan, redactan, resumen con hash y guardan en la base. Los playbooks defensivos solo registran pasos simulados. Nunca ejecutan comandos en un host ni llaman a servicios externos de respuesta.

La API WSGI y la interfaz web usan la misma capa de servicios. SQLite almacena clientes, identidades, sesiones, eventos, reglas, alertas, casos, indicadores, ejecuciones de playbooks y auditoría. El runtime usa la biblioteca estándar de Python; la interfaz usa HTML semántico, CSS y JavaScript puro.

### 🎯 Objetivos del Sistema

| Objetivo | Descripción |
|---|---|
| 🛡️ Alcance defensivo | Observar eventos y coordinar revisiones sin funciones de ataque ni explotación. |
| 📥 Ingesta controlada | Aceptar eventos JSON, JSON Lines, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry y Windows Event XML, GCP Audit Logs, Azure Activity Logs y OCSF por conectores del cliente. |
| 🧭 Detección trazable | Conservar versiones de reglas, vínculos de alertas, horas e IDs de evidencia. |
| 🗂️ Continuidad de casos | Guardar responsables, comentarios, adjuntos, playbooks simulados y cambios de estado. |
| 🧱 Separación de clientes | Incluir el cliente autenticado en cada consulta y modificación. |
| 🔎 Resultados revisables | Mostrar severidad, edad de cola, salud de fuentes, carga y falsos positivos. |
| 🧪 Demostración segura | Reproducir eventos sintéticos de rangos reservados y ruido benigno conocido. |
| 📴 Operación local | Ejecutar con SQLite integrado y sin servicios externos de runtime. |

---

</details>

## 🏗️ Arquitectura del Sistema

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Diagrama de Módulos

```mermaid
flowchart TB
  subgraph UI["Interfaz de analista"]
    Browser["Interfaz web\nstatic/app.js + styles.css"]
  end
  subgraph HTTP["Frontera HTTP"]
    WSGI["Router WSGI\nserver.py"]
    Auth["Sesión, CSRF, RBAC\nidentity.py"]
  end
  subgraph Domain["Servicios defensivos"]
    Connector["Registro de conectores\nconnectors.py"]
    Ingest["Normalizar, deduplicar, enriquecer\ningestion.py + parsers.py"]
    Rule["Reglas temporales versionadas\nrules.py"]
    Case["Alertas, casos, evidencia\ncases.py"]
    Intel["Indicadores del cliente\nintel.py"]
    Playbook["Respuesta simulada\nplaybooks.py"]
  end
  subgraph Data["Persistencia local"]
    SQLite[("SQLite\nstorage.py")]
    Audit["Auditoría de acciones\naudit.py + audit_chain.py"]
  end
  Browser --> WSGI
  WSGI --> Auth
  WSGI --> Connector
  Connector --> Ingest
  Ingest --> Intel
  Ingest --> Rule
  Rule --> Case
  WSGI --> Case
  WSGI --> Playbook
  Auth --> SQLite
  Ingest --> SQLite
  Case --> SQLite
  Intel --> SQLite
  Playbook --> SQLite
  Auth --> Audit
  Case --> Audit
  style UI fill:#1e3a5f,color:#fff
  style HTTP fill:#1a3a1a,color:#fff
  style Domain fill:#3a2a1a,color:#fff
  style Data fill:#2a1a3a,color:#fff
```

### Capas de Arquitectura

```mermaid
flowchart LR
  A["Navegador y cliente REST"] --> B["WSGI e identidad"]
  B --> C["Servicios de aplicación"]
  C --> D["SQLite y auditoría"]
  style A fill:#1565C0,color:#fff
  style B fill:#2E7D32,color:#fff
  style C fill:#6A1B9A,color:#fff
  style D fill:#BF360C,color:#fff
```

Cada escritura abre una transacción SQLite. Los eventos y alertas se confirman juntos. Los cambios de casos, la cronología, los metadatos de adjuntos, resultados de playbooks y auditoría se limitan al cliente en el servicio. Los registros de auditoría usan una cadena SHA-256 por cliente, verificada en diagnósticos y en `GET /api/audit`. El navegador representa el texto de eventos con nodos de texto del DOM.

---

</details>

## 🛠️ Stack Tecnológico

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

<table>
<tr><th>Capa</th><th>Tecnología</th><th>Versión</th><th>Propósito</th></tr>
<tr><td rowspan="3">Runtime</td><td>Python</td><td>3.11+</td><td>Servicios, parseo, autenticación, CLI y API WSGI</td></tr>
<tr><td>Biblioteca estándar Python</td><td>Incluida</td><td>HTTP, JSON, CSV, hash, derivación de claves y pruebas</td></tr>
<tr><td>SQLite</td><td>3.24+</td><td>Estado operacional persistente por cliente</td></tr>
<tr><td rowspan="3">Interfaz</td><td>HTML</td><td>HTML5</td><td>Estructura accesible del espacio de analistas</td></tr>
<tr><td>CSS</td><td>CSS3</td><td>Diseño adaptable, contraste y movimiento reducido</td></tr>
<tr><td>JavaScript</td><td>Compatible con ES2021</td><td>Panel y acciones de casos asociados a la sesión</td></tr>
<tr><td rowspan="2">Calidad</td><td>unittest</td><td>Biblioteca estándar Python</td><td>Pruebas de API, seguridad, persistencia y flujos</td></tr>
<tr><td>audit_scale.py</td><td>Propio</td><td>Inventario reproducible de archivos y líneas efectivas</td></tr>
</table>

El runtime no requiere paquetes externos. La creación opcional de wheel usa el backend setuptools declarado en `pyproject.toml`.

---

</details>

## 🎨 Patrones de Diseño Aplicados

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

| Patrón | Dónde | Motivo |
|---|---|---|
| Frontera de servicio | `service.py` | Da a la API una entrada para orquestar simulación, ingesta y consultas del panel. |
| Registro de adaptadores | `connectors.py` | Registra conectores JSON, JSONL, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry y Windows Event XML, GCP Audit Logs, Azure Activity Logs y OCSF. |
| Valor de evento normalizado | `parsers.py` | Lleva un evento canónico validado y una huella estable por el flujo de ingesta. |
| Frontera de repositorio | `storage.py` | Centraliza schema, pragmas, transacciones e integridad. |
| Autorización por política | `identity.py` | Aplica los roles antes de cambiar casos, fuentes, playbooks y reglas. |
| Despacho de estrategia | `rules.py` | Mapea el matcher guardado a estrategias defensivas admitidas. |
| Auditoría encadenada | `audit.py`, `audit_chain.py` | Guarda acciones redactadas, enlaza entradas por cliente con SHA-256 y verifica el historial. |
| Máquina de estados explícita | `cases.py` | Limita transiciones al ciclo de investigación admitido. |
| Adaptador de simulación | `playbooks.py` | Persiste planes sin causar efectos externos. |
| Renderizado seguro | `static/app.js` | Crea nodos de texto en vez de insertar eventos como HTML. |

---

</details>

## 📁 Estructura del Proyecto

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

```text
sentinel-soc-platform/                         # raíz del proyecto
├── sentinel_soc/                               # paquete de aplicación propio
│   ├── audit.py, audit_chain.py                # historial de acciones encadenado por cliente
│   ├── cases.py, reporting.py, report_verifier.py # casos, exportaciones sanitizadas y verificacion offline del checksum
│   ├── apache.py, azure_activity.py, cef.py, cloudtrail.py, gcp_audit.py # parsers de endpoint y cloud
│   ├── kubernetes_audit.py, leef.py, ocsf.py, opentelemetry.py, suricata_eve.py # parsers de eventos
│   ├── rfc5424.py, stix.py, windows_event.py, zeek.py # syslog, inteligencia y red
│   ├── cli.py                                  # comandos serve, check, demo, config y verify-report
│   ├── config.py                               # ajustes de runtime validados
│   ├── connectors.py                           # registro y adaptadores por cliente
│   ├── dashboard.py                            # métricas, SLA y fuentes
│   ├── identity.py                             # contraseñas, sesiones, roles y usuarios
│   ├── ingestion.py                            # admisión, deduplicación y detección
│   ├── intel.py                                # importa JSON, CSV y STIX; enriquece eventos
│   ├── parsers.py                              # despacho acotado y normalizacion de formatos
│   ├── playbooks.py                            # planes defensivos simulados
│   ├── rules.py                                # reglas temporales versionadas
│   ├── sanitize.py                             # redacción y evidencia CSV segura
│   ├── server.py                               # API WSGI, sesión, CSRF e interfaz
│   ├── service.py                              # casos de uso y replay sintético
│   ├── storage.py                              # schema SQLite, transacciones e integridad
│   ├── util.py                                 # límites, timestamps y valores compartidos
│   ├── validation.py                           # validación estricta y acotada
│   ├── static/                                 # recursos de interfaz
│   │   ├── app.js                              # interacción de analistas
│   │   └── styles.css                          # estilos adaptables
│   └── synthetic_events.jsonl                 # 14 eventos sintéticos y de ruido
├── tests/                                      # suites unittest
├── tools/                                      # utilidades propias
│   └── audit_scale.py                          # inventario y estado de límites
├── data/                                       # estado local persistente SQLite
├── pyproject.toml                              # metadatos y punto de entrada
├── README.md                                   # guía en inglés
├── README_PT.md                                # guía en portugués brasileño
└── README_ES.md                                # guía en español
```

La base se crea en el primer inicio y no cuenta como archivo de código. Hasta que el operador ingrese datos locales, contiene solo usuarios sintéticos.

---

</details>

## 📦 Módulos del Sistema

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### API HTTP e interfaz de analista

`server.py` sirve la interfaz, recursos estáticos y API JSON. Comprueba Host, sesión, CSRF, límite del cuerpo y rol antes de una modificación.

| Responsabilidad | Interfaz | Límite |
|---|---|---|
| Sesión | `GET /api/session`, `POST /api/login`, `POST /api/logout` | Cookie HttpOnly y SameSite Strict |
| Operaciones | `GET /api/dashboard`, `GET /api/metrics` | Solo el cliente actual |
| Interfaz | `/`, `/assets/app.js`, `/assets/styles.css` | Recursos locales y CSP restrictiva |

---

### Identidad y autorización

`identity.py` guarda hashes PBKDF2, sesiones opacas aleatorias, tokens CSRF y cuatro roles. `config.py` bloquea una dirección no loopback sin aprobación explícita y cookies seguras.

| Rol | Lectura | Acciones de analista | Respuesta | Administración |
|---|---:|---:|---:|---:|
| `viewer` | ✅ | ⬜ | ⬜ | ⬜ |
| `analyst` | ✅ | ✅ | ⬜ | ⬜ |
| `responder` | ✅ | ✅ | ✅ | ⬜ |
| `tenant_admin` | ✅ | ✅ | ✅ | ✅ |

---

### Conectores e ingesta

`connectors.py` registra feeds acotados JSON, JSONL, syslog, Apache, CEF, LEEF, CloudTrail, GCP Audit, Azure Activity, Kubernetes audit, OCSF, Suricata EVE, Windows Event XML, Zeek y OpenTelemetry. La ingesta valida el cliente y los limites de lote y tasa.

| Ruta | Entrada | Resultado |
|---|---|---|
| `POST /api/events` | Lista de eventos normalizados | Lote validado para el cliente |
| `POST /api/connectors/{id}/ingest` | JSON, syslog, CEF o LEEF | Lote asociado a la fuente |
| `POST /api/connectors/{id}/ingest-jsonl` | JSON, syslog, CEF o LEEF | Lote parseado asociado a la fuente |

---

### Parseo y normalización

`parsers.py` valida evento, severidad, actor, IP y atributos acotados; redacta los datos antes de guardarlos. `rfc5424.py` valida cabecera y datos estructurados. Parsers Apache, Azure Activity, CEF, CloudTrail, GCP Audit, Kubernetes, LEEF, OCSF, OpenTelemetry, Suricata, Windows Event XML y Zeek aplican limites. `stix.py` convierte indicadores STIX 2.1 exactos.

| Campo | Normalización |
|---|---|
| Hora | Zona horaria obligatoria, serializada en UTC |
| IP | Se analiza con `ipaddress` de Python |
| Tipo de evento | Nombre acotado en minúsculas |
| Valores sensibles | Se redactan claves secretas y credenciales comunes |

---

### Detección y correlación

`rules.py` guarda versiones inmutables y evalúa matchers admitidos. La correlación usa cliente, actor, tipo, hora y ventana configurada. Las alertas repetidas se agrupan por regla y ventana.

| Regla | Coincidencia |
|---|---|
| `auth-failure-burst` | Cinco fallos de autenticación en diez minutos |
| `success-after-failures` | Éxito de acceso después de varios fallos |
| `privilege-change` | Registro de concesión de rol privilegiado |
| `threat-indicator-match` | Dirección, hash o dominio coincide con inteligencia del cliente |
| `rapid-country-change` | Accesos correctos desde países diferentes en una hora |

---

### Inteligencia de amenazas

`intel.py` importa indicadores JSON y CSV para IPv4, IPv6, SHA-256 y dominios ASCII. La importación y coincidencia se limitan a la organización autenticada.

| Indicador | Validación |
|---|---|
| IPv4 / IPv6 | Dirección canónica y versión declarada coinciden |
| SHA-256 | Exactamente 64 caracteres hexadecimales |
| Dominio | Nombre DNS ASCII acotado, sin esquema de URL |
| Confianza | Entero de 0 a 100 |

---

### Alertas, casos y evidencia

`cases.py` implementa triaje, falsos positivos, ciclo de casos, asignación en el mismo cliente, comentarios redactados, adjuntos de texto y evidencias en la línea de tiempo. `reporting.py` exporta una instantánea JSON acotada por cliente, con datos redactados, metadatos de adjuntos sin bytes, estado de truncamiento y checksum SHA-256 reproducible; el checksum no es una firma digital. `sentinel-soc verify-report` comprueba archivos descargados sin conexión.

| Función de caso | Registro persistido |
|---|---|
| Cambio de estado | Estado y entrada de cronología |
| Asignación | Usuario activo del cliente actual |
| Comentario | Texto redactado y autor |
| Adjunto | Contenido sanitizado, tipo, tamaño y SHA-256 |
| Evidencia | ID del evento vinculado y entrada cronológica |

---

### Playbooks defensivos

`playbooks.py` ofrece listas para revisar cuentas, endpoints y phishing. Cada paso se marca como simulado, se guarda y se agrega a la cronología del caso.

| Playbook | Ejemplo de revisión |
|---|---|
| `account-review` | Conservar evidencia de identidad y pedir contención aprobada por una persona |
| `endpoint-review` | Conservar identificadores del host y solicitar revisión al equipo de endpoint |
| `phishing-review` | Conservar el reporte y comparar indicadores sin abrir URLs |

---

### Persistencia, auditoría y operaciones

`storage.py` administra el schema SQLite y las transacciones. `audit.py` registra cliente, actor, objetivo, acción, solicitud y detalles redactados. `audit_chain.py` enlaza cada entrada, verifica la cadena del cliente y alimenta el panel de integridad para analistas. `dashboard.py` calcula cola, conectores, SLA, carga y falsos positivos.

| Módulo | Datos operacionales |
|---|---|
| `storage.py` | Integridad del schema, claves foráneas y conteos por cliente |
| `audit.py`, `audit_chain.py` | Consultas, exportación JSONL, migración, cadena SHA-256 y verificación |
| `dashboard.py` | Edad de alerta, objetivos de respuesta, fuentes y conteos de cola |
| `cli.py` | Inicio, estado de base y visualización de configuración local |

---

</details>

## 💼 Reglas de Negocio

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Identidad y admisión de eventos

| # | Regla | Aplicación |
|---|---|---|
| RN-01 | Cada cuenta pertenece a un cliente. | Claves foráneas y consultas filtradas |
| RN-02 | El usuario accede solo al cliente elegido al iniciar sesión. | Identidad de sesión y contexto del servicio |
| RN-03 | Analistas y superiores pueden clasificar e ingerir eventos. | Comprobación de rol antes de modificar |
| RN-04 | Solo administradores gestionan conectores, feeds y versiones de reglas. | Política de administrador |
| RN-05 | Un evento requiere una fuente activa del cliente actual. | Consulta del conector y parseo ligado a la fuente |
| RN-06 | La misma huella de evento del cliente se admite una vez. | Restricción única de cliente/huella |

### Detección y respuesta

| # | Regla | Aplicación |
|---|---|---|
| RN-07 | Una actualización de regla crea otra versión. | Clave compuesta cliente/regla/versión |
| RN-08 | La asignación requiere usuario activo del mismo cliente. | Consulta filtrada y clave foránea compuesta |
| RN-09 | Solo responders resuelven y cierran casos y alertas. | Comprobación de rol en transición |
| RN-10 | Los casos cerrados no se reabren. | Máquina de estados explícita |
| RN-11 | Los playbooks no realizan acciones externas. | Resultado exclusivo de simulación |
| RN-12 | Los adjuntos son texto UTF-8 limitado. | Validación de tamaño, tipo y contenido |

---

</details>

## ✅ Requisitos Funcionales

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

| ID | Requisito | Prioridad | Estado |
|---|---|---|---|
| RF-01 | Registrar conectores JSON, JSONL, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry y Windows Event XML, GCP Audit Logs, Azure Activity Logs y OCSF por cliente. | 🔴 Alta | ✅ Implementado |
| RF-02 | Analizar y normalizar eventos de seguridad acotados. | 🔴 Alta | ✅ Implementado |
| RF-03 | Deduplicar por cliente y huella normalizada. | 🔴 Alta | ✅ Implementado |
| RF-04 | Redactar secretos y correos antes de almacenar. | 🔴 Alta | ✅ Implementado |
| RF-05 | Enriquecer eventos con indicadores de IP, hash y dominio. | 🔴 Alta | ✅ Implementado |
| RF-06 | Versionar reglas y correlacionar eventos por ventana temporal. | 🔴 Alta | ✅ Implementado |
| RF-07 | Asignar severidad a las alertas generadas. | 🔴 Alta | ✅ Implementado |
| RF-08 | Clasificar alertas y marcar falsos positivos. | 🔴 Alta | ✅ Implementado |
| RF-09 | Abrir casos desde una alerta o directamente. | 🔴 Alta | ✅ Implementado |
| RF-10 | Asignar casos a usuarios activos del mismo cliente. | 🔴 Alta | ✅ Implementado |
| RF-11 | Guardar comentarios y evidencia en orden cronológico. | 🔴 Alta | ✅ Implementado |
| RF-12 | Guardar adjuntos UTF-8 acotados con SHA-256. | 🟡 Media | ✅ Implementado |
| RF-13 | Ejecutar playbooks defensivos en modo de simulación. | 🔴 Alta | ✅ Implementado |
| RF-14 | Importar feeds de inteligencia JSON y CSV. | 🟡 Media | ✅ Implementado |
| RF-15 | Mostrar cola, carga, estado de fuentes y objetivos de respuesta. | 🟡 Media | ✅ Implementado |
| RF-16 | Mantener registros redactados en una cadena SHA-256 por cliente con ID de solicitud. | 🔴 Alta | ✅ Implementado |
| RF-17 | Autenticar con sesiones persistentes y revocables. | 🔴 Alta | ✅ Implementado |
| RF-18 | Aplicar roles viewer, analyst, responder y administrador. | 🔴 Alta | ✅ Implementado |
| RF-19 | Reproducir detecciones y alerta de ruido benigno conocido. | 🟡 Media | ✅ Implementado |
| RF-20 | Exponer los mismos servicios en la interfaz y la API JSON. | 🔴 Alta | ✅ Implementado |

---

</details>

## ⚡ Requisitos No Funcionales

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

| ID | Categoría | Requisito | Objetivo |
|---|---|---|---|
| RNF-01 | 🔐 Seguridad | Usar loopback de forma predeterminada. | `127.0.0.1` |
| RNF-02 | 🔐 Seguridad | Exigir cookie segura y permiso explícito para acceso remoto. | Solo modo remoto |
| RNF-03 | 🔐 Seguridad | Usar hashes PBKDF2-SHA256 con salt. | 260.000 iteraciones |
| RNF-04 | 🔐 Seguridad | Exigir CSRF en modificaciones autenticadas. | Cada POST de modificación |
| RNF-05 | 🔐 Seguridad | Filtrar acceso a datos por organización. | Cada consulta del servicio |
| RNF-06 | 🔐 Seguridad | Limitar JSON malformado y anidado. | Cuerpo máximo configurable de 8 MiB |
| RNF-07 | 🔐 Seguridad | Limitar lotes y tasa de ingesta. | 250 por lote; 1.200/min predeterminado |
| RNF-08 | 🔐 Seguridad | Limitar tamaño y formato de adjuntos. | 256 KiB predeterminado; texto UTF-8 |
| RNF-09 | ♿ Accesibilidad | Usar etiquetas, foco visible y movimiento reducido. | Interfaz principal |
| RNF-10 | 📦 Portabilidad | Evitar paquetes externos en runtime. | Biblioteca estándar de Python |
| RNF-11 | 💾 Persistencia | Guardar flujos de forma transaccional. | SQLite, claves foráneas y WAL |
| RNF-12 | 🔎 Observabilidad | Devolver ID y registrar acciones. | Modificaciones de API |
| RNF-13 | 🧰 Mantenimiento | Separar parser, reglas, identidad y casos. | Límites del paquete |
| RNF-14 | 🧪 Verificación | Probar API, seguridad, persistencia y flujos. | `unittest` |

---

</details>

## 🗄️ Modelo de Datos

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Diagrama Entidad-Relación

```mermaid
erDiagram
  TENANT ||--o{ USER : owns
  TENANT ||--o{ SOURCE : configures
  TENANT ||--o{ EVENT : stores
  TENANT ||--o{ RULE : versions
  TENANT ||--o{ ALERT : receives
  RULE ||--o{ ALERT : detects
  ALERT ||--o{ ALERT_EVENT : links
  EVENT ||--o{ ALERT_EVENT : supports
  ALERT ||--o| CASE : opens
  USER ||--o{ CASE : assigned
  CASE ||--o{ CASE_COMMENT : documents
  CASE ||--o{ ATTACHMENT : preserves
  CASE ||--o{ TIMELINE : records
  CASE ||--o{ PLAYBOOK_RUN : simulates
  TENANT ||--o{ THREAT_INDICATOR : imports
  TENANT ||--o{ AUDIT_LOG : audits
  USER ||--o{ SESSION : authenticates
  TENANT {
    text id PK "identificador de cliente"
    text name "nombre visible"
  }
  USER {
    text id PK "identificador de usuario"
    text tenant_id FK "frontera organizativa"
    text username "login único del cliente"
    text role "viewer, analyst, responder, tenant_admin"
    text password_hash "hash PBKDF2"
  }
  SOURCE {
    text id PK "identificador del conector"
    text tenant_id FK "frontera organizativa"
    text kind "json, jsonl, syslog, cef, leef, leef"
    integer enabled "control de admisión"
  }
  EVENT {
    text id PK "identificador de evento"
    text tenant_id FK "frontera organizativa"
    text fingerprint "hash único del cliente"
    text occurred_at "hora UTC"
    text event_type "tipo normalizado"
  }
  RULE {
    text id PK "identificador lógico"
    integer version PK "versión inmutable"
    text matcher "estrategia admitida"
    text severity "severidad de alerta"
  }
  ALERT {
    text id PK "identificador de alerta"
    text rule_id FK "referencia de versión de regla"
    text status "new, triaged, closed, false_positive"
    text dedup_key "clave de ventana de correlación"
  }
  CASE {
    text id PK "identificador del caso"
    text alert_id FK "alerta de origen opcional"
    text status "estado de investigación"
    text assignee_id FK "usuario del mismo cliente"
  }
  TIMELINE {
    text id PK "entrada de evidencia"
    text case_id FK "caso padre"
    text kind "acción de caso, evidencia o playbook"
    text evidence_json "detalle redactado"
  }
```

| Almacenamiento | Campos principales | Frontera |
|---|---|---|
| `events` | Fuente, fingerprint, hora, campos normalizados y JSON redactado | Único `(tenant_id, fingerprint)` |
| `rules` | ID, versión, matcher, severidad, ventana, estado | Único `(tenant_id, id, version)` |
| `alerts` | Versión de regla, estado, severidad, clave y resumen | Clave de deduplicación del cliente |
| `cases` | Alerta, estado, prioridad, responsable, resumen | Consultas y transiciones filtradas |
| `attachments` | Contenido sanitizado, tipo UTF-8, tamaño y SHA-256 | Comprobación de cliente y caso |
| `audit_log` | Actor, acción, objetivo, ID, JSON redactado y hashes anterior/actual | API de solo lectura con integridad |

---

</details>

## 🔄 Flujos del Sistema

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Ingesta de evento y detección

```mermaid
sequenceDiagram
  autonumber
  actor Analyst as 👤 Analista
  participant API as 🌐 API WSGI
  participant Parser as 🧹 Normalizador
  participant Intel as 🧭 Inteligencia
  participant Rule as 🚨 Reglas
  participant DB as 🗄️ SQLite
  Analyst->>API: Enviar lote acotado
  API->>API: Comprobar sesión, CSRF, rol, cliente y tasa
  API->>Parser: Parsear registro del conector
  Parser->>Parser: Validar campos y redactar secretos
  Parser->>DB: Insertar evento si fingerprint es nuevo
  Parser->>Intel: Comparar indicadores del cliente
  Intel-->>Rule: Coincidencias de enriquecimiento
  Rule->>DB: Correlacionar ventana y guardar alerta
  DB-->>Analyst: Aceptados, duplicados, rechazados e IDs
```

### Alerta a investigación

```mermaid
flowchart TD
  A["Nueva alerta"] --> B{"Revisión del analista"}
  B -->|Benigna| C["Marcar falso positivo"]
  B -->|Requiere trabajo| D["Clasificar alerta"]
  D --> E["Abrir caso vinculado"]
  E --> F["Asignar responsable del cliente"]
  F --> G["Añadir comentario y evidencia"]
  G --> H["Ejecutar playbook simulado"]
  H --> I["Resolver caso y cerrar alerta"]
```

### Ciclo de vida del caso

```mermaid
stateDiagram-v2
  [*] --> open
  open --> investigating
  open --> contained
  open --> resolved
  investigating --> contained
  investigating --> resolved
  contained --> investigating
  contained --> resolved
  resolved --> closed
  resolved --> investigating
  closed --> [*]
```

### Simulación de playbook

```mermaid
sequenceDiagram
  autonumber
  actor Responder as 👤 Responder
  participant Case as 🗂️ Servicio de caso
  participant Book as 📋 Playbook
  participant Audit as 🧾 Auditoría
  Responder->>Case: Elegir investigación abierta
  Case->>Book: Validar playbook y rol
  Book->>Book: Crear lista simulada
  Book->>Case: Guardar ejecución y evidencia en cronología
  Case->>Audit: Registrar acción e ID de solicitud
  Book-->>Responder: Simulación terminada, sin acción externa
```

---

</details>

## 🔐 Seguridad

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Controles Implementados

| Control | Implementación | Efecto |
|---|---|---|
| Autenticación | Hashes PBKDF2 y sesiones opacas guardadas | No hay contraseñas en texto en SQLite |
| Cookie de sesión | HttpOnly, SameSite Strict, Secure opcional | Reduce exposición a scripts y solicitudes cruzadas |
| CSRF | Token aleatorio por sesión en cada modificación | Rechaza escrituras de navegador no aprobadas |
| Autorización | Rol explícito antes de modificar datos sensibles | Separa lectura, análisis, respuesta y administración |
| Aislamiento | ID de cliente en cada consulta y escritura | Evita acceso entre organizaciones |
| Host | Allowlist y bind remoto protegido | Reduce abuso de Host y exposición accidental |
| Límites de entrada | Cuerpo, lote, profundidad JSON y adjuntos | Contiene registros grandes o malformados |
| Integridad de auditoría | Cadena SHA-256 por cliente verificada en diagnóstico y API | Detecta ediciones, huecos y enlaces rotos |
| Redacción | Claves secretas, tokens y correos | Reduce datos sensibles almacenados |
| Adjuntos | UTF-8, nombre base, sanitización JSON/CSV | Evita escritura por rutas y rechaza binarios |
| Navegador | `textContent`, CSP, `nosniff` y `no-store` | Evita interpretar eventos como marcas activas |

### Limitaciones de Seguridad Conocidas

> [!WARNING]
> Los usuarios y claves incluidos son credenciales sintéticas de demostración. Cámbielos antes de compartir una instancia. El servidor WSGI incluido es para demostraciones locales, no para producción.

| Limitación | Riesgo | Mitigación |
|---|---|---|
| Sin SSO ni MFA | La contraseña local es el único factor | Integrar un proveedor de identidad aprobado |
| Protección de SQLite depende del sistema operativo | Administradores locales pueden leer o cambiar la base | Usar volumen cifrado y restringido con backup seguro |
| Sin ancla externa firmada | Dueño local puede recalcular la cadena sin clave | Exportar lotes firmados a almacenamiento protegido |
| Sin análisis antimalware externo | Adjuntos de texto validados no pasan por antivirus | Mantener allowlist y gateway de evidencia aprobado |
| Gramática syslog limitada | Se rechazan mensajes incompatibles | Agregar parsers probados por formato implantado |
| Límite de login en memoria | Los contadores se reinician al reiniciar proceso | Usar limitador compartido en despliegues multiproceso |

---

</details>

## 🚀 Instalación & Ejecución

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Requisitos Previos

- Python 3.11 o posterior.
- SQLite 3.24 o posterior, disponible mediante el módulo `sqlite3` de Python.
- Carpeta `data/` escribible o `SENTINEL_DATA_DIR` configurado.
- No se requiere servicio de red ni paquete externo en runtime.

### Build

```powershell
# Ejecute desde la raíz del proyecto.
python -m pip wheel --no-deps --no-build-isolation . -w .\dist

# Compruebe importaciones y sintaxis Python.
python -m compileall -q sentinel_soc tests tools
```

### Ejecución

```powershell
# Inicialice SQLite y compruebe la preparación.
python -m sentinel_soc.cli check

# Inicie la interfaz local y la API REST.
python -m sentinel_soc.cli serve

# Abra http://127.0.0.1:8080 e inicie sesión como responder.
# Clave de demostración: ChangeMe-Responder-8421
```

Comandos disponibles: `serve`, `check`, `demo`, `config` y `verify-report`.

| Comando | Propósito |
|---|---|
| `python -m sentinel_soc.cli serve` | Iniciar interfaz WSGI y API |
| `python -m sentinel_soc.cli check` | Comprobar integridad y preparación del schema |
| `python -m sentinel_soc.cli demo` | Mostrar acceso sintético y orientación |
| `python -m sentinel_soc.cli config` | Mostrar límites no secretos |
| `python tools/audit_scale.py` | Listar archivos y umbrales de líneas |
| `python -m sentinel_soc.cli verify-report .\data\case-report.json` | Verificar estructura y checksum local del informe |

---

</details>

## 🧪 Pruebas Automatizadas

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Arquitectura de Pruebas

```mermaid
flowchart LR
  A["unittest"] --> B["Contrato de API WSGI"]
  A --> C["Conectores y parsers"]
  A --> D["Cliente, autenticación y redacción"]
  A --> E["Reglas, panel y feeds"]
  A --> F["SQLite y auditoría"]
  A --> G["Flujo alerta-caso-respuesta"]
```

| Archivo de prueba | Cobertura |
|---|---|
| `tests/test_api.py` | Login, CSRF, Host, roles, conectores, integridad de auditoría y cambio de contraseña |
| `tests/test_ingestion.py` | JSON/syslog, propiedad de fuente, redacción, deduplicación y límites |
| `tests/test_cef_parser.py`, `test_rfc5424_parser.py`, `test_leef_parser.py`, `test_apache_parser.py`, `test_cloudtrail_parser.py`, `test_kubernetes_audit_parser.py`, `test_suricata_eve_parser.py`, `test_windows_event_parser.py`, `test_zeek_parser.py`, `test_opentelemetry_parser.py`, `test_stix_import.py`, `test_extended_connector_ingestion.py`, `test_gcp_audit_parser.py`, `test_azure_activity_parser.py`, `test_ocsf_parser.py` | CEF, RFC 5424, LEEF, Apache, CloudTrail, GCP, Azure, Kubernetes, OCSF, Suricata, Windows XML, Zeek, OpenTelemetry, STIX, limites, redaccion e ingesta integrada |
| `tests/test_rules_and_metrics.py` | Versiones, indicadores, falsos positivos y SLA |
| `tests/test_security_and_tenants.py` | Hash de contraseña, límites entre clientes y redacción |
| `tests/test_storage_and_audit.py`, `tests/test_audit_chain.py` | Schema, exportación, migración antigua, enlaces, cambios, CSV y utilidades |
| `tests/test_workflow.py`, `tests/test_reporting.py`, `tests/test_report_verifier.py` | Respuesta sintética, exportación acotada, verificación de checksum, JSON estricto y detección de alteraciones |

### Ejecutar las Pruebas

```powershell
# Ejecute todas las pruebas de la biblioteca estándar.
python -m unittest discover -s tests -v

# Ejecute una respuesta completa de punta a punta.
python -m unittest tests.test_workflow.DefensiveWorkflowTests.test_case_can_be_triaged_assigned_documented_and_closed -v

# Reproduzca el inventario de archivos y líneas.
python tools/audit_scale.py
```

### Lista Manual de Aceptación

| Comprobación | Resultado esperado |
|---|---|
| Iniciar sesión como `responder` | Aparece el panel del cliente actual |
| Ejecutar simulación sintética | Los eventos normalizados generan alertas |
| Abrir alerta de severidad alta | Aparecen caso vinculado y evidencia |
| Asignar, comentar y adjuntar texto | Se actualizan datos y cronología |
| Ejecutar playbook | Simulación guardada sin cambios externos |
| Resolver caso | Se registran cierre de caso y alerta |
| Verificar el informe descargado | El verificador offline comprueba estructura y checksum, sin afirmar autenticidad del origen |
| Marcar alerta de ruido | Cambia la métrica de falsos positivos |
| Iniciar sesión en el otro cliente | Eventos, indicadores y casos siguen separados |

---

</details>

## 📊 Métricas & Monitoreo

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

### Métricas de Código

| Métrica | Valor verificado |
|---|---:|
| Archivos propios `.py`, `.js` y `.css` inventariados | 62 |
| Archivos con al menos 101 lineas efectivas | 62 |
| Lineas efectivas en archivos contados | 10.567 |
| Archivos por debajo de 101 líneas efectivas | 0 |
| Meta de 1.001 archivos alcanzada | No, 62 archivos contados |
| Metodos de prueba automatizados | 306 |
| Dependencias externas de runtime | 0 |

El auditor reproducible excluye líneas vacías y comentarios solos de Python, JavaScript y CSS. Enumera cada archivo y cualquier insuficiencia. La documentación, configuración, datos, SQLite, cachés y salidas generadas no cuentan como código.

### Señales de Runtime

| Señal | Fuente |
|---|---|
| Eventos aceptados, duplicados y rechazados | Respuesta de ingesta y conteos de eventos |
| Alertas abiertas por severidad y edad | `GET /api/dashboard` |
| Incumplimientos de objetivos de respuesta | Sección `response_sla` del panel |
| Vigencia de conectores | Sección `ingestion_health` del panel |
| Asignación y carga de casos | Lista de carga del panel |
| Falsos positivos | Resumen de calidad de detección |
| Acciones administrativas e integridad de auditoría | `GET /api/audit` |
| Integridad SQLite, claves foráneas y cadena | `python -m sentinel_soc.cli check` |

```powershell
# Compruebe la base persistente y el schema.
python -m sentinel_soc.cli check

# Consulte límites efectivos sin revelar secretos.
python -m sentinel_soc.cli config

# Consulte el endpoint de preparación.
Invoke-RestMethod http://127.0.0.1:8080/api/health

# Revise el inventario y los límites.
python tools/audit_scale.py --json
```

| Estado | Significado |
|---|---|
| HTTP 200 | Lectura o modificación completada |
| HTTP 201 | Se creó caso, conector, playbook o importación |
| HTTP 202 | Lote recibido para ingesta |
| HTTP 400 | Solicitud o validación incorrecta |
| HTTP 401 | Sesión ausente o inválida |
| HTTP 403 | Rol o política CSRF denegó la acción |
| HTTP 404 | Recurso inexistente para el cliente actual |
| HTTP 409 | Conflicto de unicidad o relación |
| HTTP 429 | Se alcanzó el límite de ingesta del cliente |
| HTTP 500 | Error inesperado; use el ID de solicitud en logs locales |

---

</details>

## ⚠️ Limitaciones Conocidas

<details>
<summary>▶️ <strong>Haga clic para expandir / contraer esta sección</strong></summary>

> [!IMPORTANT]
> El feed usa direcciones IP de documentación y nombres reservados `.invalid`. Es material de formación, no inteligencia activa ni conector de producción.

| Categoría | Problema | Estado |
|---|---|---|
| Escala solicitada | Los 1.001 archivos sustantivos de codigo y pruebas aun no existen. | Abierta: la auditoria verifica 62 archivos; faltan 939. |
| Servidor web | `wsgiref` sirve para demo local y carece de controles de concurrencia de producción. | ⚠️ Abierta |
| Identidad | Las cuentas demo usan claves de ejemplo; no hay SSO ni MFA. | ⚠️ Abierta |
| Conectores | Adaptadores API locales, sin polling programado ni broker. | ➕ Intencional |
| Detección | Matchers fijos, sin lenguaje de expresiones creado por usuarios. | ➕ Intencional |
| Syslog | Cobertura acotada de RFC3164 y RFC 5424, sin extensiones específicas de cada fabricante. | ⚠️ Abierta |
| Auditoría | La cadena detecta ediciones y huecos; un administrador local puede recalcularla sin un ancla externa firmada. | ⚠️ Abierta |
| Adjuntos | Texto validado sin servicio antivirus. | ⚠️ Abierta |
| Enriquecimiento | El país viene del evento sintético; no hay geolocalización o ASN externo. | ➕ Intencional |
| Backup | Las bases WAL requieren backup y restauración compatibles con SQLite. | ⚠️ Abierta |

> [!TIP]
> El próximo paso de mayor valor es adaptar identidad y despliegue de producción y exportar auditoría a un almacén externo protegido.

---

</details>

---

<div align="center">

---

### 🛡️ Sentinel SOC Platform

*Observa con cuidado. Conserva evidencia. Responde con aprobación.*

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square)
![SQLite](https://img.shields.io/badge/SQLite-transaccional-003B57?style=flat-square)
![Pruebas](https://img.shields.io/badge/unittest-306%20aprobadas-2E7D32?style=flat-square)
![Red](https://img.shields.io/badge/Runtime-local-00897B?style=flat-square)

<br/>

```
"Una cronología clara convierte señales en evidencia.
 Una respuesta cuidadosa convierte evidencia en aprendizaje."
```

</div>

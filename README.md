# Ethical Security Copilot (MCP)

Servidor MCP que ejecuta comprobaciones técnicas **solo dentro de una autorización firmada**. El alcance se verifica en el backend antes de cada operación; lo que diga el chat no autoriza nada.

## Instalación y pruebas
    npm install
    npm test            # 24 pruebas sobre Postgres en proceso (PGlite) con el esquema real de supabase/migrations. Node >= 22

## Secretos
    export ESC_SIGNING_KEY=$(openssl rand -hex 32)   # firma de autorizaciones; sin valor por defecto
    export ESC_DATABASE_URL='postgres://postgres:<CLAVE>@db.<ref>.supabase.co:5432/postgres'   # Supabase (conexión directa o pooler)
Guarda ambos valores fuera del repositorio (nunca en el chat ni en Git). La conexión a Supabase exige TLS verificado. Si cambia, las autorizaciones existentes quedan inválidas (firma no coincide).

## Roles y canales
- Humano (CLI): `npx tsx src/cli.ts create-assessment a.json | advance <id> <estado> | approve <planId> | release-kill-switch | verify-audit`
- Agente (LLM, MCP): `ESC_ROLE=agent npx tsx src/main.ts` — no puede crear autorizaciones, aprobar ni liberar el kill switch.

Ciclo: `draft → scope_validated → planned → approved` (humano) → ejecución (agente, con aprobación por plan en modo activo o si el módulo cambia estado) → `report_generate` lleva a `reported`.

## Configuración en un cliente MCP
    { "mcpServers": { "ethical-security-copilot": { "command": "npx", "args": ["tsx", "src/main.ts"],
      "env": { "ESC_ROLE": "agent", "ESC_DATABASE_URL": "<url>", "ESC_SIGNING_KEY": "<tu clave>" } } } }

## Base de datos (Supabase / Postgres)
El esquema vive en `supabase/migrations/` (auditoría append-only, RLS sin políticas, permisos revocados a `anon`/`authenticated`). Solo el servidor y el CLI deben conectarse, con credenciales privadas; no expongas estas tablas por la API pública. Las pruebas usan el mismo SQL sobre PGlite.

## Laboratorio
Para practicar sin tocar sistemas reales, hay un objetivo ficticio local:

    docker compose up -d     # objetivo ficticio en 172.28.0.10 (red aislada, sin Internet)
Usa `mode: "lab"`; el Policy Engine solo admite localhost, `*.lab.internal` y 172.28.0.0/16. Solo funciona
corriendo el servidor ESC en tu propia máquina (no desde la consola desplegada en Render).

## Límites
Módulos integrados sin shell (TCP connect, HEAD HTTP, análisis estático). Los hard limits (DoS, fuerza bruta, exfiltración, persistencia, movimiento lateral) se bloquean por diseño. Firma HMAC con clave en el entorno; para separar autorizador y servidor, migrar a Ed25519.


## Alojar en Render (transporte HTTP)
El servidor HTTP (`dist/http.js`) es sin estado, con token Bearer y rol fijado por el servidor (solo `agent`, `analyst` o `auditor`; autorizar y aprobar se hace siempre con el CLI, nunca por la red).

Build: `npm ci --include=dev && npm run build` · Start: `npm start` · Health check: `/healthz`

Variables de entorno (créalas en el panel de Render; **nunca** en el repositorio):
| Variable | Obligatoria | Contenido |
|---|---|---|
| `NODE_VERSION` | Recomendada | Versión de Node.js en Render (`22` o superior). |
| `ESC_SIGNING_KEY` | Sí | Clave de firma (mín. 32 car.). Debe ser la **misma** que uses en el CLI. |
| `ESC_HTTP_TOKEN` | Sí | Token Bearer de los clientes MCP (mín. 32 car.). |
| `ESC_DATABASE_URL` | Sí | Cadena del **Session pooler** de Supabase (Render no tiene IPv6; la conexión directa de Supabase sí lo exige). |
| `ESC_DATABASE_CA` | Sí (Supabase) | Certificado CA de Supabase en PEM (Database → Settings → SSL configuration). TLS siempre se verifica. (En local también sirve `ESC_DATABASE_CA_FILE`). |
| `ESC_ALLOWED_HOSTS` | Opcional | Dominios propios adicionales separados por coma. `RENDER_EXTERNAL_HOSTNAME` ya se acepta. |
| `ESC_ROLE` | Opcional | Rol del transporte HTTP MCP (`agent` por defecto; solo admite `agent`, `analyst` o `auditor`). |
| `PORT` | Automática | Puerto HTTP asignado por Render (por defecto `3000`). |

*(Nota: si en despliegues anteriores tenías variables `GOOGLE_WORKSPACE_CLIENT_ID`, `GOOGLE_WORKSPACE_CLIENT_SECRET` o `GOOGLE_WORKSPACE_REDIRECT_URI`, ya son obsoletas y puedes eliminarlas de Render: los conectores OAuth de correo/identidad se sustituyeron por el webhook firmado + motor de correlación).*

Cliente MCP remoto: URL `https://<servicio>.onrender.com/mcp` con cabecera `Authorization: Bearer <ESC_HTTP_TOKEN>`.
Para el CLI humano apunta a la misma base: `ESC_DATABASE_URL=… ESC_SIGNING_KEY=… npx tsx src/cli.ts …`.

## Interfaz web y creación de usuarios

Consola en `/app/` (misma instancia que el MCP en `/mcp`): panel, Escudo Preventivo, evaluaciones con ciclo de vida, planes (aprobación humana), hallazgos, informes, auditoría con verificación de la cadena y gestión de usuarios.

- **Sin registro público:** por seguridad, la pantalla de login no permite auto-registro.
- Cuentas propias (usuario + contraseña, scrypt), sesión con cookie `HttpOnly`/`SameSite=Strict`, token CSRF, bloqueo tras 5 fallos y cierre por inactividad (30 min).
- Roles: `authorizer`, `operator`, `analyst`, `auditor`.
- La consola también puede lanzar módulos y usar el kill switch directamente (no solo por MCP): `POST /api/assessments/:id/scan` y `POST /api/scan/stop` (authorizer, operator), con la misma lógica compartida de alcance, ventana, ritmo y aprobación de plan (`src/scan.ts`).

### 1. Crear el primer usuario autorizado (una sola vez, al desplegar)
Quien clone o despliegue el repositorio debe aplicar primero las migraciones de `supabase/migrations/` en su base de datos y crear el primer usuario `authorizer` desde la terminal, apuntando a la **misma** `ESC_DATABASE_URL` y `ESC_SIGNING_KEY` que usa Render:

```bash
# Linux / macOS
ESC_DATABASE_URL="..." ESC_SIGNING_KEY="..." npx tsx src/cli.ts create-user <usuario> authorizer
```

```powershell
# Windows (PowerShell)
$env:ESC_DATABASE_URL="..."
$env:ESC_SIGNING_KEY="..."
npx tsx src/cli.ts create-user <usuario> authorizer
```

La contraseña temporal se pide oculta (mínimo 12 caracteres) y el sistema obligará a cambiarla en el primer inicio de sesión. Otros comandos de soporte por CLI: `reset-password`, `unlock-user`, `list-users`.

### 2. Crear los demás usuarios (desde la consola web)
Una vez que el `authorizer` entra a `/app/`, abre el menú **Usuarios** (`#/usuarios`) y pulsa **Nuevo usuario** para crear cuentas de `authorizer`, `operator`, `analyst` o `auditor` con contraseña temporal (que cada persona deberá cambiar al entrar por primera vez). Desde esa misma vista puede cambiar roles, restablecer contraseñas, desbloquear o deshabilitar cuentas.

## Conectar Claude (OAuth)

El servidor MCP acepta, además del token fijo `ESC_HTTP_TOKEN`, OAuth 2.1 con PKCE (registro dinámico de clientes). En Claude: *Conectores → Agregar conector personalizado* con `https://<tu-servicio>.onrender.com/mcp`. Se abrirá la consola para que un **authorizer** inicie sesión y apruebe la conexión. El token resultante solo da el rol de agente del MCP (nunca permisos de la consola), caduca en 1 h con refresh rotatorio, y deja de valer si esa cuenta se deshabilita o deja de ser authorizer.

## Módulos y manual

Módulos de evaluación incluidos: `config_audit`, `tcp_port_check`, `http_header_audit`, `tls_audit`, `cookie_audit`, `cors_audit`, `http_methods_audit`, `dns_email_audit`, `exposed_files_audit`, `typosquat_audit`, `osint_recon` (subdominios `crt.sh`, DNS/CAA y detección de WAF/tecnologías) y `lab_write_probe`. Todos son de solo lectura o de impacto mínimo y pasan por el Gateway (alcance, ventana, ritmo, kill switch). Desde la consola web, la pestaña **Ejecutar escaneos** permite lanzarlos con aprobación humana integrada y botón de auditoría completa.

**Importador Kali / Strix / SARIF (`POST /api/assessments/:id/import-strix`):** desde **Evaluaciones → Hallazgos** puedes subir o pegar reportes de **`nmap -oX` (XML)**, **`nuclei -jsonl` (JSONL)**, **`usestrix/strix` (`vulnerabilities.json`)** y **SARIF 2.1.0 (`findings.sarif`)**. Cada resultado se valida contra el alcance autorizado, redacta secretos y entra en estado `unverified` para triaje humano.

**Multi-cliente, 2FA, Reporte Ejecutivo y Auditoría:**
- **Aislamiento por cliente (`organization`):** los usuarios asignados a una empresa ven únicamente sus evaluaciones, incidentes, auditorías de postura, reporte ejecutivo, fuentes/eventos atribuidos y usuarios de su organización (un usuario con `organization = null` tiene acceso global).
- **2FA / TOTP:** autenticación de dos factores RFC 6238 en **Mi cuenta** con 8 códigos de respaldo de un solo uso y restablecimiento por Autorizador.
- **Reporte Ejecutivo Mensual (`GET /api/reports/executive`):** consolidado de métricas por cliente o global exportable en **PDF**.
- **Alertas y Cloudflare WAF por cliente:** overrides por `organization` con respaldo global.
- **Exportación de auditoría:** descarga en **CSV** y **JSON** desde **Auditoría** (`GET /api/audit/export`) respetando el aislamiento por cliente.
- **Defensa Móvil (MTD) bajo política Zero-Content:** enrolamiento de un solo uso (`POST /api/devices/enroll`), ingesta firmada HMAC-SHA256 (`POST /api/ingest/device`), **Triaje Web Zero-Install** (`/app/mobile-check.html?token=...` + `POST /api/mobile/triage` con análisis local de APK en memoria), motor de **Baseline/Drift**, reglas **MITRE ATT&CK for Mobile** (`T1417`, `T1557`, `T1624`, `T1407`, `T1437`), playbooks de contención, Kill switch por dispositivo, soporte WebUSB y agente CLI de referencia en [`integrations/mobile/audit-agent.mjs`](integrations/mobile/audit-agent.mjs). *(Nota: sondas TCP JA4 crudas y servidor DNS DoT/UDP requieren un proxy/edge externo fuera de Render).*

El manual de uso (conceptos, flujo, catálogo de módulos, herramientas MCP, mapa de cobertura frente a OWASP/MITRE, solución de problemas) está en [`web/manual.md`](web/manual.md) y en el menú **Manual** de la consola.

## Escudo Preventivo, Postura y Threat Intel

Módulo pre-ataque (`#/prevencion`) y herramientas MCP dedicadas (`threat_check`, `typosquat_check`, `ioc_enrich`):
- **Verificador rápido pre-ataque:** analiza enlaces/páginas web, correos, mensajes de WhatsApp/SMS, llamadas (vishing) y alertas bancarias; calcula puntaje de riesgo (`0–100`), extrae IOCs (incluidos teléfonos) y permite escalar a Incidente en 1 clic.
- **Auditoría de Postura Preventiva:** 28 controles ponderados en 6 categorías (correo, web, banca/billeteras, WhatsApp, redes sociales, telefonía/SIM Swapping) persistidos en `public.prevention_audits` con reporte **PDF**.
- **Detector de Typosquatting & Threat Intel:** consulta DNS pasivo (`A` y `MX`) de variantes clonadas y enriquece IPs/dominios/URLs en vivo contra **URLhaus**, **RDAP** y **Spamhaus ZEN**.

## Incidentes: Respuesta a Incidentes / Defensa Activa

Sesión aparte de las evaluaciones, para cuando la organización está siendo atacada ahora mismo. Analiza evidencia que tú aportas (logs, cabeceras de correo) para extraer IOCs y patrones de ataque, genera reglas de contención (iptables, ufw, nginx, Cloudflare) y el informe del caso con guía de a quién reportarlo. No toca ninguna red: las reglas se generan para que el propio equipo las aplique en su infraestructura.

Herramientas MCP: `incident_open` (solo autorizador/operador), `incident_types_set`, `incident_targets_set`, `incident_evidence_analyze`, `incident_contain_plan`, `incident_report` (además de `threat_check`, `typosquat_check` e `ioc_enrich`).

**Operación real en Incidentes:** cada evidencia calcula y guarda su **hash SHA-256 forense** y persiste los patrones detectados; soporta tipos especializados (`banking_financial_fraud`, `vishing_smishing`, `sim_swapping`, `social_media_takeover`, `bec_social_engineering`, `mobile_malware_spyware`, `whatsapp_account_takeover`, `facebook_account_takeover`, etc.), **bitácora de acciones reales y radicados** (`public.incident_actions`), cartas listas para **Abuse/Takedown**, **Banco/Operador** y **CAI Virtual/colCERT**, reglas ampliadas para **DNS (`dns_blocklist`)**, **filtro de correo (`mail_filter`)** y **teléfonos**, y **bloqueo directo de IPs en Cloudflare WAF** con confirmación humana explícita (`public.cloudflare_config`).

**Herramientas de bloqueo disponibles.** Igual que el tipo de incidente, el caso puede marcar (al abrirlo o después con "Marcar / editar herramientas de bloqueo") cuáles herramientas de contención tiene el equipo: firewall/`iptables`-`ufw`, Nginx o Cloudflare. Es solo una preselección — si no se marca ninguna, el plan de contención se genera igualmente para las tres; si se marcan una o varias, "Generar reglas de bloqueo" solo produce esas. Nunca se aplica nada por sí sola.

**Tipo de incidente (check-out humano + detección automática).** Cada caso puede marcarse con uno o varios tipos (phishing, intrusión en la red, malware/ransomware, DDoS, fuga de datos, acceso no autorizado, ataque web, otro). Dos caminos, ambos sin saltarse al humano:
- **Manual**: al abrir el caso, o después con "Marcar / editar tipos", el humano marca los checkboxes que correspondan (`incident_types_set`).
- **Automático (solo sugerencia)**: al analizar cada evidencia, `incident_evidence_analyze` también devuelve `suggestedTypes` — tipos que el sistema detecta por los patrones ya reconocidos (SPF/DKIM/DMARC fallidos, fuerza bruta, inyección, exfiltración, etc.), cada uno con su razón. La sugerencia nunca se guarda sola: la consola la muestra junto con las opciones de bloqueo de ese tipo y dos botones, "Marcar estos tipos" u "Omitir" — el humano decide.

Una vez marcado un tipo (manual o aceptando la sugerencia), el caso muestra su guía de contención y un plan de actuación con IA para ese tipo, pensado para orientar al equipo — nunca se aplica nada automáticamente desde la plataforma.

**Asistencia de IA para todos los tipos marcados.** Cada tipo incluye "Pedir plan de respuesta a la IA", que prepara un plan contextual usando el resumen, los activos, la evidencia y la guía correspondiente. En el chat del incidente, un autorizador u operador puede marcar "Autorizar acciones limitadas de consola en esta consulta" para delegar, por una sola consulta, guardar análisis de evidencia y actualizar tipos/herramientas confirmados. La autorización queda auditada y se desactiva al enviar. No da acceso a cuentas externas ni ejecuta bloqueos: los planes son borradores y cualquier cambio en Facebook, WhatsApp, correo o infraestructura debe hacerlo su titular/equipo en el servicio oficial.

**Recuperación supervisada de Facebook.** Al marcar `facebook_account_takeover`, el incidente ofrece un flujo para confirmar el consentimiento del titular, abrir los canales oficiales, recuperar primero el correo o teléfono asociado cuando haga falta y separar la cuenta personal de los activos empresariales. El titular opera Facebook e introduce directamente cualquier contraseña, código, CAPTCHA o documento. La consola no accede a sesiones de Meta ni automatiza la verificación de identidad; Facebook conserva esa decisión. Para activos empresariales, otro administrador legítimo puede revisar permisos y el titular puede contactar el soporte que tenga disponible.

**Exportar a PDF.** Tanto el informe de un incidente (`GET /api/incidents/:id/report?format=pdf`) como la vista previa del informe de una evaluación (`GET /api/assessments/:id/report?format=pdf&includeStates=...`) se pueden descargar en PDF con un clic ("Descargar PDF" en la consola) — útil para entregar a un cliente o adjuntar a una denuncia ante el CSIRT. La descarga de la evaluación es siempre una vista previa: no avanza el ciclo ni reemplaza el "Cerrar informe" (que sigue firmando y cambiando el estado).

## Cadena de suministro (SBOM + vulnerabilidades conocidas)

Pestaña **Cadena de suministro** dentro de cada evaluación. Pegas el manifiesto de dependencias de un proyecto (`package-lock.json`, `package.json`, `requirements.txt`, o una lista manual `nombre@versión` para cualquier otro ecosistema) y la plataforma genera el SBOM y lo cruza contra [OSV.dev](https://osv.dev) para detectar vulnerabilidades conocidas (CVE/GHSA). Es puramente pasivo: no instala ni ejecuta nada, y ningún hallazgo se guarda solo — "Registrar hallazgo" solo prellena el formulario para que un humano confirme severidad y CVSS.

Herramienta MCP: `supply_chain_analyze` (autorizador, operador, analista, agente). Ruta web: `POST /api/assessments/:id/supply-chain`.

## Módulo de IA por API (además de MCP)

Segunda forma de conectar un modelo de IA, integrada en la propia consola, sin necesitar un cliente MCP aparte. No tiene que ser Anthropic: en *Configuración → Integración IA* un autorizador elige el **proveedor** (Anthropic/Claude, cualquier API **compatible con OpenAI** —OpenAI, Azure OpenAI, un proxy propio, etc., con URL base configurable— o **Google Gemini**), pega su llave y pulsa "Cargar modelos" para elegir el modelo de una lista real obtenida en vivo de esa API (con respaldo para escribir el id a mano si la carga falla). La llave se cifra con AES-256-GCM y nunca se devuelve ni se registra. Los campos de proveedor/URL/llave/modelo solo aparecen una vez marcado "Activar el módulo de IA". Desde ahí, el panel *Asistente de IA* de cada incidente deja pedirle a la IA que analice la evidencia, genere el plan de contención o el informe, en lenguaje natural — con el mismo ciclo de herramientas sea cual sea el proveedor elegido.

Disponible en dos lugares, en un panel *Asistente de IA* fijo en la columna derecha (se mantiene a la vista mientras se desplaza el resto de la página; en pantallas angostas pasa a una sola columna):
- **Incidentes**: analizar evidencia, generar el plan de contención y el informe (`incident_evidence_analyze`, `incident_contain_plan`, `incident_report`), y marcar tipos de incidente o herramientas de bloqueo disponibles (`incident_types_set`, `incident_targets_set`) **solo** tras la confirmación explícita del humano en el chat. Nunca abre ni cierra un incidente.
- **Evaluaciones**: validar alcance (`scope_validate`), lanzar un módulo (`scan_initiate`) **solo** cuando el humano lo pida explícitamente en el chat — en modo activo o si el módulo cambia estado, la primera llamada no ejecuta nada: devuelve un plan `pending_approval` que un humano (`operator`) debe aprobar aparte con un token de un solo uso, exactamente igual que por MCP o por la consola —, detener todo con el kill switch (`scan_stop`), analizar cadena de suministro (`supply_chain_analyze`), registrar hallazgos y redactar un borrador del informe (`finding_create`, `report_generate`). Nunca abre ni cierra la evaluación ni aprueba un plan por su cuenta — eso sigue siempre a cargo de un humano.

En ambos casos, el asistente actúa con exactamente los mismos permisos que ya tenía el rol `agent` por MCP — ni una herramienta más. Cada acción que dispara queda en el mismo registro de auditoría encadenado, con el actor `ia-modulo:<usuario>`.

**Chat de creación** (listados de *Incidentes* y *Evaluaciones*): antes de que el caso exista, se puede conversar con la IA para armarlo — describe lo que pasa (o lo que quieres evaluar) y ella pregunta lo que falte. Ni `incident_open` ni `assessment_create` están en `RolePermissions.agent` (abrir un caso o crear una autorización lo decide siempre un humano, nunca la IA por su cuenta), así que este chat **no abre ni crea nada**: solo arma un borrador (`incident_draft` / `assessment_draft`) que el humano revisa y confirma con un clic — ese clic llama a la misma ruta humana de siempre (`POST /api/incidents` o `/api/assessments`, con el mismo permiso de rol de siempre). Al confirmar, la conversación que lo originó pasa a ser el historial de IA del caso nuevo, así que "continúa" sin cortes dentro de él.

## Alertas por webhook

Estrictamente informativo: la plataforma nunca actúa sola a partir de una alerta, solo avisa. Un
authorizer las activa en *Configuración → Alertas por webhook*: define una URL propia (un endpoint
suyo, o un servicio como n8n, un webhook de Slack/Teams, etc.) y un umbral de severidad mínimo. A
partir de ahí, un POST en JSON se envía cuando:

- se registra un **hallazgo** (`finding_create`, por MCP o por la consola) de severidad igual o
  superior al umbral elegido;
- se **abre un incidente** (si la opción "Avisar también al abrir un incidente" está activa).

El cuerpo lleva `type`, `title`, `severity`, `asset`, `assessmentId`/`incidentId`/`findingId` y
`url` (enlace a la consola, cuando se conoce el host público). Si se define un secreto, cada envío
incluye la cabecera `X-ESC-Signature` con un HMAC-SHA256 del cuerpo para que el endpoint propio
verifique el origen; el secreto se guarda cifrado (AES-256-GCM), igual que la llave del módulo de
IA. Hay un botón "Enviar alerta de prueba" para comprobar la entrega sin esperar a un hallazgo
real. Un fallo o una caída del webhook nunca rompe el flujo principal — solo queda auditado
(`alert:sent` / `alert:failed`).

## Fuentes entrantes de eventos y correlación en tiempo real

En *Configuración → Fuentes de seguridad*, un authorizer registra un endpoint receptor por cada fuente (EDR, identidad, correo, firewall, nube...) y le asigna, si corresponde, el cliente/organización dueño de esa fuente. Cada fuente tiene una clave HMAC aleatoria, cifrada en la base de datos y mostrada solo al crearla o rotarla. Las peticiones `POST /hooks/security/:id` deben enviar `X-ESC-Timestamp` (Unix en segundos) y `X-ESC-Signature: sha256=<hex>`, calculada como HMAC-SHA256 sobre `timestamp + "." + cuerpo JSON exacto`. Se aceptan marcas de tiempo con una diferencia máxima de cinco minutos; el tamaño máximo es 64 KiB; los eventos repetidos por `eventId` se descartan de forma idempotente. Cada evento se valida, se almacena y queda en la cadena de auditoría.

Esquema mínimo: `eventId`, `observedAt` (ISO 8601), `severity` (`info|low|medium|high|critical`), `category`, `title` y `summary`; `asset` (host, usuario, IP…) y `data` son opcionales, pero `asset` es lo que usa el motor de correlación para agrupar señales del mismo origen.

**Motor de correlación (determinista, nunca la IA).** Tras guardar cada evento con `asset`, se consultan los eventos del mismo activo en los últimos 60 minutos que todavía no estén atados a ningún incidente, y se abre (o alimenta, si ya hay uno abierto para ese activo) un incidente automáticamente cuando: hay al menos un evento `critical`, o al menos 2 eventos `high`/`critical`, o al menos 4 eventos `medium` o más. Una señal aislada se queda solo en "Eventos recibidos" (posible ruido); varias señales coherentes crean un incidente marcado como `source: "correlation"` (badge "Auto-correlado" en la consola), con las señales ya adjuntas como evidencia (`kind: "security_event"`) para que una persona lo clasifique. El incidente queda atribuido al cliente/organización configurado en la fuente; si la fuente no tiene cliente asignado, el incidente igual se abre (para no perder la señal) pero queda marcado como pendiente de asignar, editable después desde "Asignar cliente". **El motor solo decide cuándo abrir o alimentar el expediente — nunca ejecuta ni propone por sí mismo ninguna acción de contención**, que sigue exigiendo siempre un plan y una aprobación humana (ver más abajo).

**Wazuh** es la primera fuente con una guía de integración propia (agente ya desplegado en los equipos/servidores del cliente, en tiempo real): se crea una fuente con proveedor "Wazuh", y en el manager se instala el script `integrations/wazuh/custom-esc` (incluido en este repositorio) como `custom-integration`, configurado en `ossec.conf` con la URL del endpoint y la clave HMAC de la fuente. El script traduce el formato nativo de alerta de Wazuh (incluida su escala de severidad 0–16) al esquema de arriba y firma cada envío; los pasos exactos están en el propio `integrations/wazuh/custom-esc` y en la consola, sección "Conectar un agente Wazuh".

Otras fuentes que exponen una API de consulta en vez de empujar alertas (por ejemplo Microsoft 365 Defender o Google Workspace Admin Reports) pueden integrarse con un pequeño proceso programado que traduzca y firme sus eventos contra el mismo webhook genérico; no hay, por ahora, un conector OAuth nativo para ellas en esta plataforma — se retiraron los que existían (Google Workspace, Microsoft Entra ID) en favor de este modelo único de entrada firmada + correlación, más fácil de extender a cualquier fuente sin depender de un flujo de consentimiento OAuth por cliente.

## Defensa Móvil (MTD) y Telemetría Visual en Tiempo Real

En `/app/#/movil`, la plataforma incorpora diagnóstico sin instalación (**Triaje Web Zero-Install**) y monitoreo continuo firmado con HMAC-SHA256 bajo política estricta **Zero-Content**:

```bash
# Primera vez (enrola y queda transmitiendo cada 15s, respondiendo órdenes remotas):
node integrations/mobile/audit-agent.mjs --url https://ethical-security-copilot.onrender.com --enroll <TOKEN> --watch

# Siguientes ejecuciones en el mismo equipo (reutiliza ./esc-mobile-device.json):
node integrations/mobile/audit-agent.mjs --watch
```

Incluye anillo de postura `0–100`, radar geográfico SVG por IP/GPS, tabla filtrable de conexiones TCP y puertos en escucha con enriquecimiento Threat Intel en 1 clic, inventario de procesos/paquetes, confirmación en vivo de órdenes (`POST /api/devices/commands/ack`) e informe descargable en PDF (`GET /api/mobile/devices/:id/report?format=pdf`).




# Manual de uso

## 1. Qué es esta herramienta

Ethical Security Copilot es una plataforma de **prevención, respuesta a incidentes y auditoría de seguridad ética** bajo control humano estricto.

Principio rector: **sin autorización firmada, alcance claro y una persona al mando, no se ejecuta nada.**

- **Escudo Preventivo**: analiza enlaces, correos, WhatsApp/SMS, llamadas (vishing), fraudes bancarios y dominios clonados (typosquatting) antes de que ocurra el daño, además de medir la postura de endurecimiento por cliente con reporte PDF.
- **Respuesta a Incidentes**: registra evidencias con huella SHA-256, redacta secretos, coordina contención (reglas de firewall, Nginx, DNS, correo y bloqueo directo en Cloudflare WAF tras confirmación humana) y genera cartas accionables y reportes PDF.
- **Evaluaciones autorizadas**: un agente de IA (por API interna o por MCP externo) realiza el trabajo técnico dentro del alcance, ventana y ritmo firmados. Nunca puede ampliar el alcance, aprobar sus propios planes activos ni liberar el kill switch.
- **Auditoría encadenada por hash**: cada acción queda registrada; cualquier alteración se detecta con *Verificar cadena*.

## 2. Panel de Operaciones y Reporte Ejecutivo

El **Panel** centraliza en tiempo real los incidentes activos, el promedio de postura preventiva, los planes esperando aprobación y el **Reporte ejecutivo por cliente**.

![Panel de Operaciones con KPIs, Reporte Ejecutivo por cliente e incidentes activos](/app/manual/01-panel.png)

- **Reporte ejecutivo por cliente**: selecciona el cliente (o *Consolidado global* si tienes acceso global) y el periodo (`30`, `90` o `365` días) para ver métricas de incidentes, hallazgos confirmados, postura e IOCs recurrentes, y descargar el **PDF ejecutivo** en 1 clic.
- **Kill switch** (*Detener todo*): corta de inmediato cualquier escaneo en curso. Operadores y autorizadores globales pueden activarlo; solo un autorizador global lo libera.

## 3. Roles, aislamiento por cliente y 2FA

| Rol | Qué puede hacer |
|---|---|
| Autorizador | Crea evaluaciones, avanza el ciclo, aprueba planes, abre/cierra incidentes, gestiona usuarios y configura alertas/Cloudflare (y si es global: IA, fuentes MCP y kill switch global). |
| Operador | Abre/cierra incidentes, aprueba o rechaza planes, ejecuta bloqueo Cloudflare WAF tras confirmación y activa el kill switch. |
| Analista | Trabaja sobre evaluaciones e incidentes existentes (registra hallazgos, triaje, sube evidencia, ejecuta auditorías de postura e informes). No crea evaluaciones ni abre incidentes nuevos. |
| Auditor | Solo lectura en evaluaciones/incidentes y acceso al registro de auditoría. |

![Vista de Usuarios con aislamiento por cliente y guía de roles](/app/manual/04-usuarios.png)

- **Aislamiento por cliente (Organización)**:
  - **Global (vacío)**: ve y administra todos los clientes, evaluaciones, incidentes, configuración global y auditoría completa.
  - **Empresa específica (ej. `jojama`)**: el usuario ve **únicamente** evaluaciones, incidentes, auditorías de postura, reporte ejecutivo y usuarios de esa misma empresa. Un **Autorizador** asignado a una empresa puede crear y administrar usuarios solo dentro de su propia empresa.
- **Autenticación en dos pasos (2FA / TOTP)**: cada usuario puede activar 2FA en **Mi cuenta** usando Google Authenticator, Authy o 1Password y guardar sus 8 códigos de respaldo de un solo uso. Si un usuario pierde su dispositivo, un **Autorizador** puede restablecerle el 2FA desde **Usuarios**.

## 4. Escudo Preventivo y Postura

Pensado para verificar amenazas **antes** de hacer clic o transferir dinero, y para medir el nivel de blindaje de un cliente.

![Escudo Preventivo: verificador pre-ataque, postura preventiva y typosquatting](/app/manual/02-prevencion.png)

- **Verificador Pre-Ataque**: analiza URLs, cabeceras de correo (SPF/DKIM/DMARC, BEC), mensajes de WhatsApp/SMS, reportes de vishing y alertas bancarias. Si detecta riesgo alto, permite abrir un incidente formal en 1 clic adjuntando el análisis.
- **Postura Preventiva**: evalúa controles en 6 categorías (correos, web/dominios, banca, WhatsApp, redes sociales y telefonía/SIM Swapping), calcula el puntaje ponderado y exporta el informe en **PDF**.
- **Detector de Typosquatting**: genera variantes de un dominio y verifica cuáles están activas en DNS.

## 5. Respuesta a Incidentes y Cloudflare WAF

Para cuando a la organización o titular lo están atacando **ahora mismo**. Mantiene el límite ético: **nunca ataca ni escanea sistemas de terceros**.

![Detalle de Incidente: protocolo guiado, bitácora, evidencia SHA-256 y contención](/app/manual/03-incidentes.png)

1. **Abrir incidente**: un Autorizador u Operador registra la organización, severidad y resumen (o usa el asistente de IA para armar el borrador).
2. **Evidencia y cadena de custodia**: pega logs, cabeceras de correo o mensajes; la plataforma calcula el hash **SHA-256**, redacta secretos, extrae IOCs (IPs, dominios, correos, teléfonos) y sugiere el tipo de incidente.
3. **Bitácora y protocolo guiado**: registra acciones tomadas (contención técnica, reporte bancario/operador móvil, denuncia CSIRT/Fiscalía) y genera cartas accionables listas para enviar.
4. **Bloqueo directo en Cloudflare WAF**: si la empresa (o la configuración global) tiene Cloudflare WAF configurado, un Autorizador u Operador puede bloquear IPs atacantes con confirmación explícita en 1 clic.

## 6. Evaluaciones, planes y reportes

![Detalle de Evaluación: alcance autorizado, ciclo de vida, escaneos, planes, hallazgos e informe](/app/manual/06-evaluaciones.png)

1. **Nueva evaluación**: define organización, responsable, modos (*Pasivo*, *Laboratorio*, *Activo controlado*), alcance exacto (IP, CIDR, dominio o URL), exclusiones, ventana de tiempo, ritmo y módulos permitidos.
2. **Ciclo de vida**: *Validar alcance → Pasar a planificación → Aprobar*. La autorización queda firmada criptográficamente.
3. **Ejecución y planes**: en modo pasivo se ejecuta directo; en modo activo o con cambio de estado, se genera un **plan pendiente** que un humano debe aprobar para emitir el token de un solo uso. Incluye el módulo **`osint_recon`** para descubrir subdominios en `crt.sh`, consultar registros DNS/CAA y detectar WAF/tecnologías HTTP.
4. **Hallazgos, Importador Kali/Strix, SBOM e Informe**: registra hallazgos manualmente, importa reportes externos con **Importar Kali / Strix / SARIF** (`Nmap -oX XML`, `Nuclei -jsonl`, `Strix vulnerabilities.json` y `SARIF 2.1.0`, validados contra el alcance), analiza dependencias (SBOM / OSV.dev), haz triaje y descarga el informe en **PDF** o Markdown.

## 7. Configuración, IA, MCP, Auditoría y Fuentes de seguridad

![Configuración: módulo de IA interno, conexión MCP externa, alertas, Cloudflare y fuentes](/app/manual/05-configuracion.png)

- **Integración de IA interna**: conecta tu propia llave de Anthropic, OpenAI o Gemini (cifrada con AES-256-GCM) para usar los asistentes dentro de la consola.
- **Conectar una IA externa por MCP**: en esa misma sección encontrarás tu URL `/mcp` (actualizada automáticamente al dominio desplegado) y las instrucciones para **Claude** y **ChatGPT** (OAuth 2.1 + PKCE en `/app/#/autorizar`), así como los JSON listos para **Cursor, Windsurf, Antigravity y Gemini CLI** (con `ESC_HTTP_TOKEN`).
- **Alertas por webhook y Cloudflare WAF por cliente**: un Autorizador global puede definir valores por defecto y overrides por empresa; un Autorizador de empresa configura únicamente los de su propia organización.
- **Fuentes de seguridad y correlación**: los usuarios globales conectan agentes externos (Wazuh, Fail2ban, Cloudflare o webhooks firmados con HMAC-SHA256) en `/hooks/security/:id`; los Autorizadores de empresa pueden consultar en solo lectura las fuentes y eventos recibidos de su organización.
- **Auditoría y exportación**: en **Auditoría** puedes descargar el historial filtrado en **CSV** o **JSON** (aislado por cliente), y los usuarios globales pueden ejecutar **Verificar cadena**.

## 8. Defensa Móvil (MTD) y Triaje Web Zero-Install

Módulo fundamentado en **NIST SP 800-124 Rev. 2**, **OWASP MASVS** y **MITRE ATT&CK for Mobile** bajo política estricta **Zero-Content** (solo metadatos técnicos; nunca lee SMS, llamadas, fotos ni bases de datos de apps).

- **Triaje Web Zero-Install** (`/app/mobile-check.html?token=...`): desde **Defensa Móvil → Enrolar / Enlace Triaje Web**, genera un enlace de un solo uso para revisar postura del navegador móvil (Client Hints, WebGL, WebAuthn TEE, fugas WebRTC, geolocalización opcional y análisis local de APK en memoria por SHA-256 sin subir el archivo).
- **Agentes / Enrolamiento HMAC (`POST /api/devices/enroll` + `POST /api/ingest/device`)**: compara cada reporte contra el **Baseline** inicial del dispositivo, detecta desviaciones (*drift*) y evalúa reglas **MITRE ATT&CK** (`T1417`, `T1557`, `T1624`, `T1407`, `T1437`), con playbooks de contención y **Kill switch** por dispositivo.
- **Auditoría USB puntual (WebUSB)**: permite detectar dispositivos Android conectados por USB con depuración autorizada desde Chrome/Edge.

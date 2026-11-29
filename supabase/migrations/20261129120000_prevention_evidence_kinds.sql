-- Amplía los tipos de evidencia permitidos para soportar análisis especializados de
-- enlaces/páginas sospechosas, mensajes de WhatsApp/SMS, reportes de llamadas (vishing)
-- y alertas bancarias/fraude financiero.
alter table public.incident_evidence drop constraint if exists incident_evidence_kind_check;
alter table public.incident_evidence add constraint incident_evidence_kind_check
  check (kind in ('log', 'email_headers', 'suspicious_url', 'sms_chat', 'call_report', 'bank_alert', 'security_event', 'other'));

-- Se reemplazan los conectores OAuth nativos (Google Workspace, Microsoft Entra ID) por un modelo de
-- correlación en tiempo real sobre el webhook genérico de seguridad ya existente: cualquier fuente que
-- pueda firmar su evento (Wazuh, Defender, Cloudflare, lo que sea) entra por el mismo camino, y aquí se
-- agrega la atribución por cliente y la correlación/creación automática de incidentes.
drop table if exists public.microsoft_entra_connections;
drop table if exists public.microsoft_entra_oauth_states;
drop table if exists public.google_workspace_connections;
drop table if exists public.google_workspace_oauth_states;
delete from public.security_integrations where provider in ('google_workspace', 'microsoft');

-- A qué cliente pertenece cada fuente: sin esto, un evento no sabe a nombre de quién abrir un incidente.
alter table public.security_integrations add column if not exists organization text;
alter table public.security_integrations add column if not exists contact_name text;
alter table public.security_integrations add column if not exists contact_email text;

-- Qué incidente (si alguno) absorbió ya este evento como evidencia, para no duplicarlo ni re-correlacionarlo.
alter table public.security_events add column if not exists incident_id uuid references public.incidents(id) on delete set null;
create index if not exists security_events_incident_idx on public.security_events (incident_id) where incident_id is not null;
create index if not exists security_events_asset_idx on public.security_events (asset, observed_at desc) where asset is not null;

-- Deja claro en la propia fila si un incidente lo abrió una persona o el motor de correlación determinista
-- (nunca la IA: sigue sin poder abrir incidentes por sí misma). Distinción solo para que la consola lo muestre.
alter table public.incidents add column if not exists source text not null default 'manual' check (source in ('manual', 'correlation'));

-- La evidencia "security_event" es el vínculo entre un incidente y los eventos correlacionados que lo originaron.
alter table public.incident_evidence drop constraint if exists incident_evidence_kind_check;
alter table public.incident_evidence add constraint incident_evidence_kind_check check (kind in ('log', 'email_headers', 'security_event', 'other'));

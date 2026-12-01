-- Configuración de Alertas salientes y Cloudflare WAF por cliente (organization),
-- manteniendo public.alerts_config (id=1) y public.cloudflare_config (id=1) como configuración global por defecto.
create table if not exists public.org_alerts_config (
  org_key text primary key,
  organization text not null,
  enabled boolean not null default false,
  webhook_url text,
  min_severity text not null default 'high',
  notify_incident_open boolean not null default true,
  secret_enc text,
  secret_last4 text,
  updated_by text,
  updated_at timestamptz not null default now()
);

create table if not exists public.org_cloudflare_config (
  org_key text primary key,
  organization text not null,
  enabled boolean not null default false,
  zone_id text not null default '',
  zone_name text not null default '',
  token_enc text,
  token_last4 text,
  updated_by text,
  updated_at timestamptz not null default now()
);

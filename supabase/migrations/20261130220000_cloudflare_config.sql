-- Configuración cifrada de Cloudflare WAF para bloqueo directo de IPs atacantes
-- (siempre bajo confirmación humana explícita de un authorizer/operator; nunca automático).
create table if not exists public.cloudflare_config (
  id int primary key default 1 check (id = 1),
  enabled boolean not null default false,
  zone_id text not null default '',
  zone_name text not null default '',
  token_enc text,
  token_last4 text,
  updated_by text,
  updated_at timestamptz not null default now()
);

alter table public.cloudflare_config enable row level security;
revoke all on public.cloudflare_config from anon, authenticated;

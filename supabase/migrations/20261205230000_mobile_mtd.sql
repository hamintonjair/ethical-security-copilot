-- Módulo de Telemetría, Triaje y Defensa Móvil (MTD) — Política Zero-Content
create table if not exists public.mobile_enroll_tokens (
  id uuid primary key,
  token_hash text not null unique,
  organization text not null,
  label text not null,
  profile text not null,
  created_by text not null,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.mobile_devices (
  id text primary key,
  organization text not null,
  label text not null,
  profile text not null,
  token_hash text not null,
  hmac_secret_enc text not null,
  baseline_json jsonb,
  last_posture_json jsonb,
  last_network_json jsonb,
  status text not null default 'active',
  kill_switch boolean not null default false,
  last_seen timestamptz,
  created_by text not null,
  created_at timestamptz not null default now()
);
create index if not exists mobile_devices_org_idx on public.mobile_devices (lower(organization));

create table if not exists public.mobile_telemetry (
  id uuid primary key,
  device_id text not null references public.mobile_devices(id) on delete cascade,
  telemetry_source text not null,
  telemetry_type text not null,
  received_at timestamptz not null default now(),
  payload_json jsonb not null,
  drift_json jsonb not null default '[]'::jsonb,
  detections_json jsonb not null default '[]'::jsonb
);
create index if not exists mobile_telemetry_dev_idx on public.mobile_telemetry (device_id, received_at desc);

create table if not exists public.mobile_commands (
  id uuid primary key,
  device_id text not null references public.mobile_devices(id) on delete cascade,
  command text not null,
  params_json jsonb not null default '{}'::jsonb,
  status text not null default 'pending',
  created_by text not null,
  created_at timestamptz not null default now(),
  acked_at timestamptz,
  result_json jsonb
);
create index if not exists mobile_commands_dev_idx on public.mobile_commands (device_id, status, created_at);

-- Auditorías de Postura Preventiva (hardening por cliente/titular con puntaje medible y reporte PDF).
create table if not exists public.prevention_audits (
  id uuid primary key,
  organization text not null,
  owner_name text not null,
  notes text not null default '',
  controls_json jsonb not null default '{}'::jsonb,
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists prevention_audits_updated_idx on public.prevention_audits (updated_at desc);

alter table public.prevention_audits enable row level security;
revoke all on public.prevention_audits from anon, authenticated;

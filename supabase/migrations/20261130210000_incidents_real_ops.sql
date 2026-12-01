-- Operación real de incidentes: severidad, persistencia de patrones + hash SHA-256 forense por evidencia,
-- y bitácora persistente de acciones reales / radicados (banco, operador móvil, firewall, denuncia).
alter table public.incidents
  add column if not exists severity text not null default 'medium'
  check (severity in ('low', 'medium', 'high', 'critical'));

alter table public.incident_evidence
  add column if not exists patterns jsonb not null default '[]'::jsonb,
  add column if not exists content_sha256 text;

create table if not exists public.incident_actions (
  id uuid primary key,
  incident_id uuid not null references public.incidents(id) on delete cascade,
  title text not null,
  category text not null default 'containment'
    check (category in ('containment', 'bank_operator', 'legal_report', 'recovery', 'communication', 'other')),
  status text not null default 'done'
    check (status in ('pending', 'in_progress', 'done')),
  ticket_ref text not null default '',
  notes text not null default '',
  actor text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists incident_actions_incident_idx on public.incident_actions (incident_id, created_at asc);

alter table public.incident_actions enable row level security;
revoke all on public.incident_actions from anon, authenticated;

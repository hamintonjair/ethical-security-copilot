-- Aislamiento multi-cliente por organización en usuarios:
-- organization = null => administrador/consultor global (ve todos los clientes).
-- organization = 'Nombre Empresa' => ve únicamente evaluaciones, incidentes, postura y usuarios de esa empresa.
alter table public.users add column if not exists organization text;
create index if not exists users_org_idx on public.users (lower(organization)) where organization is not null;

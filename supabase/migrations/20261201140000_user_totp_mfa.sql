-- Autenticación en dos pasos (2FA / TOTP) por usuario, con códigos de respaldo de un solo uso.
alter table public.users add column if not exists totp_secret_enc text;
alter table public.users add column if not exists totp_enabled boolean not null default false;
alter table public.users add column if not exists totp_recovery_hashes jsonb not null default '[]'::jsonb;

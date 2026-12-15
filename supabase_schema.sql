-- Merlin-AI Supabase Schema (PostgreSQL + RLS)
create extension if not exists pgcrypto;

create table if not exists public.investigations (
    id text primary key,
    user_id uuid references auth.users(id) on delete set null,
    input_mode text not null check (input_mode in ('eml', 'raw_paste')),
    subject text not null default '',
    sender text not null default '',
    risk_score integer not null check (risk_score >= 0 and risk_score <= 100),
    verdict text not null,
    confidence text not null check (confidence in ('High', 'Medium', 'Low')),
    report_json jsonb not null,
    created_at timestamptz not null default now()
);

create index if not exists idx_investigations_created_at
    on public.investigations (created_at desc);

create table if not exists public.vt_cache (
    cache_key text primary key,
    resource_type text not null check (resource_type in ('file', 'domain', 'url')),
    resource_value text not null,
    result_json jsonb not null,
    fetched_at timestamptz not null default now()
);

alter table public.investigations enable row level security;
alter table public.vt_cache enable row level security;

-- Allow authenticated users to read/insert their own rows, and anonymous demo rows (user_id is null)
drop policy if exists "investigations_select_own_or_demo" on public.investigations;
create policy "investigations_select_own_or_demo"
    on public.investigations for select
    using (user_id is null or auth.uid() = user_id);

drop policy if exists "investigations_insert_own_or_demo" on public.investigations;
create policy "investigations_insert_own_or_demo"
    on public.investigations for insert
    with check (user_id is null or auth.uid() = user_id);

drop policy if exists "vt_cache_read_all" on public.vt_cache;
create policy "vt_cache_read_all"
    on public.vt_cache for select
    using (true);

drop policy if exists "vt_cache_write_service" on public.vt_cache;
create policy "vt_cache_write_service"
    on public.vt_cache for insert
    with check (true);

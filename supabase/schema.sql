-- RIWAYA database schema for Supabase
-- Run once in Supabase Dashboard > SQL Editor.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  role text not null default 'listener' check (role in ('listener', 'admin')),
  created_at timestamptz not null default now()
);

create or replace function public.is_riwaya_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, coalesce(new.raw_user_meta_data->>'name', new.email))
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_riwaya on auth.users;
create trigger on_auth_user_created_riwaya
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

create table if not exists public.books (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  author text not null,
  category text not null default 'أخرى',
  description text not null default '',
  cover_url text,
  status text not null default 'draft' check (status in ('draft', 'published')),
  created_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.chapters (
  id uuid primary key default gen_random_uuid(),
  book_id uuid not null references public.books(id) on delete cascade,
  chapter_number integer not null check (chapter_number > 0),
  title text not null,
  audio_path text,
  duration_seconds integer check (duration_seconds is null or duration_seconds >= 0),
  status text not null default 'draft' check (status in ('draft', 'published')),
  created_at timestamptz not null default now(),
  unique (book_id, chapter_number)
);

create table if not exists public.favorites (
  user_id uuid not null references public.profiles(id) on delete cascade,
  book_id uuid not null references public.books(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, book_id)
);

alter table public.profiles enable row level security;
alter table public.books enable row level security;
alter table public.chapters enable row level security;
alter table public.favorites enable row level security;

-- A signed-in user can read their own profile; only admins can read all profiles.
drop policy if exists "profile read own or admin" on public.profiles;
create policy "profile read own or admin" on public.profiles
for select to authenticated
using (id = auth.uid() or public.is_riwaya_admin());

drop policy if exists "admin manages profiles" on public.profiles;
create policy "admin manages profiles" on public.profiles
for all to authenticated
using (public.is_riwaya_admin())
with check (public.is_riwaya_admin());

drop policy if exists "published books are public" on public.books;
create policy "published books are public" on public.books
for select to anon, authenticated
using (status = 'published' or public.is_riwaya_admin());

drop policy if exists "admin manages books" on public.books;
create policy "admin manages books" on public.books
for all to authenticated
using (public.is_riwaya_admin())
with check (public.is_riwaya_admin());

drop policy if exists "published chapters are public" on public.chapters;
create policy "published chapters are public" on public.chapters
for select to anon, authenticated
using (
  public.is_riwaya_admin()
  or (
    status = 'published'
    and exists (
      select 1 from public.books
      where books.id = chapters.book_id and books.status = 'published'
    )
  )
);

drop policy if exists "admin manages chapters" on public.chapters;
create policy "admin manages chapters" on public.chapters
for all to authenticated
using (public.is_riwaya_admin())
with check (public.is_riwaya_admin());

drop policy if exists "users read own favorites" on public.favorites;
create policy "users read own favorites" on public.favorites
for select to authenticated
using (user_id = auth.uid());

drop policy if exists "users add own favorites" on public.favorites;
create policy "users add own favorites" on public.favorites
for insert to authenticated
with check (user_id = auth.uid());

drop policy if exists "users remove own favorites" on public.favorites;
create policy "users remove own favorites" on public.favorites
for delete to authenticated
using (user_id = auth.uid());

-- Private bucket: audio is not publicly readable by default.
insert into storage.buckets (id, name, public)
values ('riwaya-audio', 'riwaya-audio', false)
on conflict (id) do nothing;

drop policy if exists "admins upload RIWAYA audio" on storage.objects;
create policy "admins upload RIWAYA audio" on storage.objects
for insert to authenticated
with check (bucket_id = 'riwaya-audio' and public.is_riwaya_admin());

drop policy if exists "admins update RIWAYA audio" on storage.objects;
create policy "admins update RIWAYA audio" on storage.objects
for update to authenticated
using (bucket_id = 'riwaya-audio' and public.is_riwaya_admin())
with check (bucket_id = 'riwaya-audio' and public.is_riwaya_admin());

drop policy if exists "admins delete RIWAYA audio" on storage.objects;
create policy "admins delete RIWAYA audio" on storage.objects
for delete to authenticated
using (bucket_id = 'riwaya-audio' and public.is_riwaya_admin());

drop policy if exists "signed-in users read published RIWAYA audio" on storage.objects;
create policy "signed-in users read published RIWAYA audio" on storage.objects
for select to authenticated
using (
  bucket_id = 'riwaya-audio'
  and exists (
    select 1
    from public.chapters
    join public.books on books.id = chapters.book_id
    where chapters.audio_path = storage.objects.name
      and chapters.status = 'published'
      and books.status = 'published'
  )
);

-- After creating your account, promote it manually using its email:
-- update public.profiles
-- set role = 'admin'
-- where id = (select id from auth.users where email = 'YOUR_EMAIL');

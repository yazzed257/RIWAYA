-- RIWAYA audio/chapter permissions migration
-- Run once in Supabase Dashboard > SQL Editor.

grant usage on schema public to anon, authenticated;
grant select on table public.chapters to anon, authenticated;
grant insert, update, delete on table public.chapters to authenticated;

-- Allow the website to request signed playback URLs for published audio,
-- while uploads and changes remain restricted by the existing admin policies.
grant select on table storage.objects to anon, authenticated;
grant insert, update, delete on table storage.objects to authenticated;

drop policy if exists "signed-in users read published RIWAYA audio" on storage.objects;
create policy "public reads published RIWAYA audio"
on storage.objects
for select
to anon, authenticated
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

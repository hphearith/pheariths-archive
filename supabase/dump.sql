-- Archive dump made 2026-12-04 05:03 UTC
-- Your schemas, tables, functions, policies, triggers, grants and rows, plus storage bucket settings and policies.
-- No user accounts, no keys, no photo files. Email columns are replaced with placeholders.
begin;
set local check_function_bodies = off;
set local search_path = public, extensions;

create extension if not exists pgcrypto with schema extensions;
create extension if not exists "uuid-ossp" with schema extensions;

CREATE OR REPLACE FUNCTION public.username_available(candidate text)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  select not exists (
    select 1 from public.usernames where username = lower(candidate)
  );
$function$
;

CREATE OR REPLACE FUNCTION public.attach_username_on_confirmation()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  chosen text := lower(new.raw_user_meta_data ->> 'username');
begin
  if new.email_confirmed_at is null then
    return new;
  end if;
  if tg_op = 'UPDATE' and old.email_confirmed_at is not null then
    return new;
  end if;
  if chosen is null or chosen !~ '^[a-z0-9_]{3,20}$' then
    return new;
  end if;

  insert into public.usernames (user_id, username)
  values (new.id, chosen)
  on conflict do nothing;

  return new;
end;
$function$
;

CREATE OR REPLACE FUNCTION public.claim_username(candidate text)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  me uuid := auth.uid();
  chosen text := lower(candidate);
begin
  if me is null then
    raise exception 'not signed in' using errcode = '28000';
  end if;
  if chosen is null or chosen !~ '^[a-z0-9_]{3,20}$' then
    return 'invalid';
  end if;
  if exists (select 1 from public.usernames where user_id = me) then
    return 'already-chosen';
  end if;

  begin
    insert into public.usernames (user_id, username) values (me, chosen);
  exception when unique_violation then
    -- Either someone else holds the name, or a double submit already gave
    -- this account its row a moment ago.
    if exists (select 1 from public.usernames where user_id = me) then
      return 'already-chosen';
    end if;
    return 'taken';
  end;

  return 'ok';
end;
$function$
;

CREATE OR REPLACE FUNCTION public.entries_check_year()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
begin
  if new.year > extract(year from now() at time zone 'Pacific/Kiritimati') then
    raise exception 'year % is in the future', new.year using errcode = '23514';
  end if;
  return new;
end;
$function$
;

CREATE OR REPLACE FUNCTION public.entries_set_updated_at()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
begin
  new.updated_at := now();
  return new;
end;
$function$
;

CREATE OR REPLACE FUNCTION public.change_username(candidate text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  me uuid := auth.uid();
  chosen text := lower(candidate);
  current_row public.usernames%rowtype;
  allowed_at timestamptz;
begin
  if me is null then
    raise exception 'not signed in' using errcode = '28000';
  end if;
  if chosen is null or chosen !~ '^[a-z0-9_]{3,20}$' then
    return jsonb_build_object('status', 'invalid');
  end if;

  -- Lock the account's own row, so two quick submits cannot both pass the wait.
  select * into current_row from public.usernames where user_id = me for update;
  if not found then
    return jsonb_build_object('status', 'no-username');
  end if;

  -- Choosing the name you already have is not a change, so it must not start
  -- the wait.
  if current_row.username = chosen then
    return jsonb_build_object('status', 'unchanged');
  end if;

  if current_row.changed_at is not null then
    allowed_at := current_row.changed_at + interval '30 days';
    if now() < allowed_at then
      return jsonb_build_object('status', 'too-soon', 'allowed_at', allowed_at);
    end if;
  end if;

  begin
    update public.usernames
      set username = chosen, changed_at = now()
      where user_id = me;
  exception when unique_violation then
    return jsonb_build_object('status', 'taken');
  end;

  return jsonb_build_object('status', 'ok');
end;
$function$
;

CREATE OR REPLACE FUNCTION public.is_reviewer()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select exists (select 1 from public.reviewers where user_id = (select auth.uid()));
$function$
;

CREATE OR REPLACE FUNCTION public.review_entry(entry_id uuid, decision text, note text DEFAULT NULL::text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  trimmed_note text := btrim(note, E' \t\n\r');
begin
  if not public.is_reviewer() then
    return false;
  end if;

  if decision = 'returned' then
    if trimmed_note is null or char_length(trimmed_note) not between 1 and 500 then
      return false;
    end if;
    update public.entries set status = 'returned', return_note = trimmed_note
      where id = entry_id and status = 'pending';
    return found;
  end if;

  if decision = 'published' then
    if note is not null then
      return false;
    end if;
    -- The trigger below clears return_note as the row becomes Published.
    update public.entries set status = 'published'
      where id = entry_id and status = 'pending';
    return found;
  end if;

  return false;
end;
$function$
;

CREATE OR REPLACE FUNCTION public.entries_clear_return_note_on_publish()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
begin
  if new.status = 'published' then
    new.return_note := null;
  end if;
  return new;
end;
$function$
;

create table public.usernames (
  user_id uuid not null,
  username text not null,
  changed_at timestamp with time zone,
  constraint usernames_pkey PRIMARY KEY (user_id),
  constraint usernames_username_key UNIQUE (username)
);

create table public.entries (
  id uuid default gen_random_uuid() not null,
  owner uuid not null,
  title text not null,
  story text not null,
  credited_as text,
  occasion text,
  year integer,
  maker text,
  place text,
  materials text,
  photo_path text not null,
  created_at timestamp with time zone default now() not null,
  updated_at timestamp with time zone default now() not null,
  status text default 'pending'::text not null,
  return_note text,
  constraint entries_pkey PRIMARY KEY (id)
);

create table public.reviewers (
  user_id uuid not null,
  constraint reviewers_pkey PRIMARY KEY (user_id)
);

CREATE INDEX entries_created_at_idx ON public.entries USING btree (created_at DESC);
CREATE INDEX entries_owner_idx ON public.entries USING btree (owner);

insert into public.usernames (user_id, username, changed_at) overriding system value select user_id, username, changed_at from json_populate_recordset(null::public.usernames, '[{"user_id":"92cfdd18-173f-4881-ae3e-f5a2a3f601da","username":"owner","changed_at":null}, 
 {"user_id":"8395b0dd-4094-4698-833d-fbf8fcd32886","username":"phearith","changed_at":"2026-10-18T12:55:57.054037+00:00"}, 
 {"user_id":"a6b9e323-279a-47d8-8ca1-8e92d49e989b","username":"manman8","changed_at":null}, 
 {"user_id":"7f5580b9-e496-48de-a58c-7ceb9b60e227","username":"lyching","changed_at":null}]');

insert into public.entries (id, owner, title, story, credited_as, occasion, year, maker, place, materials, photo_path, created_at, updated_at, status, return_note) overriding system value select id, owner, title, story, credited_as, occasion, year, maker, place, materials, photo_path, created_at, updated_at, status, return_note from json_populate_recordset(null::public.entries, '[{"id":"f270c45b-29dc-4399-824a-c786eecec3b9","owner":"8395b0dd-4094-4698-833d-fbf8fcd32886","title":"My Wedding Dress","story":"Dress that I bought for my brother''s wedding","credited_as":"Heng Phearith","occasion":"Wedding","year":2017,"maker":"Apsara Mode Tailor","place":"Phnom Penh","materials":"Silk","photo_path":"8395b0dd-4094-4698-833d-fbf8fcd32886/ba4a47f0-fa67-43c0-ab35-9a7627008b3b.jpg","created_at":"2026-11-22T16:40:06.311278+00:00","updated_at":"2026-11-22T16:40:51.682174+00:00","status":"published","return_note":null}]');

insert into public.reviewers (user_id) overriding system value select user_id from json_populate_recordset(null::public.reviewers, '[{"user_id":"92cfdd18-173f-4881-ae3e-f5a2a3f601da"}]');

alter table public.usernames add constraint usernames_username_format CHECK ((username ~ '^[a-z0-9_]{3,20}$'::text)) NOT VALID;
alter table public.entries add constraint entries_title_length CHECK (((char_length(TRIM(BOTH FROM title)) >= 1) AND (char_length(TRIM(BOTH FROM title)) <= 120))) NOT VALID;
alter table public.entries add constraint entries_story_length CHECK (((char_length(TRIM(BOTH FROM story)) >= 1) AND (char_length(TRIM(BOTH FROM story)) <= 5000))) NOT VALID;
alter table public.entries add constraint entries_credited_as_length CHECK (((char_length(TRIM(BOTH FROM credited_as)) >= 1) AND (char_length(TRIM(BOTH FROM credited_as)) <= 50))) NOT VALID;
alter table public.entries add constraint entries_occasion_length CHECK (((char_length(TRIM(BOTH FROM occasion)) >= 1) AND (char_length(TRIM(BOTH FROM occasion)) <= 100))) NOT VALID;
alter table public.entries add constraint entries_maker_length CHECK (((char_length(TRIM(BOTH FROM maker)) >= 1) AND (char_length(TRIM(BOTH FROM maker)) <= 100))) NOT VALID;
alter table public.entries add constraint entries_place_length CHECK (((char_length(TRIM(BOTH FROM place)) >= 1) AND (char_length(TRIM(BOTH FROM place)) <= 100))) NOT VALID;
alter table public.entries add constraint entries_materials_length CHECK (((char_length(TRIM(BOTH FROM materials)) >= 1) AND (char_length(TRIM(BOTH FROM materials)) <= 200))) NOT VALID;
alter table public.entries add constraint entries_year_earliest CHECK ((year >= 1900)) NOT VALID;
alter table public.entries add constraint entries_photo_path_owner CHECK ((photo_path ~~ ((owner)::text || '/_%'::text))) NOT VALID;
alter table public.entries add constraint entries_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'published'::text, 'returned'::text]))) NOT VALID;
alter table public.usernames add constraint usernames_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE NOT VALID;
alter table public.entries add constraint entries_owner_fkey FOREIGN KEY (owner) REFERENCES auth.users(id) ON DELETE CASCADE NOT VALID;
alter table public.reviewers add constraint reviewers_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) NOT VALID;
alter table public.entries add constraint entries_owner_username_fkey FOREIGN KEY (owner) REFERENCES usernames(user_id) ON DELETE CASCADE NOT VALID;

alter table public.usernames enable row level security;
alter table public.entries enable row level security;
alter table public.reviewers enable row level security;

drop policy if exists "Owners delete their own entries" on public.entries;
create policy "Owners delete their own entries" on public.entries as PERMISSIVE for DELETE to authenticated
  using (((owner = ( SELECT auth.uid() AS uid)) AND (EXISTS ( SELECT 1
   FROM usernames
  WHERE (usernames.user_id = ( SELECT auth.uid() AS uid))))));

drop policy if exists "anyone can read published entries" on public.entries;
create policy "anyone can read published entries" on public.entries as PERMISSIVE for SELECT to public
  using (((status = 'published'::text) OR (( SELECT auth.uid() AS uid) = owner) OR ( SELECT is_reviewer() AS is_reviewer)));

drop policy if exists "owners add their own entries" on public.entries;
create policy "owners add their own entries" on public.entries as PERMISSIVE for INSERT to authenticated
  with check (((( SELECT auth.uid() AS uid) = owner) AND (EXISTS ( SELECT 1
   FROM usernames
  WHERE (usernames.user_id = ( SELECT auth.uid() AS uid)))) AND ((status = 'pending'::text) OR ( SELECT is_reviewer() AS is_reviewer))));

drop policy if exists "owners edit their own entries" on public.entries;
create policy "owners edit their own entries" on public.entries as PERMISSIVE for UPDATE to authenticated
  using (((( SELECT auth.uid() AS uid) = owner) AND (EXISTS ( SELECT 1
   FROM usernames
  WHERE (usernames.user_id = ( SELECT auth.uid() AS uid))))))
  with check (((( SELECT auth.uid() AS uid) = owner) AND (EXISTS ( SELECT 1
   FROM usernames
  WHERE (usernames.user_id = ( SELECT auth.uid() AS uid)))) AND ((status = 'pending'::text) OR ( SELECT is_reviewer() AS is_reviewer))));

drop policy if exists "Usernames are publicly readable" on public.usernames;
create policy "Usernames are publicly readable" on public.usernames as PERMISSIVE for SELECT to anon, authenticated
  using (true);

drop policy if exists "Owners delete photos from their own folder" on storage.objects;
create policy "Owners delete photos from their own folder" on storage.objects as PERMISSIVE for DELETE to authenticated
  using (((bucket_id = 'photos'::text) AND ((storage.foldername(name))[1] = (( SELECT auth.uid() AS uid))::text)));

drop policy if exists "Owners see photos in their own folder" on storage.objects;
create policy "Owners see photos in their own folder" on storage.objects as PERMISSIVE for SELECT to authenticated
  using (((bucket_id = 'photos'::text) AND ((storage.foldername(name))[1] = (( SELECT auth.uid() AS uid))::text)));

drop policy if exists "Owners upload photos to their own folder" on storage.objects;
create policy "Owners upload photos to their own folder" on storage.objects as PERMISSIVE for INSERT to authenticated
  with check (((bucket_id = 'photos'::text) AND ((storage.foldername(name))[1] = (( SELECT auth.uid() AS uid))::text)));

drop trigger if exists on_auth_user_confirmed_attach_username on auth.users;
CREATE TRIGGER on_auth_user_confirmed_attach_username AFTER INSERT OR UPDATE OF email_confirmed_at ON auth.users FOR EACH ROW EXECUTE FUNCTION attach_username_on_confirmation();
CREATE TRIGGER entries_check_year BEFORE INSERT OR UPDATE OF year ON public.entries FOR EACH ROW EXECUTE FUNCTION entries_check_year();
CREATE TRIGGER entries_set_updated_at BEFORE UPDATE ON public.entries FOR EACH ROW EXECUTE FUNCTION entries_set_updated_at();
CREATE TRIGGER entries_clear_return_note_on_publish BEFORE INSERT OR UPDATE ON public.entries FOR EACH ROW EXECUTE FUNCTION entries_clear_return_note_on_publish();

revoke all on table public.usernames from anon, authenticated;
grant select on table public.usernames to anon;
grant select on table public.usernames to authenticated;
revoke all on table public.entries from anon, authenticated;
grant select on table public.entries to anon;
grant delete, select on table public.entries to authenticated;
revoke all on table public.reviewers from anon, authenticated;
grant delete, insert, maintain, references, select, trigger, truncate, update on table public.reviewers to anon;
grant delete, insert, maintain, references, select, trigger, truncate, update on table public.reviewers to authenticated;

revoke all on function username_available(text) from public, anon, authenticated;
grant execute on function username_available(text) to anon;
grant execute on function username_available(text) to authenticated;
revoke all on function attach_username_on_confirmation() from public, anon, authenticated;
revoke all on function claim_username(text) from public, anon, authenticated;
grant execute on function claim_username(text) to authenticated;
revoke all on function entries_check_year() from public, anon, authenticated;
revoke all on function entries_set_updated_at() from public, anon, authenticated;
revoke all on function change_username(text) from public, anon, authenticated;
grant execute on function change_username(text) to authenticated;
revoke all on function is_reviewer() from public, anon, authenticated;
grant execute on function is_reviewer() to public;
grant execute on function is_reviewer() to anon;
grant execute on function is_reviewer() to authenticated;
revoke all on function review_entry(uuid,text,text) from public, anon, authenticated;
grant execute on function review_entry(uuid,text,text) to authenticated;
revoke all on function entries_clear_return_note_on_publish() from public, anon, authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('photos', 'photos', 't', '5242880', '{image/jpeg,image/png,image/webp}') on conflict (id) do nothing;

commit;
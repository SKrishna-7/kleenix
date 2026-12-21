# Kleenix — Supabase Passwordless Email Verification Setup

Kleenix is **100% free** and uses **Supabase Auth Email OTP** (6-digit code, zero passwords) solely to verify emails and track active users.

## 1. Create a Free Supabase Project
1. Go to https://supabase.com and create a free project.
2. Open **Project Settings → API** and copy:
   - **Project URL** (`https://xxxx.supabase.co`)
   - **anon public** key

## 2. Enable 6-Digit Email Code (OTP)
In Supabase Dashboard → **Authentication → Email Templates → Magic Link**:
Make sure the email body includes **`{{ .Token }}`** so users see a 6-digit code to type into Kleenix:
```html
<h2>Your Kleenix Verification Code</h2>
<p>Enter this 6-digit code inside Kleenix:</p>
<h1>{{ .Token }}</h1>
```
*(In **Authentication → Providers → Email**, make sure **Enable Email provider** is ON.)*

## 3. Optional: Create the User Tracking Table
Supabase **Authentication → Users** already tracks every verified email automatically.
If you also want hostname, platform, and app version tracking, run this in **SQL Editor**:

```sql
create table if not exists public.kleenix_users (
  email text primary key,
  user_id uuid not null default auth.uid(),
  hostname text,
  platform text,
  app_version text,
  last_seen_at timestamptz default now()
);

alter table public.kleenix_users enable row level security;
revoke all on public.kleenix_users from anon;
grant select, insert, update on public.kleenix_users to authenticated;

drop policy if exists "Allow authenticated upsert" on public.kleenix_users;
drop policy if exists "Users insert own row" on public.kleenix_users;
drop policy if exists "Users update own row" on public.kleenix_users;
drop policy if exists "Users read own row" on public.kleenix_users;

create policy "Users insert own row" on public.kleenix_users
  for insert to authenticated
  with check (
    auth.uid() = user_id
    and lower(email) = lower(auth.jwt() ->> 'email')
  );

create policy "Users update own row" on public.kleenix_users
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and lower(email) = lower(auth.jwt() ->> 'email')
  );

create policy "Users read own row" on public.kleenix_users
  for select to authenticated
  using (auth.uid() = user_id);
```

## 4. Connect Kleenix
Either:
- **Option A (Quickest):** Open **Kleenix** → paste your **Project URL** and **Anon Key** right on the first-launch setup screen.
- **Option B (Pre-bake before sharing `.deb`):** Put them in `.env` (or pass `SUPABASE_URL` / `SUPABASE_ANON_KEY` env vars) so friends don't see the setup screen and go straight to **"Enter your email"**.

## 5. In-App & Desktop Update Notifications
To push update banners and native Ubuntu notifications to every Kleenix user without shipping a separate backend, run this once in **Supabase Dashboard → SQL Editor**:

```sql
create table if not exists public.app_updates (
  id integer primary key default 1 check (id = 1),
  latest_version text not null,
  download_url text,
  notes text,
  required boolean not null default false,
  updated_at timestamptz not null default now()
);

alter table public.app_updates enable row level security;
revoke all on public.app_updates from anon, authenticated;
grant select on public.app_updates to anon, authenticated;

drop policy if exists "Public read app updates" on public.app_updates;
create policy "Public read app updates" on public.app_updates
  for select to anon, authenticated
  using (true);

insert into public.app_updates (id, latest_version, download_url, notes, required)
values (1, '1.0.0', null, 'Initial release.', false)
on conflict (id) do nothing;
```

### How to Push a New Update Later
1. Upload the new `.deb` (e.g., to GitHub Releases or Google Drive) and copy the direct download link.
2. Update row `id = 1` in **Table Editor → `app_updates`** (or run SQL):
   ```sql
   update public.app_updates
   set
     latest_version = '1.0.1',
     download_url = 'https://github.com/you/kleenix/releases/latest',
     notes = 'Bug fixes and faster disk scanning.',
     required = false,
     updated_at = now()
   where id = 1;
   ```
Every user on an older version will automatically see a native desktop notification on launch, a dismissible in-app **Update Available** banner (non-dismissible if `required = true`), and the update status in **Settings → Software Updates**.


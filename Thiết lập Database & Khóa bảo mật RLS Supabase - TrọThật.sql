-- ============================================================================
-- THIẾT LẬP DATABASE & KHÓA BẢO MẬT RLS CHỐNG QUÉT DỮ LIỆU - TRỌTHẬT HÀ NỘI
-- Dán toàn bộ vào Supabase -> SQL Editor -> Run
--
-- LƯU Ý KIẾN TRÚC BẢO MẬT:
-- - Quyền `anon` (khách gọi thẳng Supabase REST API) bị KHÓA HOÀN TOÀN.
-- - Mọi yêu cầu từ khách (xem phòng, gửi nhu cầu, ghi lượt xem/liên hệ) bắt buộc
--   đi qua Cloudflare Pages Worker (`_worker.js`) đã có Cloudflare Turnstile
--   CAPTCHA, chống bot & rate limit, và kết nối Supabase bằng `SUPABASE_SERVICE_ROLE_KEY`.
-- - Tài khoản quản trị (`admin.html`) đăng nhập Supabase Auth (`authenticated`)
--   và chỉ thao tác được khi `auth.uid()` nằm trong `public.admin_users`.
-- ============================================================================

create table if not exists public.admin_users (
    user_id uuid primary key references auth.users(id) on delete cascade,
    note text default 'Quản trị viên',
    created_at timestamptz default now()
);
alter table public.admin_users enable row level security;
drop policy if exists "admin_users_read_self" on public.admin_users;
create policy "admin_users_read_self" on public.admin_users for select to authenticated using (auth.uid() = user_id);

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
    select exists (select 1 from public.admin_users where user_id = auth.uid());
$$;

create table if not exists public.rooms_public (
    id text primary key, code text unique not null, title text not null, district text not null,
    public_address text not null, price numeric(6,2) not null default 3.5 check (price >= 0 and price <= 1000),
    area integer default 25 check (area >= 5 and area <= 1000), type text default 'Studio',
    available_count integer default 1 check (available_count >= 0 and available_count <= 500),
    active boolean default true, lat double precision default 21.0285, lng double precision default 105.8150,
    images jsonb default '[]'::jsonb, video_url text default '', fees jsonb default '{}'::jsonb,
    elevator boolean default false, balcony boolean default false, no_owner boolean default true,
    pet boolean default false, ev boolean default false, furniture text default '', description text default '',
    last_checked_at timestamptz default now(), created_at timestamptz default now()
);
create index if not exists idx_rooms_pub_active on public.rooms_public (active, created_at desc);
alter table public.rooms_public enable row level security;
drop policy if exists "rooms_pub_select" on public.rooms_public;
drop policy if exists "rooms_pub_admin_write" on public.rooms_public;
drop policy if exists "rooms_pub_admin_only" on public.rooms_public;
create policy "rooms_pub_admin_only" on public.rooms_public for all to authenticated using (public.is_admin()) with check (public.is_admin());

create table if not exists public.rooms_private (
    room_id text primary key references public.rooms_public(id) on delete cascade,
    private_address text default '', owner_phone text default '', commission text default ''
);
alter table public.rooms_private enable row level security;
drop policy if exists "rooms_priv_admin_only" on public.rooms_private;
create policy "rooms_priv_admin_only" on public.rooms_private for all to authenticated using (public.is_admin()) with check (public.is_admin());

create table if not exists public.room_stats (
    room_id text primary key references public.rooms_public(id) on delete cascade,
    views integer not null default 0, today_views integer not null default 0,
    today_key text not null default '', contacts integer not null default 0, last_viewed_at timestamptz
);
alter table public.room_stats enable row level security;
drop policy if exists "room_stats_admin_only" on public.room_stats;
create policy "room_stats_admin_only" on public.room_stats for all to authenticated using (public.is_admin()) with check (public.is_admin());

create table if not exists public.leads (
    id text primary key check (length(id) between 3 and 64),
    name text not null check (length(name) between 1 and 80),
    phone text not null check (phone ~ '^0[0-9]{8,10}$'),
    district text default '' check (length(coalesce(district, '')) <= 60),
    budget text default '' check (length(coalesce(budget, '')) <= 60),
    note text default '' check (length(coalesce(note, '')) <= 400),
    status text not null default 'new' check (status in ('new', 'done')),
    created_at timestamptz not null default now()
);
create or replace function public.force_lead_defaults() returns trigger language plpgsql as $$
begin new.created_at := now(); if not public.is_admin() then new.status := 'new'; end if; return new; end; $$;
drop trigger if exists trg_leads_force_defaults on public.leads;
create trigger trg_leads_force_defaults before insert on public.leads for each row execute function public.force_lead_defaults();
alter table public.leads enable row level security;
drop policy if exists "leads_public_insert" on public.leads;
drop policy if exists "leads_admin_manage" on public.leads;
create policy "leads_admin_manage" on public.leads for all to authenticated using (public.is_admin()) with check (public.is_admin());

create table if not exists public.contact_logs (
    id text primary key check (length(id) between 3 and 64),
    channel text not null check (channel in ('zalo', 'messenger')),
    room_code text default 'Chung' check (length(coalesce(room_code, '')) <= 40),
    address text default '' check (length(coalesce(address, '')) <= 200),
    price numeric(6,2) default 0 check (price >= 0 and price <= 1000),
    created_at timestamptz not null default now()
);
create or replace function public.force_log_created_at() returns trigger language plpgsql as $$
begin new.created_at := now(); return new; end; $$;
drop trigger if exists trg_contact_logs_created_at on public.contact_logs;
create trigger trg_contact_logs_created_at before insert on public.contact_logs for each row execute function public.force_log_created_at();
alter table public.contact_logs enable row level security;
drop policy if exists "logs_public_insert" on public.contact_logs;
drop policy if exists "logs_admin_read" on public.contact_logs;
drop policy if exists "logs_admin_manage" on public.contact_logs;
create policy "logs_admin_manage" on public.contact_logs for all to authenticated using (public.is_admin()) with check (public.is_admin());

create table if not exists public.app_settings (
    key text primary key, value jsonb not null default '{}'::jsonb, updated_at timestamptz default now()
);
alter table public.app_settings enable row level security;
drop policy if exists "settings_public_read" on public.app_settings;
drop policy if exists "settings_admin_write" on public.app_settings;
drop policy if exists "settings_admin_only" on public.app_settings;
create policy "settings_admin_only" on public.app_settings for all to authenticated using (public.is_admin()) with check (public.is_admin());

insert into public.app_settings (key, value) values
    ('contact', '{"zaloPhone":"0906395524","messengerUrl":"https://m.me/trothat"}'::jsonb),
    ('watermark', '{"enabled":true,"logoEnabled":true,"logoDataUrl":"","logoPosition":"top-left","logoOpacity":0.85,"logoSize":"md","textEnabled":true,"text":"TrọThật.vn","textPosition":"bottom-right","textOpacity":0.75,"textSize":"md","position":"bottom-right","opacity":0.75}'::jsonb)
on conflict (key) do nothing;

create or replace function public.increment_room_view(p_room_id text) returns void language plpgsql security definer set search_path = public as $$
declare v_today text := to_char(now() at time zone 'Asia/Ho_Chi_Minh', 'YYYY-MM-DD');
begin
    if not exists (select 1 from public.rooms_public where id = p_room_id and active = true) then return; end if;
    insert into public.room_stats (room_id, views, today_views, today_key, last_viewed_at) values (p_room_id, 1, 1, v_today, now())
    on conflict (room_id) do update set views = public.room_stats.views + 1, today_views = case when public.room_stats.today_key = v_today then public.room_stats.today_views + 1 else 1 end, today_key = v_today, last_viewed_at = now();
end; $$;

create or replace function public.increment_room_contact(p_room_id text) returns void language plpgsql security definer set search_path = public as $$
begin
    if not exists (select 1 from public.rooms_public where id = p_room_id and active = true) then return; end if;
    insert into public.room_stats (room_id, contacts) values (p_room_id, 1)
    on conflict (room_id) do update set contacts = public.room_stats.contacts + 1;
end; $$;

create table if not exists public.push_subscriptions (
    endpoint text primary key check (length(endpoint) between 10 and 1000),
    p256dh text not null check (length(p256dh) between 10 and 300),
    auth text not null check (length(auth) between 10 and 200),
    user_agent text default '' check (length(coalesce(user_agent, '')) <= 250),
    created_at timestamptz not null default now()
);
alter table public.push_subscriptions enable row level security;
drop policy if exists "push_subs_admin_only" on public.push_subscriptions;
create policy "push_subs_admin_only" on public.push_subscriptions for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- Khóa chặt quyền `anon` để chống gọi thẳng Supabase REST API (chống quét dữ liệu & spam)
revoke all on public.rooms_public, public.rooms_private, public.room_stats, public.leads, public.contact_logs, public.app_settings, public.admin_users, public.push_subscriptions from anon;
revoke execute on function public.increment_room_view(text), public.increment_room_contact(text) from public, anon;

-- Cấp quyền cho Admin (`authenticated` - bị lọc qua RLS is_admin()) và Worker (`service_role`)
grant usage on schema public to authenticated, service_role;
grant select on public.admin_users to authenticated;
grant select, insert, update, delete on
    public.rooms_public,
    public.rooms_private,
    public.room_stats,
    public.leads,
    public.contact_logs,
    public.app_settings,
    public.push_subscriptions
to authenticated, service_role;
grant execute on function public.increment_room_view(text), public.increment_room_contact(text) to authenticated, service_role;

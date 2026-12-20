# Hướng Dẫn Cầm Tay Chỉ Việc: Đưa **TrọThật** Lên Mạng Chạy Thật (\~10 phút)

Chỉ cần làm lần lượt đúng **5 bước** dưới đây (tất cả đều miễn phí **0đ**, không cần thẻ Visa).

---

## BƯỚC 1: Lưu 3 tệp về cùng 1 thư mục trên máy tính

1. Tạo 1 thư mục mới ngoài Desktop đặt tên là **`trothat-live`**.
2. Lưu đúng **3 tệp** vào bên trong thư mục đó:
   * `index.html` (trang khách xem)
   * `admin.html` (trang quản trị)
   * `_worker.js` (tệp đang mở bên phải — bản đầy đủ 100%)
3. Lưu thêm tệp `supabase-setup.sql` ra Desktop (để lát nữa copy dán vào Supabase).

> **Lưu ý:** Tuyệt đối **không** bỏ tệp cũ `phong-dep-ha-noi.html` vào thư mục `trothat-live`.

---

## BƯỚC 2: Tạo Cơ sở dữ liệu (Database) trên Supabase (\~4 phút)

1. Mở trình duyệt vào **https://supabase.com** → bấm **Start your project** → đăng nhập bằng tài khoản Google (Gmail) hoặc GitHub.
2. Bấm **New Project**:
   * **Name:** `trothat`
   * **Database Password:** Tự đặt 1 mật khẩu mạnh (lưu lại nếu cần)
   * **Region:** Chọn **Southeast Asia (Singapore)** cho tốc độ ở Việt Nam nhanh nhất
   * Bấm **Create new project** (chờ khoảng 1–2 phút cho Supabase khởi tạo xong).
3. Chạy mã tạo bảng & khóa bảo mật:
   * Nhìn thanh menu bên trái → bấm **SQL Editor** → bấm **New query**.
   * Mở tệp `supabase-setup.sql` → bấm `Ctrl + A` rồi `Ctrl + C` để copy toàn bộ → dán vào ô SQL Editor → bấm nút **Run** (góc dưới bên phải).
   * Khi thấy báo **`Success. No rows returned`** là xong phần tạo bảng!
4. Tạo tài khoản Admin để đăng nhập `admin.html`:
   * Nhìn menu bên trái → bấm **Authentication** → **Users** → bấm **Add user** → **Create new user**.
   * Nhập **Email** và **Password** của riêng bạn → tick chọn **Auto Confirm User** → bấm **Create user**.
   * Quay lại **SQL Editor** → **New query** → dán đoạn mã sau:

     grant usage on schema public to anon, authenticated;
     grant select on public.admin_users to authenticated;

     alter table public.admin_users enable row level security;
     drop policy if exists "admin_users_read_self" on public.admin_users;
     create policy "admin_users_read_self" on public.admin_users
         for select to authenticated
         using (auth.uid() = user_id);

     insert into public.admin_users (user_id, note)
     select id, 'Chủ kho' from auth.users
     on conflict (user_id) do nothing;

     grant usage on schema public to anon, authenticated;

     -- Quyền cho Admin (authenticated) - vẫn bị khóa chặt bởi RLS chỉ cho đúng Admin thao tác
     grant select, insert, update, delete on
       public.rooms_public,
       public.rooms_private,
       public.room_stats,
       public.leads,
       public.contact_logs,
       public.app_settings
     to authenticated;

     grant select on public.admin_users to authenticated;

     -- Quyền cho khách xem web (anon) - chỉ đọc phòng công khai, gửi form & log
     grant select on public.rooms_public, public.app_settings to anon;
     grant insert on public.leads, public.contact_logs to anon;
     grant execute on function public.increment_room_view(text), public.increment_room_contact(text) to anon, authenticated;
   * Bấm **Run** → thấy `Success` là bạn đã có quyền Admin tối cao!
5. Lấy 2 chìa khóa kết nối:
   * Nhìn menu bên trái dưới cùng → bấm **Project Settings** (biểu tượng bánh răng) → chọn **API** (hoặc **API Keys**).
   * Copy sẵn 2 dòng này ra Notepad:
     1. **Project URL** (dạng `https://xxxxxxxxxxxx.supabase.co`)
     2. **Publishable Key** (`sb_publishable_...` hoặc **anon public** key)
   * *(Tuyệt đối **không** copy `secret` hoặc `service_role` key).*

---

## BƯỚC 3: Dán 2 chìa khóa vào `index.html` và `admin.html` (\~2 phút)

1. Mở tệp **`index.html`** trong thư mục `trothat-live` bằng Notepad (hoặc VS Code):

   * Nhấn `Ctrl + F` tìm chữ **`PROD_CONFIG`**.
   * Sửa đúng 4 dòng bên trong thành thông tin của bạn:

     ```javascript
     const PROD_CONFIG = {
         supabaseUrl: 'https://xxxxxxxxxxxx.supabase.co',
         supabaseKey: 'sb_publishable_xxxxxxxxxxxx',
         zaloPhone: 'SĐT_ZALO_CỦA_BẠN',
         messengerUrl: 'https://m.me/ten_fanpage_cua_ban'
     };
     ```
   * Bấm **`Ctrl + S`** để lưu lại.

2. Mở tệp **`admin.html`** trong thư mục `trothat-live` bằng Notepad (hoặc VS Code):

   * Nhấn `Ctrl + F` tìm chữ **`ADMIN_PROD_CONFIG`**.
   * Điền **Project URL** và **Publishable Key** giống hệt trên:

     ```javascript
     const ADMIN_PROD_CONFIG = {
         supabaseUrl: 'https://xxxxxxxxxxxx.supabase.co',
         supabaseKey: 'sb_publishable_xxxxxxxxxxxx',
         cloudName: '',
         uploadPreset: ''
     };
     ```
   * *(2 dòng `cloudName`, `uploadPreset` để trống cũng được nếu bạn dùng link ảnh Google Drive).*
   * Bấm **`Ctrl + S`** để lưu lại.

---

## BƯỚC 4: Kéo thả lên mạng bằng Cloudflare Pages (\~2 phút)

1. Vào **https://dash.cloudflare.com** → đăng ký tài khoản miễn phí bằng Gmail (không cần thẻ thanh toán).
2. Ở menu bên trái, bấm **Workers & Pages** → bấm nút **Create** (hoặc **Create application**).
3. Chọn tab **Pages** → chọn **Upload assets** (hoặc **Drag and drop**).
4. Đặt tên dự án: ví dụ **`trothat-hn`** (link web của bạn sẽ là `https://trothat-hn.pages.dev`).
5. Kéo thả nguyên thư mục **`trothat-live`** (chứa đúng 3 tệp: `index.html`, `admin.html`, `_worker.js`) vào ô tải lên → bấm **Deploy site**.
6. Chờ \~15 giây là web đã chạy online trên toàn thế giới!

---

## BƯỚC 5: Bật Chống Quét Dữ Liệu (Turnstile CAPTCHA), Khóa Supabase & Telegram (\~3 phút)

### 5.1. Tạo khóa Cloudflare Turnstile CAPTCHA miễn phí (0đ)

1. Trong bảng điều khiển **https://dash.cloudflare.com**, nhìn menu bên trái → chọn **Turnstile** → bấm **Add widget**.
2. Đặt tên: `trothat-anti-scrape`.
3. Ở mục **Add Hostnames**, thêm tên miền của bạn (ví dụ `trothat-hn.pages.dev` và tên miền riêng nếu có).
4. **Widget Mode:** Chọn **Managed** (tự động nhận diện người thật trong 1 giây, chặn bot & tool quét dữ liệu).
5. Bấm **Create** → copy 2 mã:
   * **Site Key** → dùng cho `TURNSTILE_SITE_KEY`
   * **Secret Key** → dùng cho `TURNSTILE_SECRET_KEY`

### 5.2. Thêm biến môi trường bảo mật trong Cloudflare Pages

1. Trong Cloudflare Pages dự án của bạn → bấm **Settings** → **Variables and Secrets** → bấm **Add**.
2. Thêm đầy đủ các biến dưới đây (nên chọn **Encrypt / Secret** cho các khóa bí mật):
   * `SUPABASE_URL` → dán Project URL Supabase
   * `SUPABASE_PUBLISHABLE_KEY` → dán Publishable Key Supabase *(dùng xác thực Admin JWT)*
   * `SUPABASE_SERVICE_ROLE_KEY` → dán **service_role / secret key** từ Supabase → Settings → API *(CHỈ đặt trong Cloudflare Worker Secret, tuyệt đối không dán vào HTML! Giúp Worker đọc/ghi sau khi khóa chặt quyền `anon` trên Supabase)*
   * `TURNSTILE_SITE_KEY` → dán Site Key từ Bước 5.1 *(bật lớp xác minh CAPTCHA cho trang xem phòng, form Nhờ tìm phòng & trang đăng nhập Admin)*
   * `TURNSTILE_SECRET_KEY` → dán Secret Key từ Bước 5.1 *(Secret)*
   * `SESSION_SECRET` → tự nhập 1 chuỗi ngẫu nhiên dài ≥ 32 ký tự *(Secret — dùng ký cookie phiên xác minh chống giả mạo)*
   * `TELEGRAM_BOT_TOKEN` → dán Token bot từ `@BotFather` *(Secret)*
   * `TELEGRAM_CHAT_ID` → dán dãy số ID từ `@userinfobot` *(Secret)*
3. Sau khi bấm **Save**, vào tab **Deployments** → bấm dấu `...` ở bản mới nhất → chọn **Retry deployment** (để Worker nhận toàn bộ biến vừa thêm).
4. **Khóa chặt Supabase chống gọi API trực tiếp:** Sau khi web chạy ổn với `SUPABASE_SERVICE_ROLE_KEY`, chạy lại toàn bộ file `Thiết lập Database & Khóa bảo mật RLS Supabase - TrọThật.sql` trong Supabase SQL Editor để thu hồi hoàn toàn quyền `anon`. Từ lúc này, bot/scraper không thể gọi thẳng Supabase REST API để quét dữ liệu phòng nữa!

---

## Kiểm tra chạy thật thành công 🎉

1. Mở **`https://trothat-hn.pages.dev/admin.html`** → đăng nhập bằng **Email + Mật khẩu** bạn tạo ở Bước 2.
2. Vào **Zalo & Messenger** bấm lưu lại 1 lần → vào **Báo cáo lượt xem** bấm **Báo về Telegram** để kiểm tra điện thoại có rung không.
3. Vào **Dán Zalo / Sheet → Dán Google Sheets**, copy các dòng từ bảng Google Sheets (cột A → V) dán vào là có ngay phòng thật kèm ảnh Drive!
4. Mở **`https://trothat-hn.pages.dev`** trên điện thoại bằng 4G để xem thành quả.
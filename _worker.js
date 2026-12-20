const rateMap = new Map();
const MAX_BODY_BYTES = 8192;
const PUBLIC_ROOM_COLUMNS = 'id,code,title,district,public_address,price,area,type,available_count,active,lat,lng,images,video_url,fees,elevator,balcony,no_owner,pet,ev,furniture,description,created_at';

const SECURITY_HEADERS = {
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(self)',
    'Content-Security-Policy': "frame-ancestors 'none';"
};

function withSecurityHeaders(resp) {
    const h = new Headers(resp.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) h.set(k, v);
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

function jsonResp(obj, status = 200) {
    return new Response(JSON.stringify(obj), {
        status,
        headers: { 'Content-Type': 'application/json;charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS }
    });
}

function escHtml(s) {
    return String(s || '').replace(/[&<>"']/g, m => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[m]));
}

function checkLimit(ip) {
    const now = Date.now();
    if (rateMap.size > 2000) {
        for (const [k, v] of rateMap) if (now > v.resetAt) rateMap.delete(k);
        while (rateMap.size > 4000) rateMap.delete(rateMap.keys().next().value);
    }
    const rec = rateMap.get(ip) || { count: 0, resetAt: now + 60000 };
    if (now > rec.resetAt) { rec.count = 0; rec.resetAt = now + 60000; }
    rec.count += 1;
    rateMap.set(ip, rec);
    return rec.count <= 12;
}

async function verifyAdminJwt(request, env) {
    const auth = request.headers.get('Authorization') || '';
    if (!auth.startsWith('Bearer ')) return false;
    const jwt = auth.slice(7).trim();
    const sbUrl = String(env.SUPABASE_URL || '').replace(/\/+$/, '');
    const sbKey = String(env.SUPABASE_PUBLISHABLE_KEY || '').trim();
    if (!jwt || !sbUrl || !sbKey) return false;
    try {
        const uRes = await fetch(sbUrl + '/auth/v1/user', { headers: { Authorization: 'Bearer ' + jwt, apikey: sbKey } });
        if (!uRes.ok) return false;
        const user = await uRes.json();
        if (!user || !user.id) return false;
        const aRes = await fetch(sbUrl + '/rest/v1/admin_users?user_id=eq.' + encodeURIComponent(user.id) + '&select=user_id', {
            headers: { Authorization: 'Bearer ' + jwt, apikey: sbKey }
        });
        if (!aRes.ok) return false;
        const rows = await aRes.json();
        return Array.isArray(rows) && rows.length > 0;
    } catch { return false; }
}

async function handlePublicDataEdgeCache(request, env, ctx) {
    const sbUrl = String(env.SUPABASE_URL || '').replace(/\/+$/, '');
    const sbKey = String(env.SUPABASE_PUBLISHABLE_KEY || '').trim();
    if (!sbUrl || !sbKey) return jsonResp({ ok: false, error: 'Supabase env not configured' }, 503);

    const cache = caches.default;
    const cacheKey = new Request(new URL('/api/public-data', request.url).toString(), { method: 'GET' });
    const cached = await cache.match(cacheKey);
    if (cached) return cached;

    try {
        const headers = { apikey: sbKey, Authorization: 'Bearer ' + sbKey };
        const pageSize = 1000;
        let allRooms = [];
        for (let page = 0; page < 10; page++) {
            const from = page * pageSize, to = from + pageSize - 1;
            const rUrl = sbUrl + '/rest/v1/rooms_public?select=' + encodeURIComponent(PUBLIC_ROOM_COLUMNS) + '&active=eq.true&order=created_at.desc';
            const rRes = await fetch(rUrl, { headers: { ...headers, Range: `${from}-${to}` } });
            if (!rRes.ok) throw new Error('Supabase rooms fetch failed');
            const chunk = await rRes.json();
            if (!Array.isArray(chunk) || !chunk.length) break;
            allRooms = allRooms.concat(chunk);
            if (chunk.length < pageSize) break;
        }
        const sRes = await fetch(sbUrl + '/rest/v1/app_settings?select=key,value&key=in.(contact,watermark)', { headers });
        const settings = sRes.ok ? await sRes.json() : [];
        const response = new Response(JSON.stringify({ ok: true, cachedAt: Date.now(), rooms: allRooms, settings: Array.isArray(settings) ? settings : [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json;charset=utf-8', 'Cache-Control': 'public, max-age=30, s-maxage=60, stale-while-revalidate=300', ...SECURITY_HEADERS }
        });
        if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(cache.put(cacheKey, response.clone()));
        else await cache.put(cacheKey, response.clone());
        return response;
    } catch { return jsonResp({ ok: false, error: 'Upstream unavailable' }, 502); }
}

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        if (url.pathname === '/_worker.js') return withSecurityHeaders(new Response('Not found', { status: 404 }));
        if (url.pathname === '/api/public-data') {
            if (request.method !== 'GET') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
            return handlePublicDataEdgeCache(request, env, ctx);
        }
        if (url.pathname === '/api/notify') {
            if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
            const origin = request.headers.get('Origin');
            if (!origin || origin !== url.origin) return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
            const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
            if (!checkLimit(ip)) return jsonResp({ ok: false, error: 'Too many requests' }, 429);
            const contentLen = Number(request.headers.get('Content-Length') || 0);
            if (contentLen > MAX_BODY_BYTES) return jsonResp({ ok: false, error: 'Payload too large' }, 413);
            let rawText = '';
            try { rawText = await request.text(); } catch { return jsonResp({ ok: false, error: 'Bad body' }, 400); }
            if (rawText.length > MAX_BODY_BYTES) return jsonResp({ ok: false, error: 'Payload too large' }, 413);
            let body = {};
            try { body = JSON.parse(rawText); } catch { return jsonResp({ ok: false, error: 'Invalid JSON' }, 400); }
            const token = String(env.TELEGRAM_BOT_TOKEN || '').trim(), chatId = String(env.TELEGRAM_CHAT_ID || '').trim();
            if (!token || !chatId) return jsonResp({ ok: false, error: 'Chưa cấu hình TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID' }, 200);
            const t = new Date().toLocaleTimeString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' });
            let msg = '';
            if (body.type === 'contact') {
                const ch = body.channel === 'messenger' ? 'MESSENGER' : body.channel === 'zalo' ? 'ZALO' : '';
                if (!ch) return jsonResp({ ok: false, error: 'Invalid channel' }, 400);
                const priceNum = Number(body.price) || 0;
                if (priceNum < 0 || priceNum > 1000) return jsonResp({ ok: false, error: 'Invalid price' }, 400);
                msg = '🔔 <b>Khách vừa bấm ' + ch + '</b>\n• Phòng: <b>' + escHtml(String(body.roomCode || 'Chung').slice(0, 40)) + '</b>' + (priceNum > 0 ? ' (' + escHtml(priceNum) + ' tr/th)' : '') + '\n• Đ/c: ' + escHtml(String(body.address || '').slice(0, 160)) + '\n• Lúc: ' + escHtml(t);
            } else if (body.type === 'lead') {
                const phone = String(body.phone || '').replace(/\D/g, ''), name = String(body.name || '').trim().slice(0, 80);
                if (!name || !/^0\d{8,10}$/.test(phone)) return jsonResp({ ok: false, error: 'Invalid lead data' }, 400);
                msg = '📩 <b>KHÁCH NHỜ TÌM PHÒNG</b>\n• Tên: ' + escHtml(name) + '\n• SĐT: <b>' + escHtml(phone) + '</b>\n• Khu vực: ' + escHtml(String(body.district || '').slice(0, 60)) + ' (' + escHtml(String(body.budget || '').slice(0, 40)) + ')\n• Ghi chú: ' + escHtml(String(body.note || 'Không có').slice(0, 300));
            } else if (body.type === 'test') {
                const isAdmin = await verifyAdminJwt(request, env);
                if (!isAdmin) return jsonResp({ ok: false, error: 'Cần đăng nhập Admin & thiết lập SUPABASE_URL + SUPABASE_PUBLISHABLE_KEY trên Cloudflare!' }, 401);
                msg = '✅ Kết nối Telegram bảo mật thành công qua _worker.js lúc ' + escHtml(t);
            } else return jsonResp({ ok: false, error: 'Bad type' }, 400);
            try {
                const tg = await fetch('https://api.telegram.org/bot' + encodeURIComponent(token) + '/sendMessage', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ chat_id: chatId, text: msg, parse_mode: 'HTML' })
                });
                const data = await tg.json();
                return jsonResp({ ok: !!data.ok, ...(data.ok ? {} : { error: data.description || ('Telegram error ' + (data.error_code || tg.status)) }) }, data.ok ? 200 : 502);
            } catch { return jsonResp({ ok: false, error: 'Telegram unreachable' }, 502); }
        }
        const assetResp = await env.ASSETS.fetch(request);
        const secured = withSecurityHeaders(assetResp);
        const h = new Headers(secured.headers);
        if (url.pathname.endsWith('admin.html')) h.set('Cache-Control', 'no-store');
        else if (url.pathname === '/' || url.pathname.endsWith('.html')) h.set('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
        return new Response(secured.body, { status: secured.status, statusText: secured.statusText, headers: h });
    }
};
const rateMap = new Map();
const MAX_BODY_BYTES = 8192;
const GATE_COOKIE_NAME = 'tr_gate';
const GATE_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const INTERNAL_CACHE_URL = 'https://internal.trothat.cache/public-data-v2';
const PUBLIC_ROOM_COLUMNS = 'id,code,title,district,public_address,price,area,type,available_count,active,lat,lng,images,video_url,fees,elevator,balcony,no_owner,pet,ev,furniture,description,last_checked_at,created_at';

const BOT_UA_REGEX = /(curl|wget|python-requests|python-urllib|aiohttp|httpx|scrapy|httpclient|go-http-client|java\/|libwww-perl|axios|node-fetch|undici|postmanruntime|insomnia|headlesschrome|puppeteer|playwright|selenium|phantomjs|slimerjs|casperjs|mechanize|colly|beautifulsoup|grabber|httrack|webcopier|teleport|offline explorer)/i;

const CSP_POLICY = [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdn.jsdelivr.net https://unpkg.com https://challenges.cloudflare.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com https://unpkg.com",
    "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com data:",
    "img-src 'self' data: blob: https:",
    "media-src 'self' https: blob:",
    "frame-src 'self' https://challenges.cloudflare.com https://www.youtube.com https://youtube.com https://www.youtube-nocookie.com",
    "connect-src 'self' https://*.supabase.co https://*.supabase.in https://challenges.cloudflare.com https://api.cloudinary.com https://geocode.arcgis.com https://nominatim.openstreetmap.org",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'"
].join('; ');

const SECURITY_HEADERS = {
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(self)',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'X-Permitted-Cross-Domain-Policies': 'none',
    'Content-Security-Policy': CSP_POLICY
};

function withSecurityHeaders(resp, extraHeaders = {}) {
    const h = new Headers(resp.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) h.set(k, v);
    for (const [k, v] of Object.entries(extraHeaders)) h.set(k, v);
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

function jsonResp(obj, status = 200, extraHeaders = {}) {
    return new Response(JSON.stringify(obj), {
        status,
        headers: {
            'Content-Type': 'application/json;charset=utf-8',
            'Cache-Control': 'private, no-store, no-cache, must-revalidate',
            'X-Robots-Tag': 'noindex, nofollow',
            ...SECURITY_HEADERS,
            ...extraHeaders
        }
    });
}

function escHtml(s) {
    return String(s || '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

function getClientIp(request) {
    return (request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || 'unknown').split(',')[0].trim();
}

function getTurnstileConfig(env) {
    const siteKey = String(env.TURNSTILE_SITE_KEY || '').trim();
    const secretKey = String(env.TURNSTILE_SECRET_KEY || '').trim();
    return { enabled: Boolean(siteKey && secretKey), siteKey, secretKey };
}

function getSessionSecret(env) {
    return String(env.SESSION_SECRET || env.TURNSTILE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
}

function getSupabaseServerCreds(env) {
    const sbUrl = String(env.SUPABASE_URL || '').replace(/\/+$/, '');
    const sbKey = String(env.SUPABASE_SERVICE_ROLE_KEY || env.SUPABASE_PUBLISHABLE_KEY || '').trim();
    return { sbUrl, sbKey };
}

function supabaseHeaders(sbKey, extra = {}) {
    const h = { apikey: sbKey, ...extra };
    if (sbKey && sbKey.startsWith('eyJ')) {
        h.Authorization = 'Bearer ' + sbKey;
    }
    return h;
}

function checkRateLimit(bucket, ip, maxRequests, windowMs = 60000) {
    const now = Date.now();
    if (rateMap.size > 3000) {
        for (const [k, v] of rateMap) if (now > v.resetAt) rateMap.delete(k);
        while (rateMap.size > 5000) rateMap.delete(rateMap.keys().next().value);
    }
    const key = `${bucket}:${ip}`;
    const rec = rateMap.get(key) || { count: 0, resetAt: now + windowMs };
    if (now > rec.resetAt) {
        rec.count = 0;
        rec.resetAt = now + windowMs;
    }
    rec.count += 1;
    rateMap.set(key, rec);
    return rec.count <= maxRequests;
}

function isSuspiciousBot(request) {
    const ua = String(request.headers.get('User-Agent') || '').trim();
    if (!ua || ua.length < 12) return true;
    if (BOT_UA_REGEX.test(ua)) return true;
    const secFetchSite = String(request.headers.get('Sec-Fetch-Site') || '').toLowerCase();
    if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'same-site' && secFetchSite !== 'none') {
        return true;
    }
    return false;
}

function isAllowedSameOrigin(request, url, requireExplicitOrigin = false) {
    const origin = request.headers.get('Origin');
    if (origin) return origin === url.origin;
    const referer = request.headers.get('Referer');
    if (referer) {
        try { return new URL(referer).origin === url.origin; } catch { return false; }
    }
    const secFetchSite = String(request.headers.get('Sec-Fetch-Site') || '').toLowerCase();
    if (secFetchSite === 'same-origin') return true;
    return !requireExplicitOrigin;
}

function parseCookies(cookieHeader) {
    const out = {};
    for (const part of String(cookieHeader || '').split(';')) {
        const idx = part.indexOf('=');
        if (idx <= 0) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        if (k) out[k] = v;
    }
    return out;
}

function toBase64Url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str) {
    const pad = '='.repeat((4 - (str.length % 4)) % 4);
    const b64 = (String(str || '') + pad).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
        out.set(a, offset);
        offset += a.length;
    }
    return out;
}

function timingSafeEqualStr(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
}

async function sha256Short(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text || '')));
    return toBase64Url(new Uint8Array(buf)).slice(0, 16);
}

async function hmacSign(secret, data) {
    const key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );
    const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
    return toBase64Url(new Uint8Array(sig));
}

async function clientFingerprint(request) {
    const ip = getClientIp(request);
    const ua = String(request.headers.get('User-Agent') || '').slice(0, 200);
    return sha256Short(`${ip}|${ua}`);
}

async function createGateCookie(request, env) {
    const secret = getSessionSecret(env);
    if (!secret) return '';
    const exp = Date.now() + GATE_TTL_MS;
    const fp = await clientFingerprint(request);
    const payload = `${exp}.${fp}`;
    const sig = await hmacSign(secret, payload);
    const token = `${payload}.${sig}`;
    const isHttps = new URL(request.url).protocol === 'https:';
    const secureFlag = isHttps ? '; Secure' : '';
    const maxAgeSec = Math.floor(GATE_TTL_MS / 1000);
    return `${GATE_COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secureFlag}`;
}

async function verifyGateCookie(request, env) {
    const secret = getSessionSecret(env);
    if (!secret) return false;
    const cookies = parseCookies(request.headers.get('Cookie'));
    const raw = cookies[GATE_COOKIE_NAME];
    if (!raw) return false;
    const parts = raw.split('.');
    if (parts.length !== 3) return false;
    const [expStr, fp, sig] = parts;
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || Date.now() > exp) return false;
    const expectedFp = await clientFingerprint(request);
    if (!timingSafeEqualStr(fp, expectedFp)) return false;
    const expectedSig = await hmacSign(secret, `${expStr}.${fp}`);
    return timingSafeEqualStr(sig, expectedSig);
}

async function verifyTurnstileToken(token, ip, secretKey) {
    const cleanToken = String(token || '').trim();
    if (!cleanToken || cleanToken.length > 2048 || !secretKey) {
        return { ok: false, error: 'Thiếu mã xác minh CAPTCHA' };
    }
    try {
        const form = new URLSearchParams();
        form.set('secret', secretKey);
        form.set('response', cleanToken);
        if (ip && ip !== 'unknown') form.set('remoteip', ip);
        const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: form.toString()
        });
        if (!res.ok) return { ok: false, error: 'Không thể kết nối máy chủ CAPTCHA' };
        const data = await res.json();
        if (data && data.success === true) return { ok: true };
        return { ok: false, error: 'Xác minh CAPTCHA không hợp lệ hoặc đã hết hạn', codes: data['error-codes'] || [] };
    } catch {
        return { ok: false, error: 'Lỗi xác minh CAPTCHA' };
    }
}

async function readJsonBody(request) {
    const contentLen = Number(request.headers.get('Content-Length') || 0);
    if (contentLen > MAX_BODY_BYTES) return { error: 'Payload too large', status: 413 };
    let rawText = '';
    try { rawText = await request.text(); } catch { return { error: 'Bad body', status: 400 }; }
    if (rawText.length > MAX_BODY_BYTES) return { error: 'Payload too large', status: 413 };
    try { return { body: JSON.parse(rawText || '{}') }; } catch { return { error: 'Invalid JSON', status: 400 }; }
}

async function sendTelegramMessage(env, htmlMsg) {
    const token = String(env.TELEGRAM_BOT_TOKEN || '').trim();
    const chatId = String(env.TELEGRAM_CHAT_ID || '').trim();
    if (!token || !chatId) return { ok: false, skipped: true, error: 'Chưa cấu hình TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID' };
    try {
        const tg = await fetch('https://api.telegram.org/bot' + encodeURIComponent(token) + '/sendMessage', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: chatId, text: htmlMsg, parse_mode: 'HTML' })
        });
        const data = await tg.json();
        return {
            ok: !!data.ok,
            status: data.ok ? 200 : 502,
            error: data.ok ? undefined : (data.description || ('Telegram error ' + (data.error_code || tg.status)))
        };
    } catch {
        return { ok: false, status: 502, error: 'Telegram unreachable' };
    }
}

async function verifyAdminJwt(request, env) {
    const auth = request.headers.get('Authorization') || '';
    if (!auth.startsWith('Bearer ')) return false;
    const jwt = auth.slice(7).trim();
    const sbUrl = String(env.SUPABASE_URL || '').replace(/\/+$/, '');
    const sbKey = String(env.SUPABASE_PUBLISHABLE_KEY || env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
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

async function getCachedPublicPayload(env, ctx) {
    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (!sbUrl || !sbKey) return { error: 'Supabase env not configured', status: 503 };

    const cache = typeof caches !== 'undefined' && caches.default ? caches.default : null;
    const cacheKey = new Request(INTERNAL_CACHE_URL, { method: 'GET' });
    if (cache) {
        try {
            const cached = await cache.match(cacheKey);
            if (cached) return { data: await cached.json() };
        } catch {}
    }

    try {
        const headers = supabaseHeaders(sbKey);
        const pageSize = 1000;
        let allRooms = [];
        for (let page = 0; page < 10; page++) {
            const from = page * pageSize, to = from + pageSize - 1;
            const rUrl = sbUrl + '/rest/v1/rooms_public?select=' + encodeURIComponent(PUBLIC_ROOM_COLUMNS) + '&active=eq.true&order=created_at.desc';
            const rRes = await fetch(rUrl, { headers: { ...headers, Range: `${from}-${to}` } });
            if (!rRes.ok) {
                return { error: `Supabase rooms HTTP ${rRes.status}`, status: 502 };
            }
            const chunk = await rRes.json();
            if (!Array.isArray(chunk) || !chunk.length) break;
            allRooms = allRooms.concat(chunk);
            if (chunk.length < pageSize) break;
        }
        const [sRes, stRes] = await Promise.all([
            fetch(sbUrl + '/rest/v1/app_settings?select=key,value&key=in.(contact,watermark)', { headers }),
            fetch(sbUrl + '/rest/v1/room_stats?select=room_id,views', { headers }).catch(() => null)
        ]);
        const settings = sRes.ok ? await sRes.json() : [];
        const statRows = stRes && stRes.ok ? await stRes.json().catch(() => []) : [];
        const viewMap = {};
        if (Array.isArray(statRows)) {
            for (const row of statRows) {
                if (row && row.room_id) viewMap[row.room_id] = Number(row.views) || 0;
            }
        }
        allRooms = allRooms.map(r => ({ ...r, views: viewMap[r.id] || 0 }));
        const payload = { ok: true, cachedAt: Date.now(), rooms: allRooms, settings: Array.isArray(settings) ? settings : [] };

        if (cache) {
            try {
                const cacheResp = new Response(JSON.stringify(payload), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json;charset=utf-8', 'Cache-Control': 'public, max-age=60' }
                });
                if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(cache.put(cacheKey, cacheResp));
                else await cache.put(cacheKey, cacheResp);
            } catch {}
        }
        return { data: payload };
    } catch {
        return { error: 'Upstream unavailable', status: 502 };
    }
}

async function purgePublicCache() {
    const cache = typeof caches !== 'undefined' && caches.default ? caches.default : null;
    if (!cache) return;
    try {
        await cache.delete(new Request(INTERNAL_CACHE_URL, { method: 'GET' }));
    } catch {}
}

async function handlePublicData(request, env, ctx, url) {
    if (request.method !== 'GET') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (isSuspiciousBot(request) || !isAllowedSameOrigin(request, url, false)) {
        return jsonResp({ ok: false, error: 'Forbidden' }, 403);
    }
    const ip = getClientIp(request);
    if (!checkRateLimit('public-data', ip, 30, 60000)) {
        return jsonResp({ ok: false, error: 'Quá nhiều yêu cầu, vui lòng thử lại sau 1 phút.' }, 429);
    }

    const turnstile = getTurnstileConfig(env);
    if (turnstile.enabled) {
        const verified = await verifyGateCookie(request, env);
        if (!verified) {
            return jsonResp({
                ok: false,
                requireCaptcha: true,
                turnstileSiteKey: turnstile.siteKey,
                error: 'Vui lòng xác minh không phải robot để xem danh sách phòng.'
            }, 403);
        }
    }

    const res = await getCachedPublicPayload(env, ctx);
    if (res.error) return jsonResp({ ok: false, error: res.error }, res.status || 502);
    return jsonResp(res.data, 200);
}

async function handleVerifyCaptcha(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (isSuspiciousBot(request) || !isAllowedSameOrigin(request, url, true)) {
        return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    }
    const ip = getClientIp(request);
    if (!checkRateLimit('verify-captcha', ip, 10, 60000)) {
        return jsonResp({ ok: false, error: 'Bạn thao tác quá nhanh, vui lòng chờ 1 phút.' }, 429);
    }
    const turnstile = getTurnstileConfig(env);
    if (!turnstile.enabled) {
        return jsonResp({ ok: true, captchaEnabled: false }, 200);
    }
    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);

    const check = await verifyTurnstileToken(parsed.body.token, ip, turnstile.secretKey);
    if (!check.ok) return jsonResp({ ok: false, error: check.error }, 403);

    const cookie = await createGateCookie(request, env);
    return jsonResp({ ok: true, captchaEnabled: true }, 200, cookie ? { 'Set-Cookie': cookie } : {});
}

const VALID_PHONE_PREFIXES = new Set([
    '032', '033', '034', '035', '036', '037', '038', '039', '086', '095', '096', '097', '098',
    '081', '082', '083', '084', '085', '088', '091', '094',
    '070', '076', '077', '078', '079', '089', '090', '093',
    '052', '056', '058', '092'
]);

function isValidVnPhone(phone) {
    return /^\d{10}$/.test(phone) && VALID_PHONE_PREFIXES.has(phone.slice(0, 3));
}

async function handleLeadSubmit(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (isSuspiciousBot(request) || !isAllowedSameOrigin(request, url, true)) {
        return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    }
    const ip = getClientIp(request);
    if (!checkRateLimit('lead', ip, 5, 10 * 60000)) {
        return jsonResp({ ok: false, error: 'Bạn đã gửi quá nhiều yêu cầu, vui lòng thử lại sau 10 phút.' }, 429);
    }
    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);
    const body = parsed.body || {};

    // Honeypot anti-bot field: bots fill hidden fields, humans leave it blank
    if (String(body.website || '').trim() !== '') {
        return jsonResp({ ok: false, error: 'Invalid submission' }, 400);
    }

    const turnstile = getTurnstileConfig(env);
    if (turnstile.enabled) {
        const check = await verifyTurnstileToken(body.captchaToken, ip, turnstile.secretKey);
        if (!check.ok) return jsonResp({ ok: false, requireCaptcha: true, error: check.error }, 403);
    }

    const name = String(body.name || '').trim().slice(0, 80);
    const phone = String(body.phone || '').replace(/\D/g, '');
    const district = String(body.district || '').trim().slice(0, 60);
    const budget = String(body.budget || '').trim().slice(0, 60);
    const note = String(body.note || '').trim().slice(0, 350);
    if (!name || !isValidVnPhone(phone) || !district || !budget) {
        return jsonResp({ ok: false, error: 'Vui lòng điền đầy đủ Tên, SĐT (10 số), Quận muốn ở và Ngân sách!' }, 400);
    }

    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (sbUrl && sbKey) {
        const leadId = `ld_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
        try {
            const ins = await fetch(sbUrl + '/rest/v1/leads', {
                method: 'POST',
                headers: supabaseHeaders(sbKey, {
                    'Content-Type': 'application/json',
                    Prefer: 'return=minimal'
                }),
                body: JSON.stringify({ id: leadId, name, phone, district, budget, note, status: 'new' })
            });
            if (!ins.ok) return jsonResp({ ok: false, error: 'Không thể lưu yêu cầu lúc này.' }, 502);
        } catch {
            return jsonResp({ ok: false, error: 'Lỗi kết nối cơ sở dữ liệu.' }, 502);
        }
    }

    const msg = '📩 <b>KHÁCH NHỜ TÌM PHÒNG</b>\n• Tên: ' + escHtml(name) + '\n• SĐT: <b>' + escHtml(phone) + '</b>\n• Khu vực: ' + escHtml(district) + ' (' + escHtml(budget) + ')\n• Ghi chú: ' + escHtml(note || 'Không có');
    await sendTelegramMessage(env, msg);
    return jsonResp({ ok: true }, 200);
}

async function handleContactEvent(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (isSuspiciousBot(request) || !isAllowedSameOrigin(request, url, true)) {
        return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    }
    const ip = getClientIp(request);
    if (!checkRateLimit('contact', ip, 12, 60000)) {
        return jsonResp({ ok: false, error: 'Too many requests' }, 429);
    }
    const turnstile = getTurnstileConfig(env);
    if (turnstile.enabled && !(await verifyGateCookie(request, env))) {
        return jsonResp({ ok: false, requireCaptcha: true, error: 'Vui lòng xác minh CAPTCHA.' }, 403);
    }
    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);
    const body = parsed.body || {};

    const channel = body.channel === 'messenger' ? 'messenger' : body.channel === 'zalo' ? 'zalo' : '';
    if (!channel) return jsonResp({ ok: false, error: 'Invalid channel' }, 400);
    const priceNum = Number(body.price) || 0;
    if (priceNum < 0 || priceNum > 1000) return jsonResp({ ok: false, error: 'Invalid price' }, 400);

    const roomCode = String(body.roomCode || 'Chung').slice(0, 40);
    const address = String(body.address || '').slice(0, 200);
    const roomId = String(body.roomId || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);

    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (sbUrl && sbKey) {
        const headers = supabaseHeaders(sbKey, {
            'Content-Type': 'application/json',
            Prefer: 'return=minimal'
        });
        const logId = `cl_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
        await fetch(sbUrl + '/rest/v1/contact_logs', {
            method: 'POST',
            headers,
            body: JSON.stringify({ id: logId, channel, room_code: roomCode, address, price: priceNum })
        }).catch(() => {});
        if (roomId) {
            await fetch(sbUrl + '/rest/v1/rpc/increment_room_contact', {
                method: 'POST',
                headers,
                body: JSON.stringify({ p_room_id: roomId })
            }).catch(() => {});
        }
    }

    const t = new Date().toLocaleTimeString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' });
    const chLabel = channel === 'messenger' ? 'MESSENGER' : 'ZALO';
    const msg = '🔔 <b>Khách vừa bấm ' + chLabel + '</b>\n• Phòng: <b>' + escHtml(roomCode) + '</b>' + (priceNum > 0 ? ' (' + escHtml(priceNum) + ' tr/th)' : '') + '\n• Đ/c: ' + escHtml(address.slice(0, 160)) + '\n• Lúc: ' + escHtml(t);
    await sendTelegramMessage(env, msg);
    return jsonResp({ ok: true }, 200);
}

async function handleRoomView(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (isSuspiciousBot(request) || !isAllowedSameOrigin(request, url, true)) {
        return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    }
    const ip = getClientIp(request);
    if (!checkRateLimit('view', ip, 40, 60000)) {
        return jsonResp({ ok: false, error: 'Too many requests' }, 429);
    }
    const turnstile = getTurnstileConfig(env);
    if (turnstile.enabled && !(await verifyGateCookie(request, env))) {
        return jsonResp({ ok: false, requireCaptcha: true, error: 'Captcha required' }, 403);
    }
    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);
    const roomId = String((parsed.body && parsed.body.roomId) || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
    if (!roomId) return jsonResp({ ok: false, error: 'Invalid roomId' }, 400);

    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (sbUrl && sbKey) {
        await fetch(sbUrl + '/rest/v1/rpc/increment_room_view', {
            method: 'POST',
            headers: supabaseHeaders(sbKey, {
                'Content-Type': 'application/json'
            }),
            body: JSON.stringify({ p_room_id: roomId })
        }).catch(() => {});
    }
    return jsonResp({ ok: true }, 200);
}

const SW_FALLBACK_JS = `self.addEventListener('install', (e) => { self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(self.clients.claim()); });
self.addEventListener('push', (event) => {
    let data = {};
    try { data = event.data ? event.data.json() : {}; } catch { try { data = { body: event.data ? event.data.text() : '' }; } catch { data = {}; } }
    const title = data.title || 'TrọThật Hà Nội — Phòng mới vừa đăng!';
    const options = { body: data.body || 'Bấm để xem phòng mới phù hợp với bạn.', tag: data.tag || 'trothat-new-room', renotify: true, data: { url: data.url || '/' } };
    event.waitUntil(self.registration.showNotification(title, options));
});
self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    const targetPath = (event.notification.data && event.notification.data.url) || '/';
    const targetUrl = new URL(targetPath, self.location.origin).href;
    event.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
        for (const c of list) {
            if (c.url.startsWith(self.location.origin) && 'focus' in c) {
                if ('navigate' in c) c.navigate(targetUrl);
                return c.focus();
            }
        }
        if (self.clients.openWindow) return self.clients.openWindow(targetUrl);
    }));
});`;

let cachedVapidConfig = null;

async function getOrCreateVapidKeys(env) {
    const envPub = String(env.VAPID_PUBLIC_KEY || '').trim();
    const envPrivJwkStr = String(env.VAPID_PRIVATE_JWK || '').trim();
    if (envPub && envPrivJwkStr) {
        try {
            const jwk = JSON.parse(envPrivJwkStr);
            return { publicKey: envPub, jwk };
        } catch {}
    }
    if (cachedVapidConfig) return cachedVapidConfig;
    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (!sbUrl || !sbKey) return null;
    try {
        const res = await fetch(sbUrl + '/rest/v1/app_settings?select=value&key=eq.vapid_keys', {
            headers: supabaseHeaders(sbKey)
        });
        if (res.ok) {
            const rows = await res.json();
            if (Array.isArray(rows) && rows[0] && rows[0].value && rows[0].value.publicKey && rows[0].value.jwk) {
                cachedVapidConfig = rows[0].value;
                return cachedVapidConfig;
            }
        }
        const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
        const pubRaw = concatBytes(new Uint8Array([0x04]), fromBase64Url(jwk.x), fromBase64Url(jwk.y));
        const val = { publicKey: toBase64Url(pubRaw), jwk };
        await fetch(sbUrl + '/rest/v1/app_settings?on_conflict=key', {
            method: 'POST',
            headers: supabaseHeaders(sbKey, {
                'Content-Type': 'application/json',
                Prefer: 'resolution=merge-duplicates,return=minimal'
            }),
            body: JSON.stringify({ key: 'vapid_keys', value: val, updated_at: new Date().toISOString() })
        }).catch(() => {});
        cachedVapidConfig = val;
        return cachedVapidConfig;
    } catch {
        return null;
    }
}

async function hmacSha256(keyBytes, dataBytes) {
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', key, dataBytes);
    return new Uint8Array(sig);
}

async function buildVapidAuthHeader(endpoint, vapid) {
    const aud = new URL(endpoint).origin;
    const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
    const te = new TextEncoder();
    const hdr = toBase64Url(te.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
    const pay = toBase64Url(te.encode(JSON.stringify({ aud, exp, sub: 'mailto:admin@trothat.vn' })));
    const unsigned = `${hdr}.${pay}`;
    const privKey = await crypto.subtle.importKey('jwk', vapid.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const sigBuf = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privKey, te.encode(unsigned));
    const jwt = `${unsigned}.${toBase64Url(new Uint8Array(sigBuf))}`;
    return `vapid t=${jwt}, k=${vapid.publicKey}`;
}

async function encryptWebPushPayload(sub, payloadText) {
    const te = new TextEncoder();
    const uaPublic = fromBase64Url(sub.p256dh);
    const authSecret = fromBase64Url(sub.auth);
    const uaPubKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const asKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', asKeys.publicKey));
    const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaPubKey }, asKeys.privateKey, 256));

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const prkKey = await hmacSha256(authSecret, sharedSecret);
    const keyInfo = concatBytes(te.encode('WebPush: info\0'), uaPublic, asPublic, new Uint8Array([1]));
    const ikm = await hmacSha256(prkKey, keyInfo);

    const prk = await hmacSha256(salt, ikm);
    const cekFull = await hmacSha256(prk, concatBytes(te.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([1])));
    const cek = cekFull.slice(0, 16);
    const nonceFull = await hmacSha256(prk, concatBytes(te.encode('Content-Encoding: nonce\0'), new Uint8Array([1])));
    const nonce = nonceFull.slice(0, 12);

    const plaintext = concatBytes(te.encode(payloadText), new Uint8Array([2]));
    const aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aesKey, plaintext));

    const rs = new Uint8Array(4);
    new DataView(rs.buffer).setUint32(0, 4096, false);
    const header = concatBytes(salt, rs, new Uint8Array([asPublic.length]), asPublic);
    return concatBytes(header, ciphertext);
}

async function sendWebPushNotification(sub, payloadObj, vapid) {
    const bodyBytes = await encryptWebPushPayload(sub, JSON.stringify(payloadObj));
    const authHeader = await buildVapidAuthHeader(sub.endpoint, vapid);
    const res = await fetch(sub.endpoint, {
        method: 'POST',
        headers: {
            'Authorization': authHeader,
            'Content-Encoding': 'aes128gcm',
            'Content-Type': 'application/octet-stream',
            'TTL': '86400',
            'Urgency': 'high'
        },
        body: bodyBytes
    });
    return { status: res.status, ok: res.ok };
}

async function handlePushSubscribe(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (isSuspiciousBot(request) || !isAllowedSameOrigin(request, url, true)) {
        return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    }
    const ip = getClientIp(request);
    if (!checkRateLimit('push-sub', ip, 15, 60000)) {
        return jsonResp({ ok: false, error: 'Too many requests' }, 429);
    }
    const turnstile = getTurnstileConfig(env);
    if (turnstile.enabled && !(await verifyGateCookie(request, env))) {
        return jsonResp({ ok: false, requireCaptcha: true, error: 'Captcha required' }, 403);
    }
    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);
    const sub = (parsed.body && parsed.body.subscription) || parsed.body || {};
    const endpoint = String(sub.endpoint || '').trim();
    const p256dh = String((sub.keys && sub.keys.p256dh) || '').trim();
    const auth = String((sub.keys && sub.keys.auth) || '').trim();
    if (!/^https:\/\/.{10,990}$/i.test(endpoint) || p256dh.length < 10 || auth.length < 10) {
        return jsonResp({ ok: false, error: 'Invalid push subscription' }, 400);
    }
    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (!sbUrl || !sbKey) return jsonResp({ ok: false, error: 'Supabase env not configured' }, 503);

    const ua = String(request.headers.get('User-Agent') || '').slice(0, 250);
    try {
        const res = await fetch(sbUrl + '/rest/v1/push_subscriptions?on_conflict=endpoint', {
            method: 'POST',
            headers: supabaseHeaders(sbKey, {
                'Content-Type': 'application/json',
                Prefer: 'resolution=merge-duplicates,return=minimal'
            }),
            body: JSON.stringify({ endpoint, p256dh, auth, user_agent: ua })
        });
        if (!res.ok) return jsonResp({ ok: false, error: 'Chưa thể lưu đăng ký thông báo (kiểm tra bảng push_subscriptions)' }, 502);
        return jsonResp({ ok: true }, 200);
    } catch {
        return jsonResp({ ok: false, error: 'Upstream unavailable' }, 502);
    }
}

async function handlePushUnsubscribe(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (isSuspiciousBot(request) || !isAllowedSameOrigin(request, url, true)) {
        return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    }
    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);
    const endpoint = String((parsed.body && parsed.body.endpoint) || '').trim();
    if (!endpoint) return jsonResp({ ok: true }, 200);
    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (sbUrl && sbKey) {
        await fetch(sbUrl + '/rest/v1/push_subscriptions?endpoint=eq.' + encodeURIComponent(endpoint), {
            method: 'DELETE',
            headers: supabaseHeaders(sbKey)
        }).catch(() => {});
    }
    return jsonResp({ ok: true }, 200);
}

async function handleNotifyNewRoom(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    if (!isAllowedSameOrigin(request, url, true)) return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    const isAdmin = await verifyAdminJwt(request, env);
    if (!isAdmin) return jsonResp({ ok: false, error: 'Unauthorized' }, 401);

    await purgePublicCache();

    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);
    const roomList = Array.isArray(parsed.body && parsed.body.rooms) ? parsed.body.rooms.slice(0, 20) : [];
    if (!roomList.length) return jsonResp({ ok: true, sent: 0, totalSubscribers: 0, cachePurged: true }, 200);

    const vapid = await getOrCreateVapidKeys(env);
    const { sbUrl, sbKey } = getSupabaseServerCreds(env);
    if (!vapid || !sbUrl || !sbKey) {
        return jsonResp({ ok: true, sent: 0, totalSubscribers: 0, cachePurged: true }, 200);
    }

    let subs = [];
    try {
        const sRes = await fetch(sbUrl + '/rest/v1/push_subscriptions?select=endpoint,p256dh,auth&limit=1000', {
            headers: supabaseHeaders(sbKey)
        });
        if (sRes.ok) subs = await sRes.json();
    } catch { subs = []; }

    if (!Array.isArray(subs) || !subs.length) {
        return jsonResp({ ok: true, sent: 0, totalSubscribers: 0, cachePurged: true }, 200);
    }

    const first = roomList[0] || {};
    const count = roomList.length;
    const priceTxt = first.price ? `${Number(first.price).toLocaleString('vi-VN', { maximumFractionDigits: 6 })} tr/th` : '';
    const payload = count === 1
        ? {
            title: `🏠 Phòng mới ${String(first.code || '').slice(0, 20)}${priceTxt ? ` • ${priceTxt}` : ''}`,
            body: `${String(first.title || 'Phòng mới vừa đăng').slice(0, 90)} — ${String(first.publicAddress || '')}, ${String(first.district || '')}`.replace(/\s+/g, ' ').trim(),
            url: `/?phong=${encodeURIComponent(String(first.code || ''))}`,
            tag: `room-${String(first.code || Date.now())}`
        }
        : {
            title: `🏠 ${count} phòng mới vừa lên kệ trên TrọThật!`,
            body: `Mới nhất: ${String(first.code || '')}${priceTxt ? ` (${priceTxt})` : ''} - ${String(first.district || 'Hà Nội')} và ${count - 1} phòng khác`,
            url: '/',
            tag: `rooms-batch-${Date.now()}`
        };

    let sent = 0, failed = 0;
    const expiredEndpoints = [];
    const batchSize = 25;
    for (let i = 0; i < subs.length; i += batchSize) {
        const batch = subs.slice(i, i + batchSize);
        const results = await Promise.allSettled(batch.map(async (sub) => {
            const r = await sendWebPushNotification(sub, payload, vapid);
            if (r.ok) sent++;
            else {
                failed++;
                if (r.status === 404 || r.status === 410) expiredEndpoints.push(sub.endpoint);
            }
        }));
        results.forEach(res => { if (res.status === 'rejected') failed++; });
    }

    for (const ep of expiredEndpoints) {
        await fetch(sbUrl + '/rest/v1/push_subscriptions?endpoint=eq.' + encodeURIComponent(ep), {
            method: 'DELETE',
            headers: supabaseHeaders(sbKey)
        }).catch(() => {});
    }

    return jsonResp({ ok: true, sent, failed, totalSubscribers: subs.length, cachePurged: true }, 200);
}

async function handleLegacyNotify(request, env, url) {
    if (request.method !== 'POST') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
    const origin = request.headers.get('Origin');
    if (!origin || origin !== url.origin) return jsonResp({ ok: false, error: 'Forbidden origin' }, 403);
    const ip = getClientIp(request);
    if (!checkRateLimit('notify', ip, 12, 60000)) return jsonResp({ ok: false, error: 'Too many requests' }, 429);

    const parsed = await readJsonBody(request);
    if (parsed.error) return jsonResp({ ok: false, error: parsed.error }, parsed.status);
    const body = parsed.body || {};

    const t = new Date().toLocaleTimeString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' });
    let msg = '';
    if (body.type === 'test') {
        const isAdmin = await verifyAdminJwt(request, env);
        if (!isAdmin) return jsonResp({ ok: false, error: 'Cần đăng nhập Admin & thiết lập SUPABASE_URL + SUPABASE_PUBLISHABLE_KEY trên Cloudflare!' }, 401);
        msg = '✅ Kết nối Telegram bảo mật thành công qua _worker.js lúc ' + escHtml(t);
    } else if (body.type === 'contact') {
        if (isSuspiciousBot(request)) return jsonResp({ ok: false, error: 'Forbidden' }, 403);
        const turnstile = getTurnstileConfig(env);
        if (turnstile.enabled && !(await verifyGateCookie(request, env))) {
            return jsonResp({ ok: false, requireCaptcha: true, error: 'Captcha required' }, 403);
        }
        const ch = body.channel === 'messenger' ? 'MESSENGER' : body.channel === 'zalo' ? 'ZALO' : '';
        if (!ch) return jsonResp({ ok: false, error: 'Invalid channel' }, 400);
        const priceNum = Number(body.price) || 0;
        if (priceNum < 0 || priceNum > 1000) return jsonResp({ ok: false, error: 'Invalid price' }, 400);
        msg = '🔔 <b>Khách vừa bấm ' + ch + '</b>\n• Phòng: <b>' + escHtml(String(body.roomCode || 'Chung').slice(0, 40)) + '</b>' + (priceNum > 0 ? ' (' + escHtml(priceNum) + ' tr/th)' : '') + '\n• Đ/c: ' + escHtml(String(body.address || '').slice(0, 160)) + '\n• Lúc: ' + escHtml(t);
    } else if (body.type === 'lead') {
        if (isSuspiciousBot(request)) return jsonResp({ ok: false, error: 'Forbidden' }, 403);
        const turnstile = getTurnstileConfig(env);
        if (turnstile.enabled) {
            const check = await verifyTurnstileToken(body.captchaToken, ip, turnstile.secretKey);
            if (!check.ok) return jsonResp({ ok: false, requireCaptcha: true, error: check.error }, 403);
        }
        const phone = String(body.phone || '').replace(/\D/g, ''), name = String(body.name || '').trim().slice(0, 80);
        const district = String(body.district || '').trim().slice(0, 60), budget = String(body.budget || '').trim().slice(0, 40);
        if (!name || !isValidVnPhone(phone) || !district || !budget) return jsonResp({ ok: false, error: 'Invalid lead data' }, 400);
        msg = '📩 <b>KHÁCH NHỜ TÌM PHÒNG</b>\n• Tên: ' + escHtml(name) + '\n• SĐT: <b>' + escHtml(phone) + '</b>\n• Khu vực: ' + escHtml(district) + ' (' + escHtml(budget) + ')\n• Ghi chú: ' + escHtml(String(body.note || 'Không có').slice(0, 300));
    } else {
        return jsonResp({ ok: false, error: 'Bad type' }, 400);
    }

    const res = await sendTelegramMessage(env, msg);
    if (res.skipped) return jsonResp({ ok: false, error: res.error }, 200);
    return jsonResp({ ok: res.ok, ...(res.ok ? {} : { error: res.error }) }, res.ok ? 200 : (res.status || 502));
}

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);

        if (url.pathname === '/_worker.js' || url.pathname.endsWith('.sql')) {
            return withSecurityHeaders(new Response('Not found', { status: 404 }));
        }

        if (url.pathname === '/robots.txt') {
            return withSecurityHeaders(new Response(
                'User-agent: *\nDisallow: /api/\nDisallow: /admin.html\nDisallow: /_worker.js\n',
                { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'public, max-age=3600' } }
            ));
        }

        if (url.pathname === '/llms.txt') {
            return withSecurityHeaders(new Response(
                '# TrọThật Hà Nội\n\n> Hệ thống kho phòng trọ, Studio, chung cư mini ảnh thật, giá minh bạch và bản đồ 12 quận Hà Nội.\n\n## Trang chính\n- [Trang chủ tìm phòng](/): Tìm kiếm, lọc theo quận, giá, tiện ích, xem bản đồ vị trí và so sánh phòng.\n',
                { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'public, max-age=3600' } }
            ));
        }

        if (url.pathname === '/sw.js') {
            try {
                const assetSw = await env.ASSETS.fetch(request);
                if (assetSw && assetSw.ok) {
                    return withSecurityHeaders(assetSw, {
                        'Content-Type': 'application/javascript;charset=utf-8',
                        'Cache-Control': 'no-cache',
                        'Service-Worker-Allowed': '/'
                    });
                }
            } catch {}
            return withSecurityHeaders(new Response(SW_FALLBACK_JS, {
                status: 200,
                headers: {
                    'Content-Type': 'application/javascript;charset=utf-8',
                    'Cache-Control': 'no-cache',
                    'Service-Worker-Allowed': '/'
                }
            }));
        }

        if (url.pathname === '/api/config') {
            if (request.method !== 'GET') return jsonResp({ ok: false, error: 'Method not allowed' }, 405);
            const turnstile = getTurnstileConfig(env);
            const captchaVerified = turnstile.enabled ? await verifyGateCookie(request, env) : true;
            const vapid = await getOrCreateVapidKeys(env);
            return jsonResp({
                ok: true,
                captchaEnabled: turnstile.enabled,
                captchaVerified,
                turnstileSiteKey: turnstile.enabled ? turnstile.siteKey : '',
                pushEnabled: Boolean(vapid && vapid.publicKey),
                vapidPublicKey: vapid && vapid.publicKey ? vapid.publicKey : ''
            }, 200);
        }

        if (url.pathname === '/api/verify-captcha') return handleVerifyCaptcha(request, env, url);
        if (url.pathname === '/api/public-data') return handlePublicData(request, env, ctx, url);
        if (url.pathname === '/api/lead') return handleLeadSubmit(request, env, url);
        if (url.pathname === '/api/contact') return handleContactEvent(request, env, url);
        if (url.pathname === '/api/view') return handleRoomView(request, env, url);
        if (url.pathname === '/api/push-subscribe') return handlePushSubscribe(request, env, url);
        if (url.pathname === '/api/push-unsubscribe') return handlePushUnsubscribe(request, env, url);
        if (url.pathname === '/api/notify-new-room') return handleNotifyNewRoom(request, env, url);
        if (url.pathname === '/api/notify') return handleLegacyNotify(request, env, url);

        const assetResp = await env.ASSETS.fetch(request);
        const isHomeHtml = url.pathname === '/' || url.pathname === '/index.html';
        if (isHomeHtml && assetResp.status === 200 && String(assetResp.headers.get('Content-Type') || '').includes('text/html')) {
            const turnstile = getTurnstileConfig(env);
            const captchaVerified = turnstile.enabled ? await verifyGateCookie(request, env) : true;
            const vapidPub = String(env.VAPID_PUBLIC_KEY || '').trim() || (cachedVapidConfig && cachedVapidConfig.publicKey) || '';
            const initCfg = {
                ok: true,
                captchaEnabled: turnstile.enabled,
                captchaVerified,
                turnstileSiteKey: turnstile.enabled ? turnstile.siteKey : '',
                pushEnabled: Boolean(vapidPub),
                vapidPublicKey: vapidPub
            };
            const safeCfgJson = JSON.stringify(initCfg).replace(/</g, '\\u003c');
            const preopenStyle = (turnstile.enabled && !captchaVerified)
                ? '<style id="gate-preopen">#captchaGateModal.hidden{display:flex}</style>'
                : '';
            const injected = `<script>window.__INITIAL_CONFIG__=${safeCfgJson};</script>${preopenStyle}`;
            let html = await assetResp.text();
            if (html.includes('<!--__INITIAL_CONFIG__-->')) {
                html = html.replace('<!--__INITIAL_CONFIG__-->', injected);
            } else {
                html = html.replace('</head>', `${injected}</head>`);
            }
            const h = new Headers(assetResp.headers);
            h.delete('Content-Length');
            h.delete('Content-Encoding');
            h.delete('ETag');
            h.set('Cache-Control', turnstile.enabled ? 'private, no-store, no-cache, must-revalidate' : 'public, max-age=60, stale-while-revalidate=300');
            return withSecurityHeaders(new Response(html, { status: 200, headers: h }));
        }
        const extra = {};
        if (url.pathname.endsWith('admin.html')) {
            extra['Cache-Control'] = 'no-store';
            extra['X-Robots-Tag'] = 'noindex, nofollow';
        } else if (url.pathname.endsWith('.html')) {
            extra['Cache-Control'] = 'public, max-age=60, stale-while-revalidate=300';
        }
        return withSecurityHeaders(assetResp, extra);
    }
};

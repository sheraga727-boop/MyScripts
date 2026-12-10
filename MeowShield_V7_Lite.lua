--[[ MeowShield V7.0 — анти-стиллер для Roblox-экзекуторов (Luau). Грузить ПЕРВЫМ (autoexec).
Без записи на диск и без собственных сетевых запросов.
Закрывает: кражу cookie/токенов (plain/URL/hex/base64/reversed/escape/buffer) в HTTP, WebSocket,
буфере обмена и файлах; вебхуки/Telegram/туннели/raw-IP; лоадеры (loadstring, queue_on_teleport);
кражу через трейды/банк/почту; дроп исполняемых файлов; подмену API экзекутора (anti-unhook, getgc, watchdog). ]]

if not game:IsLoaded() then game.Loaded:Wait() end
local genv = (getgenv and getgenv()) or _G
if genv.__MeowShield then warn("[MeowShield] уже загружен, повторный запуск пропущен") return end
genv.__MeowShield = true

-- ============================================================ PRIMITIVES ============================================================
local function first(...)
    for i = 1, select("#", ...) do
        local v = select(i, ...)
        if type(v) == "function" then return v end
    end
end
local rawClone = type(clonefunction) == "function" and clonefunction or nil
local function cloneFn(fn) -- клон, чтобы подмена глобала позже не повлияла на нас
    if type(fn) ~= "function" or not rawClone then return fn end
    local ok, c = pcall(rawClone, fn)
    if ok and type(c) == "function" then return c end
    return fn
end
local Raw = {
    clonefunction = rawClone,
    newcclosure = cloneFn(newcclosure) or function(f) return f end,
    cloneref = cloneFn(cloneref) or function(x) return x end,
    setnc = cloneFn(setnamecallmethod) or function() end,
    getnc = cloneFn(getnamecallmethod),
    checkcaller = cloneFn(checkcaller),
    hookfunction = cloneFn(first(hookfunction, hookfunc, replaceclosure, replace_closure, detour_function)),
    restorefunction = cloneFn(first(restorefunction, restorefunc, unhookfunction, unhookfunc)),
    setreadonly = cloneFn(first(setreadonly, set_read_only)),
    isreadonly = cloneFn(isreadonly),
    getrawmetatable = cloneFn(getrawmetatable),
    hookmetamethod = cloneFn(hookmetamethod),
    compareinstances = cloneFn(compareinstances),
    makeWritable = cloneFn(first(make_writeable, make_writable)),
}
local hasCC = type(Raw.checkcaller) == "function"
local function cc() return hasCC and Raw.checkcaller() or false end
local env0 = getfenv and getfenv(0)
local pack = table.pack or function(...) return { n = select("#", ...), ... } end
local unpackFn = table.unpack or unpack

-- ============================================================ CONFIG ============================================================
local options = {
    SilentMode = false, TrustedOnly = false, BlockRawIP = true, ExposeAPI = false,
    BodyScan = true, BlockBase64Blob = true, ScanLoadstring = true, ScanHttpGet = true,
    ScanTeleportQueue = true, BlockAllTeleportQueue = false, ClipboardProtect = true, FileAccess = true,
    WebSocketProtect = true, AntiUnhook = true, IndexProtect = true, AutoJoin = true,
    AntiKick = true,
    BlockRawMetatable = true, -- getrawmetatable(Instance) отдаёт КОПИЮ метатаблицы (запись в неё ни на что не влияет)
    AntiApi = { Enabled = true, Strict = false },
    MaliciousNamecalls = { Enabled = true },
    ChatBan = { Enabled = true, Slash = true, NewChat = true },
    PetSim = { Enabled = true, Bank = true, Mail = true, Trade = true },
    PetSim99 = true, MiningSim = true, BeeSwarm = true, GrowGarden = true, SolsRNG = true, MM2TradeProtection = true,
    Output = warn,
}
local MeowShield = { Trusted = {} }
local SetAllSkip = { SilentMode = true, TrustedOnly = true, ExposeAPI = true, BlockRawIP = true, BlockAllTeleportQueue = true }
function MeowShield.SetAll(a)
    if type(a) ~= "boolean" then return end
    for k, v in pairs(options) do
        if type(v) == "table" then
            for k2 in pairs(v) do if k2 ~= "Strict" then v[k2] = a end end
        elseif type(v) == "boolean" and not SetAllSkip[k] then
            options[k] = a
        end
    end
end

local Status = { Hooks = {}, Seen = 0, Blocked = 0, Errors = 0, Scans = 0, SelfTest = nil, Live = nil, HasCheckcaller = hasCC }
local Log = {}
local canaryThreads = setmetatable({}, { __mode = "k" })
local testThreads = setmetatable({}, { __mode = "k" })
local function trunc(s, n)
    s = tostring(s)
    if #s > n then return s:sub(1, n) .. "..." end
    return s
end

-- ============================================================ PURE LOGIC (без API экзекутора) ============================================================
-- >>PURE_BEGIN
local P = (function()
local function words(s)
    local t = {}
    for w in s:gmatch("%S+") do t[#t + 1] = w end
    return t
end
local function trim(s) return (s:gsub("^%s+", ""):gsub("%s+$", "")) end
local function urldecode(s)
    return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))
end
local function hasCtl(s) return s:find("[\1-\31\127]") ~= nil or s:find("\0", 1, true) ~= nil end
local function hostIs(host, base) return host == base or host:sub(-(#base + 1)) == "." .. base end
local function isIpHost(host)
    if host:find("^%[.*%]$") or host:find("^%d+$") or host:find("^0x%x+$") then return true end
    local parts = 0
    for seg in host:gmatch("[^%.]+") do
        parts = parts + 1
        if not (seg:find("^%d+$") or seg:find("^0x%x+$")) then return false end
    end
    return parts >= 2 and parts <= 4
end
local function resolveDots(p)
    local segs = {}
    for seg in p:gmatch("[^/]+") do
        if seg == ".." then segs[#segs] = nil elseif seg ~= "." then segs[#segs + 1] = seg end
    end
    return "/" .. table.concat(segs, "/")
end

local EncAuth = { "%2f", "%5c", "%3f", "%23", "%40", "%00", "%25" }
local function parseUrl(url)
    if type(url) ~= "string" or #url == 0 then return nil end
    local u = trim((url:gsub("\\", "/")))
    if hasCtl(u) then return nil end
    local scheme, rest = u:match("^(%a[%w+.%-]*)://(.+)")
    if not scheme then return nil end
    local auth, tail = rest:match("^([^/?#]*)(.*)")
    if auth == "" then return nil end
    local al = auth:lower()
    for _, e in ipairs(EncAuth) do
        if al:find(e, 1, true) then return nil end
    end
    local host = (auth:gsub("^.*@", ""))
    if host:find("%", 1, true) then return nil end
    local port
    if host:sub(1, 1) == "[" then
        port = host:match("%]:(%d+)$")
        host = (host:gsub("%]:%d*$", "]"))
        if not host:find("^%[[%x:%.]+%]$") then return nil end
    else
        port = host:match(":(%d+)$")
        host = (host:gsub(":%d*$", ""))
        if host:find("[^%w%.%-]") then return nil end
    end
    if port then
        port = tonumber(port)
        if not port or port < 1 or port > 65535 then return nil end
    end
    host = (host:lower():gsub("%.+$", ""):gsub("^www%.", ""))
    if host == "" then return nil end
    local decoded = urldecode(urldecode(tail)):lower()
    local pathOnly, query = decoded:match("^([^?#]*)(.*)")
    if hasCtl(pathOnly) then return nil end
    local path = resolveDots(pathOnly) .. query
    local sch = scheme:lower()
    return { scheme = sch, host = host, port = port, path = path,
        full = sch .. "://" .. host .. (port and (":" .. port) or "") .. path }
end

local RS = "ROBLO" .. "SECURITY"
local DNS = "DO-NOT" .. "-SHARE-THIS"
local TrustedBases = { "roblox.com", "rbxcdn.com" }
local ExfilBases = words([[ngrok.io ngrok-free.app ngrok.app ngrok-free.dev ngrok.dev trycloudflare.com
pipedream.net requestcatcher.com hookbin.com beeceptor.com hooks.hyra.io hyra.io loca.lt localtunnel.me
serveo.net serveousercontent.com localhost.run lhr.life pinggy.link a.pinggy.io tunnelmole.net bore.pub
localxpose.io loclx.io pagekite.me lewisakura.moe hooks.slack.com hooks.zapier.com canarytokens.com
oastify.com oast.pro oast.live oast.site oast.online oast.fun oast.me interact.sh interactsh.com
burpcollaborator.net requestbin.com requestbin.net postb.in webhookrelay.com]])
local SensitiveRoblox, ApiRoblox = {}, {}
for _, h in ipairs(words([[auth.roblox.com accountsettings.roblox.com accountinformation.roblox.com
twostepverification.roblox.com billing.roblox.com trades.roblox.com privatemessages.roblox.com
create.roblox.com develop.roblox.com]])) do SensitiveRoblox[h] = true end
for _, h in ipairs(words("apis.roblox.com economy.roblox.com catalog.roblox.com groups.roblox.com inventory.roblox.com")) do ApiRoblox[h] = true end

local function R(level, reason, p) return { level = level, reason = reason, host = p and p.host, path = p and p.path } end

local function classify(url)
    local p = parseUrl(url)
    if not p then return R("SUSPICIOUS", "invalid_url") end
    local sc = p.scheme
    if sc ~= "http" and sc ~= "https" and sc ~= "ws" and sc ~= "wss" then return R("SUSPICIOUS", "unsafe_scheme", p) end
    local host, path, full = p.host, p.path, p.full
    local isDiscord = hostIs(host, "discord.com") or hostIs(host, "discordapp.com")
    if isDiscord and (path:find("^/api/webhooks") or path:find("^/api/v%d+/webhooks")) then
        return R("SUSPICIOUS", "discord_webhook", p)
    end
    if host:find("webhook", 1, true) or host:find("websec", 1, true)
        or path:find("/api/webhooks?/") or path:find("/webhooks/%d+/") then
        return R("SUSPICIOUS", "webhook_pattern", p)
    end
    if host == "api.telegram.org" and (path:find("^/bot") or path:find("^/file/bot")) then
        return R("SUSPICIOUS", "telegram_bot", p)
    end
    if full:find(RS:lower(), 1, true) or full:find(DNS:lower(), 1, true) then return R("SUSPICIOUS", "cookie_in_url", p) end
    if MeowShield.Trusted[host] then return R("SAFE_KNOWN", "user_trusted", p) end
    if isDiscord and path:find("^/api") then return R("SUSPICIOUS", "discord_api", p) end
    local isLocal = host:find("^127%.") or host == "localhost" or host == "[::1]" or host == "[0:0:0:0:0:0:0:1]"
        or host:find("^%[::ffff:127%.") or host == "0.0.0.0" or host == "0" or host == "[::]"
        or host:find("^0*177%.") or host:find("^0x7f") or host == "2130706433"
    if options.AutoJoin and isLocal and p.port and p.port >= 6463 and p.port <= 6472 then
        return R("SUSPICIOUS", "discord_rpc", p)
    end
    for _, b in ipairs(ExfilBases) do
        if hostIs(host, b) then return R("SUSPICIOUS", "exfil_service", p) end
    end
    if options.BlockRawIP and isIpHost(host) and not host:find("^127%.") and host ~= "[::1]" then
        return R("SUSPICIOUS", "raw_ip", p)
    end
    if full:find("token=", 1, true) or full:find("cookie=", 1, true) or full:find("password=", 1, true) then
        return R("SUSPICIOUS", "secret_in_url", p)
    end
    for _, b in ipairs(TrustedBases) do
        if hostIs(host, b) then return R("SAFE_KNOWN", "trusted_domain", p) end
    end
    return R("UNKNOWN", "untrusted_domain", p)
end

-- ---------- детект секретов ----------
local bufToStr = (type(buffer) == "table" and type(buffer.tostring) == "function") and buffer.tostring or nil
local function bufStr(v)
    if bufToStr and typeof(v) == "buffer" then
        local ok, s = pcall(bufToStr, v)
        if ok and type(s) == "string" then return s end
    end
end
local function coerceText(v)
    if type(v) == "string" then return v end
    return bufStr(v)
end
local function snapStr(v)
    if type(v) == "string" then return v end
    if v == nil then return nil end
    return bufStr(v) or tostring(v)
end

local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local B64Map = {}
for i = 1, #B64 do B64Map[B64:byte(i)] = i - 1 end
B64Map[45] = 62 -- '-'
B64Map[95] = 63 -- '_'
local function b64enc(s)
    local out = {}
    for i = 1, #s, 3 do
        local a, b, c = s:byte(i, i + 2)
        local n = a * 65536 + (b or 0) * 256 + (c or 0)
        local i1, i2, i3, i4 = math.floor(n / 262144) % 64, math.floor(n / 4096) % 64, math.floor(n / 64) % 64, n % 64
        out[#out + 1] = B64:sub(i1 + 1, i1 + 1) .. B64:sub(i2 + 1, i2 + 1) .. B64:sub(i3 + 1, i3 + 1) .. B64:sub(i4 + 1, i4 + 1)
    end
    return table.concat(out)
end
local function b64dec(s)
    if type(s) ~= "string" or #s < 4 then return "" end
    local out, c, cnt = {}, {}, 0
    for i = 1, #s do
        local byte = s:byte(i)
        if byte == 61 then break end
        local v = B64Map[byte]
        if v ~= nil then
            cnt = cnt + 1
            c[cnt] = v
            if cnt == 4 then
                out[#out + 1] = string.char(c[1] * 4 + math.floor(c[2] / 16),
                    (c[2] % 16) * 16 + math.floor(c[3] / 4), (c[3] % 4) * 64 + c[4])
                cnt = 0
            end
        end
    end
    if cnt >= 2 then
        out[#out + 1] = string.char(c[1] * 4 + math.floor(c[2] / 16))
        if cnt == 3 then out[#out + 1] = string.char((c[2] % 16) * 16 + math.floor(c[3] / 4)) end
    end
    return table.concat(out)
end
local function hex(s) return (s:gsub(".", function(ch) return ("%02x"):format(ch:byte()) end)) end

local WARN_A = "sharing-this-will-allow-someone-to-log-in"
local WARN_B = "steal-your-robux-and-items"
local LowNeedles = { RS:lower(), DNS:lower(), WARN_A, WARN_B, hex(DNS), hex(RS),
    RS:lower():reverse(), DNS:lower():reverse(), WARN_A:reverse(), WARN_B:reverse() }
local RawNeedles = {}
do
    local function addNeedle(n)
        RawNeedles[#RawNeedles + 1] = n
        local u = n:gsub("%+", "-"):gsub("/", "_")
        if u ~= n then RawNeedles[#RawNeedles + 1] = u end
    end
    -- base64 фразы при сдвиге k байт: края нестабильны, поэтому срезаем их
    local function stable(phrase, k)
        local enc = b64enc(("A"):rep(k) .. phrase)
        return enc:sub(math.ceil(k * 8 / 6) + 1, #enc - 4)
    end
    local single = {}
    for _, phrase in ipairs({ RS, DNS }) do
        for k = 0, 2 do
            local n = stable(phrase, k)
            if #n >= 8 then
                single[#single + 1] = n
                addNeedle(n)
                addNeedle(n:reverse())
            end
        end
    end
    for _, n1 in ipairs(single) do
        for k = 0, 2 do
            local n2 = stable(n1, k)
            if #n2 >= 12 then addNeedle(n2) end
        end
    end
end

local function hasSecret(text)
    local s = coerceText(text)
    if not s or #s < 8 then return nil end
    local function look(str)
        local low = str:lower()
        for _, n in ipairs(LowNeedles) do
            if low:find(n, 1, true) then return n end
        end
        for _, n in ipairs(RawNeedles) do
            if str:find(n, 1, true) then return "b64" end
        end
    end
    local r = look(s)
    if r then return r end
    if s:find("%s") then
        local compact = s:gsub("%s+", "")
        if #compact >= 12 then return look(compact) end
    end
end

local function chr(n) return (n and n >= 1 and n <= 127) and string.char(n) or "" end
local function unescapeText(s)
    s = s:gsub("\\/", "/")
    s = s:gsub("\\u00(%x%x)", function(h) return chr(tonumber(h, 16)) end)
    s = s:gsub("\\[xX](%x%x)", function(h) return chr(tonumber(h, 16)) end)
    s = s:gsub("\\(%d%d?%d?)", function(d)
        local n = tonumber(d)
        return (n and n >= 1 and n <= 127) and string.char(n) or ("\\" .. d)
    end)
    s = s:gsub("&#(%d+);", function(d) return chr(tonumber(d)) end)
    s = s:gsub("&#[xX](%x+);", function(h) return chr(tonumber(h, 16)) end)
    return s
end

local function scanSecret(text)
    local s = coerceText(text)
    if not s then return nil end
    local r = hasSecret(s)
    if r then return r end
    if s:find("%%%x%x") then
        local d1 = urldecode(s)
        r = hasSecret(d1)
        if r then return r end
        if d1:find("%%%x%x") then
            r = hasSecret(urldecode(d1))
            if r then return r end
        end
    end
    if #s > 131072 then return nil end
    if s:find("\\", 1, true) or s:find("&#", 1, true) then
        local un = unescapeText(s)
        if un ~= s then
            r = hasSecret(un)
            if r then return r end
        end
    end
    local scanned = 0
    for tok in s:gmatch("[%w%+%-%/_=]+") do
        if #tok >= 16 and #tok <= 8192 then
            scanned = scanned + 1
            if scanned > 48 then break end
            local d1 = b64dec(tok)
            if #d1 >= 8 then
                r = hasSecret(d1) or hasSecret(d1:reverse())
                if r then return "b64dec:" .. r end
                local d2 = b64dec(d1)
                if #d2 >= 8 then
                    r = hasSecret(d2) or hasSecret(d2:reverse())
                    if r then return "b64dec2:" .. r end
                end
            end
            local dr = b64dec(tok:reverse())
            if #dr >= 8 then
                r = hasSecret(dr)
                if r then return "b64rev:" .. r end
            end
        end
    end
    return nil
end

-- ---------- сканер исходников ----------
local StrongPlain = words([[discord.com/api/webhooks discordapp.com/api/webhooks api.telegram.org/bot websec
webhook.site webhook.lewisakura.moe hooks.hyra.io requestcatcher.com hookbin.com beeceptor.com
canarytokens.com hooks.slack.com hooks.zapier.com]])
local StrongPat = { "discord%.com/api/v%d+/webhooks", "discordapp%.com/api/v%d+/webhooks" }
local WeakSrc = {
    { 5, "ngrok" }, { 5, "trycloudflare" }, { 5, "pipedream" }, { 3, "getrawmetatable" }, { 3, "getclientid" },
    { 3, "hwid" }, { 3, "clipboard" }, { 2, "loadstring%s*%(" }, { 2, "httpget%s*%(" }, { 2, "request%s*%(" },
    { 2, "readfile%s*%(" }, { 2, "queue_on_teleport" }, { 2, "getsenv" }, { 2, "setfenv" }, { 2, "string%.char%s*%(%s*%d+" },
}

-- разворачивает string.char(...), "a".."b" и escape-последовательности (nil, если ничего не изменилось)
local function foldSource(src)
    if #src > 262144 then return nil end
    local out = src
    if out:find("\\", 1, true) then out = unescapeText(out) end
    if out:lower():find("string.char", 1, true) then
        local n = 0
        out = out:gsub("[Ss][Tt][Rr][Ii][Nn][Gg]%.[Cc][Hh][Aa][Rr]%s*%(([%d%s,]+)%)", function(args)
            n = n + 1
            if n > 200 or #args > 4096 then return nil end
            local buf = {}
            for d in args:gmatch("%d+") do
                local v = tonumber(d)
                if v and v <= 255 then buf[#buf + 1] = string.char(v) end
            end
            return #buf > 0 and table.concat(buf) or nil
        end)
    end
    for _ = 1, 8 do
        local joined, count = out:gsub("([\"'])%s*%.%.%s*%1", "")
        if count == 0 then break end
        out = joined
    end
    return out ~= src and out or nil
end

local function scanView(v, tag)
    local hit = scanSecret(v)
    if hit then return tag .. "secret:" .. hit end
    local low = v:lower()
    for _, p in ipairs(StrongPlain) do
        if low:find(p, 1, true) then return tag .. p end
    end
    for _, p in ipairs(StrongPat) do
        if low:find(p) then return tag .. p end
    end
    local rev
    for _, p in ipairs(StrongPlain) do
        if #p >= 12 then
            rev = rev or low:reverse()
            if rev:find(p:reverse(), 1, true) then return tag .. "rev:" .. p end
        end
    end
end

local function ScanSource(src)
    if type(src) ~= "string" then return { verdict = "ERROR", score = 0, hits = {} } end
    local hit = scanView(src, "")
    if not hit then
        local folded = foldSource(src)
        if folded then hit = scanView(folded, "decoded:") end
    end
    if hit then return { verdict = "BLOCK", score = 99, hits = { hit } } end
    local low, score, hits = src:lower(), 0, {}
    for _, w in ipairs(WeakSrc) do
        if low:find(w[2]) then
            score = score + w[1]
            hits[#hits + 1] = w[2]
        end
    end
    return { verdict = score >= 12 and "REVIEW" or "CLEAN", score = score, hits = hits }
end

local function scanUrlsInText(text, blockUntrusted)
    if type(text) ~= "string" or #text < 8 then return nil end
    local low = (text:find("\\/", 1, true) and text:gsub("\\/", "/") or text):lower()
    for _, pat in ipairs({ "https?://[%w%-%._~:/%?#%[%]@!$&*+=%%]+", "wss?://[%w%-%._~:/%?#%[%]@!$&*+=%%]+" }) do
        for u in low:gmatch(pat) do
            u = u:gsub("%.+$", "")
            local c = classify(u)
            if c.level == "SUSPICIOUS" then return c.reason .. ":" .. u end
            if blockUntrusted and c.level == "UNKNOWN" then return "untrusted_url:" .. u end
        end
    end
    return nil
end

-- ---------- снимок запроса (анти-TOCTOU) и проверка ----------
local function headerText(h)
    if type(h) ~= "table" then return nil end
    local t = {}
    for k, v in pairs(h) do t[#t + 1] = tostring(k) .. ":" .. tostring(v) end
    return table.concat(t, "\n")
end
local function headerHas(h, name)
    if type(h) ~= "table" then return false end
    for k in pairs(h) do
        if type(k) == "string" and k:lower() == name then return true end
    end
    return false
end
local function plainCopy(tbl, depth)
    depth = depth or 0
    if depth > 4 then return {} end
    local out = {}
    for k, v in pairs(tbl) do
        local tv, sv = type(v), nil
        if tv == "string" or tv == "number" or tv == "boolean" then sv = v
        elseif tv == "table" then sv = plainCopy(v, depth + 1)
        else sv = bufStr(v) or tostring(v) end
        out[type(k) == "string" and k or tostring(k)] = sv
    end
    return out
end

local ProbeKeys = words("Url url URL Method method Body body Headers headers Cookies cookies")
local function snapshotRequest(t)
    if type(t) ~= "table" then return nil, "invalid_request_table" end
    local snap, seen, extra = {}, {}, {}
    local got = { url = {}, method = {}, body = {}, headers = {}, cookies = {} }
    local function put(k, v)
        seen[k] = true
        local kl = type(k) == "string" and k:lower() or nil
        local bucket = kl and got[kl]
        if bucket then
            local val
            if kl == "headers" or kl == "cookies" then
                val = (type(v) == "table") and plainCopy(v) or snapStr(v)
            else
                val = snapStr(v)
            end
            snap[k] = val
            bucket[#bucket + 1] = val
        elseif type(v) == "table" then
            local cp = plainCopy(v)
            snap[k] = cp
            extra[#extra + 1] = headerText(cp)
        elseif type(v) == "string" then
            snap[k] = v
            extra[#extra + 1] = v
        elseif bufStr(v) then
            local s = bufStr(v)
            snap[k] = s
            extra[#extra + 1] = s
        else
            snap[k] = v
        end
    end
    for k, v in pairs(t) do put(k, v) end
    for _, k in ipairs(ProbeKeys) do -- прокси-таблицы: ключи за __index не видны pairs
        if not seen[k] then
            local v = t[k]
            if v ~= nil then put(k, v) end
        end
    end
    local info = { url = got.url, method = got.method, body = got.body, headers = got.headers, cookies = got.cookies, extra = extra }
    for _, b in pairs(got) do
        if #b > 1 then return snap, "ambiguous_request_keys", info end
    end
    return snap, nil, info
end

local function inspect(url, body, headers, method, cookies, extra)
    local c = classify(url)
    if c.level == "SUSPICIOUS" then return c.reason end
    if scanSecret(url) then return "secret_in_url_encoded" end
    if headers ~= nil and type(headers) ~= "table" then return "invalid_headers" end
    if body ~= nil and coerceText(body) == nil and type(body) ~= "number" and type(body) ~= "boolean" then return "invalid_body" end
    if options.BodyScan then
        local ck = type(cookies) == "table" and headerText(cookies) or coerceText(cookies)
        local hit = scanSecret(body) or scanSecret(headerText(headers)) or scanSecret(ck)
        if not hit and extra then
            for _, e in ipairs(extra) do
                hit = scanSecret(e)
                if hit then break end
            end
        end
        if hit then return "secret_in_request:" .. hit end
    end
    if options.AntiApi.Enabled and c.host and hostIs(c.host, "roblox.com") then
        local m = type(method) == "string" and method:upper() or "GET"
        local auth = (type(cookies) == "table" and next(cookies) ~= nil) or (type(cookies) == "string" and cookies ~= "")
            or headerHas(headers, "cookie") or headerHas(headers, "authorization") or headerHas(headers, "x-csrf-token")
            or headerHas(headers, "roblox-security") or headerHas(headers, "x-bound-auth-token")
            or headerHas(headers, "rblx-security-challenge")
        local sensitive = SensitiveRoblox[c.host]
        local api = sensitive or (c.path and c.path:find("^/v%d+/")) or ApiRoblox[c.host] or c.host == "roblox.com"
        if api and (options.AntiApi.Strict or m ~= "GET" or auth) then
            return sensitive and "roblox_sensitive_api" or "roblox_api"
        end
    end
    if c.level == "UNKNOWN" then
        if options.TrustedOnly then return "untrusted_domain" end
        local b = coerceText(body)
        if options.BlockBase64Blob and b and #b > 200 and b:find("^[%w+/%-_=%s]+$") then return "base64_blob" end
    end
    return nil
end

local function check(url, body, headers, method, cookies, extra)
    local co = coroutine.running()
    if not (canaryThreads[co] or testThreads[co]) then Status.Seen = Status.Seen + 1 end
    local ok, why = pcall(inspect, url, body, headers, method, cookies, extra)
    if ok then return why end
    Status.Errors = Status.Errors + 1
    return "inspect_error:" .. tostring(why)
end

-- возвращает: причина|nil, url, снимок таблицы запроса (его и нужно отправлять дальше)
local function checkRequest(t)
    local ok, snap, err, info = pcall(snapshotRequest, t)
    if not ok then return "snapshot_error:" .. tostring(snap), nil, nil end
    if err then return err, info and info.url[1], snap end
    if #info.url == 0 then return "invalid_url", nil, snap end
    for _, u in ipairs(info.url) do
        local why = check(u, info.body[1], info.headers[1], info.method[1], info.cookies[1], info.extra)
        if why then return why, u, snap end
    end
    return nil, info.url[1], snap
end

local function blockedResponse()
    return { Success = false, StatusCode = 403, StatusMessage = "Blocked by MeowShield", Body = "", Headers = {}, MeowShieldBlocked = true }
end

-- ---------- самотест (чистая логика) ----------
local UrlCases = {
    { "https://discord.com/api/webhooks/1/x", "SUSPICIOUS" },
    { "https://discord.com:443/api/webhooks/1/x", "SUSPICIOUS" },
    { "https://discord.com/api/%77ebhooks/1/x", "SUSPICIOUS" },
    { "https://discord.com/api//./webhooks/1/x", "SUSPICIOUS" },
    { "https://discord.com/api/x/../webhooks/1/x", "SUSPICIOUS" },
    { "https://discord.com/api/v10/webhooks/1/x", "SUSPICIOUS" },
    { "https://roblox.com%2f@api.telegram.org/bot123/sendMessage", "SUSPICIOUS" },
    { "https://roblox.com%2f@ngrok.io/steal", "SUSPICIOUS" },
    { "https://discord%2ecom/api/webhooks/1/x", "SUSPICIOUS" },
    { "https://api.telegram.org/%2562ot123/sendMessage", "SUSPICIOUS" },
    { "https://evil.com:99999/x", "SUSPICIOUS" },
    { "https://evil\128.com/x", "SUSPICIOUS" },
    { "https://evil.com/x?token=a", "SUSPICIOUS" },
    { "https://api.telegram.org/bot123/sendMessage", "SUSPICIOUS" },
    { "https://webhook.site/abc", "SUSPICIOUS" },
    { "https://evil.example/api/webhooks/123456789012345678/abc", "SUSPICIOUS" },
    { "http://127.0.0.1:6463/rpc?v=1", "SUSPICIOUS" },
    { "file:///etc/passwd", "SUSPICIOUS" },
    { "not_a_url", "SUSPICIOUS" },
    { "https://roblox.com.evil.com/x", "UNKNOWN" },
    { "https://api.roblox.com/v1/x", "SAFE_KNOWN" },
    { "https://random.tld/x", "UNKNOWN" },
    { "https://raw.githubusercontent.com/u/DiscordWebhook/main/lib.lua", "UNKNOWN" },
    { "http://1.2.3.4/x", "SUSPICIOUS", "BlockRawIP" },
    { "http://0x7f.0.0.1/x", "SUSPICIOUS", "BlockRawIP" },
    { "http://0177.0.0.1/x", "SUSPICIOUS", "BlockRawIP" },
}
local function RunSelfTest()
    local pass, total, fails = 0, 0, {}
    local function t(name, cond)
        total = total + 1
        if cond then pass = pass + 1 else fails[#fails + 1] = name end
    end
    for i, c in ipairs(UrlCases) do
        if not c[3] or options[c[3]] then t("url#" .. i .. " " .. c[1], classify(c[1]).level == c[2]) end
    end
    t("secret:plain", hasSecret("xx " .. RS) ~= nil)
    t("secret:reversed", hasSecret(RS:reverse()) ~= nil)
    t("secret:hex", hasSecret(hex(DNS)) ~= nil)
    for _, pre in ipairs({ "", "a", "ab" }) do
        local b1 = b64enc(pre .. "hello " .. DNS .. " tail")
        local b2 = b64enc(pre .. "zz " .. RS .. "=abc")
        t("b64a:" .. #pre, hasSecret(b1) ~= nil)
        t("b64b:" .. #pre, hasSecret(b2) ~= nil)
        t("b64x2:" .. #pre, hasSecret(b64enc("x" .. b1 .. "y")) ~= nil)
        t("b64rev:" .. #pre, hasSecret(b1:reverse()) ~= nil)
    end
    t("secret:urlenc", scanSecret("data=" .. urldecode("%52OBLO") .. "SECURITY") ~= nil)
    t("secret:double-urlenc", scanSecret("data=%2552OBLOSECURITY") ~= nil)
    t("secret:b64url-json", scanSecret('{"d":"' .. b64enc("x " .. RS):gsub("%+", "-"):gsub("/", "_") .. '"}') ~= nil)
    t("secret:escape", scanSecret("x=\\u0052OBLOSECURITY") ~= nil)
    t("secret:clean", hasSecret("hello world, nothing to see here") == nil)

    t("src:clean", ScanSource("local x = 1\nprint(x)").verdict == "CLEAN")
    t("src:hub-loader", ScanSource("loadstring(game:HttpGet('https://raw.githubusercontent.com/a/b/main/c.lua'))()").verdict == "CLEAN")
    t("src:webhook", ScanSource("request{Url='https://discord.com/api/webhooks/1/x'}").verdict == "BLOCK")
    t("src:string.char", ScanSource("loadstring(string.char(104,116,116,112,115,58,47,47,100,105,115,99,111,114,100,46,99,111,109,47,97,112,105,47,119,101,98,104,111,111,107,115,47,49,47,120))").verdict == "BLOCK")
    t("src:concat", ScanSource('local u = "https://disc" .. "ord.com/api/web" .. "hooks/1/x"').verdict == "BLOCK")
    t("src:reverse", ScanSource('local u = ("skoohbew/ipa/moc.drocsid//:sptth"):reverse()').verdict == "BLOCK")
    t("src:split-cookie", ScanSource('local n = ".ROBLO" .. "SECURITY"').verdict == "BLOCK")
    t("urls:clean", scanUrlsInText("game:HttpGet('https://myhub.com:8443/a')", false) == nil)
    t("urls:rpc", scanUrlsInText("game:HttpGet('https://127.0.0.1:6463/rpc')", false) ~= nil)
    t("urls:upper-ngrok", scanUrlsInText("game:HttpGet('HTTPS://ngrok.io/steal')", false) ~= nil)

    t("req:webhook-host", check("https://webhook.invalid/x", nil, nil, "POST") ~= nil)
    t("req:secret-body", check("https://example.invalid/x", "a " .. DNS, nil, "POST") ~= nil)
    t("req:github-webhook-lib-ok", check("https://raw.githubusercontent.com/u/DiscordWebhook/main/lib.lua", nil, nil, "GET") == nil)
    if options.AntiApi.Enabled then
        t("api:auth-post", check("https://auth.roblox.com/v2/login", nil, nil, "POST") ~= nil)
        t("api:auth-cookie", check("https://auth.roblox.com/v2/login", nil, nil, "GET", { [".ROBLOSECURITY"] = "x" }) ~= nil)
        t("api:plain-get", check("https://api.roblox.com/v1/x", nil, nil, "GET", {}) == nil)
    end
    if not options.TrustedOnly then t("req:unknown-ok", check("https://example.invalid/x", nil, nil, "GET") == nil) end
    local calls = 0
    local sneaky = setmetatable({}, { __index = function(_, k)
        if k == "Url" then
            calls = calls + 1
            return calls == 1 and "https://roblox.com/" or "https://evil.com/"
        end
    end })
    local _, _, snap = checkRequest(sneaky)
    t("req:toctou-snapshot", snap ~= nil and snap.Url == "https://roblox.com/" and calls == 1 and getmetatable(snap) == nil)
    t("req:not-table", checkRequest("bad") ~= nil)
    t("req:dup-url", checkRequest({ Url = "https://roblox.com/", url = "https://evil.com/" }) ~= nil)
    t("req:dup-method", checkRequest({ Url = "https://api.roblox.com/v1/x", Method = "GET", method = "POST" }) ~= nil)
    t("req:no-url", checkRequest({ Body = "x" }) ~= nil)
    return pass, total, fails
end

return { words = words, parseUrl = parseUrl, classify = classify, check = check, checkRequest = checkRequest,
    blockedResponse = blockedResponse, snapStr = snapStr, plainCopy = plainCopy, coerceText = coerceText,
    scanSecret = scanSecret, scanUrlsInText = scanUrlsInText, ScanSource = ScanSource, RunSelfTest = RunSelfTest, RS = RS, DNS = DNS }
end)()
-- >>PURE_END

local words, parseUrl, classify, check, checkRequest, blockedResponse = P.words, P.parseUrl, P.classify, P.check, P.checkRequest, P.blockedResponse
local snapStr, plainCopy, coerceText, scanSecret, scanUrlsInText, ScanSource = P.snapStr, P.plainCopy, P.coerceText, P.scanSecret, P.scanUrlsInText, P.ScanSource

local function normHost(h)
    if type(h) ~= "string" then return "" end
    local s = h:lower():gsub("^%s+", ""):gsub("%s+$", "")
    if s:find("://", 1, true) then
        local p = parseUrl(s)
        if p and p.host then return p.host end
    end
    return (s:gsub("/.*$", ""):gsub(":%d*$", ""):gsub("%.+$", ""):gsub("^www%.", ""))
end
function MeowShield.Trust(h) local n = normHost(h) if n ~= "" then MeowShield.Trusted[n] = true end end
function MeowShield.Untrust(h) local n = normHost(h) if n ~= "" then MeowShield.Trusted[n] = nil end end

-- ============================================================ SERVICES / HELPERS ============================================================
local cGame = Raw.cloneref(game)
local Players = cGame:GetService("Players")
local LocalPlayer = Players.LocalPlayer
if not LocalPlayer then
    local deadline = os.clock() + 10
    while not Players.LocalPlayer and os.clock() < deadline do task.wait(0.05) end
    LocalPlayer = Players.LocalPlayer
end
local StarterGui = cGame:GetService("StarterGui")
local HttpService = cGame:GetService("HttpService")
local ReplicatedStorage = cGame:GetService("ReplicatedStorage")
local TextChatService = cGame:GetService("TextChatService")
local PlaceId, GameId = game.PlaceId, game.GameId

local function sameInst(a, b)
    if not a or not b then return false end
    if a == b then return true end
    if Raw.compareinstances then
        local ok, res = pcall(Raw.compareinstances, a, b)
        return ok and res == true
    end
    return false
end
local function isLocalPlayer(obj)
    if typeof(obj) ~= "Instance" then return false end
    local lp = LocalPlayer or Players.LocalPlayer
    if not lp then return false end
    if sameInst(obj, lp) then return true end
    local ok, uid, nm, cls = pcall(function() return obj.ClassName == "Player", obj.UserId, obj.Name end)
    return ok and cls == true and uid == lp.UserId and nm == lp.Name
end
local function getMember(obj, name)
    local ok, v = pcall(function() return obj[name] end)
    if ok then return v end
end
local function lowerFirst(s) return s:sub(1, 1):lower() .. s:sub(2) end
local function upperFirst(s) return s:sub(1, 1):upper() .. s:sub(2) end

local function execGet(name, ty)
    for _, e in ipairs({ genv, _G, env0 }) do
        if type(e) == "table" then
            local v = e[name]
            if type(v) == ty then return v end
        end
    end
end
local function execWrite(name, val)
    genv[name] = val
    if _G[name] ~= nil then _G[name] = val end
    if env0 and env0[name] ~= nil then env0[name] = val end
end

-- ============================================================ LOG / NOTIFY ============================================================
local lastNotify, lastKey, lastAt = 0, nil, 0
local function Notify(title, text, dur)
    if options.SilentMode then return end
    task.defer(function()
        pcall(function()
            StarterGui:SetCore("SendNotification", { Title = trunc(title, 60), Text = trunc(text, 200), Duration = dur or 6 })
        end)
    end)
end
local function block(kind, detail)
    local co = coroutine.running()
    if canaryThreads[co] or testThreads[co] then return end
    Status.Blocked = Status.Blocked + 1
    detail = trunc(detail, 200)
    local key = tostring(kind) .. "|" .. detail
    local now = os.clock()
    if key == lastKey and now - lastAt < 2 then lastAt = now return end -- не засоряем лог повторами
    lastKey, lastAt = key, now
    Log[#Log + 1] = { t = os.time(), kind = kind, detail = detail }
    if #Log > 100 then table.remove(Log, 1) end
    options.Output(("[G:BLOCK] ПОПЫТКА КРАЖИ ЗАБЛОКИРОВАНА | %s | %s"):format(tostring(kind), detail))
    if now - lastNotify > 5 then
        lastNotify = now
        Notify("MeowShield: ПРЕДУПРЕЖДЕНИЕ", "Заблокирована попытка кражи (" .. tostring(kind) .. "): " .. detail, 6)
    end
end

-- ============================================================ HOOK INFRA ============================================================
local Protected = setmetatable({}, { __mode = "k" }) -- хукнутые цели и наши обёртки
local Shield = setmetatable({}, { __mode = "k" })    -- наши внутренние замыкания (скрываем от getgc)
local OrigRefs = setmetatable({}, { __mode = "k" })  -- оригиналы (ссылки на незахуканный код)
local Hooked, Fallbacks, Bypass = {}, {}, false

local function isProtected(fn) return fn ~= nil and Protected[fn] == true end
local function isShieldFn(fn) return type(fn) == "function" and (Protected[fn] == true or Shield[fn] == true) end
local function internal(fn, ...)
    local prev = Bypass
    Bypass = true
    local ok, a, b = pcall(fn, ...)
    Bypass = prev
    return ok, a, b
end
local function safeWrite(tbl, key, val)
    return internal(function()
        local ro = Raw.isreadonly and Raw.isreadonly(tbl)
        if Raw.setreadonly then Raw.setreadonly(tbl, false) elseif Raw.makeWritable then Raw.makeWritable(tbl) end
        tbl[key] = val
        if ro and Raw.setreadonly then Raw.setreadonly(tbl, true) end
    end)
end
local function slotGet(tbl, key)
    if tbl then return tbl[key] end
    return execGet(key, "function")
end
local function slotSet(tbl, key, val)
    if tbl then return (safeWrite(tbl, key, val)) end
    execWrite(key, val)
    return true
end

-- Единственная точка установки хуков: hookfunction, а при неудаче — подмена слота (tbl/key; tbl=nil → глобал).
-- build(getOld) возвращает функцию-замену; getOld() отдаёт оригинал и обновляется при восстановлении.
local function hookFn(fn, name, build, tbl, key, noTrack)
    if type(fn) ~= "function" then return false end
    if isProtected(fn) then
        Status.Hooks[name] = "ALIAS"
        return true
    end
    local ref
    local function getOld() return ref end
    local repl = build(getOld)
    local wrapped = Raw.newcclosure(repl)
    Shield[getOld], Shield[repl], Shield[wrapped] = true, true, true
    if Raw.hookfunction then
        local ok, r = internal(Raw.hookfunction, fn, wrapped)
        if not (ok and type(r) == "function") then
            wrapped = repl
            ok, r = internal(Raw.hookfunction, fn, repl)
        end
        if ok and type(r) == "function" then
            ref = r
            Protected[fn], Protected[wrapped], OrigRefs[r] = true, true, true
            local function setOld(v)
                if type(v) == "function" and v ~= getOld and not Shield[v] then
                    ref = v
                    OrigRefs[v] = true
                end
            end
            Shield[setOld] = true
            Hooked[name] = { target = fn, repl = wrapped, setOld = setOld, tbl = tbl, key = key }
            Status.Hooks[name] = "OK"
            return true
        end
    end
    if key then
        ref = fn
        OrigRefs[fn], Protected[wrapped] = true, true
        if slotSet(tbl, key, wrapped) then
            if not noTrack then Fallbacks[name] = { tbl = tbl, key = key, wrap = wrapped } end
            Status.Hooks[name] = "FALLBACK"
            return true
        end
    end
    Status.Hooks[name] = "FAIL"
    return false
end

-- ============================================================ HTTP GUARDS ============================================================
local HttpKind = { HttpGet = "get", HttpGetAsync = "get", GetAsync = "get", HttpPost = "post", HttpPostAsync = "post", PostAsync = "post", RequestAsync = "req" }
local FallbackClass = { HttpGet = "DataModel", HttpGetAsync = "DataModel", HttpPost = "DataModel", HttpPostAsync = "DataModel",
    GetAsync = "HttpService", PostAsync = "HttpService", RequestAsync = "HttpService" }
local ScanOut = { HttpGet = true, HttpGetAsync = true }
local ncActive = setmetatable({}, { __mode = "k" })

local function scanOut(label, r)
    if options.ScanHttpGet and type(r) == "string" and #r > 10 then
        local sc = ScanSource(r)
        if sc.verdict == "BLOCK" then
            block(label .. " content", table.concat(sc.hits, ","))
            return ""
        end
    end
    return r
end
local function cloneHeaderArgs(args, from)
    local found
    for i = from, args.n do
        if type(args[i]) == "table" then
            args[i] = plainCopy(args[i])
            found = found or args[i]
        end
    end
    return found
end
local function pickHeaders(...)
    for i = 1, select("#", ...) do
        local v = select(i, ...)
        if type(v) == "table" then return plainCopy(v) end
    end
end
-- возвращает: причина|nil, url, аргументы-снимок
local function httpGuard(name, ...)
    local args = pack(...)
    local kind = HttpKind[name]
    local o = (typeof(args[1]) == "Instance") and 1 or 0
    if kind == "req" then
        local i = (type(args[o + 1]) == "table") and o + 1 or o + 2
        local why, url, snap = checkRequest(args[i])
        if why then return why, url end
        args[i] = snap
        if args.n < i then args.n = i end
        return nil, url, args
    end
    local url, body = args[o + 1], nil
    if kind == "post" then
        body = snapStr(args[o + 2])
        if args.n >= o + 2 then args[o + 2] = body end
    end
    local headers = cloneHeaderArgs(args, o + (kind == "post" and 3 or 2))
    local why = check(url, body, headers, kind == "post" and "POST" or "GET")
    if why then return why, url end
    return nil, url, args
end
local function runGuarded(name, oldf, ...)
    if ncActive[coroutine.running()] then return oldf(...) end
    local why, url, args = httpGuard(name, ...)
    if why then
        block(name, tostring(why) .. " @ " .. tostring(url))
        if name == "RequestAsync" then return blockedResponse() end
        return ""
    end
    local r = oldf(unpackFn(args, 1, args.n))
    if ScanOut[name] then return scanOut(name .. " content", r) end
    return r
end
local function hookHttp(obj, name, label)
    local build = function(getOld) return function(...) return runGuarded(name, getOld(), ...) end end
    local f = getMember(obj, name)
    hookFn(f, label, build)
    local fl = getMember(obj, lowerFirst(name))
    if type(fl) == "function" and fl ~= f then hookFn(fl, "mal:" .. label .. "_lower", build) end
end
hookHttp(game, "HttpGet", "game.HttpGet")
hookHttp(game, "HttpGetAsync", "game.HttpGetAsync")
hookHttp(game, "HttpPost", "game.HttpPost")
hookHttp(game, "HttpPostAsync", "game.HttpPostAsync")
hookHttp(HttpService, "GetAsync", "HttpService.GetAsync")
hookHttp(HttpService, "PostAsync", "HttpService.PostAsync")
hookHttp(HttpService, "RequestAsync", "HttpService.RequestAsync")

-- request-подобные функции экзекутора
local ReqActive = {}
do
    local cands = { { "request", nil, "request" }, { "http_request", nil, "http_request" } }
    for _, ns in ipairs(words("syn http fluxus krnl syn_backup")) do
        local t = execGet(ns, "table")
        if t then
            for _, k in ipairs({ "request", "http_request" }) do cands[#cands + 1] = { ns .. "." .. k, t, k } end
        end
    end
    local function buildRequest(getOld)
        return function(opts, ...)
            local why, url, snap = checkRequest(opts)
            if why then
                block("request", tostring(why) .. " @ " .. tostring(url))
                return blockedResponse()
            end
            return getOld()(snap, ...)
        end
    end
    for _, c in ipairs(cands) do
        local fn = slotGet(c[2], c[3])
        if type(fn) == "function" and hookFn(fn, c[1], buildRequest, c[2], c[3]) then
            ReqActive[#ReqActive + 1] = { name = c[1], tbl = c[2], key = c[3] }
        end
    end
end

-- простые httpget/httppost экзекутора
do
    local function buildGet(label)
        return function(getOld)
            return function(url, ...)
                local why = check(url, nil, pickHeaders(...), "GET")
                if why then block(label, tostring(why) .. " @ " .. tostring(url)) return "" end
                return scanOut(label .. " content", getOld()(url, ...))
            end
        end
    end
    local function buildPost(label)
        return function(getOld)
            return function(url, body, ...)
                local b = snapStr(body)
                local why = check(url, b, pickHeaders(...), "POST")
                if why then block(label, tostring(why) .. " @ " .. tostring(url)) return "" end
                return getOld()(url, b, ...)
            end
        end
    end
    for _, nm in ipairs(words("httpget http_get HttpGet")) do
        local fn = execGet(nm, "function")
        if fn then hookFn(fn, "exec." .. nm, buildGet(nm), nil, nm) end
    end
    for _, nm in ipairs(words("httppost http_post HttpPost")) do
        local fn = execGet(nm, "function")
        if fn then hookFn(fn, "exec." .. nm, buildPost(nm), nil, nm) end
    end
    local httpT = execGet("http", "table")
    if httpT then
        hookFn(httpT.get, "http.get", buildGet("http.get"), httpT, "get")
        hookFn(httpT.post, "http.post", buildPost("http.post"), httpT, "post")
    end
end

-- ============================================================ LOADERS ============================================================
if options.ScanLoadstring then
    for _, lsName in ipairs({ "loadstring", "load" }) do
        local fn = execGet(lsName, "function")
        if fn then
            hookFn(fn, lsName, function(getOld)
                return function(src, ...)
                    if type(src) == "string" and #src > 0 then
                        Status.Scans = Status.Scans + 1
                        local sc = ScanSource(src)
                        if sc.verdict == "BLOCK" then
                            block(lsName, table.concat(sc.hits, ","))
                            return nil, "MeowShield: blocked"
                        elseif sc.verdict == "REVIEW" then
                            options.Output(("[G:REVIEW] %s score=%d"):format(lsName, sc.score))
                        end
                    elseif type(src) == "table" then
                        block(lsName, "non_string_source")
                        return nil, "MeowShield: blocked"
                    end
                    return getOld()(src, ...)
                end
            end, nil, lsName)
        end
    end
end

if options.ScanTeleportQueue then
    local function buildQueue(getOld)
        return function(code, ...)
            if options.BlockAllTeleportQueue then block("queue_on_teleport", "BlockAllTeleportQueue enabled") return end
            local s = snapStr(code)
            if type(s) == "string" then
                local sc = ScanSource(s)
                if sc.verdict == "BLOCK" or sc.verdict == "REVIEW" then block("queue_on_teleport", table.concat(sc.hits, ",")) return end
                local badUrl = scanUrlsInText(s, options.TrustedOnly)
                if badUrl then block("queue_on_teleport", badUrl) return end
                return getOld()(s, ...)
            end
            return getOld()(code, ...)
        end
    end
    for _, nm in ipairs(words("queue_on_teleport queueonteleport queue_on_tp")) do
        local fn = execGet(nm, "function")
        if fn then hookFn(fn, nm, buildQueue, nil, nm) end
    end
    for _, ns in ipairs({ "syn", "fluxus" }) do
        local t = execGet(ns, "table")
        if t then
            for _, k in ipairs({ "queue_on_teleport", "queueonteleport" }) do hookFn(t[k], ns .. "." .. k, buildQueue, t, k) end
        end
    end
end

-- ============================================================ CLIPBOARD ============================================================
if options.ClipboardProtect then
    local function buildSet(getOld)
        return function(text, ...)
            local s = coerceText(text)
            if s == nil and text ~= nil then s = tostring(text) end
            s = s or ""
            local hit = scanSecret(s)
            local badUrl = not hit and scanUrlsInText(s, false) or nil
            if hit or badUrl then block("clipboard", hit or badUrl) return end
            return getOld()(s, ...)
        end
    end
    local function buildGet(getOld)
        return function(...)
            local res = getOld()(...)
            local hit = scanSecret(res)
            if hit then block("clipboard_read", "secret_in_clipboard:" .. tostring(hit)) return "" end
            return res
        end
    end
    for _, nm in ipairs(words("setclipboard toclipboard set_clipboard setrbxclipboard writeclipboard copyclipboard")) do
        local fn = execGet(nm, "function")
        if fn then hookFn(fn, nm, buildSet, nil, nm) end
    end
    for _, nm in ipairs(words("getclipboard get_clipboard")) do
        local fn = execGet(nm, "function")
        if fn then hookFn(fn, nm, buildGet, nil, nm) end
    end
    local synT, clipT = execGet("syn", "table"), execGet("clipboard", "table")
    if synT then hookFn(synT.write_clipboard, "syn.write_clipboard", buildSet, synT, "write_clipboard") end
    if clipT then
        hookFn(clipT.set, "clipboard.set", buildSet, clipT, "set")
        hookFn(clipT.get, "clipboard.get", buildGet, clipT, "get")
    end
end

-- ============================================================ FILES ============================================================
local origReadfile = cloneFn(execGet("readfile", "function"))
if origReadfile then OrigRefs[origReadfile] = true end
if options.FileAccess then
    local SensitivePath = words([[robloxcookies login%sdata local%sstate leveldb web%sdata cookies.sqlite key4.db logins.json
encrypted_key autoexec autoexecute wallet.dat metamask electrum google/chrome microsoft/edge mozilla/firefox brave-browser]])
    for i, p in ipairs(SensitivePath) do SensitivePath[i] = p:gsub("%%s", " ") end
    local DangerousExt = words("%.exe$ %.dll$ %.bat$ %.cmd$ %.ps1$ %.vbs$ %.vbe$ %.scr$ %.pif$ %.msi$ %.hta$ %.lnk$ %.reg$ %.sys$ %.com$")
    local function normPath(p) return (p:lower():gsub("\\", "/"):gsub("^%s+", ""):gsub("%s+$", "")) end
    local function pathBad(p)
        if type(p) ~= "string" or p:find("[\1-\31\127]") or p:find("\0", 1, true) then return true end
        local s = normPath(p)
        if s == "" or s == ".." or s:find("%.%./") or s:find("/%.%.$") then return true end
        if s:find("^/") or s:find("^%a:") or s:find("^~") or s:find("^file:") or s:find(":", 1, true) then return true end
        for _, n in ipairs(SensitivePath) do
            if s:find(n, 1, true) then return true end
        end
        return false
    end
    local function badExt(p)
        if type(p) ~= "string" then return true end
        local clean = normPath(p):gsub("[%.%s]+$", "")
        for _, pat in ipairs(DangerousExt) do
            if clean:find(pat) then return true end
        end
        return false
    end
    local FailRet = {
        readfile = "", read_file = "", readfileasync = "", isfile = false, is_file = false, isfolder = false, is_folder = false,
    }
    local EmptyList = words("listfiles list_files listfilesasync")
    local Writers = {}
    for _, n in ipairs(words("writefile write_file writefileasync appendfile append_file appendfileasync")) do Writers[n] = true end
    local Loaders = { loadfile = true, dofile = true, loadfileasync = true }
    local TwoPath = { copyfile = true, movefile = true, renamefile = true }
    local function failValue(fname)
        for _, n in ipairs(EmptyList) do
            if n == fname then return {} end
        end
        if fname == "loadfile" or fname == "loadfileasync" then return nil, "MeowShield: blocked" end
        return FailRet[fname]
    end
    for _, fname in ipairs(words([[readfile read_file readfileasync writefile write_file writefileasync appendfile append_file
appendfileasync delfile del_file listfiles list_files listfilesasync loadfile loadfileasync dofile isfile is_file isfolder is_folder
makefolder make_folder delfolder del_folder getcustomasset getsynasset copyfile movefile renamefile]])) do
        local fn = execGet(fname, "function")
        if fn then
            hookFn(fn, fname, function(getOld)
                return function(path, a2, ...)
                    if pathBad(path) then
                        block("file", fname .. " " .. tostring(path))
                        return failValue(fname)
                    end
                    if TwoPath[fname] then
                        if pathBad(a2) or badExt(a2) then block("file", fname .. " " .. tostring(a2)) return end
                    elseif Writers[fname] then
                        if badExt(path) then block("file_ext", fname .. " " .. tostring(path)) return end
                        local data = snapStr(a2)
                        if data and scanSecret(data) then block("file_secret", fname .. " " .. tostring(path)) return end
                        return getOld()(path, data, ...)
                    elseif Loaders[fname] and options.ScanLoadstring and origReadfile then
                        local ok, src = pcall(origReadfile, path)
                        if ok and type(src) == "string" and #src > 0 then
                            local sc = ScanSource(src)
                            if sc.verdict == "BLOCK" then
                                block("file_" .. fname, table.concat(sc.hits, ","))
                                return failValue(fname)
                            end
                        end
                    end
                    return getOld()(path, a2, ...)
                end
            end, nil, fname)
        end
    end
end

-- ============================================================ WEBSOCKET ============================================================
if options.WebSocketProtect then
    local function sendGuard(self, msg)
        local payload = (coerceText(self) ~= nil) and self or msg
        local hit = scanSecret(payload)
        if hit then block("WebSocket", "secret_in_message:" .. tostring(hit)) return true end
        return false
    end
    local function guardSend(ws, prop)
        local fn = getMember(ws, prop)
        if type(fn) ~= "function" or isProtected(fn) then return end
        hookFn(fn, "WebSocket." .. prop, function(getOld)
            return function(self, msg, ...)
                if sendGuard(self, msg) then return end
                return getOld()(self, msg, ...)
            end
        end, type(ws) == "table" and ws or nil, type(ws) == "table" and prop or nil, true)
    end
    local function guardUserdata(ws)
        if typeof(ws) ~= "userdata" or not Raw.getrawmetatable or not Raw.getnc then return end
        local ok, mt = internal(Raw.getrawmetatable, ws)
        if not ok or type(mt) ~= "table" or type(mt.__namecall) ~= "function" or isProtected(mt.__namecall) then return end
        hookFn(mt.__namecall, "mal:WebSocket.userdata.__namecall", function(getOld)
            return function(self, msg, ...)
                local m = Raw.getnc()
                if m and m:lower() == "send" and sendGuard(msg, nil) then return end
                if m then Raw.setnc(m) end
                return getOld()(self, msg, ...)
            end
        end)
    end
    local function buildConnect(getOld)
        return function(url, ...)
            local why = check(url, nil, nil, "GET")
            if why then
                block("WebSocket", tostring(why) .. " @ " .. tostring(url))
                error("MeowShield: websocket blocked", 0)
            end
            local ws = getOld()(url, ...)
            if type(ws) == "table" or typeof(ws) == "userdata" then
                guardSend(ws, "Send")
                guardSend(ws, "send")
                guardUserdata(ws)
            end
            return ws
        end
    end
    local WS = execGet("WebSocket", "table") or execGet("websocket", "table")
    if WS then
        hookFn(WS.connect, "WebSocket.connect", buildConnect, WS, "connect")
        if type(WS.Connect) == "function" and WS.Connect ~= WS.connect then hookFn(WS.Connect, "mal:WebSocket.Connect", buildConnect, WS, "Connect") end
    end
    local synT = execGet("syn", "table")
    local synWS = synT and synT.websocket
    if type(synWS) == "table" then
        hookFn(synWS.connect, "mal:syn.websocket.connect", buildConnect, synWS, "connect")
    end
end

-- ============================================================ MALICIOUS NAMECALLS ============================================================
local MalNC = {}
do
    local spec = [[
BrowserService=OpenBrowserWindow,ExecuteJavaScript,SendCommand,OpenNativeOverlay,CloseBrowserWindow,OpenWeChatAuthWindow,CopyAuthCookieFromBrowserToEngine,ReturnToJavaScript,EmitHybridEvent
MarketplaceService=PerformPurchase,PerformPurchaseV2,GetRobuxBalance,PromptGamePassPurchase,PromptPurchase,PromptBundlePurchase,PromptProductPurchase,PromptSubscriptionPurchase,PromptThirdPartyPurchase,PromptRobloxPurchase,PromptNativePurchaseWithLocalPlayer,PromptNativePurchase,PromptCollectiblesPurchase,PrepareCollectiblesPurchase,PromptBulkPurchase,ReportAssetSale
MessageBusService=Publish,GetMessageId,Call,MakeRequest,Subscribe
HttpService=RequestInternal,GetSecret
GuiService=OpenBrowserWindow,OpenNativeOverlay,SetPurchasePromptIsShown
DataModel=OpenVideosFolder,OpenScreenshotsFolder
RbxAnalyticsService=GetClientId
Players=ReportAbuse,ReportAbuseV3
HttpRbxApiService=GetAsync,GetAsyncFullUrl,GetDocumentationUrl,PostAsync,PostAsyncFullUrl,RequestAsync,RequestLimitedAsync
OpenCloudService=HttpRequestAsync,InvokeAsync
ScriptContext=AddCoreScriptLocal,SaveScriptProfilingData
ScriptProfilerService=SaveScriptProfilingData
VideoCaptureService=GetCameraDevices
CaptureService=DeleteCapture,PromptSaveCapturesToGallery,PromptShareCapture,RetrieveCaptures,SaveCaptureToExternalStorage,SaveScreenshotCapture,CaptureScreenshot
SafetyService=TakeScreenshot
LoginService=PromptLogin,Logout
PermissionsService=SetPermissions
LinkingService=OpenUrl,OpenURL,SwitchToSettingsApp
AvatarEditorService=PromptAllowInventoryReadAccess,PromptSetFavorite
CommerceService=PromptRealWorldCommerceBrowser,PromptCommerceProductPurchase
AccountService=GetCredentialsHeaders,GetDeviceIntegrityToken,GetDeviceIntegrityTokenYield
ExperienceAuthService=PerformAuth
WebViewService=OpenWindow,CloseWindow,ExecuteJavaScript,SendMessage]]
    for line in spec:gmatch("[^\n]+") do
        local class, list = line:match("^(%w+)=(.+)$")
        if class then
            local set = {}
            for m in list:gmatch("[^,%s]+") do set[m] = true end
            MalNC[class] = set
        end
    end
end
local CapRestricted = {}
for _, c in ipairs(words([[BrowserService MessageBusService HttpService HttpRbxApiService OpenCloudService ScriptContext
ScriptProfilerService SafetyService LoginService PermissionsService LinkingService AccountService ExperienceAuthService WebViewService]])) do
    CapRestricted[c] = true
end
local function malBlocked(class) return options.MaliciousNamecalls.Enabled and (cc() or (not hasCC and CapRestricted[class])) end

if options.MaliciousNamecalls.Enabled then
    for class, methods in pairs(MalNC) do
        local okS, svc = pcall(function() return class == "DataModel" and game or cGame:GetService(class) end)
        if okS and svc then
            for m in pairs(methods) do
                local build = function(getOld)
                    return function(...)
                        if malBlocked(class) then block("malicious", class .. "." .. m) return nil end
                        return getOld()(...)
                    end
                end
                local f = getMember(svc, m)
                hookFn(f, "mal:" .. class .. "." .. m, build)
                local fl = getMember(svc, lowerFirst(m))
                if type(fl) == "function" and fl ~= f then hookFn(fl, "mal:" .. class .. "." .. lowerFirst(m), build) end
            end
        end
    end
end

-- ============================================================ GAME RULES / REMOTES / CHAT ============================================================
local PlaceRules = {
    [9551640993] = { opt = "MiningSim", path = { "Events", "ConfirmTrade" }, method = "FireServer", names = { "ConfirmTrade", "AcceptTrade", "AddToTrade", "SendTrade" } },
    [1537690962] = { opt = "BeeSwarm", path = { "Events", "ConstructHiveCellFromEgg" }, method = "InvokeServer" },
    [8737899170] = { opt = "PetSim99", path = { "Network", "Mailbox: Send" }, method = "InvokeServer", names = { "Trading:", "Booths: Create", "Booths: Edit", "Bank" } },
    [126884695634066] = { opt = "GrowGarden", names = { "Trade", "Gift" } },
    [15532962292] = { opt = "SolsRNG", names = { "Trade" } },
    [142823291] = { opt = "MM2TradeProtection", names = { "Trade" } },
}
local UniverseRules = {
    [3317771874] = { opt = "PetSim99", path = { "Network", "Mailbox: Send" }, method = "InvokeServer", names = { "Trading:", "Booths: Create", "Booths: Edit", "Bank" } },
    [5361032378] = { opt = "SolsRNG", names = { "Trade" } },
}
local ThisRule
do
    local proto = PlaceRules[PlaceId] or UniverseRules[GameId]
    if proto then ThisRule = { opt = proto.opt, names = proto.names, method = proto.method, path = proto.path } end
end
local CHAT_REMOTE = "ReplicatedStorage.DefaultChatSystemChatEvents.SayMessageRequest"
local LegacyChat = false
pcall(function() LegacyChat = TextChatService.ChatVersion == Enum.ChatVersion.LegacyChatService end)
local SayMessageRequest, ChatBar
local Tracked = {}

local function track(inst, method, reason)
    if typeof(inst) ~= "Instance" or #Tracked >= 250 then return end
    for _, e in ipairs(Tracked) do
        if sameInst(e.inst, inst) then return end
    end
    Tracked[#Tracked + 1] = { inst = inst, method = method, reason = reason }
end
-- причина, byPath — если remote принадлежит защищаемой игре
local function ruleReason(inst)
    local r = ThisRule
    if not r then return nil end
    local okF, full = pcall(function() return inst:GetFullName() end)
    if not okF then full = nil end
    if r.path and full == "ReplicatedStorage." .. table.concat(r.path, ".") then return r.opt, true end
    if r.names then
        local okN, nm = pcall(function() return inst.Name end)
        local low1 = (okN and type(nm) == "string") and nm:lower() or ""
        local low2 = type(full) == "string" and full:lower() or ""
        for _, n in ipairs(r.names) do
            local nl = n:lower()
            if (low1 ~= "" and low1:find(nl, 1, true)) or (low2 ~= "" and low2:find(nl, 1, true)) then
                return r.opt .. ":" .. (okN and nm or "remote"), false
            end
        end
    end
    return nil
end
local function remoteBlocked(self, U)
    if options.ChatBan.Enabled and U == "FireServer" then
        if SayMessageRequest and sameInst(self, SayMessageRequest) then return "SayMessageRequest" end
        local ok, full = pcall(function() return self:GetFullName() end)
        if ok and full == CHAT_REMOTE then
            SayMessageRequest = self
            return "SayMessageRequest"
        end
    end
    local r = ThisRule
    if not (r and options[r.opt]) or (U ~= "FireServer" and U ~= "InvokeServer") then return nil end
    for _, e in ipairs(Tracked) do
        if sameInst(self, e.inst) and (not e.method or e.method == U) then return e.reason end
    end
    local reason, byPath = ruleReason(self)
    if reason then
        if byPath and r.method and r.method ~= U then return nil end
        track(self, byPath and r.method or nil, reason)
        return reason
    end
    return nil
end
local function isChatBarTarget(obj)
    if ChatBar and sameInst(obj, ChatBar) then return true end
    local ok, res = pcall(function()
        if not obj:IsA("TextBox") then return false end
        local full = obj:GetFullName()
        if obj.Name == "ChatBar" and full:find("ChatBarParentFrame", 1, true) then return true end
        return options.ChatBan.NewChat and full:find("ExperienceChat", 1, true) ~= nil
    end)
    return ok and res == true
end
local function chatBlocked(U, self, cls)
    if not options.ChatBan.Enabled then return nil end
    if U == "SendAsync" and cls == "TextChannel" and options.ChatBan.NewChat then return "TextChannel:SendAsync" end
    if U == "CaptureFocus" and options.ChatBan.Slash and isChatBarTarget(self) then return "CaptureFocus" end
    return nil
end

local function hookRemoteClass(className, method)
    local ok, inst = pcall(Instance.new, className)
    if not ok then return end
    local f = getMember(inst, method)
    local fl = getMember(inst, lowerFirst(method))
    pcall(function() inst:Destroy() end)
    local build = function(getOld)
        return function(self, ...)
            if cc() then
                local why = remoteBlocked(self, method)
                if why then block("remote", why) return end
            end
            return getOld()(self, ...)
        end
    end
    hookFn(f, className .. "." .. method, build)
    if type(fl) == "function" and fl ~= f then hookFn(fl, "mal:" .. className .. "." .. lowerFirst(method), build) end
end
if ThisRule or options.ChatBan.Enabled then
    hookRemoteClass("RemoteEvent", "FireServer")
    hookRemoteClass("UnreliableRemoteEvent", "FireServer")
    hookRemoteClass("RemoteFunction", "InvokeServer")
end
if options.ChatBan.Enabled then
    local function hookChat(className, method, cls)
        local ok, inst = pcall(Instance.new, className)
        if not ok then return end
        local f, fl = getMember(inst, method), getMember(inst, lowerFirst(method))
        pcall(function() inst:Destroy() end)
        local build = function(getOld)
            return function(self, ...)
                if cc() and typeof(self) == "Instance" then
                    local why = chatBlocked(method, self, cls)
                    if why then block("chat", why) return end
                end
                return getOld()(self, ...)
            end
        end
        hookFn(f, className .. "." .. method, build)
        if type(fl) == "function" and fl ~= f then hookFn(fl, "mal:" .. className .. "." .. lowerFirst(method), build) end
    end
    hookChat("TextChannel", "SendAsync", "TextChannel")
    hookChat("TextBox", "CaptureFocus", "TextBox")
end

if options.AntiKick then
    local function installAntiKick(lp)
        local k = getMember(lp, "Kick")
        local build = function(getOld)
            return function(self, ...)
                if options.AntiKick and isLocalPlayer(self) then block("AntiKick", "kick attempt") return end
                return getOld()(self, ...)
            end
        end
        hookFn(k, "AntiKick", build)
        local kl = getMember(lp, "kick")
        if type(kl) == "function" and kl ~= k then hookFn(kl, "mal:Player.kick", build) end
    end
    if LocalPlayer then
        installAntiKick(LocalPlayer)
    else
        pcall(function()
            local conn
            conn = Players:GetPropertyChangedSignal("LocalPlayer"):Connect(function()
                if Players.LocalPlayer then
                    LocalPlayer = Players.LocalPlayer
                    installAntiKick(LocalPlayer)
                    if conn then conn:Disconnect() end
                end
            end)
        end)
    end
end

-- ============================================================ __NAMECALL / __INDEX ============================================================
local Watch = {}
for _, set in pairs(MalNC) do
    for m in pairs(set) do Watch[m] = true end
end
for n in pairs(FallbackClass) do Watch[n] = true end
if options.AntiKick then Watch.Kick = true end
if ThisRule or options.ChatBan.Enabled then Watch.FireServer, Watch.InvokeServer = true, true end
if options.ChatBan.Enabled then Watch.SendAsync, Watch.CaptureFocus = true, true end
local WatchIndex = {}
for k in pairs(Watch) do
    WatchIndex[k] = true
    WatchIndex[lowerFirst(k)] = true
end

local oldNC, oldIndex
local Norm = {}
local function ncHook(self, ...)
    local method = Raw.getnc()
    if not method then return oldNC(self, ...) end
    local U = Norm[method]
    if not U then
        U = upperFirst(method)
        Norm[method] = U
    end
    if not Watch[U] or typeof(self) ~= "Instance" then return oldNC(self, ...) end
    local okCls, cls = pcall(function() return self.ClassName end)
    if not okCls or type(cls) ~= "string" then
        Raw.setnc(method)
        return oldNC(self, ...)
    end
    if FallbackClass[U] and cls == FallbackClass[U] then
        return runGuarded(U, function(...)
            local co = coroutine.running()
            ncActive[co] = true
            Raw.setnc(method)
            local res = pack(pcall(oldNC, ...))
            ncActive[co] = nil
            if not res[1] then error(res[2], 0) end
            return unpackFn(res, 2, res.n)
        end, self, ...)
    end
    if options.AntiKick and U == "Kick" and isLocalPlayer(self) then
        block("AntiKick", "kick attempt")
        return nil
    end
    local fromExec = cc()
    if fromExec or (not hasCC and CapRestricted[cls]) then
        local m = MalNC[cls]
        if options.MaliciousNamecalls.Enabled and m and m[U] then
            block("namecall", cls .. ":" .. U)
            return nil
        end
    end
    if fromExec then
        if U == "FireServer" or U == "InvokeServer" then
            local why = remoteBlocked(self, U)
            if why then block("remote", why) return nil end
        else
            local why = chatBlocked(U, self, cls)
            if why then block("chat", why) return nil end
        end
    end
    Raw.setnc(method)
    return oldNC(self, ...)
end
Shield[ncHook] = true
local ncWrapped = Raw.newcclosure(ncHook)
Shield[ncWrapped], Protected[ncHook], Protected[ncWrapped] = true, true, true
if Raw.hookmetamethod and Raw.getnc then
    local ok, ref = pcall(Raw.hookmetamethod, game, "__namecall", ncWrapped)
    if ok and type(ref) == "function" then
        oldNC = ref
        OrigRefs[ref] = true
    end
end
Status.Hooks["__namecall"] = oldNC and "OK" or "FAIL"

local idxWrapped
if options.IndexProtect and Raw.hookmetamethod then
    local IndexWrapped = setmetatable({}, { __mode = "k" })
    local wrapCount = 0
    local function makeIndexWrapper(val, cls, U)
        if IndexWrapped[val] then return IndexWrapped[val] end
        OrigRefs[val] = true
        local inner
        if FallbackClass[U] and cls == FallbackClass[U] then
            inner = function(...) return runGuarded(U, val, ...) end
        elseif U == "Kick" and cls == "Player" then
            inner = function(s, ...)
                if options.AntiKick and isLocalPlayer(s) then block("AntiKick", "kick attempt") return end
                return val(s, ...)
            end
        elseif (U == "FireServer" or U == "InvokeServer") and (cls == "RemoteEvent" or cls == "UnreliableRemoteEvent" or cls == "RemoteFunction") then
            inner = function(s, ...)
                if cc() then
                    local why = remoteBlocked(s, U)
                    if why then block("remote", why) return end
                end
                return val(s, ...)
            end
        elseif (U == "SendAsync" and cls == "TextChannel") or (U == "CaptureFocus" and cls == "TextBox") then
            inner = function(s, ...)
                if cc() then
                    local why = chatBlocked(U, s, cls)
                    if why then block("chat", why) return end
                end
                return val(s, ...)
            end
        elseif MalNC[cls] and MalNC[cls][U] then
            inner = function(...)
                if malBlocked(cls) then block("malicious", cls .. "." .. U) return nil end
                return val(...)
            end
        else
            return val
        end
        Shield[inner] = true
        local w = Raw.newcclosure(inner)
        Shield[w], Protected[w] = true, true
        wrapCount = wrapCount + 1
        if wrapCount > 512 then
            IndexWrapped = setmetatable({}, { __mode = "k" })
            wrapCount = 1
        end
        IndexWrapped[val] = w
        return w
    end
    local function idxHook(self, key)
        if type(key) ~= "string" or not WatchIndex[key] or typeof(self) ~= "Instance" then return oldIndex(self, key) end
        local val = oldIndex(self, key)
        if type(val) ~= "function" or isProtected(val) or Shield[val] then return val end
        local okC, cls = pcall(function() return self.ClassName end)
        if not okC or type(cls) ~= "string" then return val end
        local U = Norm[key]
        if not U then
            U = upperFirst(key)
            Norm[key] = U
        end
        return makeIndexWrapper(val, cls, U)
    end
    Shield[idxHook] = true
    idxWrapped = Raw.newcclosure(idxHook)
    Shield[idxWrapped], Protected[idxHook], Protected[idxWrapped] = true, true, true
    local ok, ref = pcall(Raw.hookmetamethod, game, "__index", idxWrapped)
    if ok and type(ref) == "function" then
        oldIndex = ref
        OrigRefs[ref] = true
    end
    Status.Hooks["__index"] = oldIndex and "OK" or "FAIL"
end

-- ============================================================ ASYNC: REMOTE SCAN / CHAT / PET SIM X ============================================================
local function scanRemote(inst)
    if typeof(inst) ~= "Instance" then return end
    local ok, isRem = pcall(function() return inst:IsA("RemoteEvent") or inst:IsA("UnreliableRemoteEvent") or inst:IsA("RemoteFunction") end)
    if not (ok and isRem) then return end
    local okF, full = pcall(function() return inst:GetFullName() end)
    if okF and full == CHAT_REMOTE then
        SayMessageRequest = inst
        return
    end
    local reason, byPath = ruleReason(inst)
    if reason then track(inst, byPath and ThisRule.method or nil, reason) end
end
task.spawn(function()
    pcall(function()
        for _, inst in ipairs(ReplicatedStorage:GetDescendants()) do scanRemote(inst) end
        ReplicatedStorage.DescendantAdded:Connect(function(inst) pcall(scanRemote, inst) end)
    end)
    if ThisRule and ThisRule.path then
        local ok = pcall(function()
            local inst = ReplicatedStorage
            for _, nm in ipairs(ThisRule.path) do inst = inst:WaitForChild(nm, 10) end
            track(inst, ThisRule.method, ThisRule.opt)
        end)
        if not ok then options.Output("[G:WARN] Не найден remote " .. table.concat(ThisRule.path, ".") .. " — защита трейдов работает по имени") end
    end
    pcall(function()
        local ev = ReplicatedStorage:FindFirstChild("DefaultChatSystemChatEvents")
            or (LegacyChat and ReplicatedStorage:WaitForChild("DefaultChatSystemChatEvents", 10))
        SayMessageRequest = ev and ev:WaitForChild("SayMessageRequest", 5) or SayMessageRequest
    end)
    if LegacyChat and LocalPlayer then
        pcall(function()
            local gui = LocalPlayer:WaitForChild("PlayerGui", 10):WaitForChild("Chat", 10)
            ChatBar = gui.Frame.ChatBarParentFrame.Frame.BoxFrame.Frame.ChatBar
        end)
    end
end)

if GameId == 2316994223 and options.PetSim.Enabled then
    task.spawn(function()
        pcall(function()
            local Net = require(ReplicatedStorage:WaitForChild("Library", 10):WaitForChild("Client", 5):WaitForChild("Network", 5))
            local function psxReason(tag, a1, a2)
                local name = type(a1) == "string" and a1 or (type(a2) == "string" and a2 or nil)
                if not name then return nil end
                local low = name:lower()
                if (name == "Invite To Bank" or low:find("bank", 1, true)) and options.PetSim.Bank then return tag .. ":bank" end
                if (name == "Send Mail" or low:find("mail", 1, true)) and options.PetSim.Mail then return tag .. ":mail" end
                if low:find("trade", 1, true) and options.PetSim.Trade then return tag .. ":trade:" .. name end
                return nil
            end
            for _, k in ipairs({ "Invoke", "Fire" }) do
                if type(Net[k]) == "function" then
                    hookFn(Net[k], "PetSim." .. k, function(getOld)
                        return function(a1, a2, ...)
                            if cc() and options.PetSim.Enabled then
                                local why = psxReason("PetSim." .. k, a1, a2)
                                if why then block("PetSim", why) return end
                            end
                            return getOld()(a1, a2, ...)
                        end
                    end)
                end
            end
        end)
    end)
end

-- ============================================================ ANTI-UNHOOK / ANTI-TAMPER ============================================================
for _, fn in ipairs({ internal, hookFn, block, runGuarded, httpGuard, remoteBlocked, track, slotGet, slotSet, safeWrite }) do Shield[fn] = true end
for _, prim in pairs(Raw) do
    if type(prim) == "function" then Protected[prim], OrigRefs[prim] = true, true end
end
for _, gName in ipairs(words("checkcaller getnamecallmethod setnamecallmethod newcclosure")) do
    local gf = execGet(gName, "function")
    if gf then Protected[gf] = true end
end

local ReqNames = {}
for _, r in ipairs(ReqActive) do ReqNames[#ReqNames + 1] = r.name end
local HttpNames = words("game.HttpGet game.HttpGetAsync game.HttpPost game.HttpPostAsync HttpService.GetAsync HttpService.PostAsync HttpService.RequestAsync")

if options.AntiUnhook then
    local gameMT
    if Raw.getrawmetatable then
        local ok, mt = internal(Raw.getrawmetatable, game)
        if ok and type(mt) == "table" then gameMT = mt end
    end
    local ncSlot, idxSlot
    if gameMT then
        if oldNC then
            local ok, s = pcall(function() return gameMT.__namecall end)
            if ok and type(s) == "function" then ncSlot = s Protected[s], OrigRefs[s] = true, true end
        end
        if oldIndex then
            local ok, s = pcall(function() return gameMT.__index end)
            if ok and type(s) == "function" then idxSlot = s Protected[s], OrigRefs[s] = true, true end
        end
    end

    local function guard(name, handler, tbl, key)
        local fn = tbl and tbl[key] or execGet(name, "function")
        if type(fn) ~= "function" or isProtected(fn) then return end
        hookFn(fn, "anti_unhook:" .. name, function(getOld)
            return function(...) return handler(getOld(), ...) end
        end, tbl, tbl and key or name)
    end
    local function onHook(old, target, ...)
        if Bypass then return old(target, ...) end
        if isShieldFn(target) or OrigRefs[target] then
            block("AntiUnhook", "hookfunction on protected function")
            return target
        end
        return old(target, ...)
    end
    local function onRestore(old, target, ...)
        if not Bypass and isShieldFn(target) then block("AntiUnhook", "restorefunction on protected function") return end
        return old(target, ...)
    end
    local function onClone(old, target, ...)
        if Bypass then return old(target, ...) end
        if OrigRefs[target] or (Shield[target] and not isProtected(target)) then
            block("AntiUnhook", "clonefunction on internal closure")
            return error("MeowShield: access denied", 0)
        end
        if isProtected(target) then return target end
        return old(target, ...)
    end
    local function onGetMT(old, obj, ...)
        if Bypass or not options.BlockRawMetatable or typeof(obj) ~= "Instance" then return old(obj, ...) end
        local mt = old(obj, ...)
        if cc() then options.Output("[G:LOG] getrawmetatable(Instance): отдана копия метатаблицы") end
        if type(mt) == "table" then return table.clone(mt) end
        return mt
    end
    local function onSetMT(old, obj, mt, ...)
        if not Bypass and typeof(obj) == "Instance" then
            block("AntiUnhook", "setmetatable on Instance - BLOCKED")
            return error("MeowShield: access denied to metatable", 0)
        end
        return old(obj, mt, ...)
    end
    local function onSetRO(old, tbl, val, ...)
        if not Bypass and gameMT and tbl == gameMT and val == false then
            block("AntiUnhook", "setreadonly(game_mt, false) - BLOCKED")
            return
        end
        return old(tbl, val, ...)
    end
    local function onMakeWritable(old, tbl, ...)
        if not Bypass and gameMT and tbl == gameMT then block("AntiUnhook", "make_writeable(game_mt) - BLOCKED") return end
        return old(tbl, ...)
    end
    local function onGetEmpty(old, fn, ...)
        if not Bypass and isShieldFn(fn) then return {} end
        return old(fn, ...)
    end
    local function onGetNil(old, fn, ...)
        if not Bypass and isShieldFn(fn) then return nil end
        return old(fn, ...)
    end
    local function onSetter(kind)
        return function(old, fn, ...)
            if not Bypass and isShieldFn(fn) then block("AntiUnhook", kind .. " on protected function - BLOCKED") return end
            return old(fn, ...)
        end
    end
    local function onHookMeta(old, obj, method, ...)
        if not Bypass and typeof(obj) == "Instance" and (method == "__namecall" or method == "__index" or method == "__newindex") then
            block("AntiUnhook", "hookmetamethod(Instance, " .. tostring(method) .. ") - BLOCKED")
            return error("MeowShield: hookmetamethod blocked", 0)
        end
        return old(obj, method, ...)
    end

    for _, nm in ipairs(words("hookfunction hookfunc replaceclosure replace_closure detour_function")) do guard(nm, onHook) end
    for _, nm in ipairs(words("restorefunction restorefunc unhookfunction unhookfunc")) do guard(nm, onRestore) end
    for _, nm in ipairs(words("clonefunction clonefunc")) do guard(nm, onClone) end
    guard("getrawmetatable", onGetMT)
    guard("setrawmetatable", onSetMT)
    for _, nm in ipairs(words("setreadonly set_read_only make_readonly")) do guard(nm, onSetRO) end
    for _, nm in ipairs(words("make_writeable make_writable")) do guard(nm, onMakeWritable) end
    guard("hookmetamethod", onHookMeta)
    local dbgGetEmpty, dbgGetNil = words("getupvalues getconstants getprotos getstack"), words("getupvalue getconstant getproto")
    local dbgSet = words("setproto setstack setupvalue setconstant")
    local dbgTables = { { "debug", execGet("debug", "table") } }
    if type(debug) == "table" and debug ~= dbgTables[1][2] then dbgTables[#dbgTables + 1] = { "gdebug", debug } end
    for _, d in ipairs(dbgTables) do
        local pfx, tbl = d[1], d[2]
        if type(tbl) == "table" then
            guard(pfx .. ".getmetatable", onGetMT, tbl, "getmetatable")
            guard(pfx .. ".setmetatable", onSetMT, tbl, "setmetatable")
            for _, n in ipairs(dbgGetEmpty) do guard(pfx .. "." .. n, onGetEmpty, tbl, n) end
            for _, n in ipairs(dbgGetNil) do guard(pfx .. "." .. n, onGetNil, tbl, n) end
            for _, n in ipairs(dbgSet) do guard(pfx .. "." .. n, onSetter(n), tbl, n) end
        end
    end
    for _, n in ipairs(dbgGetEmpty) do guard(n, onGetEmpty) end
    for _, n in ipairs(dbgGetNil) do guard(n, onGetNil) end
    for _, n in ipairs(dbgSet) do guard(n, onSetter(n)) end

    -- скрываем наши замыкания/таблицы от getgc/filtergc/getreg
    local Internal = { [Protected] = true, [Shield] = true, [OrigRefs] = true, [Hooked] = true, [Fallbacks] = true,
        [Status] = true, [Log] = true, [options] = true, [MeowShield] = true, [Raw] = true, [Tracked] = true,
        [MalNC] = true, [Watch] = true, [WatchIndex] = true }
    local function hidden(v)
        local tv = type(v)
        if tv == "function" then return OrigRefs[v] == true or (Shield[v] == true and not isProtected(v)) end
        if tv == "table" then return Internal[v] == true end
        return false
    end
    guard("getgc", function(old, inclTables, ...)
        local list = old(inclTables, ...)
        if Bypass or type(list) ~= "table" then return list end
        local out, n = {}, 0
        for i = 1, #list do
            if not hidden(list[i]) then n = n + 1 out[n] = list[i] end
        end
        return out
    end)
    guard("filtergc", function(old, ftype, fopts, returnOne, ...)
        local res = old(ftype, fopts, returnOne, ...)
        if Bypass then return res end
        if returnOne then
            if res == nil or not hidden(res) then return res end
            local all = old(ftype, fopts, false, ...)
            if type(all) == "table" then
                for i = 1, #all do
                    if not hidden(all[i]) then return all[i] end
                end
            end
            return nil
        end
        if type(res) ~= "table" then return res end
        local out, n = {}, 0
        for i = 1, #res do
            if not hidden(res[i]) then n = n + 1 out[n] = res[i] end
        end
        return out
    end)
    guard("getreg", function(old, ...)
        local reg = old(...)
        if Bypass or type(reg) ~= "table" then return reg end
        local out = {}
        for k, v in pairs(reg) do
            if not hidden(v) and not hidden(k) then out[k] = v end
        end
        return out
    end)

    -- ---------- watchdog: восстановление слотов + канарейки ----------
    local CanaryUrl = ("https://webhook.ms-%06x%06x.invalid/c"):format(math.floor(os.clock() * 1000) % 0xFFFFFF, math.random(0, 0xFFFFFF))
    local attempts, lastFix, gaveUp = 0, -1e9, false
    local function withCanary(fn)
        local co = coroutine.running()
        canaryThreads[co] = true
        local ok, r = pcall(fn)
        canaryThreads[co] = nil
        return ok, r
    end
    local function canaryNamecall()
        if not oldNC then return nil end
        local ok, r = withCanary(function() return game:HttpGet(CanaryUrl) end)
        return ok and r == ""
    end
    local function canaryDot()
        local e = Hooked["game.HttpGet"]
        if not (e or oldIndex) then return nil end
        if e then
            local ok, r = withCanary(function() return e.target(game, CanaryUrl) end)
            if not (ok and r == "") then return false end
        end
        local ok, r = withCanary(function() return game.HttpGet(game, CanaryUrl) end)
        return ok and r == ""
    end
    local function canaryRequest()
        if #ReqActive == 0 then return nil end
        for _, rq in ipairs(ReqActive) do
            local fn = slotGet(rq.tbl, rq.key)
            local ok, r = withCanary(function() return fn({ Url = CanaryUrl, Method = "POST", Body = "x" }) end)
            if not (ok and type(r) == "table" and r.MeowShieldBlocked == true) then return false end
        end
        return true
    end
    local function budget(why)
        local now = os.clock()
        if gaveUp or now - lastFix < 30 then return false end
        lastFix = now
        attempts = attempts + 1
        if attempts > 3 then
            gaveUp = true
            options.Output("[G:ERROR] AntiTamper: восстановление не помогает, больше не пытаюсь")
            return false
        end
        block("AntiTamper", why .. " — восстанавливаю (попытка " .. attempts .. ")")
        return true
    end
    local function rehook(names, why)
        if not budget(why) then return end
        for _, n in ipairs(names) do
            local e = Hooked[n]
            if e then
                if Raw.hookfunction then
                    local cleanOk = Raw.restorefunction and internal(Raw.restorefunction, e.target)
                    local okR, ref = internal(Raw.hookfunction, e.target, e.repl)
                    if cleanOk and okR and type(ref) == "function" then e.setOld(ref) end
                end
                if e.key and slotGet(e.tbl, e.key) ~= e.target then slotSet(e.tbl, e.key, e.target) end
            end
        end
    end
    local function anyHooked(names)
        for _, n in ipairs(names) do
            if Hooked[n] then return true end
        end
        return false
    end

    task.spawn(function()
        local failNC, failH, failR = 0, 0, 0
        while task.wait(5) do
            pcall(function()
                if gameMT and ncSlot then
                    local ok, cur = pcall(function() return gameMT.__namecall end)
                    if ok and cur ~= ncSlot then
                        block("AntiTamper", "Обнаружена подмена __namecall — восстанавливаю")
                        safeWrite(gameMT, "__namecall", ncSlot)
                    end
                end
                if gameMT and idxSlot then
                    local ok, cur = pcall(function() return gameMT.__index end)
                    if ok and cur ~= idxSlot then
                        block("AntiTamper", "Обнаружена подмена __index — восстанавливаю")
                        safeWrite(gameMT, "__index", idxSlot)
                    end
                end
                for name, e in pairs(Fallbacks) do
                    if slotGet(e.tbl, e.key) ~= e.wrap then
                        block("AntiTamper", "Подмена " .. tostring(e.key) .. " (" .. name .. ") — восстанавливаю")
                        slotSet(e.tbl, e.key, e.wrap)
                    end
                end
                local nc, h, r = canaryNamecall(), canaryDot(), canaryRequest()
                failNC = nc == false and failNC + 1 or (nc and 0 or failNC)
                failH = h == false and failH + 1 or (h and 0 or failH)
                failR = r == false and failR + 1 or (r and 0 or failR)
                if failNC >= 2 then
                    failNC = 0
                    if Raw.hookmetamethod and Raw.getnc and budget("__namecall не блокирует") then
                        local ok, ref = internal(Raw.hookmetamethod, game, "__namecall", ncWrapped)
                        if ok and type(ref) == "function" and ref ~= ncWrapped and ref ~= ncHook and ref ~= ncSlot then
                            oldNC = ref
                            OrigRefs[ref] = true
                        end
                    end
                end
                if failH >= 2 and (anyHooked(HttpNames) or oldIndex) then
                    failH = 0
                    rehook(HttpNames, "HTTP-хуки не блокируют")
                end
                if failR >= 2 then
                    failR = 0
                    rehook(ReqNames, "request-хуки не блокируют")
                end
                if nc ~= false and h ~= false and r ~= false and attempts > 0 and os.clock() - lastFix > 60 then
                    attempts, gaveUp = 0, false
                end
            end)
        end
    end)
end

-- ============================================================ SELF-TEST / STATUS / API ============================================================
local function summary()
    local live = Status.Live or {}
    local function f(v) return v == true and "PASS" or (v == false and "FAIL" or "n/a") end
    local ok, fail, mal, fails = 0, 0, 0, {}
    for k, v in pairs(Status.Hooks) do
        if k:sub(1, 4) == "mal:" then
            if v ~= "FAIL" then mal = mal + 1 end
        elseif v == "FAIL" then
            fail = fail + 1
            fails[#fails + 1] = k
        else
            ok = ok + 1
        end
    end
    local st = Status.SelfTest or { pass = 0, total = 0 }
    return ("hooks %d ok/%d fail (+%d mal) | selftest %d/%d | live: request=%s body=%s httpget=%s httpdot=%s | checkcaller=%s%s")
        :format(ok, fail, mal, st.pass, st.total, f(live.request), f(live.body), f(live.httpget), f(live.httpdot), tostring(hasCC),
            #fails > 0 and (" | failed: " .. table.concat(fails, ",")) or "")
end
local function RunSelfTest()
    local pass, total, fails = P.RunSelfTest()
    Status.SelfTest = { pass = pass, total = total, fails = fails }
    print(("[G:SELFTEST] %d/%d - %s%s"):format(pass, total, pass == total and "PASS" or "FAIL",
        #fails > 0 and (" | " .. table.concat(fails, "; ")) or ""))
    return pass == total
end
local function RunLiveTests()
    task.spawn(function()
        local co = coroutine.running()
        local res = {}
        testThreads[co] = true
        pcall(function()
            local rq = ReqActive[1] and slotGet(ReqActive[1].tbl, ReqActive[1].key)
            if rq then
                local ok1, r1 = pcall(rq, { Url = "https://webhook.invalid/api/test", Method = "POST", Body = "x" })
                res.request = ok1 and type(r1) == "table" and r1.MeowShieldBlocked == true
                local ok2, r2 = pcall(rq, { Url = "https://meowshield-selftest.invalid/x", Method = "POST", Body = "x " .. P.DNS })
                res.body = ok2 and type(r2) == "table" and r2.MeowShieldBlocked == true
            end
            local ok3, r3 = pcall(function() return game:HttpGet("https://webhook.invalid/x") end)
            res.httpget = ok3 and r3 == ""
            local ok4, r4 = pcall(function() return game.HttpGet(game, "https://webhook.invalid/x") end)
            res.httpdot = ok4 and r4 == ""
        end)
        testThreads[co] = nil
        Status.Live = res
        local s = summary()
        print("[MeowShield V7.0] " .. s)
        Notify("MeowShield V7.0 (Анти-кража)", "Защита активна!\n" .. s, 12)
    end)
end

local selfOk = RunSelfTest()
RunLiveTests()

MeowShield.Loaded = true
MeowShield.Version = "7.0"
MeowShield.Options = options
MeowShield.Status = function() return Status end
MeowShield.Log = Log
MeowShield.Classify = classify
MeowShield.Check = check
MeowShield.ScanSource = ScanSource
MeowShield.Test = RunSelfTest
MeowShield.Summary = summary
if options.ExposeAPI then genv.MeowShield = MeowShield end
if not selfOk then options.Output("[G:ERROR] самотест не прошёл — смотри MeowShield.Status().SelfTest.fails") end
return MeowShield

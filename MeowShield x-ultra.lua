--[[ MeowShield Ultimate (X Ultra + Latte Hardened) — Топ-1 Анти-стиллер для Roblox (Luau).
Грузить ПЕРВЫМ в папку autoexec!
Объединяет:
  1. Полную защиту аккаунта из MeowShield X Ultra:
     - Блок кражи .ROBLOSECURITY / токенов / паролей (plain, URL, Double-URL, Hex, Base64/URL, Double-Base64,
       Reversed, \xXX/\u00XX/\ddd, string.byte, Luau buffer) в HTTP, WebSocket, JSONEncode, TeleportData, буфере и файлах.
     - Блок вебхуков (Discord, Telegram, туннели, raw IP, localhost/loopback-эксфильтра, Discord RPC).
     - Блок вредоносных лоадеров (loadstring, HttpGet, loadfile/dofile, queue_on_teleport) с деобфускацией.
     - Защита файлов (браузеры, кошельки, autoexec, .exe/.bat/.ps1/.lnk/.py и др., path traversal).
     - Блок setfflag и опасных сервисов (MarketplaceService, BrowserService, LinkingService, AccountService и др.).
  2. Жёсткую защиту инвентаря/трейдов и анти-тампер из Latte (MM2AntiStealerV2):
     - Клонирование и защита стандартных примитивов Lua (pcall, string.find, coroutine.running и др.) от hookfunction.
     - Блок виртуальных кликов и спуфинга (VirtualInputManager, VirtualUser, mouse1click, firesignal, replicatesignal).
     - Блок обхода через setthreadidentity / run_on_actor / raknet во время трейда.
     - Защита фоновых потоков от task.cancel / coroutine.close и расширенный AntiUnhook + Canary Watchdog.
     - Проверка реального физического клика в MM2 (TradeGUI / TradeGUI_Phone) + защита sub-places через GameId.
]]

if not game:IsLoaded() then game.Loaded:Wait() end
local genv = (getgenv and getgenv()) or _G
if genv.__MeowShield then
    warn("[MeowShield Ultimate] уже загружен, повторный запуск пропущен")
    return
end
genv.__MeowShield = true

-- ============================================================ PRIMITIVES SNAPSHOT ============================================================
local rawType, rawTypeof, rawPcall, rawXpcall = type, typeof, pcall, xpcall
local rawTostring, rawTonumber, rawRawget, rawRawset = tostring, tonumber, rawget, rawset
local rawGetmt, rawSetmt, rawPairs, rawIpairs, rawNext, rawSelect, rawError =
    getmetatable, setmetatable, pairs, ipairs, next, select, error

local function first(...)
    for i = 1, rawSelect("#", ...) do
        local v = rawSelect(i, ...)
        if rawType(v) == "function" then return v end
    end
end

local rawClone = rawType(clonefunction) == "function" and clonefunction or nil
local function cloneFn(fn)
    if rawType(fn) ~= "function" or not rawClone then return fn end
    local ok, c = rawPcall(rawClone, fn)
    if ok and rawType(c) == "function" then return c end
    return fn
end

-- Клонируем базовые Lua-примитивы, чтобы стиллер не смог их перехватить через hookfunction
local type = cloneFn(rawType)
local typeof = cloneFn(rawTypeof)
local pcall = cloneFn(rawPcall)
local xpcall = cloneFn(rawXpcall)
local tostring = cloneFn(rawTostring)
local tonumber = cloneFn(rawTonumber)
local rawget = cloneFn(rawRawget)
local rawset = cloneFn(rawRawset)
local pairs = cloneFn(rawPairs)
local ipairs = cloneFn(rawIpairs)
local next = cloneFn(rawNext)
local select = cloneFn(rawSelect)
local error = cloneFn(rawError)

local clockFn = cloneFn(os.clock)
local timeFn = cloneFn(os.time)
local coRunning = cloneFn(coroutine.running)
local strLower = cloneFn(string.lower)
local strUpper = cloneFn(string.upper)
local strFind = cloneFn(string.find)
local strMatch = cloneFn(string.match)
local strGmatch = cloneFn(string.gmatch)
local strGsub = cloneFn(string.gsub)
local strSub = cloneFn(string.sub)
local strChar = cloneFn(string.char)
local strByte = cloneFn(string.byte)
local strReverse = cloneFn(string.reverse)
local strFormat = cloneFn(string.format)
local tblConcat = cloneFn(table.concat)
local tblInsert = cloneFn(table.insert)
local tblRemove = cloneFn(table.remove)
local tblClear = type(table.clear) == "function" and cloneFn(table.clear) or function(t) for k in pairs(t) do t[k] = nil end end
local tblFreeze = type(table.freeze) == "function" and cloneFn(table.freeze) or function(t) return t end
local taskWait = type(task.wait) == "function" and cloneFn(task.wait) or task.wait
local taskSpawn = type(task.spawn) == "function" and cloneFn(task.spawn) or task.spawn
local taskDefer = type(task.defer) == "function" and cloneFn(task.defer) or task.defer
local dbgInfo = type(debug) == "table" and type(debug.info) == "function" and cloneFn(debug.info) or nil

local Raw = {
    clonefunction = rawClone,
    newcclosure = cloneFn(newcclosure) or function(f) return f end,
    cloneref = cloneFn(cloneref) or function(x) return x end,
    setnc = cloneFn(setnamecallmethod) or function() end,
    getnc = cloneFn(getnamecallmethod),
    checkcaller = cloneFn(checkcaller),
    getcallingscript = cloneFn(getcallingscript),
    hookfunction = cloneFn(first(hookfunction, hookfunc, replaceclosure, replacefunction, replace_closure, detour_function, detourfunction)),
    restorefunction = cloneFn(first(restorefunction, restorefunc, unhookfunction, unhookfunc)),
    setreadonly = cloneFn(first(setreadonly, set_read_only, set_readonly)),
    isreadonly = cloneFn(isreadonly),
    getrawmetatable = cloneFn(getrawmetatable),
    setrawmetatable = cloneFn(setrawmetatable),
    hookmetamethod = cloneFn(first(hookmetamethod, hookmeta, hook_metamethod)),
    compareinstances = cloneFn(compareinstances),
    makeWritable = cloneFn(first(make_writeable, make_writable)),
}

local hasCC = type(Raw.checkcaller) == "function"
local hasGCS = type(Raw.getcallingscript) == "function"
local function cc()
    if hasCC then
        local ok, r = pcall(Raw.checkcaller)
        if ok and type(r) == "boolean" then return r end
    end
    if hasGCS then
        local ok, scr = pcall(Raw.getcallingscript)
        if ok then return scr == nil end
    end
    return false
end

local env0 = getfenv and getfenv(0)
local pack = table.pack and cloneFn(table.pack) or function(...) return { n = select("#", ...), ... } end
local unpackFn = (table.unpack and cloneFn(table.unpack)) or unpack
local function shallowClone(t)
    if type(table.clone) == "function" then return table.clone(t) end
    local out = {}
    for k, v in pairs(t) do out[k] = v end
    return out
end

-- ============================================================ CONFIG ============================================================
local options = {
    SilentMode = false,
    TrustedOnly = false,
    BlockRawIP = true,
    BlockLoopback = true,       -- блокирует эксфильтр на localhost / 127.0.0.1 на любых портах
    ExposeAPI = false,
    LockConfig = true,
    BlockLoaderOnHit = true,    -- жёсткая блокировка вредоносного кода в loadstring / HttpGet / loadfile
    BodyScan = true,
    BlockBase64Blob = true,
    ScanLoadstring = true,
    ScanHttpGet = true,
    ScanTeleportQueue = true,
    BlockAllTeleportQueue = false,
    TeleportDataProtect = true,
    ClipboardProtect = true,
    FileAccess = true,
    WebSocketProtect = true,
    AntiUnhook = true,
    IndexProtect = true,
    AutoJoin = true,
    AntiKick = true,
    BlockRawMetatable = true,
    JSONSecretProtect = true,
    FFlagProtect = true,
    VirtualInputProtect = true, -- блок виртуальных кликов, firesignal и setthreadidentity во время трейдов
    ActorProtect = true,        -- блок run_on_actor / raknet во время трейдов
    ChatBan = { Enabled = false, Slash = false, NewChat = false },
    AntiApi = { Enabled = true, Strict = false },
    MaliciousNamecalls = { Enabled = true },
    PetSim = { Enabled = true, Bank = true, Mail = true, Trade = true },
    PetSim99 = true, MiningSim = true, BeeSwarm = true, GrowGarden = true, SolsRNG = true, MM2TradeProtection = true,
    Output = warn,
}

local Trusted = {}
local MeowShield = {}
local configLocked = false
local SetAllSkip = {
    SilentMode = true, TrustedOnly = true, ExposeAPI = true, BlockRawIP = true,
    BlockLoopback = true, BlockAllTeleportQueue = true, LockConfig = true, BlockLoaderOnHit = true,
}
function MeowShield.SetAll(a)
    if configLocked or type(a) ~= "boolean" then return end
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
local canaryThreads = rawSetmt({}, { __mode = "k" })
local testThreads = rawSetmt({}, { __mode = "k" })
local function trunc(s, n)
    s = tostring(s)
    if #s > n then return strSub(s, 1, n) .. "..." end
    return s
end

-- ============================================================ PURE LOGIC ============================================================
local P = (function()
local function words(s)
    local t = {}
    for w in strGmatch(s, "%S+") do t[#t + 1] = w end
    return t
end
local function trim(s) return (strGsub(strGsub(s, "^%s+", ""), "%s+$", "")) end
local function urldecode(s)
    return (strGsub(s, "%%(%x%x)", function(h) return strChar(tonumber(h, 16)) end))
end
local function hasCtl(s) return strFind(s, "[\1-\31\127]") ~= nil or strFind(s, "\0", 1, true) ~= nil end
local function hostIs(host, base) return host == base or strSub(host, -(#base + 1)) == "." .. base end

local function isIpHost(host)
    if strFind(host, "^%[.*%]$") or strFind(host, "^%d+$") or strFind(host, "^0x%x+$") or strFind(host, "^0[0-7]+$") then return true end
    local parts = 0
    for seg in strGmatch(host, "[^%.]+") do
        parts = parts + 1
        if not (strFind(seg, "^%d+$") or strFind(seg, "^0x%x+$")) then return false end
    end
    return parts >= 2 and parts <= 4
end

local function isLoopbackHost(host)
    if strFind(host, "^127%.") or host == "localhost" or host == "[::1]" or host == "[0:0:0:0:0:0:0:1]"
        or strFind(host, "^%[::ffff:127%.") or strFind(host, "^%[::ffff:7f")
        or host == "0.0.0.0" or host == "0" or host == "[::]"
        or strFind(host, "^0*177%.") or strFind(host, "^0x7f") or host == "0x7f000001" then
        return true
    end
    if strFind(host, "^0[0-7]+$") then
        local oct = tonumber(host, 8)
        if oct and oct >= 2130706432 and oct <= 2147483647 then return true end
    end
    local num = strMatch(host, "^(%d+)$")
    if num then
        local n = tonumber(num)
        if n and n >= 2130706432 and n <= 2147483647 then return true end
    end
    return false
end

local function resolveDots(p)
    local segs = {}
    for seg in strGmatch(p, "[^/]+") do
        if seg == ".." then segs[#segs] = nil elseif seg ~= "." then segs[#segs + 1] = seg end
    end
    return "/" .. tblConcat(segs, "/")
end

local EncAuth = { "%2f", "%5c", "%3f", "%23", "%40", "%00", "%25" }
local function parseUrl(url)
    if type(url) ~= "string" or #url == 0 then return nil end
    local u = trim((strGsub(url, "\\", "/")))
    if hasCtl(u) then return nil end
    local scheme, rest = strMatch(u, "^(%a[%w+.%-]*)://(.+)")
    if not scheme then return nil end
    local auth, tail = strMatch(rest, "^([^/?#]*)(.*)")
    if auth == "" then return nil end
    local al = strLower(auth)
    for _, e in ipairs(EncAuth) do
        if strFind(al, e, 1, true) then return nil end
    end
    local host = (strGsub(auth, "^.*@", ""))
    if strFind(host, "%", 1, true) then return nil end
    local port
    if strSub(host, 1, 1) == "[" then
        port = strMatch(host, "%]:(%d+)$")
        host = (strGsub(host, "%]:%d*$", "]"))
        if not strFind(host, "^%[[%x:%.]+%]$") then return nil end
    else
        port = strMatch(host, ":(%d+)$")
        host = (strGsub(host, ":%d*$", ""))
        if strFind(host, "[^%w%.%-]") then return nil end
    end
    if port then
        port = tonumber(port)
        if not port or port < 1 or port > 65535 then return nil end
    end
    host = (strGsub(strGsub(strLower(host), "%.+$", ""), "^www%.", ""))
    if host == "" then return nil end
    local decoded = strLower(urldecode(urldecode(tail)))
    local pathOnly, query = strMatch(decoded, "^([^?#]*)(.*)")
    if hasCtl(pathOnly) then return nil end
    local path = resolveDots(pathOnly) .. query
    local sch = strLower(scheme)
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
burpcollaborator.net requestbin.com requestbin.net postb.in webhookrelay.com project-reverse.org
discord.roproxy.com webhook.newstargeted.com]])
local SensitiveRoblox, ApiRoblox = {}, {}
for _, h in ipairs(words([[auth.roblox.com accountsettings.roblox.com accountinformation.roblox.com
twostepverification.roblox.com billing.roblox.com trades.roblox.com privatemessages.roblox.com
create.roblox.com develop.roblox.com]])) do SensitiveRoblox[h] = true end
for _, h in ipairs(words("apis.roblox.com economy.roblox.com catalog.roblox.com groups.roblox.com inventory.roblox.com")) do ApiRoblox[h] = true end

local function R(level, reason, p) return { level = level, reason = reason, host = p and p.host, path = p and p.path } end

local urlCache, urlRing, urlIdx = {}, {}, 0
local URL_CACHE_MAX = 256

local function classifyInternal(url)
    local p = parseUrl(url)
    if not p then return R("SUSPICIOUS", "invalid_url") end
    local sc = p.scheme
    if sc ~= "http" and sc ~= "https" and sc ~= "ws" and sc ~= "wss" then return R("SUSPICIOUS", "unsafe_scheme", p) end
    local host, path, full = p.host, p.path, p.full
    local isDiscord = hostIs(host, "discord.com") or hostIs(host, "discordapp.com")
    if isDiscord and (strFind(path, "^/api/webhooks") or strFind(path, "^/api/v%d+/webhooks")) then
        return R("SUSPICIOUS", "discord_webhook", p)
    end
    if strFind(host, "webhook", 1, true) or strFind(host, "websec", 1, true)
        or strFind(path, "/api/webhooks?/") or strFind(path, "/webhooks/%d+/") then
        return R("SUSPICIOUS", "webhook_pattern", p)
    end
    if host == "api.telegram.org" and (strFind(path, "^/bot") or strFind(path, "^/file/bot")) then
        return R("SUSPICIOUS", "telegram_bot", p)
    end
    if strFind(full, strLower(RS), 1, true) or strFind(full, strLower(DNS), 1, true) then
        return R("SUSPICIOUS", "cookie_in_url", p)
    end
    if Trusted[host] then return R("SAFE_KNOWN", "user_trusted", p) end
    if isDiscord and strFind(path, "^/api") then return R("SUSPICIOUS", "discord_api", p) end
    local isLoop = isLoopbackHost(host)
    if options.AutoJoin and isLoop and p.port and p.port >= 6463 and p.port <= 6472 then
        return R("SUSPICIOUS", "discord_rpc", p)
    end
    if options.BlockLoopback and isLoop then
        return R("SUSPICIOUS", "loopback_exfil", p)
    end
    for _, b in ipairs(ExfilBases) do
        if hostIs(host, b) then return R("SUSPICIOUS", "exfil_service", p) end
    end
    if options.BlockRawIP and isIpHost(host) and not isLoop then
        return R("SUSPICIOUS", "raw_ip", p)
    end
    if strFind(full, "token=", 1, true) or strFind(full, "cookie=", 1, true) or strFind(full, "password=", 1, true) then
        return R("SUSPICIOUS", "secret_in_url", p)
    end
    for _, b in ipairs(TrustedBases) do
        if hostIs(host, b) then return R("SAFE_KNOWN", "trusted_domain", p) end
    end
    return R("UNKNOWN", "untrusted_domain", p)
end

local function classify(url)
    if type(url) == "string" and #url <= 512 then
        local cached = urlCache[url]
        if cached then return shallowClone(cached) end
        local res = classifyInternal(url)
        urlIdx = (urlIdx % URL_CACHE_MAX) + 1
        local oldKey = urlRing[urlIdx]
        if oldKey then urlCache[oldKey] = nil end
        urlRing[urlIdx] = url
        urlCache[url] = res
        return shallowClone(res)
    end
    return classifyInternal(url)
end

local bufToStr = (type(buffer) == "table" and type(buffer.tostring) == "function") and cloneFn(buffer.tostring) or nil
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
for i = 1, #B64 do B64Map[strByte(B64, i)] = i - 1 end
B64Map[45] = 62
B64Map[95] = 63
local function b64enc(s)
    local out = {}
    for i = 1, #s, 3 do
        local a, b, c = strByte(s, i, i + 2)
        local n = a * 65536 + (b or 0) * 256 + (c or 0)
        local i1, i2, i3, i4 = math.floor(n / 262144) % 64, math.floor(n / 4096) % 64, math.floor(n / 64) % 64, n % 64
        out[#out + 1] = strSub(B64, i1 + 1, i1 + 1) .. strSub(B64, i2 + 1, i2 + 1) .. strSub(B64, i3 + 1, i3 + 1) .. strSub(B64, i4 + 1, i4 + 1)
    end
    return tblConcat(out)
end
local function b64dec(s)
    if type(s) ~= "string" or #s < 4 then return "" end
    local out, c, cnt = {}, {}, 0
    for i = 1, #s do
        local byte = strByte(s, i)
        if byte == 61 then break end
        local v = B64Map[byte]
        if v ~= nil then
            cnt = cnt + 1
            c[cnt] = v
            if cnt == 4 then
                out[#out + 1] = strChar(c[1] * 4 + math.floor(c[2] / 16),
                    (c[2] % 16) * 16 + math.floor(c[3] / 4), (c[3] % 4) * 64 + c[4])
                cnt = 0
            end
        end
    end
    if cnt >= 2 then
        out[#out + 1] = strChar(c[1] * 4 + math.floor(c[2] / 16))
        if cnt == 3 then out[#out + 1] = strChar((c[2] % 16) * 16 + math.floor(c[3] / 4)) end
    end
    return tblConcat(out)
end
local function hex(s) return (strGsub(s, ".", function(ch) return strFormat("%02x", strByte(ch)) end)) end
local function byteSeq(s)
    local t = {}
    for i = 1, #s do t[i] = tostring(strByte(s, i)) end
    return tblConcat(t, ",")
end

local WARN_A = "sharing-this-will-allow-someone-to-log-in"
local WARN_B = "steal-your-robux-and-items"
local LowNeedles = { strLower(RS), strLower(DNS), WARN_A, WARN_B, hex(DNS), hex(RS),
    strReverse(strLower(RS)), strReverse(strLower(DNS)), strReverse(WARN_A), strReverse(WARN_B),
    byteSeq(RS), byteSeq(DNS) }
local RawNeedles = {}
do
    local function addNeedle(n)
        RawNeedles[#RawNeedles + 1] = n
        local u = strGsub(strGsub(n, "%+", "-"), "/", "_")
        if u ~= n then RawNeedles[#RawNeedles + 1] = u end
    end
    local function stable(phrase, k)
        local enc = b64enc(("A"):rep(k) .. phrase)
        return strSub(enc, math.ceil(k * 8 / 6) + 1, #enc - 4)
    end
    local single = {}
    for _, phrase in ipairs({ RS, DNS }) do
        for k = 0, 2 do
            local n = stable(phrase, k)
            if #n >= 8 then
                single[#single + 1] = n
                addNeedle(n)
                addNeedle(strReverse(n))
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
        local low = strLower(str)
        for _, n in ipairs(LowNeedles) do
            if strFind(low, n, 1, true) then return n end
        end
        for _, n in ipairs(RawNeedles) do
            if strFind(str, n, 1, true) then return "b64" end
        end
    end
    local r = look(s)
    if r then return r end
    if strFind(s, "%s") then
        local compact = strGsub(s, "%s+", "")
        if #compact >= 12 then return look(compact) end
    end
end

local function chr(n) return (n and n >= 1 and n <= 127) and strChar(n) or "" end
local function unescapeText(s)
    s = strGsub(s, "\\/", "/")
    s = strGsub(s, "\\u00(%x%x)", function(h) return chr(tonumber(h, 16)) end)
    s = strGsub(s, "\\[xX](%x%x)", function(h) return chr(tonumber(h, 16)) end)
    s = strGsub(s, "\\(%d%d?%d?)", function(d)
        local n = tonumber(d)
        return (n and n >= 1 and n <= 127) and strChar(n) or ("\\" .. d)
    end)
    s = strGsub(s, "&#(%d+);", function(d) return chr(tonumber(d)) end)
    s = strGsub(s, "&#[xX](%x+);", function(h) return chr(tonumber(h, 16)) end)
    return s
end

local function scanSecret(text)
    local s = coerceText(text)
    if not s then return nil end
    local r = hasSecret(s)
    if r then return r end
    if strFind(s, "%%%x%x") then
        local d1 = urldecode(s)
        r = hasSecret(d1)
        if r then return r end
        if strFind(d1, "%%%x%x") then
            r = hasSecret(urldecode(d1))
            if r then return r end
        end
    end
    if #s > 131072 then return nil end
    if strFind(s, "\\", 1, true) or strFind(s, "&#", 1, true) then
        local un = unescapeText(s)
        if un ~= s then
            r = hasSecret(un)
            if r then return r end
        end
    end
    local scanned = 0
    for tok in strGmatch(s, "[%w%+%-%/_=]+") do
        if #tok >= 16 and #tok <= 8192 then
            scanned = scanned + 1
            if scanned > 48 then break end
            local d1 = b64dec(tok)
            if #d1 >= 8 then
                r = hasSecret(d1) or hasSecret(strReverse(d1))
                if r then return "b64dec:" .. r end
                local d2 = b64dec(d1)
                if #d2 >= 8 then
                    r = hasSecret(d2) or hasSecret(strReverse(d2))
                    if r then return "b64dec2:" .. r end
                end
            end
            local dr = b64dec(strReverse(tok))
            if #dr >= 8 then
                r = hasSecret(dr)
                if r then return "b64rev:" .. r end
            end
        end
    end
    return nil
end

local function scanTableForSecret(tbl, depth, seen)
    depth = depth or 0
    if depth > 5 or type(tbl) ~= "table" then return nil end
    seen = seen or {}
    if seen[tbl] then return nil end
    seen[tbl] = true
    local ok, hit = pcall(function()
        for k, v in pairs(tbl) do
            local hk = scanSecret(coerceText(k))
            if hk then return hk end
            if type(v) == "table" then
                local hv = scanTableForSecret(v, depth + 1, seen)
                if hv then return hv end
            else
                local hv = scanSecret(coerceText(v))
                if hv then return hv end
            end
        end
    end)
    if not ok then return "table_iter_error" end
    return hit
end

local StrongPlain = words([[discord.com/api/webhooks discordapp.com/api/webhooks api.telegram.org/bot websec
webhook.site webhook.lewisakura.moe hooks.hyra.io requestcatcher.com hookbin.com beeceptor.com
canarytokens.com hooks.slack.com hooks.zapier.com project-reverse.org discord.roproxy.com
pastebin.com/raw/98i4tja3 spiritjq/best-mm2visuals pastefy.app/ngpwipiu]])
local StrongPat = { "discord%.com/api/v%d+/webhooks", "discordapp%.com/api/v%d+/webhooks" }
local WeakSrc = {
    { 5, "ngrok" }, { 5, "trycloudflare" }, { 5, "pipedream" }, { 3, "getrawmetatable" }, { 3, "getclientid" },
    { 3, "hwid" }, { 3, "clipboard" }, { 2, "loadstring%s*%(" }, { 2, "httpget%s*%(" }, { 2, "request%s*%(" },
    { 2, "readfile%s*%(" }, { 2, "queue_on_teleport" }, { 2, "getsenv" }, { 2, "setfenv" }, { 2, "string%.char%s*%(%s*[%dxX]" },
}

local function foldSource(src)
    if #src > 262144 then return nil end
    local out = src
    out = strGsub(out, "%-%-%[%[.-%]%]", " ")
    if strFind(out, "\\", 1, true) then out = unescapeText(out) end
    if strFind(out, "`", 1, true) then
        out = strGsub(out, "`([^`\n]+)`", function(tpl)
            local flat = strGsub(tpl, "%%{[\"']([^\"'\n]+)[\"']%}", "%1")
            return '"' .. flat .. '"'
        end)
    end
    if strFind(strLower(out), "string.char", 1, true) then
        local n = 0
        out = strGsub(out, "[Ss][Tt][Rr][Ii][Nn][Gg]%.[Cc][Hh][Aa][Rr]%s*%(([%da-fA-FxX%s,]+)%)", function(args)
            n = n + 1
            if n > 200 or #args > 4096 then return nil end
            local buf = {}
            for tok in strGmatch(args, "[^,%s]+") do
                local v = tonumber(tok)
                if v and v >= 0 and v <= 255 then buf[#buf + 1] = strChar(v) end
            end
            if #buf == 0 then return nil end
            local s = strGsub(tblConcat(buf), "[\"'\r\n]", "")
            return '"' .. s .. '"'
        end)
    end
    out = strGsub(out, '%(%s*"([^"\n]+)"%s*%)%s*:%s*reverse%s*%(%s*%)', function(s) return '"' .. strReverse(s) .. '"' end)
    out = strGsub(out, "%(%s*'([^'\n]+)'%s*%)%s*:%s*reverse%s*%(%s*%)", function(s) return '"' .. strReverse(s) .. '"' end)
    out = strGsub(out, '[Ss][Tt][Rr][Ii][Nn][Gg]%.[Rr][Ee][Vv][Ee][Rr][Ss][Ee]%s*%(%s*"([^"\n]+)"%s*%)', function(s) return '"' .. strReverse(s) .. '"' end)
    out = strGsub(out, "[Ss][Tt][Rr][Ii][Nn][Gg]%.[Rr][Ee][Vv][Ee][Rr][Ss][Ee]%s*%(%s*'([^'\n]+)'%s*%)", function(s) return '"' .. strReverse(s) .. '"' end)
    for _ = 1, 8 do
        local j1, c1 = strGsub(out, "[\"']%s*%.%.%s*[\"']", "")
        local j2, c2 = strGsub(j1, "[\"']%s*,%s*[\"']", "")
        out = j2
        if c1 == 0 and c2 == 0 then break end
    end
    return out ~= src and out or nil
end

local function scanView(v, tag)
    local hit = scanSecret(v)
    if hit then return tag .. "secret:" .. hit end
    local low = strLower(v)
    for _, p in ipairs(StrongPlain) do
        if strFind(low, p, 1, true) then return tag .. p end
    end
    for _, p in ipairs(StrongPat) do
        if strFind(low, p) then return tag .. p end
    end
    local rev
    for _, p in ipairs(StrongPlain) do
        if #p >= 12 then
            rev = rev or strReverse(low)
            if strFind(rev, strReverse(p), 1, true) then return tag .. "rev:" .. p end
        end
    end
end

local srcCache, srcRing, srcIdx = {}, {}, 0
local SRC_CACHE_MAX = 128

local function ScanSource(src)
    if type(src) ~= "string" then return { verdict = "ERROR", score = 0, hits = {} } end
    if #src <= 8192 and srcCache[src] then
        local c = srcCache[src]
        return { verdict = c.verdict, score = c.score, hits = shallowClone(c.hits) }
    end
    local hit = scanView(src, "")
    if not hit then
        local folded = foldSource(src)
        if folded then hit = scanView(folded, "decoded:") end
    end
    local res
    if hit then
        res = { verdict = "BLOCK", score = 99, hits = { hit } }
    else
        local low, score, hits = strLower(src), 0, {}
        for _, w in ipairs(WeakSrc) do
            if strFind(low, w[2]) then
                score = score + w[1]
                hits[#hits + 1] = w[2]
            end
        end
        res = { verdict = score >= 12 and "REVIEW" or "CLEAN", score = score, hits = hits }
    end
    if #src <= 8192 then
        srcIdx = (srcIdx % SRC_CACHE_MAX) + 1
        local oldKey = srcRing[srcIdx]
        if oldKey then srcCache[oldKey] = nil end
        srcRing[srcIdx] = src
        srcCache[src] = res
    end
    return { verdict = res.verdict, score = res.score, hits = shallowClone(res.hits) }
end

local function scanUrlsInText(text, blockUntrusted)
    if type(text) ~= "string" or #text < 8 then return nil end
    local low = strLower(strFind(text, "\\/", 1, true) and strGsub(text, "\\/", "/") or text)
    for _, pat in ipairs({ "https?://[%w%-%._~:/%?#%[%]@!$&*+=%%]+", "wss?://[%w%-%._~:/%?#%[%]@!$&*+=%%]+" }) do
        for u in strGmatch(low, pat) do
            u = strGsub(u, "%.+$", "")
            local c = classify(u)
            if c.level == "SUSPICIOUS" then return c.reason .. ":" .. u end
            if blockUntrusted and c.level == "UNKNOWN" then return "untrusted_url:" .. u end
        end
    end
    return nil
end

local function headerText(h)
    if type(h) ~= "table" then return nil end
    local t = {}
    for k, v in pairs(h) do t[#t + 1] = tostring(k) .. ":" .. tostring(v) end
    return tblConcat(t, "\n")
end
local function headerHas(h, name)
    if type(h) ~= "table" then return false end
    for k in pairs(h) do
        if type(k) == "string" and strLower(trim(k)) == name then return true end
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
        local kl = type(k) == "string" and strLower(k) or nil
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
    for _, k in ipairs(ProbeKeys) do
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
        local m = type(method) == "string" and strUpper(method) or "GET"
        local auth = (type(cookies) == "table" and next(cookies) ~= nil) or (type(cookies) == "string" and cookies ~= "")
            or headerHas(headers, "cookie") or headerHas(headers, "authorization") or headerHas(headers, "x-csrf-token")
            or headerHas(headers, "roblox-security") or headerHas(headers, "x-bound-auth-token")
            or headerHas(headers, "rblx-security-challenge")
        local sensitive = SensitiveRoblox[c.host]
        local api = sensitive or (c.path and strFind(c.path, "^/v%d+/")) or ApiRoblox[c.host] or c.host == "roblox.com"
        if api and (options.AntiApi.Strict or m ~= "GET" or auth) then
            return sensitive and "roblox_sensitive_api" or "roblox_api"
        end
    end
    if c.level == "UNKNOWN" then
        if options.TrustedOnly then return "untrusted_domain" end
        local b = coerceText(body)
        if options.BlockBase64Blob and b and #b > 200 and strFind(b, "^[%w+/%-_=%s]+$") then return "base64_blob" end
    end
    return nil
end

local function check(url, body, headers, method, cookies, extra)
    local co = coRunning()
    if not (canaryThreads[co] or testThreads[co]) then Status.Seen = Status.Seen + 1 end
    local ok, why = pcall(inspect, url, body, headers, method, cookies, extra)
    if ok then return why end
    Status.Errors = Status.Errors + 1
    return "inspect_error:" .. tostring(why)
end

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
    return { Success = false, StatusCode = 403, StatusMessage = "Blocked by MeowShield Ultimate", Body = "", Headers = {}, MeowShieldBlocked = true }
end

local UrlCases = {
    { "https://discord.com/api/webhooks/1/x", "SUSPICIOUS" },
    { "https://discord.com/api/v10/webhooks/1/x", "SUSPICIOUS" },
    { "https://roblox.com%2f@api.telegram.org/bot123/sendMessage", "SUSPICIOUS" },
    { "https://api.telegram.org/%2562ot123/sendMessage", "SUSPICIOUS" },
    { "http://127.0.0.1:6463/rpc?v=1", "SUSPICIOUS" },
    { "http://127.0.0.1:8080/steal", "SUSPICIOUS", "BlockLoopback" },
    { "http://0x7f000001:6463/rpc", "SUSPICIOUS" },
    { "http://2130706434:6463/rpc", "SUSPICIOUS" },
    { "http://017700000001:6463/rpc", "SUSPICIOUS" },
    { "http://[::ffff:127.0.0.1]:6463/rpc", "SUSPICIOUS" },
    { "https://api.roblox.com/v1/x", "SAFE_KNOWN" },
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
        if not c[3] or options[c[3]] then t("url#" .. i, classify(c[1]).level == c[2]) end
    end
    t("secret:plain", hasSecret("xx " .. RS) ~= nil)
    t("secret:b64", hasSecret(b64enc("x " .. DNS)) ~= nil)
    t("secret:bytes", hasSecret(byteSeq(RS)) ~= nil)
    t("src:hex-char", ScanSource("loadstring(string.char(0x68,0x74,0x74,0x70,0x73,0x3a,0x2f,0x2f,0x64,0x69,0x73,0x63,0x6f,0x72,0x64,0x2e,0x63,0x6f,0x6d,0x2f,0x61,0x70,0x69,0x2f,0x77,0x65,0x62,0x68,0x6f,0x6f,0x6b,0x73,0x2f,0x31,0x2f,0x78))").verdict == "BLOCK")
    t("src:tbl-concat", ScanSource('table.concat({"https://discord.com","/api/webhooks/1/x"})').verdict == "BLOCK")
    t("src:tpl-interp", ScanSource('local u = `https://{"discord"}.com/api/webhooks/1/x`').verdict == "BLOCK")
    t("tbl:secret", scanTableForSecret({ nested = { cookie = DNS } }) ~= nil)
    local calls = 0
    local sneaky = rawSetmt({}, { __index = function(_, k)
        if k == "Url" then calls = calls + 1 return calls == 1 and "https://roblox.com/" or "https://evil.com/" end
    end })
    local _, _, snap = checkRequest(sneaky)
    t("req:toctou", snap ~= nil and snap.Url == "https://roblox.com/" and calls == 1 and rawGetmt(snap) == nil)
    t("req:dup-url", checkRequest({ Url = "https://roblox.com/", url = "https://evil.com/" }) ~= nil)
    return pass, total, fails
end

return { words = words, parseUrl = parseUrl, classify = classify, check = check, checkRequest = checkRequest,
    blockedResponse = blockedResponse, snapStr = snapStr, plainCopy = plainCopy, coerceText = coerceText,
    scanSecret = scanSecret, scanTableForSecret = scanTableForSecret, scanUrlsInText = scanUrlsInText,
    ScanSource = ScanSource, RunSelfTest = RunSelfTest, RS = RS, DNS = DNS,
    clearCache = function() urlCache, urlRing, urlIdx = {}, {}, 0 end,
    internalTables = { urlCache, urlRing, srcCache, srcRing } }
end)()

local words, parseUrl, classify, check, checkRequest, blockedResponse = P.words, P.parseUrl, P.classify, P.check, P.checkRequest, P.blockedResponse
local snapStr, plainCopy, coerceText, scanSecret, scanTableForSecret, scanUrlsInText, ScanSource = P.snapStr, P.plainCopy, P.coerceText, P.scanSecret, P.scanTableForSecret, P.scanUrlsInText, P.ScanSource

local function normHost(h)
    if type(h) ~= "string" then return "" end
    local s = strGsub(strGsub(strLower(h), "^%s+", ""), "%s+$", "")
    if strFind(s, "://", 1, true) then
        local p = parseUrl(s)
        if p and p.host then return p.host end
    end
    return (strGsub(strGsub(strGsub(strGsub(s, "/.*$", ""), ":%d*$", ""), "%.+$", ""), "^www%.", ""))
end
function MeowShield.Trust(h)
    if configLocked then return end
    local n = normHost(h)
    if n ~= "" then Trusted[n] = true P.clearCache() end
end
function MeowShield.Untrust(h)
    if configLocked then return end
    local n = normHost(h)
    if n ~= "" then Trusted[n] = nil P.clearCache() end
end

-- ============================================================ SERVICES / HELPERS ============================================================
local cGame = Raw.cloneref(game)
local function svc(name)
    local ok, s = pcall(cGame.GetService, cGame, name)
    return ok and s or nil
end
local Players = svc("Players")
local LocalPlayer = Players and Players.LocalPlayer
if Players and not LocalPlayer then
    local deadline = clockFn() + 10
    while not Players.LocalPlayer and clockFn() < deadline do taskWait(0.05) end
    LocalPlayer = Players.LocalPlayer
end
local StarterGui = svc("StarterGui")
local HttpService = svc("HttpService")
local ReplicatedStorage = svc("ReplicatedStorage")
local TextChatService = svc("TextChatService")
local TeleportService = svc("TeleportService")
local UserInputService = svc("UserInputService")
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
    local lp = LocalPlayer or (Players and Players.LocalPlayer)
    if not lp then return false end
    if sameInst(obj, lp) then return true end
    local ok, isP, uid, nm = pcall(function() return obj.ClassName == "Player", obj.UserId, obj.Name end)
    return ok and isP == true and uid == lp.UserId and nm == lp.Name
end
local function getMember(obj, name)
    if not obj then return nil end
    local ok, v = pcall(function() return obj[name] end)
    if ok then return v end
end
local function lowerFirst(s) return strLower(strSub(s, 1, 1)) .. strSub(s, 2) end
local function upperFirst(s) return strUpper(strSub(s, 1, 1)) .. strSub(s, 2) end

local function execGet(name, ty)
    for _, e in ipairs({ genv, _G, env0 }) do
        if type(e) == "table" then
            local v = rawget(e, name)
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
    if options.SilentMode or not StarterGui then return end
    taskDefer(function()
        pcall(function()
            StarterGui:SetCore("SendNotification", { Title = trunc(title, 60), Text = trunc(text, 200), Duration = dur or 6 })
        end)
    end)
end
local function block(kind, detail)
    local co = coRunning()
    if canaryThreads[co] or testThreads[co] then return end
    Status.Blocked = Status.Blocked + 1
    detail = trunc(detail, 200)
    local key = tostring(kind) .. "|" .. detail
    local now = clockFn()
    if key == lastKey and now - lastAt < 2 then lastAt = now return end
    lastKey, lastAt = key, now
    Log[#Log + 1] = { t = timeFn(), kind = kind, detail = detail }
    if #Log > 100 then tblRemove(Log, 1) end
    options.Output(strFormat("[MS-ULTIMATE:BLOCK] %s | %s", tostring(kind), detail))
    if now - lastNotify > 5 then
        lastNotify = now
        Notify("MeowShield Ultimate", "Стилер обезврежен (" .. tostring(kind) .. "): " .. detail, 5)
    end
end

-- ============================================================ HOOK INFRA ============================================================
local Protected = rawSetmt({}, { __mode = "k" })
local Shield = rawSetmt({}, { __mode = "k" })
local OrigRefs = rawSetmt({}, { __mode = "k" })
local ProtectedMT = rawSetmt({}, { __mode = "k" })
local ProtectedThreads = rawSetmt({}, { __mode = "k" })
local ProtectedSignals = rawSetmt({}, { __mode = "k" })
local bypassThreads = rawSetmt({}, { __mode = "k" })
local Hooked, Fallbacks = {}, {}

local function isProtected(fn) return fn ~= nil and Protected[fn] == true end
local function isShieldFn(fn) return type(fn) == "function" and (Protected[fn] == true or Shield[fn] == true) end
local function isBypass() return bypassThreads[coRunning()] == true end
local function internal(fn, ...)
    local co = coRunning()
    local prev = bypassThreads[co]
    bypassThreads[co] = true
    local ok, a, b = pcall(fn, ...)
    bypassThreads[co] = prev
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
    if tbl then return rawget(tbl, key) end
    return execGet(key, "function")
end
local function slotSet(tbl, key, val)
    if tbl then return (safeWrite(tbl, key, val)) end
    execWrite(key, val)
    return true
end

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
local HttpKind = { HttpGet = "get", HttpGetAsync = "get", GetAsync = "get", GetObjects = "get", HttpPost = "post", HttpPostAsync = "post", PostAsync = "post", RequestAsync = "req" }
local FallbackClass = { HttpGet = "DataModel", HttpGetAsync = "DataModel", HttpPost = "DataModel", HttpPostAsync = "DataModel", GetObjects = "DataModel",
    GetAsync = "HttpService", PostAsync = "HttpService", RequestAsync = "HttpService" }
local ScanOut = { HttpGet = true, HttpGetAsync = true }
local ncActive = rawSetmt({}, { __mode = "k" })

local function scanOut(label, r)
    if options.ScanHttpGet and type(r) == "string" and #r > 10 then
        local sc = ScanSource(r)
        if sc.verdict == "BLOCK" then
            if options.BlockLoaderOnHit then
                block(label .. " content", tblConcat(sc.hits, ","))
                return ""
            end
            options.Output(strFormat("[MS-ULTIMATE:WARN] %s содержит подозрительный код (%s)", label, tblConcat(sc.hits, ",")))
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
    if name == "GetObjects" and type(url) == "string" and strFind(strLower(url), "^rbxasset") then
        return nil, url, args
    end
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
    if ncActive[coRunning()] then return oldf(...) end
    local why, url, args = httpGuard(name, ...)
    if why then
        block(name, tostring(why) .. " @ " .. tostring(url))
        if name == "RequestAsync" then return blockedResponse() end
        if name == "GetObjects" then return {} end
        return ""
    end
    local r = oldf(unpackFn(args, 1, args.n))
    if ScanOut[name] then return scanOut(name .. " content", r) end
    return r
end
local function hookHttp(obj, name, label)
    if not obj then return end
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
hookHttp(game, "GetObjects", "game.GetObjects")
hookHttp(HttpService, "GetAsync", "HttpService.GetAsync")
hookHttp(HttpService, "PostAsync", "HttpService.PostAsync")
hookHttp(HttpService, "RequestAsync", "HttpService.RequestAsync")

if options.JSONSecretProtect and HttpService then
    local f = getMember(HttpService, "JSONEncode")
    if type(f) == "function" then
        hookFn(f, "HttpService.JSONEncode", function(getOld)
            return function(self, val, ...)
                local out = getOld()(self, val, ...)
                if type(out) == "string" and scanSecret(out) then
                    block("JSONEncode", "secret_in_json")
                    return "{}"
                end
                return out
            end
        end)
    end
end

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

-- ============================================================ LOADERS / TELEPORT / FFLAG ============================================================
if options.ScanLoadstring then
    for _, lsName in ipairs({ "loadstring", "load" }) do
        local fn = execGet(lsName, "function")
        if fn then
            hookFn(fn, lsName, function(getOld)
                return function(src, ...)
                    local s = coerceText(src)
                    if type(s) == "string" and #s > 0 then
                        Status.Scans = Status.Scans + 1
                        local sc = ScanSource(s)
                        if sc.verdict == "BLOCK" then
                            if options.BlockLoaderOnHit then
                                block(lsName, tblConcat(sc.hits, ","))
                                return nil, "MeowShield Ultimate: blocked"
                            end
                            options.Output(strFormat("[MS-ULTIMATE:WARN] %s подозрительный код (%s)", lsName, tblConcat(sc.hits, ",")))
                        elseif sc.verdict == "REVIEW" then
                            options.Output(strFormat("[MS-ULTIMATE:REVIEW] %s score=%d", lsName, sc.score))
                        end
                        return getOld()(s, ...)
                    elseif src ~= nil then
                        block(lsName, "non_string_source")
                        return nil, "MeowShield Ultimate: blocked"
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
                if sc.verdict == "BLOCK" then block("queue_on_teleport", tblConcat(sc.hits, ",")) return end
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

local function tpHasSecret(args)
    for i = 1, args.n do
        local v = args[i]
        if type(v) == "table" and scanTableForSecret(v) then return true end
        local txt = coerceText(v)
        if txt and scanSecret(txt) then return true end
    end
    return false
end

if options.TeleportDataProtect and TeleportService then
    for _, m in ipairs({ "Teleport", "TeleportToPlaceInstance", "TeleportAsync" }) do
        local f = getMember(TeleportService, m)
        if type(f) == "function" then
            hookFn(f, "TeleportService." .. m, function(getOld)
                return function(self, ...)
                    if tpHasSecret(pack(...)) then block("TeleportData", m .. " secret") return end
                    return getOld()(self, ...)
                end
            end)
        end
    end
    local okTO, toInst = pcall(Instance.new, "TeleportOptions")
    if okTO and toInst then
        local f = getMember(toInst, "SetTeleportData")
        pcall(function() toInst:Destroy() end)
        if type(f) == "function" then
            hookFn(f, "TeleportOptions.SetTeleportData", function(getOld)
                return function(self, data, ...)
                    if tpHasSecret(pack(data)) then block("TeleportData", "SetTeleportData secret") return end
                    return getOld()(self, data, ...)
                end
            end)
        end
    end
end

if options.FFlagProtect then
    local fn = execGet("setfflag", "function")
    if fn then
        hookFn(fn, "setfflag", function(getOld)
            return function(flag, val, ...)
                local f = strLower(snapStr(flag) or "")
                for _, pat in ipairs(words("http security cookie proxy curl ssl tls cert verify bypass debug")) do
                    if strFind(f, pat, 1, true) then
                        block("setfflag", trunc(f, 80))
                        return
                    end
                end
                return getOld()(flag, val, ...)
            end
        end, nil, "setfflag")
    end
end

-- ============================================================ CLIPBOARD / FILES / WEBSOCKET ============================================================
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

local origReadfile = cloneFn(execGet("readfile", "function"))
if origReadfile then OrigRefs[origReadfile] = true end
if options.FileAccess then
    local SensitivePath = words([[robloxcookies login%sdata local%sstate leveldb web%sdata cookies.sqlite key4.db logins.json
encrypted_key autoexec autoexecute wallet.dat metamask electrum google/chrome microsoft/edge mozilla/firefox brave-browser
exodus phantom atomic solflare keplr local%sstorage session%sstorage user%sdata appdata]])
    for i, p in ipairs(SensitivePath) do SensitivePath[i] = strGsub(p, "%%s", " ") end
    local DangerousExt = words("%.exe$ %.dll$ %.bat$ %.cmd$ %.ps1$ %.vbs$ %.vbe$ %.scr$ %.pif$ %.msi$ %.hta$ %.lnk$ %.reg$ %.sys$ %.com$ %.js$ %.jse$ %.wsf$ %.wsh$ %.jar$ %.py$ %.sh$ %.rb$ %.msc$ %.cpl$ %.appx$ %.msix$")
    local function normPath(p) return (strGsub(strGsub(strGsub(strLower(p), "\\", "/"), "^%s+", ""), "%s+$", "")) end
    local function pathBad(p)
        if type(p) ~= "string" or strFind(p, "[\1-\31\127]") or strFind(p, "\0", 1, true) then return true end
        local s = normPath(p)
        if s == "" or s == ".." or strFind(s, "%.%./") or strFind(s, "/%.%.$") then return true end
        if strFind(s, "^/") or strFind(s, "^%a:") or strFind(s, "^~") or strFind(s, "^file:") or strFind(s, ":", 1, true) then return true end
        for _, n in ipairs(SensitivePath) do
            if strFind(s, n, 1, true) then return true end
        end
        return false
    end
    local function badExt(p)
        if type(p) ~= "string" then return true end
        local clean = strGsub(normPath(p), "[%.%s]+$", "")
        for _, pat in ipairs(DangerousExt) do
            if strFind(clean, pat) then return true end
        end
        return false
    end
    local FailRet = { readfile = "", read_file = "", readfileasync = "", isfile = false, is_file = false, isfolder = false, is_folder = false }
    local EmptyList = words("listfiles list_files listfilesasync")
    local Writers = {}
    for _, n in ipairs(words("writefile write_file writefileasync appendfile append_file appendfileasync")) do Writers[n] = true end
    local Loaders = { loadfile = true, dofile = true, loadfileasync = true }
    local TwoPath = { copyfile = true, movefile = true, renamefile = true }
    local function failValue(fname)
        for _, n in ipairs(EmptyList) do if n == fname then return {} end end
        if fname == "loadfile" or fname == "loadfileasync" then return nil, "MeowShield Ultimate: blocked" end
        return FailRet[fname]
    end
    for _, fname in ipairs(words([[readfile read_file readfileasync writefile write_file writefileasync appendfile append_file
appendfileasync delfile del_file listfiles list_files listfilesasync loadfile loadfileasync dofile isfile is_file isfolder is_folder
makefolder make_folder delfolder del_folder getcustomasset getsynasset copyfile movefile renamefile]])) do
        local fn = execGet(fname, "function")
        if fn then
            hookFn(fn, fname, function(getOld)
                return function(path, a2, ...)
                    if pathBad(path) then block("file", fname .. " " .. tostring(path)) return failValue(fname) end
                    if TwoPath[fname] then
                        if pathBad(a2) or badExt(a2) then block("file", fname .. " " .. tostring(a2)) return end
                    elseif Writers[fname] then
                        if badExt(path) then block("file_ext", fname .. " " .. tostring(path)) return end
                        local data = snapStr(a2)
                        if data and scanSecret(data) then block("file_secret", fname .. " " .. tostring(path)) return end
                        return getOld()(path, data, ...)
                    elseif Loaders[fname] and options.BlockLoaderOnHit and origReadfile then
                        local ok, src = pcall(origReadfile, path)
                        if ok and type(src) == "string" and #src > 0 then
                            local sc = ScanSource(src)
                            if sc.verdict == "BLOCK" then block("file_" .. fname, tblConcat(sc.hits, ",")) return failValue(fname) end
                        end
                    end
                    return getOld()(path, a2, ...)
                end
            end, nil, fname)
        end
    end
end

if options.WebSocketProtect then
    local function dummyWS()
        local noop = function() end
        local ev = { Connect = function() return { Disconnect = noop } end, connect = function() return { Disconnect = noop } end }
        return { Send = noop, send = noop, Close = noop, close = noop, OnMessage = ev, OnClose = ev }
    end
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
        if not ok or type(mt) ~= "table" then return end
        ProtectedMT[mt] = true
        if type(mt.__namecall) == "function" and not isProtected(mt.__namecall) then
            hookFn(mt.__namecall, "mal:WebSocket.userdata.__namecall", function(getOld)
                return function(self, msg, ...)
                    local m = Raw.getnc()
                    if m and strLower(m) == "send" and sendGuard(msg, nil) then return end
                    if m then Raw.setnc(m) end
                    return getOld()(self, msg, ...)
                end
            end)
        end
    end
    local function buildConnect(getOld)
        return function(url, ...)
            local why = check(url, nil, nil, "GET")
            if why then
                block("WebSocket", tostring(why) .. " @ " .. tostring(url))
                return dummyWS()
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
    if type(synWS) == "table" then hookFn(synWS.connect, "mal:syn.websocket.connect", buildConnect, synWS, "connect") end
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
    for line in strGmatch(spec, "[^\n]+") do
        local class, list = strMatch(line, "^(%w+)=(.+)$")
        if class then
            local set = {}
            for m in strGmatch(list, "[^,%s]+") do set[m] = true end
            MalNC[class] = set
        end
    end
end
local CapRestricted = {}
for _, c in ipairs(words([[BrowserService MessageBusService HttpService HttpRbxApiService OpenCloudService ScriptContext
ScriptProfilerService SafetyService LoginService PermissionsService LinkingService AccountService ExperienceAuthService WebViewService]])) do
    CapRestricted[c] = true
end
local function malBlocked(class)
    return options.MaliciousNamecalls.Enabled and (cc() or ((not hasCC and not hasGCS) and CapRestricted[class]))
end

if options.MaliciousNamecalls.Enabled then
    for class, methods in pairs(MalNC) do
        local s = class == "DataModel" and game or svc(class)
        if s then
            for m in pairs(methods) do
                local build = function(getOld)
                    return function(...)
                        if malBlocked(class) then block("malicious", class .. "." .. m) return nil end
                        return getOld()(...)
                    end
                end
                local f = getMember(s, m)
                hookFn(f, "mal:" .. class .. "." .. m, build)
                local fl = getMember(s, lowerFirst(m))
                if type(fl) == "function" and fl ~= f then hookFn(fl, "mal:" .. class .. "." .. lowerFirst(m), build) end
            end
        end
    end
end

-- ============================================================ GAME RULES / MM2 CLICK GUARD / REMOTES / CHAT ============================================================
local PlaceRules = {
    [9551640993] = { opt = "MiningSim", path = { "Events", "ConfirmTrade" }, method = "FireServer", names = { "ConfirmTrade", "AcceptTrade", "AddToTrade", "SendTrade" } },
    [1537690962] = { opt = "BeeSwarm", path = { "Events", "ConstructHiveCellFromEgg" }, method = "InvokeServer" },
    [8737899170] = { opt = "PetSim99", path = { "Network", "Mailbox: Send" }, method = "InvokeServer", names = { "Trading:", "Booths: Create", "Booths: Edit", "Bank" } },
    [126884695634066] = { opt = "GrowGarden", names = { "Trade", "Gift" } },
    [15532962292] = { opt = "SolsRNG", names = { "Trade" } },
    [142823291] = { opt = "MM2TradeProtection", names = { "Trade", "OfferItem", "AcceptTrade", "CompleteTrade", "SendRequest" } },
}
local UniverseRules = {
    [3317771874] = { opt = "PetSim99", path = { "Network", "Mailbox: Send" }, method = "InvokeServer", names = { "Trading:", "Booths: Create", "Booths: Edit", "Bank" } },
    [5361032378] = { opt = "SolsRNG", names = { "Trade" } },
    [66654135] = { opt = "MM2TradeProtection", names = { "Trade", "OfferItem", "AcceptTrade", "CompleteTrade", "SendRequest" } },
}
local ThisRule
do
    local proto = PlaceRules[PlaceId] or UniverseRules[GameId]
    if proto then ThisRule = { opt = proto.opt, names = proto.names, method = proto.method, path = proto.path } end
end
local isMM2 = (GameId == 66654135 or PlaceId == 142823291)
local lastManualTradeClick = 0

local function isTradeUiActive()
    if not LocalPlayer then return false end
    local ok, res = pcall(function()
        local pg = LocalPlayer:FindFirstChildOfClass("PlayerGui")
        if not pg then return false end
        for _, guiName in ipairs({ "TradeGUI", "TradeGUI_Phone", "Trading", "Trade" }) do
            local g = pg:FindFirstChild(guiName)
            if g and g:IsA("ScreenGui") and g.Enabled then return true end
        end
        return false
    end)
    return ok and res == true
end

if UserInputService and (ThisRule or options.VirtualInputProtect) then
    pcall(function()
        local conn = UserInputService.InputBegan:Connect(function(input)
            if typeof(input) ~= "Instance" then return end
            local ut = input.UserInputType
            if ut == Enum.UserInputType.MouseButton1 or ut == Enum.UserInputType.Touch then
                if isTradeUiActive() then
                    lastManualTradeClick = clockFn()
                end
            end
        end)
        if conn then ProtectedSignals[UserInputService.InputBegan] = true end
    end)
end

local CHAT_REMOTE = "ReplicatedStorage.DefaultChatSystemChatEvents.SayMessageRequest"
local LegacyChat = false
if TextChatService then pcall(function() LegacyChat = TextChatService.ChatVersion == Enum.ChatVersion.LegacyChatService end) end
local SayMessageRequest, ChatBar
local Tracked = {}

local function track(inst, method, reason)
    if typeof(inst) ~= "Instance" then return end
    if #Tracked >= 250 then
        for i = #Tracked, 1, -1 do
            local okP, p = pcall(function() return Tracked[i].inst.Parent end)
            if not okP or p == nil then tblRemove(Tracked, i) end
        end
        if #Tracked >= 250 then return end
    end
    for _, e in ipairs(Tracked) do if sameInst(e.inst, inst) then return end end
    Tracked[#Tracked + 1] = { inst = inst, method = method, reason = reason }
end
local function ruleReason(inst)
    local r = ThisRule
    if not r then return nil end
    local okF, full = pcall(function() return inst:GetFullName() end)
    if not okF then full = nil end
    if r.path and full == "ReplicatedStorage." .. tblConcat(r.path, ".") then return r.opt, true end
    if r.names then
        local okN, nm = pcall(function() return inst.Name end)
        local low1 = (okN and type(nm) == "string") and strLower(nm) or ""
        local low2 = type(full) == "string" and strLower(full) or ""
        for _, n in ipairs(r.names) do
            local nl = strLower(n)
            if (low1 ~= "" and strFind(low1, nl, 1, true)) or (low2 ~= "" and strFind(low2, nl, 1, true)) then
                return r.opt .. ":" .. (okN and nm or "remote"), false
            end
        end
    end
    return nil
end

local function remoteBlocked(self, U, fromExec)
    if options.ChatBan.Enabled and U == "FireServer" and fromExec then
        if SayMessageRequest and sameInst(self, SayMessageRequest) then return "SayMessageRequest" end
        local ok, full = pcall(function() return self:GetFullName() end)
        if ok and full == CHAT_REMOTE then SayMessageRequest = self return "SayMessageRequest" end
    end
    local r = ThisRule
    if not (r and options[r.opt]) or (U ~= "FireServer" and U ~= "InvokeServer") then return nil end
    if not fromExec then
        -- В MM2 дополнительно проверяем, не вызван ли OfferItem / AcceptTrade / CompleteTrade без реального клика
        if isMM2 and options.MM2TradeProtection and U == "FireServer" then
            local okN, nm = pcall(function() return self.Name end)
            if okN and (nm == "CompleteTrade") then
                return "MM2:CompleteTrade_blocked"
            elseif okN and (nm == "OfferItem" or nm == "AcceptTrade") and isTradeUiActive() then
                if clockFn() - lastManualTradeClick > 3.0 then
                    return "MM2:" .. nm .. "_without_click"
                end
            end
        end
        return nil
    end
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
        if obj.Name == "ChatBar" and strFind(full, "ChatBarParentFrame", 1, true) then return true end
        return options.ChatBan.NewChat and strFind(full, "ExperienceChat", 1, true) ~= nil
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
    local f, fl = getMember(inst, method), getMember(inst, lowerFirst(method))
    pcall(function() inst:Destroy() end)
    local build = function(getOld)
        return function(self, ...)
            local why = remoteBlocked(self, method, cc())
            if why then block("remote", why) return end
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

-- ============================================================ VIRTUAL INPUT / IDENTITY / ACTOR GUARDS (LATTE) ============================================================
if options.VirtualInputProtect then
    local vimMethods = words("SendMouseButtonEvent SendTouchEvent SendMouseMoveEvent SendKeyEvent")
    local vuMethods = words("Button1Down Button1Up ClickButton1")
    for _, pair in ipairs({ { "VirtualInputManager", vimMethods }, { "VirtualUser", vuMethods } }) do
        local s = svc(pair[1])
        if s then
            for _, m in ipairs(pair[2]) do
                local f = getMember(s, m)
                if type(f) == "function" then
                    hookFn(f, "vinput:" .. pair[1] .. "." .. m, function(getOld)
                        return function(self, ...)
                            if isTradeUiActive() and cc() then
                                block("VirtualInput", pair[1] .. "." .. m)
                                return nil
                            end
                            return getOld()(self, ...)
                        end
                    end)
                end
            end
        end
    end
    for _, nm in ipairs(words("mouse1click mouse1press mouse1release mousemoveabs mousemoverel")) do
        local fn = execGet(nm, "function")
        if fn then
            hookFn(fn, "vinput:" .. nm, function(getOld)
                return function(...)
                    if isTradeUiActive() then
                        block("VirtualInput", nm)
                        return nil
                    end
                    return getOld()(...)
                end
            end, nil, nm)
        end
    end
    for _, nm in ipairs(words("firesignal replicatesignal")) do
        local fn = execGet(nm, "function")
        if fn then
            hookFn(fn, "vinput:" .. nm, function(getOld)
                return function(sig, ...)
                    if ProtectedSignals[sig] or (isTradeUiActive() and cc()) then
                        block("SignalSpoof", nm .. " during trade")
                        return nil
                    end
                    return getOld()(sig, ...)
                end
            end, nil, nm)
        end
    end
    for _, nm in ipairs(words("setthreadidentity setidentity setthreadcontext")) do
        local fn = execGet(nm, "function")
        if fn then
            hookFn(fn, "identity:" .. nm, function(getOld)
                return function(...)
                    if isTradeUiActive() and cc() then
                        block("IdentitySpoof", nm .. " during trade")
                        return nil
                    end
                    return getOld()(...)
                end
            end, nil, nm)
        end
    end
end

if options.ActorProtect then
    for _, nm in ipairs(words("run_on_actor run_on_thread")) do
        local fn = execGet(nm, "function")
        if fn then
            hookFn(fn, "actor:" .. nm, function()
                return function(...)
                    block("ActorBypass", nm .. " blocked")
                    return nil
                end
            end, nil, nm)
        end
    end
    for _, ns in ipairs({ "raknet", "rnet" }) do
        local t = execGet(ns, "table")
        if t then
            for _, m in ipairs(words("send send_packet send_raw add_send_hook")) do
                if type(t[m]) == "function" then
                    hookFn(t[m], ns .. "." .. m, function(getOld)
                        return function(...)
                            if isTradeUiActive() and cc() then
                                block("RakNet", ns .. "." .. m .. " during trade")
                                return nil
                            end
                            return getOld()(...)
                        end
                    end, t, m)
                end
            end
        end
    end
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
    if LocalPlayer then installAntiKick(LocalPlayer)
    elseif Players then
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
for _, set in pairs(MalNC) do for m in pairs(set) do Watch[m] = true end end
for n in pairs(FallbackClass) do Watch[n] = true end
if options.AntiKick then Watch.Kick = true end
if ThisRule or options.ChatBan.Enabled then Watch.FireServer, Watch.InvokeServer = true, true end
if options.ChatBan.Enabled then Watch.SendAsync, Watch.CaptureFocus = true, true end
if options.JSONSecretProtect then Watch.JSONEncode = true end
if options.TeleportDataProtect then
    Watch.Teleport, Watch.TeleportToPlaceInstance, Watch.TeleportAsync, Watch.SetTeleportData = true, true, true, true
end
if options.VirtualInputProtect then
    for _, m in ipairs(words("SendMouseButtonEvent SendTouchEvent SendMouseMoveEvent SendKeyEvent Button1Down Button1Up ClickButton1")) do
        Watch[m] = true
    end
end
local WatchIndex = {}
for k in pairs(Watch) do WatchIndex[k] = true WatchIndex[lowerFirst(k)] = true end

local oldNC, oldIndex
local Norm, normCount = {}, 0
local function normMethod(m)
    local u = Norm[m]
    if u then return u end
    u = upperFirst(m)
    if normCount < 1024 then
        Norm[m] = u
        normCount = normCount + 1
    end
    return u
end

local function ncHook(self, ...)
    local method = Raw.getnc()
    if not method then return oldNC(self, ...) end
    local U = normMethod(method)
    if not Watch[U] or typeof(self) ~= "Instance" then return oldNC(self, ...) end
    local okCls, cls = pcall(function() return self.ClassName end)
    if not okCls or type(cls) ~= "string" then Raw.setnc(method) return oldNC(self, ...) end
    if FallbackClass[U] and cls == FallbackClass[U] then
        return runGuarded(U, function(...)
            local co = coRunning()
            ncActive[co] = true
            Raw.setnc(method)
            local res = pack(pcall(oldNC, ...))
            ncActive[co] = nil
            if not res[1] then error(res[2], 0) end
            return unpackFn(res, 2, res.n)
        end, self, ...)
    end
    if options.AntiKick and U == "Kick" and isLocalPlayer(self) then block("AntiKick", "kick attempt") return nil end
    if options.JSONSecretProtect and U == "JSONEncode" and cls == "HttpService" then
        Raw.setnc(method)
        local out = oldNC(self, ...)
        if type(out) == "string" and scanSecret(out) then block("JSONEncode", "secret_in_json") return "{}" end
        return out
    end
    if options.TeleportDataProtect and cls == "TeleportService" and (U == "Teleport" or U == "TeleportToPlaceInstance" or U == "TeleportAsync") then
        if tpHasSecret(pack(...)) then block("TeleportData", U .. " secret") return nil end
    end
    if options.TeleportDataProtect and U == "SetTeleportData" and cls == "TeleportOptions" then
        if tpHasSecret(pack(...)) then block("TeleportData", "SetTeleportData secret") return nil end
    end
    local fromExec = cc()
    if options.VirtualInputProtect and fromExec and (cls == "VirtualInputManager" or cls == "VirtualUser") and isTradeUiActive() then
        block("VirtualInput", cls .. ":" .. U)
        return nil
    end
    if fromExec or ((not hasCC and not hasGCS) and CapRestricted[cls]) then
        local m = MalNC[cls]
        if options.MaliciousNamecalls.Enabled and m and m[U] then block("namecall", cls .. ":" .. U) return nil end
    end
    if U == "FireServer" or U == "InvokeServer" then
        local why = remoteBlocked(self, U, fromExec)
        if why then block("remote", why) return nil end
    elseif fromExec then
        local why = chatBlocked(U, self, cls)
        if why then block("chat", why) return nil end
    end
    Raw.setnc(method)
    return oldNC(self, ...)
end
Shield[ncHook] = true
local ncWrapped = Raw.newcclosure(ncHook)
Shield[ncWrapped], Protected[ncHook], Protected[ncWrapped] = true, true, true
if Raw.hookmetamethod and Raw.getnc then
    local ok, ref = pcall(Raw.hookmetamethod, game, "__namecall", ncWrapped)
    if ok and type(ref) == "function" then oldNC = ref OrigRefs[ref] = true end
end
Status.Hooks["__namecall"] = oldNC and "OK" or "FAIL"

local idxWrapped
if options.IndexProtect and Raw.hookmetamethod then
    local IndexWrapped = rawSetmt({}, { __mode = "k" })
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
        elseif options.JSONSecretProtect and U == "JSONEncode" and cls == "HttpService" then
            inner = function(s, v, ...)
                local out = val(s, v, ...)
                if type(out) == "string" and scanSecret(out) then block("JSONEncode", "secret_in_json") return "{}" end
                return out
            end
        elseif options.TeleportDataProtect and cls == "TeleportService" and (U == "Teleport" or U == "TeleportToPlaceInstance" or U == "TeleportAsync") then
            inner = function(s, ...)
                if tpHasSecret(pack(...)) then block("TeleportData", U .. " secret") return end
                return val(s, ...)
            end
        elseif options.TeleportDataProtect and U == "SetTeleportData" and cls == "TeleportOptions" then
            inner = function(s, data, ...)
                if tpHasSecret(pack(data)) then block("TeleportData", "SetTeleportData secret") return end
                return val(s, data, ...)
            end
        elseif options.VirtualInputProtect and (cls == "VirtualInputManager" or cls == "VirtualUser") then
            inner = function(s, ...)
                if cc() and isTradeUiActive() then block("VirtualInput", cls .. "." .. U) return end
                return val(s, ...)
            end
        elseif (U == "FireServer" or U == "InvokeServer") and (cls == "RemoteEvent" or cls == "UnreliableRemoteEvent" or cls == "RemoteFunction") then
            inner = function(s, ...)
                local why = remoteBlocked(s, U, cc())
                if why then block("remote", why) return end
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
        if wrapCount > 512 then IndexWrapped = rawSetmt({}, { __mode = "k" }) wrapCount = 1 end
        IndexWrapped[val] = w
        return w
    end
    local function idxHook(self, key)
        if type(key) ~= "string" or not WatchIndex[key] or typeof(self) ~= "Instance" then return oldIndex(self, key) end
        local val = oldIndex(self, key)
        if type(val) ~= "function" or isProtected(val) or Shield[val] then return val end
        local okC, cls = pcall(function() return self.ClassName end)
        if not okC or type(cls) ~= "string" then return val end
        return makeIndexWrapper(val, cls, normMethod(key))
    end
    Shield[idxHook] = true
    idxWrapped = Raw.newcclosure(idxHook)
    Shield[idxWrapped], Protected[idxHook], Protected[idxWrapped] = true, true, true
    local ok, ref = pcall(Raw.hookmetamethod, game, "__index", idxWrapped)
    if ok and type(ref) == "function" then oldIndex = ref OrigRefs[ref] = true end
    Status.Hooks["__index"] = oldIndex and "OK" or "FAIL"
end

-- ============================================================ ASYNC: REMOTE SCAN / CHAT / PET SIM X ============================================================
local function scanRemote(inst)
    if typeof(inst) ~= "Instance" then return end
    local ok, isRem = pcall(function() return inst:IsA("RemoteEvent") or inst:IsA("UnreliableRemoteEvent") or inst:IsA("RemoteFunction") end)
    if not (ok and isRem) then return end
    local okF, full = pcall(function() return inst:GetFullName() end)
    if okF and full == CHAT_REMOTE then SayMessageRequest = inst return end
    local reason, byPath = ruleReason(inst)
    if reason then track(inst, byPath and ThisRule.method or nil, reason) end
end
if ReplicatedStorage then
    local t1 = taskSpawn(function()
        ProtectedThreads[coRunning()] = true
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
            if not ok then options.Output("[MS-ULTIMATE:WARN] Не найден remote " .. tblConcat(ThisRule.path, ".")) end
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
    if type(t1) == "thread" then ProtectedThreads[t1] = true end
end

if GameId == 2316994223 and options.PetSim.Enabled and ReplicatedStorage then
    local t2 = taskSpawn(function()
        ProtectedThreads[coRunning()] = true
        pcall(function()
            local Net = require(ReplicatedStorage:WaitForChild("Library", 10):WaitForChild("Client", 5):WaitForChild("Network", 5))
            local function psxReason(tag, a1, a2)
                local name = type(a1) == "string" and a1 or (type(a2) == "string" and a2 or nil)
                if not name then return nil end
                local low = strLower(name)
                if (name == "Invite To Bank" or strFind(low, "bank", 1, true)) and options.PetSim.Bank then return tag .. ":bank" end
                if (name == "Send Mail" or strFind(low, "mail", 1, true)) and options.PetSim.Mail then return tag .. ":mail" end
                if strFind(low, "trade", 1, true) and options.PetSim.Trade then return tag .. ":trade:" .. name end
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
    if type(t2) == "thread" then ProtectedThreads[t2] = true end
end

-- ============================================================ ANTI-UNHOOK / ANTI-TAMPER ============================================================
for _, fn in ipairs({ internal, hookFn, block, runGuarded, httpGuard, remoteBlocked, track, slotGet, slotSet, safeWrite }) do Shield[fn] = true end
for _, prim in pairs(Raw) do if type(prim) == "function" then Protected[prim], OrigRefs[prim] = true, true end end
for _, prim in ipairs({
    rawType, rawTypeof, rawPcall, rawXpcall, rawTostring, rawTonumber, rawRawget, rawRawset,
    rawGetmt, rawSetmt, rawPairs, rawIpairs, rawNext, rawSelect, rawError,
    type, typeof, pcall, xpcall, tostring, tonumber, rawget, rawset, pairs, ipairs, next, select, error,
    clockFn, timeFn, coRunning, strLower, strUpper, strFind, strMatch, strGmatch, strGsub,
    strSub, strChar, strByte, strReverse, strFormat, tblConcat, tblInsert, tblRemove, tblClear, tblFreeze,
    taskWait, taskSpawn, taskDefer, dbgInfo,
    os.clock, os.time, coroutine.running,
    string.lower, string.upper, string.find, string.match, string.gmatch, string.gsub, string.sub,
    string.char, string.byte, string.reverse, string.format,
    table.concat, table.insert, table.remove, task.wait, task.spawn, task.defer,
}) do
    if type(prim) == "function" then Protected[prim], OrigRefs[prim] = true, true end
end
for _, gName in ipairs(words("checkcaller getcallingscript getnamecallmethod setnamecallmethod newcclosure cloneref")) do
    local gf = execGet(gName, "function")
    if gf then Protected[gf] = true end
end

local ReqNames = {}
for _, r in ipairs(ReqActive) do ReqNames[#ReqNames + 1] = r.name end
local HttpNames = words("game.HttpGet game.HttpGetAsync game.HttpPost game.HttpPostAsync game.GetObjects HttpService.GetAsync HttpService.PostAsync HttpService.RequestAsync")

if options.AntiUnhook then
    local gameMT
    if Raw.getrawmetatable then
        local ok, mt = internal(Raw.getrawmetatable, game)
        if ok and type(mt) == "table" then gameMT = mt ProtectedMT[mt] = true end
    end
    local function isProtectedObjMT(obj)
        if typeof(obj) == "Instance" then return true end
        if Raw.getrawmetatable then
            local ok, mt = internal(Raw.getrawmetatable, obj)
            if ok and type(mt) == "table" and ProtectedMT[mt] then return true end
        end
        return false
    end
    local ncSlot, idxSlot
    if gameMT then
        if oldNC then local ok, s = pcall(function() return gameMT.__namecall end) if ok and type(s) == "function" then ncSlot = s Protected[s], OrigRefs[s] = true, true end end
        if oldIndex then local ok, s = pcall(function() return gameMT.__index end) if ok and type(s) == "function" then idxSlot = s Protected[s], OrigRefs[s] = true, true end end
    end

    local function guard(name, handler, tbl, key)
        local fn = tbl and tbl[key] or execGet(name, "function")
        if type(fn) ~= "function" or isProtected(fn) then return end
        hookFn(fn, "anti_unhook:" .. name, function(getOld) return function(...) return handler(getOld(), ...) end end, tbl, tbl and key or name)
    end
    local function onHook(old, target, ...)
        if isBypass() then return old(target, ...) end
        if isShieldFn(target) or OrigRefs[target] then block("AntiUnhook", "hookfunction on protected function") return target end
        return old(target, ...)
    end
    local function onRestore(old, target, ...)
        if not isBypass() and isShieldFn(target) then block("AntiUnhook", "restorefunction on protected function") return end
        return old(target, ...)
    end
    local function onClone(old, target, ...)
        if isBypass() then return old(target, ...) end
        if OrigRefs[target] or (Shield[target] and not isProtected(target)) then block("AntiUnhook", "clonefunction on internal closure") return target end
        if isProtected(target) then return target end
        return old(target, ...)
    end
    local function onGetMT(old, obj, ...)
        if isBypass() or not options.BlockRawMetatable or typeof(obj) ~= "Instance" then return old(obj, ...) end
        local mt = old(obj, ...)
        if type(mt) == "table" then return shallowClone(mt) end
        return mt
    end
    local function onSetMT(old, obj, mt, ...)
        if not isBypass() and isProtectedObjMT(obj) then block("AntiUnhook", "setmetatable on protected object") return obj end
        return old(obj, mt, ...)
    end
    local function onSetRO(old, tbl, val, ...)
        if not isBypass() and ProtectedMT[tbl] and val == false then block("AntiUnhook", "setreadonly(protected_mt, false)") return end
        return old(tbl, val, ...)
    end
    local function onMakeWritable(old, tbl, ...)
        if not isBypass() and ProtectedMT[tbl] then block("AntiUnhook", "make_writeable(protected_mt)") return end
        return old(tbl, ...)
    end
    local function onGetEmpty(old, fn, ...) if not isBypass() and isShieldFn(fn) then return {} end return old(fn, ...) end
    local function onGetNil(old, fn, ...) if not isBypass() and isShieldFn(fn) then return nil end return old(fn, ...) end
    local function onSetter(kind)
        return function(old, fn, ...)
            if not isBypass() and isShieldFn(fn) then block("AntiUnhook", kind .. " on protected function") return end
            return old(fn, ...)
        end
    end
    local function onHookMeta(old, obj, method, ...)
        if not isBypass() and isProtectedObjMT(obj) and (method == "__namecall" or method == "__index" or method == "__newindex") then
            block("AntiUnhook", "hookmetamethod(" .. tostring(method) .. ")")
            return function() end
        end
        return old(obj, method, ...)
    end

    for _, nm in ipairs(words("hookfunction hookfunc replaceclosure replacefunction replace_closure detour_function detourfunction")) do guard(nm, onHook) end
    for _, nm in ipairs(words("restorefunction restorefunc unhookfunction unhookfunc")) do guard(nm, onRestore) end
    for _, nm in ipairs(words("clonefunction clonefunc")) do guard(nm, onClone) end
    guard("getrawmetatable", onGetMT)
    guard("setrawmetatable", onSetMT)
    guard("setfenv", onSetter("setfenv"))
    for _, nm in ipairs(words("setreadonly set_read_only set_readonly make_readonly")) do guard(nm, onSetRO) end
    for _, nm in ipairs(words("make_writeable make_writable")) do guard(nm, onMakeWritable) end
    for _, nm in ipairs(words("hookmetamethod hookmeta hook_metamethod")) do guard(nm, onHookMeta) end

    if type(task) == "table" and type(task.cancel) == "function" then
        guard("task.cancel", function(old, th, ...)
            if not isBypass() and type(th) == "thread" and ProtectedThreads[th] then
                block("AntiTamper", "task.cancel on protected thread")
                return
            end
            return old(th, ...)
        end, task, "cancel")
    end
    if type(coroutine) == "table" and type(coroutine.close) == "function" then
        guard("coroutine.close", function(old, th, ...)
            if not isBypass() and type(th) == "thread" and ProtectedThreads[th] then
                block("AntiTamper", "coroutine.close on protected thread")
                return false, "protected-thread"
            end
            return old(th, ...)
        end, coroutine, "close")
    end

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

    local Internal = { [Protected] = true, [Shield] = true, [OrigRefs] = true, [ProtectedMT] = true, [ProtectedThreads] = true,
        [ProtectedSignals] = true, [Hooked] = true, [Fallbacks] = true, [Status] = true, [Log] = true, [options] = true,
        [Trusted] = true, [MeowShield] = true, [Raw] = true, [Tracked] = true, [MalNC] = true, [Watch] = true,
        [WatchIndex] = true, [bypassThreads] = true, [Norm] = true }
    for _, t in ipairs(P.internalTables) do Internal[t] = true end
    local function hidden(v)
        local tv = type(v)
        if tv == "function" then return OrigRefs[v] == true or (Shield[v] == true and not isProtected(v)) end
        if tv == "table" then return Internal[v] == true or ProtectedMT[v] == true end
        if tv == "thread" then return ProtectedThreads[v] == true end
        return false
    end
    guard("getgc", function(old, inclTables, ...)
        local list = old(inclTables, ...)
        if isBypass() or type(list) ~= "table" then return list end
        local out, n = {}, 0
        for i = 1, #list do if not hidden(list[i]) then n = n + 1 out[n] = list[i] end end
        return out
    end)
    guard("filtergc", function(old, ftype, fopts, returnOne, ...)
        local res = old(ftype, fopts, returnOne, ...)
        if isBypass() then return res end
        if returnOne then
            if res == nil or not hidden(res) then return res end
            local all = old(ftype, fopts, false, ...)
            if type(all) == "table" then for i = 1, #all do if not hidden(all[i]) then return all[i] end end end
            return nil
        end
        if type(res) ~= "table" then return res end
        local out, n = {}, 0
        for i = 1, #res do if not hidden(res[i]) then n = n + 1 out[n] = res[i] end end
        return out
    end)
    guard("getreg", function(old, ...)
        local reg = old(...)
        if isBypass() or type(reg) ~= "table" then return reg end
        local out = {}
        for k, v in pairs(reg) do if not hidden(v) and not hidden(k) then out[k] = v end end
        return out
    end)

    local CanaryUrl = strFormat("https://webhook.ms-%06x%06x.invalid/c", math.floor(clockFn() * 1000) % 0xFFFFFF, math.random(0, 0xFFFFFF))
    local attempts, lastFix, gaveUp = 0, -1e9, false
    local function withCanary(fn)
        local co = coRunning()
        canaryThreads[co] = true
        local ok, r = pcall(fn)
        canaryThreads[co] = nil
        return ok, r
    end
    local function canaryNamecall() if not oldNC then return nil end local ok, r = withCanary(function() return game:HttpGet(CanaryUrl) end) return ok and r == "" end
    local function canaryDot()
        local e = Hooked["game.HttpGet"]
        if not (e or oldIndex) then return nil end
        if e then local ok, r = withCanary(function() return e.target(game, CanaryUrl) end) if not (ok and r == "") then return false end end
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
        local now = clockFn()
        if gaveUp or now - lastFix < 30 then return false end
        lastFix = now
        attempts = attempts + 1
        if attempts > 3 then
            gaveUp = true
            options.Output("[MS-ULTIMATE:ERROR] AntiTamper: восстановление не помогает")
            return false
        end
        block("AntiTamper", why .. " (попытка " .. attempts .. ")")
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
    local wt = taskSpawn(function()
        ProtectedThreads[coRunning()] = true
        local failNC, failH, failR = 0, 0, 0
        while taskWait(5) do
            pcall(function()
                if gameMT and ncSlot then local ok, cur = pcall(function() return gameMT.__namecall end) if ok and cur ~= ncSlot then safeWrite(gameMT, "__namecall", ncSlot) end end
                if gameMT and idxSlot then local ok, cur = pcall(function() return gameMT.__index end) if ok and cur ~= idxSlot then safeWrite(gameMT, "__index", idxSlot) end end
                for _, e in pairs(Fallbacks) do if slotGet(e.tbl, e.key) ~= e.wrap then slotSet(e.tbl, e.key, e.wrap) end end
                local nc, h, r = canaryNamecall(), canaryDot(), canaryRequest()
                failNC = nc == false and failNC + 1 or (nc and 0 or failNC)
                failH = h == false and failH + 1 or (h and 0 or failH)
                failR = r == false and failR + 1 or (r and 0 or failR)
                if failNC >= 2 and Raw.hookmetamethod and Raw.getnc and budget("__namecall") then
                    failNC = 0
                    local ok, ref = internal(Raw.hookmetamethod, game, "__namecall", ncWrapped)
                    if ok and type(ref) == "function" and ref ~= ncWrapped and ref ~= ncHook and ref ~= ncSlot then oldNC = ref OrigRefs[ref] = true end
                end
                if failH >= 2 then failH = 0 rehook(HttpNames, "HTTP") end
                if failR >= 2 then failR = 0 rehook(ReqNames, "request") end
                if nc ~= false and h ~= false and r ~= false and attempts > 0 and clockFn() - lastFix > 60 then attempts, gaveUp = 0, false end
            end)
        end
    end)
    if type(wt) == "thread" then ProtectedThreads[wt] = true end
end

-- ============================================================ SELF-TEST / API ============================================================
local function summary()
    local live = Status.Live or {}
    local function f(v) return v == true and "PASS" or (v == false and "FAIL" or "n/a") end
    local ok, fail, mal = 0, 0, 0
    for k, v in pairs(Status.Hooks) do
        if strSub(k, 1, 4) == "mal:" then if v ~= "FAIL" then mal = mal + 1 end
        elseif v == "FAIL" then fail = fail + 1 else ok = ok + 1 end
    end
    local st = Status.SelfTest or { pass = 0, total = 0 }
    return strFormat("hooks %d ok/%d fail (+%d mal) | selftest %d/%d | live: req=%s body=%s get=%s dot=%s | cc=%s",
        ok, fail, mal, st.pass, st.total, f(live.request), f(live.body), f(live.httpget), f(live.httpdot), tostring(hasCC))
end
local function RunSelfTest()
    local pass, total, fails = P.RunSelfTest()
    Status.SelfTest = { pass = pass, total = total, fails = fails }
    print(strFormat("[MS-ULTIMATE:SELFTEST] %d/%d - %s%s", pass, total, pass == total and "PASS" or "FAIL", #fails > 0 and (" | " .. tblConcat(fails, "; ")) or ""))
    return pass == total
end
local function RunLiveTests()
    local lt = taskSpawn(function()
        ProtectedThreads[coRunning()] = true
        local co = coRunning()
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
        print("[MeowShield Ultimate] " .. s)
        Notify("MeowShield Ultimate", "Топ-1 защита активна!\n" .. s, 12)
    end)
    if type(lt) == "thread" then ProtectedThreads[lt] = true end
end

local selfOk = RunSelfTest()
RunLiveTests()

MeowShield.Loaded = true
MeowShield.Version = "Ultimate (X Ultra + Latte Hardened)"
MeowShield.Trusted = function() return shallowClone(Trusted) end
MeowShield.Options = function() return plainCopy(options) end
MeowShield.Status = function() return plainCopy(Status) end
MeowShield.Log = function() return plainCopy(Log) end
MeowShield.Classify = classify
MeowShield.Check = check
MeowShield.ScanSource = ScanSource
MeowShield.Test = RunSelfTest
MeowShield.Summary = summary
if options.LockConfig then
    configLocked = true
    pcall(tblFreeze, MeowShield)
end
if options.ExposeAPI then genv.MeowShield = MeowShield end
if not selfOk then options.Output("[MS-ULTIMATE:ERROR] самотест не прошёл") end
return MeowShield

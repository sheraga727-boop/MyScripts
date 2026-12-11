```lua
-- MeowShield x_1.0 (Флагманская линейка)
-- ============================================================
-- ФЛАГМАНСКИЙ АНТИ-СТИЛЕР ДЛЯ DELTA EXECUTOR И ПК-ЭКЗЕКУТОРОВ
--   1. Полная блокировка кражи .ROBLOSECURITY / куки / токенов / паролей
--      (plain, URL, Double-URL, Hex, Base64, Base64URL, Double-Base64, Reversed,
--      \xXX/\u00XX/\ddd, Luau buffer) в HTTP, заголовках, буфере обмена, WebSocket,
--      HttpGet, loadstring и файлах.
--   2. Защита от слива на Discord-вебхуки, Telegram-ботов, туннели (ngrok,
--      trycloudflare, pipedream, localtunnel, serveo, pinggy, oast, ntfy и др.)
--      и сырые IP (вкл. hex/octal/short IP, IPv4-mapped IPv6, обходы userinfo).
--   3. Усиленная защита MM2 (все режимы: PlaceId + UniverseId 66654135, трейды,
--      офферы, запросы, гифты + анти-переименование через compareinstances),
--      Pet Sim X/99 (вкл. Mailbox/Clan/Gift), Adopt Me, Blox Fruits, Fisch,
--      Mining Sim, Bee Swarm, Grow a Garden, Sols RNG.
--   4. Полная защита аккаунта: блокировка Roblox Auth/Account/Billing API,
--      покупок за Robux, чтения локальных файлов/куки/браузеров и записи в autoexec,
--      защита от бана чата (Legacy + NewChat + Players:Chat + ReleaseFocus),
--      блокировка вредоносных сервисов и подгрузки стилеров при телепорте.
--   5. Умный AntiUnhook + AntiTamper + защита getgc/filtergc/getreg:
--      обычные хабы и скрипты запускаются и работают стабильно, но снять
--      или обойти MeowShield невозможно.
--
-- ПРИМЕЧАНИЕ: Грузите MeowShield x_1.0 ПЕРВЫМ (в папку autoexec)!
-- ============================================================

if not game:IsLoaded() then game.Loaded:Wait() end

local genv = (getgenv and getgenv()) or _G
if genv.__MeowShield then
    warn("[MeowShield x_1.0] уже загружен, повторный запуск пропущен")
    return
end

-- ============================================================
-- CAPABILITIES & PRIMITIVES SNAPSHOT
-- ============================================================
local rawClonefn = type(clonefunction) == "function" and clonefunction or nil
local function safeClone(fn)
    if type(fn) ~= "function" then return fn end
    if rawClonefn then
        local ok, cloned = pcall(rawClonefn, fn)
        if ok and type(cloned) == "function" then return cloned end
    end
    return fn
end

local Raw = {
    clonefunction    = rawClonefn,
    newcclosure      = safeClone(newcclosure) or function(f) return f end,
    iscclosure       = safeClone(iscclosure),
    cloneref         = safeClone(cloneref) or function(x) return x end,
    setnc            = safeClone(setnamecallmethod) or function() end,
    getnc            = safeClone(getnamecallmethod),
    checkcaller      = safeClone(checkcaller),
    getcallingscript = safeClone(getcallingscript),
    hookfunction     = safeClone(hookfunction or hookfunc or replaceclosure or replace_closure or detour_function or replacefunction),
    restorefunction  = safeClone(restorefunction or restorefunc or unhookfunction or unhookfunc),
    setreadonly      = safeClone(setreadonly or set_read_only),
    isreadonly       = safeClone(isreadonly),
    getrawmetatable  = safeClone(getrawmetatable),
    setrawmetatable  = safeClone(setrawmetatable),
    hookmetamethod   = safeClone(hookmetamethod),
    compareinstances = safeClone(compareinstances),
    makeWriteable    = safeClone(make_writeable or make_writable),
    bufToStr         = (type(buffer) == "table" and type(buffer.tostring) == "function") and buffer.tostring or nil,
    bufFromStr       = (type(buffer) == "table" and type(buffer.fromstring) == "function") and buffer.fromstring or nil,
}

local hasCC = type(Raw.checkcaller) == "function"
local hasGCS = type(Raw.getcallingscript) == "function"
local function cc()
    if hasCC then
        local ok, res = pcall(Raw.checkcaller)
        if ok and type(res) == "boolean" then return res end
    end
    if hasGCS then
        local ok, scr = pcall(Raw.getcallingscript)
        if ok then return scr == nil end
    end
    return false
end

local env0 = getfenv and getfenv(0)
local freezeTbl = type(table.freeze) == "function" and table.freeze or function(t) return t end

-- ============================================================
-- CONFIG
-- ============================================================
local options = {
    SilentMode = false,
    TrustedOnly = false,
    BlockRawIP = true,
    ExposeAPI = false,

    BodyScan              = true,
    BlockBase64Blob       = true,
    ScanLoadstring        = true,
    ScanHttpGet           = true,
    ScanTeleportQueue     = true,
    BlockAllTeleportQueue = false,
    ClipboardProtect      = true,
    FileAccess            = true,
    WebSocketProtect      = true,
    AntiUnhook            = true,
    IndexProtect          = true,
    AutoJoin              = true,

    AntiKick          = true,
    WebhookPayback    = false,
    BlockRawMetatable = false,

    AntiApi            = { Enabled = true, Strict = false },
    MaliciousNamecalls = { Enabled = true },
    ChatBan            = { Enabled = true, Slash = true, NewChat = true },
    PetSim             = { Enabled = true, Bank = true, Mail = true, Trade = true },

    PetSim99 = true,
    MiningSim = true,
    BeeSwarm = true,
    GrowGarden = true,
    SolsRNG = true,
    MM2TradeProtection = true,
    AdoptMe = true,
    BloxFruits = true,
    Fisch = true,

    Output = warn,
}

local MeowShield = { Trusted = {} }
local parseUrl
local function normHost(h)
    if type(h) ~= "string" then return "" end
    local s = (h:lower():gsub("^%s+", ""):gsub("%s+$", ""))
    if s:find("://", 1, true) and parseUrl then
        local p = parseUrl(s)
        if p and p.host then return p.host end
    end
    s = (s:gsub("/.*$", ""):gsub(":%d*$", ""):gsub("%.+$", ""):gsub("^www%.", ""))
    return s
end
function MeowShield.Trust(h)
    local nh = normHost(h)
    if nh ~= "" then MeowShield.Trusted[nh] = true end
end
function MeowShield.Untrust(h)
    local nh = normHost(h)
    if nh ~= "" then MeowShield.Trusted[nh] = nil end
end
function MeowShield.SetAll(a)
    if type(a) ~= "boolean" then return end
    for k, v in pairs(options) do
        if type(v) == "table" then
            for k2 in pairs(v) do
                if k2 ~= "Strict" then v[k2] = a end
            end
        elseif type(v) == "boolean"
            and k ~= "SilentMode"
            and k ~= "TrustedOnly"
            and k ~= "ExposeAPI"
            and k ~= "BlockRawIP"
            and k ~= "BlockAllTeleportQueue"
            and k ~= "WebhookPayback"
            and k ~= "BlockRawMetatable" then
            options[k] = a
        end
    end
end

-- ============================================================
-- SERVICES
-- ============================================================
local cGame = Raw.cloneref(game)
local Players = cGame:GetService("Players")
local LocalPlayer = Players.LocalPlayer
if not LocalPlayer then
    local deadline = os.clock() + 10
    while not Players.LocalPlayer and os.clock() < deadline do
        task.wait(0.05)
    end
    LocalPlayer = Players.LocalPlayer
end
local StarterGui = cGame:GetService("StarterGui")
local HttpService = cGame:GetService("HttpService")
local ReplicatedStorage = cGame:GetService("ReplicatedStorage")
local ReplicatedFirst = cGame:GetService("ReplicatedFirst")
local TextChatService = cGame:GetService("TextChatService")
local PlaceId, GameId = game.PlaceId, game.GameId

local function sameInst(a, b)
    if not a or not b then return false end
    if a == b then return true end
    if Raw.compareinstances then
        local ok, res = pcall(Raw.compareinstances, a, b)
        if ok and res then return true end
    end
    return false
end

local function isLocalPlayer(obj)
    if typeof(obj) ~= "Instance" then return false end
    local lp = LocalPlayer or Players.LocalPlayer
    if not lp then return false end
    if sameInst(obj, lp) then return true end
    local okC, cls = pcall(function() return obj.ClassName end)
    if okC and cls == "Player" then
        local okId, uid = pcall(function() return obj.UserId end)
        local okNm, nm = pcall(function() return obj.Name end)
        if okId and okNm and uid == lp.UserId and nm == lp.Name then
            return true
        end
    end
    return false
end

-- ============================================================
-- STATUS / LOG / NOTIFY
-- ============================================================
local Status = {
    HooksOK = 0,
    HooksFail = 0,
    Hooks = {},
    Mal = 0,
    Seen = 0,
    Blocked = 0,
    Errors = 0,
    Scans = 0,
    SelfTest = nil,
    Live = nil,
    HasCheckcaller = hasCC,
    HasCallingScriptFallback = hasGCS,
}
local Log = {}
local lastNotify = 0
local canaryThreads = setmetatable({}, { __mode = "k" })
local testThreads = setmetatable({}, { __mode = "k" })

local function trunc(s, n)
    s = tostring(s)
    if #s > n then return s:sub(1, n) .. "..." end
    return s
end

local function Notify(title, text, dur)
    if options.SilentMode then return end
    task.defer(function()
        pcall(function()
            StarterGui:SetCore("SendNotification", {
                Title = trunc(title, 60),
                Text = trunc(text, 200),
                Duration = dur or 6,
            })
        end)
    end)
end

local function block(kind, detail)
    local co = coroutine.running()
    if canaryThreads[co] or testThreads[co] then return end
    Status.Blocked = Status.Blocked + 1
    detail = trunc(detail, 200)
    Log[#Log + 1] = { t = os.time(), kind = kind, detail = detail }
    if #Log > 100 then table.remove(Log, 1) end
    options.Output(("[MeowShield x_1.0 | ВНИМАНИЕ: СТИЛЕР ЗАБЛОКИРОВАН] %s | %s"):format(tostring(kind), detail))
    local now = os.clock()
    if now - lastNotify > 4 then
        lastNotify = now
        Notify("ВНИМАНИЕ: ОБНАРУЖЕН СТИЛЕР!", "MeowShield x_1.0 заблокировал кражу (" .. tostring(kind) .. "): " .. detail, 7)
    end
end

local function markHook(name, ok, isFallback)
    if name:sub(1, 4) == "mal:" then
        if ok then Status.Mal = Status.Mal + 1 end
        return
    end
    local prev = Status.Hooks[name]
    if isFallback then
        if prev == "FAIL" then
            Status.HooksFail = math.max(0, Status.HooksFail - 1)
            Status.HooksOK = Status.HooksOK + 1
        elseif prev == nil then
            Status.HooksOK = Status.HooksOK + 1
        end
        Status.Hooks[name] = "FALLBACK"
        return
    end
    Status.Hooks[name] = ok and "OK" or "FAIL"
    if ok then
        Status.HooksOK = Status.HooksOK + 1
    else
        Status.HooksFail = Status.HooksFail + 1
    end
end

-- ============================================================
-- HELPERS
-- ============================================================
local function getExecFunc(name)
    local v = genv[name]
    if type(v) == "function" then return v end
    v = _G[name]
    if type(v) == "function" then return v end
    if env0 then
        v = env0[name]
        if type(v) == "function" then return v end
    end
    return nil
end

local function getAllExecFuncs(name)
    local list, seenFn = {}, {}
    for _, srcTbl in ipairs({ genv, _G, env0 }) do
        if type(srcTbl) == "table" then
            local v = srcTbl[name]
            if type(v) == "function" and not seenFn[v] then
                seenFn[v] = true
                list[#list + 1] = { tbl = srcTbl, fn = v }
            end
        end
    end
    return list
end

local function getExecTable(name)
    local v = genv[name]
    if type(v) == "table" then return v end
    v = _G[name]
    if type(v) == "table" then return v end
    if env0 then
        v = env0[name]
        if type(v) == "table" then return v end
    end
    return nil
end

local function writeExecFunc(name, val)
    genv[name] = val
    if _G[name] ~= nil then _G[name] = val end
    if env0 and env0[name] ~= nil then env0[name] = val end
end

local function getMember(obj, name)
    local ok, v = pcall(function() return obj[name] end)
    if ok then return v end
    return nil
end

-- ============================================================
-- HOOK INFRA
-- ============================================================
local Protected = setmetatable({}, { __mode = "k" })
local CoreProtected = {}
local ShieldClosures = setmetatable({}, { __mode = "k" })
local CoreShieldClosures = {}
local OriginalRefs = setmetatable({}, { __mode = "k" })
local Hooked = {}
local ExecFallbacks = {}
local Bypass = false

local function isProtected(fn)
    return fn ~= nil and (Protected[fn] == true or CoreProtected[fn] == true)
end

local function isShieldFn(fn)
    return type(fn) == "function"
        and (Protected[fn] == true or CoreProtected[fn] == true
            or ShieldClosures[fn] == true or CoreShieldClosures[fn] == true)
end

local function internal(fn, ...)
    local prev = Bypass
    Bypass = true
    local ok, a, b = pcall(fn, ...)
    Bypass = prev
    return ok, a, b
end

local function safeWriteTableProp(tbl, key, val)
    return internal(function()
        local wasRO = Raw.isreadonly and Raw.isreadonly(tbl)
        if Raw.setreadonly then Raw.setreadonly(tbl, false)
        elseif Raw.makeWriteable then Raw.makeWriteable(tbl) end
        tbl[key] = val
        if wasRO and Raw.setreadonly then Raw.setreadonly(tbl, true) end
    end)
end

local function installHook(target, repl, name, setOldFn)
    if type(target) ~= "function" or not Raw.hookfunction then
        markHook(name, false)
        return nil
    end
    if isProtected(target) then
        if name:sub(1, 4) ~= "mal:" then
            Status.Hooks[name] = "ALIAS"
        end
        return nil, true
    end
    ShieldClosures[repl] = true
    local wrapped = Raw.newcclosure(repl)
    ShieldClosures[wrapped] = true
    local ok, ref = internal(Raw.hookfunction, target, wrapped)
    if ok and type(ref) == "function" then
        repl = wrapped
    else
        ok, ref = internal(Raw.hookfunction, target, repl)
    end
    local good = ok and type(ref) == "function"
    markHook(name, good)
    if good then
        Protected[target] = true
        Protected[repl] = true
        OriginalRefs[ref] = true
        Hooked[name] = freezeTbl({ target = target, repl = repl, setOld = setOldFn })
        return ref
    end
    return nil
end

local function hookWith(target, name, build)
    local ref
    local function getOld() return ref end
    local function setOld(v)
        if type(v) == "function" and v ~= getOld and not isShieldFn(v) then
            ref = v
            OriginalRefs[v] = true
        end
    end
    ShieldClosures[getOld] = true
    ShieldClosures[setOld] = true
    local repl = build(getOld)
    local r, alias = installHook(target, repl, name, setOld)
    if alias then return true, true end
    if r then
        ref = r
        OriginalRefs[r] = true
        return true, false
    end
    return false, false
end

local function hookExecFn(execName, hookName, build)
    local entries = getAllExecFuncs(execName)
    if #entries == 0 then return false end
    local anyOk = false
    for idx, item in ipairs(entries) do
        local fn = item.fn
        local hName = idx == 1 and hookName or ("mal:" .. hookName .. "_dup" .. idx)
        local ok = hookWith(fn, hName, build)
        if ok or isProtected(fn) then
            anyOk = true
        else
            local orig = fn
            OriginalRefs[orig] = true
            local repl = build(function() return orig end)
            ShieldClosures[repl] = true
            local wrap = Raw.newcclosure(repl)
            ShieldClosures[wrap] = true
            Protected[wrap] = true
            if idx == 1 then
                writeExecFunc(execName, wrap)
                ExecFallbacks[hookName] = { key = execName, wrap = wrap }
                markHook(hookName, true, true)
            else
                safeWriteTableProp(item.tbl, execName, wrap)
                ExecFallbacks[hName] = { tbl = item.tbl, key = execName, wrap = wrap }
            end
            anyOk = true
        end
    end
    return anyOk
end

local function hookExecTblFn(tbl, tblKey, hookName, build)
    if type(tbl) ~= "table" then return false end
    local fn = tbl[tblKey]
    if type(fn) ~= "function" then return false end
    local ok = hookWith(fn, hookName, build)
    if ok then return true end
    if isProtected(fn) then return true end
    local orig = fn
    OriginalRefs[orig] = true
    local repl = build(function() return orig end)
    ShieldClosures[repl] = true
    local wrap = Raw.newcclosure(repl)
    ShieldClosures[wrap] = true
    Protected[wrap] = true
    if safeWriteTableProp(tbl, tblKey, wrap) then
        ExecFallbacks[hookName] = { tbl = tbl, key = tblKey, wrap = wrap }
        markHook(hookName, true, true)
        return true
    end
    return false
end

-- ============================================================
-- URL PARSING / CLASSIFIER
-- ============================================================
local function urldecode(s)
    return (s:gsub("%%(%x%x)", function(h)
        return string.char(tonumber(h, 16))
    end))
end

local function hostIs(host, base)
    return host == base or host:sub(-(#base + 1)) == "." .. base
end

local function isIpHost(host)
    if host:find("^%[.*%]$") then return true end
    if host:find("^%d+$") or host:find("^0x%x+$") then return true end
    local parts, allNum = 0, true
    for seg in host:gmatch("[^%.]+") do
        parts = parts + 1
        if not (seg:find("^%d+$") or seg:find("^0x%x+$")) then
            allNum = false
            break
        end
    end
    return allNum and parts >= 2 and parts <= 4
end

parseUrl = function(url)
    if type(url) ~= "string" or #url == 0 then return nil end
    local u = (url:gsub("\\", "/"):gsub("^%s+", ""):gsub("%s+$", ""))
    if u:find("[%z\1-\31\127]") then return nil end

    local scheme, rest = u:match("^(%a[%w+.%-]*)://(.+)")
    if not scheme then return nil end

    local rawAuth, rawTail = rest:match("^([^/?#]*)(.*)")
    if not rawAuth or rawAuth == "" then return nil end

    local authLow = rawAuth:lower()
    if authLow:find("%%2f", 1, true)
        or authLow:find("%%5c", 1, true)
        or authLow:find("%%3f", 1, true)
        or authLow:find("%%23", 1, true)
        or authLow:find("%%40", 1, true)
        or authLow:find("%%00", 1, true)
        or authLow:find("%%25", 1, true) then
        return nil
    end

    local rawHost = (rawAuth:gsub("^.*@", ""))
    if rawHost:find("%%", 1, true) then return nil end
    local host = urldecode(rawHost)
    if host:find("[%s%z\1-\31\127-\255/?#@\\]") then return nil end

    local port
    if host:sub(1, 1) == "[" then
        port = host:match("%]:(%d+)$")
        host = (host:gsub("%]:%d*$", "]"))
        if not host:find("^%[[%x:a-fA-F%.]+%]$") then return nil end
    else
        port = host:match(":(%d+)$")
        host = (host:gsub(":%d*$", ""))
        if host:find(":", 1, true) then return nil end
        if host:find("[^%w%.%-]") then return nil end
    end

    if port then
        local pn = tonumber(port)
        if not pn or pn < 1 or pn > 65535 then return nil end
        port = tostring(pn)
    end

    host = (host:lower():gsub("%.+$", ""):gsub("^www%.", ""))
    if host == "" then return nil end

    local tail = urldecode(rawTail)
    if tail:find("[%z\1-\31\127]") then return nil end

    local pathOnly, queryFrag = tail:match("^([^?#]*)(.*)")
    pathOnly = (pathOnly or ""):lower():gsub("/+", "/")
    while pathOnly:find("/%./", 1, true) do
        pathOnly = pathOnly:gsub("/%./", "/")
    end
    if pathOnly:sub(-2) == "/." then
        pathOnly = pathOnly:sub(1, -2)
    end
    while pathOnly:find("/[^/]+/%.%./") do
        pathOnly = pathOnly:gsub("/[^/]+/%.%./", "/", 1)
    end
    pathOnly = pathOnly:gsub("^/%.%./", "/")

    local normPath = pathOnly .. (queryFrag or ""):lower()
    if normPath ~= "" and normPath:sub(1, 1) ~= "/" and normPath:sub(1, 1) ~= "?" and normPath:sub(1, 1) ~= "#" then
        normPath = "/" .. normPath
    end

    local path2 = pathOnly:find("%%%x%x") and urldecode(pathOnly):lower():gsub("/+", "/") or pathOnly
    local full = scheme:lower() .. "://" .. host .. (port and (":" .. port) or "") .. normPath
    local full2 = full:find("%%%x%x") and urldecode(full) or full

    return {
        scheme = scheme:lower(),
        host = host,
        port = tonumber(port),
        path = normPath,
        path2 = path2,
        full = full,
        full2 = full2,
    }
end

local RS = "ROBLO" .. "SECURITY"
local DNS = "DO-NOT" .. "-SHARE-THIS"

local TrustedBases = freezeTbl({ "roblox.com", "rbxcdn.com" })
local ExfilBases = freezeTbl({
    "ngrok.io", "ngrok-free.app", "ngrok.app", "ngrok-free.dev", "ngrok.dev",
    "trycloudflare.com", "pipedream.net", "requestcatcher.com", "hookbin.com",
    "beeceptor.com", "hooks.hyra.io", "hyra.io", "loca.lt", "localtunnel.me",
    "serveo.net", "serveousercontent.com", "localhost.run", "lhr.life",
    "pinggy.link", "a.pinggy.io", "tunnelmole.net", "bore.pub",
    "localxpose.io", "loclx.io", "pagekite.me", "lewisakura.moe",
    "hooks.slack.com", "hooks.zapier.com", "canarytokens.com",
    "oastify.com", "oast.pro", "oast.live", "oast.site", "oast.online",
    "oast.fun", "oast.me", "interact.sh", "interactsh.com",
    "burpcollaborator.net", "requestbin.com", "requestbin.net",
    "postb.in", "webhookrelay.com", "ntfy.sh", "smee.io",
    "localtonet.com", "expose.sh", "tunnelto.dev", "zrok.io",
    "devtunnels.ms",
})
local SensitiveRobloxHosts = freezeTbl({
    ["auth.roblox.com"] = true,
    ["accountsettings.roblox.com"] = true,
    ["accountinformation.roblox.com"] = true,
    ["twostepverification.roblox.com"] = true,
    ["billing.roblox.com"] = true,
    ["trades.roblox.com"] = true,
    ["privatemessages.roblox.com"] = true,
    ["create.roblox.com"] = true,
    ["develop.roblox.com"] = true,
})

local function R(level, reason, p)
    return { level = level, reason = reason, host = p and p.host, path = p and p.path }
end

local function classify(url)
    local p = parseUrl(url)
    if not p then return R("SUSPICIOUS", "invalid_url") end
    if p.scheme ~= "http" and p.scheme ~= "https" and p.scheme ~= "ws" and p.scheme ~= "wss" then
        return R("SUSPICIOUS", "unsafe_scheme", p)
    end
    local host, path, path2, full, full2 = p.host, p.path, p.path2, p.full, p.full2

    local isDiscord = hostIs(host, "discord.com") or hostIs(host, "discordapp.com")
    if isDiscord and (path:find("^/api/webhooks") or path:find("^/api/v%d+/webhooks")
        or path2:find("^/api/webhooks") or path2:find("^/api/v%d+/webhooks")) then
        return R("SUSPICIOUS", "discord_webhook", p)
    end
    if full:find("webhook", 1, true) or full:find("websec", 1, true)
        or full2:find("webhook", 1, true) or full2:find("websec", 1, true) then
        return R("SUSPICIOUS", "webhook_pattern", p)
    end
    if host == "api.telegram.org" and (path:find("^/bot") or path:find("^/file/bot")
        or path2:find("^/bot") or path2:find("^/file/bot")) then
        return R("SUSPICIOUS", "telegram_bot", p)
    end
    if full:find(RS:lower(), 1, true) or full:find(DNS:lower(), 1, true)
        or full2:find(RS:lower(), 1, true) or full2:find(DNS:lower(), 1, true) then
        return R("SUSPICIOUS", "cookie_in_url", p)
    end

    if MeowShield.Trusted[host] then return R("SAFE_KNOWN", "user_trusted", p) end

    if isDiscord and (path:find("^/api") or path2:find("^/api")) then
        return R("SUSPICIOUS", "discord_api", p)
    end
    local isLocalHost = host:find("^127%.") or host == "localhost" or host == "[::1]"
        or host == "[0:0:0:0:0:0:0:1]" or host:find("^%[::ffff:127%.")
        or host == "0.0.0.0" or host == "0" or host == "[::]"
        or host:find("^0*177%.") or host:find("^0x7f") or host == "2130706433"
    if options.AutoJoin and isLocalHost and p.port and p.port >= 6463 and p.port <= 6472 then
        return R("SUSPICIOUS", "discord_rpc", p)
    end
    for _, b in ipairs(ExfilBases) do
        if hostIs(host, b) then return R("SUSPICIOUS", "exfil_service", p) end
    end
    local isRawIP = isIpHost(host)
    if options.BlockRawIP and isRawIP and not host:find("^127%.") and host ~= "[::1]" then
        return R("SUSPICIOUS", "raw_ip", p)
    end
    if full:find("token=", 1, true) or full:find("cookie=", 1, true) or full:find("password=", 1, true)
        or full2:find("token=", 1, true) or full2:find("cookie=", 1, true) or full2:find("password=", 1, true) then
        return R("SUSPICIOUS", "secret_in_url", p)
    end
    for _, b in ipairs(TrustedBases) do
        if hostIs(host, b) then return R("SAFE_KNOWN", "trusted_domain", p) end
    end
    return R("UNKNOWN", "untrusted_domain", p)
end

-- ============================================================
-- SECRET DETECTION (BASE64 / BASE64URL / ESCAPES)
-- ============================================================
local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local B64Map = {}
for i = 1, #B64 do
    B64Map[B64:byte(i)] = i - 1
end
B64Map[string.byte("-")] = 62
B64Map[string.byte("_")] = 63
freezeTbl(B64Map)

local function b64enc(s)
    local out = {}
    for i = 1, #s, 3 do
        local a, b, c = s:byte(i, i + 2)
        local n = a * 65536 + (b or 0) * 256 + (c or 0)
        local i1 = math.floor(n / 262144) % 64
        local i2 = math.floor(n / 4096) % 64
        local i3 = math.floor(n / 64) % 64
        local i4 = n % 64
        out[#out + 1] = B64:sub(i1 + 1, i1 + 1)
            .. B64:sub(i2 + 1, i2 + 1)
            .. B64:sub(i3 + 1, i3 + 1)
            .. B64:sub(i4 + 1, i4 + 1)
    end
    return table.concat(out)
end

local function b64dec(s)
    if type(s) ~= "string" or #s < 4 then return "" end
    local out = {}
    local c1, c2, c3, c4
    local cnt = 0
    for i = 1, #s do
        local byte = s:byte(i)
        if byte == 61 then break end
        local v = B64Map[byte]
        if v ~= nil then
            cnt = cnt + 1
            if cnt == 1 then c1 = v
            elseif cnt == 2 then c2 = v
            elseif cnt == 3 then c3 = v
            else
                c4 = v
                out[#out + 1] = string.char(
                    c1 * 4 + math.floor(c2 / 16),
                    (c2 % 16) * 16 + math.floor(c3 / 4),
                    (c3 % 4) * 64 + c4
                )
                cnt = 0
            end
        end
    end
    if cnt >= 2 then
        out[#out + 1] = string.char(c1 * 4 + math.floor(c2 / 16))
        if cnt == 3 then
            out[#out + 1] = string.char((c2 % 16) * 16 + math.floor(c3 / 4))
        end
    end
    return table.concat(out)
end

local function hex(s)
    return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end))
end

local WARN_A = "sharing-this-will-allow-someone-to-log-in"
local WARN_B = "steal-your-robux-and-items"
local LowNeedles = freezeTbl({
    RS:lower(), DNS:lower(), WARN_A, WARN_B,
    hex(DNS), hex(RS),
    RS:lower():reverse(), DNS:lower():reverse(),
    WARN_A:reverse(), WARN_B:reverse(),
})
local RawNeedles = {}
do
    local function addNeedle(n)
        RawNeedles[#RawNeedles + 1] = n
        local u = n:gsub("%+", "-"):gsub("/", "_")
        if u ~= n then RawNeedles[#RawNeedles + 1] = u end
    end
    local single = {}
    for _, phrase in ipairs({ RS, DNS }) do
        for k = 0, 2 do
            local enc = b64enc(("A"):rep(k) .. phrase)
            local skip = math.ceil(k * 8 / 6)
            local needle = enc:sub(skip + 1, #enc - 4)
            if #needle >= 8 then
                single[#single + 1] = needle
                addNeedle(needle)
                addNeedle(needle:reverse())
            end
        end
    end
    for _, n1 in ipairs(single) do
        for k2 = 0, 2 do
            local enc2 = b64enc(("A"):rep(k2) .. n1)
            local skip2 = math.ceil(k2 * 8 / 6)
            local n2 = enc2:sub(skip2 + 1, #enc2 - 4)
            if #n2 >= 12 then
                addNeedle(n2)
            end
        end
    end
    freezeTbl(RawNeedles)
end

local function coerceText(val)
    if type(val) == "string" then return val end
    if Raw.bufToStr and typeof(val) == "buffer" then
        local ok, s = pcall(Raw.bufToStr, val)
        if ok and type(s) == "string" then return s end
    end
    return nil
end

local function hasSecret(text)
    local s = coerceText(text)
    if not s or #s < 8 then return nil end
    local low = s:lower()
    for _, n in ipairs(LowNeedles) do
        if low:find(n, 1, true) then return n end
    end
    for _, n in ipairs(RawNeedles) do
        if s:find(n, 1, true) then return "b64" end
    end
    if s:find("[\r\n%s]") then
        local compact = s:gsub("[\r\n%s]", "")
        if #compact >= 12 then
            local compactLow = compact:lower()
            for _, n in ipairs(LowNeedles) do
                if compactLow:find(n, 1, true) then return n end
            end
            for _, n in ipairs(RawNeedles) do
                if compact:find(n, 1, true) then return "b64" end
            end
        end
    end
    return nil
end

local function unescapeText(s)
    local out = s
    if out:find("\\", 1, true) then
        out = out:gsub("\\/", "/")
            :gsub("\\u00(%x%x)", function(h)
                local b = tonumber(h, 16)
                return (b and b >= 1 and b <= 127) and string.char(b) or ""
            end)
            :gsub("\\[xX](%x%x)", function(h)
                local b = tonumber(h, 16)
                return (b and b >= 1 and b <= 127) and string.char(b) or ""
            end)
            :gsub("\\(%d%d?%d?)", function(d)
                local b = tonumber(d)
                return (b and b >= 1 and b <= 127) and string.char(b) or "\\" .. d
            end)
    end
    if out:find("&#", 1, true) then
        out = out:gsub("&#(%d+);", function(d)
            local b = tonumber(d)
            return (b and b >= 1 and b <= 127) and string.char(b) or ""
        end):gsub("&#[xX](%x+);", function(h)
            local b = tonumber(h, 16)
            return (b and b >= 1 and b <= 127) and string.char(b) or ""
        end)
    end
    return out
end

local function scanSecretChunk(s)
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
        if d1:find("\\", 1, true) or d1:find("&#", 1, true) then
            local unD1 = unescapeText(d1)
            r = hasSecret(unD1)
            if r then return r end
        end
    end

    if s:find("\\", 1, true) or s:find("&#", 1, true) then
        local un = unescapeText(s)
        if un ~= s then
            r = hasSecret(un)
            if r then return r end
        end
    end

    local scanned = 0
    for tok in s:gmatch("[%w%+%-%/_=]+") do
        if #tok >= 16 and #tok <= 16384 then
            scanned = scanned + 1
            if scanned > 512 then break end
            local dec1 = b64dec(tok)
            if #dec1 >= 8 then
                r = hasSecret(dec1) or hasSecret(dec1:reverse())
                if r then return "b64dec:" .. r end
                local dec2 = b64dec(dec1)
                if #dec2 >= 8 then
                    r = hasSecret(dec2) or hasSecret(dec2:reverse())
                    if r then return "b64dec2:" .. r end
                end
            end
            local revTok = tok:reverse()
            if revTok ~= tok then
                local decRev = b64dec(revTok)
                if #decRev >= 8 then
                    r = hasSecret(decRev)
                    if r then return "b64rev:" .. r end
                end
            end
        end
    end

    return nil
end

local function scanSecret(text)
    local s = coerceText(text)
    if not s or #s < 8 then return nil end
    if #s <= 524288 then
        return scanSecretChunk(s)
    end
    local r = hasSecret(s)
    if r then return r end
    return scanSecretChunk(s:sub(1, 262144)) or scanSecretChunk(s:sub(#s - 262143))
end

-- ============================================================
-- SOURCE SCANNER
-- ============================================================
local StrongSrc = freezeTbl({
    "discord%.com/api/webhooks",
    "discordapp%.com/api/webhooks",
    "discord%.com/api/v%d+/webhooks",
    "discordapp%.com/api/v%d+/webhooks",
    "ptb%.discord%.com/api/webhooks",
    "canary%.discord%.com/api/webhooks",
    "api%.telegram%.org/bot",
    "api%.telegram%.org/file/bot",
    "websec",
    "webhook%.site",
    "webhook%.lewisakura%.moe",
    "hooks%.hyra%.io",
    "requestcatcher%.com",
    "hookbin%.com",
    "beeceptor%.com",
    "canarytokens%.com",
    "hooks%.slack%.com",
    "hooks%.zapier%.com",
    "oastify%.com",
    "interactsh%.com",
    "interact%.sh",
    "burpcollaborator%.net",
    "trycloudflare%.com",
    "ngrok%-free",
    "ngrok%.io",
    "ngrok%.app",
})
local WeakSrc = freezeTbl({
    freezeTbl({ 5, "pipedream" }),
    freezeTbl({ 4, "robloxcookies" }),
    freezeTbl({ 3, "getrawmetatable" }),
    freezeTbl({ 3, "getclientid" }),
    freezeTbl({ 3, "hwid" }),
    freezeTbl({ 3, "clipboard" }),
    freezeTbl({ 2, "loadstring%s*%(" }),
    freezeTbl({ 2, "httpget%s*%(" }),
    freezeTbl({ 2, "request%s*%(" }),
    freezeTbl({ 2, "readfile%s*%(" }),
    freezeTbl({ 2, "queue_on_teleport" }),
    freezeTbl({ 2, "getsenv" }),
    freezeTbl({ 2, "setfenv" }),
    freezeTbl({ 2, "string%.char%s*%(%s*%d+" }),
})

local function decodeLuaObfuscationChunk(src)
    local changed = false
    local out = src
    if out:find("\\", 1, true) then
        local un = unescapeText(out)
        if un ~= out then
            out = un
            changed = true
        end
    end
    if out:lower():find("string.char", 1, true) then
        local n = 0
        local rep = out:gsub("[Ss][Tt][Rr][Ii][Nn][Gg]%.[Cc][Hh][Aa][Rr]%s*%(([%d%s,]+)%)", function(args)
            n = n + 1
            if n > 400 or #args > 8192 then return "string.char(" .. args .. ")" end
            local buf = {}
            for numStr in args:gmatch("%d+") do
                local v = tonumber(numStr)
                if v and v >= 0 and v <= 255 then
                    buf[#buf + 1] = string.char(v)
                end
            end
            if #buf > 0 then
                changed = true
                return table.concat(buf)
            end
            return "string.char(" .. args .. ")"
        end)
        if changed then out = rep end
    end
    return changed and out or nil
end

local function decodeLuaObfuscation(src)
    if #src <= 1048576 then
        return decodeLuaObfuscationChunk(src)
    end
    local h = decodeLuaObfuscationChunk(src:sub(1, 524288))
    local t = decodeLuaObfuscationChunk(src:sub(#src - 524287))
    if h and t then return h .. "\n" .. t end
    return h or t
end

local function ScanSource(src)
    if type(src) ~= "string" then return { verdict = "ERROR", score = 0, hits = {} } end
    local hit = scanSecret(src)
    if hit then return { verdict = "BLOCK", score = 99, hits = { "secret:" .. hit } } end
    local low = src:lower()
    for _, p in ipairs(StrongSrc) do
        if low:find(p) then return { verdict = "BLOCK", score = 99, hits = { p } } end
    end
    local dec = decodeLuaObfuscation(src)
    if dec then
        local hitDec = scanSecret(dec)
        if hitDec then return { verdict = "BLOCK", score = 99, hits = { "decoded_secret:" .. hitDec } } end
        local lowDec = dec:lower()
        for _, p in ipairs(StrongSrc) do
            if lowDec:find(p) then return { verdict = "BLOCK", score = 99, hits = { "decoded:" .. p } } end
        end
    end
    local score, hits = 0, {}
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
    local normText = text:find("\\/", 1, true) and text:gsub("\\/", "/") or text
    local lowText = normText:lower()
    for _, pat in ipairs({
        "https?://[%w%-%._~:/%?#%[%]@!$&*+=%%]+",
        "wss?://[%w%-%._~:/%?#%[%]@!$&*+=%%]+",
    }) do
        for u in lowText:gmatch(pat) do
            u = u:gsub("%.+$", "")
            local c = classify(u)
            if c.level == "SUSPICIOUS" then
                return c.reason .. ":" .. u
            elseif blockUntrusted and c.level == "UNKNOWN" then
                return "untrusted_url:" .. u
            end
        end
    end
    return nil
end

-- ============================================================
-- REQUEST INSPECTION + SNAPSHOT (ANTI-TOCTOU)
-- ============================================================
local function headerText(h)
    if type(h) ~= "table" then return nil end
    local t = {}
    for k, v in pairs(h) do
        t[#t + 1] = tostring(k) .. ":" .. tostring(v)
    end
    return table.concat(t, "\n")
end

local function trimStr(s)
    return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function headerHas(h, name)
    if type(h) ~= "table" then return false end
    for k in pairs(h) do
        if type(k) == "string" and trimStr(k):lower() == name then return true end
    end
    return false
end

local function headerHasAuthLike(h)
    if type(h) ~= "table" then return false end
    for k in pairs(h) do
        if type(k) == "string" then
            local kl = trimStr(k):lower()
            if kl == "cookie"
                or kl == "set-cookie"
                or kl == "authorization"
                or kl == "proxy-authorization"
                or kl == "x-csrf-token"
                or kl == "roblox-security"
                or kl == "x-bound-auth-token"
                or kl == "rblx-security-challenge"
                or kl:find("roblosecurity", 1, true)
                or kl:find("cookie", 1, true) then
                return true
            end
        end
    end
    return false
end

local function clonePlainKV(tbl, depth)
    if type(tbl) ~= "table" then return nil end
    depth = depth or 0
    if depth > 4 then return {} end
    local out = {}
    for k, v in pairs(tbl) do
        local sk = type(k) == "string" and k or tostring(k)
        local sv
        if type(v) == "string" or type(v) == "number" or type(v) == "boolean" then
            sv = v
        elseif typeof(v) == "buffer" and Raw.bufToStr then
            local okB, bs = pcall(Raw.bufToStr, v)
            sv = okB and bs or tostring(v)
        elseif type(v) == "table" then
            sv = clonePlainKV(v, depth + 1)
        else
            sv = tostring(v)
        end
        out[sk] = sv
    end
    return out
end

local function snapshotBufferIfNeeded(v)
    if typeof(v) == "buffer" and Raw.bufToStr then
        local ok, s = pcall(Raw.bufToStr, v)
        if ok and type(s) == "string" then
            if Raw.bufFromStr then
                local ok2, nb = pcall(Raw.bufFromStr, s)
                if ok2 then return nb, s end
            end
            return s, s
        end
    end
    return v, nil
end

local function snapshotRequestTable(t)
    if type(t) ~= "table" then return nil, "invalid_request_table" end
    local snap = {}
    local seen = {}
    local urls, bodies, headersList, cookiesList, methods, extraPayloads = {}, {}, {}, {}, {}, {}

    local function capture(k, v)
        if type(k) ~= "string" then
            snap[k] = v
            return
        end
        local kl = k:lower()
        if kl == "url" then
            local val = type(v) == "string" and v or tostring(v)
            snap[k] = val
            urls[#urls + 1] = val
            seen[k] = true
        elseif kl == "body" then
            local val
            if typeof(v) == "buffer" then
                val = select(1, snapshotBufferIfNeeded(v))
            elseif type(v) == "string" then
                val = v
            elseif v == nil then
                val = nil
            else
                val = tostring(v)
            end
            snap[k] = val
            bodies[#bodies + 1] = val
            seen[k] = true
        elseif kl == "headers" then
            local h = type(v) == "table" and clonePlainKV(v) or (v == nil and nil or tostring(v))
            snap[k] = h
            headersList[#headersList + 1] = h
            seen[k] = true
        elseif kl == "cookies" then
            local ck = type(v) == "table" and clonePlainKV(v) or (v == nil and nil or tostring(v))
            snap[k] = ck
            cookiesList[#cookiesList + 1] = ck
            seen[k] = true
        elseif kl == "method" then
            local m = type(v) == "string" and v or tostring(v)
            snap[k] = m
            methods[#methods + 1] = m
            seen[k] = true
        else
            if type(v) == "string" then
                snap[k] = v
                extraPayloads[#extraPayloads + 1] = v
            elseif typeof(v) == "buffer" then
                local sv, str = snapshotBufferIfNeeded(v)
                snap[k] = sv
                if str then extraPayloads[#extraPayloads + 1] = str end
            elseif type(v) == "table" then
                local cp = clonePlainKV(v)
                snap[k] = cp
                extraPayloads[#extraPayloads + 1] = headerText(cp)
            else
                snap[k] = v
            end
            seen[k] = true
        end
    end

    for k, v in pairs(t) do
        capture(k, v)
    end
    for _, k in ipairs({ "Url", "url", "URL", "Method", "method", "Body", "body", "Headers", "headers", "Cookies", "cookies" }) do
        if not seen[k] then
            local v = t[k]
            if v ~= nil then capture(k, v) end
        end
    end

    if #urls > 1 or #methods > 1 or #bodies > 1 or #headersList > 1 or #cookiesList > 1 then
        return snap, "ambiguous_request_keys", urls, bodies, headersList, cookiesList, methods, extraPayloads
    end

    return snap, nil, urls, bodies, headersList, cookiesList, methods, extraPayloads
end

local function inspect(url, body, headers, method, cookies, extraPayloads)
    local co = coroutine.running()
    if not (canaryThreads[co] or testThreads[co]) then
        Status.Seen = Status.Seen + 1
    end
    local c = classify(url)
    if c.level == "SUSPICIOUS" then return c.reason, c end

    if scanSecret(url) then
        return "secret_in_url_encoded", c
    end

    if headers ~= nil and type(headers) ~= "table" then
        return "invalid_headers", c
    end
    if body ~= nil and coerceText(body) == nil and type(body) ~= "number" and type(body) ~= "boolean" then
        return "invalid_body", c
    end

    if options.BodyScan then
        local ckText = type(cookies) == "table" and headerText(cookies) or coerceText(cookies)
        local hit = scanSecret(body) or scanSecret(headerText(headers)) or scanSecret(ckText)
        if not hit and type(extraPayloads) == "table" then
            for _, ep in ipairs(extraPayloads) do
                hit = scanSecret(ep)
                if hit then break end
            end
        end
        if hit then return "secret_in_request:" .. hit, c end
    end

    if options.AntiApi.Enabled and c.host and hostIs(c.host, "roblox.com") then
        local m = type(method) == "string" and method:upper() or "GET"
        local hasCookies = (type(cookies) == "table" and next(cookies) ~= nil)
            or (type(cookies) == "string" and cookies ~= "")
        local hasAuthHdr = hasCookies or headerHasAuthLike(headers)
        if SensitiveRobloxHosts[c.host] then
            if options.AntiApi.Strict or m ~= "GET" or hasAuthHdr then
                return "roblox_sensitive_api", c
            end
        elseif (c.path and c.path:find("^/v%d+/"))
            or c.host == "apis.roblox.com"
            or c.host == "economy.roblox.com"
            or c.host == "catalog.roblox.com"
            or c.host == "groups.roblox.com"
            or c.host == "inventory.roblox.com"
            or c.host == "friends.roblox.com"
            or c.host == "presence.roblox.com"
            or (c.host == "roblox.com" and (m ~= "GET" or hasAuthHdr)) then
            if options.AntiApi.Strict or m ~= "GET" or hasAuthHdr then
                return "roblox_api", c
            end
        end
    end

    if c.level == "UNKNOWN" then
        if options.TrustedOnly then return "untrusted_domain", c end
        local bStr = coerceText(body)
        if options.BlockBase64Blob and bStr and #bStr > 200 and bStr:find("^[%w+/%-_=%s]+$") then
            return "base64_blob", c
        end
    end
    return nil, c
end

local function check(url, body, headers, method, cookies, extraPayloads)
    local ok, res, cls = pcall(inspect, url, body, headers, method, cookies, extraPayloads)
    if ok then return res, cls end
    Status.Errors = Status.Errors + 1
    return "inspect_error:" .. tostring(res), nil
end

local function checkRequestTable(t)
    local okSnap, snap, err, urls, bodies, headersList, cookiesList, methods, extraPayloads = pcall(snapshotRequestTable, t)
    if not okSnap then
        return "snapshot_error:" .. tostring(snap), nil, nil
    end
    if err then return err, urls and urls[1] or nil, snap end
    local method = methods and methods[1] or nil
    if #urls == 0 then
        return check(nil, bodies[1], headersList[1], method, cookiesList[1], extraPayloads), nil, snap
    end
    local firstUrl = urls[1]
    for _, u in ipairs(urls) do
        local why = check(u, bodies[1], headersList[1], method, cookiesList[1], extraPayloads)
        if why then return why, u, snap end
    end
    return nil, firstUrl, snap
end

local function blockedResponse()
    return {
        Success = false,
        StatusCode = 403,
        StatusMessage = "Blocked by MeowShield x_1.0",
        Body = "",
        Headers = {},
        MeowShieldBlocked = true,
    }
end

-- ============================================================
-- HTTP GUARDS (EXACT ARITY + ANTI-TOCTOU SNAPSHOT)
-- ============================================================
local Guards, BlockRet, Fallback = {}, {}, {}
local FallbackClass = freezeTbl({
    HttpGet = "DataModel", HttpGetAsync = "DataModel",
    HttpPost = "DataModel", HttpPostAsync = "DataModel",
    GetAsync = "HttpService", PostAsync = "HttpService",
    RequestAsync = "HttpService",
})
local ScanOut = freezeTbl({ HttpGet = true, HttpGetAsync = true })
local ncActive = setmetatable({}, { __mode = "k" })
local ncCanaryHit, idxCanaryHit, httpCanaryHit = false, false, false
local pack = table.pack or function(...) return { n = select("#", ...), ... } end
local unpackFn = table.unpack or unpack

local function emptyStr() return "" end
for _, n in ipairs({ "HttpGet", "HttpGetAsync", "HttpPost", "HttpPostAsync", "GetAsync", "PostAsync" }) do
    BlockRet[n] = emptyStr
end
BlockRet.RequestAsync = blockedResponse
freezeTbl(BlockRet)

local function snapArgStr(v)
    if type(v) == "string" then return v end
    if typeof(v) == "buffer" then return select(1, snapshotBufferIfNeeded(v)) end
    if v == nil then return nil end
    return tostring(v)
end

local function cloneHeadersInArgs(args, fromIdx)
    local found
    for i = fromIdx, args.n do
        if type(args[i]) == "table" then
            local cp = clonePlainKV(args[i])
            args[i] = cp
            if not found then found = cp end
        end
    end
    return found
end

local function pickHeaders(...)
    for i = 1, select("#", ...) do
        local v = select(i, ...)
        if type(v) == "table" then return clonePlainKV(v) end
    end
    return nil
end

Guards.HttpGet = function(...)
    local args = pack(...)
    if typeof(args[1]) == "Instance" then
        local h = cloneHeadersInArgs(args, 3)
        local why = check(args[2], nil, h, "GET")
        if why then return why, args[2] end
        return nil, args[2], args
    end
    local h = cloneHeadersInArgs(args, 2)
    local why = check(args[1], nil, h, "GET")
    if why then return why, args[1] end
    return nil, args[1], args
end
Guards.HttpGetAsync = Guards.HttpGet
Guards.GetAsync = Guards.HttpGet
Guards.HttpPost = function(...)
    local args = pack(...)
    if typeof(args[1]) == "Instance" then
        local bodySnap = snapArgStr(args[3])
        local h = cloneHeadersInArgs(args, 4)
        local why = check(args[2], bodySnap, h, "POST")
        if why then return why, args[2] end
        if args.n >= 3 then args[3] = bodySnap end
        return nil, args[2], args
    end
    local bodySnap = snapArgStr(args[2])
    local h = cloneHeadersInArgs(args, 3)
    local why = check(args[1], bodySnap, h, "POST")
    if why then return why, args[1] end
    if args.n >= 2 then args[2] = bodySnap end
    return nil, args[1], args
end
Guards.HttpPostAsync = Guards.HttpPost
Guards.PostAsync = Guards.HttpPost
Guards.RequestAsync = function(a1, a2)
    if typeof(a1) == "Instance" then
        return checkRequestTable(a2)
    end
    local t = type(a1) == "table" and a1 or a2
    return checkRequestTable(t)
end
freezeTbl(Guards)

local function runGuarded(name, oldf, ...)
    local co = coroutine.running()
    if canaryThreads[co] then
        httpCanaryHit = true
    end
    if ncActive[co] then
        return oldf(...)
    end
    local why, url, snap = Guards[name](...)
    if why then
        block(name, tostring(why) .. " @ " .. tostring(url))
        return BlockRet[name] and BlockRet[name]() or ""
    end
    local r
    if name == "RequestAsync" and snap then
        local a1 = select(1, ...)
        if typeof(a1) == "Instance" then
            r = oldf(a1, snap)
        else
            r = oldf(snap)
        end
    elseif snap and type(snap) == "table" and snap.n then
        r = oldf(unpackFn(snap, 1, snap.n))
    else
        r = oldf(...)
    end
    if ScanOut[name] and options.ScanHttpGet and type(r) == "string" and #r > 10 then
        local sc = ScanSource(r)
        if sc.verdict == "BLOCK" then
            block(name .. " content", table.concat(sc.hits, ","))
            return ""
        end
    end
    return r
end

local function hookHttp(obj, name, label)
    local f = getMember(obj, name)
    if type(f) == "function" then
        local ok = hookWith(f, label, function(getOld)
            return function(...) return runGuarded(name, getOld(), ...) end
        end)
        if not ok then Fallback[name] = true end
    end
    local lowerName = name:sub(1, 1):lower() .. name:sub(2)
    local fLower = getMember(obj, lowerName)
    if type(fLower) == "function" and fLower ~= f then
        local okL = hookWith(fLower, "mal:" .. label .. "_lower", function(getOld)
            return function(...) return runGuarded(name, getOld(), ...) end
        end)
        if not okL then Fallback[name] = true end
    end
end

-- ============================================================
-- GAME RULES / CHAT STATE / ANTI-RENAME TRACKING
-- ============================================================
local MM2Names = freezeTbl({
    "Trade", "OfferItem", "RemoveOffer", "AcceptTrade", "DeclineTrade",
    "CancelTrade", "SendRequest", "AcceptRequest", "DeclineRequest", "Gift",
})
local PS99Names = freezeTbl({
    "Trading:", "Booths: Create", "Booths: Edit", "Bank", "Mailbox", "Clan", "Gift",
})

local GameRules = freezeTbl({
    [9551640993] = { opt = "MiningSim", path = { "Events", "ConfirmTrade" }, method = "FireServer", names = { "ConfirmTrade", "AcceptTrade", "AddToTrade", "SendTrade" } },
    [1537690962] = { opt = "BeeSwarm", path = { "Events", "ConstructHiveCellFromEgg" }, method = "InvokeServer" },
    [8737899170] = { opt = "PetSim99", path = { "Network", "Mailbox: Send" }, method = "InvokeServer", names = PS99Names },
    [126884695634066] = { opt = "GrowGarden", names = { "Trade", "Gift" } },
    [15532962292] = { opt = "SolsRNG", names = { "Trade" } },
    [142823291] = { opt = "MM2TradeProtection", names = MM2Names },
    [920587237] = { opt = "AdoptMe", names = { "Trade", "GiveItem", "AcceptNegotiation", "ConfirmTrade", "Gift" } },
    [16732694052] = { opt = "Fisch", names = { "Trade", "Offer", "Gift" } },
})
local UniverseRules = freezeTbl({
    [3317771874] = { opt = "PetSim99", path = { "Network", "Mailbox: Send" }, method = "InvokeServer", names = PS99Names },
    [5361032378] = { opt = "SolsRNG", names = { "Trade" } },
    [66654135] = { opt = "MM2TradeProtection", names = MM2Names },
    [383310974] = { opt = "AdoptMe", names = { "Trade", "GiveItem", "AcceptNegotiation", "ConfirmTrade", "Gift" } },
    [994732206] = { opt = "BloxFruits", names = { "TradeFunction", "Trade" } },
    [5750914919] = { opt = "Fisch", names = { "Trade", "Offer", "Gift" } },
})
local ThisRule
do
    local proto = GameRules[PlaceId] or UniverseRules[GameId]
    if proto then
        ThisRule = { opt = proto.opt, names = proto.names, method = proto.method, path = proto.path }
    end
end

local LegacyChat = false
pcall(function() LegacyChat = TextChatService.ChatVersion == Enum.ChatVersion.LegacyChatService end)
local SayMessageRequest, ChatBar
local TrackedRemotes = {}

local function trackRemoteInst(inst, method, reason)
    if typeof(inst) ~= "Instance" or #TrackedRemotes >= 300 then return end
    for _, entry in ipairs(TrackedRemotes) do
        if sameInst(entry.inst, inst) then return end
    end
    TrackedRemotes[#TrackedRemotes + 1] = { inst = inst, method = method, reason = reason }
end

local function matchRuleOnInstance(inst)
    if typeof(inst) ~= "Instance" then return nil end
    local okCls, isRem = pcall(function()
        return inst:IsA("RemoteEvent") or inst:IsA("UnreliableRemoteEvent") or inst:IsA("RemoteFunction")
    end)
    if not okCls or not isRem then return nil end

    local okF, full = pcall(function() return inst:GetFullName() end)
    if okF and full == "ReplicatedStorage.DefaultChatSystemChatEvents.SayMessageRequest" then
        SayMessageRequest = inst
        return nil
    end

    local r = ThisRule
    if not r then return nil end
    if r.path and okF then
        local expected = "ReplicatedStorage." .. table.concat(r.path, ".")
        if full == expected then
            r.inst = inst
            trackRemoteInst(inst, r.method, r.opt)
            return r.opt
        end
    end
    if r.names then
        local okN, nm = pcall(function() return inst.Name end)
        local lowNm = (okN and type(nm) == "string") and nm:lower() or ""
        local lowFull = (okF and type(full) == "string") and full:lower() or ""
        for _, n in ipairs(r.names) do
            local nl = n:lower()
            if (lowNm ~= "" and lowNm:find(nl, 1, true))
                or (lowFull ~= "" and lowFull:find(nl, 1, true)) then
                local reason = r.opt .. ":" .. (okN and nm or "remote")
                trackRemoteInst(inst, nil, reason)
                return reason
            end
        end
    end
    return nil
end

local function isChatBarTarget(obj)
    if ChatBar and sameInst(obj, ChatBar) then return true end
    local okB, b = pcall(function()
        if not obj:IsA("TextBox") then return false end
        local full = obj:GetFullName()
        if obj.Name == "ChatBar" and full:find("ChatBarParentFrame", 1, true) ~= nil then
            return true
        end
        if options.ChatBan.NewChat and full:find("ExperienceChat", 1, true) ~= nil then
            return true
        end
        return false
    end)
    return okB and b
end

local function remoteBlocked(self, U)
    if options.ChatBan.Enabled and U == "FireServer" then
        if SayMessageRequest and sameInst(self, SayMessageRequest) then
            return "SayMessageRequest"
        end
        local okF, full = pcall(function() return self:GetFullName() end)
        if okF and full == "ReplicatedStorage.DefaultChatSystemChatEvents.SayMessageRequest" then
            SayMessageRequest = self
            return "SayMessageRequest"
        end
    end
    local r = ThisRule
    if r and options[r.opt] and (U == "FireServer" or U == "InvokeServer") then
        for _, entry in ipairs(TrackedRemotes) do
            if sameInst(self, entry.inst) and (not entry.method or entry.method == U) then
                return entry.reason
            end
        end
        if r.inst and sameInst(self, r.inst) and (not r.method or r.method == U) then
            return r.opt
        end
        local okF, full = pcall(function() return self:GetFullName() end)
        if r.path and okF then
            local expected = "ReplicatedStorage." .. table.concat(r.path, ".")
            if full == expected and (not r.method or r.method == U) then
                trackRemoteInst(self, r.method, r.opt)
                return r.opt
            end
        end
        if r.names then
            local okN, nm = pcall(function() return self.Name end)
            local lowNm = (okN and type(nm) == "string") and nm:lower() or ""
            local lowFull = (okF and type(full) == "string") and full:lower() or ""
            for _, n in ipairs(r.names) do
                local nl = n:lower()
                if (lowNm ~= "" and lowNm:find(nl, 1, true))
                    or (lowFull ~= "" and lowFull:find(nl, 1, true)) then
                    local reason = r.opt .. ":" .. (okN and nm or "remote")
                    trackRemoteInst(self, nil, reason)
                    return reason
                end
            end
        end
    end
    return nil
end

-- ============================================================
-- MALICIOUS NAMECALLS
-- ============================================================
local MalNC = {}
local CapRestricted = freezeTbl({
    BrowserService = true,
    MessageBusService = true,
    HttpService = true,
    HttpRbxApiService = true,
    OpenCloudService = true,
    ScriptContext = true,
    ScriptProfilerService = true,
    SafetyService = true,
    LoginService = true,
    PermissionsService = true,
    LinkingService = true,
    AccountService = true,
    ExperienceAuthService = true,
    WebViewService = true,
})
local function mal(class, list)
    local t = {}
    for _, m in ipairs(list) do t[m] = true end
    MalNC[class] = freezeTbl(t)
end
mal("BrowserService", {
    "OpenBrowserWindow", "ExecuteJavaScript", "SendCommand", "OpenNativeOverlay",
    "CloseBrowserWindow", "OpenWeChatAuthWindow",
    "CopyAuthCookieFromBrowserToEngine", "ReturnToJavaScript", "EmitHybridEvent",
})
mal("MarketplaceService", {
    "PerformPurchase", "PerformPurchaseV2", "GetRobuxBalance",
    "PromptGamePassPurchase", "PromptPurchase", "PromptBundlePurchase",
    "PromptProductPurchase", "PromptSubscriptionPurchase", "PromptThirdPartyPurchase",
    "PromptRobloxPurchase", "PromptNativePurchaseWithLocalPlayer", "PromptNativePurchase",
    "PromptCollectiblesPurchase", "PrepareCollectiblesPurchase", "PromptBulkPurchase", "ReportAssetSale",
})
mal("MessageBusService", { "Publish", "GetMessageId", "Call", "MakeRequest", "Subscribe" })
mal("HttpService", { "RequestInternal", "GetSecret" })
mal("GuiService", { "OpenBrowserWindow", "OpenNativeOverlay", "SetPurchasePromptIsShown" })
mal("DataModel", { "OpenVideosFolder", "OpenScreenshotsFolder" })
mal("RbxAnalyticsService", { "GetClientId" })
mal("Players", { "ReportAbuse", "ReportAbuseV3" })
mal("HttpRbxApiService", {
    "GetAsync", "GetAsyncFullUrl", "GetDocumentationUrl",
    "PostAsync", "PostAsyncFullUrl", "RequestAsync", "RequestLimitedAsync",
})
mal("OpenCloudService", { "HttpRequestAsync", "InvokeAsync" })
mal("ScriptContext", { "AddCoreScriptLocal", "SaveScriptProfilingData" })
mal("ScriptProfilerService", { "SaveScriptProfilingData" })
mal("VideoCaptureService", { "GetCameraDevices" })
mal("CaptureService", {
    "DeleteCapture", "PromptSaveCapturesToGallery", "PromptShareCapture",
    "RetrieveCaptures", "SaveCaptureToExternalStorage", "SaveScreenshotCapture", "CaptureScreenshot",
})
mal("SafetyService", { "TakeScreenshot" })
mal("LoginService", { "PromptLogin", "Logout" })
mal("PermissionsService", { "SetPermissions" })
mal("LinkingService", { "OpenUrl", "OpenURL", "SwitchToSettingsApp" })
mal("AvatarEditorService", { "PromptAllowInventoryReadAccess", "PromptSetFavorite" })
mal("CommerceService", { "PromptRealWorldCommerceBrowser", "PromptCommerceProductPurchase" })
mal("AccountService", { "GetCredentialsHeaders", "GetDeviceIntegrityToken", "GetDeviceIntegrityTokenYield" })
mal("ExperienceAuthService", { "PerformAuth" })
mal("WebViewService", { "OpenWindow", "CloseWindow", "ExecuteJavaScript", "SendMessage" })
freezeTbl(MalNC)

-- ============================================================
-- FUNCTION-LEVEL HOOKS
-- ============================================================
local function installAntiKick(lp)
    if not lp then return end
    local kickFn = getMember(lp, "Kick")
    if type(kickFn) == "function" and not isProtected(kickFn) then
        hookWith(kickFn, "AntiKick", function(getOld)
            return function(self, ...)
                if options.AntiKick and isLocalPlayer(self) then
                    block("AntiKick", "kick attempt")
                    return
                end
                return getOld()(self, ...)
            end
        end)
    end
    local kickLower = getMember(lp, "kick")
    if type(kickLower) == "function" and kickLower ~= kickFn and not isProtected(kickLower) then
        hookWith(kickLower, "mal:Player.kick", function(getOld)
            return function(self, ...)
                if options.AntiKick and isLocalPlayer(self) then
                    block("AntiKick", "kick attempt")
                    return
                end
                return getOld()(self, ...)
            end
        end)
    end
end

if options.AntiKick then
    local lp = LocalPlayer or Players.LocalPlayer
    if lp then
        installAntiKick(lp)
    else
        pcall(function()
            local conn
            conn = Players:GetPropertyChangedSignal("LocalPlayer"):Connect(function()
                local newLp = Players.LocalPlayer
                if newLp then
                    LocalPlayer = newLp
                    installAntiKick(newLp)
                    if conn then conn:Disconnect() end
                end
            end)
        end)
    end
end

local ReqNames = freezeTbl({
    "syn.request", "syn.http_request", "http.request", "fluxus.request",
    "fluxus.http_request", "krnl.request", "delta.request", "request",
    "http_request", "request_async", "syn_backup.request",
})
local ReqFallback = false
local ReqWrappers = {}

local function wrapRequestFn(origFn)
    OriginalRefs[origFn] = true
    return function(opts, ...)
        local why, url, snap = checkRequestTable(opts)
        if why then
            block("request", tostring(why) .. " @ " .. tostring(url))
            return blockedResponse()
        end
        return origFn(snap, ...)
    end
end

do
    local synT = getExecTable("syn")
    local httpT = getExecTable("http")
    local fluxT = getExecTable("fluxus")
    local synBkT = getExecTable("syn_backup")
    local krnlT = getExecTable("krnl")
    local deltaT = getExecTable("delta")
    local reqList = {
        { "syn.request", synT and synT.request, synT, "request" },
        { "syn.http_request", synT and synT.http_request, synT, "http_request" },
        { "http.request", httpT and httpT.request, httpT, "request" },
        { "fluxus.request", fluxT and fluxT.request, fluxT, "request" },
        { "fluxus.http_request", fluxT and fluxT.http_request, fluxT, "http_request" },
        { "krnl.request", krnlT and krnlT.request, krnlT, "request" },
        { "delta.request", deltaT and deltaT.request, deltaT, "request" },
        { "request", getExecFunc("request"), nil, "request" },
        { "http_request", getExecFunc("http_request"), nil, "http_request" },
        { "request_async", getExecFunc("request_async"), nil, "request_async" },
        { "syn_backup.request", synBkT and synBkT.request, synBkT, "request" },
    }
    for _, e in ipairs(reqList) do
        local fn = e[2]
        if type(fn) == "function" then
            local okHook = hookWith(fn, e[1], function(getOld)
                return function(opts, ...)
                    local why, url, snap = checkRequestTable(opts)
                    if why then
                        block("request", tostring(why) .. " @ " .. tostring(url))
                        return blockedResponse()
                    end
                    return getOld()(snap, ...)
                end
            end)
            if not okHook and not isProtected(fn) then
                ReqFallback = true
                local inner = wrapRequestFn(fn)
                ShieldClosures[inner] = true
                local wrap = Raw.newcclosure(inner)
                ShieldClosures[wrap] = true
                Protected[wrap] = true
                ReqWrappers[e[1]] = wrap
                if e[3] and e[4] then
                    safeWriteTableProp(e[3], e[4], wrap)
                else
                    writeExecFunc(e[1], wrap)
                end
                markHook(e[1], true, true)
            end
        end
    end

    for _, nm in ipairs({ "request", "http_request", "request_async" }) do
        local entries = getAllExecFuncs(nm)
        for idx, item in ipairs(entries) do
            if idx > 1 and not isProtected(item.fn) then
                hookWith(item.fn, "mal:" .. nm .. "_dup" .. idx, function(getOld)
                    return function(opts, ...)
                        local why, url, snap = checkRequestTable(opts)
                        if why then
                            block("request", tostring(why) .. " @ " .. tostring(url))
                            return blockedResponse()
                        end
                        return getOld()(snap, ...)
                    end
                end)
            end
        end
    end

    for _, nm in ipairs({ "httpget", "http_get", "HttpGet" }) do
        if type(getExecFunc(nm)) == "function" then
            hookExecFn(nm, "exec." .. nm, function(getOld)
                return function(url, ...)
                    local why = check(url, nil, pickHeaders(...), "GET")
                    if why then
                        block(nm, tostring(why) .. " @ " .. tostring(url))
                        return ""
                    end
                    local r = getOld()(url, ...)
                    if options.ScanHttpGet and type(r) == "string" and #r > 10 then
                        local sc = ScanSource(r)
                        if sc.verdict == "BLOCK" then
                            block(nm .. " content", table.concat(sc.hits, ","))
                            return ""
                        end
                    end
                    return r
                end
            end)
        end
    end
    for _, nm in ipairs({ "httppost", "http_post", "HttpPost" }) do
        if type(getExecFunc(nm)) == "function" then
            hookExecFn(nm, "exec." .. nm, function(getOld)
                return function(url, body, ...)
                    local b = snapArgStr(body)
                    local why = check(url, b, pickHeaders(...), "POST")
                    if why then
                        block(nm, tostring(why) .. " @ " .. tostring(url))
                        return ""
                    end
                    return getOld()(url, b, ...)
                end
            end)
        end
    end
    if httpT then
        for _, gk in ipairs({ "get", "get_async" }) do
            if type(httpT[gk]) == "function" then
                hookExecTblFn(httpT, gk, "http." .. gk, function(getOld)
                    return function(url, ...)
                        local why = check(url, nil, pickHeaders(...), "GET")
                        if why then block("http." .. gk, tostring(why) .. " @ " .. tostring(url)); return "" end
                        return getOld()(url, ...)
                    end
                end)
            end
        end
        for _, pk in ipairs({ "post", "post_async" }) do
            if type(httpT[pk]) == "function" then
                hookExecTblFn(httpT, pk, "http." .. pk, function(getOld)
                    return function(url, body, ...)
                        local b = snapArgStr(body)
                        local why = check(url, b, pickHeaders(...), "POST")
                        if why then block("http." .. pk, tostring(why) .. " @ " .. tostring(url)); return "" end
                        return getOld()(url, b, ...)
                    end
                end)
            end
        end
    end
end

hookHttp(game, "HttpGet", "game.HttpGet")
hookHttp(game, "HttpGetAsync", "game.HttpGetAsync")
hookHttp(game, "HttpPost", "game.HttpPost")
hookHttp(game, "HttpPostAsync", "game.HttpPostAsync")
hookHttp(HttpService, "GetAsync", "HttpService.GetAsync")
hookHttp(HttpService, "PostAsync", "HttpService.PostAsync")
hookHttp(HttpService, "RequestAsync", "HttpService.RequestAsync")

if options.ScanLoadstring then
    for _, lsName in ipairs({ "loadstring", "load" }) do
        hookExecFn(lsName, lsName, function(getOld)
            return function(src, ...)
                if type(src) == "string" and #src > 0 then
                    Status.Scans = Status.Scans + 1
                    local sc = ScanSource(src)
                    if sc.verdict == "BLOCK" then
                        block(lsName, table.concat(sc.hits, ","))
                        return nil, "MeowShield x_1.0: ОБНАРУЖЕН СТИЛЕР"
                    elseif sc.verdict == "REVIEW" then
                        options.Output(("[MeowShield x_1.0 | REVIEW] %s score=%d"):format(lsName, sc.score))
                    end
                elseif type(src) == "table" then
                    block(lsName, "non_string_source")
                    return nil, "MeowShield x_1.0: blocked"
                end
                return getOld()(src, ...)
            end
        end)
    end
end

if options.ScanTeleportQueue then
    local function buildQueueHook(getOld)
        return function(code, ...)
            if options.BlockAllTeleportQueue then
                block("queue_on_teleport", "BlockAllTeleportQueue enabled")
                return
            end
            local s = snapArgStr(code)
            if type(s) == "string" then
                local sc = ScanSource(s)
                if sc.verdict == "BLOCK" or sc.verdict == "REVIEW" then
                    block("queue_on_teleport", table.concat(sc.hits, ","))
                    return
                end
                local badUrl = scanUrlsInText(s, options.TrustedOnly)
                if badUrl then
                    block("queue_on_teleport", badUrl)
                    return
                end
                return getOld()(s, ...)
            end
            return getOld()(code, ...)
        end
    end
    for _, nm in ipairs({ "queue_on_teleport", "queueonteleport", "queue_on_tp" }) do
        hookExecFn(nm, nm, buildQueueHook)
    end
    local synT = getExecTable("syn")
    local fluxT = getExecTable("fluxus")
    if synT then
        hookExecTblFn(synT, "queue_on_teleport", "syn.queue_on_teleport", buildQueueHook)
        hookExecTblFn(synT, "queueonteleport", "syn.queueonteleport", buildQueueHook)
    end
    if fluxT then
        hookExecTblFn(fluxT, "queue_on_teleport", "fluxus.queue_on_teleport", buildQueueHook)
    end
end

if options.ClipboardProtect then
    local function buildSetClip(getOld)
        return function(text, ...)
            local s = coerceText(text)
            if s == nil and text ~= nil then s = tostring(text) end
            s = s or ""
            local hit = scanSecret(s)
            local badUrl = not hit and scanUrlsInText(s, false) or nil
            if hit or badUrl then
                block("clipboard", hit or badUrl)
                return
            end
            return getOld()(s, ...)
        end
    end
    local function buildGetClip(getOld)
        return function(...)
            local res = getOld()(...)
            local hit = scanSecret(res)
            if hit then
                block("clipboard_read", "secret_in_clipboard:" .. tostring(hit))
                return ""
            end
            return res
        end
    end
    for _, nm in ipairs({ "setclipboard", "toclipboard", "set_clipboard", "setrbxclipboard", "writeclipboard", "copyclipboard" }) do
        hookExecFn(nm, nm, buildSetClip)
    end
    for _, nm in ipairs({ "getclipboard", "get_clipboard" }) do
        hookExecFn(nm, nm, buildGetClip)
    end
    local synT = getExecTable("syn")
    local clipT = getExecTable("clipboard")
    if synT then hookExecTblFn(synT, "write_clipboard", "syn.write_clipboard", buildSetClip) end
    if clipT then
        hookExecTblFn(clipT, "set", "clipboard.set", buildSetClip)
        hookExecTblFn(clipT, "get", "clipboard.get", buildGetClip)
    end
end

local origReadfile = safeClone(getExecFunc("readfile"))
if origReadfile then OriginalRefs[origReadfile] = true end

if options.FileAccess then
    local SensitivePath = freezeTbl({
        "robloxcookies", "login data", "local state", "leveldb",
        "appdata", "web data", "cookies.sqlite", "cookies.binarycookies",
        "key4.db", "logins.json", "encrypted_key", "local storage",
        "session storage", "user data", "autoexec", "autoexecute",
        "auto_exec", "auto-exec", "wallet.dat", "metamask", "exodus",
        "phantom", "electrum", "atomic", "solflare", "keplr",
        "tdata", ".ssh", "id_rsa", "keystore",
        "google/chrome", "microsoft/edge", "mozilla/firefox", "brave-browser",
    })
    local DangerousExt = freezeTbl({
        "%.exe$", "%.dll$", "%.bat$", "%.cmd$", "%.ps1$", "%.vbs$", "%.vbe$",
        "%.scr$", "%.pif$", "%.msi$", "%.hta$", "%.lnk$", "%.reg$", "%.sys$",
        "%.com$", "%.apk$", "%.so$", "%.dylib$", "%.sh$", "%.jar$",
        "%.py$", "%.pyw$", "%.js$", "%.jse$", "%.wsf$", "%.luac$",
    })
    local function normFilePath(p)
        return (p:lower():gsub("\\", "/"):gsub("^%s+", ""):gsub("%s+$", ""))
    end
    local function pathBad(p)
        if type(p) ~= "string" then return true end
        if p:find("[%z\1-\31\127]") then return true end
        local s = normFilePath(p)
        if s == "" or s == ".." or s:find("%.%./") or s:find("/%.%.$") or s:find("/%.%./") then return true end
        if s:find("%%2e", 1, true) or s:find("%%2f", 1, true) or s:find("%%5c", 1, true) then return true end
        if s:find("^/") or s:find("^%a:") or s:find("^~") or s:find("^file:") then return true end
        if s:find(":", 1, true) then return true end
        for _, n in ipairs(SensitivePath) do
            if s:find(n, 1, true) then return true end
        end
        return false
    end
    local function hasDangerousExt(p)
        if type(p) ~= "string" then return true end
        local clean = normFilePath(p):gsub("[%.%s]+$", "")
        for _, pat in ipairs(DangerousExt) do
            if clean:find(pat) then return true end
        end
        return false
    end
    local FileFailRet = {
        readfile = function() return "" end,
        read_file = function() return "" end,
        readfileasync = function() return "" end,
        readfile_async = function() return "" end,
        listfiles = function() return {} end,
        list_files = function() return {} end,
        listfilesasync = function() return {} end,
        listfiles_async = function() return {} end,
        loadfile = function() return nil, "MeowShield x_1.0: blocked" end,
        loadfileasync = function() return nil, "MeowShield x_1.0: blocked" end,
        isfile = function() return false end,
        is_file = function() return false end,
        isfile_async = function() return false end,
        isfolder = function() return false end,
        is_folder = function() return false end,
        isfolder_async = function() return false end,
    }
    local WriteFuncs = freezeTbl({
        writefile = true, write_file = true, writefileasync = true, writefile_async = true,
        appendfile = true, append_file = true, appendfileasync = true, appendfile_async = true,
    })
    local ExecFileFuncs = freezeTbl({ loadfile = true, dofile = true, loadfileasync = true })
    local TwoPathFuncs = freezeTbl({ copyfile = true, movefile = true, renamefile = true })

    for _, fname in ipairs({
        "readfile", "read_file", "readfileasync", "readfile_async",
        "writefile", "write_file", "writefileasync", "writefile_async",
        "appendfile", "append_file", "appendfileasync", "appendfile_async",
        "delfile", "del_file", "rmfile",
        "listfiles", "list_files", "listfilesasync", "listfiles_async",
        "loadfile", "loadfileasync", "dofile",
        "isfile", "is_file", "isfile_async", "isfolder", "is_folder", "isfolder_async",
        "makefolder", "make_folder", "make_dir", "delfolder", "del_folder", "rmdir",
        "getcustomasset", "getsynasset",
        "copyfile", "movefile", "renamefile",
    }) do
        hookExecFn(fname, fname, function(getOld)
            return function(path, a2, ...)
                if pathBad(path) then
                    block("file", fname .. " " .. tostring(path))
                    local retFn = FileFailRet[fname]
                    return retFn and retFn() or nil
                end
                if TwoPathFuncs[fname] then
                    if pathBad(a2) or hasDangerousExt(a2) then
                        block("file", fname .. " " .. tostring(a2))
                        return
                    end
                    return getOld()(path, a2, ...)
                end
                if WriteFuncs[fname] then
                    if hasDangerousExt(path) then
                        block("file_ext", fname .. " " .. tostring(path))
                        return
                    end
                    local data = snapArgStr(a2)
                    if data and scanSecret(data) then
                        block("file_secret", fname .. " " .. tostring(path))
                        return
                    end
                    return getOld()(path, data, ...)
                end
                if ExecFileFuncs[fname] and options.ScanLoadstring and origReadfile then
                    local okR, src = pcall(origReadfile, path)
                    if okR and type(src) == "string" and #src > 0 then
                        local sc = ScanSource(src)
                        if sc.verdict == "BLOCK" then
                            block("file_" .. fname, table.concat(sc.hits, ","))
                            local retFn = FileFailRet[fname]
                            return retFn and retFn() or nil
                        end
                    end
                end
                return getOld()(path, a2, ...)
            end
        end)
    end
end

if options.WebSocketProtect then
    local wsList = {}
    local seenWsTbl = {}
    local function addWsTable(tbl, label)
        if type(tbl) ~= "table" or seenWsTbl[tbl] then return end
        seenWsTbl[tbl] = true
        if type(tbl.connect) == "function" then
            wsList[#wsList + 1] = { label .. ".connect", tbl, "connect" }
        end
        if type(tbl.Connect) == "function" and tbl.Connect ~= tbl.connect then
            wsList[#wsList + 1] = { "mal:" .. label .. ".Connect", tbl, "Connect" }
        end
    end
    addWsTable(getExecTable("WebSocket"), "WebSocket")
    addWsTable(getExecTable("websocket"), "websocket")
    local synWS = (getExecTable("syn") or {}).websocket
    local fluxWS = (getExecTable("fluxus") or {}).websocket
    if type(synWS) == "table" then addWsTable(synWS, "mal:syn.websocket") end
    if type(fluxWS) == "table" then addWsTable(fluxWS, "mal:fluxus.websocket") end

    local function checkWsPayload(payload)
        local hit = scanSecret(payload)
        if hit then return "secret_in_message:" .. tostring(hit) end
        local s = coerceText(payload)
        if s then
            local badUrl = scanUrlsInText(s, false)
            if badUrl then return "bad_url_in_ws:" .. badUrl end
        end
        return nil
    end

    local function guardWsSend(ws, prop)
        local okGet, fn = pcall(function() return ws[prop] end)
        if not okGet or type(fn) ~= "function" then return end
        local okH = false
        if Raw.hookfunction and not isProtected(fn) then
            local origRef
            local repl = function(self, msg, ...)
                local payload = (coerceText(self) ~= nil) and self or msg
                local why = checkWsPayload(payload)
                if why then
                    block("WebSocket", why)
                    return
                end
                return origRef(self, msg, ...)
            end
            ShieldClosures[repl] = true
            local wrapped = Raw.newcclosure(repl)
            ShieldClosures[wrapped] = true
            local ok, ref = internal(Raw.hookfunction, fn, wrapped)
            if ok and type(ref) == "function" then
                origRef = ref
                OriginalRefs[ref] = true
                Protected[fn] = true
                Protected[wrapped] = true
                okH = true
            end
        end
        if not okH and type(ws) == "table" and not isProtected(fn) then
            local origSend = fn
            OriginalRefs[origSend] = true
            local inner = function(self, msg, ...)
                local payload = (coerceText(self) ~= nil) and self or msg
                local why = checkWsPayload(payload)
                if why then
                    block("WebSocket", why)
                    return
                end
                return origSend(self, msg, ...)
            end
            ShieldClosures[inner] = true
            local wrapped = Raw.newcclosure(inner)
            ShieldClosures[wrapped] = true
            Protected[wrapped] = true
            safeWriteTableProp(ws, prop, wrapped)
        end
    end

    local function guardWsUserdataMT(ws)
        if type(ws) ~= "userdata" or not Raw.getrawmetatable then return end
        local okM, mt = internal(Raw.getrawmetatable, ws)
        if not okM or type(mt) ~= "table" then return end
        if type(mt.__namecall) == "function" and not isProtected(mt.__namecall) and Raw.getnc then
            hookWith(mt.__namecall, "mal:WebSocket.userdata.__namecall", function(getOld)
                return function(self, msg, ...)
                    local m = Raw.getnc()
                    if m and m:lower() == "send" then
                        local why = checkWsPayload(msg)
                        if why then
                            block("WebSocket", why)
                            return
                        end
                    end
                    if m then Raw.setnc(m) end
                    return getOld()(self, msg, ...)
                end
            end)
        end
        if type(mt.__index) == "function" and not isProtected(mt.__index) then
            hookWith(mt.__index, "mal:WebSocket.userdata.__index", function(getOld)
                return function(self, key)
                    local val = getOld()(self, key)
                    if type(key) == "string" and key:lower() == "send" and type(val) == "function" and not isProtected(val) then
                        local inner = function(s, msg, ...)
                            local payload = (coerceText(s) ~= nil) and s or msg
                            local why = checkWsPayload(payload)
                            if why then
                                block("WebSocket", why)
                                return
                            end
                            return val(s, msg, ...)
                        end
                        ShieldClosures[inner] = true
                        local w = Raw.newcclosure(inner)
                        ShieldClosures[w] = true
                        Protected[w] = true
                        return w
                    end
                    return val
                end
            end)
        end
    end

    for _, entry in ipairs(wsList) do
        hookExecTblFn(entry[2], entry[3], entry[1], function(getOld)
            return function(url, ...)
                local why = check(url, nil, nil, "GET")
                if why then
                    block("WebSocket", tostring(why) .. " @ " .. tostring(url))
                    error("MeowShield x_1.0: websocket blocked", 0)
                end
                local ws = getOld()(url, ...)
                if type(ws) == "table" or type(ws) == "userdata" then
                    guardWsSend(ws, "Send")
                    guardWsSend(ws, "send")
                    guardWsUserdataMT(ws)
                end
                return ws
            end
        end)
    end
end

if options.MaliciousNamecalls.Enabled then
    for class, methods in pairs(MalNC) do
        local okS, svc = pcall(function()
            if class == "DataModel" then return game end
            return cGame:GetService(class)
        end)
        if okS and svc then
            for m in pairs(methods) do
                local f = getMember(svc, m)
                if type(f) == "function" then
                    hookWith(f, "mal:" .. class .. "." .. m, function(getOld)
                        return function(...)
                            if options.MaliciousNamecalls.Enabled and (cc() or (not hasCC and not hasGCS and CapRestricted[class])) then
                                block("malicious", class .. "." .. m)
                                return nil
                            end
                            return getOld()(...)
                        end
                    end)
                end
                local lm = m:sub(1, 1):lower() .. m:sub(2)
                local fl = getMember(svc, lm)
                if type(fl) == "function" and fl ~= f then
                    hookWith(fl, "mal:" .. class .. "." .. lm, function(getOld)
                        return function(...)
                            if options.MaliciousNamecalls.Enabled and (cc() or (not hasCC and not hasGCS and CapRestricted[class])) then
                                block("malicious", class .. "." .. m)
                                return nil
                            end
                            return getOld()(...)
                        end
                    end)
                end
            end
        end
    end
end

local function hookRemoteClass(className, method)
    local ok, inst = pcall(Instance.new, className)
    if not ok then return end
    local f = getMember(inst, method)
    local lowerName = method:sub(1, 1):lower() .. method:sub(2)
    local fLower = getMember(inst, lowerName)
    pcall(function() inst:Destroy() end)
    local function buildRemoteHook(getOld)
        return function(self, ...)
            if cc() then
                local why = remoteBlocked(self, method)
                if why then
                    block("remote", why)
                    return
                end
            end
            return getOld()(self, ...)
        end
    end
    if type(f) == "function" then
        hookWith(f, className .. "." .. method, buildRemoteHook)
    end
    if type(fLower) == "function" and fLower ~= f then
        hookWith(fLower, "mal:" .. className .. "." .. lowerName, buildRemoteHook)
    end
end
if ThisRule or options.ChatBan.Enabled then
    hookRemoteClass("RemoteEvent", "FireServer")
    hookRemoteClass("UnreliableRemoteEvent", "FireServer")
    hookRemoteClass("RemoteFunction", "InvokeServer")
end

if options.ChatBan.Enabled then
    local chatFn = getMember(Players, "Chat")
    local chatLower = getMember(Players, "chat")
    local function buildPlayersChatHook(getOld)
        return function(self, ...)
            if options.ChatBan.Enabled and cc() then
                block("chat", "Players:Chat")
                return
            end
            return getOld()(self, ...)
        end
    end
    if type(chatFn) == "function" then hookWith(chatFn, "Players.Chat", buildPlayersChatHook) end
    if type(chatLower) == "function" and chatLower ~= chatFn then hookWith(chatLower, "mal:Players.chat", buildPlayersChatHook) end

    local okTC, tc = pcall(Instance.new, "TextChannel")
    if okTC then
        local f = getMember(tc, "SendAsync")
        local fLower = getMember(tc, "sendAsync")
        pcall(function() tc:Destroy() end)
        local function buildChatHook(getOld)
            return function(self, ...)
                if options.ChatBan.Enabled and options.ChatBan.NewChat and cc() then
                    block("chat", "TextChannel:SendAsync")
                    return
                end
                return getOld()(self, ...)
            end
        end
        if type(f) == "function" then hookWith(f, "TextChannel.SendAsync", buildChatHook) end
        if type(fLower) == "function" and fLower ~= f then hookWith(fLower, "mal:TextChannel.sendAsync", buildChatHook) end
    end

    local okTB, tb = pcall(Instance.new, "TextBox")
    if okTB then
        local f = getMember(tb, "CaptureFocus")
        local fLower = getMember(tb, "captureFocus")
        local fr = getMember(tb, "ReleaseFocus")
        local frLower = getMember(tb, "releaseFocus")
        pcall(function() tb:Destroy() end)
        local function buildCapHook(tag)
            return function(getOld)
                return function(self, ...)
                    if options.ChatBan.Enabled and options.ChatBan.Slash and cc() and typeof(self) == "Instance" and isChatBarTarget(self) then
                        block("chat", tag)
                        return
                    end
                    return getOld()(self, ...)
                end
            end
        end
        if type(f) == "function" then hookWith(f, "TextBox.CaptureFocus", buildCapHook("CaptureFocus")) end
        if type(fLower) == "function" and fLower ~= f then hookWith(fLower, "mal:TextBox.captureFocus", buildCapHook("CaptureFocus")) end
        if type(fr) == "function" then hookWith(fr, "TextBox.ReleaseFocus", buildCapHook("ReleaseFocus")) end
        if type(frLower) == "function" and frLower ~= fr then hookWith(frLower, "mal:TextBox.releaseFocus", buildCapHook("ReleaseFocus")) end
    end
end

-- ============================================================
-- __NAMECALL + __INDEX HOOKS
-- ============================================================
local Watch = {}
for _, methods in pairs(MalNC) do
    for m in pairs(methods) do Watch[m] = true end
end
for n in pairs(FallbackClass) do Watch[n] = true end
if options.AntiKick then Watch.Kick = true end
if ThisRule or options.ChatBan.Enabled then
    Watch.FireServer = true
    Watch.InvokeServer = true
end
if options.ChatBan.Enabled then
    Watch.SendAsync = true
    Watch.CaptureFocus = true
    Watch.ReleaseFocus = true
    Watch.Chat = true
end
freezeTbl(Watch)

local WatchIndex = {}
for k in pairs(Watch) do
    WatchIndex[k] = true
    WatchIndex[k:sub(1, 1):lower() .. k:sub(2)] = true
end
freezeTbl(WatchIndex)

local oldNC
local Norm = {}
local function ncHook(self, ...)
    local method = Raw.getnc()
    if not method then return oldNC(self, ...) end
    local U = Norm[method]
    if not U then
        U = method:sub(1, 1):upper() .. method:sub(2)
        Norm[method] = U
    end
    if not Watch[U] then return oldNC(self, ...) end
    if typeof(self) ~= "Instance" then
        Raw.setnc(method)
        return oldNC(self, ...)
    end

    local okCls, cls = pcall(function() return self.ClassName end)
    if not okCls or type(cls) ~= "string" then
        Raw.setnc(method)
        return oldNC(self, ...)
    end

    if FallbackClass[U] and cls == FallbackClass[U] then
        if canaryThreads[coroutine.running()] and U == "HttpGet" then
            ncCanaryHit = true
        end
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
    if fromExec or (not hasCC and not hasGCS and CapRestricted[cls]) then
        if options.MaliciousNamecalls.Enabled then
            local m = MalNC[cls]
            if m and m[U] then
                block("namecall", cls .. ":" .. U)
                return nil
            end
        end
    end
    if fromExec then
        if U == "FireServer" or U == "InvokeServer" then
            local why = remoteBlocked(self, U)
            if why then
                block("remote", why)
                return nil
            end
        elseif U == "Chat" and cls == "Players" and options.ChatBan.Enabled then
            block("chat", "Players:Chat")
            return nil
        elseif U == "SendAsync" and cls == "TextChannel" and options.ChatBan.Enabled and options.ChatBan.NewChat then
            block("chat", "TextChannel:SendAsync")
            return nil
        elseif (U == "CaptureFocus" or U == "ReleaseFocus") and options.ChatBan.Enabled and options.ChatBan.Slash and isChatBarTarget(self) then
            block("chat", U)
            return nil
        end
    end

    Raw.setnc(method)
    return oldNC(self, ...)
end

ShieldClosures[ncHook] = true
local ncWrapped = Raw.newcclosure(ncHook)
ShieldClosures[ncWrapped] = true
Protected[ncHook] = true
Protected[ncWrapped] = true

if Raw.hookmetamethod and Raw.getnc then
    local ok, ref = pcall(Raw.hookmetamethod, game, "__namecall", ncWrapped)
    if ok and type(ref) == "function" then
        oldNC = ref
        OriginalRefs[ref] = true
    end
    markHook("__namecall", oldNC ~= nil)
else
    markHook("__namecall", false)
end

local oldIndex, idxHook, idxWrapped
if options.IndexProtect and Raw.hookmetamethod then
    local IndexWrapped = setmetatable({}, { __mode = "k" })
    local wrapCount = 0

    local function makeIndexWrapper(val, cls, U)
        if IndexWrapped[val] then return IndexWrapped[val] end
        OriginalRefs[val] = true
        local inner
        if FallbackClass[U] and cls == FallbackClass[U] then
            inner = function(...) return runGuarded(U, val, ...) end
        elseif U == "Kick" and cls == "Player" then
            inner = function(s, ...)
                if options.AntiKick and isLocalPlayer(s) then
                    block("AntiKick", "kick attempt")
                    return
                end
                return val(s, ...)
            end
        elseif (U == "FireServer" or U == "InvokeServer")
            and (cls == "RemoteEvent" or cls == "UnreliableRemoteEvent" or cls == "RemoteFunction") then
            inner = function(s, ...)
                if cc() then
                    local why = remoteBlocked(s, U)
                    if why then block("remote", why); return end
                end
                return val(s, ...)
            end
        elseif U == "Chat" and cls == "Players" then
            inner = function(s, ...)
                if options.ChatBan.Enabled and cc() then
                    block("chat", "Players:Chat")
                    return
                end
                return val(s, ...)
            end
        elseif U == "SendAsync" and cls == "TextChannel" then
            inner = function(s, ...)
                if options.ChatBan.Enabled and options.ChatBan.NewChat and cc() then
                    block("chat", "TextChannel:SendAsync")
                    return
                end
                return val(s, ...)
            end
        elseif (U == "CaptureFocus" or U == "ReleaseFocus") and cls == "TextBox" then
            inner = function(s, ...)
                if options.ChatBan.Enabled and options.ChatBan.Slash and cc() and isChatBarTarget(s) then
                    block("chat", U)
                    return
                end
                return val(s, ...)
            end
        elseif MalNC[cls] and MalNC[cls][U] then
            inner = function(...)
                if options.MaliciousNamecalls.Enabled and (cc() or (not hasCC and not hasGCS and CapRestricted[cls])) then
                    block("malicious", cls .. "." .. U)
                    return nil
                end
                return val(...)
            end
        else
            return val
        end

        ShieldClosures[inner] = true
        local w = Raw.newcclosure(inner)
        ShieldClosures[w] = true
        Protected[w] = true
        wrapCount = wrapCount + 1
        if wrapCount > 512 then
            IndexWrapped = setmetatable({}, { __mode = "k" })
            wrapCount = 1
        end
        IndexWrapped[val] = w
        return w
    end

    idxHook = function(self, key)
        if type(key) ~= "string" or not WatchIndex[key] then
            return oldIndex(self, key)
        end
        if typeof(self) ~= "Instance" then
            return oldIndex(self, key)
        end
        local val = oldIndex(self, key)
        if canaryThreads[coroutine.running()] and sameInst(self, game) and key == "HttpGet" then
            idxCanaryHit = true
        end
        if type(val) ~= "function" or isProtected(val) or ShieldClosures[val] then
            return val
        end
        local okC, cls = pcall(function() return self.ClassName end)
        if not okC or type(cls) ~= "string" then
            return val
        end
        local U = Norm[key]
        if not U then
            U = key:sub(1, 1):upper() .. key:sub(2)
            Norm[key] = U
        end
        return makeIndexWrapper(val, cls, U)
    end

    ShieldClosures[idxHook] = true
    idxWrapped = Raw.newcclosure(idxHook)
    ShieldClosures[idxWrapped] = true
    Protected[idxHook] = true
    Protected[idxWrapped] = true

    local okIdx, refIdx = pcall(Raw.hookmetamethod, game, "__index", idxWrapped)
    if okIdx and type(refIdx) == "function" then
        oldIndex = refIdx
        OriginalRefs[refIdx] = true
    end
    markHook("__index", oldIndex ~= nil)
end

-- ============================================================
-- ASYNC (CHAT + ANTI-RENAME REMOTE SCAN + PET SIM X)
-- ============================================================
task.spawn(function()
    pcall(function()
        for _, inst in ipairs(ReplicatedStorage:GetDescendants()) do
            matchRuleOnInstance(inst)
        end
        ReplicatedStorage.DescendantAdded:Connect(function(inst)
            pcall(matchRuleOnInstance, inst)
        end)
        for _, inst in ipairs(ReplicatedFirst:GetDescendants()) do
            matchRuleOnInstance(inst)
        end
        ReplicatedFirst.DescendantAdded:Connect(function(inst)
            pcall(matchRuleOnInstance, inst)
        end)
    end)

    if ThisRule and ThisRule.path and not ThisRule.inst then
        local ok = pcall(function()
            local inst = ReplicatedStorage
            for _, nm in ipairs(ThisRule.path) do
                inst = inst:WaitForChild(nm, 10)
            end
            ThisRule.inst = inst
            trackRemoteInst(inst, ThisRule.method, ThisRule.opt)
        end)
        if not ok or not ThisRule.inst then
            options.Output("[MeowShield x_1.0 | WARN] Remote по пути не найден (" .. table.concat(ThisRule.path, ".") .. ") — защита работает по fullname")
        end
    end

    pcall(function()
        local ev = ReplicatedStorage:FindFirstChild("DefaultChatSystemChatEvents")
            or (LegacyChat and ReplicatedStorage:WaitForChild("DefaultChatSystemChatEvents", 10))
        SayMessageRequest = ev and ev:WaitForChild("SayMessageRequest", 5) or SayMessageRequest
    end)

    if LegacyChat then
        local lp = LocalPlayer or Players.LocalPlayer
        if lp then
            pcall(function()
                local gui = lp:WaitForChild("PlayerGui", 10):WaitForChild("Chat", 10)
                ChatBar = gui.Frame.ChatBarParentFrame.Frame.BoxFrame.Frame.ChatBar
            end)
        end
        if ChatBar and options.ChatBan.Enabled then
            hookWith(ChatBar.CaptureFocus, "ChatBar.CaptureFocus", function(getOld)
                return function(self, ...)
                    if options.ChatBan.Enabled and options.ChatBan.Slash and cc() then
                        block("chat", "CaptureFocus")
                        return
                    end
                    return getOld()(self, ...)
                end
            end)
            if type(ChatBar.ReleaseFocus) == "function" then
                hookWith(ChatBar.ReleaseFocus, "mal:ChatBar.ReleaseFocus", function(getOld)
                    return function(self, ...)
                        if options.ChatBan.Enabled and options.ChatBan.Slash and cc() then
                            block("chat", "ReleaseFocus")
                            return
                        end
                        return getOld()(self, ...)
                    end
                end)
            end
        end
    end
end)

if GameId == 2316994223 and options.PetSim.Enabled then
    task.spawn(function()
        pcall(function()
            local Net = require(
                ReplicatedStorage:WaitForChild("Library", 10)
                    :WaitForChild("Client", 5)
                    :WaitForChild("Network", 5)
            )
            local function checkPSXCall(tag, a1, a2)
                local name = type(a1) == "string" and a1 or (type(a2) == "string" and a2 or nil)
                if not name then return nil end
                local low = name:lower()
                if (name == "Invite To Bank" or low:find("bank", 1, true)) and options.PetSim.Bank then
                    return tag .. ":bank"
                end
                if (name == "Send Mail" or low:find("mail", 1, true)) and options.PetSim.Mail then
                    return tag .. ":mail"
                end
                if low:find("trade", 1, true) and options.PetSim.Trade then
                    return tag .. ":trade:" .. name
                end
                return nil
            end
            if type(Net.Invoke) == "function" then
                hookWith(Net.Invoke, "PetSim.Invoke", function(getOld)
                    return function(a1, a2, ...)
                        if cc() and options.PetSim.Enabled then
                            local why = checkPSXCall("PetSim.Invoke", a1, a2)
                            if why then block("PetSim", why); return end
                        end
                        return getOld()(a1, a2, ...)
                    end
                end)
            end
            if type(Net.Fire) == "function" then
                hookWith(Net.Fire, "PetSim.Fire", function(getOld)
                    return function(a1, a2, ...)
                        if cc() and options.PetSim.Enabled then
                            local why = checkPSXCall("PetSim.Fire", a1, a2)
                            if why then block("PetSim", why); return end
                        end
                        return getOld()(a1, a2, ...)
                    end
                end)
            end
        end)
    end)
end

-- ============================================================
-- [x_1.0] УМНЫЙ АНТИ-АНХУК + АНТИ-ТАМПЕР + GC ЗАЩИТА
-- ============================================================
for _, fn in ipairs({
    internal, installHook, hookWith, hookExecFn, hookExecTblFn,
    block, runGuarded, check, inspect, checkRequestTable, snapshotRequestTable,
}) do
    ShieldClosures[fn] = true
end

for _, prim in ipairs({
    Raw.checkcaller, Raw.getcallingscript, Raw.getnc, Raw.setnc, Raw.newcclosure,
    Raw.iscclosure, Raw.hookfunction, Raw.restorefunction, Raw.clonefunction,
    Raw.hookmetamethod, Raw.getrawmetatable, Raw.setrawmetatable,
}) do
    if type(prim) == "function" then
        Protected[prim] = true
        OriginalRefs[prim] = true
    end
end
for _, gName in ipairs({ "checkcaller", "getcallingscript", "getnamecallmethod", "setnamecallmethod", "newcclosure" }) do
    for _, item in ipairs(getAllExecFuncs(gName)) do
        Protected[item.fn] = true
    end
end

local HttpNames = freezeTbl({
    "game.HttpGet", "game.HttpGetAsync", "game.HttpPost", "game.HttpPostAsync",
    "HttpService.GetAsync", "HttpService.PostAsync", "HttpService.RequestAsync",
})

local InternalTables
do
    local set = {
        [Protected] = true,
        [CoreProtected] = true,
        [ShieldClosures] = true,
        [CoreShieldClosures] = true,
        [OriginalRefs] = true,
        [Hooked] = true,
        [ExecFallbacks] = true,
        [ReqWrappers] = true,
        [Status] = true,
        [Log] = true,
        [options] = true,
        [MeowShield] = true,
        [Raw] = true,
        [TrackedRemotes] = true,
        [MalNC] = true,
        [Watch] = true,
        [WatchIndex] = true,
        [Fallback] = true,
        [ncActive] = true,
        [canaryThreads] = true,
        [testThreads] = true,
        [Guards] = true,
        [BlockRet] = true,
        [Norm] = true,
        [GameRules] = true,
        [UniverseRules] = true,
        [MM2Names] = true,
        [PS99Names] = true,
        [ExfilBases] = true,
        [TrustedBases] = true,
        [SensitiveRobloxHosts] = true,
        [StrongSrc] = true,
        [WeakSrc] = true,
        [LowNeedles] = true,
        [RawNeedles] = true,
        [B64Map] = true,
        [ReqNames] = true,
        [HttpNames] = true,
        [ScanOut] = true,
        [FallbackClass] = true,
        [CapRestricted] = true,
    }
    if ThisRule then set[ThisRule] = true end
    set[set] = true
    InternalTables = freezeTbl(set)
end

if options.AntiUnhook then
    local gameMT
    if type(Raw.getrawmetatable) == "function" then
        local ok, mt = internal(Raw.getrawmetatable, game)
        if ok and type(mt) == "table" then gameMT = mt end
    end

    local ncSlot, idxSlot
    if oldNC and gameMT then
        local okS, slot = pcall(function() return gameMT.__namecall end)
        if okS and type(slot) == "function" then
            ncSlot = slot
            Protected[slot] = true
            OriginalRefs[slot] = true
        end
    end
    if oldIndex and gameMT then
        local okI, slotI = pcall(function() return gameMT.__index end)
        if okI and type(slotI) == "function" then
            idxSlot = slotI
            Protected[slotI] = true
            OriginalRefs[slotI] = true
        end
    end

    local PublicFallbackSet = setmetatable({}, { __mode = "k" })
    for _, w in pairs(ReqWrappers) do PublicFallbackSet[w] = true end

    local function guardAPI(name, handler, tbl, key)
        if tbl and key then
            local fn = type(tbl) == "table" and tbl[key]
            if type(fn) ~= "function" or isProtected(fn) then return end
            local ok = hookWith(fn, "anti_unhook:" .. name, function(getOld)
                return function(...) return handler(getOld(), ...) end
            end)
            if not ok then
                OriginalRefs[fn] = true
                local inner = function(...) return handler(fn, ...) end
                ShieldClosures[inner] = true
                local wrapped = Raw.newcclosure(inner)
                ShieldClosures[wrapped] = true
                Protected[wrapped] = true
                safeWriteTableProp(tbl, key, wrapped)
                ExecFallbacks["anti_unhook:" .. name] = { tbl = tbl, key = key, wrap = wrapped }
            end
            return
        end

        local entries = getAllExecFuncs(name)
        for idx, item in ipairs(entries) do
            local fn = item.fn
            if not isProtected(fn) then
                local hName = idx == 1 and ("anti_unhook:" .. name) or ("mal:anti_unhook:" .. name .. "_dup" .. idx)
                local ok = hookWith(fn, hName, function(getOld)
                    return function(...) return handler(getOld(), ...) end
                end)
                if not ok then
                    OriginalRefs[fn] = true
                    local inner = function(...) return handler(fn, ...) end
                    ShieldClosures[inner] = true
                    local wrapped = Raw.newcclosure(inner)
                    ShieldClosures[wrapped] = true
                    Protected[wrapped] = true
                    if idx == 1 then
                        writeExecFunc(name, wrapped)
                        ExecFallbacks[hName] = { key = name, wrap = wrapped }
                    else
                        safeWriteTableProp(item.tbl, name, wrapped)
                        ExecFallbacks[hName] = { tbl = item.tbl, key = name, wrap = wrapped }
                    end
                end
            end
        end
    end

    local function onHookFn(old, target, ...)
        if Bypass then return old(target, ...) end
        if isProtected(target) or ShieldClosures[target] or CoreShieldClosures[target] or OriginalRefs[target] then
            block("AntiUnhook", "hookfunction on protected function")
            return target
        end
        return old(target, ...)
    end
    local function onRestoreFn(old, target, ...)
        if Bypass then return old(target, ...) end
        if isProtected(target) or ShieldClosures[target] or CoreShieldClosures[target] then
            block("AntiUnhook", "restorefunction on protected function")
            return
        end
        return old(target, ...)
    end
    local function onCloneFn(old, target, ...)
        if Bypass then return old(target, ...) end
        if OriginalRefs[target] or ((ShieldClosures[target] or CoreShieldClosures[target]) and not PublicFallbackSet[target] and not isProtected(target)) then
            block("AntiUnhook", "clonefunction on internal closure")
            return error("MeowShield x_1.0: access denied", 0)
        end
        if isProtected(target) or PublicFallbackSet[target] then
            return target
        end
        return old(target, ...)
    end
    local function onGetRawMT(old, obj, ...)
        if Bypass or not options.BlockRawMetatable then return old(obj, ...) end
        if typeof(obj) == "Instance" then
            block("AntiUnhook", "getrawmetatable on Instance - BLOCKED")
            return error("MeowShield x_1.0: access denied to raw metatable", 0)
        end
        return old(obj, ...)
    end
    local function onSetRawMT(old, obj, mt, ...)
        if Bypass then return old(obj, mt, ...) end
        if typeof(obj) == "Instance" then
            block("AntiUnhook", "setmetatable on Instance - BLOCKED")
            return error("MeowShield x_1.0: access denied to metatable", 0)
        end
        return old(obj, mt, ...)
    end
    local function onSetReadonly(old, tbl, val, ...)
        if Bypass then return old(tbl, val, ...) end
        if gameMT and tbl == gameMT and val == false and options.BlockRawMetatable then
            block("AntiUnhook", "setreadonly(game_mt, false) - BLOCKED")
            return
        end
        return old(tbl, val, ...)
    end

    for _, nm in ipairs({ "hookfunction", "hookfunc", "replaceclosure", "replace_closure", "detour_function", "replacefunction" }) do
        guardAPI(nm, onHookFn)
    end
    for _, nm in ipairs({ "restorefunction", "restorefunc", "unhookfunction", "unhookfunc" }) do
        guardAPI(nm, onRestoreFn)
    end
    for _, nm in ipairs({ "clonefunction", "clonefunc" }) do
        guardAPI(nm, onCloneFn)
    end
    guardAPI("getrawmetatable", onGetRawMT)
    guardAPI("setrawmetatable", onSetRawMT)
    guardAPI("setreadonly", onSetReadonly)
    guardAPI("set_read_only", onSetReadonly)
    guardAPI("make_readonly", onSetReadonly)

    for _, nm in ipairs({ "make_writeable", "make_writable" }) do
        guardAPI(nm, function(old, tbl, ...)
            if Bypass then return old(tbl, ...) end
            if gameMT and tbl == gameMT and options.BlockRawMetatable then
                block("AntiUnhook", nm .. "(game_mt) - BLOCKED")
                return
            end
            return old(tbl, ...)
        end)
    end

    local function onGetEmptyTbl(old, fn, ...)
        if not Bypass and isShieldFn(fn) then return {} end
        return old(fn, ...)
    end
    local function onGetNil(old, fn, ...)
        if not Bypass and isShieldFn(fn) then return nil end
        return old(fn, ...)
    end
    local function onSetClosure(kind)
        return function(old, fn, ...)
            if not Bypass and isShieldFn(fn) then
                block("AntiUnhook", kind .. " on protected function - BLOCKED")
                return
            end
            return old(fn, ...)
        end
    end

    local dbgList = {}
    local execDbg = getExecTable("debug")
    if type(execDbg) == "table" then dbgList[#dbgList + 1] = { "debug", execDbg } end
    if type(debug) == "table" and debug ~= execDbg then dbgList[#dbgList + 1] = { "gdebug", debug } end
    for _, entry in ipairs(dbgList) do
        local pfx, dbgTbl = entry[1], entry[2]
        guardAPI(pfx .. ".getmetatable", onGetRawMT, dbgTbl, "getmetatable")
        guardAPI(pfx .. ".setmetatable", onSetRawMT, dbgTbl, "setmetatable")
        guardAPI(pfx .. ".getupvalues", onGetEmptyTbl, dbgTbl, "getupvalues")
        guardAPI(pfx .. ".getupvalue", onGetNil, dbgTbl, "getupvalue")
        guardAPI(pfx .. ".getconstants", onGetEmptyTbl, dbgTbl, "getconstants")
        guardAPI(pfx .. ".getconstant", onGetNil, dbgTbl, "getconstant")
        guardAPI(pfx .. ".getprotos", onGetEmptyTbl, dbgTbl, "getprotos")
        guardAPI(pfx .. ".getproto", onGetNil, dbgTbl, "getproto")
        guardAPI(pfx .. ".setproto", onSetClosure("setproto"), dbgTbl, "setproto")
        guardAPI(pfx .. ".getstack", onGetEmptyTbl, dbgTbl, "getstack")
        guardAPI(pfx .. ".setstack", onSetClosure("setstack"), dbgTbl, "setstack")
        guardAPI(pfx .. ".setupvalue", onSetClosure("setupvalue"), dbgTbl, "setupvalue")
        guardAPI(pfx .. ".setconstant", onSetClosure("setconstant"), dbgTbl, "setconstant")
    end

    for _, nm in ipairs({ "getupvalues", "getconstants", "getprotos", "getstack" }) do
        guardAPI(nm, onGetEmptyTbl)
    end
    for _, nm in ipairs({ "getupvalue", "getconstant", "getproto" }) do
        guardAPI(nm, onGetNil)
    end
    for _, nm in ipairs({ "setupvalue", "setconstant", "setproto", "setstack" }) do
        guardAPI(nm, onSetClosure(nm))
    end

    guardAPI("hookmetamethod", function(old, obj, method, fn, ...)
        if Bypass then return old(obj, method, fn, ...) end
        if typeof(obj) == "Instance" and (method == "__namecall" or method == "__index" or method == "__newindex") then
            if options.BlockRawMetatable then
                block("AntiUnhook", "hookmetamethod(Instance, " .. tostring(method) .. ") - BLOCKED")
                return error("MeowShield x_1.0: hookmetamethod blocked", 0)
            end
            if (method == "__namecall" or method == "__index") and gameMT and type(fn) == "function" then
                local cur = rawget(gameMT, method)
                local wrappedFn = fn
                if not (Raw.iscclosure and Raw.iscclosure(fn)) then
                    wrappedFn = Raw.newcclosure(fn)
                end
                if type(cur) == "function" and safeWriteTableProp(gameMT, method, wrappedFn) then
                    return cur
                end
            end
        end
        return old(obj, method, fn, ...)
    end)

    local function isHiddenObj(v)
        local tv = type(v)
        if tv == "function" then
            return OriginalRefs[v] == true or ((ShieldClosures[v] == true or CoreShieldClosures[v] == true) and not isProtected(v))
        elseif tv == "table" then
            return InternalTables[v] == true
        end
        return false
    end

    guardAPI("getgc", function(old, includeTables, ...)
        if Bypass then return old(includeTables, ...) end
        local list = old(includeTables, ...)
        if type(list) ~= "table" then return list end
        local out, n = {}, 0
        for i = 1, #list do
            local v = list[i]
            if not isHiddenObj(v) then
                n = n + 1
                out[n] = v
            end
        end
        return out
    end)

    guardAPI("filtergc", function(old, ftype, fopts, returnOne, ...)
        if Bypass then return old(ftype, fopts, returnOne, ...) end
        local res = old(ftype, fopts, returnOne, ...)
        if returnOne then
            if res ~= nil and isHiddenObj(res) then
                local all = old(ftype, fopts, false, ...)
                if type(all) == "table" then
                    for i = 1, #all do
                        if not isHiddenObj(all[i]) then return all[i] end
                    end
                end
                return nil
            end
            return res
        end
        if type(res) ~= "table" then return res end
        local out, n = {}, 0
        for i = 1, #res do
            local v = res[i]
            if not isHiddenObj(v) then
                n = n + 1
                out[n] = v
            end
        end
        return out
    end)

    guardAPI("getreg", function(old, ...)
        if Bypass then return old(...) end
        local reg = old(...)
        if type(reg) ~= "table" then return reg end
        local out = {}
        for k, v in pairs(reg) do
            if not isHiddenObj(v) and not isHiddenObj(k) then
                out[k] = v
            end
        end
        return out
    end)

    for k, v in pairs(Protected) do
        CoreProtected[k] = v
    end
    for k, v in pairs(ShieldClosures) do
        CoreShieldClosures[k] = v
    end
    freezeTbl(CoreProtected)
    freezeTbl(CoreShieldClosures)

    -- ---------- динамическая канарейка + восстановление ----------
    local CanaryUrl = ("https://webhook.ms-%06x%06x.invalid/c"):format(
        math.floor(os.clock() * 1000) % 0xFFFFFF,
        math.random(0, 0xFFFFFF)
    )
    local attempts, lastFix, gaveUp = 0, -1e9, false

    local function anyHooked(names)
        for _, n in ipairs(names) do
            if Hooked[n] then return true end
        end
        return false
    end

    local function restoreReqGlobal(n, fn)
        if n == "request" or n == "http_request" or n == "request_async" then
            if getExecFunc(n) ~= fn then writeExecFunc(n, fn) end
        else
            local tblName, keyName = n:match("^([^%.]+)%.(.+)$")
            if tblName and keyName then
                local t = getExecTable(tblName)
                if type(t) == "table" and t[keyName] ~= fn then
                    safeWriteTableProp(t, keyName, fn)
                end
            end
        end
    end

    local function rehook(names, why)
        local now = os.clock()
        if gaveUp or now - lastFix < 30 then return end
        lastFix = now
        attempts = attempts + 1
        if attempts > 3 then
            gaveUp = true
            options.Output("[MeowShield x_1.0 | ERROR] AntiTamper: восстановление не помогает, больше не пытаюсь")
            return
        end
        block("AntiTamper", why .. " — восстанавливаю (попытка " .. attempts .. ")")
        for _, n in ipairs(names) do
            local e = Hooked[n]
            if e and Raw.hookfunction then
                local restoredClean = false
                if Raw.restorefunction then
                    restoredClean = internal(Raw.restorefunction, e.target)
                end
                local okR, newRef = internal(Raw.hookfunction, e.target, e.repl)
                if restoredClean and okR and type(newRef) == "function" and e.setOld then
                    e.setOld(newRef)
                end
            end
            if e then
                restoreReqGlobal(n, e.target)
            elseif ReqWrappers[n] then
                restoreReqGlobal(n, ReqWrappers[n])
            end
        end
    end

    local function canaryNamecall()
        if not oldNC then return nil end
        local co = coroutine.running()
        canaryThreads[co] = true
        ncCanaryHit = false
        local ok, r = pcall(function() return game:HttpGet(CanaryUrl) end)
        canaryThreads[co] = nil
        return ok and r == "" and ncCanaryHit
    end

    local function canaryHttpDot()
        local e = Hooked["game.HttpGet"]
        local co = coroutine.running()
        if e then
            canaryThreads[co] = true
            httpCanaryHit = false
            local ok, r = pcall(e.target, game, CanaryUrl)
            canaryThreads[co] = nil
            if not (ok and r == "" and httpCanaryHit) then return false end
        end
        if oldIndex or e then
            canaryThreads[co] = true
            idxCanaryHit = false
            httpCanaryHit = false
            local ok, r = pcall(function() return game.HttpGet(game, CanaryUrl) end)
            canaryThreads[co] = nil
            local idxOk = (not oldIndex) or idxCanaryHit
            return ok and r == "" and httpCanaryHit and idxOk
        end
        return nil
    end

    local function getActiveReqFuncs()
        local list = {}
        local synT = getExecTable("syn")
        local httpT = getExecTable("http")
        local fluxT = getExecTable("fluxus")
        local synBkT = getExecTable("syn_backup")
        local krnlT = getExecTable("krnl")
        local deltaT = getExecTable("delta")
        local checks = {
            { "request", getExecFunc("request") },
            { "http_request", getExecFunc("http_request") },
            { "request_async", getExecFunc("request_async") },
            { "syn.request", synT and synT.request },
            { "syn.http_request", synT and synT.http_request },
            { "http.request", httpT and httpT.request },
            { "fluxus.request", fluxT and fluxT.request },
            { "fluxus.http_request", fluxT and fluxT.http_request },
            { "krnl.request", krnlT and krnlT.request },
            { "delta.request", deltaT and deltaT.request },
            { "syn_backup.request", synBkT and synBkT.request },
        }
        for _, c in ipairs(checks) do
            if type(c[2]) == "function" and (ReqFallback or Hooked[c[1]] or ReqWrappers[c[1]]) then
                list[#list + 1] = c[2]
            end
        end
        return list
    end

    local function canaryReq()
        local rqs = getActiveReqFuncs()
        if #rqs == 0 then return nil end
        local co = coroutine.running()
        canaryThreads[co] = true
        local allOk = true
        for _, rq in ipairs(rqs) do
            local ok, r = pcall(rq, { Url = CanaryUrl, Method = "POST", Body = "x" })
            if not (ok and type(r) == "table" and r.MeowShieldBlocked == true) then
                allOk = false
                break
            end
        end
        canaryThreads[co] = nil
        return allOk
    end

    task.spawn(function()
        local failNC, failH, failR = 0, 0, 0
        while task.wait(5) do
            pcall(function()
                if options.BlockRawMetatable and gameMT and ncSlot then
                    local okC, cur = pcall(function() return gameMT.__namecall end)
                    if okC and cur ~= ncSlot then
                        block("AntiTamper", "Обнаружена подмена __namecall — восстанавливаю")
                        safeWriteTableProp(gameMT, "__namecall", ncSlot)
                    end
                end
                if options.BlockRawMetatable and gameMT and idxSlot then
                    local okI, curI = pcall(function() return gameMT.__index end)
                    if okI and curI ~= idxSlot then
                        block("AntiTamper", "Обнаружена подмена __index — восстанавливаю")
                        safeWriteTableProp(gameMT, "__index", idxSlot)
                    end
                end

                for _, entry in pairs(ExecFallbacks) do
                    if entry.tbl then
                        if entry.tbl[entry.key] ~= entry.wrap then
                            block("AntiTamper", "Подмена fallback " .. entry.key .. " — восстанавливаю")
                            safeWriteTableProp(entry.tbl, entry.key, entry.wrap)
                        end
                    elseif getExecFunc(entry.key) ~= entry.wrap then
                        block("AntiTamper", "Подмена глобала " .. entry.key .. " — восстанавливаю")
                        writeExecFunc(entry.key, entry.wrap)
                    end
                end

                local nc = canaryNamecall()
                if nc == false then failNC = failNC + 1 elseif nc == true then failNC = 0 end
                local h = canaryHttpDot()
                if h == false then failH = failH + 1 elseif h == true then failH = 0 end
                local r = canaryReq()
                if r == false then failR = failR + 1 elseif r == true then failR = 0 end

                if (failNC >= 2 or (failNC >= 1 and not ncCanaryHit)) and not gaveUp then
                    local now = os.clock()
                    if now - lastFix >= 30 then
                        failNC = 0
                        lastFix = now
                        attempts = attempts + 1
                        if attempts > 3 then
                            gaveUp = true
                            options.Output("[MeowShield x_1.0 | ERROR] AntiTamper: восстановление не помогает, больше не пытаюсь")
                        else
                            block("AntiTamper", "__namecall обойдён — переустанавливаю (попытка " .. attempts .. ")")
                            if gameMT and ncSlot then
                                safeWriteTableProp(gameMT, "__namecall", ncSlot)
                            elseif Raw.hookmetamethod and Raw.getnc then
                                local okM, ref = internal(Raw.hookmetamethod, game, "__namecall", ncWrapped)
                                if okM and type(ref) == "function" and ref ~= ncWrapped and ref ~= ncHook and ref ~= ncSlot then
                                    oldNC = ref
                                    OriginalRefs[ref] = true
                                end
                            end
                        end
                    end
                end
                if (failH >= 2 or (failH >= 1 and oldIndex and not idxCanaryHit)) and (anyHooked(HttpNames) or oldIndex) then
                    failH = 0
                    if oldIndex and not idxCanaryHit then
                        if gameMT and idxSlot then
                            safeWriteTableProp(gameMT, "__index", idxSlot)
                        elseif Raw.hookmetamethod and idxWrapped then
                            local okI, refI = internal(Raw.hookmetamethod, game, "__index", idxWrapped)
                            if okI and type(refI) == "function" and refI ~= idxWrapped and refI ~= idxHook and refI ~= idxSlot then
                                oldIndex = refI
                                OriginalRefs[refI] = true
                            end
                        end
                    end
                    rehook(HttpNames, "HTTP-хуки или __index не блокируют")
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

-- ============================================================
-- SELF-TEST
-- ============================================================
local function RunSelfTest()
    local pass, total = 0, 0
    local function t(cond)
        total = total + 1
        if cond then pass = pass + 1 end
    end
    local function lvl(u) return classify(u).level end

    t(lvl("https://discord.com/api/webhooks/1/x") == "SUSPICIOUS")
    t(lvl("https://discord.com:443/api/webhooks/1/x") == "SUSPICIOUS")
    t(lvl("https://discord.com/api/%77ebhooks/1/x") == "SUSPICIOUS")
    t(lvl("https://discord.com/api//./webhooks/1/x") == "SUSPICIOUS")
    t(lvl("https://roblox.com%2f@api.telegram.org/bot123/sendMessage") == "SUSPICIOUS")
    t(lvl("https://roblox.com%2f@ngrok.io/steal") == "SUSPICIOUS")
    t(lvl("https://discord%2ecom/api/webhooks/1/x") == "SUSPICIOUS")
    t(lvl("https://api.telegram.org/%2562ot123/sendMessage") == "SUSPICIOUS")
    t(lvl("https://evil.com:99999/x") == "SUSPICIOUS")
    t(lvl("https://evil\128.com/x") == "SUSPICIOUS")
    t(lvl("https://evil.com/x?token=a") == "SUSPICIOUS")
    t(lvl("https://api.telegram.org/bot123/sendMessage") == "SUSPICIOUS")
    t(lvl("http://127.0.0.1:6463/rpc?v=1") == "SUSPICIOUS")
    t(lvl("file:///etc/passwd") == "SUSPICIOUS")
    t(lvl("not_a_url") == "SUSPICIOUS")
    t(lvl("https://roblox.com.evil.com/x") == "UNKNOWN")
    t(lvl("https://api.roblox.com/v1/x") == "SAFE_KNOWN")
    t(lvl("https://random.tld/x") == "UNKNOWN")
    if options.BlockRawIP then
        t(lvl("http://1.2.3.4/x") == "SUSPICIOUS")
        t(lvl("http://0x7f.0.0.1/x") == "SUSPICIOUS")
        t(lvl("http://0177.0.0.1/x") == "SUSPICIOUS")
    end

    t(hasSecret("xx " .. RS) ~= nil)
    t(hasSecret(RS:reverse()) ~= nil)
    t(hasSecret(hex(DNS)) ~= nil)
    for _, pre in ipairs({ "", "a", "ab" }) do
        local b1 = b64enc(pre .. "hello " .. DNS .. " tail")
        local b2 = b64enc(pre .. "zz " .. RS .. "=abc")
        t(hasSecret(b1) ~= nil)
        t(hasSecret(b2) ~= nil)
        t(hasSecret(b64enc("x" .. b1 .. "y")) ~= nil)
        t(hasSecret(b1:reverse()) ~= nil)
    end
    t(scanSecret("data=" .. urldecode("%52OBLO") .. "SECURITY") ~= nil)
    t(scanSecret("data=%2552OBLOSECURITY") ~= nil)
    t(scanSecret('{"d":"' .. b64enc("x " .. RS):gsub("%+", "-"):gsub("/", "_") .. '"}') ~= nil)
    t(scanSecret(("aaaaaaaaaaaaaaaa "):rep(60) .. b64enc(b64enc("z " .. RS)):reverse()) ~= nil)
    t(hasSecret("hello world, nothing to see here") == nil)

    t(ScanSource("local x = 1\nprint(x)").verdict == "CLEAN")
    t(scanUrlsInText("game:HttpGet('https://myhub.com:8443/a')", false) == nil)
    t(scanUrlsInText("game:HttpGet('https://127.0.0.1:6463/rpc')", false) ~= nil)
    t(scanUrlsInText("game:HttpGet('HTTPS://ngrok.io/steal')", false) ~= nil)
    t(ScanSource("request{Url='https://discord.com/api/webhooks/1/x'}").verdict == "BLOCK")
    t(ScanSource(("--junk\n"):rep(45000) .. "loadstring(string.char(104,116,116,112,115,58,47,47,100,105,115,99,111,114,100,46,99,111,109,47,97,112,105,47,119,101,98,104,111,111,107,115,47,49,47,120))").verdict == "BLOCK")

    t(check("https://webhook.invalid/x", nil, nil, "POST") ~= nil)
    t(check("https://example.invalid/x", "a " .. DNS, nil, "POST") ~= nil)
    if options.AntiApi.Enabled then
        t(check("https://auth.roblox.com/v2/login", nil, nil, "POST") ~= nil)
        t(check("https://auth.roblox.com/v2/login", nil, nil, "GET", { [".ROBLOSECURITY"] = "x" }) ~= nil)
        t(check("https://api.roblox.com/v1/x", nil, { ["Cookie "] = "x" }, "GET") ~= nil)
        t(check("https://api.roblox.com/v1/x", nil, nil, "GET", {}) == nil)
    end
    if not options.TrustedOnly then t(check("https://example.invalid/x", nil, nil, "GET") == nil) end

    local calls = 0
    local sneaky = setmetatable({}, {
        __index = function(_, k)
            if k == "Url" then
                calls = calls + 1
                return calls == 1 and "https://roblox.com/" or "https://evil.com/"
            end
        end,
    })
    local _, _, snap = checkRequestTable(sneaky)
    t(snap ~= nil and snap.Url == "https://roblox.com/" and calls == 1 and getmetatable(snap) == nil)
    t(checkRequestTable("bad") ~= nil)
    t(checkRequestTable({ Url = "https://roblox.com/", url = "https://evil.com/" }) ~= nil)
    t(checkRequestTable({ Url = "https://api.roblox.com/v1/x", Method = "GET", method = "POST" }) ~= nil)

    Status.SelfTest = { pass = pass, total = total }
    print(("[MeowShield x_1.0 | SELFTEST] %d/%d - %s"):format(pass, total, pass == total and "PASS" or "FAIL"))
    return pass == total
end

local function summary()
    local live = Status.Live or {}
    local function f(v)
        if v == true then return "PASS" end
        if v == false then return "FAIL" end
        return "n/a"
    end
    local st = Status.SelfTest or { pass = 0, total = 0 }
    local fails = {}
    for k, v in pairs(Status.Hooks) do
        if v == "FAIL" then fails[#fails + 1] = k end
    end
    local failStr = #fails > 0 and (" | failed: " .. table.concat(fails, ",")) or ""
    return ("hooks %d ok/%d fail (+%d mal) | selftest %d/%d | live: request=%s body=%s httpget=%s httpdot=%s | checkcaller=%s%s")
        :format(Status.HooksOK, Status.HooksFail, Status.Mal, st.pass, st.total,
            f(live.request), f(live.body), f(live.httpget), f(live.httpdot), tostring(hasCC), failStr)
end

local function RunLiveTests()
    task.spawn(function()
        local co = coroutine.running()
        local res = {}
        testThreads[co] = true
        pcall(function()
            local rq = getExecFunc("request")
                or getExecFunc("http_request")
                or getExecFunc("request_async")
                or (getExecTable("syn") or {}).request
                or (getExecTable("http") or {}).request
                or (getExecTable("fluxus") or {}).request
                or (getExecTable("delta") or {}).request
            if rq then
                local ok1, r1 = pcall(rq, { Url = "https://webhook.invalid/api/test", Method = "POST", Body = "x" })
                res.request = ok1 and type(r1) == "table" and r1.MeowShieldBlocked == true
                local ok2, r2 = pcall(rq, { Url = "https://meowshield-selftest.invalid/x", Method = "POST", Body = "x " .. DNS })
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
        print("[MeowShield x_1.0] " .. s)
        Notify("MeowShield x_1.0 (Флагман)", "Анти-стилер активен! Попытки кражи заблокированы.\n" .. s, 12)
    end)
end

local selfOk = RunSelfTest()
RunLiveTests()

-- ============================================================
-- PUBLIC API
-- ============================================================
MeowShield.Loaded = true
MeowShield.Version = "x_1.0"
MeowShield.Options = options
MeowShield.Status = function() return Status end
MeowShield.Log = Log
MeowShield.Classify = classify
MeowShield.Check = check
MeowShield.ScanSource = ScanSource
MeowShield.Test = RunSelfTest
MeowShield.Summary = summary

genv.__MeowShield = true
if options.ExposeAPI then genv.MeowShield = MeowShield end

if not selfOk then
    options.Output("[MeowShield x_1.0 | ERROR] самотест не прошёл - проверь MeowShield.Status()")
end
return MeowShield
```

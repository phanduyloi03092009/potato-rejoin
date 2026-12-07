--!strict
--[[
    Potato Rejoin - Mobile Executor Bridge (Luau)
    Compatible with UNC / sUNC Mobile Executors (Delta, Codex, Arceus X Neo, Vega X, Cryptic, etc.)
    Supports Roblox Global (com.roblox.client) & VNG (com.roblox.client.vnggames).

    Usage:
      1. Place this file inside your executor's Autoexecute / autoexec folder:
         - Delta:        /storage/emulated/0/Delta/Autoexecute/potato_bridge.luau
         - Codex:        /storage/emulated/0/Codex/autoexec/potato_bridge.luau
         - Arceus X Neo: /storage/emulated/0/Arceus X/autoexec/potato_bridge.luau
         - Vega X:       /storage/emulated/0/Vega X/autoexecute/potato_bridge.luau
         (If your executor only reads .lua files, rename extension to .lua)
      2. Configure the CONFIG table below if needed (defaults work out-of-the-box with Potato Rejoin).
]]

local BRIDGE_VERSION = "1.0.0"

local CONFIG = {
    -- Workspace file written for external watchdog fallback (relative to executor Workspace/)
    HEARTBEAT_FILE = "potato_heartbeat.json",

    -- Local HTTP dashboard / watchdog endpoint (Termux or ADB reverse port-forward)
    HTTP_ENDPOINT = "http://127.0.0.1:8787",

    -- Heartbeat interval in seconds (recommended: 5-15s to minimize flash I/O)
    INTERVAL_SEC = 5,

    -- Anti-AFK via VirtualUser on LocalPlayer.Idled
    ENABLE_ANTI_AFK = true,

    -- Also disable pre-existing LocalPlayer.Idled listeners via getconnections if available
    DISABLE_EXISTING_IDLED = true,

    -- FPS cap: 0 = leave unchanged; > 0 calls setfpscap(FPS_CAP) if supported by executor
    FPS_CAP = 0,

    -- Black screen mode: disables 3D rendering + OLED overlay, lowers Lighting/Quality, mutes non-persistent audio
    BLACK_SCREEN = false,

    -- Non-destructive Low-GFX cleaner: hides effects/decals/shadows & water without :Destroy() (keeps FPS_CAP untouched)
    LOW_GFX_CLEANER = false,
    LOW_GFX_SWEEP_INTERVAL_SEC = 180,

    -- Opt-in: also write persistent UserGameSettings (MasterVolume/SavedQualityLevel -> GlobalBasicSettings_13.xml)
    -- Kept false by default so external `am force-stop` does not leave Roblox permanently muted on manual launch
    ALLOW_PERSISTENT_GAME_SETTINGS = false,

    -- Optional HTTP/HTTPS URL loaded once via task.spawn + pcall after game loads
    CUSTOM_SCRIPT_URL = "",

    -- Off by default so external Potato Rejoin handles force-stop & clean relaunch without fighting
    ENABLE_IN_GAME_TELEPORT_FALLBACK = false,
    ENABLE_PROMPT_RECONNECT_CLICK = false,
    TELEPORT_FALLBACK_DELAY_SEC = 3,

    -- Optional identifiers / auth (leave empty "" when unset)
    ACCOUNT_ID = "",
    PACKAGE_HINT = "", -- e.g. "com.roblox.client" or "com.roblox.client.vnggames"
    AUTH_TOKEN = "",   -- Optional Bearer token matching ServerConfig.auth_token

    -- Toggle individual transports
    ENABLE_FILE_BRIDGE = true,
    ENABLE_HTTP_BRIDGE = true,
}

-- Safe duplicate-execution guard across autoexec + queue_on_teleport
local globalEnv: { [string]: any } = (type(getgenv) == "function" and getgenv()) or _G
if globalEnv._POTATO_BRIDGE_RUNNING then
    return
end
globalEnv._POTATO_BRIDGE_RUNNING = true

local running = true
local connections: { RBXScriptConnection } = {}
local fpsBurstConn: RBXScriptConnection? = nil
local restoreBlackScreenFn: (() -> ())? = nil
local restoreLowGfxFn: (() -> ())? = nil
local cleanupPromptWatchersFn: (() -> ())? = nil

-- Register shutdown hook immediately so an aborted init cannot deadlock reloads
globalEnv._POTATO_BRIDGE_STOP = function()
    running = false
    if fpsBurstConn ~= nil then
        local activeFpsConn = fpsBurstConn
        fpsBurstConn = nil
        pcall(function()
            activeFpsConn:Disconnect()
        end)
    end
    if cleanupPromptWatchersFn ~= nil then
        local cleanupPrompts = cleanupPromptWatchersFn
        cleanupPromptWatchersFn = nil
        pcall(cleanupPrompts)
    end
    for _, conn in ipairs(connections) do
        pcall(function()
            conn:Disconnect()
        end)
    end
    table.clear(connections)
    if restoreBlackScreenFn ~= nil then
        local restoreFn = restoreBlackScreenFn
        restoreBlackScreenFn = nil
        pcall(restoreFn)
    end
    if restoreLowGfxFn ~= nil then
        local restoreLowGfx = restoreLowGfxFn
        restoreLowGfxFn = nil
        pcall(restoreLowGfx)
    end
    globalEnv._POTATO_BRIDGE_SET_BLACK_SCREEN = nil
    globalEnv._POTATO_BRIDGE_RUNNING = false
end

local function tryGetService(serviceName: string): any
    local ok, svc = pcall(function()
        return game:GetService(serviceName)
    end)
    if ok then
        return svc
    end
    return nil
end

local function tryGetNetworkClient(): Instance?
    local svc = tryGetService("NetworkClient")
    if typeof(svc) == "Instance" then
        return svc
    end
    local okFind, found = pcall(function()
        return game:FindFirstChildOfClass("NetworkClient")
    end)
    if okFind and typeof(found) == "Instance" then
        return found
    end
    return nil
end

local Players = game:GetService("Players")
local HttpService = game:GetService("HttpService")
local RunService = game:GetService("RunService")
local GuiService: GuiService? = tryGetService("GuiService")
local TeleportService: TeleportService? = tryGetService("TeleportService")
local CoreGui: CoreGui? = tryGetService("CoreGui")
local NetworkClient: Instance? = tryGetNetworkClient()
local localPlayerRef: Player? = Players.LocalPlayer

local startClock = os.clock()

-- Executor capability probing (strict type checks for cross-executor safety)
local writeFileFn: ((string, string) -> ())? = if type(writefile) == "function" then writefile else nil
local setFpsCapFn: ((number) -> ())? = if type(setfpscap) == "function" then setfpscap else nil
local getConnectionsFn: ((RBXScriptSignal) -> { any })? = if type(getconnections) == "function" then getconnections else nil
local fireSignalFn: ((RBXScriptSignal, ...any) -> ())? = if type(firesignal) == "function" then firesignal else nil
local identifyExecutorFn: (() -> (string?, string?))? = if type(identifyexecutor) == "function"
    then identifyexecutor
    elseif type(getexecutorname) == "function" then getexecutorname
    else nil

local httpRequestFn: (({ [string]: any }) -> { [string]: any })? = if type(request) == "function"
    then request
    elseif type(http_request) == "function" then http_request
    elseif type(syn) == "table" and type(syn.request) == "function" then syn.request
    elseif type(http) == "table" and type(http.request) == "function" then http.request
    elseif type(fluxus) == "table" and type(fluxus.request) == "function" then fluxus.request
    else nil

local executorName: string? = nil
if identifyExecutorFn then
    local ok, name, version = pcall(identifyExecutorFn)
    if ok and type(name) == "string" and name ~= "" then
        if type(version) == "string" and version ~= "" then
            executorName = name .. " " .. version
        else
            executorName = name
        end
    end
end

local function trackConnection(conn: RBXScriptConnection)
    table.insert(connections, conn)
end

local function nonEmptyOrNil(value: string?): string?
    if type(value) == "string" and value ~= "" then
        return value
    end
    return nil
end

local function getUnixTimestamp(): number
    local okDt, millis = pcall(function()
        return DateTime.now().UnixTimestampMillis
    end)
    if okDt and type(millis) == "number" and millis == millis and millis < math.huge and millis > 0 then
        return math.floor(millis) / 1000
    end
    return os.time()
end

-- Build fresh HTTP header tables per request so stalled executor threads cannot race on shared tables
local AUTH_HEADER_VALUE: string? = if CONFIG.AUTH_TOKEN ~= "" then ("Bearer " .. CONFIG.AUTH_TOKEN) else nil

local function buildHttpHeaders(): { [string]: string }
    local headers: { [string]: string } = {
        ["Content-Type"] = "application/json",
        ["Accept"] = "application/json",
    }
    if AUTH_HEADER_VALUE ~= nil then
        headers["Authorization"] = AUTH_HEADER_VALUE
    end
    return headers
end

local baseHttpEndpoint = string.gsub(CONFIG.HTTP_ENDPOINT, "/+$", "")
local HEARTBEAT_URL = if baseHttpEndpoint ~= "" then (baseHttpEndpoint .. "/api/heartbeat") else ""
local EVENT_URL = if baseHttpEndpoint ~= "" then (baseHttpEndpoint .. "/api/event") else ""

local cachedUsername: string = if localPlayerRef ~= nil then localPlayerRef.Name else ""
local cachedUserId: number = if localPlayerRef ~= nil then localPlayerRef.UserId else 0
local cachedPlaceId: number = game.PlaceId
local cachedJobId: string = game.JobId
local cachedAccountId: string? = nonEmptyOrNil(CONFIG.ACCOUNT_ID)
local cachedPackageHint: string? = nonEmptyOrNil(CONFIG.PACKAGE_HINT)

-- Shared mutable runtime flags referenced by early heartbeat / disconnect watchers
local blackScreenActive = false
local measuredFps = 0

local disconnectState: {
    dataModelLoaded: boolean,
    loadedClock: number,
    bridgeReady: boolean,
    clientReplicatorSeen: boolean,
    networkConnected: boolean?,
    teleportStartedClock: number,
    lastTeleportFailClock: number,
    gameplayPaused: boolean,
    gameplayPausedSince: number,
    lastImmediateHbClock: number,
    lastPromptReconnectClock: number,
    lastEncodeWarnClock: number,
    replicatorDropCheckToken: number,
    boundNetworkClient: Instance?,
    boundPromptGui: Instance?,
    boundPromptGuiConns: { RBXScriptConnection },
    boundPromptOverlay: Instance?,
    boundOverlayConns: { RBXScriptConnection },
    watchedPromptConns: { [Instance]: { RBXScriptConnection } },
    promptInspectPending: { [Instance]: boolean },
} = {
    dataModelLoaded = false,
    loadedClock = 0,
    bridgeReady = false,
    clientReplicatorSeen = false,
    networkConnected = nil,
    teleportStartedClock = 0,
    lastTeleportFailClock = 0,
    gameplayPaused = false,
    gameplayPausedSince = 0,
    lastImmediateHbClock = 0,
    lastPromptReconnectClock = 0,
    lastEncodeWarnClock = 0,
    replicatorDropCheckToken = 0,
    boundNetworkClient = nil,
    boundPromptGui = nil,
    boundPromptGuiConns = {},
    boundPromptOverlay = nil,
    boundOverlayConns = {},
    watchedPromptConns = {},
    promptInspectPending = {},
}

local jsonEncodeFn: any = (function(): any
    local okEncMethod, jsonEncodeMethod = pcall(function()
        return (HttpService :: any).JSONEncode
    end)
    if okEncMethod and type(jsonEncodeMethod) == "function" then
        return jsonEncodeMethod
    end
    return nil
end)()

local function encodeJson(tbl: { [string]: any }): string?
    if jsonEncodeFn then
        local okEncode, encoded = pcall(jsonEncodeFn, HttpService, tbl)
        if okEncode and type(encoded) == "string" then
            return encoded
        end
        -- Clear cached method and fall through to namecall in case an executor hooks JSONEncode
        jsonEncodeFn = nil
    end
    local okEncode, encoded = pcall(function()
        return HttpService:JSONEncode(tbl)
    end)
    if okEncode and type(encoded) == "string" then
        return encoded
    end
    local nowClock = os.clock()
    if disconnectState.lastEncodeWarnClock == 0 or (nowClock - disconnectState.lastEncodeWarnClock) >= 60 then
        disconnectState.lastEncodeWarnClock = nowClock
        pcall(warn, "[PotatoBridge] JSONEncode failed:", tostring(encoded))
    end
    return nil
end

local heartbeatIntervalSec = math.max(1, CONFIG.INTERVAL_SEC)
local HEARTBEAT_INFLIGHT_TIMEOUT_SEC = math.max(30, heartbeatIntervalSec * 4)
local HEARTBEAT_MAX_BACKOFF_SEC = heartbeatIntervalSec * 6

local heartbeatInFlight = false
local heartbeatInFlightSince = 0
local heartbeatRequestSeq = 0
local heartbeatConsecutiveFailures = 0
local heartbeatNextAllowedClock = 0

local function isHttpResponseOk(okCall: boolean, resp: any): boolean
    if not okCall then
        return false
    end
    if type(resp) ~= "table" then
        return resp == true
    end
    local statusCode = resp.StatusCode or resp.status_code or resp.Status
    if type(statusCode) == "number" then
        return statusCode >= 200 and statusCode < 400
    end
    if type(resp.Success) == "boolean" then
        return resp.Success
    end
    return false
end

local function postJsonAsync(
    url: string,
    encodedBody: string,
    isHeartbeat: boolean?,
    bypassBackoff: boolean?
): boolean
    if not CONFIG.ENABLE_HTTP_BRIDGE or not httpRequestFn or url == "" then
        return false
    end

    if isHeartbeat then
        local nowClock = os.clock()
        if heartbeatInFlight then
            if (nowClock - heartbeatInFlightSince) < HEARTBEAT_INFLIGHT_TIMEOUT_SEC then
                return false
            end
            -- Recover from stalled/cancelled mobile executor HTTP call
            heartbeatInFlight = false
        end
        if not bypassBackoff and heartbeatNextAllowedClock > 0 and nowClock < heartbeatNextAllowedClock then
            return false
        end

        heartbeatInFlight = true
        heartbeatInFlightSince = nowClock
        heartbeatRequestSeq += 1
        local reqSeq = heartbeatRequestSeq
        -- Allocate an isolated request + headers table per attempt so a timed-out in-flight worker cannot collide
        local reqOpts: { [string]: any } = {
            Url = url,
            Method = "POST",
            Headers = buildHttpHeaders(),
            Body = encodedBody,
        }

        task.spawn(function()
            local okCall, resp = pcall(httpRequestFn, reqOpts)
            if reqSeq ~= heartbeatRequestSeq then
                return
            end
            heartbeatInFlight = false
            if isHttpResponseOk(okCall, resp) then
                heartbeatConsecutiveFailures = 0
                heartbeatNextAllowedClock = 0
            else
                heartbeatConsecutiveFailures += 1
                local expShift = math.min(heartbeatConsecutiveFailures, 3)
                local mult = math.min(6, 2 ^ expShift)
                local backoffSec = math.min(HEARTBEAT_MAX_BACKOFF_SEC, heartbeatIntervalSec * mult)
                local completedClock = os.clock()
                heartbeatNextAllowedClock = completedClock + math.max(heartbeatIntervalSec, backoffSec - 0.1)
            end
        end)
        return true
    end

    -- Immediate delivery for /api/event (never gated by heartbeat in-flight or backoff)
    local eventReqOpts: { [string]: any } = {
        Url = url,
        Method = "POST",
        Headers = buildHttpHeaders(),
        Body = encodedBody,
    }
    task.spawn(function()
        pcall(httpRequestFn, eventReqOpts)
    end)
    return true
end

-- Track active disconnect/teleport error so heartbeat preserves error context until fully recovered
local lastErrorCode: number? = nil
local lastErrorMessage: string? = nil
local lastErrorSource: string? = nil
local lastErrorTimestamp: number? = nil

-- Single mutable payload table reused on every heartbeat tick (nil fields are omitted by JSONEncode)
local heartbeatPayload: { [string]: any } = {
    bridgeVersion = BRIDGE_VERSION,
    timestamp = 0,
    ts = 0,
    username = cachedUsername,
    userId = cachedUserId,
    placeId = cachedPlaceId,
    jobId = cachedJobId,
    fps = 0,
    uptimeSec = 0,
    status = "ok",
    accountId = cachedAccountId,
    packageHint = cachedPackageHint,
    packageName = cachedPackageHint,
    executor = executorName,
    gameplayPaused = false,
    gameplayPausedSec = nil,
    warning = nil,
    networkConnected = nil,
    errorCode = nil,
    errorMessage = nil,
    errorSource = nil,
    errorTimestamp = nil,
}

local function refreshIdentityCache()
    if localPlayerRef == nil then
        local currentLp = Players.LocalPlayer
        if currentLp ~= nil then
            localPlayerRef = currentLp
        end
    end
    local lp = localPlayerRef
    if lp ~= nil then
        if cachedUsername == "" then
            local okName, nameVal = pcall(function()
                return lp.Name
            end)
            if okName and type(nameVal) == "string" and nameVal ~= "" then
                cachedUsername = nameVal
                heartbeatPayload.username = nameVal
            end
        end
        if cachedUserId <= 0 then
            local okUid, uidVal = pcall(function()
                return lp.UserId
            end)
            if okUid and type(uidVal) == "number" and uidVal > 0 then
                cachedUserId = uidVal
                heartbeatPayload.userId = uidVal
            end
        end
    end
    if cachedPlaceId <= 0 then
        local pid = game.PlaceId
        if pid > 0 then
            cachedPlaceId = pid
            heartbeatPayload.placeId = pid
        end
    end
    if cachedJobId == "" then
        local jid = game.JobId
        if jid ~= "" then
            cachedJobId = jid
            heartbeatPayload.jobId = jid
        end
    end
end

local function buildHeartbeatPayload(): { [string]: any }
    refreshIdentityCache()

    local now = getUnixTimestamp()
    local nowClock = os.clock()
    local hasError = lastErrorCode ~= nil or lastErrorMessage ~= nil
    local isPaused = disconnectState.gameplayPaused

    heartbeatPayload.timestamp = now
    heartbeatPayload.ts = now
    heartbeatPayload.fps = if blackScreenActive then 0 else measuredFps
    heartbeatPayload.uptimeSec = math.floor(nowClock - startClock)
    heartbeatPayload.status = if hasError then "error" elseif isPaused then "paused" else "ok"
    heartbeatPayload.gameplayPaused = isPaused
    heartbeatPayload.gameplayPausedSec = if isPaused and disconnectState.gameplayPausedSince > 0
        then math.max(0, math.floor(nowClock - disconnectState.gameplayPausedSince))
        else nil
    heartbeatPayload.warning = if isPaused then "NETWORK_PAUSE" else nil
    heartbeatPayload.networkConnected = disconnectState.networkConnected
    heartbeatPayload.errorCode = lastErrorCode
    heartbeatPayload.errorMessage = lastErrorMessage
    heartbeatPayload.errorSource = lastErrorSource
    heartbeatPayload.errorTimestamp = lastErrorTimestamp
    return heartbeatPayload
end

-- Per-user filename (e.g. potato_heartbeat_<UserId>.json) prevents shared Delta/Workspace collisions
local function buildPerUserHeartbeatFile(baseFile: string): string?
    local suffix: string? = nil
    if type(cachedUserId) == "number" and cachedUserId > 0 then
        suffix = tostring(math.floor(cachedUserId))
    elseif cachedAccountId then
        local sanitized = string.gsub(cachedAccountId, "[^%w_%-%.]", "_")
        if sanitized ~= "" then
            suffix = sanitized
        end
    end
    if not suffix then
        return nil
    end

    local stem, ext = string.match(baseFile, "^(.-)(%.json)$")
    if stem and ext then
        return stem .. "_" .. suffix .. ext
    end
    return baseFile .. "_" .. suffix .. ".json"
end

local cachedHeartbeatTargetFile: string? = nil
local cachedHeartbeatTargetHasUid = false

local function resolveHeartbeatTargetFile(): string
    if cachedHeartbeatTargetFile ~= nil and cachedHeartbeatTargetHasUid then
        return cachedHeartbeatTargetFile
    end
    local perUserFile = buildPerUserHeartbeatFile(CONFIG.HEARTBEAT_FILE)
    if perUserFile and perUserFile ~= "" then
        cachedHeartbeatTargetFile = perUserFile
        cachedHeartbeatTargetHasUid = cachedUserId > 0
        return perUserFile
    end
    cachedHeartbeatTargetFile = CONFIG.HEARTBEAT_FILE
    return CONFIG.HEARTBEAT_FILE
end

-- Write a single per-user heartbeat file (read_all_workspace_heartbeats globs potato_heartbeat*.json)
-- to halve FUSE flash writes and eliminate multi-clone race tearing on potato_heartbeat.json.
local function writeHeartbeatFile(encoded: string)
    if not CONFIG.ENABLE_FILE_BRIDGE or not writeFileFn or CONFIG.HEARTBEAT_FILE == "" then
        return
    end
    pcall(writeFileFn, resolveHeartbeatTargetFile(), encoded)
end

-- Localized error code extraction (English, Vietnamese "Mã lỗi", and generic parenthesized locales)
local function extractErrorCode(message: string?, errorEnum: any): number?
    local function parsePositiveCode(raw: string?, minVal: number?, maxVal: number?): number?
        if type(raw) ~= "string" or raw == "" then
            return nil
        end
        local parsed = tonumber(raw)
        if parsed == nil or parsed ~= parsed or parsed >= math.huge or parsed <= 0 then
            return nil
        end
        if minVal ~= nil and parsed < minVal then
            return nil
        end
        if maxVal ~= nil and parsed > maxVal then
            return nil
        end
        return math.floor(parsed)
    end

    local function matchLastCapture(text: string, pattern: string): string?
        local last: string? = nil
        for cap in string.gmatch(text, pattern) do
            last = cap
        end
        return last
    end

    if type(message) == "string" and message ~= "" then
        local lowerMsg = string.lower(message)
        -- UTF-8 byte escapes: "mã lỗi", "MÃ LỖI", and mixed-case "Mã LỖI" / "MÃ lỗi" (non-ASCII unchanged by string.lower)
        local explicit = matchLastCapture(lowerMsg, "error%s*code%s*[:=]%s*(%d+)")
            or matchLastCapture(lowerMsg, "m\195\163%s*l\225\187\151i%s*[:=]%s*(%d+)")
            or matchLastCapture(lowerMsg, "m\195\131%s*l\225\187\150i%s*[:=]%s*(%d+)")
            or matchLastCapture(lowerMsg, "m\195\163%s*l\225\187\150i%s*[:=]%s*(%d+)")
            or matchLastCapture(lowerMsg, "m\195\131%s*l\225\187\151i%s*[:=]%s*(%d+)")
            or matchLastCapture(lowerMsg, "ma%s*loi%s*[:=]%s*(%d+)")
            or matchLastCapture(lowerMsg, "code%s*[:=]%s*(%d+)")
        local explicitCode = parsePositiveCode(explicit, 1, nil)
        if explicitCode ~= nil then
            return explicitCode
        end
    end

    if errorEnum ~= nil then
        local ok, value = pcall(function()
            return (errorEnum :: any).Value
        end)
        if ok and type(value) == "number" and value == value and value < math.huge and value > 0 then
            return math.floor(value)
        end
    end

    if type(message) == "string" and message ~= "" then
        local lastParenCode: number? = nil
        local function scanParenGroup(inner: string)
            local raw = string.match(inner, "[:=]%s*(%d%d%d+)%s*%.?%s*$")
                or string.match(inner, "\239\188\154%s*(%d%d%d+)%s*%.?%s*$")
                or matchLastCapture(inner, "[:=]%s*(%d%d%d+)")
                or matchLastCapture(inner, "\239\188\154%s*(%d%d%d+)")
                or string.match(inner, "^%s*(%d%d%d+)%s*$")
            local parsed = parsePositiveCode(raw, 100, 9999)
            if parsed ~= nil then
                lastParenCode = parsed
            end
        end
        for inner in string.gmatch(message, "%(([^()]+)%)") do
            scanParenGroup(inner)
        end
        for inner in string.gmatch(message, "\239\188\136(.-)\239\188\137") do
            scanParenGroup(inner)
        end
        if lastParenCode ~= nil then
            return lastParenCode
        end

        local idRaw = matchLastCapture(message, "ID%s*=%s*(%d+)")
        local idCode = parsePositiveCode(idRaw, 1, nil)
        if idCode ~= nil then
            return idCode
        end
    end

    return nil
end

local NON_TELEPORTABLE_CODES: { [number]: boolean } = {
    [264] = true, -- Duplicate login
    [267] = true, -- Kicked / Banned by game
    [268] = true, -- Unexpected client behavior (needs clean process restart)
    [273] = true, -- Session conflict
    [280] = true, -- Outdated Roblox version (needs APK update)
    [523] = true, -- Experience closed/private
    [524] = true, -- Unauthorized / Private server permission
    [770] = true, -- Root place inactive
}

-- Opt-in native ErrorPrompt ReconnectButton click whitelist (transient errors only; never breaks VIP share_link)
local PROMPT_RECONNECT_CODES: { [number]: boolean } = {
    [260] = true, -- Error receiving data
    [261] = true, -- Error while receiving data
    [262] = true, -- Problem sending data
    [271] = true, -- Kicked / Server issue
    [272] = true, -- Lost connection
    [274] = true, -- Server shutdown / evicted
    [275] = true, -- Developer maintenance
    [277] = true, -- Lost connection to game server
    [278] = true, -- Disconnected for idling
    [279] = true, -- Failed to connect to game
    [529] = true, -- Roblox service / HTTP issue
}
local PROMPT_RECONNECT_COOLDOWN_SEC = 20

local lastEventKey = ""
local lastEventClock = 0
local lastFallbackTeleportClock = 0

local function isGuiObjectVisible(inst: Instance): boolean
    local ok, visible = pcall(function()
        if inst:IsA("ScreenGui") then
            return inst.Enabled == true
        end
        if inst:IsA("GuiObject") then
            return inst.Visible == true
        end
        return true
    end)
    return ok and visible == true
end

local function isErrorPromptVisible(prompt: Instance?): boolean
    if prompt == nil then
        return false
    end
    local cg = CoreGui
    if cg == nil then
        return false
    end
    local ok, visible = pcall(function()
        if prompt.Parent == nil then
            return false
        end
        local promptGui = cg:FindFirstChild("RobloxPromptGui")
        if promptGui == nil or not isGuiObjectVisible(promptGui) then
            return false
        end
        local overlay = promptGui:FindFirstChild("promptOverlay")
        if overlay == nil or not isGuiObjectVisible(overlay) then
            return false
        end
        if prompt.Parent ~= overlay then
            return false
        end
        return isGuiObjectVisible(prompt)
    end)
    return ok and visible == true
end

local function findVisibleErrorPrompt(): Instance?
    local cg = CoreGui
    if cg == nil then
        return nil
    end
    local ok, found = pcall(function(): Instance?
        local promptGui = cg:FindFirstChild("RobloxPromptGui")
        if promptGui == nil or not isGuiObjectVisible(promptGui) then
            return nil
        end
        local overlay = promptGui:FindFirstChild("promptOverlay")
        if overlay == nil or not isGuiObjectVisible(overlay) then
            return nil
        end
        for _, child in ipairs(overlay:GetChildren()) do
            if child.Name == "ErrorPrompt" and isGuiObjectVisible(child) then
                return child
            end
        end
        return nil
    end)
    if ok and typeof(found) == "Instance" then
        return found
    end
    return nil
end

local function readErrorPromptText(prompt: Instance): string
    local parts: { string } = {}
    local seen: { [string]: boolean } = {}
    pcall(function()
        for _, desc in ipairs(prompt:GetDescendants()) do
            if desc:IsA("TextLabel") and isGuiObjectVisible(desc) then
                local rawTxt = desc.Text
                if type(rawTxt) == "string" and rawTxt ~= "" then
                    local trimmed = string.match(rawTxt, "^%s*(.-)%s*$") or ""
                    if trimmed ~= "" and not seen[trimmed] then
                        local name = desc.Name
                        local isNamedField = name == "ErrorMessage"
                            or name == "ErrorTitle"
                            or name == "Title"
                            or name == "BodyText"
                            or name == "MessageText"
                        local insideButton = not isNamedField and desc:FindFirstAncestorWhichIsA("GuiButton") ~= nil
                        if not insideButton then
                            local hasCodeText = string.find(string.lower(trimmed), "code", 1, true) ~= nil
                                or extractErrorCode(trimmed, nil) ~= nil
                            if isNamedField or hasCodeText then
                                seen[trimmed] = true
                                table.insert(parts, trimmed)
                            end
                        end
                    end
                end
            end
        end
    end)
    if #parts > 0 then
        return table.concat(parts, " | ")
    end
    return ""
end

local function readGuiServiceError(): (number?, string, boolean, any)
    local gs = GuiService
    if gs == nil then
        return nil, "", false, nil
    end
    local okMsg, rawMsg = pcall(function()
        return gs:GetErrorMessage()
    end)
    local okCode, codeEnum = pcall(function()
        return gs:GetErrorCode()
    end)

    local messageStr = if okMsg and type(rawMsg) == "string"
        then (string.match(rawMsg, "^%s*(.-)%s*$") or "")
        else ""
    local isNonZeroEnum = false
    if okCode and codeEnum ~= nil then
        local okVal, val = pcall(function()
            return (codeEnum :: any).Value
        end)
        if okVal and type(val) == "number" and val > 0 then
            isNonZeroEnum = true
        else
            local okEnumCmp, notOk = pcall(function()
                return codeEnum ~= Enum.ConnectionError.OK
            end)
            if okEnumCmp and notOk == true then
                isNonZeroEnum = true
            end
        end
    end

    local resolvedEnum: any = if okCode then codeEnum else nil
    local code = extractErrorCode(messageStr, resolvedEnum)
    local hasError = isNonZeroEnum or messageStr ~= "" or (code ~= nil and code > 0)
    return code, messageStr, hasError, resolvedEnum
end

local maybeTriggerPromptReconnectClick: (number?, Instance?) -> () = (function()
    local function isPromptAncestryVisible(inst: Instance, stopAt: Instance): boolean
        local ok, visible = pcall(function()
            local cur: Instance? = inst
            while cur ~= nil do
                if not isGuiObjectVisible(cur) then
                    return false
                end
                if cur == stopAt then
                    return true
                end
                cur = cur.Parent
            end
            return false
        end)
        return ok and visible == true
    end

    local function findPromptReconnectButton(prompt: Instance): GuiButton?
        local function readButtonLabelLower(btn: GuiButton): string
            if btn:IsA("TextButton") and type(btn.Text) == "string" and btn.Text ~= "" then
                return string.lower(btn.Text)
            end
            local fallback = ""
            for _, desc in ipairs(btn:GetDescendants()) do
                if desc:IsA("TextLabel") and isGuiObjectVisible(desc) and type(desc.Text) == "string" and desc.Text ~= "" then
                    local low = string.lower(desc.Text)
                    if desc.Name == "ButtonText" or desc.Name == "Text" then
                        return low
                    end
                    if fallback == "" then
                        fallback = low
                    end
                end
            end
            return fallback
        end

        local function isRejectedButton(nameLower: string, labelLower: string): boolean
            if nameLower == "ok"
                or string.find(nameLower, "leave", 1, true) ~= nil
                or string.find(nameLower, "cancel", 1, true) ~= nil
                or string.find(nameLower, "close", 1, true) ~= nil
                or string.find(nameLower, "exit", 1, true) ~= nil
                or string.find(nameLower, "report", 1, true) ~= nil
                or string.find(nameLower, "dismiss", 1, true) ~= nil
                or string.find(nameLower, "okbutton", 1, true) ~= nil
            then
                return true
            end
            if labelLower ~= "" then
                if string.match(labelLower, "^%s*ok%s*$") ~= nil
                    or string.find(labelLower, "leave", 1, true) ~= nil
                    or string.find(labelLower, "cancel", 1, true) ~= nil
                    or string.find(labelLower, "close", 1, true) ~= nil
                    or string.find(labelLower, "exit", 1, true) ~= nil
                    or string.find(labelLower, "report", 1, true) ~= nil
                    or string.find(labelLower, "dismiss", 1, true) ~= nil
                    -- Vietnamese reject labels (lower/title + ALL-CAPS after ASCII string.lower):
                    -- "rời khỏi", "thoát", "hủy"/"huỷ", "đóng", "Đóng", "RỜI KHỎI", "THOÁT", "HỦY"/"HUỶ", "ĐÓNG"
                    or string.find(labelLower, "r\225\187\157i kh\225\187\143i", 1, true) ~= nil
                    or string.find(labelLower, "tho\195\161t", 1, true) ~= nil
                    or string.find(labelLower, "h\225\187\167y", 1, true) ~= nil
                    or string.find(labelLower, "hu\225\187\183", 1, true) ~= nil
                    or string.find(labelLower, "\196\145\195\179ng", 1, true) ~= nil
                    or string.find(labelLower, "\196\144\195\179ng", 1, true) ~= nil
                    or string.find(labelLower, "r\225\187\156i kh\225\187\142i", 1, true) ~= nil
                    or string.find(labelLower, "tho\195\129t", 1, true) ~= nil
                    or string.find(labelLower, "h\225\187\166y", 1, true) ~= nil
                    or string.find(labelLower, "hu\225\187\182", 1, true) ~= nil
                    or string.find(labelLower, "\196\144\195\147ng", 1, true) ~= nil
                then
                    return true
                end
            end
            return false
        end

        local function isReconnectLabel(labelLower: string): boolean
            if labelLower == "" then
                return false
            end
            return string.find(labelLower, "reconnect", 1, true) ~= nil
                or string.find(labelLower, "retry", 1, true) ~= nil
                or string.find(labelLower, "try again", 1, true) ~= nil
                or string.find(labelLower, "rejoin", 1, true) ~= nil
                -- Vietnamese reconnect labels (lower/title + ALL-CAPS after ASCII string.lower):
                -- "kết nối lại", "thử lại", "KẾT NỐI LẠI", "THỬ LẠI"
                or string.find(labelLower, "k\225\186\191t n\225\187\145i l\225\186\161i", 1, true) ~= nil
                or string.find(labelLower, "th\225\187\173 l\225\186\161i", 1, true) ~= nil
                or string.find(labelLower, "k\225\186\190t n\225\187\144i l\225\186\160i", 1, true) ~= nil
                or string.find(labelLower, "th\225\187\172 l\225\186\160i", 1, true) ~= nil
        end

        local ok, chosen = pcall(function(): GuiButton?
            local direct = prompt:FindFirstChild("ReconnectButton", true)
            if direct ~= nil and direct:IsA("GuiButton") and isPromptAncestryVisible(direct, prompt) then
                return direct
            end

            local buttonArea = prompt:FindFirstChild("ButtonArea", true)
            local primaryCandidate: GuiButton? = nil
            local visibleBtnCount = 0
            if buttonArea ~= nil then
                for _, desc in ipairs(buttonArea:GetDescendants()) do
                    if desc:IsA("GuiButton") and isPromptAncestryVisible(desc, prompt) then
                        visibleBtnCount += 1
                        local nameLow = string.lower(desc.Name)
                        local labelLow = readButtonLabelLower(desc)
                        if not isRejectedButton(nameLow, labelLow) then
                            if string.find(nameLow, "reconnect", 1, true) ~= nil
                                or string.find(nameLow, "retry", 1, true) ~= nil
                                or isReconnectLabel(labelLow)
                            then
                                return desc
                            end
                            if primaryCandidate == nil and (nameLow == "primarybutton" or nameLow == "confirmbutton") then
                                primaryCandidate = desc
                            end
                        end
                    end
                end
                if primaryCandidate ~= nil and visibleBtnCount >= 2 then
                    return primaryCandidate
                end
            end

            for _, desc in ipairs(prompt:GetDescendants()) do
                if desc:IsA("GuiButton") and isPromptAncestryVisible(desc, prompt) then
                    local nameLow = string.lower(desc.Name)
                    local labelLow = readButtonLabelLower(desc)
                    if not isRejectedButton(nameLow, labelLow) then
                        if string.find(nameLow, "reconnect", 1, true) ~= nil
                            or string.find(nameLow, "retry", 1, true) ~= nil
                            or isReconnectLabel(labelLow)
                        then
                            return desc
                        end
                    end
                end
            end
            return nil
        end)

        if ok and typeof(chosen) == "Instance" and chosen:IsA("GuiButton") then
            return chosen
        end
        return nil
    end

    local function triggerGuiButtonActivated(btn: GuiButton): boolean
        if fireSignalFn ~= nil then
            local fireFn = fireSignalFn
            local okFire = pcall(function()
                fireFn(btn.Activated)
            end)
            if okFire then
                return true
            end
        end
        if getConnectionsFn ~= nil then
            local getConns = getConnectionsFn
            local okConns, conns = pcall(function()
                return getConns(btn.Activated)
            end)
            if okConns and type(conns) == "table" then
                local firedAny = false
                for _, conn in ipairs(conns) do
                    if conn ~= nil then
                        if type(conn.Fire) == "function" then
                            local okOne = pcall(function()
                                conn:Fire()
                            end)
                            if okOne then
                                firedAny = true
                            end
                        elseif type(conn.Function) == "function" then
                            local okOne = pcall(function()
                                conn.Function()
                            end)
                            if okOne then
                                firedAny = true
                            end
                        end
                    end
                end
                if firedAny then
                    return true
                end
            end
        end
        return false
    end

    local promptReconnectInFlight = false

    return function(code: number?, promptOverride: Instance?)
        if CONFIG.ENABLE_PROMPT_RECONNECT_CLICK ~= true or not running then
            return
        end
        if fireSignalFn == nil and getConnectionsFn == nil then
            return
        end
        if code == nil or not PROMPT_RECONNECT_CODES[code] then
            return
        end
        if promptReconnectInFlight then
            return
        end
        local nowClock = os.clock()
        if disconnectState.lastPromptReconnectClock > 0
            and (nowClock - disconnectState.lastPromptReconnectClock) < PROMPT_RECONNECT_COOLDOWN_SEC
        then
            return
        end
        local prompt: Instance? = if promptOverride ~= nil and isErrorPromptVisible(promptOverride)
            then promptOverride
            else findVisibleErrorPrompt()
        if prompt == nil then
            return
        end
        local activePrompt = prompt
        local btn = findPromptReconnectButton(activePrompt)
        if btn == nil then
            return
        end
        local activeBtn = btn
        promptReconnectInFlight = true
        local okSpawn = pcall(task.spawn, function()
            if running and activeBtn.Parent ~= nil and isErrorPromptVisible(activePrompt) then
                local okClick, fired = pcall(triggerGuiButtonActivated, activeBtn)
                if okClick and fired == true then
                    disconnectState.lastPromptReconnectClock = os.clock()
                end
            end
            promptReconnectInFlight = false
        end)
        if not okSpawn then
            promptReconnectInFlight = false
        end
    end
end)()

local function maybeTriggerInGameFallback(code: number?, teleportResult: Enum.TeleportResult?)
    if not CONFIG.ENABLE_IN_GAME_TELEPORT_FALLBACK then
        return
    end
    local ts = TeleportService
    if ts == nil then
        return
    end
    if code and NON_TELEPORTABLE_CODES[code] then
        return
    end
    local now = os.clock()
    local delaySec = CONFIG.TELEPORT_FALLBACK_DELAY_SEC
    if teleportResult == Enum.TeleportResult.Flooded then
        delaySec = math.max(delaySec, 15)
    end
    if lastFallbackTeleportClock > 0 and (now - lastFallbackTeleportClock) < delaySec then
        return
    end
    lastFallbackTeleportClock = now

    task.spawn(function()
        task.wait(delaySec)
        if not running then
            return
        end
        local lp = localPlayerRef or Players.LocalPlayer
        if lp == nil then
            return
        end
        pcall(function()
            ts:Teleport(game.PlaceId, lp)
        end)
    end)
end

local function reportErrorEvent(
    source: string,
    code: number?,
    message: string,
    teleportResult: Enum.TeleportResult?,
    skipImmediateHeartbeat: boolean?
)
    refreshIdentityCache()

    local cleanMessage = if message ~= "" then message else "Unknown Roblox error"
    local dedupKey = tostring(code or "none") .. "|" .. cleanMessage
    local nowClock = os.clock()
    if dedupKey == lastEventKey and lastEventClock > 0 and (nowClock - lastEventClock) < 2.0 then
        -- Still attempt opt-in ReconnectButton click in case ErrorPrompt finished mounting right after GuiService fired
        maybeTriggerPromptReconnectClick(code, nil)
        return
    end

    local nowTs = getUnixTimestamp()
    local gainedNewCode = lastErrorCode == nil and code ~= nil
    local sameActiveCode = code ~= nil and code == lastErrorCode and lastErrorTimestamp ~= nil
    local keepOriginalTs = lastErrorTimestamp ~= nil and (
        (code == lastErrorCode and cleanMessage == lastErrorMessage)
        or (sameActiveCode and lastEventClock > 0 and (nowClock - lastEventClock) < 2.0)
    )

    lastEventKey = dedupKey
    lastEventClock = nowClock
    lastErrorCode = code
    lastErrorMessage = cleanMessage
    lastErrorSource = source
    if not keepOriginalTs then
        lastErrorTimestamp = nowTs
    end

    -- Immediately refresh heartbeat file and push /api/heartbeat (throttled & skipped if already in-flight)
    if not skipImmediateHeartbeat then
        local hbEncoded = encodeJson(buildHeartbeatPayload())
        if hbEncoded then
            writeHeartbeatFile(hbEncoded)
            if gainedNewCode
                or disconnectState.lastImmediateHbClock == 0
                or (nowClock - disconnectState.lastImmediateHbClock) >= 1.0
            then
                if postJsonAsync(HEARTBEAT_URL, hbEncoded, true, true) then
                    disconnectState.lastImmediateHbClock = nowClock
                end
            end
        end
    end

    -- Immediately push event to /api/event
    local eventPayload: { [string]: any } = {
        source = source,
        message = cleanMessage,
        ts = nowTs,
        timestamp = nowTs,
        username = cachedUsername,
        userId = cachedUserId,
        placeId = cachedPlaceId,
        jobId = cachedJobId,
    }
    if code ~= nil then
        eventPayload.errorCode = code
    end
    if cachedAccountId then
        eventPayload.accountId = cachedAccountId
    end
    if cachedPackageHint then
        eventPayload.packageHint = cachedPackageHint
        eventPayload.packageName = cachedPackageHint
    end
    if teleportResult ~= nil then
        eventPayload.teleportResult = teleportResult.Name
        eventPayload.teleportResultValue = teleportResult.Value
    end

    local evEncoded = encodeJson(eventPayload)
    if evEncoded then
        postJsonAsync(EVENT_URL, evEncoded, false)
    end
    maybeTriggerPromptReconnectClick(code, nil)
    maybeTriggerInGameFallback(code, teleportResult)
end

local function isGenericErrorMessage(msg: string?): boolean
    return msg == nil
        or msg == ""
        or msg == "Unknown Roblox error"
        or msg == "ErrorPrompt displayed"
        or msg == "GuiService error"
        or msg == "ClientReplicator disconnected"
end

local function checkClientReplicator(): (boolean, boolean, boolean)
    if NetworkClient == nil then
        NetworkClient = tryGetNetworkClient()
    end
    local nc = NetworkClient
    if nc == nil then
        return false, false, false
    end
    local okFind, rep = pcall(function()
        return nc:FindFirstChildOfClass("ClientReplicator")
    end)
    if not okFind then
        return false, false, false
    end
    if rep ~= nil then
        disconnectState.clientReplicatorSeen = true
        return true, true, false
    end
    local nowClock = os.clock()
    local inTeleport = disconnectState.teleportStartedClock > 0
        and (nowClock - disconnectState.teleportStartedClock) < 10.0
    if inTeleport then
        return true, false, false
    end
    if disconnectState.clientReplicatorSeen then
        return true, false, true
    end
    if disconnectState.dataModelLoaded and (nowClock - disconnectState.loadedClock) >= 5.0 then
        return true, false, true
    end
    return true, false, false
end

local function pollGameplayPaused()
    local lp = localPlayerRef or Players.LocalPlayer
    if lp == nil then
        disconnectState.gameplayPaused = false
        disconnectState.gameplayPausedSince = 0
        return
    end
    local okPaused, rawPaused = pcall(function()
        return lp.GameplayPaused
    end)
    local isPaused = okPaused and rawPaused == true
    if isPaused then
        if not disconnectState.gameplayPaused then
            disconnectState.gameplayPaused = true
            disconnectState.gameplayPausedSince = os.clock()
        end
    else
        disconnectState.gameplayPaused = false
        disconnectState.gameplayPausedSince = 0
    end
end

local syncDisconnectState: (boolean, boolean) -> (boolean, boolean)

local ensurePromptOverlayWatcher: () -> () = (function()
    local function disconnectList(list: { RBXScriptConnection })
        for _, conn in ipairs(list) do
            pcall(function()
                conn:Disconnect()
            end)
        end
        table.clear(list)
    end

    local function unwatchErrorPrompt(prompt: Instance)
        local pConns = disconnectState.watchedPromptConns[prompt]
        if pConns ~= nil then
            disconnectState.watchedPromptConns[prompt] = nil
            disconnectList(pConns)
        end
        disconnectState.promptInspectPending[prompt] = nil
    end

    local function cleanupOverlayWatchers()
        disconnectState.boundPromptOverlay = nil
        disconnectList(disconnectState.boundOverlayConns)
        for prompt, pConns in pairs(disconnectState.watchedPromptConns) do
            disconnectList(pConns)
            disconnectState.watchedPromptConns[prompt] = nil
        end
        table.clear(disconnectState.promptInspectPending)
    end

    local function cleanupPromptWatchers()
        cleanupOverlayWatchers()
        disconnectState.boundPromptGui = nil
        disconnectList(disconnectState.boundPromptGuiConns)
    end
    cleanupPromptWatchersFn = cleanupPromptWatchers

    local function inspectErrorPrompt(prompt: Instance)
        if prompt.Name ~= "ErrorPrompt" then
            return
        end
        if disconnectState.promptInspectPending[prompt] then
            return
        end
        disconnectState.promptInspectPending[prompt] = true

        task.spawn(function()
            -- Wait briefly for prompt TextLabels to populate, then verify prompt is visibly displayed
            task.wait(0.25)
            disconnectState.promptInspectPending[prompt] = nil
            if not running or not isErrorPromptVisible(prompt) then
                return
            end

            local promptMsg = readErrorPromptText(prompt)
            local guiCode, guiMsg, _, guiCodeEnum = readGuiServiceError()
            local combinedMsg = if promptMsg ~= ""
                then promptMsg
                elseif guiMsg ~= "" then guiMsg
                else "ErrorPrompt displayed"
            local code = extractErrorCode(combinedMsg, guiCodeEnum) or guiCode
            if code == nil and lastErrorCode ~= nil then
                code = lastErrorCode
            end
            reportErrorEvent("CoreGui.ErrorPrompt", code, combinedMsg, nil, false)
        end)
    end

    local function watchErrorPrompt(prompt: Instance)
        if prompt.Name ~= "ErrorPrompt" or not running then
            return
        end
        local stalePrompts: { Instance } = {}
        for existing in pairs(disconnectState.watchedPromptConns) do
            local okParent, parent = pcall(function()
                return existing.Parent
            end)
            if not okParent or parent == nil then
                table.insert(stalePrompts, existing)
            end
        end
        for _, stale in ipairs(stalePrompts) do
            unwatchErrorPrompt(stale)
        end

        if disconnectState.watchedPromptConns[prompt] ~= nil then
            return
        end
        local pConns: { RBXScriptConnection } = {}
        disconnectState.watchedPromptConns[prompt] = pConns

        local function bindPromptLabel(desc: Instance)
            if not desc:IsA("TextLabel") then
                return
            end
            local name = desc.Name
            if name ~= "ErrorMessage"
                and name ~= "ErrorTitle"
                and name ~= "Title"
                and name ~= "BodyText"
                and name ~= "MessageText"
            then
                return
            end
            local okConn, conn = pcall(function()
                return desc:GetPropertyChangedSignal("Text"):Connect(function()
                    if running and isErrorPromptVisible(prompt) then
                        inspectErrorPrompt(prompt)
                    end
                end)
            end)
            if okConn and conn ~= nil then
                table.insert(pConns, conn)
            end
        end

        if prompt:IsA("GuiObject") then
            local okVis, visConn = pcall(function()
                return prompt:GetPropertyChangedSignal("Visible"):Connect(function()
                    if not running then
                        return
                    end
                    if isErrorPromptVisible(prompt) then
                        inspectErrorPrompt(prompt)
                    else
                        task.defer(function()
                            if running then
                                syncDisconnectState(false, false)
                            end
                        end)
                    end
                end)
            end)
            if okVis and visConn ~= nil then
                table.insert(pConns, visConn)
            end
        end

        pcall(function()
            for _, desc in ipairs(prompt:GetDescendants()) do
                bindPromptLabel(desc)
            end
        end)

        local okDesc, descConn = pcall(function()
            return prompt.DescendantAdded:Connect(function(desc: Instance)
                if not running then
                    return
                end
                bindPromptLabel(desc)
                if CONFIG.ENABLE_PROMPT_RECONNECT_CLICK == true
                    and desc:IsA("GuiButton")
                    and lastErrorCode ~= nil
                    and isErrorPromptVisible(prompt)
                then
                    maybeTriggerPromptReconnectClick(lastErrorCode, prompt)
                end
            end)
        end)
        if okDesc and descConn ~= nil then
            table.insert(pConns, descConn)
        end
    end

    local function bindPromptOverlay(overlay: Instance)
        if disconnectState.boundPromptOverlay == overlay then
            return
        end
        cleanupOverlayWatchers()
        disconnectState.boundPromptOverlay = overlay

        local function scanOverlayChildren()
            pcall(function()
                for _, child in ipairs(overlay:GetChildren()) do
                    if child.Name == "ErrorPrompt" then
                        watchErrorPrompt(child)
                        if isErrorPromptVisible(child) then
                            inspectErrorPrompt(child)
                        end
                    end
                end
            end)
        end

        if overlay:IsA("GuiObject") then
            local okVis, visConn = pcall(function()
                return overlay:GetPropertyChangedSignal("Visible"):Connect(function()
                    if not running then
                        return
                    end
                    if isGuiObjectVisible(overlay) then
                        scanOverlayChildren()
                    else
                        task.defer(function()
                            if running then
                                syncDisconnectState(false, false)
                            end
                        end)
                    end
                end)
            end)
            if okVis and visConn ~= nil then
                table.insert(disconnectState.boundOverlayConns, visConn)
            end
        end

        local okAdd, addConn = pcall(function()
            return overlay.ChildAdded:Connect(function(child: Instance)
                if running and child.Name == "ErrorPrompt" then
                    watchErrorPrompt(child)
                    inspectErrorPrompt(child)
                end
            end)
        end)
        if okAdd and addConn ~= nil then
            table.insert(disconnectState.boundOverlayConns, addConn)
        end

        local okRem, remConn = pcall(function()
            return overlay.ChildRemoved:Connect(function(child: Instance)
                if child.Name == "ErrorPrompt" then
                    unwatchErrorPrompt(child)
                    if running then
                        task.defer(function()
                            if running then
                                syncDisconnectState(false, false)
                            end
                        end)
                    end
                end
            end)
        end)
        if okRem and remConn ~= nil then
            table.insert(disconnectState.boundOverlayConns, remConn)
        end

        scanOverlayChildren()
    end

    local function bindPromptGui(promptGui: Instance)
        if disconnectState.boundPromptGui == promptGui then
            local okOv, existingOv = pcall(function()
                return promptGui:FindFirstChild("promptOverlay")
            end)
            if okOv and typeof(existingOv) == "Instance" then
                bindPromptOverlay(existingOv)
            end
            return
        end
        cleanupPromptWatchers()
        disconnectState.boundPromptGui = promptGui

        if promptGui:IsA("ScreenGui") then
            local okEn, enConn = pcall(function()
                return promptGui:GetPropertyChangedSignal("Enabled"):Connect(function()
                    if not running then
                        return
                    end
                    if isGuiObjectVisible(promptGui) then
                        local ov = disconnectState.boundPromptOverlay
                        if ov ~= nil then
                            pcall(function()
                                for _, child in ipairs(ov:GetChildren()) do
                                    if child.Name == "ErrorPrompt" and isErrorPromptVisible(child) then
                                        inspectErrorPrompt(child)
                                    end
                                end
                            end)
                        end
                    else
                        task.defer(function()
                            if running then
                                syncDisconnectState(false, false)
                            end
                        end)
                    end
                end)
            end)
            if okEn and enConn ~= nil then
                table.insert(disconnectState.boundPromptGuiConns, enConn)
            end
        end

        local okAdd, addConn = pcall(function()
            return promptGui.ChildAdded:Connect(function(child: Instance)
                if running and child.Name == "promptOverlay" then
                    bindPromptOverlay(child)
                end
            end)
        end)
        if okAdd and addConn ~= nil then
            table.insert(disconnectState.boundPromptGuiConns, addConn)
        end

        local okRem, remConn = pcall(function()
            return promptGui.ChildRemoved:Connect(function(child: Instance)
                if child == disconnectState.boundPromptOverlay then
                    cleanupOverlayWatchers()
                    if running then
                        task.defer(function()
                            if running then
                                syncDisconnectState(false, false)
                            end
                        end)
                    end
                end
            end)
        end)
        if okRem and remConn ~= nil then
            table.insert(disconnectState.boundPromptGuiConns, remConn)
        end

        local okOv, existingOv = pcall(function()
            return promptGui:FindFirstChild("promptOverlay")
        end)
        if okOv and typeof(existingOv) == "Instance" then
            bindPromptOverlay(existingOv)
        end
    end

    local function ensurePromptOverlayWatcherImpl()
        local cg = CoreGui
        if cg == nil then
            cg = tryGetService("CoreGui")
            CoreGui = cg
        end
        if cg == nil then
            return
        end
        local existingOv = disconnectState.boundPromptOverlay
        if existingOv ~= nil then
            local okParent, ovParent = pcall(function()
                return existingOv.Parent
            end)
            if okParent and ovParent ~= nil and disconnectState.boundPromptGui ~= nil then
                local okGuiParent, guiParent = pcall(function()
                    return (disconnectState.boundPromptGui :: Instance).Parent
                end)
                if okGuiParent and guiParent ~= nil then
                    return
                end
            end
        end
        local okGui, promptGui = pcall(function()
            return cg:FindFirstChild("RobloxPromptGui")
        end)
        if okGui and typeof(promptGui) == "Instance" then
            bindPromptGui(promptGui)
        elseif disconnectState.boundPromptGui ~= nil then
            cleanupPromptWatchers()
        end
    end

    return ensurePromptOverlayWatcherImpl
end)()

local function ensureNetworkClientWatcher()
    local function isClientReplicatorInstance(inst: Instance): boolean
        local ok, matched = pcall(function()
            return inst:IsA("ClientReplicator") or inst.ClassName == "ClientReplicator"
        end)
        return ok and matched == true
    end
    if NetworkClient == nil then
        NetworkClient = tryGetNetworkClient()
    end
    local nc = NetworkClient
    if nc == nil or disconnectState.boundNetworkClient == nc then
        return
    end
    disconnectState.boundNetworkClient = nc

    local okRep, existingRep = pcall(function()
        return nc:FindFirstChildOfClass("ClientReplicator")
    end)
    if okRep and existingRep ~= nil then
        disconnectState.clientReplicatorSeen = true
        disconnectState.networkConnected = true
    end

    pcall(function()
        trackConnection(nc.ChildAdded:Connect(function(child: Instance)
            if not running or not isClientReplicatorInstance(child) then
                return
            end
            disconnectState.clientReplicatorSeen = true
            disconnectState.networkConnected = true
            disconnectState.teleportStartedClock = 0
            disconnectState.replicatorDropCheckToken += 1
            task.defer(function()
                if running then
                    syncDisconnectState(false, false)
                end
            end)
        end))
    end)

    pcall(function()
        trackConnection(nc.ChildRemoved:Connect(function(child: Instance)
            if not running or not isClientReplicatorInstance(child) then
                return
            end
            disconnectState.clientReplicatorSeen = true
            disconnectState.replicatorDropCheckToken += 1
            local token = disconnectState.replicatorDropCheckToken
            task.spawn(function()
                -- Delay briefly so GuiService / ErrorPrompt can populate the exact error code first
                task.wait(0.35)
                if not running or token ~= disconnectState.replicatorDropCheckToken then
                    return
                end
                syncDisconnectState(true, false)
            end)
        end))
    end)
end

syncDisconnectState = function(emitEventOnNewError: boolean, skipImmediateHeartbeat: boolean): (boolean, boolean)
    ensurePromptOverlayWatcher()
    ensureNetworkClientWatcher()
    pollGameplayPaused()

    local guiCode, guiMsg, hasGuiError, guiCodeEnum = readGuiServiceError()
    local visiblePrompt = findVisibleErrorPrompt()
    local ncProbeOk, ncPresent, ncDropped = checkClientReplicator()
    disconnectState.networkConnected = if ncProbeOk then ncPresent else nil

    local detectedSource: string? = nil
    local detectedCode: number? = nil
    local detectedMessage = ""
    local keepExistingActive = false

    if visiblePrompt ~= nil then
        local promptMsg = readErrorPromptText(visiblePrompt)
        local promptCode = extractErrorCode(if promptMsg ~= "" then promptMsg else guiMsg, guiCodeEnum)
        detectedSource = "CoreGui.ErrorPrompt"
        detectedCode = promptCode or guiCode
        detectedMessage = if promptMsg ~= ""
            then promptMsg
            elseif guiMsg ~= "" then guiMsg
            else "ErrorPrompt displayed"
        if detectedCode == nil and lastErrorCode ~= nil then
            detectedCode = lastErrorCode
        end
        if detectedMessage == "ErrorPrompt displayed" and lastErrorMessage ~= nil and not isGenericErrorMessage(lastErrorMessage) then
            detectedMessage = lastErrorMessage
        end
    elseif hasGuiError then
        detectedSource = "GuiService.ErrorMessageChanged"
        detectedCode = guiCode
        detectedMessage = if guiMsg ~= ""
            then guiMsg
            elseif guiCode ~= nil then ("ConnectionError (Error Code: " .. tostring(guiCode) .. ")")
            else "GuiService error"
    elseif ncDropped then
        if lastErrorCode ~= nil or lastErrorMessage ~= nil then
            keepExistingActive = true
        else
            detectedSource = "NetworkClient.ClientReplicator"
            detectedCode = nil
            detectedMessage = "ClientReplicator disconnected"
        end
    end

    if keepExistingActive then
        return true, false
    end

    if detectedSource ~= nil then
        local activeSource = detectedSource
        local isNew = lastErrorCode == nil and lastErrorMessage == nil
        local gainedCode = lastErrorCode == nil and detectedCode ~= nil
        local changedCode = detectedCode ~= nil and lastErrorCode ~= nil and detectedCode ~= lastErrorCode
        local upgradedPlaceholder = isGenericErrorMessage(lastErrorMessage) and not isGenericErrorMessage(detectedMessage)
        local upgradedFromGui = lastErrorSource == "GuiService.ErrorMessageChanged"
            and activeSource == "CoreGui.ErrorPrompt"
            and not isGenericErrorMessage(detectedMessage)
            and #detectedMessage > #(lastErrorMessage or "")
        local changedDistinctMsg = detectedMessage ~= ""
            and not isGenericErrorMessage(detectedMessage)
            and lastErrorMessage ~= nil
            and detectedMessage ~= lastErrorMessage
            and detectedCode == lastErrorCode
            and lastErrorSource == activeSource

        local shouldUpdate = isNew
            or gainedCode
            or changedCode
            or upgradedPlaceholder
            or upgradedFromGui
            or changedDistinctMsg

        if shouldUpdate then
            if emitEventOnNewError then
                reportErrorEvent(activeSource, detectedCode, detectedMessage, nil, skipImmediateHeartbeat)
            else
                lastErrorCode = detectedCode
                lastErrorMessage = detectedMessage
                lastErrorSource = activeSource
                if lastErrorTimestamp == nil or changedCode then
                    lastErrorTimestamp = getUnixTimestamp()
                end
            end
        end

        if visiblePrompt ~= nil then
            maybeTriggerPromptReconnectClick(detectedCode or lastErrorCode, visiblePrompt)
        end
        return true, shouldUpdate
    end

    -- Clear active error state only when prompt is gone AND GetErrorCode() == OK AND ClientReplicator is present
    if lastErrorCode ~= nil or lastErrorMessage ~= nil then
        local replicatorOkForClear = (not ncProbeOk) or ncPresent
        local recentTeleportFail = lastErrorSource == "TeleportService.TeleportInitFailed"
            and disconnectState.lastTeleportFailClock > 0
            and (os.clock() - disconnectState.lastTeleportFailClock) < 2.0
        if replicatorOkForClear and not recentTeleportFail then
            lastErrorCode = nil
            lastErrorMessage = nil
            lastErrorSource = nil
            lastErrorTimestamp = nil
            lastEventKey = ""
            disconnectState.lastTeleportFailClock = 0
        else
            return true, false
        end
    end

    return false, false
end

local function sendHeartbeat()
    local _, errUpdated = syncDisconnectState(true, true)
    local encoded = encodeJson(buildHeartbeatPayload())
    if not encoded then
        return
    end
    writeHeartbeatFile(encoded)
    postJsonAsync(HEARTBEAT_URL, encoded, true, errUpdated)
end

-- Register disconnect/error watchers BEFORE game.Loaded:Wait() so initial-load errors (277/279/524/529/773) are caught
if GuiService ~= nil then
    local gs = GuiService
    pcall(function()
        trackConnection(gs.ErrorMessageChanged:Connect(function(argMsg: string?)
            if not running then
                return
            end
            local guiCode, guiMsg, hasGuiError, guiCodeEnum = readGuiServiceError()
            if guiMsg == "" and type(argMsg) == "string" then
                local trimmedArg = string.match(argMsg, "^%s*(.-)%s*$") or ""
                if trimmedArg ~= "" then
                    guiMsg = trimmedArg
                    guiCode = extractErrorCode(guiMsg, guiCodeEnum) or guiCode
                    hasGuiError = true
                end
            end
            if hasGuiError then
                local msgToReport = if guiMsg ~= ""
                    then guiMsg
                    elseif guiCode ~= nil then ("ConnectionError (Error Code: " .. tostring(guiCode) .. ")")
                    else "GuiService error"
                reportErrorEvent("GuiService.ErrorMessageChanged", guiCode, msgToReport, nil, false)
            else
                syncDisconnectState(false, false)
            end
        end))
    end)
end

if TeleportService ~= nil then
    local ts = TeleportService
    pcall(function()
        trackConnection(ts.TeleportInitFailed:Connect(function(
            player: Player,
            teleportResult: Enum.TeleportResult,
            errorMessage: string,
            _placeId: number,
            _teleportOptions: TeleportOptions?
        )
            if not running then
                return
            end
            local lp = localPlayerRef or Players.LocalPlayer
            if player ~= nil and lp ~= nil and player ~= lp then
                return
            end
            disconnectState.teleportStartedClock = 0
            disconnectState.lastTeleportFailClock = os.clock()
            local resultLabel = "Unknown"
            if teleportResult ~= nil then
                local okName, nameVal = pcall(function()
                    return (teleportResult :: any).Name
                end)
                if okName and nameVal ~= nil then
                    resultLabel = tostring(nameVal)
                else
                    resultLabel = tostring(teleportResult)
                end
            end
            local msg = if type(errorMessage) == "string" and errorMessage ~= ""
                then errorMessage
                else ("TeleportInitFailed: " .. resultLabel)
            local code = extractErrorCode(msg, nil)
            reportErrorEvent("TeleportService.TeleportInitFailed", code, msg, teleportResult, false)
        end))
    end)
end

if CoreGui ~= nil then
    local cg = CoreGui
    pcall(function()
        trackConnection(cg.ChildAdded:Connect(function(child: Instance)
            if running and child.Name == "RobloxPromptGui" then
                ensurePromptOverlayWatcher()
            end
        end))
    end)
    pcall(function()
        trackConnection(cg.ChildRemoved:Connect(function(child: Instance)
            if child == disconnectState.boundPromptGui then
                if cleanupPromptWatchersFn ~= nil then
                    pcall(cleanupPromptWatchersFn)
                end
                if running then
                    task.defer(function()
                        if running then
                            syncDisconnectState(false, false)
                        end
                    end)
                end
            end
        end))
    end)
end

ensurePromptOverlayWatcher()
ensureNetworkClientWatcher()
syncDisconnectState(true, false)

-- Poll disconnect signals during pre-load in case game.Loaded never fires (never emits fake status="ok" pre-load)
task.spawn(function()
    while running and not disconnectState.bridgeReady do
        task.wait(heartbeatIntervalSec)
        if not running or disconnectState.bridgeReady then
            break
        end
        local hasErr, errUpdated = syncDisconnectState(true, true)
        if hasErr then
            local encoded = encodeJson(buildHeartbeatPayload())
            if encoded then
                writeHeartbeatFile(encoded)
                postJsonAsync(HEARTBEAT_URL, encoded, true, errUpdated)
            end
        end
    end
end)

-- Wait for DataModel and LocalPlayer before applying visual tweaks / anti-AFK (event-driven, no per-frame spin)
if not game:IsLoaded() then
    game.Loaded:Wait()
end
if not running then
    return
end

local LocalPlayer = Players.LocalPlayer
while not LocalPlayer and running do
    local okWait = pcall(function()
        Players:GetPropertyChangedSignal("LocalPlayer"):Wait()
    end)
    LocalPlayer = Players.LocalPlayer
    if not LocalPlayer and not okWait then
        task.wait(0.1)
    end
end
if not running or not LocalPlayer then
    return
end

localPlayerRef = LocalPlayer
disconnectState.dataModelLoaded = true
disconnectState.loadedClock = os.clock()
refreshIdentityCache()

local VirtualUser: any = tryGetService("VirtualUser")

-- Apply FPS cap only when explicitly > 0 (0 = unchanged)
if CONFIG.FPS_CAP > 0 and setFpsCapFn then
    pcall(setFpsCapFn, CONFIG.FPS_CAP)
end

-- Enhanced black screen mode (all guarded in pcall, original settings restored in _POTATO_BRIDGE_STOP)
local blackScreenToken = 0
local saved3dRenderingDisabled = false
local blackScreenGui: ScreenGui? = nil
local savedLighting: Lighting? = nil
local savedGlobalShadows: boolean? = nil
local savedFogEnd: number? = nil
local disabledPostEffects: { Instance } = {}
local savedTerrain: Terrain? = nil
local savedWaterWaveSize: number? = nil
local savedWaterWaveSpeed: number? = nil
local savedWaterReflectance: number? = nil
local savedWaterTransparency: number? = nil
local savedRenderSettings: any = nil
local savedQualityLevel: any = nil
local savedSoundVolumes: { { instance: Instance, volume: number } } = {}
local savedUserGameSettings: any = nil
local savedMasterVolume: number? = nil
local savedGameQualityLevel: any = nil

local function restorePersistentUserGameSettings()
    if savedUserGameSettings == nil then
        return
    end
    local ugs = savedUserGameSettings
    local prevVol = savedMasterVolume
    local prevGameQuality = savedGameQualityLevel
    savedUserGameSettings = nil
    savedMasterVolume = nil
    savedGameQualityLevel = nil
    if prevVol ~= nil then
        pcall(function()
            ugs.MasterVolume = prevVol
        end)
    end
    if prevGameQuality ~= nil then
        pcall(function()
            ugs.SavedQualityLevel = prevGameQuality
        end)
    end
end

local function destroyStaleBlackScreenIn(parent: Instance?, keepGui: Instance?)
    if parent == nil then
        return
    end
    pcall(function()
        local existing = parent:FindFirstChild("PotatoBridgeBlackScreen")
        if existing and existing ~= keepGui and existing:IsA("ScreenGui") then
            existing:Destroy()
        end
    end)
end

local function restoreBlackScreen()
    if not blackScreenActive then
        restorePersistentUserGameSettings()
        return
    end
    blackScreenActive = false
    blackScreenToken += 1

    if saved3dRenderingDisabled then
        saved3dRenderingDisabled = false
        pcall(function()
            local setRendering = (RunService :: any).Set3dRenderingEnabled
            if type(setRendering) == "function" then
                RunService:Set3dRenderingEnabled(true)
            end
        end)
    end

    if blackScreenGui ~= nil then
        local gui = blackScreenGui
        blackScreenGui = nil
        pcall(function()
            gui:Destroy()
        end)
    end

    if savedLighting ~= nil then
        local lighting = savedLighting
        local prevShadows = savedGlobalShadows
        local prevFogEnd = savedFogEnd
        savedLighting = nil
        savedGlobalShadows = nil
        savedFogEnd = nil
        if prevShadows ~= nil then
            pcall(function()
                lighting.GlobalShadows = prevShadows
            end)
        end
        if prevFogEnd ~= nil then
            pcall(function()
                lighting.FogEnd = prevFogEnd
            end)
        end
    end

    if #disabledPostEffects > 0 then
        for _, effect in ipairs(disabledPostEffects) do
            pcall(function()
                if effect.Parent ~= nil and effect:IsA("PostEffect") then
                    effect.Enabled = true
                end
            end)
        end
        table.clear(disabledPostEffects)
    end

    if savedTerrain ~= nil then
        local terrain = savedTerrain
        local prevWaveSize = savedWaterWaveSize
        local prevWaveSpeed = savedWaterWaveSpeed
        local prevReflectance = savedWaterReflectance
        local prevTransparency = savedWaterTransparency
        savedTerrain = nil
        savedWaterWaveSize = nil
        savedWaterWaveSpeed = nil
        savedWaterReflectance = nil
        savedWaterTransparency = nil
        pcall(function()
            if prevWaveSize ~= nil then
                terrain.WaterWaveSize = prevWaveSize
            end
            if prevWaveSpeed ~= nil then
                terrain.WaterWaveSpeed = prevWaveSpeed
            end
            if prevReflectance ~= nil then
                terrain.WaterReflectance = prevReflectance
            end
            if prevTransparency ~= nil then
                terrain.WaterTransparency = prevTransparency
            end
        end)
    end

    if savedRenderSettings ~= nil and savedQualityLevel ~= nil then
        local renderSettings = savedRenderSettings
        local prevQuality = savedQualityLevel
        savedRenderSettings = nil
        savedQualityLevel = nil
        pcall(function()
            renderSettings.QualityLevel = prevQuality
        end)
    else
        savedRenderSettings = nil
        savedQualityLevel = nil
    end

    if #savedSoundVolumes > 0 then
        for _, entry in ipairs(savedSoundVolumes) do
            pcall(function()
                if entry.instance.Parent ~= nil then
                    local soundObj: any = entry.instance
                    soundObj.Volume = entry.volume
                end
            end)
        end
        table.clear(savedSoundVolumes)
    end

    restorePersistentUserGameSettings()
end

local function applyBlackScreen()
    if blackScreenActive then
        return
    end
    blackScreenActive = true
    blackScreenToken += 1
    local currentToken = blackScreenToken
    restoreBlackScreenFn = restoreBlackScreen

    pcall(function()
        local setRendering = (RunService :: any).Set3dRenderingEnabled
        if type(setRendering) == "function" then
            RunService:Set3dRenderingEnabled(false)
            saved3dRenderingDisabled = true
        end
    end)

    -- Full-black OLED overlay kept below CoreGui.RobloxPromptGui so ErrorPrompt stays visible
    pcall(function()
        local huiParent: Instance? = nil
        if type(gethui) == "function" then
            local okHui, hui = pcall(gethui)
            if okHui and typeof(hui) == "Instance" then
                destroyStaleBlackScreenIn(hui, nil)
                -- Some mobile executors return a high-order ScreenGui (or a descendant inside one)
                -- from gethui(); nesting inside it ignores DisplayOrder = -1 and obscures ErrorPrompt.
                if not hui:IsA("ScreenGui") and hui:FindFirstAncestorOfClass("ScreenGui") == nil then
                    huiParent = hui
                end
            end
        end
        destroyStaleBlackScreenIn(CoreGui, nil)
        destroyStaleBlackScreenIn(LocalPlayer:FindFirstChildOfClass("PlayerGui"), nil)

        local gui = Instance.new("ScreenGui")
        gui.Name = "PotatoBridgeBlackScreen"
        gui.IgnoreGuiInset = true
        gui.ResetOnSpawn = false
        gui.DisplayOrder = -1
        pcall(function()
            gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
        end)

        local backdrop = Instance.new("Frame")
        backdrop.Name = "OledBackdrop"
        backdrop.Position = UDim2.fromScale(0, 0)
        backdrop.Size = UDim2.fromScale(1, 1)
        backdrop.BackgroundColor3 = Color3.new(0, 0, 0)
        backdrop.BackgroundTransparency = 0
        backdrop.BorderSizePixel = 0
        backdrop.Active = false
        backdrop.Parent = gui

        if huiParent ~= nil then
            pcall(function()
                gui.Parent = huiParent
            end)
        end
        if gui.Parent == nil and CoreGui ~= nil then
            pcall(function()
                gui.Parent = CoreGui
            end)
        end
        if gui.Parent ~= nil then
            blackScreenGui = gui
            return
        end

        -- PlayerGui always renders below CoreGui.RobloxPromptGui; use high DisplayOrder to cover game HUD (>= 0)
        local function parentInPlayerGui(pg: Instance)
            if not running or not blackScreenActive or currentToken ~= blackScreenToken then
                pcall(function()
                    gui:Destroy()
                end)
                return
            end
            destroyStaleBlackScreenIn(pg, gui)
            gui.DisplayOrder = 999999
            local okPgParent = pcall(function()
                gui.Parent = pg
            end)
            if okPgParent and gui.Parent ~= nil then
                blackScreenGui = gui
            else
                pcall(function()
                    gui:Destroy()
                end)
            end
        end

        local immediatePg = LocalPlayer:FindFirstChildOfClass("PlayerGui")
        if immediatePg ~= nil then
            parentInPlayerGui(immediatePg)
        else
            task.spawn(function()
                local okPg, waitedPg = pcall(function()
                    return LocalPlayer:WaitForChild("PlayerGui", 5)
                end)
                if okPg and typeof(waitedPg) == "Instance" then
                    parentInPlayerGui(waitedPg)
                else
                    pcall(function()
                        gui:Destroy()
                    end)
                end
            end)
        end
    end)

    pcall(function()
        local lighting = game:GetService("Lighting")
        savedLighting = lighting
        savedGlobalShadows = lighting.GlobalShadows
        lighting.GlobalShadows = false
        savedFogEnd = lighting.FogEnd
        lighting.FogEnd = 9e9
        table.clear(disabledPostEffects)
        for _, child in ipairs(lighting:GetChildren()) do
            if child:IsA("PostEffect") and child.Enabled then
                local okDis = pcall(function()
                    child.Enabled = false
                end)
                if okDis then
                    table.insert(disabledPostEffects, child)
                end
            end
        end
    end)

    pcall(function()
        local terrain = workspace:FindFirstChildOfClass("Terrain")
        if terrain then
            savedTerrain = terrain
            savedWaterWaveSize = terrain.WaterWaveSize
            savedWaterWaveSpeed = terrain.WaterWaveSpeed
            savedWaterReflectance = terrain.WaterReflectance
            savedWaterTransparency = terrain.WaterTransparency
            terrain.WaterWaveSize = 0
            terrain.WaterWaveSpeed = 0
            terrain.WaterReflectance = 0
            terrain.WaterTransparency = 0
        end
    end)

    pcall(function()
        if type(settings) == "function" then
            local renderSettings = (settings() :: any).Rendering
            if renderSettings ~= nil then
                local prevQuality = renderSettings.QualityLevel
                renderSettings.QualityLevel = Enum.QualityLevel.Level01
                savedRenderSettings = renderSettings
                savedQualityLevel = prevQuality
            end
        end
    end)

    -- Non-persistent SoundService mute (never touches GlobalBasicSettings_13.xml)
    pcall(function()
        local soundService = game:GetService("SoundService")
        table.clear(savedSoundVolumes)
        for _, child in ipairs(soundService:GetChildren()) do
            if child:IsA("SoundGroup") or child:IsA("Sound") then
                pcall(function()
                    local soundObj: any = child
                    local prevVol = soundObj.Volume
                    if type(prevVol) == "number" and prevVol > 0 then
                        soundObj.Volume = 0
                        table.insert(savedSoundVolumes, { instance = child, volume = prevVol })
                    end
                end)
            end
        end
    end)

    -- Persistent UserGameSettings writes are opt-in and restored on stop, teleport, and leave
    if CONFIG.ALLOW_PERSISTENT_GAME_SETTINGS then
        pcall(function()
            if type(UserSettings) == "function" then
                local ugs = (UserSettings() :: any):GetService("UserGameSettings")
                if ugs ~= nil then
                    local wroteAny = false
                    pcall(function()
                        local prevVol = ugs.MasterVolume
                        if type(prevVol) == "number" then
                            ugs.MasterVolume = 0
                            savedMasterVolume = prevVol
                            wroteAny = true
                        end
                    end)
                    pcall(function()
                        local prevQual = ugs.SavedQualityLevel
                        if prevQual ~= nil then
                            ugs.SavedQualityLevel = Enum.SavedQualitySetting.QualityLevel1
                            savedGameQualityLevel = prevQual
                            wroteAny = true
                        end
                    end)
                    if wroteAny then
                        savedUserGameSettings = ugs
                    end
                end
            end
        end)
    end
end

pcall(function()
    trackConnection(LocalPlayer.OnTeleport:Connect(function(state: Enum.TeleportState)
        if state == Enum.TeleportState.Started or state == Enum.TeleportState.InProgress then
            disconnectState.teleportStartedClock = os.clock()
            restorePersistentUserGameSettings()
        elseif state == Enum.TeleportState.Failed then
            disconnectState.teleportStartedClock = 0
        end
    end))
end)
pcall(function()
    trackConnection(Players.PlayerRemoving:Connect(function(player: Player)
        if player == LocalPlayer then
            restorePersistentUserGameSettings()
        end
    end))
end)

local reapplyLowGfxLightingFn: (() -> ())? = nil

globalEnv._POTATO_BRIDGE_SET_BLACK_SCREEN = function(enabled: boolean)
    if enabled then
        applyBlackScreen()
    else
        restoreBlackScreen()
        if reapplyLowGfxLightingFn ~= nil then
            pcall(reapplyLowGfxLightingFn)
        end
    end
end

if CONFIG.BLACK_SCREEN then
    applyBlackScreen()
end

-- Non-destructive Low-GFX cleaner (never calls :Destroy() on game instances; restores Lighting/Terrain on stop)
local LOW_GFX_SWEEP_BATCH_SIZE = 250
local lowGfxActive = false
local lowGfxToken = 0
local lowGfxDescendantConn: RBXScriptConnection? = nil
local lowGfxSweepThread: thread? = nil
local lowGfxSavedLighting: Lighting? = nil
local lowGfxSavedGlobalShadows: boolean? = nil
local lowGfxSavedPostEffects: { [Instance]: boolean } = {}
local lowGfxSavedTerrain: Terrain? = nil
local lowGfxSavedWaterWaveSize: number? = nil
local lowGfxSavedWaterWaveSpeed: number? = nil
local lowGfxSavedWaterReflectance: number? = nil
local lowGfxSavedWaterTransparency: number? = nil

local function isLowGfxTokenValid(token: number): boolean
    return running and lowGfxActive and token == lowGfxToken
end

local function isManagedPostEffect(inst: Instance): boolean
    return inst:IsA("BlurEffect")
        or inst:IsA("SunRaysEffect")
        or inst:IsA("ColorCorrectionEffect")
        or inst:IsA("BloomEffect")
        or inst:IsA("DepthOfFieldEffect")
end

local function isDisabledByBlackScreen(effect: Instance): boolean
    if not blackScreenActive then
        return false
    end
    for _, existing in ipairs(disabledPostEffects) do
        if existing == effect then
            return true
        end
    end
    return false
end

local function applyLowGfxToInstanceUnchecked(inst: Instance)
    if inst:IsA("BasePart") then
        if inst.CastShadow then
            inst.CastShadow = false
        end
    elseif inst:IsA("Texture") then
        if inst.Transparency ~= 1 then
            inst.Transparency = 1
        end
    elseif inst:IsA("Decal") then
        if inst.Transparency ~= 1 then
            inst.Transparency = 1
        end
    elseif inst:IsA("ParticleEmitter") then
        if inst.Enabled then
            inst.Enabled = false
        end
    elseif inst:IsA("Trail") then
        if inst.Enabled then
            inst.Enabled = false
        end
    elseif inst:IsA("Beam") then
        if inst.Enabled then
            inst.Enabled = false
        end
    elseif inst:IsA("Smoke") then
        if inst.Enabled then
            inst.Enabled = false
        end
    elseif inst:IsA("Fire") then
        if inst.Enabled then
            inst.Enabled = false
        end
    elseif inst:IsA("Sparkles") then
        if inst.Enabled then
            inst.Enabled = false
        end
    elseif inst:IsA("Explosion") then
        if inst.Visible then
            inst.Visible = false
        end
    end
end

local function applyLowGfxToInstance(inst: Instance)
    if not running or not lowGfxActive then
        return
    end
    pcall(applyLowGfxToInstanceUnchecked, inst)
end

local function applyLowGfxLightingAndTerrain()
    if not running or not lowGfxActive then
        return
    end

    pcall(function()
        local lighting = game:GetService("Lighting")
        if lowGfxSavedLighting ~= lighting then
            lowGfxSavedLighting = lighting
            lowGfxSavedGlobalShadows = nil
        end
        pcall(function()
            if lowGfxSavedGlobalShadows == nil then
                if blackScreenActive and savedLighting == lighting and savedGlobalShadows ~= nil then
                    lowGfxSavedGlobalShadows = savedGlobalShadows
                else
                    lowGfxSavedGlobalShadows = lighting.GlobalShadows
                end
            end
            if lighting.GlobalShadows then
                lighting.GlobalShadows = false
            end
        end)

        -- Drop destroyed PostEffect references so long AFK sessions do not accumulate dead keys
        local staleEffects: { Instance } = {}
        for effect in pairs(lowGfxSavedPostEffects) do
            local okParent, parent = pcall(function()
                return effect.Parent
            end)
            if not okParent or parent == nil then
                table.insert(staleEffects, effect)
            end
        end
        for _, effect in ipairs(staleEffects) do
            lowGfxSavedPostEffects[effect] = nil
        end

        pcall(function()
            for _, desc in ipairs(lighting:GetDescendants()) do
                if desc:IsA("PostEffect") and isManagedPostEffect(desc) then
                    pcall(function()
                        if lowGfxSavedPostEffects[desc] == nil then
                            lowGfxSavedPostEffects[desc] = if isDisabledByBlackScreen(desc) then true else desc.Enabled
                        end
                        if desc.Enabled then
                            desc.Enabled = false
                        end
                    end)
                end
            end
        end)
    end)

    pcall(function()
        local terrain: Terrain? = nil
        local okWorkspaceTerrain, rawTerrain = pcall(function()
            return (workspace :: any).Terrain
        end)
        if okWorkspaceTerrain and typeof(rawTerrain) == "Instance" and rawTerrain:IsA("Terrain") then
            terrain = rawTerrain
        else
            terrain = workspace:FindFirstChildOfClass("Terrain")
        end
        if terrain == nil then
            return
        end
        local activeTerrain = terrain
        if lowGfxSavedTerrain ~= activeTerrain then
            lowGfxSavedTerrain = activeTerrain
            lowGfxSavedWaterWaveSize = nil
            lowGfxSavedWaterWaveSpeed = nil
            lowGfxSavedWaterReflectance = nil
            lowGfxSavedWaterTransparency = nil
        end
        local useBlackScreenOriginals = blackScreenActive and savedTerrain == activeTerrain
        pcall(function()
            if lowGfxSavedWaterWaveSize == nil then
                lowGfxSavedWaterWaveSize = if useBlackScreenOriginals and savedWaterWaveSize ~= nil
                    then savedWaterWaveSize
                    else activeTerrain.WaterWaveSize
            end
            if activeTerrain.WaterWaveSize ~= 0 then
                activeTerrain.WaterWaveSize = 0
            end
        end)
        pcall(function()
            if lowGfxSavedWaterWaveSpeed == nil then
                lowGfxSavedWaterWaveSpeed = if useBlackScreenOriginals and savedWaterWaveSpeed ~= nil
                    then savedWaterWaveSpeed
                    else activeTerrain.WaterWaveSpeed
            end
            if activeTerrain.WaterWaveSpeed ~= 0 then
                activeTerrain.WaterWaveSpeed = 0
            end
        end)
        pcall(function()
            if lowGfxSavedWaterReflectance == nil then
                lowGfxSavedWaterReflectance = if useBlackScreenOriginals and savedWaterReflectance ~= nil
                    then savedWaterReflectance
                    else activeTerrain.WaterReflectance
            end
            if activeTerrain.WaterReflectance ~= 0 then
                activeTerrain.WaterReflectance = 0
            end
        end)
        pcall(function()
            if lowGfxSavedWaterTransparency == nil then
                lowGfxSavedWaterTransparency = if useBlackScreenOriginals and savedWaterTransparency ~= nil
                    then savedWaterTransparency
                    else activeTerrain.WaterTransparency
            end
            if activeTerrain.WaterTransparency ~= 0 then
                activeTerrain.WaterTransparency = 0
            end
        end)
    end)
end

local function sweepWorkspaceLowGfx(token: number)
    if not isLowGfxTokenValid(token) then
        return
    end
    local okDesc, descendants = pcall(function(): { Instance }
        return workspace:GetDescendants()
    end)
    if not okDesc or type(descendants) ~= "table" then
        return
    end
    local total = #descendants
    for idx = 1, total do
        if not isLowGfxTokenValid(token) then
            return
        end
        local inst = descendants[idx]
        if typeof(inst) == "Instance" then
            pcall(applyLowGfxToInstanceUnchecked, inst)
        end
        if idx % LOW_GFX_SWEEP_BATCH_SIZE == 0 and idx < total then
            task.wait()
        end
    end
end

local function resolveLowGfxSweepIntervalSec(): number
    local raw = tonumber(CONFIG.LOW_GFX_SWEEP_INTERVAL_SEC)
    if raw ~= nil and raw == raw and raw < math.huge and raw > -math.huge then
        return math.max(30, raw)
    end
    return 180
end

local function cancelLowGfxThread(targetThread: thread)
    local cancelFn: any = (task :: any).cancel
    if type(cancelFn) == "function" and targetThread ~= coroutine.running() then
        pcall(cancelFn, targetThread)
    end
end

local function restoreLowGfxCleaner()
    lowGfxActive = false
    lowGfxToken += 1
    reapplyLowGfxLightingFn = nil

    if lowGfxDescendantConn ~= nil then
        local activeConn = lowGfxDescendantConn
        lowGfxDescendantConn = nil
        pcall(function()
            activeConn:Disconnect()
        end)
    end

    if lowGfxSweepThread ~= nil then
        local activeThread = lowGfxSweepThread
        lowGfxSweepThread = nil
        cancelLowGfxThread(activeThread)
    end

    if lowGfxSavedLighting ~= nil then
        local lighting = lowGfxSavedLighting
        local prevShadows = lowGfxSavedGlobalShadows
        lowGfxSavedLighting = nil
        lowGfxSavedGlobalShadows = nil
        if prevShadows ~= nil then
            pcall(function()
                lighting.GlobalShadows = prevShadows
            end)
        end
    end

    for effect, prevEnabled in pairs(lowGfxSavedPostEffects) do
        pcall(function()
            if effect.Parent ~= nil and effect:IsA("PostEffect") and effect.Enabled ~= prevEnabled then
                effect.Enabled = prevEnabled
            end
        end)
    end
    table.clear(lowGfxSavedPostEffects)

    if lowGfxSavedTerrain ~= nil then
        local terrain = lowGfxSavedTerrain
        local prevWaveSize = lowGfxSavedWaterWaveSize
        local prevWaveSpeed = lowGfxSavedWaterWaveSpeed
        local prevReflectance = lowGfxSavedWaterReflectance
        local prevTransparency = lowGfxSavedWaterTransparency
        lowGfxSavedTerrain = nil
        lowGfxSavedWaterWaveSize = nil
        lowGfxSavedWaterWaveSpeed = nil
        lowGfxSavedWaterReflectance = nil
        lowGfxSavedWaterTransparency = nil
        local okTerrainParent, terrainParent = pcall(function()
            return terrain.Parent
        end)
        if okTerrainParent and terrainParent ~= nil then
            if prevWaveSize ~= nil then
                pcall(function()
                    terrain.WaterWaveSize = prevWaveSize
                end)
            end
            if prevWaveSpeed ~= nil then
                pcall(function()
                    terrain.WaterWaveSpeed = prevWaveSpeed
                end)
            end
            if prevReflectance ~= nil then
                pcall(function()
                    terrain.WaterReflectance = prevReflectance
                end)
            end
            if prevTransparency ~= nil then
                pcall(function()
                    terrain.WaterTransparency = prevTransparency
                end)
            end
        end
    end
end

local function applyLowGfxCleaner()
    if lowGfxActive or not running then
        return
    end
    lowGfxActive = true
    lowGfxToken += 1
    local currentToken = lowGfxToken
    restoreLowGfxFn = restoreLowGfxCleaner
    reapplyLowGfxLightingFn = applyLowGfxLightingAndTerrain

    applyLowGfxLightingAndTerrain()

    local okConn, conn = pcall(function()
        return workspace.DescendantAdded:Connect(applyLowGfxToInstance)
    end)
    if okConn and conn ~= nil then
        if isLowGfxTokenValid(currentToken) then
            lowGfxDescendantConn = conn
        else
            pcall(function()
                conn:Disconnect()
            end)
        end
    end

    local sweepIntervalSec = resolveLowGfxSweepIntervalSec()
    local okSpawn, spawned = pcall(function()
        return task.spawn(function()
            sweepWorkspaceLowGfx(currentToken)
            while isLowGfxTokenValid(currentToken) do
                task.wait(sweepIntervalSec)
                if not isLowGfxTokenValid(currentToken) then
                    break
                end
                applyLowGfxLightingAndTerrain()
                if not isLowGfxTokenValid(currentToken) then
                    break
                end
                sweepWorkspaceLowGfx(currentToken)
            end
            if lowGfxSweepThread == coroutine.running() then
                lowGfxSweepThread = nil
            end
        end)
    end)
    if okSpawn and type(spawned) == "thread" then
        if isLowGfxTokenValid(currentToken) then
            lowGfxSweepThread = spawned
        else
            cancelLowGfxThread(spawned)
        end
    end
end

if CONFIG.LOW_GFX_CLEANER == true then
    applyLowGfxCleaner()
end

-- Low-overhead 0.5s burst FPS sampler (no continuous per-frame RenderStepped; skipped in BLACK_SCREEN)
local FPS_BURST_SEC = 0.5

local function sampleFpsBurst()
    if blackScreenActive or not running then
        measuredFps = 0
        return
    end
    if fpsBurstConn ~= nil then
        return
    end
    local frames = 0
    local started = os.clock()
    local okConn, conn = pcall(function()
        return RunService.RenderStepped:Connect(function()
            frames += 1
        end)
    end)
    if not okConn or not conn then
        return
    end
    fpsBurstConn = conn
    task.wait(FPS_BURST_SEC)
    if fpsBurstConn == conn then
        fpsBurstConn = nil
    end
    pcall(function()
        conn:Disconnect()
    end)
    if not running then
        return
    end
    local elapsed = os.clock() - started
    if elapsed > 0 then
        measuredFps = math.floor((frames / elapsed) * 10 + 0.5) / 10
    end
end

-- Anti-AFK setup (disable existing Idled connections first if requested, then bind VirtualUser)
if CONFIG.ENABLE_ANTI_AFK then
    if CONFIG.DISABLE_EXISTING_IDLED and getConnectionsFn then
        pcall(function()
            for _, conn in ipairs(getConnectionsFn(LocalPlayer.Idled)) do
                if conn ~= nil and type(conn.Disable) == "function" then
                    pcall(function()
                        conn:Disable()
                    end)
                end
            end
        end)
    end

    if VirtualUser ~= nil then
        local vu = VirtualUser
        trackConnection(LocalPlayer.Idled:Connect(function()
            pcall(function()
                vu:CaptureController()
                vu:ClickButton2(Vector2.new())
            end)
        end))
    end
end

-- Track LocalPlayer.GameplayPaused for NETWORK_PAUSE warning/status without emitting false disconnect events
pcall(function()
    trackConnection(LocalPlayer:GetPropertyChangedSignal("GameplayPaused"):Connect(function()
        if running then
            pollGameplayPaused()
        end
    end))
end)
pollGameplayPaused()

local function fetchCustomScriptSource(url: string): string?
    local okHttpGet, httpBody = pcall(function()
        return (game :: any):HttpGet(url)
    end)
    if okHttpGet and type(httpBody) == "string" and httpBody ~= "" then
        return httpBody
    end

    if httpRequestFn then
        local okReq, resp = pcall(httpRequestFn, {
            Url = url,
            Method = "GET",
        })
        if okReq and type(resp) == "table" then
            local respBody = resp.Body or resp.body
            if type(respBody) == "string" and respBody ~= "" then
                return respBody
            end
        end
    end
    return nil
end

local function loadCustomScriptOnce()
    if type(CONFIG.CUSTOM_SCRIPT_URL) ~= "string" or CONFIG.CUSTOM_SCRIPT_URL == "" then
        return
    end
    local trimmedUrl = string.match(CONFIG.CUSTOM_SCRIPT_URL, "^%s*(.-)%s*$") or ""
    if trimmedUrl == "" or not string.match(trimmedUrl, "^https?://") then
        return
    end

    task.spawn(function()
        if not running then
            return
        end
        pcall(function()
            local loaderFn: any = if type(loadstring) == "function" then loadstring else nil
            if type(loaderFn) ~= "function" then
                return
            end
            local scriptBody = fetchCustomScriptSource(trimmedUrl)
            if type(scriptBody) == "string" and scriptBody ~= "" and running then
                local chunk = loaderFn(scriptBody)
                if type(chunk) == "function" then
                    chunk()
                end
            end
        end)
    end)
end

-- Hand off from pre-load poller to main heartbeat loop immediately on attach
disconnectState.bridgeReady = true
sendHeartbeat()
loadCustomScriptOnce()

task.spawn(function()
    local interval = heartbeatIntervalSec
    while running do
        if blackScreenActive then
            task.wait(interval)
        else
            local sleepBeforeBurst = math.max(0, interval - FPS_BURST_SEC)
            if sleepBeforeBurst > 0 then
                task.wait(sleepBeforeBurst)
            end
            if not running then
                break
            end
            sampleFpsBurst()
        end
        if not running then
            break
        end
        sendHeartbeat()
    end
end)

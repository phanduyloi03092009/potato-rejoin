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

    -- Black screen mode: disables 3D rendering (RunService:Set3dRenderingEnabled(false)) to cut GPU/heat on multi-tab phones
    BLACK_SCREEN = false,

    -- Optional HTTPS URL loaded once via task.spawn + pcall after game loads
    CUSTOM_SCRIPT_URL = "",

    -- Off by default so external Potato Rejoin handles force-stop & clean relaunch without fighting
    ENABLE_IN_GAME_TELEPORT_FALLBACK = false,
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

-- Wait for DataModel and LocalPlayer before accessing services
repeat
    task.wait()
until game:IsLoaded() and game:GetService("Players").LocalPlayer

local Players = game:GetService("Players")
local HttpService = game:GetService("HttpService")
local GuiService = game:GetService("GuiService")
local TeleportService = game:GetService("TeleportService")
local VirtualUser = game:GetService("VirtualUser")
local RunService = game:GetService("RunService")
local CoreGui = game:GetService("CoreGui")

local LocalPlayer = Players.LocalPlayer
local startClock = os.clock()
local running = true
local connections: { RBXScriptConnection } = {}

-- Executor capability probing (strict type checks for cross-executor safety)
local writeFileFn: ((string, string) -> ())? = if type(writefile) == "function" then writefile else nil
local setFpsCapFn: ((number) -> ())? = if type(setfpscap) == "function" then setfpscap else nil
local getConnectionsFn: ((RBXScriptSignal) -> { any })? = if type(getconnections) == "function" then getconnections else nil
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

-- Expose clean shutdown hook for manual reloads during debugging
globalEnv._POTATO_BRIDGE_STOP = function()
    running = false
    for _, conn in ipairs(connections) do
        pcall(function()
            conn:Disconnect()
        end)
    end
    table.clear(connections)
    if CONFIG.BLACK_SCREEN then
        pcall(function()
            local setRendering = (RunService :: any).Set3dRenderingEnabled
            if type(setRendering) == "function" then
                RunService:Set3dRenderingEnabled(true)
            end
        end)
    end
    globalEnv._POTATO_BRIDGE_RUNNING = false
end

local function trackConnection(conn: RBXScriptConnection)
    table.insert(connections, conn)
end

-- Apply FPS cap only when explicitly > 0 (0 = unchanged)
if CONFIG.FPS_CAP > 0 and setFpsCapFn then
    pcall(setFpsCapFn, CONFIG.FPS_CAP)
end

-- Black screen mode: disable 3D scene rendering safely if supported by Roblox client
if CONFIG.BLACK_SCREEN then
    pcall(function()
        local setRendering = (RunService :: any).Set3dRenderingEnabled
        if type(setRendering) == "function" then
            RunService:Set3dRenderingEnabled(false)
        end
    end)
end

-- Lightweight FPS tracker over heartbeat intervals
local frameCount = 0
local lastFpsSampleTime = os.clock()
local measuredFps = 0

trackConnection(RunService.RenderStepped:Connect(function()
    frameCount += 1
end))

local function sampleFps(): number
    local now = os.clock()
    local elapsed = now - lastFpsSampleTime
    if elapsed >= 0.5 then
        measuredFps = math.floor((frameCount / elapsed) * 10 + 0.5) / 10
        frameCount = 0
        lastFpsSampleTime = now
    end
    return measuredFps
end

local function nonEmptyOrNil(value: string?): string?
    if type(value) == "string" and value ~= "" then
        return value
    end
    return nil
end

local function buildHttpHeaders(): { [string]: string }
    local headers: { [string]: string } = {
        ["Content-Type"] = "application/json",
        ["Accept"] = "application/json",
    }
    if CONFIG.AUTH_TOKEN ~= "" then
        headers["Authorization"] = "Bearer " .. CONFIG.AUTH_TOKEN
    end
    return headers
end

local baseHttpEndpoint = string.gsub(CONFIG.HTTP_ENDPOINT, "/+$", "")
local heartbeatInFlight = false

local function postJsonAsync(path: string, payloadTable: { [string]: any }, skipIfHeartbeatBusy: boolean?)
    if not CONFIG.ENABLE_HTTP_BRIDGE or not httpRequestFn or baseHttpEndpoint == "" then
        return
    end
    if skipIfHeartbeatBusy and heartbeatInFlight then
        return
    end

    local okEncode, body = pcall(function()
        return HttpService:JSONEncode(payloadTable)
    end)
    if not okEncode or type(body) ~= "string" then
        return
    end

    if skipIfHeartbeatBusy then
        heartbeatInFlight = true
    end
    task.spawn(function()
        pcall(httpRequestFn, {
            Url = baseHttpEndpoint .. path,
            Method = "POST",
            Headers = buildHttpHeaders(),
            Body = body,
        })
        if skipIfHeartbeatBusy then
            heartbeatInFlight = false
        end
    end)
end

-- Track last observed disconnect/teleport error so heartbeat file retains error context
local lastErrorCode: number? = nil
local lastErrorMessage: string? = nil
local lastErrorSource: string? = nil
local lastErrorTimestamp: number? = nil

local function buildHeartbeatPayload(): { [string]: any }
    local now = os.time()
    local fps = sampleFps()
    local pkgHint = nonEmptyOrNil(CONFIG.PACKAGE_HINT)
    local acctId = nonEmptyOrNil(CONFIG.ACCOUNT_ID)

    local payload: { [string]: any } = {
        bridgeVersion = BRIDGE_VERSION,
        timestamp = now,
        ts = now,
        username = LocalPlayer.Name,
        userId = LocalPlayer.UserId,
        placeId = game.PlaceId,
        jobId = game.JobId,
        fps = fps,
        uptimeSec = math.floor(os.clock() - startClock),
        status = if lastErrorCode ~= nil or lastErrorMessage ~= nil then "error" else "ok",
    }

    if acctId then
        payload.accountId = acctId
    end
    if pkgHint then
        payload.packageHint = pkgHint
        payload.packageName = pkgHint
    end
    if executorName then
        payload.executor = executorName
    end
    if lastErrorCode ~= nil then
        payload.errorCode = lastErrorCode
    end
    if lastErrorMessage ~= nil then
        payload.errorMessage = lastErrorMessage
    end
    if lastErrorSource ~= nil then
        payload.errorSource = lastErrorSource
    end
    if lastErrorTimestamp ~= nil then
        payload.errorTimestamp = lastErrorTimestamp
    end

    return payload
end

-- Per-user filename (e.g. potato_heartbeat_<UserId>.json) prevents shared Delta/Workspace collisions
local function buildPerUserHeartbeatFile(baseFile: string): string?
    local suffix: string? = nil
    local okUid, uid = pcall(function()
        return LocalPlayer.UserId
    end)
    if okUid and type(uid) == "number" and uid > 0 then
        suffix = tostring(math.floor(uid))
    else
        local acctId = nonEmptyOrNil(CONFIG.ACCOUNT_ID)
        if acctId then
            local sanitized = string.gsub(acctId, "[^%w_%-%.]", "_")
            if sanitized ~= "" then
                suffix = sanitized
            end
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

local function writeHeartbeatFile(payload: { [string]: any })
    if not CONFIG.ENABLE_FILE_BRIDGE or not writeFileFn or CONFIG.HEARTBEAT_FILE == "" then
        return
    end
    local okEncode, encoded = pcall(function()
        return HttpService:JSONEncode(payload)
    end)
    if not okEncode or type(encoded) ~= "string" then
        return
    end

    pcall(writeFileFn, CONFIG.HEARTBEAT_FILE, encoded)
    local perUserFile = buildPerUserHeartbeatFile(CONFIG.HEARTBEAT_FILE)
    if perUserFile and perUserFile ~= CONFIG.HEARTBEAT_FILE then
        pcall(writeFileFn, perUserFile, encoded)
    end
end

local function sendHeartbeat()
    local payload = buildHeartbeatPayload()
    writeHeartbeatFile(payload)
    postJsonAsync("/api/heartbeat", payload, true)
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

    trackConnection(LocalPlayer.Idled:Connect(function()
        pcall(function()
            VirtualUser:CaptureController()
            VirtualUser:ClickButton2(Vector2.new())
        end)
    end))
end

-- Error code extraction & immediate error reporting
local function extractErrorCode(message: string?, errorEnum: any): number?
    if type(message) == "string" and message ~= "" then
        local explicit = string.match(message, "[Ee]rror%s*[Cc]ode%s*[:=]%s*(%d+)")
            or string.match(message, "[Cc]ode%s*[:=]%s*(%d+)")
            or string.match(message, "ID%s*=%s*(%d+)")
            or string.match(message, "%(%s*(%d%d%d+)%s*%)")
        if explicit then
            local parsed = tonumber(explicit)
            if parsed and parsed > 0 then
                return parsed
            end
        end
    end

    if errorEnum ~= nil then
        local ok, value = pcall(function()
            return errorEnum.Value
        end)
        if ok and type(value) == "number" and value > 0 then
            return value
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

local lastEventKey = ""
local lastEventClock = 0
local lastFallbackTeleportClock = 0

local function maybeTriggerInGameFallback(code: number?, teleportResult: Enum.TeleportResult?)
    if not CONFIG.ENABLE_IN_GAME_TELEPORT_FALLBACK then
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
    if now - lastFallbackTeleportClock < delaySec then
        return
    end
    lastFallbackTeleportClock = now

    task.spawn(function()
        task.wait(delaySec)
        if not running then
            return
        end
        pcall(function()
            TeleportService:Teleport(game.PlaceId, LocalPlayer)
        end)
    end)
end

local function reportErrorEvent(
    source: string,
    code: number?,
    message: string,
    teleportResult: Enum.TeleportResult?
)
    local cleanMessage = if message ~= "" then message else "Unknown Roblox error"
    local dedupKey = tostring(code or "none") .. "|" .. cleanMessage
    local nowClock = os.clock()
    if dedupKey == lastEventKey and (nowClock - lastEventClock) < 2.0 then
        return
    end
    lastEventKey = dedupKey
    lastEventClock = nowClock

    local nowTs = os.time()
    lastErrorCode = code
    lastErrorMessage = cleanMessage
    lastErrorSource = source
    lastErrorTimestamp = nowTs

    -- Immediately refresh heartbeat file with errorCode/errorMessage
    writeHeartbeatFile(buildHeartbeatPayload())

    -- Immediately push event to /api/event
    local eventPayload: { [string]: any } = {
        source = source,
        message = cleanMessage,
        ts = nowTs,
        timestamp = nowTs,
        username = LocalPlayer.Name,
        userId = LocalPlayer.UserId,
        placeId = game.PlaceId,
        jobId = game.JobId,
    }
    if code ~= nil then
        eventPayload.errorCode = code
    end
    local acctId = nonEmptyOrNil(CONFIG.ACCOUNT_ID)
    if acctId then
        eventPayload.accountId = acctId
    end
    local pkgHint = nonEmptyOrNil(CONFIG.PACKAGE_HINT)
    if pkgHint then
        eventPayload.packageHint = pkgHint
        eventPayload.packageName = pkgHint
    end
    if teleportResult ~= nil then
        eventPayload.teleportResult = teleportResult.Name
        eventPayload.teleportResultValue = teleportResult.Value
    end

    postJsonAsync("/api/event", eventPayload, false)
    maybeTriggerInGameFallback(code, teleportResult)
end

local function hasVisibleErrorPrompt(): boolean
    local ok, found = pcall(function()
        local promptGui = CoreGui:FindFirstChild("RobloxPromptGui")
        local overlay = if promptGui then promptGui:FindFirstChild("promptOverlay") else nil
        if not overlay then
            return false
        end
        return overlay:FindFirstChild("ErrorPrompt") ~= nil
    end)
    return ok and found == true
end

-- Hook 1: GuiService.ErrorMessageChanged
trackConnection(GuiService.ErrorMessageChanged:Connect(function()
    local okMsg, msg = pcall(function()
        return GuiService:GetErrorMessage()
    end)
    local okCode, codeEnum = pcall(function()
        return GuiService:GetErrorCode()
    end)

    local messageStr = if okMsg and type(msg) == "string" then msg else ""
    local code = extractErrorCode(messageStr, if okCode then codeEnum else nil)
    if messageStr ~= "" or (code ~= nil and code > 0) then
        reportErrorEvent("GuiService.ErrorMessageChanged", code, messageStr, nil)
    elseif not hasVisibleErrorPrompt() then
        lastErrorCode = nil
        lastErrorMessage = nil
        lastErrorSource = nil
        lastErrorTimestamp = nil
    end
end))

-- Hook 2: TeleportService.TeleportInitFailed
trackConnection(TeleportService.TeleportInitFailed:Connect(function(
    player: Player,
    teleportResult: Enum.TeleportResult,
    errorMessage: string,
    _placeId: number,
    _teleportOptions: TeleportOptions?
)
    if player ~= nil and player ~= LocalPlayer then
        return
    end
    local msg = if type(errorMessage) == "string" and errorMessage ~= ""
        then errorMessage
        else ("TeleportInitFailed: " .. tostring(teleportResult.Name))
    local code = extractErrorCode(msg, nil)
    reportErrorEvent("TeleportService.TeleportInitFailed", code, msg, teleportResult)
end))

-- Hook 3: CoreGui.RobloxPromptGui.promptOverlay.ChildAdded (ErrorPrompt)
local function inspectErrorPrompt(prompt: Instance)
    if prompt.Name ~= "ErrorPrompt" then
        return
    end

    task.spawn(function()
        -- Wait briefly for prompt TextLabels to populate
        task.wait(0.25)
        local parts: { string } = {}
        pcall(function()
            for _, desc in ipairs(prompt:GetDescendants()) do
                if desc:IsA("TextLabel") then
                    local txt = desc.Text
                    if type(txt) == "string" and txt ~= "" then
                        if desc.Name == "ErrorMessage" or desc.Name == "ErrorTitle" or string.find(string.lower(txt), "code", 1, true) then
                            table.insert(parts, txt)
                        end
                    end
                end
            end
        end)

        local okMsg, guiMsg = pcall(function()
            return GuiService:GetErrorMessage()
        end)
        local okCode, codeEnum = pcall(function()
            return GuiService:GetErrorCode()
        end)

        local combinedMsg = if #parts > 0
            then table.concat(parts, " | ")
            elseif okMsg and type(guiMsg) == "string" and guiMsg ~= "" then guiMsg
            else "ErrorPrompt displayed"

        local code = extractErrorCode(combinedMsg, if okCode then codeEnum else nil)
        reportErrorEvent("CoreGui.ErrorPrompt", code, combinedMsg, nil)
    end)
end

task.spawn(function()
    local okPrompt, promptOverlay = pcall(function()
        local promptGui = CoreGui:WaitForChild("RobloxPromptGui", 30)
        if not promptGui then
            return nil
        end
        return promptGui:WaitForChild("promptOverlay", 30)
    end)
    if not okPrompt or not promptOverlay or not running then
        return
    end

    for _, child in ipairs(promptOverlay:GetChildren()) do
        inspectErrorPrompt(child)
    end
    trackConnection(promptOverlay.ChildAdded:Connect(inspectErrorPrompt))
end)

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

-- Initial heartbeat immediately on attach, then loop every INTERVAL_SEC
sendHeartbeat()
loadCustomScriptOnce()

task.spawn(function()
    local interval = math.max(1, CONFIG.INTERVAL_SEC)
    while running do
        task.wait(interval)
        if not running then
            break
        end
        sendHeartbeat()
    end
end)

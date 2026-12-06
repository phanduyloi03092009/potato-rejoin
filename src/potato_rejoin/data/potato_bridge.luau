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

    -- Opt-in: also write persistent UserGameSettings (MasterVolume/SavedQualityLevel -> GlobalBasicSettings_13.xml)
    -- Kept false by default so external `am force-stop` does not leave Roblox permanently muted on manual launch
    ALLOW_PERSISTENT_GAME_SETTINGS = false,

    -- Optional HTTP/HTTPS URL loaded once via task.spawn + pcall after game loads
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

local running = true
local connections: { RBXScriptConnection } = {}
local fpsBurstConn: RBXScriptConnection? = nil
local restoreBlackScreenFn: (() -> ())? = nil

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
    globalEnv._POTATO_BRIDGE_SET_BLACK_SCREEN = nil
    globalEnv._POTATO_BRIDGE_RUNNING = false
end

-- Wait for DataModel and LocalPlayer before accessing services (event-driven, no per-frame spin)
if not game:IsLoaded() then
    game.Loaded:Wait()
end
if not running then
    return
end

local Players = game:GetService("Players")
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

local HttpService = game:GetService("HttpService")
local GuiService = game:GetService("GuiService")
local TeleportService = game:GetService("TeleportService")
local VirtualUser = game:GetService("VirtualUser")
local RunService = game:GetService("RunService")
local CoreGui = game:GetService("CoreGui")

local startClock = os.clock()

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

local function trackConnection(conn: RBXScriptConnection)
    table.insert(connections, conn)
end

-- Apply FPS cap only when explicitly > 0 (0 = unchanged)
if CONFIG.FPS_CAP > 0 and setFpsCapFn then
    pcall(setFpsCapFn, CONFIG.FPS_CAP)
end

-- Enhanced black screen mode (all guarded in pcall, original settings restored in _POTATO_BRIDGE_STOP)
local blackScreenActive = false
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
                -- Some mobile executors return a high-order ScreenGui from gethui();
                -- nesting inside it ignores DisplayOrder = -1 and obscures ErrorPrompt.
                if not hui:IsA("ScreenGui") then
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
        if gui.Parent == nil then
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
            restorePersistentUserGameSettings()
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

globalEnv._POTATO_BRIDGE_SET_BLACK_SCREEN = function(enabled: boolean)
    if enabled then
        applyBlackScreen()
    else
        restoreBlackScreen()
    end
end

if CONFIG.BLACK_SCREEN then
    applyBlackScreen()
end

-- Low-overhead 0.5s burst FPS sampler (no continuous per-frame RenderStepped; skipped in BLACK_SCREEN)
local FPS_BURST_SEC = 0.5
local measuredFps = 0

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

local function nonEmptyOrNil(value: string?): string?
    if type(value) == "string" and value ~= "" then
        return value
    end
    return nil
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

local cachedUsername: string = LocalPlayer.Name
local cachedUserId: number = LocalPlayer.UserId
local cachedPlaceId: number = game.PlaceId
local cachedJobId: string = game.JobId
local cachedAccountId: string? = nonEmptyOrNil(CONFIG.ACCOUNT_ID)
local cachedPackageHint: string? = nonEmptyOrNil(CONFIG.PACKAGE_HINT)

local okEncMethod, jsonEncodeMethod = pcall(function()
    return (HttpService :: any).JSONEncode
end)
local jsonEncodeFn: any = if okEncMethod and type(jsonEncodeMethod) == "function" then jsonEncodeMethod else nil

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

local function postJsonAsync(url: string, encodedBody: string, isHeartbeat: boolean?)
    if not CONFIG.ENABLE_HTTP_BRIDGE or not httpRequestFn or url == "" then
        return
    end

    if isHeartbeat then
        local nowClock = os.clock()
        if heartbeatInFlight then
            if (nowClock - heartbeatInFlightSince) < HEARTBEAT_INFLIGHT_TIMEOUT_SEC then
                return
            end
            -- Recover from stalled/cancelled mobile executor HTTP call
            heartbeatInFlight = false
        end
        if heartbeatNextAllowedClock > 0 and nowClock < heartbeatNextAllowedClock then
            return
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
        return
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
end

-- Track last observed disconnect/teleport error so heartbeat file retains error context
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
    errorCode = nil,
    errorMessage = nil,
    errorSource = nil,
    errorTimestamp = nil,
}

local function buildHeartbeatPayload(): { [string]: any }
    if cachedPlaceId <= 0 then
        local pid = game.PlaceId
        if pid > 0 then
            cachedPlaceId = pid
            heartbeatPayload.placeId = pid
        end
    end
    if cachedJobId == "" then
        cachedJobId = game.JobId
        heartbeatPayload.jobId = cachedJobId
    end
    if cachedUserId <= 0 then
        local uid = LocalPlayer.UserId
        if uid > 0 then
            cachedUserId = uid
            heartbeatPayload.userId = uid
        end
    end

    local now = os.time()
    heartbeatPayload.timestamp = now
    heartbeatPayload.ts = now
    heartbeatPayload.fps = if blackScreenActive then 0 else measuredFps
    heartbeatPayload.uptimeSec = math.floor(os.clock() - startClock)
    heartbeatPayload.status = if lastErrorCode ~= nil or lastErrorMessage ~= nil then "error" else "ok"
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

local function sendHeartbeat()
    local encoded = encodeJson(buildHeartbeatPayload())
    if not encoded then
        return
    end
    writeHeartbeatFile(encoded)
    postJsonAsync(HEARTBEAT_URL, encoded, true)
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

    -- Immediately refresh heartbeat file with errorCode/errorMessage (single JSON encode)
    local hbEncoded = encodeJson(buildHeartbeatPayload())
    if hbEncoded then
        writeHeartbeatFile(hbEncoded)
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
        if not running or not prompt.Parent then
            return
        end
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

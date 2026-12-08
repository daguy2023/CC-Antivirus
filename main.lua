-- SAFE FILE

-- based on code made by hecker
-- all credits go to him for the great base

-- and also credits to Leveloper for fixing a binary bug!
-- ported to Basalt 2.5 by claude Sonnet 5.5
-- edited and finished by daguy2023
-- Enrique García Cota, Eike Decker, and Jeffrey Friedl for their SHA1 algo

if not fs.exists("./sha1.lua") then
    shell.run("wget https://raw.githubusercontent.com/SquidDev-CC/metis/refs/heads/dev/src/metis/crypto/sha1.lua")
end
if not fs.isDir("./basalt") then
    shell.run("wget run https://basalt.madefor.cc/2.5/install.lua source")
end

local sha1 = require("sha1")
local basalt = require("basalt")
local main = basalt.getMainFrame()

local function log(input)
    local dir = fs.getDir(shell.getRunningProgram())
    local fi = fs.open(fs.combine(dir, "log.txt"), "a")
    if fi then
        fi.write(input .. "\n")
        fi.close()
    end
end

local maliciousPatterns = {
    "%(shell%.getRunningProgram%(%), \"r\"%)",
    "payload",
    "os%.pullEvent = os%.pullEventRaw",
    "in ipairs%(fs%.list%(directory%)%)",
    "[%a_][%w_]*:%s*byte%s*%(%s*%)%s*%+.-%%.-",
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
    [[fs%.open%s*%(%s*["']startup[%w%.]*["']%s*,%s*["']w]],
    "shell.setAlias%(",
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    'shell.run(" delete *")'
}
local maliciousPatternsExplain = {
    "Self-Replicating ",
    "Interfering ",
    "Cannot Be Terminated ",
    "Scanning for files ",
    "Encryption ",
    "Suspicious Activity ",
    "Suspicious Activity ",
    "Changing Aliases ",
    "EICAR test ",
    "Deletes everything "
}

--Malware sample collection over at:
--https://github.com/daguy2023/CC-malware
--Covers the entire repo, until it updates.
local knownBadHashes = {
    "8c143027d92d381dfb7d4b4dc85f9d9fb5e258f6", --DaguyWorm
    "efb651829f77f030f2b15efa2d5bd02a7b251950", --FelixReplicator
    "c58bbf096476afc966dc97830ecef93f3efd96e1", --Greaser
    "64e383ef5e7d0c204e022e4363b9c31a1238489e", --IMMIBIS
    "2ea01928af6eda93a585003465a56ef792ba7712", --Osmarks
    "b02d0ec3da1b00eb91b6cd035b18f9085b4467ed", --XLM

    "2009a50283320fdc2ef0e6347d51c7af6a59ed94", --AwesomeMC
    "28bd70848642443065852ed400820fc45cb6244a", --PIORJADE
    "c81499d839cdfa55bd24c9dc4c9d950054370e03", --FelixTrojan
    "534b03d8219711ce31eb02ac0e3c20d4e6df28c6", --PHENOL
    "4cbaec9b6d78fdda1def821b7db8298f505bf611", --PingasDoctorful-TROLOLOL
    "80fd26f1117e1ab09649c130af2061cf357b87ad", --STOUTYZ
    "d09a6729e0a625c8becdab9695d07b693589fe21", --TsFSm28D
    "1a256342d27e7a73125dc26f54ced507573a32e5", --enthusiasticGeek

    "0d1ca3ddfa817b731ea7c6380db10f082a35a3f1", --Crypt0
    "45cd22208d0753f259f8f8ae9f3b9973531b7979", --Satana
    "56a70ce3ecb4e71838a6691bd2628f428d13b9e4"  --Dehunter
}
-- Entries that are literal strings, not Lua patterns (the EICAR string has ( ) [ ] etc.)
local plainPatterns = { [9] = true, [10] = true }

local function typeofInfection(detectedPatterns, matchHash)
    local selfReplicating, scanningForFiles, cannotBeTerminated = false, false, false
    local interfering, encryption, nolua, eicar = false, false, false, false
    local KnownMalware, deleter = false, false

    if matchHash == true then
        return "Known Malware"
    end

    for _, pattern in ipairs(detectedPatterns) do
        if pattern == "Known virus " then
            KnownMalware = true
        elseif pattern == "Self-Replicating " then
            selfReplicating = true
        elseif pattern == "Deletes everything " then
            deleter = true
        elseif pattern == "Scanning for files " then
            scanningForFiles = true
        elseif pattern == "Cannot Be Terminated " then
            cannotBeTerminated = true
        elseif pattern == "Interfering " then
            interfering = true
        elseif pattern == "Encryption " then
            encryption = true
        elseif pattern == "Changing Aliases " then
            interfering = true
            nolua = true
        elseif pattern == "Infected file " then
            scanningForFiles = true
            selfReplicating = true
        elseif pattern == "EICAR test " then
            eicar = true
        end
    end

    local endType = "Unknown"
    if eicar then
        endType = "EICAR"
    elseif KnownMalware then
        endtype = "Known Malware"
    elseif selfReplicating and scanningForFiles then
        endType = nolua and "Worm(Evading)" or "Worm"
    elseif selfReplicating and interfering then
        endType = nolua and "Worm(Evading)" or "Worm"
    elseif cannotBeTerminated and interfering then
        endType = "Malware"
    elseif scanningForFiles then
        endType = "Spyware"
    elseif encryption and cannotBeTerminated then
        endType = "Ransomware"
    elseif interfering and nolua then
        endType = "Ransomware"
    elseif selfReplicating and nolua then
        endType = "Worm(Evading)"
    elseif nolua then
        endType = "Malware"
    elseif deleter then
        endType = "Malware"
    end
    return endType
end

local function isMalicious(contents)
    local detectedPatterns = {}
    local matchHash = false
    local hashed = sha1(contents)
    if tableContains(knownBadHashes, hashed) then
        table.insert(detectedPatterns, "Known virus ")
        matchHash = true
    end

    for i, pattern in ipairs(maliciousPatterns) do
        if contents:find(pattern, 1, plainPatterns[i] or false) then
            table.insert(detectedPatterns, maliciousPatternsExplain[i])
        end
    end
    
    return #detectedPatterns >= 1, detectedPatterns, matchHash
end

local function listAllFiles(dir)
    local files = {}
    for _, item in ipairs(fs.list(dir)) do
        local path = fs.combine(dir, item)
        if fs.isDir(path) then
            if path ~= "rom" then
                for _, subFile in ipairs(listAllFiles(path)) do
                    table.insert(files, subFile)
                end
            end
        else
            table.insert(files, path)
        end
    end
    return files
end

local function scan(files)
    local output = {}
    for _, item in ipairs(files) do
        local handle = fs.open(item, "rb")
        if handle then
            local contents = handle.readAll()
            handle.close()
            if contents then
                -- Read the whole file first, then peek at line one. (Calling
                -- readLine() before readAll() used to cut line one out of the scan.)
                local firstline = contents:match("^[^\r\n]*")
                local isMal, patterns, matchHash = isMalicious(contents)
                log("Checking file: "..item)
                if isMal and firstline ~= "-- SAFE FILE" then
                    table.insert(output, {
                        tostring(typeofInfection(patterns, matchHash)),
                        tostring(#patterns),
                        item, -- full path; the Table clips it for display
                    })
                end
            end
        end
    end
    return output
end

function tableContains(t, str)
    for _, v in ipairs(t) do
        if v == str then
            return true
        end
    end
    return false
end

-- UI ------------------------------------------------------------------

local list = main:addTable({
    x = 1,
    y = 4,
    width = basalt.fill(),
    height = basalt.fill(),
    background = colors.white,
    foreground = colors.black,
    headerBackground = colors.gray,
    selectionBackground = colors.blue,
    selectionForeground = colors.white,
    columns = {
        { title = "Type", width = 14 },
        { title = "Detections", width = 12 },
        { title = "Path" }, -- no width: takes the remaining space
    },
    data = {},
})

local function runScan()
    list:setData(scan(listAllFiles("/")))
end

local function deleteSelected()
    local row = list:getSelectedRow()
    if row and row[3] then
        fs.delete(row[3])
        runScan()
    end
end

local scanText = "Run scan!"
main:addButton({
    x = 1,
    y = 1,
    width = #scanText + 2,
    text = scanText,
}):onClick(function()
    log("loading list")
    runScan()
end)

local deleteText = "Delete selected"
main:addButton({
    x = 14,
    y = 1,
    width = #deleteText + 2,
    text = deleteText,
}):onClick(function()
    log("attempted delete")
    deleteSelected()
end)

if not LevelOS then
    local exitText = "Exit"
    local exitButton = main:addButton({
        x = "{parent.width - self.width + 1}",
        y = 1,
        width = #exitText + 2,
        text = exitText,
        background = colors.gray,
    })
    exitButton:setStateStyle("pressed", { background = colors.red })
    exitButton:onClick(function()
        log("process stopping")
        basalt.stop()
    end)
end

basalt.run()
print("antivirus exited")

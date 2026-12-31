-- FLEET_WORKER
-- Turtle Fleet v0.3.2 -- CC:Tweaked
-- Compatible with v0.2 state files and command computers.
-- First run: miner <1|2|3> <controller ID or 0> <shared code> [rows]
-- Later: miner   |   miner status   |   miner extend <total rows>
-- Recover an interrupted action ONLY after physically checking position/facing:
-- miner recover before   OR   miner recover after
local args = {...}
local VERSION = "0.3.2"
local STATE_VERSION = "0.2" -- keep the original navigation schema
local WIDTH = 16 -- blocks on each side of the spine
local SPACING = 3
local BAND = 3 -- ore veins may extend this far above/below the mining layer
local MAX_ROWS = 64
local MAX_PROFILES=12
local function homeOK(h)
    if type(h)~="table" then return false end
    for _,k in ipairs({"x","y","z","target"}) do
        local v=h[k]
        if type(v)~="number" or v~=math.floor(v) or math.abs(v)>30000000 then return false end
    end
    return h.y>h.target and h.y-h.target<=512
end
local DX,DY,DZ = {[0]=0,1,0,-1,0,0}, {[0]=0,0,0,0,1,-1}, {[0]=-1,0,1,0,0,0}
local STATE = ".fleet02."
local PROTOCOL = "will.fleet.02"
-- Shared update manifest authentication (SHA-256 / HMAC-SHA256).
local KEY_PATH="/.fleet_update_key"
local JOB_PATH="/.fleet_update_job"
local READY_PATH="/.fleet_update_ready"
local ACTIVE_PATH="/.fleet_worker.lua"
local BACKUP_PATH="/.fleet_worker.rollback.lua"
local STAGE_PATH="/.fleet_worker.next.lua"
local function readFile(path)
    if not fs.exists(path) then return nil end
    local f=fs.open(path,"r"); if not f then return nil end
    local raw=f.readAll(); f.close(); return raw
end
local function writeFile(path,raw)
    local f=assert(fs.open(path,"w"),"Cannot write "..path)
    f.write(raw); f.close()
end
local function readTable(path)
    local raw=readFile(path); if not raw then return nil end
    local ok,t=pcall(textutils.unserialize,raw)
    if ok and type(t)=="table" then return t end
end
local function writeTable(path,t) writeFile(path,textutils.serialize(t)) end
local function keyOK(key,code)
    return type(key)=="string" and #key>=20 and #key<=128 and key~=code
end
local function provisionKey(code)
    local key=readFile(KEY_PATH)
    if keyOK(key,code) then return key end
    print("Enter a NEW private update key (20+ characters).")
    print("Use the same key on controller and all turtles.")
    write("Update key: "); local a=read("*")
    write("Repeat key: "); local b=read("*")
    if a~=b or not keyOK(a,code) then error("Keys differ or key is too short; setup stopped.",0) end
    writeFile(KEY_PATH,a); return a
end
local function sha256(s)
    assert(bit32,"bit32 unavailable")
    local band,bxor,bnot,ror,rshift=bit32.band,bit32.bxor,bit32.bnot,bit32.rrotate,bit32.rshift
    local K={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    }
    local H={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
    local function add(...) local n=0; for i=1,select("#",...) do n=n+select(i,...) end; return band(n,0xffffffff) end
    local function word(x)
        return string.char(band(rshift(x,24),255),band(rshift(x,16),255),band(rshift(x,8),255),band(x,255))
    end
    local len=#s
    local bits=len*8
    s=s..string.char(128)..string.rep(string.char(0),(55-len)%64)..word(math.floor(bits/4294967296))..word(bits%4294967296)
    for j=1,#s,64 do
        local W={}
        for i=0,15 do
            local a,b,c,d=s:byte(j+4*i,j+4*i+3)
            W[i]=a*16777216+b*65536+c*256+d
        end
        for i=16,63 do
            local x,y=W[i-15],W[i-2]
            W[i]=add(W[i-16],bxor(ror(x,7),ror(x,18),rshift(x,3)),W[i-7],bxor(ror(y,17),ror(y,19),rshift(y,10)))
        end
        local a,b,c,d,e,f,g,h=H[1],H[2],H[3],H[4],H[5],H[6],H[7],H[8]
        for i=0,63 do
            local S1=bxor(ror(e,6),ror(e,11),ror(e,25))
            local ch=bxor(band(e,f),band(bnot(e),g))
            local t1=add(h,S1,ch,K[i+1],W[i])
            local S0=bxor(ror(a,2),ror(a,13),ror(a,22))
            local maj=bxor(band(a,b),band(a,c),band(b,c))
            local t2=add(S0,maj)
            h,g,f,e,d,c,b,a=g,f,e,add(d,t1),c,b,a,add(t1,t2)
        end
        local v={a,b,c,d,e,f,g,h}
        for i=1,8 do H[i]=add(H[i],v[i]) end
    end
    local out={}
    for i=1,8 do out[i]=word(H[i]) end
    return table.concat(out)
end
local function hex(raw)
    return (raw:gsub(".",function(c) return ("%02x"):format(c:byte()) end))
end
local function digest(raw) return hex(sha256(raw)) end
local function hmac(key,msg)
    if #key>64 then key=sha256(key) end
    key=key..string.rep(string.char(0),64-#key)
    local ip,op={},{}
    for i=1,64 do
        ip[i]=string.char(bit32.bxor(key:byte(i),0x36))
        op[i]=string.char(bit32.bxor(key:byte(i),0x5c))
    end
    return hex(sha256(table.concat(op)..sha256(table.concat(ip)..msg)))
end
local function constantEqual(a,b)
    if type(a)~="string" or type(b)~="string" or #a~=#b then return false end
    local diff=0
    for i=1,#a do diff=bit32.bor(diff,bit32.bxor(a:byte(i),b:byte(i))) end
    return diff==0
end
local function pasteOK(s)
    if type(s)~="string" or #s<4 or #s>512 then return false end
    if #s<=32 and s:match("^[%w]+$") then return true end
    return s:match("^https://gist%.githubusercontent%.com/[%w_.%-%/]+$")~=nil
        or s:match("^https://raw%.githubusercontent%.com/[%w_.%-%/]+$")~=nil
end
local function releaseOK(s) return type(s)=="string" and #s<=24 and s:match("^%d+%.%d+[%d%.]*$")~=nil end
local function manifestText(m)
    return table.concat({"fleet-update-v1",tostring(m.controller),tostring(m.target),m.paste,m.hash,
        tostring(m.length),("%.0f"):format(m.nonce),m.release},"|")
end
local function manifestOK(m,key,target,controller)
    if type(m)~="table" or not keyOK(key) or m.kind~="update" or m.target~=target or m.controller~=controller
        or not pasteOK(m.paste) or not releaseOK(m.release)
        or type(m.hash)~="string" or #m.hash~=64 or not m.hash:match("^[0-9a-f]+$")
        or type(m.length)~="number" or m.length<1 or m.length>180000 or m.length~=math.floor(m.length)
        or type(m.nonce)~="number" or m.nonce<1 or m.nonce>1e15 or m.nonce~=math.floor(m.nonce)
        or type(m.mac)~="string" then return false end
    return constantEqual(m.mac,hmac(key,manifestText(m)))
end
local function downloadPaste(id)
    assert(pasteOK(id),"Invalid worker URL or Pastebin ID")
    assert(http and http.get,"HTTP unavailable")
    local r,err=http.get(id:match("^https://") and id or ("https://pastebin.com/raw/"..id),nil,true)
    if not r then error("Download failed: "..tostring(err),0) end
    local raw=r.readAll(); r.close()
    assert(type(raw)=="string" and #raw>0 and #raw<=180000,"Worker file size invalid")
    return raw
end
local function verifyWorker(raw,release)
    assert(raw:sub(1,100):find("-- FLEET_WORKER",1,true),"Download is not a fleet worker")
    local version=raw:match('[\r\n]local VERSION%s*=%s*"([%d%.]+)"')
    assert(releaseOK(version),"Worker version missing")
    if release then assert(version==release,"Worker version differs from manifest") end
    local chunk,err=load(raw,"fleet worker","t",{})
    assert(chunk,err)
    return version
end


-- No substring filter. Protect real CC devices and exact exceptional blocks.
-- Also guard actual adjacent peripherals immediately before every dig.
local exactProtected={
    ["minecraft:bedrock"]=true,["minecraft:barrier"]=true,
    ["minecraft:end_portal"]=true,["minecraft:end_portal_frame"]=true,
    ["minecraft:nether_portal"]=true,["minecraft:command_block"]=true,
    ["minecraft:chain_command_block"]=true,["minecraft:repeating_command_block"]=true,
    ["minecraft:chest"]=true,["minecraft:trapped_chest"]=true,
    ["minecraft:ender_chest"]=true,["minecraft:barrel"]=true,
    ["minecraft:hopper"]=true,["minecraft:dispenser"]=true,["minecraft:dropper"]=true
}
local function protectedName(name)
    if type(name)~="string" then return true end
    local namespace=name:match("^([^:]+):")
    if namespace=="computercraft" or namespace=="cc_tweaked" or namespace=="cc-tweaked" then
        return true
    end
    return exactProtected[name]==true
end
if args[1]=="allow" or args[1]=="disallow" or args[1]=="allowed" then
    print("V0.3.2: all unprotected blocks are allowed automatically.")
    print("No movement. Use fleet resume to continue.")
    return
end
local function opposite(d)
    if d==4 then return 5 elseif d==5 then return 4 end
    return (d+2)%4
end
local function readState(path)
    if not fs.exists(path) then return nil end
    local f=fs.open(path,"r")
    if not f then return nil end
    local raw=f.readAll(); f.close()
    local ok,data=pcall(textutils.unserialize,raw)
    if ok and type(data)=="table" and data.version==STATE_VERSION
        and type(data.seq)=="number" and type(data.route)=="table" then return data end
end
local a,b=readState(STATE.."0"),readState(STATE.."1")
local s=a
if b and (not a or b.seq>a.seq) then s=b end
local function save()
    s.seq=s.seq+1
    local f=assert(fs.open(STATE..(s.seq%2),"w"),"Cannot save state")
    f.write(textutils.serialize(s)); f.close()
end
local function stop(msg)
    print(msg); return
end
local function integer(v,lo,hi)
    v=tonumber(v)
    if v and v==math.floor(v) and v>=lo and v<=hi then return v end
end
-- Explicit, stationary reset. This archives the old navigation records.
-- fleet reset PROFILE CONTROLLER_ID CODE ROWS DOCKED
if args[1]=="reset" then
    local n=integer(args[2],1,MAX_PROFILES)
    local controller=integer(args[3],0,2147483647)
    local rows=integer(args[5],1,MAX_ROWS)
    if not n or not controller or not args[4] or not rows or args[6]~="DOCKED" then
        return stop("Only at verified dock: fleet reset PROFILE ID CODE ROWS DOCKED")
    end
    if not s or s.n~=n or not homeOK(s.home) then
        return stop("Missing local dock configuration. Use fleet setup at the verified dock.")
    end
    local h=s.home
    local suffix=tostring(os.epoch("utc"))
    for i=0,1 do
        local path=STATE..i
        if fs.exists(path) then
            fs.copy(path,STATE.."backup-"..suffix.."-"..i)
        end
    end
    local seq=s and s.seq or 0
    local previous=(s and s.n==n) and s or {}
    local lastUpdateNonce=s and s.updateNonce or 0
    local lastUpdateResult=s and s.updateResult or nil
    s={version=STATE_VERSION,seq=seq,n=n,controller=controller,code=args[4],home=h,
        x=h.x,y=h.y,z=h.z,dir=2,route={},row=0,side=1,next=0,
        rows=rows,paused=true,ores=previous.ores or 0,steps=0,
        loot=previous.loot or 0,stored=previous.stored or 0,totalStored=previous.totalStored or 0,
        oreCargo=previous.oreCargo or {},lootByItem=previous.lootByItem or {},
        storedByItem=previous.storedByItem or {},statsSince=previous.statsSince or os.epoch("utc"),
        trips=previous.trips or 0,updateNonce=lastUpdateNonce,updateResult=lastUpdateResult}
    save(); save()
    print("FLEET "..VERSION.." / Turtle "..n)
    print(("Reset at %d %d %d South (user-confirmed)"):format(h.x,h.y,h.z))
    print("No movement. Check equipment, then fleet resume")
    return
end
if args[1]=="status" and not s then
    print("FLEET "..VERSION.." / ID "..os.getComputerID())
    print("No readable saved state. Check actual dock before reset.")
    return
end
if not s then
    if fs.exists(STATE.."0") or fs.exists(STATE.."1") then
        return stop("State unreadable. Do not reset underground.")
    end
    return stop("No local state. Use fleet enroll at a verified new dock.")
end
-- Add new counters to older navigation files without resetting their block total.
local function count(v) return (type(v)=="number" and v>=0 and v==math.floor(v)) and v or 0 end
s.ores=count(s.ores); s.loot=count(s.loot); s.stored=count(s.stored)
s.totalStored=count(s.totalStored)
s.oreCargo=type(s.oreCargo)=="table" and s.oreCargo or {}
s.lootByItem=type(s.lootByItem)=="table" and s.lootByItem or {}
s.storedByItem=type(s.storedByItem)=="table" and s.storedByItem or {}
s.statsSince=s.statsSince or os.epoch("utc")
s.trips=count(s.trips)
s.updateNonce=count(s.updateNonce)
local function inventoryCounts()
    local counts={}
    for slot=1,16 do
        local item=turtle.getItemDetail(slot)
        if item and type(item.name)=="string" then
            counts[item.name]=(counts[item.name] or 0)+turtle.getItemCount(slot)
        end
    end
    return counts
end
local function reconcileCargo()
    local actual=inventoryCounts()
    local changed=false
    for name,n in pairs(s.oreCargo) do
        local kept=math.min(count(n),actual[name] or 0)
        if kept~=n then
            s.oreCargo[name]=kept>0 and kept or nil
            changed=true
        end
    end
    if changed then save() end
end
local function recordOre(before)
    s.ores=s.ores+1
    for name,n in pairs(inventoryCounts()) do
        local added=n-(before[name] or 0)
        if added>0 then
            s.loot=s.loot+added
            s.oreCargo[name]=(s.oreCargo[name] or 0)+added
            s.lootByItem[name]=(s.lootByItem[name] or 0)+added
        end
    end
    save()
end
local function recordDeposit(name,removed)
    if removed<=0 then return end
    s.totalStored=s.totalStored+removed
    local tracked=math.min(removed,count(s.oreCargo[name]))
    if tracked>0 then
        local left=s.oreCargo[name]-tracked
        s.oreCargo[name]=left>0 and left or nil
        s.stored=s.stored+tracked
        s.storedByItem[name]=(s.storedByItem[name] or 0)+tracked
    end
    save()
end
if args[1]=="loot" then
    print("FLEET "..VERSION.." / #"..s.n)
    print("Ore blocks (lifetime saved): "..s.ores)
    print("Ore loot captured: "..s.loot)
    print("Ore loot stored: "..s.stored)
    print("All items unloaded: "..s.totalStored)
    local names={}
    for name in pairs(s.lootByItem) do names[#names+1]=name end
    table.sort(names)
    for _,name in ipairs(names) do
        print(name..": "..s.lootByItem[name].." / stored "..(s.storedByItem[name] or 0))
    end
    return
end
local home=s.home
if not integer(s.n,1,MAX_PROFILES) or not homeOK(home) then
    return stop("Local dock configuration missing or invalid. Run fleet setup at the verified dock.")
end
local function routeConsistent()
    local x,y,z=home.x,home.y,home.z
    if not integer(s.dir,0,3) then return false end
    for _,d in ipairs(s.route) do
        if DX[d]==nil then return false end
        x=x+DX[d]; y=y+DY[d]; z=z+DZ[d]
    end
    return x==s.x and y==s.y and z==s.z
end
local function atHome()
    return #s.route==0 and s.x==home.x and s.y==home.y and s.z==home.z
end
local function applyPending(p)
    if p.kind=="turn" then
        s.dir=p.dir
    elseif p.kind=="move" then
        s.x=s.x+DX[p.dir]; s.y=s.y+DY[p.dir]; s.z=s.z+DZ[p.dir]
        if p.pop then table.remove(s.route) else s.route[#s.route+1]=p.dir end
        s.steps=s.steps+1
    end
end
if args[1]=="status" then
    print("FLEET "..VERSION.." / #"..s.n.." ID "..os.getComputerID())
    print("Controller ID: "..s.controller)
    local modem=false
    for _,side in ipairs({"left","right"}) do
        if peripheral.getType(side)=="modem" then print("Modem: "..side); modem=true end
    end
    if not modem then print("Modem not detected") end
    print(("Saved XYZ %d %d %d | %s"):format(s.x,s.y,s.z,({[0]="North","East","South","West"})[s.dir] or "?"))
    print("Route: "..(routeConsistent() and "consistent" or "INVALID"))
    print("Dock: "..(atHome() and "YES (saved)" or "NO (saved)"))
    print("Return moves: "..#s.route.." | Fuel: "..tostring(turtle.getFuelLevel()))
    print("Row "..(s.row+1).."/"..s.rows.." side "..s.side.." next "..s.next)
    print("Blocks "..s.ores.." | Loot "..s.loot.." | Stored "..s.stored)
    print("Trips: "..s.trips.." | Updater: "..(keyOK(readFile(KEY_PATH),s.code) and "READY" or "OFF"))
    if s.pending then print("UNCERTAIN ACTION: "..textutils.serialize(s.pending)) end
    return
end
local startupProblem
if not routeConsistent() then
    startupProblem="ROUTE MISMATCH - local recovery required"
end
if s.pending and s.pending.kind=="turn" and atHome() and routeConsistent() and args[1]~="recover" then
    s.pending=nil; s.calibrating=true; save()
end
if s.pending then
    if args[1]=="recover" and (args[2]=="before" or args[2]=="after") then
        if args[2]=="after" then applyPending(s.pending) end
        s.pending=nil; save()
        return stop("State recovered. Run miner to return safely.")
    end
    print("Action interrupted. Stored position:")
    print(s.x.." "..s.y.." "..s.z.." facing "..s.dir)
    print(textutils.serialize(s.pending))
    startupProblem="UNCERTAIN ACTION - check position/facing locally"
end
if args[1]=="recover" then return stop("No uncertain action.") end
if not startupProblem and args[1]=="extend" then
    local rows=integer(args[2],1,MAX_ROWS)
    if not rows or rows<s.rows or not atHome() then
        return stop("Extend at dock, with total rows >= current rows (max 64).")
    end
    s.rows=rows; save()
elseif not startupProblem and args[1]=="resume" then
    s.paused=false; s.stopReason=nil; save()
elseif args[1] and tonumber(args[1]) and tonumber(args[1])~=s.n then
    return stop("This turtle is already configured as "..s.n)
end

local function openNetwork()
    if s.controller<=0 then return false end
    local active=false
    for _,side in ipairs({"left","right"}) do
        if peripheral.getType(side)=="modem" then
            local ok=pcall(rednet.open,side)
            active=ok or active
        end
    end
    return active
end
local online=openNetwork()
local nextNetworkCheck=0
local recall=false
local resume=false
local status="STARTING"
local lastReport=0
local updateKey=readFile(KEY_PATH)
local updateJob=readTable(JOB_PATH)
local updater=bit32~=nil and keyOK(updateKey,s.code)
if not updater or not manifestOK(updateJob,updateKey,os.getComputerID(),s.controller)
    or updateJob.nonce<s.updateNonce
    or (updateJob.nonce==s.updateNonce and s.updateResult~="pending") then
    updateJob=nil
end
if updateJob then
    s.updateNonce=updateJob.nonce; s.updateResult="pending"; save(); recall=true
end
local function slotUsage()
    local n=0
    for i=2,16 do if turtle.getItemCount(i)>0 then n=n+1 end end
    return n
end
local function report(force)
    local now=os.epoch("utc")
    if not force and now-lastReport<2000 then return end
    lastReport=now
    if now>=nextNetworkCheck then
        online=openNetwork()
        nextNetworkCheck=now+5000
    end
    if online then
        pcall(rednet.send,s.controller,{
            kind="status",code=s.code,n=s.n,version=STATE_VERSION,release=VERSION,
            uncertain=s.pending~=nil and status:sub(1,5)=="STOP:",
            x=s.x,y=s.y,z=s.z,dir=s.dir,depth=home.target,
            fuel=turtle.getFuelLevel(),limit=turtle.getFuelLimit(),
            homeDistance=#s.route,row=math.min(s.row+1,s.rows),rows=s.rows,
            side=s.side,next=s.next,status=status,ores=s.ores,steps=s.steps,
            loot=s.loot,stored=s.stored,totalStored=s.totalStored,statsSince=s.statsSince,
            slotsUsed=slotUsage(),trips=s.trips,updateCapable=updater,updateNonce=s.updateNonce,
            updateResult=s.updateResult,updateError=s.updateError
        },PROTOCOL)
    end
end
local function state(msg)
    status=msg; report(true)
    term.clear(); term.setCursorPos(1,1)
    print("FLEET "..VERSION.." / Turtle "..s.n)
    print(msg)
    print(("XYZ %d %d %d"):format(s.x,s.y,s.z))
    print("Fuel: "..tostring(turtle.getFuelLevel()))
    print("Return: "..#s.route.." moves")
    print("Row "..math.min(s.row+1,s.rows).."/"..s.rows)
    print("Ore blocks: "..s.ores)
    print("Loot: "..s.loot.." | Stored: "..s.stored)
    print("Slots "..slotUsage().."/15 | Trips "..s.trips)
end
local fuels={
    ["minecraft:coal"]=true,["minecraft:charcoal"]=true,
    ["minecraft:coal_block"]=true,["minecraft:lava_bucket"]=true
}
local function ensureFuel(required)
    local f=turtle.getFuelLevel()
    if f=="unlimited" then return true end
    if required>turtle.getFuelLimit() then return false end
    while f<required do
        local slot=1
        local item=turtle.getItemDetail(slot)
        if not item or not fuels[item.name] then
            slot=nil
            for i=2,16 do
                local candidate=turtle.getItemDetail(i)
                if candidate and (candidate.name=="minecraft:coal" or candidate.name=="minecraft:charcoal") then
                    slot=i; item=candidate; break
                end
            end
        end
        if not slot then turtle.select(2); return false end
        turtle.select(slot)
        if not turtle.refuel(1) then turtle.select(2); return false end
        if s.oreCargo[item.name] then
            s.oreCargo[item.name]=s.oreCargo[item.name]-1
            if s.oreCargo[item.name]<=0 then s.oreCargo[item.name]=nil end
            save()
        end
        local new=turtle.getFuelLevel()
        if type(new)~="number" or new<=f then turtle.select(2); return false end
        f=new
    end
    turtle.select(2); return true
end
local function required(n)
    return 1+n+math.max(20,math.ceil(n*0.20))
end
local function freeSlots()
    local n=0
    for i=2,16 do if turtle.getItemCount(i)==0 then n=n+1 end end
    return n
end
local function turn(right)
    s.pending={kind="turn",dir=(s.dir+(right and 1 or 3))%4}
    save()
    local ok=(right and turtle.turnRight or turtle.turnLeft)()
    if ok then applyPending(s.pending) end
    s.pending=nil; save()
    if not ok then error("Turn failed",0) end
end
local function face(d)
    if d>=4 then return end
    local delta=(d-s.dir)%4
    if delta==3 then turn(false)
    else for i=1,delta do turn(true) end end
end
local function inspect(d)
    if d==4 then return turtle.inspectUp() end
    if d==5 then return turtle.inspectDown() end
    face(d); return turtle.inspect()
end
local function isOre(block)
    if not block then return false end
    local name=block.name or ""
    if name:match("_ore$") or name:match("_ore_") or name:match(":ore$") or name:match(":ore_")
       or name=="minecraft:ancient_debris" then return true end
    for tag,enabled in pairs(block.tags or {}) do
        if enabled and (tag:match(":ores$") or tag:find(":ores/",1,true)) then return true end
    end
    return false
end
-- Protection always wins over an ore or natural-stone tag.
local function protectedBlock(block,d)
    if type(block)~="table" or type(block.name)~="string" then return true end
    if protectedName(block.name) then return true end
    -- An adjacent peripheral may be another turtle, inventory, or machine.
    local side=d==4 and "top" or d==5 and "bottom" or "front"
    local ok,kind=pcall(peripheral.getType,side)
    if not ok or kind~=nil then return true end
    return false
end
-- Permissive excavation is restricted to the configured mining area.
-- Unknown ordinary blocks are accepted; protected names/peripherals never are.
local function safeDig(block,d)
    return not protectedBlock(block,d)
end
local function tryMove(d,pop)
    local move=d==4 and turtle.up or d==5 and turtle.down or turtle.forward
    s.pending={kind="move",dir=d,pop=pop}
    save()
    local ok,why=move()
    if ok then applyPending(s.pending) end
    s.pending=nil; save()
    return ok,why
end
local missionDigs=0
local function step(d,pop)
    if pop then
        if #s.route==0 or opposite(s.route[#s.route])~=d then error("Route mismatch",0) end
        if not ensureFuel(#s.route) then return false,"NO RETURN FUEL" end
    else
        if recall then return false,"RECALL" end
        if freeSlots()<2 then return false,"INVENTORY" end
        if not ensureFuel(required(#s.route+1)) then return false,"FUEL" end
    end
    face(d)
    local dig=d==4 and turtle.digUp or d==5 and turtle.digDown or turtle.dig
    local started=os.epoch("utc")
    local deadline=started+30000
    local phase=status
    local lastBlock="entity or movement obstruction"
    local function failed(why)
        if status~=phase then status=phase end
        return false,why
    end
    repeat
        if not pop then
            if recall then return failed("RECALL") end
            if freeSlots()<2 then return failed("INVENTORY") end
        end
        local ok,why=tryMove(d,pop)
        if ok then
            local changed=status~=phase; status=phase
            report(changed)
            return true
        end
        local found,block=inspect(d)
        if found then
            lastBlock=block.name
            if block.name=="minecraft:water" or block.name=="minecraft:lava" then
                sleep(0.3)
            elseif protectedBlock(block,d) then
                return failed("PROTECTED BLOCK: "..block.name)
            elseif safeDig(block,d) then
                turtle.select(2)
                local still,confirmed=inspect(d)
                if not still then
                    -- Block disappeared; retry movement without digging.
                elseif confirmed.name~=block.name then
                    if protectedBlock(confirmed,d) then
                        return failed("PROTECTED BLOCK: "..confirmed.name)
                    end
                    lastBlock=confirmed.name
                elseif not safeDig(confirmed,d) then
                    return failed("PROTECTED BLOCK: "..confirmed.name)
                else
                    local ore=isOre(confirmed)
                    local before=ore and inventoryCounts() or nil
                    local mined=dig()
                    if mined then
                        missionDigs=missionDigs+1
                        if ore then recordOre(before) end
                    else
                        sleep(0.2)
                    end
                end
            end
        else
            -- Do not attack entities; wait for the obstruction to clear.
            sleep(0.3)
        end
        if os.epoch("utc")-started>=3000 then
            local trying="TRYING: "..lastBlock
            if status~=trying then status=trying; report(true) end
        end
    until os.epoch("utc")>=deadline
    return failed("TIMEOUT: "..lastBlock.." (30s)")
end
local function travel(d,count)
    for i=1,count do
        local ok,why=step(d,false)
        if not ok then return false,why end
    end
    return true
end
local function inMiningArea(d)
    local x,y,z=s.x+DX[d],s.y+DY[d],s.z+DZ[d]
    return math.abs(x-home.x)<=WIDTH
       and math.abs(y-home.target)<=BAND
       and z>=home.z+1 and z<=home.z+s.rows*SPACING+1
end
local function scan()
    local budget=48
    local function visit(depth)
        if recall then return false,"RECALL" end
        if freeSlots()<2 then return false,"INVENTORY" end
        if depth>=12 or budget<=0 then return true end
        local heading=s.dir
        for _,d in ipairs({4,5,heading,(heading+1)%4,(heading+2)%4,(heading+3)%4}) do
            if recall then return false,"RECALL" end
            if budget<=0 then break end
            if inMiningArea(d) then
                local found,block=inspect(d)
                if found and isOre(block) and not protectedBlock(block,d) then
                    local ok,why=step(d,false)
                    if not ok then return false,why end
                    budget=budget-1
                    local scanned,reason=visit(depth+1)
                    -- Always retrace this vein branch, even if recalled/full.
                    local back,blocked=step(opposite(d),true)
                    if not back then error("VEIN RETURN: "..blocked,0) end
                    if not scanned then return false,reason end
                end
            end
        end
        return true
    end
    return visit(0)
end
local function returnHome()
    local wasAway=#s.route>0
    state("RETURNING")
    while #s.route>0 do
        local ok,why=step(opposite(s.route[#s.route]),true)
        if not ok then error("RETURN STOPPED: "..why,0) end
    end
    if not atHome() then error("Position/route inconsistency",0) end
    if wasAway then s.trips=s.trips+1; save() end
    -- The dock calibration, not the previous stored heading, aligns storage.
end
local function chestOK()
    local found,block=turtle.inspect()
    if not found then return false end
    local ok,methods=pcall(peripheral.getMethods,"front")
    if not ok or type(methods)~="table" then return false end
    local list,size=false,false
    for _,m in ipairs(methods) do
        if m=="list" then list=true elseif m=="size" then size=true end
    end
    return list and size
end
-- Only rotate at the saved dock. Locate exactly one adjacent inventory.
-- If interrupted during these rotations, rerun calibration, never guess a heading.
local function calibrateDock()
    if not atHome() or s.pending then error("Cannot calibrate away from known dock",0) end
    s.calibrating=true; save()
    local matches={}
    for i=0,3 do
        if chestOK() then matches[#matches+1]=i end
        if not turtle.turnRight() then error("Dock calibration turn failed",0) end
    end
    if #matches~=1 then
        error("DOCK CALIBRATION: expected one adjacent storage, found "..#matches,0)
    end
    for i=1,matches[1] do
        if not turtle.turnRight() then error("Dock calibration turn failed",0) end
    end
    if not chestOK() then error("Dock chest disappeared",0) end
    -- Installer requires the single dock inventory to be directly north.
    s.dir=0; s.calibrating=nil; save()
end
local function prepareUpdate()
    if not updateJob or not atHome() or s.pending then return false end
    calibrateDock()
    face(2); s.paused=true; save()
    writeTable(READY_PATH,{nonce=updateJob.nonce})
    state("UPDATE READY AT DOCK")
    return true
end
local function unload()
    if not atHome() then error("Unload attempted away from dock",0) end
    calibrateDock()
    reconcileCargo()
    state("UNLOADING")
    while true do
        local waiting=not chestOK()
        for slot=1,16 do
            if waiting then break end
            local item=turtle.getItemDetail(slot)
            if item and not (slot==1 and fuels[item.name]) then
                turtle.select(slot)
                if not chestOK() then waiting=true; break end
                local before=turtle.getItemCount(slot)
                turtle.drop()
                local after=turtle.getItemCount(slot)
                recordDeposit(item.name,before-after)
                if after>=before or after>0 then
                    waiting=true; break
                end
            end
        end
        if not waiting then break end
        if updateJob then face(2); turtle.select(1); return end
        state("WAITING FOR STORAGE")
        sleep(5)
        report(false)
    end
    face(2); turtle.select(1)
end
local function mission()
    missionDigs=0
    local offset=(s.row+1)*SPACING
    local depth=home.y-home.target
    local planned=depth+offset+s.next
    if not ensureFuel(planned+required(planned)) then return false,"ADD COAL SLOT 1" end
    state("DESCENDING")
    local ok,why=travel(5,depth)
    if not ok then return false,why end
    state("TRAVELLING")
    ok,why=travel(2,offset)
    if not ok then return false,why end
    local direction=s.side==1 and 1 or 3
    ok,why=travel(direction,s.next)
    if not ok then return false,why end
    state("MINING")
    while s.row<s.rows do
        direction=s.side==1 and 1 or 3
        while s.next<=WIDTH do
            ok,why=scan()
            if not ok then return false,why end
            s.next=s.next+1
            if s.next>WIDTH then break end
            save(); report(false)
            ok,why=step(direction,false)
            if not ok then return false,why end
        end
        -- The entire half-row is complete. Save the next work position first.
        local oldRow=s.row
        s.next=0
        if s.side==1 then s.side=2 else s.side=1; s.row=s.row+1 end
        save(); report(true)
        if s.row>=s.rows then return true,"GRID COMPLETE" end
        if recall then return false,"RECALL" end
        -- Retrace the branch to the spine, not the surface.
        for i=1,WIDTH do
            local last=s.route[#s.route]
            if last~=direction then error("Branch route inconsistency",0) end
            ok,why=step(opposite(last),true)
            if not ok then error("BRANCH RETURN: "..why,0) end
        end
        if s.x~=home.x or s.y~=home.target or s.z~=home.z+offset then
            error("Spine position inconsistency",0)
        end
        if s.row~=oldRow then
            ok,why=travel(2,SPACING)
            if not ok then return false,why end
            offset=offset+SPACING
        end
        -- Stop only for real return conditions, not a completed row.
    end
    return true,"GRID COMPLETE"
end
local function listener()
    while true do
        if online then
            local ok,from,msg=pcall(rednet.receive,PROTOCOL,2)
            if not ok then
                if from=="Terminated" then error(from,0) end
                sleep(1)
            elseif from==s.controller and type(msg)=="table" and msg.code==s.code then
                if msg.kind=="update" and updater and manifestOK(msg,updateKey,os.getComputerID(),s.controller) then
                    if msg.nonce>s.updateNonce or
                        (msg.nonce==s.updateNonce and s.updateResult=="pending" and not updateJob) then
                        writeTable(JOB_PATH,msg)
                        updateJob=msg; s.updateNonce=msg.nonce; s.updateResult="pending"; s.updateError=nil
                        save(); recall=true; resume=false; report(true)
                    elseif msg.nonce==s.updateNonce then report(true) end
                elseif msg.kind=="recall" then recall=true; resume=false
                elseif msg.kind=="resume" then resume=true
                elseif msg.kind=="ping" then report(true) end
            end
        else
            sleep(1)
        end
    end
end
local function heartbeat()
    while true do
        sleep(2)
        report(true)
    end
end
local function main()
    reconcileCargo()
    -- A clean restart always retraces the saved route before redeploying.
    if not atHome() then returnHome() end
    if prepareUpdate() then return "UPDATE" end
    unload()
    if prepareUpdate() then return "UPDATE" end
    while s.row<s.rows do
        if recall then s.paused=true; recall=false; save() end
        if s.paused then
            state("PAUSED AT DOCK"..(s.stopReason and (" | "..s.stopReason) or ""))
            while not resume and not updateJob do sleep(1); report(false) end
            if prepareUpdate() then return "UPDATE" end
            resume=false; recall=false; s.paused=false; s.stopReason=nil; save()
        end
        local oldRow,oldSide,oldNext=s.row,s.side,s.next
        local ok,why=mission()
        -- Return and unload on outward obstructions; never break protected blocks.
        local blocked=not ok and not recall and
            (why:sub(1,8)=="TIMEOUT:" or why:sub(1,16)=="PROTECTED BLOCK:")
        if blocked then
            s.paused=true; s.stopReason=why; save()
            state("RECALL: "..why)
        end
        returnHome()
        if prepareUpdate() then return "UPDATE" end
        unload()
        if prepareUpdate() then return "UPDATE" end
        if blocked then
            s.paused=true; recall=false; save()
        elseif recall or why=="RECALL" then
            s.paused=true; recall=false; save()
        elseif not ok then
            if why~="INVENTORY" and why~="FUEL" then
                state("STOP: "..why); return
            end
            if s.row==oldRow and s.side==oldSide and s.next==oldNext
                and not (why=="INVENTORY" and missionDigs>0) then
                state("STOP: "..why.." (no progress)"); return
            end
        end
        sleep(1)
    end
    if prepareUpdate() then return "UPDATE" end
    state("GRID COMPLETE")
end
local function run()
    if startupProblem then
        state("STOP: "..startupProblem)
        -- An ambiguous physical movement is never retried remotely.
        while true do sleep(2) end
    end
    while true do
        local jobAtStart=updateJob and updateJob.nonce or 0
        local ok,err=pcall(main)
        if ok and err=="UPDATE" then return end
        if not ok then
            if err=="Terminated" then error(err,0) end
            state("STOP: "..tostring(err))
        end
        -- Keep alive and continue reporting even after a completed grid or error.
        resume=false
        recall=false
        local complete=(s.row>=s.rows)
        local pendingAtStop=updateJob and updateJob.nonce or 0
        if not (updateJob and not s.pending and updateJob.nonce~=jobAtStart) then
            repeat
                sleep(1)
            until not s.pending and ((updateJob and updateJob.nonce~=pendingAtStop) or
                (recall and (not atHome() or updateJob)) or (resume and (not complete or updateJob)))
        end
        if updateJob then recall=true end
        if resume then
            resume=false; recall=false; s.paused=false; s.stopReason=nil; save()
        end
        -- If recall was requested away from home, main will retrace and pause.
    end
end
parallel.waitForAny(run,listener,heartbeat)

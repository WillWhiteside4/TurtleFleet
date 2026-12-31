-- FLEET V0.3.2 universal installer: run fleet setup on a docked turtle,
-- or fleet setup CODE on the controller. Do not run from an unknown location.
local installArgs={...}
local function ensureAutostart()
    local program=shell.resolve(shell.getRunningProgram())
    local contents="-- Managed Turtle Fleet startup\n".."shell.run("..string.format("%q",program)..")\n"
    for _,path in ipairs({"/startup","/startup.lua"}) do
        if fs.exists(path) then
            if not fs.isDir(path) then
                local h=fs.open(path,"r")
                if h then local old=h.readAll(); h.close(); if old==contents then return true end end
            end
            print("Existing startup preserved. Add shell.run("..string.format("%q",program)..") manually.")
            return false
        end
    end
    local h=assert(fs.open("/startup.lua","w"))
    h.write(contents); h.close()
    print("Automatic startup enabled.")
    return true
end
if not turtle then
    local CONTROLLER=[====[
-- Turtle Fleet command v0.3.2
-- Usage: command <same shared code used by miners>
-- Compatible with both 0.2 and 0.2.1 miners.
local args={...}
local code=args[1]
if not code then print("Usage: command CODE"); return end
local protocol="will.fleet.02"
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

local updateKey=provisionKey(code)
local nonceClock=0

local CACHE=".fleet_command021."
local fleet={
    {n=1,target=-54},
    {n=2,target=-16},
    {n=3,target=16}
}
local MAX_PROFILES=12
local function ensureSlot(n)
    while #fleet<n do fleet[#fleet+1]={n=#fleet+1} end
end
local selected=1
local note="Waiting for status packets..."
local rx,rejected=0,0
local dirty=false
local generation=0
local function integer(v)
    return type(v)=="number" and v==v and math.abs(v)<1e10 and v==math.floor(v)
end
local function valid(m)
    if type(m)~="table" or m.kind~="status" or m.code~=code
        or (m.version~="0.2" and m.version~="0.2.1")
        or type(m.status)~="string" then return false end
    for _,k in ipairs({"n","x","y","z","row","rows","homeDistance","ores"}) do
        if not integer(m[k]) then return false end
    end
    for _,k in ipairs({"loot","stored","totalStored"}) do
        if m[k]~=nil and (not integer(m[k]) or m[k]<0) then return false end
    end
    if m.updateNonce~=nil and (type(m.updateNonce)~="number" or m.updateNonce<0
        or m.updateNonce>1e15 or m.updateNonce~=math.floor(m.updateNonce)) then return false end
    if m.updateCapable~=nil and type(m.updateCapable)~="boolean" then return false end
    if m.release~=nil and not releaseOK(m.release) then return false end
    if m.slotsUsed~=nil and (not integer(m.slotsUsed) or m.slotsUsed<0 or m.slotsUsed>15) then return false end
    if m.n<1 or m.n>MAX_PROFILES or m.row<1 or m.rows<1 or m.homeDistance<0 or m.ores<0 then return false end
    return m.fuel=="unlimited" or (integer(m.fuel) and m.fuel>=0)
end
local function validJob(j)
    return type(j)=="table" and pasteOK(j.paste) and releaseOK(j.release)
        and type(j.hash)=="string" and #j.hash==64 and j.hash:match("^[0-9a-f]+$")
        and integer(j.length) and j.length>0 and j.length<=180000
        and type(j.nonce)=="number" and j.nonce>0 and j.nonce<1e15 and j.nonce==math.floor(j.nonce)
        and (j.stage=="queued" or j.stage=="sent" or j.stage=="accepted"
            or j.stage=="installed" or j.stage=="failed")
end
local function readCache(path)
    if not fs.exists(path) then return nil end
    local f=fs.open(path,"r")
    if not f then return nil end
    local raw=f.readAll(); f.close()
    local ok,t=pcall(textutils.unserialize,raw)
    if ok and type(t)=="table" and t.code==code and integer(t.generation)
        and type(t.fleet)=="table" then return t end
end
local a,b=readCache(CACHE.."0"),readCache(CACHE.."1")
local saved=a
if b and (not a or b.generation>a.generation) then saved=b end
if saved then
    generation=saved.generation
    for n in pairs(saved.fleet) do
        if integer(n) and n>=1 and n<=MAX_PROFILES then ensureSlot(n) end
    end
    for n,e in ipairs(fleet) do
        local old=saved.fleet[n]
        if type(old)=="table" and integer(old.id) and valid(old.last)
            and old.last.n==n and type(old.last.seen)=="number" and old.last.seen==old.last.seen and old.last.seen>0 and old.last.seen<1e15 then
            e.id=old.id
            e.last=old.last
            e.liveThisSession=false
        end
        if type(old)=="table" and validJob(old.job) then
            e.job=old.job; nonceClock=math.max(nonceClock,e.job.nonce)
        end
    end
end
local function saveCache()
    if not dirty then return end
    local ok=pcall(function()
        local nextGeneration=generation+1
        local f=assert(fs.open(CACHE..(nextGeneration%2),"w"))
        local rows={}
        for n,e in ipairs(fleet) do rows[n]={id=e.id,last=e.last,job=e.job} end
        f.write(textutils.serialize({generation=nextGeneration,code=code,fleet=rows}))
        f.close()
        generation=nextGeneration
    end)
    if ok then dirty=false else note="WARNING: cache not saved" end
end
local modemCount=0
local function openModems()
    modemCount=0
    for _,side in ipairs(peripheral.getNames()) do
        if peripheral.getType(side)=="modem" then
            local ok=pcall(rednet.open,side)
            if ok then modemCount=modemCount+1 end
        end
    end
end
openModems()
local monitor,monitorName
local function findMonitor()
    local m=peripheral.find("monitor")
    if not m then monitor=nil; monitorName=nil; return end
    local name=peripheral.getName(m)
    if name~=monitorName then
        local ok=pcall(function()
            m.setTextScale(1)
            local w,h=m.getSize()
            if w<46 or h<18 then m.setTextScale(0.5) end
        end)
        if not ok then return end
    end
    monitor=m; monitorName=name
end
findMonitor()
local function age(e)
    if not e.last then return nil end
    return math.max(0,math.floor((os.epoch("utc")-e.last.seen)/1000))
end
local function live(e)
    local a=age(e)
    return e.liveThisSession and a~=nil and a<=15
end
local function fault(v)
    return v.uncertain or v.status:sub(1,5)=="STOP:"
        or v.status=="WAITING FOR STORAGE"
end
local function draw(out)
    local w,h=out.getSize()
    local color=out.isColor()
    local function line(y,txt,c)
        if y<1 or y>h then return end
        out.setCursorPos(1,y)
        if color then out.setTextColor(c or colors.white) end
        out.write(tostring(txt):sub(1,w))
    end
    local online,seen=0,0
    local blocks,loot,stored,tracked,delivered=0,0,0,0,0
    for _,e in ipairs(fleet) do
        if e.last then
            seen=seen+1; blocks=blocks+e.last.ores; delivered=delivered+(e.last.totalStored or 0)
            if e.last.loot~=nil and e.last.stored~=nil then
                tracked=tracked+1; loot=loot+e.last.loot; stored=stored+e.last.stored
            end
        end
        if live(e) then online=online+1 end
    end
    out.setBackgroundColor(colors.black); out.clear()
    line(1,"TURTLE COMMAND // V0.3.2",colors.lime)
    line(2,("LIVE %d/%d | ORE:%d | LOOT:%s | ALL:%d"):format(online,#fleet,blocks,
        tracked>0 and tostring(loot) or "-",delivered),colors.white)
    line(3,"UP/DOWN select | R recall | G resume | Q quit",colors.lightGray)
    line(4,"A recall all | S resume all | U update | W all",colors.lightGray)
    local tall=h>=19
    local stride=tall and 4 or 3
    local visible=math.max(1,math.floor((h-7)/stride))
    if h>=17 and not tall then visible=3 end
    local first=math.max(1,math.min(selected-visible+1,#fleet-visible+1))
    local y=5
    for n=first,math.min(#fleet,first+visible-1) do
        local e=fleet[n]; local v=e.last
        if y+stride-1>h-3 then break end
        local marker=n==selected and ">" or " "
        local label=("%s #%d / ID %s"):format(marker,n,e.id and tostring(e.id) or "?")
        if not v then
            line(y,label.." | NOT SEEN",colors.orange)
            line(y+1,"  Target Y "..tostring(e.target or "?")..(e.job and " | Update queued" or " | Awaiting first packet"),colors.lightGray)
            line(y+2,"  No confirmed position",colors.gray)
        else
            local a=age(e)
            local isLive=live(e)
            local c=not isLive and colors.orange or (fault(v) or (e.job and e.job.stage=="failed")) and colors.red or colors.lime
            line(y,label.." | "..(isLive and "LIVE" or "STALE").." | "..a.."s"
                ..(v.release and " | v"..v.release or ""),c)
            local j=e.job
            local jobText=j and (j.stage=="installed" and " | UPDATED" or j.stage=="failed" and " | UPDATE FAILED"
                or " | UPD "..j.stage:upper()) or ""
            line(y+1,"  "..v.status..jobText,c)
            local location=("  XYZ %d %d %d | row %d/%d"):format(v.x,v.y,v.z,v.row,v.rows)
            local l=v.loot~=nil and tostring(v.loot) or "-"
            local st=v.stored~=nil and tostring(v.stored) or "-"
            local metrics=("  F:%s H:%d I:%s/15 B:%d L:%s A:%d"):format(tostring(v.fuel),v.homeDistance,
                v.slotsUsed~=nil and tostring(v.slotsUsed) or "-",v.ores,l,v.totalStored or 0)
            if tall then
                line(y+2,location,colors.white); line(y+3,metrics,colors.lightGray)
            else
                line(y+2,("  Y%d F:%s H:%d B:%d L:%s S:%s"):format(v.y,tostring(v.fuel),v.homeDistance,v.ores,l,st),colors.white)
            end
        end
        y=y+stride
    end
    line(h-2,("Modems %d | RX %d | Rejected %d"):format(modemCount,rx,rejected),
        modemCount==0 and colors.red or rejected>0 and colors.orange or colors.lightGray)
    line(h-1,note,colors.yellow)
    line(h,"B=ore blocks L=loot A=all delivered | incl stale",colors.gray)
    if color then out.setTextColor(colors.white) end
end
local function redraw()
    draw(term)
    if monitor then pcall(draw,monitor) end
end
local function send(kind,all)
    local n=0
    for i,e in ipairs(fleet) do
        if (all or i==selected) and e.id then
            local ok,delivered=pcall(rednet.send,e.id,{kind=kind,code=code},protocol)
            if ok and delivered then n=n+1 end
        end
    end
    note=kind.." sent to "..n.." known ID(s); awaiting response"
end
local function dispatch(e)
    local j=e.job
    if not j or j.stage=="installed" or j.stage=="failed" or not e.id or not live(e)
        or not e.last.updateCapable then return end
    if e.last.updateNonce and e.last.updateNonce>j.nonce then
        j.stage="failed"; dirty=true; note="Turtle #"..e.n.." has a newer update; queue again"; return
    end
    local m={kind="update",code=code,controller=os.getComputerID(),target=e.id,
        paste=j.paste,hash=j.hash,length=j.length,nonce=j.nonce,release=j.release}
    m.mac=hmac(updateKey,manifestText(m))
    local ok,sent=pcall(rednet.send,e.id,m,protocol)
    if ok and sent and j.stage=="queued" then j.stage="sent"; dirty=true end
end
local function queueUpdate(all)
    term.clear(); term.setCursorPos(1,1)
    print(all and "QUEUE UPDATE FOR ALL TURTLES" or "QUEUE UPDATE FOR TURTLE #"..selected)
    write("Worker raw GitHub URL or Pastebin ID: "); local id=read()
    if not pasteOK(id) then note="Update cancelled: invalid worker URL / ID"; return end
    local ok,data=pcall(function()
        local raw=downloadPaste(id)
        local release=verifyWorker(raw)
        return {paste=id,release=release,hash=digest(raw),length=#raw}
    end)
    if not ok then note="Update rejected: "..tostring(data); return end
    print("Verified worker version: "..data.release)
    print("Each turtle recalls and updates only at its dock.")
    write("Type UPDATE to confirm: ")
    if read()~="UPDATE" then note="Update cancelled"; return end
    local n=0
    for i,e in ipairs(fleet) do
        if all or i==selected then
            nonceClock=math.max(nonceClock+1,os.epoch("utc"),
                (e.last and e.last.updateNonce or 0)+1)
            e.job={paste=data.paste,hash=data.hash,length=data.length,release=data.release,
                nonce=nonceClock,stage="queued"}
            dirty=true; n=n+1
        end
    end
    saveCache()
    for _,e in ipairs(fleet) do dispatch(e) end
    note="Update "..data.release.." queued for "..n.." turtle(s)"
end
local function accept(id,m)
    rx=rx+1
    if not valid(m) or not integer(id) then
        rejected=rejected+1
        if type(m)=="table" and m.kind=="status" and m.code~=code then
            note="Rejected ID "..tostring(id)..": access code mismatch"
        else
            note="Rejected ID "..tostring(id)..": unexpected packet"
        end
        return
    end
    ensureSlot(m.n)
    local e=fleet[m.n]
    if e.id and e.id~=id and live(e) then
        rejected=rejected+1
        note="Duplicate turtle #"..m.n.." from ID "..id
        return
    end
    -- An ID cannot represent multiple active fleet slots.
    for i,other in ipairs(fleet) do
        if i~=m.n and other.id==id and live(other) then
            rejected=rejected+1
            note="ID "..id.." already reports as #"..i
            return
        end
    end
    m.seen=os.epoch("utc")
    e.id=id; e.last=m; e.liveThisSession=true
    dirty=true
    local j=e.job
    if j and m.updateNonce==j.nonce and j.stage~="installed" and j.stage~="failed" then
        if m.updateResult=="installed" and m.release==j.release then
            j.stage="installed"; note="Turtle #"..m.n.." updated to "..j.release; saveCache()
        elseif m.updateResult=="failed" or (m.updateResult=="installed" and m.release~=j.release) then
            j.stage="failed"; note="Turtle #"..m.n.." update failed; previous worker held"; saveCache()
        elseif m.updateResult=="pending" then
            j.stage="accepted"
        end
    end
    -- Save newly discovered IDs immediately; subsequent packets use timer checkpoints.
    if not e.savedThisSession then saveCache(); e.savedThisSession=true end
    if rx==1 then note="Receiving fleet status" end
end
redraw()
local timer=os.startTimer(2)
local ticks=0
while true do
    local event,a,b,c=os.pullEvent()
    if event=="rednet_message" and c==protocol then
        accept(a,b); redraw()
    elseif event=="timer" and a==timer then
        ticks=ticks+1
        if ticks%3==0 then
            openModems(); findMonitor()
            for _,e in ipairs(fleet) do dispatch(e) end
            saveCache()
        end
        redraw(); timer=os.startTimer(2)
    elseif event=="peripheral" or event=="peripheral_detach" then
        openModems(); findMonitor(); redraw()
    elseif event=="key" then
        if a==keys.up then selected=math.max(1,selected-1)
        elseif a==keys.down then selected=math.min(#fleet,selected+1)
        elseif a==keys.r then send("recall",false)
        elseif a==keys.g then send("resume",false)
        elseif a==keys.a then send("recall",true)
        elseif a==keys.s then send("resume",true)
        elseif a==keys.u then queueUpdate(false)
        elseif a==keys.w then queueUpdate(true)
        elseif a==keys.q then break end
        redraw()
    end
end
saveCache()
term.clear(); term.setCursorPos(1,1)
print("Command stopped. Turtles remain autonomous.")
]====]
    local path="/.fleet_controller.lua"
    local config="/.fleet_controller_code"
    local code
    if installArgs[1]=="setup" then
        code=installArgs[2]
        if not code or #code==0 then print("Usage: fleet setup CODE"); return end
        local h=assert(fs.open(config,"w")); h.write(code); h.close()
        local p=assert(fs.open(path,"w")); p.write(CONTROLLER); p.close()
        ensureAutostart()
    else
        if not fs.exists(config) or not fs.exists(path) then
            print("First run: fleet setup CODE"); return
        end
        local h=assert(fs.open(config,"r")); code=h.readAll(); h.close()
    end
    shell.run(path,code)
    return
end
-- Turtle Fleet V0.3.2 stable launcher / installer
-- One manual install: pastebin get ID fleet ; fleet setup
-- Future signed updates replace only the managed worker, never this launcher.
local args={...}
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
local STATE=".fleet02."
local MAX_PROFILES=12
local DEFAULT_TARGETS={ [1]=-54,[2]=-16,[3]=16 }
local function int(v,lo,hi)
    v=tonumber(v)
    if v and v==math.floor(v) and v>=lo and v<=hi then return v end
end
local function homeOK(h)
    return type(h)=="table" and type(h.x)=="number" and type(h.y)=="number"
        and type(h.z)=="number" and type(h.target)=="number"
        and int(h.x,-30000000,30000000)~=nil and int(h.y,-30000000,30000000)~=nil
        and int(h.z,-30000000,30000000)~=nil and int(h.target,-30000000,30000000)~=nil
        and h.y>h.target and h.y-h.target<=512
end
local INITIAL_WORKER=[====[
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
]====]
local function navFile(path)
    local s=readTable(path)
    if s and s.version=="0.2" and type(s.seq)=="number" and type(s.route)=="table" then return s end
end
local function loadNav()
    local a,b=navFile(STATE.."0"),navFile(STATE.."1")
    if b and (not a or b.seq>a.seq) then return b end
    return a
end
local function saveNav(s)
    s.seq=s.seq+1
    writeTable(STATE..(s.seq%2),s)
end
local function safeDock(s)
    local h=s and s.home
    return homeOK(h) and #s.route==0 and s.x==h.x and s.y==h.y and s.z==h.z
        and s.dir==2 and not s.pending and not s.calibrating
end
local function ensureWorker()
    if fs.exists(ACTIVE_PATH) then return end
    if fs.exists(BACKUP_PATH) then
        local backup=assert(readFile(BACKUP_PATH)); verifyWorker(backup); writeFile(ACTIVE_PATH,backup)
        print("Recovered managed worker from local backup.")
    else
        verifyWorker(INITIAL_WORKER)
        writeFile(ACTIVE_PATH,INITIAL_WORKER)
        print("Installed managed miner V0.3.2.")
    end
end
local function sendProgress(s,status)
    local key=readFile(KEY_PATH)
    local raw=readFile(ACTIVE_PATH)
    local release="0.3.2"
    if raw then local ok,v=pcall(verifyWorker,raw); if ok then release=v end end
    for _,side in ipairs({"left","right"}) do
        if peripheral.getType(side)=="modem" then pcall(rednet.open,side) end
    end
    local used=0
    for i=2,16 do if turtle.getItemCount(i)>0 then used=used+1 end end
    pcall(rednet.send,s.controller,{
        kind="status",code=s.code,n=s.n,version="0.2",release=release,
        x=s.x,y=s.y,z=s.z,dir=s.dir,fuel=turtle.getFuelLevel(),limit=turtle.getFuelLimit(),
        homeDistance=#s.route,row=math.min(s.row+1,s.rows),rows=s.rows,side=s.side,next=s.next,
        status=status,ores=s.ores or 0,steps=s.steps or 0,loot=s.loot or 0,stored=s.stored or 0,
        totalStored=s.totalStored or 0,slotsUsed=used,trips=s.trips or 0,
        updateCapable=keyOK(key,s.code),updateNonce=s.updateNonce,updateResult=s.updateResult,updateError=s.updateError
    },"will.fleet.02")
end
local function clearJob()
    if fs.exists(READY_PATH) then fs.delete(READY_PATH) end
    if fs.exists(JOB_PATH) then fs.delete(JOB_PATH) end
    if fs.exists(STAGE_PATH) then fs.delete(STAGE_PATH) end
end
local function installReady()
    local ready=readTable(READY_PATH)
    local job=readTable(JOB_PATH)
    local s=loadNav()
    local key=readFile(KEY_PATH)
    if not s or not safeDock(s) or not ready or not job or ready.nonce~=job.nonce
        or s.updateNonce~=job.nonce
        or not manifestOK(job,key,os.getComputerID(),s.controller) then
        print("UPDATE REFUSED: no verified, signed dock-ready job. No movement.")
        return nil
    end
    local old=assert(readFile(ACTIVE_PATH))
    local oldHash=digest(old)
    if s.updateResult=="installed" and oldHash==job.hash then
        clearJob(); return true
    elseif s.updateResult=="failed" then
        clearJob(); return false
    elseif s.updateResult~="pending" then
        print("UPDATE REFUSED: update journal out of sync; no movement.")
        return nil
    end
    sendProgress(s,"UPDATE DOWNLOADING "..job.release)
    local ok,err=pcall(function()
        if oldHash==job.hash then
            verifyWorker(old,job.release)
            return -- previous install may have completed before an interrupted state save
        end
        local raw=downloadPaste(job.paste)
        assert(#raw==job.length and constantEqual(digest(raw),job.hash),"Worker content failed SHA-256 verification")
        verifyWorker(raw,job.release)
        writeFile(STAGE_PATH,raw)
        assert(digest(assert(readFile(STAGE_PATH)))==job.hash,"Staged file verification failed")
        -- Keep a known good copy before switching files; startup can restore if interrupted.
        writeFile(BACKUP_PATH,old)
        assert(digest(assert(readFile(BACKUP_PATH)))==oldHash,"Backup verification failed")
        fs.delete(ACTIVE_PATH); fs.move(STAGE_PATH,ACTIVE_PATH)
        assert(digest(assert(readFile(ACTIVE_PATH)))==job.hash,"Installed worker verification failed")
    end)
    if ok then
        s.updateResult="installed"; s.updateError=nil; saveNav(s)
        clearJob(); sendProgress(s,"UPDATE INSTALLED "..job.release)
        print("Installed verified worker "..job.release)
        return true
    end
    -- Restore the original bytes if the attempt changed the managed worker.
    local current=readFile(ACTIVE_PATH)
    if not current or digest(current)~=oldHash then
        local restored,restoreErr=pcall(writeFile,ACTIVE_PATH,old)
        if not restored then
            print("UPDATE RESTORE FAILED: "..tostring(restoreErr))
            return nil
        end
    end
    s.updateResult="failed"; s.updateError=tostring(err):sub(1,180); s.paused=true; saveNav(s)
    clearJob(); sendProgress(s,"STOP: UPDATE FAILED")
    print("Update failed; previous worker retained: "..s.updateError)
    return false
end
-- Stable launcher commands. Status/loot/reset remain available while stopped.
if args[1]=="enroll" then
    if fs.exists(STATE.."0") or fs.exists(STATE.."1") then
        print("Existing navigation state found. Use fleet setup or status; will not overwrite."); return
    end
    local n=int(args[2],1,MAX_PROFILES)
    local controller=int(args[3],1,2147483647)
    local h={x=int(args[5],-30000000,30000000),y=int(args[6],-30000000,30000000),
        z=int(args[7],-30000000,30000000),target=int(args[8],-30000000,30000000)}
    local rows=int(args[9] or "16",1,64)
    if not n or not controller or not args[4] or #args[4]==0 or not homeOK(h) or not rows then
        print("Usage: fleet enroll PROFILE CONTROLLER CODE X Y Z TARGET_Y [ROWS]"); return
    end
    print(("New turtle #%d dock %d %d %d, Y target %d"):format(n,h.x,h.y,h.z,h.target))
    print("Confirm correct coordinates, distinct mining zone, storage north, turtle facing south.")
    write("Type DOCKED: "); if read()~="DOCKED" then return end
    provisionKey(args[4])
    local s={version="0.2",seq=0,n=n,controller=controller,code=args[4],home=h,
        x=h.x,y=h.y,z=h.z,dir=2,route={},row=0,side=1,next=0,rows=rows,paused=true,ores=0,steps=0}
    saveNav(s); saveNav(s)
    args={"setup"}
end
if args[1]=="setup" then
    local s=loadNav()
    if not s or not int(s.n,1,MAX_PROFILES) or #s.route~=0
        or (s.pending and s.pending.kind~="turn") then
        print("SETUP REFUSED: return to the verified dock first."); return
    end
    if not s.home then
        local h={x=s.x,y=s.y,z=s.z,target=int(args[2],-30000000,30000000) or DEFAULT_TARGETS[s.n]}
        if not homeOK(h) then print("Missing target Y: fleet setup TARGET_Y"); return end
        print(("Migration: dock %d %d %d, mining Y %d"):format(h.x,h.y,h.z,h.target))
        print("Check actual dock coordinates and storage directly north.")
        write("Type DOCKED: "); if read()~="DOCKED" then return end
        s.home=h; saveNav(s); saveNav(s)
    end
    local h=s.home
    if not homeOK(h) or s.x~=h.x or s.y~=h.y or s.z~=h.z then
        print("SETUP REFUSED: saved dock coordinates do not agree."); return
    end
    provisionKey(s.code)
    ensureWorker()
    local previous=assert(readFile(ACTIVE_PATH))
    local version=verifyWorker(previous)
    if version=="0.3.0" or version=="0.3.1" then
        assert(not fs.exists(READY_PATH) and not fs.exists(JOB_PATH),"Resolve earlier update first")
        verifyWorker(INITIAL_WORKER,"0.3.2")
        writeFile(BACKUP_PATH,previous)
        writeFile(ACTIVE_PATH,INITIAL_WORKER)
        print("Upgraded managed worker to V0.3.2.")
    elseif version~="0.3.2" then
        print("Existing worker "..version.." retained.")
    end
    ensureAutostart()
    args={"resume"}
elseif args[1]=="rollback" then
    local s=loadNav()
    if args[2]~="DOCKED" or not safeDock(s) then
        print("Rollback only at confirmed dock facing South: fleet rollback DOCKED")
        return
    end
    local backup=readFile(BACKUP_PATH)
    if not backup then print("No local worker backup."); return end
    local version=verifyWorker(backup)
    writeFile(ACTIVE_PATH,backup)
    s.paused=true; s.updateResult="rolled_back"; saveNav(s)
    clearJob()
    print("Restored "..version..". No movement. Use fleet resume when ready.")
    return
end
ensureWorker()
local operational=(args[1]==nil or args[1]=="resume" or args[1]=="extend" or tonumber(args[1])~=nil)
if not operational then shell.run(ACTIVE_PATH,table.unpack(args)); return end
while true do
    if fs.exists(READY_PATH) then
        local installed=installReady()
        if installed==nil then return end
        if installed then args={"resume"} else args={} end
    end
    local ran=shell.run(ACTIVE_PATH,table.unpack(args))
    if not ran then
        print("Worker ended or was terminated. No automatic movement.")
        return
    end
    if not fs.exists(READY_PATH) then return end
end

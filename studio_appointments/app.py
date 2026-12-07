"""Local-only Rudradhan studio booking prototype. Python 3.9+, standard library."""
import sqlite3, os, re, json, secrets
from datetime import date, timedelta, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from html import escape

DB = Path(os.environ.get("STUDIO_DB", str(Path(__file__).with_name("studio-local.sqlite3"))))
DAYS = [(date(2027,1,7)+timedelta(days=i)).isoformat() for i in range(4)]
TIMES = [f"{(600+45*i)//60:02d}:{(600+45*i)%60:02d}" for i in range(14)]
TOKEN = secrets.token_urlsafe(32)
def connect():
    c=sqlite3.connect(DB, timeout=15, isolation_level=None)
    c.row_factory=sqlite3.Row
    return c
def init():
    with connect() as c:
        c.executescript("""CREATE TABLE IF NOT EXISTS slots(day TEXT, time TEXT, capacity INTEGER NOT NULL DEFAULT 2 CHECK(capacity BETWEEN 0 AND 2), PRIMARY KEY(day,time));
        CREATE TABLE IF NOT EXISTS bookings(id TEXT PRIMARY KEY, day TEXT NOT NULL, time TEXT NOT NULL, name TEXT NOT NULL, phone TEXT NOT NULL, source TEXT NOT NULL, notes TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'confirmed', created TEXT NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS unique_active_phone ON bookings(day,time,phone) WHERE status='confirmed';
        CREATE TABLE IF NOT EXISTS interest(id TEXT PRIMARY KEY,name TEXT NOT NULL,phone TEXT NOT NULL,notes TEXT NOT NULL,created TEXT NOT NULL);""")
        c.executemany("INSERT OR IGNORE INTO slots(day,time) VALUES(?,?)",[(d,t) for d in DAYS for t in TIMES])
def contact(data):
    name=str(data.get("name","")).strip()
    phone=re.sub(r"[\s()-]","",str(data.get("phone","")))
    if re.fullmatch(r"[6-9]\d{9}",phone): phone="+91"+phone
    if not name or len(name)>120 or not re.fullmatch(r"\+[1-9]\d{7,14}",phone): raise ValueError("Enter a name and valid international phone number.")
    return name,phone,str(data.get("notes","")).strip()[:1000]
def book(data,source):
    name,phone,notes=contact(data)
    day,time=data.get("day"),data.get("time")
    c=connect()
    try:
        c.execute("BEGIN IMMEDIATE")
        slot=c.execute("SELECT capacity FROM slots WHERE day=? AND time=?",(day,time)).fetchone()
        count=c.execute("SELECT count(*) FROM bookings WHERE day=? AND time=? AND status='confirmed'",(day,time)).fetchone()[0]
        if not slot or count>=slot[0]: raise ValueError("Slot unavailable. Please choose another.")
        ident=secrets.token_hex(8)
        c.execute("INSERT INTO bookings VALUES(?,?,?,?,?,?,?,'confirmed',?)",(ident,day,time,name,phone,source,notes,datetime.now().isoformat()))
        c.commit()
        return ident
    except sqlite3.IntegrityError:
        c.rollback(); raise ValueError("This phone number already has this slot.")
    finally: c.close()
def schedule(admin=False):
    with connect() as c:
        rows=[dict(r) for r in c.execute("""SELECT s.*,s.capacity-(SELECT count(*) FROM bookings b WHERE b.day=s.day AND b.time=s.time AND b.status='confirmed') AS available FROM slots s ORDER BY day,time""")]
        return {"slots":rows, "bookings":[dict(r) for r in c.execute("SELECT * FROM bookings ORDER BY day,time")] if admin else [],"interest":[dict(r) for r in c.execute("SELECT * FROM interest ORDER BY created DESC")] if admin else []}
PAGE = """<!doctype html><html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Rudradhan Studio</title><style>
*{box-sizing:border-box}body{font:16px system-ui;margin:0;background:#f8f3eb;color:#39151f}header{background:#39151f;color:#f6e4bd;padding:28px;text-align:center}h1{font-family:Georgia;margin:0 0 10px}main{max-width:1000px;margin:auto;padding:20px}section{background:white;border:1px solid #e4d8c5;border-radius:12px;padding:18px;margin:12px 0}button,input,select,textarea{font:inherit;padding:10px;border:1px solid #cdbb9e;border-radius:7px}button{background:#39151f;color:white;cursor:pointer}button:disabled{opacity:.45}label{display:block;margin:10px 0}input,textarea{width:100%}.slot{display:flex;align-items:center;gap:10px;flex-wrap:wrap;border-bottom:1px solid #eee;padding:10px 0}.slot strong{min-width:110px}.slot span{flex:1}nav a{color:#39151f;margin-right:20px}small{color:#766}#msg{white-space:pre-wrap} .selected{outline:3px solid #bd9852} </style>
<header><h1>Rudradhan</h1>Private jewellery studio · Chandigarh &amp; Mohali<br>7–10 January 2027 · Venue to be announced</header>
<main><nav><a href="/">Customer preview</a><a href="/admin">Staff manager</a></nav><p id=mode></p><section><label>Appointment date <select id=day></select></label><div id=slots></div></section><section><h2 id=formtitle>Book an appointment</h2><form id=booking><label>Name<input name=name required maxlength=120></label><label>WhatsApp number<input name=phone required placeholder="+91"></label><label>Jewellery preferences / notes<textarea name=notes maxlength=1000></textarea></label><p id=choice>No slot selected</p><button id=submit disabled>Confirm appointment</button> <button type=button id=interest>Register interest instead</button></form><p id=msg role=status></p></section><section id=records hidden><h2>Bookings</h2><div id=list></div><h2>Interest list</h2><div id=leads></div></section></main>
<script>
const admin=location.pathname==='/admin', token='__TOKEN__', $=id=>document.getElementById(id);let selected=null, data;
const headers={'Content-Type':'application/json','X-Studio-Token':token};
function node(tag,txt){let n=document.createElement(tag);n.textContent=txt;return n}
function btn(txt,fn){let b=node('button',txt);b.type='button';b.onclick=fn;return b}
async function post(path,body){let r=await fetch(path,{method:'POST',headers,body:JSON.stringify(body)});let j=await r.json();if(!r.ok)throw Error(j.error);return j}
async function load(){let r=await fetch('/api/schedule'+(admin?'?admin=1':''),{headers});data=await r.json();if(!$('day').options.length){for(let d of [...new Set(data.slots.map(s=>s.day))])$('day').add(new Option(d,d))} render()}
function render(){let day=$('day').value;$('slots').replaceChildren();for(let s of data.slots.filter(s=>s.day===day)){let row=node('div','');row.className='slot';row.append(node('strong',s.time),node('span',s.available>0?s.available+' of '+s.capacity+' available':s.capacity?'Fully booked':'Blocked'));let b=btn('Select',()=>{selected=s;$('choice').textContent=s.day+' at '+s.time;$('submit').disabled=false});b.disabled=s.available<=0;row.append(b);if(admin){let cap=btn(s.capacity?'Block':'Open',async()=>{try{await post('/api/capacity',{day:s.day,time:s.time,capacity:s.capacity?0:2});await load()}catch(e){$('msg').textContent=e.message}});row.append(cap)}$('slots').append(row)}
if(admin){$('records').hidden=false;$('list').replaceChildren();for(let b of data.bookings.filter(b=>b.day===day)){let row=node('div','');row.className='slot';row.append(node('span',b.time+' · '+b.name+' · '+b.phone+' · '+b.source+' · '+b.status+' · '+b.notes));if(b.status==='confirmed')row.append(btn('Cancel',async()=>{if(confirm('Cancel this booking?')){await post('/api/cancel',{id:b.id});await load()}}));$('list').append(row)}$('leads').replaceChildren(...data.interest.map(b=>node('p',b.name+' · '+b.phone+' · '+b.notes)))}}
$('mode').textContent=admin?'Staff manager · manual WhatsApp bookings':'Local customer preview · explore, try on and discuss our gold-plated silver jewellery.';
$('day').onchange=()=>{selected=null;$('submit').disabled=true;$('choice').textContent='No slot selected';render()};
$('booking').onsubmit=async e=>{e.preventDefault();try{let f=Object.fromEntries(new FormData(e.target));let j=await post('/api/book',{...f,day:selected.day,time:selected.time,manual:admin});$('msg').textContent='Confirmed · reference '+j.id;e.target.reset();selected=null;$('submit').disabled=true;$('choice').textContent='No slot selected';await load()}catch(e){$('msg').textContent=e.message;await load()}};
$('interest').onclick=async()=>{if(!$('booking').reportValidity())return;try{await post('/api/interest',Object.fromEntries(new FormData($('booking'))));$('msg').textContent='Interest registered.';$('booking').reset();await load()}catch(e){$('msg').textContent=e.message}};
load().catch(e=>$('msg').textContent=e.message);
</script></html>"""
class Handler(BaseHTTPRequestHandler):
    def send(self,status,body,mime="application/json"):
        self.send_response(status);self.send_header("Content-Type",mime+"; charset=utf-8");self.send_header("Cache-Control","no-store");self.end_headers();self.wfile.write(body.encode())
    def reply(self,status,obj): self.send(status,json.dumps(obj))
    def auth(self): return self.headers.get("X-Studio-Token")==TOKEN
    def do_GET(self):
        p=urlparse(self.path)
        if p.path in ("/","/admin"): self.send(200,PAGE.replace("__TOKEN__",TOKEN),"text/html")
        elif p.path=="/api/schedule":
            admin=parse_qs(p.query).get("admin")==["1"]
            if admin and not self.auth(): return self.reply(403,{"error":"Forbidden"})
            self.reply(200,schedule(admin))
        else: self.reply(404,{"error":"Not found"})
    def do_POST(self):
        if not self.auth(): return self.reply(403,{"error":"Forbidden"})
        try:
            size=int(self.headers.get("Content-Length","0"))
            if not 0<size<=10000: raise ValueError("Invalid request")
            data=json.loads(self.rfile.read(size))
            if self.path=="/api/book": self.reply(201,{"id":book(data,"WhatsApp" if data.get("manual") else "Website")})
            elif self.path=="/api/interest":
                n,p,x=contact(data)
                with connect() as c: c.execute("INSERT INTO interest VALUES(?,?,?,?,?)",(secrets.token_hex(8),n,p,x,datetime.now().isoformat()))
                self.reply(201,{"ok":True})
            elif self.path=="/api/cancel":
                with connect() as c: c.execute("UPDATE bookings SET status='cancelled' WHERE id=? AND status='confirmed'",(data.get("id"),))
                self.reply(200,{"ok":True})
            elif self.path=="/api/capacity":
                cap=data.get("capacity")
                if cap not in (0,1,2): raise ValueError("Invalid capacity")
                c=connect()
                try:
                    c.execute("BEGIN IMMEDIATE")
                    count=c.execute("SELECT count(*) FROM bookings WHERE day=? AND time=? AND status='confirmed'",(data.get("day"),data.get("time"))).fetchone()[0]
                    if count>cap: raise ValueError("Cancel or move existing bookings first.")
                    c.execute("UPDATE slots SET capacity=? WHERE day=? AND time=?",(cap,data.get("day"),data.get("time")))
                    c.commit()
                finally:c.close()
                self.reply(200,{"ok":True})
            else:self.reply(404,{"error":"Not found"})
        except (ValueError,TypeError,KeyError) as e:self.reply(400,{"error":str(e)})
if __name__=="__main__":
    init()
    port=int(os.environ.get("STUDIO_PORT","8765"))
    print(f"Local preview: http://127.0.0.1:{port}/admin",flush=True)
    ThreadingHTTPServer(("127.0.0.1",port),Handler).serve_forever()

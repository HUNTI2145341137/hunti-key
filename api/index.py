
import os,json,time,hmac,hashlib,base64,secrets,string
from functools import lru_cache
from fastapi import FastAPI,Request
from fastapi.responses import JSONResponse
from firebase_admin import credentials,initialize_app,db,get_app
app=FastAPI()
def out(d,s=200): return JSONResponse(d,status_code=s,headers={"Cache-Control":"no-store"})
@lru_cache(maxsize=1)
def ref():
 raw=os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON",""); url=os.environ.get("FIREBASE_DATABASE_URL","")
 if not raw or not url: raise RuntimeError("Firebase server credentials not configured")
 try: a=get_app()
 except ValueError: a=initialize_app(credentials.Certificate(json.loads(raw)),{"databaseURL":url})
 return db.reference("licenses",app=a)
def b64(x): return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def token(u):
 sec=os.environ.get("AUTH_SECRET","")
 if len(sec)<32: raise RuntimeError("AUTH_SECRET must be at least 32 characters")
 p=b64(json.dumps({"u":u,"exp":int(time.time())+28800}).encode())
 return p+"."+b64(hmac.new(sec.encode(),p.encode(),hashlib.sha256).digest())
def auth(r):
 try:
  p,s=r.headers.get("authorization","").removeprefix("Bearer ").split(".",1)
  e=b64(hmac.new(os.environ["AUTH_SECRET"].encode(),p.encode(),hashlib.sha256).digest())
  d=json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))
  return hmac.compare_digest(s,e) and d["u"]==os.environ["ADMIN_USERNAME"] and d["exp"]>time.time()
 except: return False
def stamp(): return int(time.time()*1000)
def gen():
 a=string.ascii_uppercase+string.digits
 x="".join(secrets.choice(a) for _ in range(20))
 return "-".join(x[i:i+5] for i in range(0,20,5))
@app.get("/api/client/auth")
@app.get("/api/client/auth/")
async def verify(r:Request):
 try:
  k=(r.query_params.get("key") or "").strip()
  if not k:return out({"success":False,"killed":False,"banned":False,"message":"License key required","expires":0},400)
  x=ref().child(k).get()
  if not isinstance(x,dict):return out({"success":False,"killed":False,"banned":False,"message":"Invalid license key","expires":0})
  e=int(x.get("expires",0) or 0)
  if x.get("banned"):return out({"success":False,"killed":False,"banned":True,"message":"License banned","expires":e})
  if not x.get("active",True):return out({"success":False,"killed":True,"banned":False,"message":"License deactivated","expires":e})
  if e and e<=stamp():return out({"success":False,"killed":False,"banned":False,"message":"License expired","expires":e})
  return out({"success":True,"killed":False,"banned":False,"message":"License Verified","expires":e})
 except:return out({"success":False,"killed":False,"banned":False,"message":"Server configuration error","expires":0},500)
@app.post("/api/admin/login")
async def login(r:Request):
 try:d=await r.json()
 except:d={}
 u=str(d.get("username",""));p=str(d.get("password",""))
 if not(hmac.compare_digest(u,os.environ.get("ADMIN_USERNAME","x")) and hmac.compare_digest(p,os.environ.get("ADMIN_PASSWORD","x"))):return out({"error":"Invalid username or password"},401)
 try:return out({"token":token(u),"expiresIn":28800})
 except Exception as e:return out({"error":str(e)},500)
@app.get("/api/admin/stats")
async def stats(r:Request):
 if not auth(r):return out({"error":"Unauthorized"},401)
 try:
  v=list((ref().get() or {}).values())
  return out({"total":len(v),"active":sum(1 for x in v if isinstance(x,dict) and x.get("active",True) and not x.get("banned")),"banned":sum(1 for x in v if isinstance(x,dict) and x.get("banned")),"expired":sum(1 for x in v if isinstance(x,dict) and x.get("expires",0) and int(x["expires"])<=stamp())})
 except:return out({"error":"Database unavailable"},500)
@app.get("/api/admin/keys")
async def keys(r:Request):
 if not auth(r):return out({"error":"Unauthorized"},401)
 try:
  d=ref().get() or {}; a=[{"key":k,**v} for k,v in d.items() if isinstance(v,dict)]
  a.sort(key=lambda x:x.get("createdAt",0),reverse=True);return out({"keys":a})
 except:return out({"error":"Database unavailable"},500)
@app.post("/api/admin/keys")
async def create(r:Request):
 if not auth(r):return out({"error":"Unauthorized"},401)
 try:d=await r.json(); n=max(1,min(100,int(d.get("count",1)))); e=int(d.get("expires",0) or 0)
 except:return out({"error":"Invalid request"},400)
 if e<0:return out({"error":"Invalid expiry"},400)
 try:
  root=ref();made=[]
  for _ in range(n):
   for i in range(20):
    k=gen()
    if root.child(k).get() is None:break
   root.child(k).set({"active":True,"banned":False,"expires":e,"createdAt":stamp(),"updatedAt":stamp()});made.append(k)
  return out({"created":made})
 except:return out({"error":"Could not create keys"},500)
@app.patch("/api/admin/key")
async def update(r:Request):
 if not auth(r):return out({"error":"Unauthorized"},401)
 k=(r.query_params.get("key") or "").strip()
 try:d=await r.json();p={a:d[a] for a in ("active","banned","expires") if a in d}
 except:p={}
 if not k or not p:return out({"error":"Key or fields missing"},400)
 try:
  if "expires" in p and int(p["expires"])<0:return out({"error":"Invalid expiry"},400)
  p["updatedAt"]=stamp();ref().child(k).update(p);return out({"success":True})
 except:return out({"error":"Update failed"},500)
@app.delete("/api/admin/key")
async def delete(r:Request):
 if not auth(r):return out({"error":"Unauthorized"},401)
 k=(r.query_params.get("key") or "").strip()
 if not k:return out({"error":"Key required"},400)
 try:ref().child(k).delete();return out({"success":True})
 except:return out({"error":"Delete failed"},500)

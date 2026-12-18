/** BOUTIQUE AHLEM - ADMIN + STORE API
 * Cloudflare Pages Function: /api
 * Bindings: ADMIN_KV, secret ADMIN_SETUP_KEY, secret SESSION_SECRET
 */
const ITERATIONS=100000, COOKIE="ba_session", SHORT_SESSION_MS=12*60*60*1000, LONG_SESSION_MS=30*24*60*60*1000, MAX_FAILS=10, FAIL_WINDOW_S=900;
const enc=new TextEncoder(), dec=new TextDecoder();

function b64(b){let s="";for(const x of new Uint8Array(b))s+=String.fromCharCode(x);return btoa(s)}
function unb64(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0))}
function b64u(b){return b64(b).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")}
function unb64u(s){return unb64(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4))}
function randomB64(n){return b64(crypto.getRandomValues(new Uint8Array(n)))}
function normId(s){return String(s||"").trim().toLowerCase().replace(/[\s-]/g,"")}
function same(a,b){a=String(a);b=String(b);if(a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
function json(data,status=200,headers=[]){const h=new Headers({"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"});for(const [k,v] of headers)h.append(k,v);return new Response(JSON.stringify(data),{status,headers:h})}
function fail(message,status=400,field){return json({error:message,field},status)}
async function pbkdf2(password,salt,iterations){const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:unb64(salt),iterations},key,256);return b64(bits)}
async function makeCred(login,password){const salt=randomB64(16);return{login,salt,iter:ITERATIONS,hash:await pbkdf2(password,salt,ITERATIONS),v:randomB64(9)}}
function passwordProblem(p,l){if(typeof p!=="string"||p.length<8)return"Use at least 8 characters.";if(p.length>200)return"Password is too long.";if(!/[A-Za-z]/.test(p)||!/[0-9]/.test(p))return"Include at least one letter and one number.";if(l&&normId(p)===normId(l))return"Password must differ from your email or phone.";return null}
function loginProblem(l){const n=normId(l);return (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(n)&&n.length<=120)||/^\+?\d{8,15}$/.test(n)?null:"Enter a valid email or phone number."}
async function hmacKey(s){return crypto.subtle.importKey("raw",enc.encode(s),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"])}
async function signToken(secret,p){const body=b64u(enc.encode(JSON.stringify(p)));const sig=b64u(await crypto.subtle.sign("HMAC",await hmacKey(secret),enc.encode(body)));return body+"."+sig}
async function readToken(secret,t){const [body,sig]=String(t||"").split(".");if(!body||!sig)return null;try{const ok=await crypto.subtle.verify("HMAC",await hmacKey(secret),unb64u(sig),enc.encode(body));if(!ok)return null;const p=JSON.parse(dec.decode(unb64u(body)));return p&&p.exp>Date.now()?p:null}catch{return null}}
function cookieValue(r){const m=/(?:^|;\s*)ba_session=([^;]+)/.exec(r.headers.get("Cookie")||"");return m?m[1]:""}
async function sessionCookie(env,cred,remember){const duration=remember?LONG_SESSION_MS:SHORT_SESSION_MS;const token=await signToken(env.SESSION_SECRET,{v:cred.v,exp:Date.now()+duration});let v=`${COOKIE}=${token}; Path=/api; HttpOnly; Secure; SameSite=Strict`;if(remember)v+=`; Max-Age=${Math.floor(duration/1000)}`;return["Set-Cookie",v]}
const clearCookie=["Set-Cookie",`${COOKIE}=; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=0`];
async function currentSession(req,env,cred){if(!cred)return null;const p=await readToken(env.SESSION_SECRET,cookieValue(req));return p&&p.v===cred.v?p:null}
async function tooMany(env,ip,b){return Number((await env.ADMIN_KV.get(`rl:${b}:${ip}`))||0)>=MAX_FAILS}
async function addFail(env,ip,b){const k=`rl:${b}:${ip}`,n=Number((await env.ADMIN_KV.get(k))||0)+1;await env.ADMIN_KV.put(k,String(n),{expirationTtl:FAIL_WINDOW_S})}
async function clearFails(env,ip,b){await env.ADMIN_KV.delete(`rl:${b}:${ip}`)}
async function getJSON(kv,key,fallback){try{return await kv.get(key,{type:"json"})??fallback}catch{return fallback}}
function validProductList(p){return Array.isArray(p)&&p.length<=300&&p.every(x=>x&&typeof x.id==="string"&&typeof x.name==="string"&&Number.isFinite(Number(x.price))&&Array.isArray(x.colors))}

export async function onRequest({request,env}){
 if(request.method!=="POST")return fail("Use POST.",405);
 const origin=request.headers.get("Origin");if(origin&&origin!==new URL(request.url).origin)return fail("Forbidden.",403);
 if(!(request.headers.get("Content-Type")||"").toLowerCase().includes("application/json"))return fail("Unsupported request.",415);

 const missing=[];if(!env.ADMIN_KV)missing.push("ADMIN_KV");if(!env.ADMIN_SETUP_KEY)missing.push("ADMIN_SETUP_KEY");if(!env.SESSION_SECRET)missing.push("SESSION_SECRET");if(missing.length)return fail("Missing configuration: "+missing.join(", "),500);

 let body;try{const raw=await request.text();if(raw.length>5_500_000)return fail("Request too large. Please use smaller images.",413);body=JSON.parse(raw)}catch{return fail("Invalid request.",400)}

 const action=body&&body.action,ip=request.headers.get("CF-Connecting-IP")||"unknown";
 let cred;try{cred=await env.ADMIN_KV.get("admin",{type:"json"})}catch{return fail("ADMIN_KV is connected but cannot be read.",500)}
 let session;try{session=await currentSession(request,env,cred)}catch{return fail("Session configuration error.",500)}

 // Public storefront data
 if(action==="catalog")return json({products:await getJSON(env.ADMIN_KV,"store:products",null),settings:await getJSON(env.ADMIN_KV,"store:settings",null)});

 if(action==="create_order"){
   const o=body.order;if(!o||typeof o!=="object"||!o.ref||!o.customer||!Array.isArray(o.items)||!o.items.length)return fail("Invalid order.");
   const orders=await getJSON(env.ADMIN_KV,"store:orders",[]);if(!Array.isArray(orders))return fail("Order storage error.",500);
   if(orders.some(x=>x.ref===o.ref))return json({ok:true,duplicate:true});
   const safe={ref:String(o.ref).slice(0,40),createdAt:new Date().toISOString(),status:"New",customer:o.customer,items:o.items,total:Number(o.total)||0,delivery:String(o.delivery||""),notes:String(o.notes||"").slice(0,1000)};
   orders.unshift(safe);await env.ADMIN_KV.put("store:orders",JSON.stringify(orders.slice(0,500)));return json({ok:true});
 }

 if(action==="status")return json({configured:!!cred,authenticated:!!session,login:session?cred.login:undefined});

 if(action==="setup"){
  if(cred)return fail("An admin account already exists.",409);
  if(await tooMany(env,ip,"key"))return fail("Too many attempts. Try again in 15 minutes.",429,"setupKey");
  if(!same(String(body.setupKey||""),env.ADMIN_SETUP_KEY)){await addFail(env,ip,"key");return fail("The setup key is not correct.",401,"setupKey")}
  const lp=loginProblem(body.login);if(lp)return fail(lp,400,"login");
  const pp=passwordProblem(body.password,body.login);if(pp)return fail(pp,400,"password");
  const created=await makeCred(String(body.login).trim(),body.password);await env.ADMIN_KV.put("admin",JSON.stringify(created));await clearFails(env,ip,"key");
  return json({ok:true,login:created.login},200,[await sessionCookie(env,created,false)]);
 }

 if(action==="login"){
  if(!cred)return fail("No admin account yet.",409);
  if(await tooMany(env,ip,"login"))return fail("Too many attempts. Try again in 15 minutes.",429,"password");
  let valid=false;
  try{const hash=await pbkdf2(String(body.password||""),cred.salt,cred.iter);valid=same(hash,cred.hash)&&normId(body.login)===normId(cred.login)}catch{}
  if(!valid){await addFail(env,ip,"login");return fail("Incorrect email, phone or password.",401,"password")}
  await clearFails(env,ip,"login");
  return json({ok:true,login:cred.login},200,[await sessionCookie(env,cred,!!body.remember)]);
 }

 if(action==="logout")return json({ok:true},200,[clearCookie]);

 if(action==="reset"){
  if(!cred)return fail("No admin account yet.",409);
  if(await tooMany(env,ip,"key"))return fail("Too many attempts. Try again in 15 minutes.",429,"setupKey");
  if(!same(String(body.setupKey||""),env.ADMIN_SETUP_KEY)){await addFail(env,ip,"key");return fail("The setup key is not correct.",401,"setupKey")}
  const pp=passwordProblem(body.password,cred.login);if(pp)return fail(pp,400,"password");
  const updated=await makeCred(cred.login,body.password);await env.ADMIN_KV.put("admin",JSON.stringify(updated));await clearFails(env,ip,"key");await clearFails(env,ip,"login");
  return json({ok:true,login:updated.login},200,[await sessionCookie(env,updated,false)]);
 }

 if(action==="change"){
  if(!session)return fail("Please sign in again.",401);
  if(await tooMany(env,ip,"login"))return fail("Too many attempts. Try again in 15 minutes.",429,"current");
  let valid=false;
  try{valid=same(await pbkdf2(String(body.current||""),cred.salt,cred.iter),cred.hash)}catch{}
  if(!valid){await addFail(env,ip,"login");return fail("Your current password is not correct.",401,"current")}
  if(body.password===body.current)return fail("Choose a different password.",400,"password");
  const pp=passwordProblem(body.password,cred.login);if(pp)return fail(pp,400,"password");
  const updated=await makeCred(cred.login,body.password);await env.ADMIN_KV.put("admin",JSON.stringify(updated));
  return json({ok:true},200,[await sessionCookie(env,updated,!!body.remember)]);
 }

 // All remaining management actions require an authenticated admin
 if(!session)return fail("Please sign in again.",401);

 if(action==="admin_data")return json({
   products:await getJSON(env.ADMIN_KV,"store:products",null),
   settings:await getJSON(env.ADMIN_KV,"store:settings",{whatsapp:"213000000000",whatsappShow:"+213 000 000 000",currency:"DA"}),
   orders:await getJSON(env.ADMIN_KV,"store:orders",[])
 });

 if(action==="save_products"){
  if(!validProductList(body.products))return fail("Invalid products data.");
  const raw=JSON.stringify(body.products);
  if(raw.length>5_000_000)return fail("Product images are too large. Reduce image sizes.",413);
  await env.ADMIN_KV.put("store:products",raw);
  return json({ok:true,count:body.products.length});
 }

 if(action==="save_settings"){
  const s=body.settings;
  if(!s||!/^[0-9]{8,15}$/.test(String(s.whatsapp||"")))return fail("Enter WhatsApp number with country code, digits only.");
  const safe={whatsapp:String(s.whatsapp),whatsappShow:String(s.whatsappShow||s.whatsapp).slice(0,30),currency:"DA"};
  await env.ADMIN_KV.put("store:settings",JSON.stringify(safe));
  return json({ok:true,settings:safe});
 }

 if(action==="update_order"){
  const orders=await getJSON(env.ADMIN_KV,"store:orders",[]),o=orders.find(x=>x.ref===body.ref);
  if(!o)return fail("Order not found.",404);
  const allowed=["New","Contacted","Confirmed","Shipped","Completed","Cancelled"];
  if(!allowed.includes(body.status))return fail("Invalid order status.");
  o.status=body.status;await env.ADMIN_KV.put("store:orders",JSON.stringify(orders));
  return json({ok:true});
 }

 if(action==="delete_order"){
  const orders=await getJSON(env.ADMIN_KV,"store:orders",[]),next=orders.filter(x=>x.ref!==body.ref);
  await env.ADMIN_KV.put("store:orders",JSON.stringify(next));
  return json({ok:true});
 }

 return fail("Unknown action.",400);
}                  

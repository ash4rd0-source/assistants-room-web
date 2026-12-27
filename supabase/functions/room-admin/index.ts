import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS"};
const json=(b,s=200)=>new Response(JSON.stringify(b),{status:s,headers:{...cors,"Content-Type":"application/json"}});
function envKey(names){for(const n of names){const v=Deno.env.get(n);if(!v)continue;try{const o=JSON.parse(v);if(o&&typeof o==="object")return o.default||Object.values(o)[0];}catch{return v;}}return "";}
const URL_=Deno.env.get("SUPABASE_URL")||"";
const ANON=envKey(["SUPABASE_ANON_KEY","SUPABASE_PUBLISHABLE_KEYS","SUPABASE_PUBLISHABLE_KEY"]);
const SERVICE=envKey(["SUPABASE_SERVICE_ROLE_KEY","SUPABASE_SECRET_KEYS","SUPABASE_SECRET_KEY"]);
const admin=createClient(URL_,SERVICE,{auth:{persistSession:false,autoRefreshToken:false}});
const enc=new TextEncoder();
const hex=(buf)=>[...new Uint8Array(buf)].map(x=>x.toString(16).padStart(2,"0")).join("");
const sha256=async(s)=>hex(await crypto.subtle.digest("SHA-256",enc.encode(s)));
function randToken(){const a=new Uint8Array(32);crypto.getRandomValues(a);return btoa(String.fromCharCode(...a)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");}
function siteBase(req,body){const raw=String(body?.site_url||body?.siteUrl||req.headers.get("origin")||"").trim();if(raw)return raw.replace(/\/+$/,"");const ref=req.headers.get("referer");try{return ref?new URL(ref).origin:"";}catch{return "";}}
async function makeInvite(req,body,userId,createdBy){const token=randToken();const expires=new Date(Date.now()+7*864e5).toISOString();const {data,error}=await admin.from("room_invites").insert({user_id:userId,token_hash:await sha256(token),expires_at:expires,created_by:createdBy}).select("id,expires_at").single();if(error)throw error;const base=siteBase(req,body);return{invite_id:data.id,invite_token:token,invite_url:base?`${base}/?invite=${encodeURIComponent(token)}`:null,expires_at:data.expires_at};}
async function audit(actor,action,target,result){await admin.from("admin_audit_log").insert({actor_id:actor,action,target_id:target,result});}
Deno.serve(async(req)=>{
if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
if(req.method!=="POST")return json({error:"method_not_allowed"},405);
let body={};try{body=await req.json();}catch{return json({error:"invalid_json"},400);}
const action=String(body.action||"").trim();
try{
if(action==="claim_invite"){
const token=String(body.token||"").trim();if(!token)return json({error:"رابط الدعوة ناقص"},400);
const {data:inv,error}=await admin.from("room_invites").select("*").eq("token_hash",await sha256(token)).maybeSingle();
if(error)return json({error:"claim_lookup_failed",detail:error.message},500);
if(!inv)return json({error:"رابط الدعوة غير صالح",code:"invite_not_found"},400);if(inv.revoked_at)return json({error:"رابط الدعوة ملغي",code:"invite_revoked"},400);if(new Date(inv.expires_at)<new Date())return json({error:"رابط الدعوة منتهي",code:"invite_expired"},400);const recentlyUsed=inv.used_at&&Date.now()-new Date(inv.used_at).getTime()<15*60*1000;if(inv.used_at&&!recentlyUsed)return json({error:"رابط الدعوة مستخدم بالفعل",code:"invite_used"},400);
const {data:part}=await admin.from("room_participants").select("*").eq("user_id",inv.user_id).maybeSingle();
if(!part||part.disabled)return json({error:"الحساب غير متاح"},403);
const {data:au,error:ae}=await admin.auth.admin.getUserById(inv.user_id);
if(ae||!au?.user?.email)return json({error:"user_not_found"},404);
const password=randToken()+"Aa1!";
const {error:ue}=await admin.auth.admin.updateUserById(inv.user_id,{password,email_confirm:true});
if(ue)return json({error:"password_update_failed",detail:ue.message},500);
const anon=createClient(URL_,ANON,{auth:{persistSession:false}});
const {data:session,error:se}=await anon.auth.signInWithPassword({email:au.user.email,password});
if(se)return json({error:"sign_in_failed",detail:se.message},500);
await admin.from("room_invites").update({used_at:new Date().toISOString()}).eq("id",inv.id);
const {data:link,error:le}=await admin.auth.admin.generateLink({type:"magiclink",email:au.user.email,options:{redirectTo:String(body.redirectTo||siteBase(req,body)||"")}});if(le)return json({error:"action_link_failed",detail:le.message},500);return json({ok:true,participant:part,session:session.session,action_link:link?.properties?.action_link});
}
const auth=req.headers.get("authorization")||"";
const jwt=auth.replace(/^Bearer\s+/i,"").trim();
if(!jwt)return json({error:"سجل الدخول أولا",code:"missing_authorization"},401);
const callerClient=createClient(URL_,ANON,{auth:{persistSession:false,autoRefreshToken:false},global:{headers:{Authorization:`Bearer ${jwt}`}}});
const {data:ud,error:ue}=await callerClient.auth.getUser(jwt);
if(ue||!ud?.user){console.error("getUser failed",ue?.message);return json({error:"الجلسة غير صالحة، سجل الدخول بحساب أشرف",code:"invalid_session"},401);}
const user=ud.user;
const {data:caller,error:ce}=await admin.from("room_participants").select("user_id,display_name,is_owner,disabled,role").eq("user_id",user.id).maybeSingle();
if(ce){console.error("caller lookup failed",ce.code,ce.message);return json({error:"caller_lookup_failed",detail:ce.message,code:ce.code},500);}
if(!caller||!caller.is_owner||caller.disabled){console.error("not owner",user.id,caller?.display_name||null);return json({error:"الإدارة لأشرف فقط. أنت مسجل بحساب آخر، اخرج وسجل بحساب أشرف",code:"not_owner",caller_name:caller?.display_name||null},403);}
if(action==="list"){
const {data,error}=await admin.from("room_participants").select("*").order("created_at");
if(error)return json({error:error.message},500);
return json({ok:true,participants:data});
}
if(["add","add_assistant","create","create_assistant"].includes(action)){
const name=String(body.display_name||body.name||"").trim();
const email=String(body.email||"").trim().toLowerCase();
if(!name)return json({error:"الاسم مطلوب"},400);
const {data:existing,error:ee}=await admin.from("room_participants").select("*").ilike("display_name",name).maybeSingle();
if(ee)return json({error:"participant_lookup_failed",detail:ee.message},500);
if(existing){
if(existing.disabled)return json({error:"المشارك موجود لكنه موقوف",participant:existing},409);
const inv=await makeInvite(req,body,existing.user_id,user.id);
await audit(user.id,"invite_existing",existing.user_id,"ok");
return json({ok:true,existing:true,participant:existing,...inv});
}
let newUser=null;
if(email){
const {data:list}=await admin.auth.admin.listUsers({page:1,perPage:1000});
newUser=list?.users?.find(u=>(u.email||"").toLowerCase()===email)||null;
}
if(!newUser){
const finalEmail=email||`room+${crypto.randomUUID()}@example.invalid`;
const {data:created,error:cre}=await admin.auth.admin.createUser({email:finalEmail,email_confirm:true,user_metadata:{display_name:name}});
if(cre)return json({error:"create_user_failed",detail:cre.message},500);
newUser=created.user;
}
const {data:part,error:pe}=await admin.from("room_participants").insert({user_id:newUser.id,display_name:name,role:"assistant",is_owner:false,disabled:false}).select("*").single();
if(pe)return json({error:"create_participant_failed",detail:pe.message},500);
const inv=await makeInvite(req,body,newUser.id,user.id);
await audit(user.id,"add",newUser.id,"ok");
return json({ok:true,participant:part,...inv});
}
if(action==="invite"){
const target=String(body.user_id||body.target_id||"");if(!target)return json({error:"user_id مطلوب"},400);
const inv=await makeInvite(req,body,target,user.id);
await audit(user.id,"invite",target,"ok");
return json({ok:true,...inv});
}
if(action==="revoke_invite"){
const id=String(body.invite_id||body.id||"");if(!id)return json({error:"invite_id مطلوب"},400);
const {error}=await admin.from("room_invites").update({revoked_at:new Date().toISOString()}).eq("id",id);
if(error)return json({error:error.message},500);
return json({ok:true});
}
if(action==="disable"||action==="enable"){
const target=String(body.user_id||body.target_id||"");if(!target)return json({error:"user_id مطلوب"},400);
const {data,error}=await admin.from("room_participants").update({disabled:action==="disable"}).eq("user_id",target).select("*").single();
if(error)return json({error:error.message},500);
await audit(user.id,action,target,"ok");
return json({ok:true,participant:data});
}
return json({error:"unknown_action",action},400);
}catch(e){console.error("room-admin error",e?.message||e);return json({error:"server_error",detail:String(e?.message||e)},500);}
});

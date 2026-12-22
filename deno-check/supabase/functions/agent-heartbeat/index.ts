import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import { cleanPosture, isRecord, isSupportedAgentPlatform } from "../_shared/heartbeat-contract.ts";
const headers={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const reply=(status:number,body:unknown)=>new Response(JSON.stringify(body),{status,headers});
async function sha256(value:string){const d=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));return Array.from(new Uint8Array(d)).map(b=>b.toString(16).padStart(2,"0")).join("");}
Deno.serve(async(req:Request)=>{
 const origin=req.headers.get("Origin");
 const allowedOrigins=new Set(["https://cyberdefenceai.shop","https://www.cyberdefenceai.shop","https://cyber-defence-console.vercel.app"]);
 if(origin&&!allowedOrigins.has(origin))return new Response(JSON.stringify({error:"Origin not allowed"}),{status:403,headers:{...headers,"Access-Control-Allow-Origin":"null","Vary":"Origin"}});
 const requestHeaders={...headers,"Access-Control-Allow-Origin":origin??"https://cyberdefenceai.shop","Vary":"Origin"};
 const reply=(status:number,body:unknown)=>new Response(JSON.stringify(body),{status,headers:requestHeaders});
 if(req.method==="OPTIONS")return new Response("ok",{headers:requestHeaders});
 if(req.method!=="POST")return reply(405,{error:"POST required"});
 const url=Deno.env.get("SUPABASE_URL"),service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
 if(!url||!service)return reply(500,{error:"Server configuration incomplete"});
 const auth=req.headers.get("Authorization")??"",token=auth.replace(/^Bearer\s+/i,"");
 if(!token||token===auth||token.length>256)return reply(401,{error:"Sensor bearer key required"});
 let body:Record<string,unknown>;
 try{const raw=await req.text();if(raw.length>8192)return reply(413,{error:"Payload too large"});body=JSON.parse(raw);if(!isRecord(body))return reply(400,{error:"JSON object required"});}catch{return reply(400,{error:"Invalid JSON"});}
 const platform=typeof body.agent_platform==="string"?body.agent_platform:"";
 const version=typeof body.agent_version==="string"?body.agent_version.trim():"";
 const health=typeof body.health==="string"?body.health:"healthy";
 if(!isSupportedAgentPlatform(platform)||version.length<1||version.length>40||!["healthy","degraded","offline","needs_attention"].includes(health))return reply(400,{error:"Invalid platform, version or health"});
 const posture=cleanPosture(body.posture??{});
 if(!posture)return reply(400,{error:"Invalid device posture fields"});
 const admin=createClient(url,service,{auth:{persistSession:false,autoRefreshToken:false}});
 const {data:key,error:keyError}=await admin.from("sensor_api_keys").select("id,user_id,asset_id").eq("key_hash",await sha256(token)).is("revoked_at",null).gt("expires_at",new Date().toISOString()).maybeSingle();
 if(keyError||!key)return reply(401,{error:"Invalid, expired or revoked sensor key"});
 const {data:result,error:recordError}=await admin.rpc("record_agent_heartbeat_atomic",{
  p_key_id:key.id,p_user_id:key.user_id,p_asset_id:key.asset_id,
  p_platform:platform,p_version:version,p_health:health,p_posture:posture
 });
 if(recordError)return reply(500,{error:"Heartbeat transaction failed; no partial heartbeat should be committed",saved:false,audit_recorded:false});
 if(!result?.saved)return reply(result?.error==="sensor_key_inactive"?401:403,{error:result?.error??"Heartbeat was not saved",saved:false});
 return reply(201,result);
});
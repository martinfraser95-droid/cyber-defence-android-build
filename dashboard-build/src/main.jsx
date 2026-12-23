import React,{useCallback,useEffect,useRef,useState} from 'react';
import { assessPasswordPolicy, checkPasswordExposure } from './password-security.js';
import{createRoot}from'react-dom/client';
import{createClient}from'@supabase/supabase-js';
import { getDeviceConnectionStatus } from './device-status.js';
import { getScanStatusDescription, getScanStatusLabel } from './scan-status.js';
import './style.css';

const supabaseUrl=import.meta.env.VITE_SUPABASE_URL;
const supabaseKey=import.meta.env.VITE_SUPABASE_ANON_KEY;
const supabase=supabaseUrl&&supabaseKey?createClient(supabaseUrl,supabaseKey,{auth:{flowType:'implicit',persistSession:true,autoRefreshToken:true,detectSessionInUrl:true}}):null;

async function consoleRequest(session,section='summary',body=null){
  const headers={'apikey':supabaseKey,'Authorization':`Bearer ${session.access_token}`,'Content-Type':'application/json'};
  const response=await fetch(`${supabaseUrl}/functions/v1/security-console${body?'':`?section=${encodeURIComponent(section)}`}`,{method:body?'POST':'GET',headers,body:body?JSON.stringify(body):undefined});
  const payload=await response.json().catch(()=>({error:'The dashboard returned an unreadable response.'}));
  if(!response.ok)throw new Error(payload.error||`Dashboard request failed (${response.status}).`);
  return payload;
}

function App(){
 const[session,setSession]=useState(null),[email,setEmail]=useState(''),[password,setPassword]=useState(''),[busy,setBusy]=useState(false),[message,setMessage]=useState(''),[section,setSection]=useState('overview'),[summary,setSummary]=useState(null),[assets,setAssets]=useState([]),[incidents,setIncidents]=useState([]),[detections,setDetections]=useState([]),[scans,setScans]=useState([]),[actions,setActions]=useState([]),[loading,setLoading]=useState(false),[addOpen,setAddOpen]=useState(false),[deviceName,setDeviceName]=useState(''),[platform,setPlatform]=useState('Android'),[pairing,setPairing]=useState(null);
 const load=useCallback(async(s=session)=>{if(!s)return;setLoading(true);try{const [sum,a,i,d,sc,ac]=await Promise.all([consoleRequest(s,'summary'),consoleRequest(s,'assets'),consoleRequest(s,'incidents'),consoleRequest(s,'detections'),consoleRequest(s,'scan_requests'),consoleRequest(s,'actions')]);setSummary(sum);setAssets(a.items||[]);setIncidents(i.items||[]);setDetections(d.items||[]);setScans(sc.items||[]);setActions(ac.items||[]);}catch(e){setMessage(e.message||'Could not load your security dashboard.');}finally{setLoading(false);}},[session]);
 useEffect(()=>{if(!supabase){setMessage('Dashboard sign-in is not configured.');return;}let active=true;const{data:{subscription}}=supabase.auth.onAuthStateChange((event,s)=>{if(!active)return;if(s)setSession(s);else if(event==='SIGNED_OUT')setSession(null);});(async()=>{try{const{data,error}=await supabase.auth.getSession();if(error)throw error;if(active&&data.session)setSession(data.session);}catch(error){if(active)setMessage(error.message||'Could not restore your sign-in session. Please request a fresh link.');}})();return()=>{active=false;subscription.unsubscribe();};},[]);
 useEffect(()=>{if(session)load(session);},[session,load]);
 useEffect(()=>{if(!session)return;const timer=window.setInterval(()=>load(session),30000);return()=>window.clearInterval(timer);},[session,load]);
 async function signInWithPassword(e){e.preventDefault();setMessage('');if(!supabase)return;setBusy(true);try{const{data,error}=await supabase.auth.signInWithPassword({email:email.trim(),password});if(error)throw error;if(!data.session)throw new Error('Sign-in could not be completed. Try the email link instead.');setPassword('');setSession(data.session);}catch(e){setMessage(e.message||'Could not sign in. Check your email and password.');}finally{setBusy(false);}}
 async function sendLink(e){e?.preventDefault?.();setMessage('');if(!supabase)return;if(!email.trim()){setMessage('Enter your email address first.');return;}setBusy(true);try{const{error}=await supabase.auth.signInWithOtp({email:email.trim(),options:{emailRedirectTo:window.location.origin}});if(error)throw error;setMessage('Sign-in link sent. Open the email on this device, then tap the link once.');}catch(e){setMessage(e.message||'Could not send the sign-in link.');}finally{setBusy(false);}}
 async function signOut(){await supabase?.auth.signOut();setSession(null);setSummary(null);setMessage('You have signed out.');}
 async function reconnectDevice(asset){setBusy(true);setMessage('');try{const response=await fetch(`${supabaseUrl}/functions/v1/create-device-pairing`,{method:'POST',headers:{'apikey':supabaseKey,'Authorization':`Bearer ${session.access_token}`,'Content-Type':'application/json'},body:JSON.stringify({asset_id:asset.id})});const result=await response.json().catch(()=>({error:'The device connection service returned an unreadable response.'}));if(!response.ok)throw new Error(result.error||`Could not reconnect device (${response.status}).`);setPairing(result);setMessage(result.message||'A fresh one-use connection link is ready.');}catch(e){setMessage(e.message||'Could not reconnect this device.');}finally{setBusy(false);}}
 async function prepareThisDevice(){const ua=navigator.userAgent||'';const ipadDevice=/iPad/i.test(ua)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);const appleMobile=/iPhone|iPad|iPod/i.test(ua)||ipadDevice;const detected=/Android/i.test(ua)?'Android':(appleMobile?'iOS':(/Windows/i.test(ua)?'Windows':''));if(!detected){setAddOpen(true);setMessage('Choose Android, iOS or Windows to continue device setup.');return;}const name=detected==='Android'?'This Android phone':detected==='iOS'?(ipadDevice?'This iPad':'This iPhone'):'This Windows computer';const existing=assets.find(a=>a.asset_type==='endpoint'&&a.name===name&&String(a.platform||'').toLowerCase().includes(detected.toLowerCase()));if(existing){await reconnectDevice(existing);return;}setBusy(true);setMessage('');try{const result=await consoleRequest(session,'',{operation:'register_asset',name,asset_type:'endpoint',platform:detected});setPairing(result);setAddOpen(false);await load(session);}catch(e){setMessage(e.message||'Could not prepare device setup.');}finally{setBusy(false);}}
 async function addDevice(e){e.preventDefault();setBusy(true);setMessage('');const name=platform==='Windows'?'My Windows computer':platform==='iOS'?'My iPhone or iPad':'My Android phone';try{const result=await consoleRequest(session,'', {operation:'register_asset',name,asset_type:'endpoint',platform});setPairing(result);setDeviceName('');setAddOpen(false);await load(session);}catch(e){setMessage(e.message||'Could not add this device.');}finally{setBusy(false);}}
 async function quickScan(asset){setBusy(true);setMessage('');try{const result=await consoleRequest(session,'',{operation:'request_scan',asset_id:asset.id,scan_type:'quick'});setMessage(result.message||(String(asset.platform||'').toLowerCase().includes('windows')?'Windows Defender quick scan requested. The Windows agent uses Microsoft Defender where available; CyberDefence AI does not independently quarantine or remove files.':'Android security settings check requested. This is not a malware scan.'));await load(session);}catch(e){setMessage(e.message);}finally{setBusy(false);}}
 async function approveAction(action){setBusy(true);setMessage('');try{const result=await consoleRequest(session,'',{operation:'approve_response_action',action_id:action.id});setMessage(result.message||'Approval recorded. No device or network change was executed.');await load(session);}catch(e){setMessage(e.message);}finally{setBusy(false);}}

 const[passwordValue,setPasswordValue]=useState(''),[passwordPolicy,setPasswordPolicy]=useState(null),[passwordExposure,setPasswordExposure]=useState(null),[passwordCheckBusy,setPasswordCheckBusy]=useState(false),[passwordCheckMessage,setPasswordCheckMessage]=useState('');
 const passwordAbort=useRef(null);
 function updatePasswordValue(value){
  passwordAbort.current?.abort();
  passwordAbort.current=null;
  setPasswordValue(value);
  setPasswordPolicy(null);
  setPasswordExposure(null);
  setPasswordCheckMessage('');
  setPasswordCheckBusy(false);
 }
 async function runPasswordCheck(event){
  event.preventDefault();
  if(!passwordValue)return;
  passwordAbort.current?.abort();
  const controller=new AbortController();
  passwordAbort.current=controller;
  setPasswordPolicy(assessPasswordPolicy(passwordValue));
  setPasswordExposure(null);
  setPasswordCheckMessage('Checking known breach records…');
  setPasswordCheckBusy(true);
  try{
   const result=await checkPasswordExposure(passwordValue,{signal:controller.signal});
   if(controller.signal.aborted)return;
   setPasswordExposure(result);
   setPasswordCheckMessage(result.status==='exposed'
    ? 'This password appears in known breach records. Change it anywhere you use it.'
    : 'No match was returned by the breach lookup. This does not guarantee the password has never been exposed.');
  }catch(error){
   if(!controller.signal.aborted)setPasswordCheckMessage(error.message||'The password check could not be completed.');
  }finally{
   if(passwordAbort.current===controller){
    passwordAbort.current=null;
    setPasswordCheckBusy(false);
    setPasswordValue('');
   }
  }
 }
 function clearPasswordCheck(){
  passwordAbort.current?.abort();
  passwordAbort.current=null;
  setPasswordValue('');
  setPasswordPolicy(null);
  setPasswordExposure(null);
  setPasswordCheckMessage('');
  setPasswordCheckBusy(false);
 }
 const nav=[['overview','Home'],['devices','My devices'],['protection','Protection'],['password-safety','Password safety'],['incidents','Incidents'],['detections','Detections'],['scans','Security checks'],['actions','Approvals']];
 if(!session){const dashboardPath=window.location.pathname.replace(/\/+$/,'')==='/dashboard';if(!dashboardPath)return <PublicHome/>;return <main className="auth-wrap"><section className="auth-card"><div className="brand-mark">CD</div><p className="eyebrow">CYBERDEFENCE AI</p><h1>Secure sign in</h1><p className="muted">Sign in with your existing password, or request a secure email link.</p><form onSubmit={signInWithPassword}><label htmlFor="email">Email address</label><input id="email" type="email" autoComplete="email" placeholder="you@example.com" value={email} onChange={e=>setEmail(e.target.value)} required/><label htmlFor="password">Password</label><input id="password" type="password" autoComplete="current-password" placeholder="Your account password" value={password} onChange={e=>setPassword(e.target.value)} required/><button disabled={busy}>{busy?'Signing in…':'Sign in'}</button></form><button type="button" className="secondary full" disabled={busy} onClick={sendLink}>Send a secure sign-in link instead</button>{message&&<p className="notice">{message}</p>}<p className="foot">Your account is protected by Supabase authentication. Passwords are sent directly to Supabase Auth, not CyberDefence AI servers.</p><p className="legal-links"><a href="/privacy.html">Privacy Policy (draft)</a><span> · </span><a href="/terms.html">Terms and Conditions (draft)</a></p><p className="foot"><a href="/">Back to website</a></p></section></main>;}
 return <div className="app-shell"><aside className="sidebar"><div className="brand"><span className="brand-mark small">CD</span><span>CyberDefence <b>AI</b></span></div><p className="side-label">SECURITY</p><nav>{nav.map(([id,label])=><button key={id} className={section===id?'nav-item active':'nav-item'} onClick={()=>setSection(id)}>{label}</button>)}</nav><div className="side-bottom"><span className="user-email">{session.user.email}</span><button className="secondary full" onClick={signOut}>Sign out</button></div></aside><main className="content"><header className="topbar"><div><p className="eyebrow">SECURITY CONSOLE</p><h1>{nav.find(n=>n[0]===section)?.[1]||'Overview'}</h1></div><button className="secondary" onClick={()=>load(session)} disabled={loading}>{loading?'Refreshing…':'Refresh'}</button></header>{message&&<p className="notice">{message}</p>}{pairing&&<PairingNotice pairing={pairing} onClose={()=>setPairing(null)}/>}
 {section==='overview'&&<>{assets.length===0?<section className="welcome-panel"><p className="eyebrow">YOUR SECURITY</p><h2>Start protecting your devices</h2><p>Set up your first device to begin. We'll show you what to do next.</p><button disabled={busy} onClick={prepareThisDevice}>{busy?'Preparing…':'Set up this device'}</button><button className="secondary" onClick={()=>{setSection('devices');setAddOpen(true);}}>Add a different device</button></section>:<><div className="metrics"><Metric label="Devices" value={summary?.assets??'—'}/><Metric label="Open incidents" value={summary?.open_incidents??'—'}/><Metric label="Open detections" value={summary?.open_detections??'—'}/><Metric label="Awaiting approval" value={summary?.actions_awaiting_approval??'—'}/></div><section className="panel"><div className="panel-head"><h2>Your devices</h2><button onClick={()=>setSection('devices')} className="text-button">View all</button></div><DeviceList assets={assets} onScan={quickScan} onReconnect={reconnectDevice} busy={busy}/></section><section className="panel"><div className="panel-head"><h2>Recent incidents</h2><button onClick={()=>setSection('incidents')} className="text-button">View all</button></div><IncidentList items={incidents.slice(0,5)}/></section></>}</>}
 {section==='devices'&&<section className="panel"><div className="panel-head"><h2>Your devices</h2><button onClick={prepareThisDevice} disabled={busy}>Set up this device</button><button className="secondary" onClick={()=>setAddOpen(v=>!v)}>{addOpen?'Cancel':'Add another device'}</button></div>{addOpen&&<form className="add-form simple-add-form" onSubmit={addDevice}><label>Choose the device you want to add<select value={platform} onChange={e=>setPlatform(e.target.value)}><option>Android</option><option>iOS</option><option>Windows</option></select></label><button disabled={busy}>{busy?'Adding device…':'Continue'}</button></form>}<DeviceList assets={assets} onScan={quickScan} onReconnect={reconnectDevice} busy={busy}/></section>}
 {section==='incidents'&&<section className="panel"><h2>Incidents</h2><IncidentList items={incidents}/></section>}
  {section==='detections'&&<section className="panel"><h2>Detections</h2><DetectionList items={detections}/></section>}
  {section==='scans'&&<section className="panel"><h2>Device security checks</h2><p className="muted">Windows devices can run a Microsoft Defender Quick Scan when the Windows agent is connected and Defender is available. Android checks review security settings only; they are not malware scans.</p><ScanList items={scans}/></section>}
 {section==='protection'&&<><section className="panel"><h2>Protection centre</h2><p className="muted">Your protection status, in plain English. We only show protection as active when the required software and device connection are verified.</p><div className="record"><div><b>Device security checks</b><p>Available for supported connected Android and Windows agents. Checks review device security settings.</p></div><span className="pill">Limited checks</span></div><div className="record"><div><b>iPhone and iPad connection</b><p>The iOS preview supports secure pairing and basic device check-ins only. It does not scan apps, inspect iOS security settings or provide antivirus protection.</p></div><span className="pill">Preview only</span></div><div className="record"><div><b>Antivirus and malware removal</b><p>Windows can request a scan from Microsoft Defender when available. CyberDefence AI does not provide its own malware engine or independently quarantine/remove files. Android malware scanning is not available.</p></div><span className="pill">Windows Defender only</span></div><div className="record"><div><b>VPN and privacy protection</b><p>A working VPN connection, kill switch and leak protection are not yet deployed.</p></div><span className="pill">Not active</span></div><div className="record"><div><b>Identity and breach monitoring</b><p>Account and identity monitoring still needs provider integration and end-to-end testing.</p></div><span className="pill">In development</span></div></section></>}

  {section==='password-safety'&&<section className="panel password-safety-panel">
   <h2>Password safety check</h2>
   <p className="muted">Check whether a password is long enough, commonly used, or appears in known breach records. Your password stays in this browser; only a short hash prefix is sent for the breach lookup. This tool does not change your CyberDefence AI sign-in, which currently uses email links.</p>
   <form onSubmit={runPasswordCheck}>
    <label htmlFor="password-safety-input">Password to check
     <input id="password-safety-input" type="password" autoComplete="off" value={passwordValue} onChange={event=>updatePasswordValue(event.target.value)} placeholder="Enter a password to check" required/>
    </label>
    <div className="pair-actions">
     <button type="submit" disabled={passwordCheckBusy||!passwordValue}>{passwordCheckBusy?'Checking…':'Check password'}</button>
     <button type="button" className="secondary" onClick={clearPasswordCheck}>Clear</button>
    </div>
   </form>
   {passwordPolicy&&<div className="record">
    <div><b>Local password checks</b><p>{passwordPolicy.acceptable?'Meets the local minimum length and common-password checks.':'This password needs improvement.'}</p>
     <p>Length: {passwordPolicy.length} characters. Minimum: {passwordPolicy.minimumLength}.</p>
     {passwordPolicy.messages.map((item,index)=><p key={index}>{item}</p>)}
    </div>
    <span className="pill">{passwordPolicy.acceptable?'Meets baseline':'Needs improvement'}</span>
   </div>}
   {passwordExposure&&<div className="record">
    <div><b>Breach lookup</b><p>{passwordExposure.status==='exposed'?'Found in known breach records ('+passwordExposure.occurrences.toLocaleString()+' recorded occurrences).':'No match returned by the breach lookup.'}</p></div>
    <span className={passwordExposure.status==='exposed'?'pill high':'pill'}>{passwordExposure.status==='exposed'?'Exposed':'No match'}</span>
   </div>}
   {passwordCheckMessage&&<p className="notice">{passwordCheckMessage}</p>}
   <p className="foot">Privacy: the full password and full hash are never sent to the lookup service or stored by this feature. Only the first five characters of a locally calculated hash are sent. Do not enter a password that you do not have permission to check.</p>
  </section>}
  {section==='actions'&&<section className="panel"><h2>Actions awaiting approval</h2><p className="muted">Review each proposed response. Approving records your decision only; it does not execute a device, account or network change.</p><ActionList items={actions} onApprove={approveAction} busy={busy}/></section>}
 <p className="disclaimer">Dashboard status reflects data received from connected devices. A requested scan is not proof that a scan has run; check its status here.</p><p className="legal-links"><a href="/privacy.html">Privacy Policy (draft)</a><span> · </span><a href="/terms.html">Terms and Conditions (draft)</a></p></main></div>;
}

function PublicHome(){return <main className="public-site">
 <header className="public-nav"><a className="public-brand" href="/"><span className="brand-mark">CD</span><span>CYBERDEFENCE <b>AI</b></span></a><nav><a href="#platform">Platform</a><a href="#availability">Availability</a><a href="#trust">Our standard</a></nav><a className="public-nav-cta" href="/dashboard">Sign in</a></header>
 <section className="public-hero"><div className="hero-copy"><p className="public-eyebrow">PERSONAL CYBERSECURITY, MADE CLEAR</p><h1>One clear place to manage your digital security.</h1><p className="hero-lead">CyberDefence AI is building a simpler way to understand device security, investigate suspicious activity and manage privacy protection across your devices.</p><div className="hero-actions"><a className="public-primary" href="/dashboard">Open your dashboard</a><a className="public-secondary" href="#platform">Explore the platform</a></div><p className="hero-note">Built in stages. Features are only shown as active after they are implemented and verified.</p></div><div className="hero-visual" aria-label="Illustration of a connected digital security dashboard"><div className="orbit orbit-one"></div><div className="orbit orbit-two"></div><div className="shield-card"><div className="shield-icon">⌑</div><span>CYBERDEFENCE AI</span><strong>Security, made clearer.</strong><small>One dashboard · Device visibility · Clear status</small></div><div className="float-tag tag-top">DEVICE STATUS</div><div className="float-tag tag-bottom">PRIVACY FIRST</div></div></section>
 <section className="public-proof"><div><strong>One dashboard</strong><span>Manage your account and connected devices.</span></div><div><strong>Clear status</strong><span>See what has checked in and what has not.</span></div><div><strong>Honest protection</strong><span>No feature is labelled active without evidence.</span></div></section>
 <section id="platform" className="public-section"><div className="section-intro"><p className="public-eyebrow">THE PLATFORM</p><h2>Security tools designed to work together.</h2><p>Our goal is a straightforward experience across phones and computers, without asking customers to manage complicated technical setup.</p></div><div className="feature-grid">
 <article className="feature-card"><span className="feature-icon">01</span><h3>Device security dashboard</h3><p>Manage device registrations, connection status, security checks, detections and incident records in one place.</p><span className="feature-status status-limited">Preview dashboard · Device connection testing ongoing</span></article>
 <article className="feature-card"><span className="feature-icon">02</span><h3>Android security checks</h3><p>Preview agent reports selected device settings and a limited app inventory. It is not a full malware scanner.</p><span className="feature-status status-limited">Limited preview</span></article>
 <article className="feature-card"><span className="feature-icon">03</span><h3>Windows security checks</h3><p>Preview agent can request Microsoft Defender Quick Scan when Defender is available. It is not an independent antivirus engine.</p><span className="feature-status status-limited">Limited preview</span></article>
 <article className="feature-card"><span className="feature-icon">04</span><h3>VPN and privacy protection</h3><p>Planned VPN app, encrypted connection, kill-switch and leak-protection capabilities.</p><span className="feature-status status-building">In development · Not active</span></article>
 <article className="feature-card"><span className="feature-icon">05</span><h3>AI threat analysis</h3><p>Security-event classification and investigation foundations, with further detection and validation work required.</p><span className="feature-status status-building">In development</span></article>
 <article className="feature-card"><span className="feature-icon">06</span><h3>Identity and password safety</h3><p>Planned password health and exposure checks, using local checks and privacy-preserving breach lookups. Plaintext passwords are never sent to CyberDefence AI servers.</p><span className="feature-status status-building">In development</span></article>
 </div></section>
 <section id="availability" className="availability-band"><div><p className="public-eyebrow">CURRENT AVAILABILITY</p><h2>We would rather be accurate than overpromise.</h2><p>The web dashboard and backend foundations are online in preview. Device pairing, live device check-ins, full antivirus, VPN protection, network monitoring and iOS support still require implementation or testing.</p></div><a className="public-primary" href="/dashboard">Access dashboard</a></section>
 <section id="trust" className="public-section trust-section"><div className="section-intro"><p className="public-eyebrow">OUR DEVELOPMENT STANDARD</p><h2>Trust is earned through verification.</h2></div><div className="trust-list"><p><b>No pretend protection.</b> A requested check is not described as a completed scan.</p><p><b>No hidden customer setup.</b> The intended experience is simple, guided and automatic wherever the platform permits.</p><p><b>No unsupported promises.</b> We do not claim complete protection or guaranteed threat detection.</p><p><b>Privacy before convenience.</b> Data collection and third-party processing must be documented before final policies are published.</p></div></section>
 <footer className="public-footer"><a className="public-brand" href="/"><span className="brand-mark small">CD</span><span>CYBERDEFENCE <b>AI</b></span></a><div><a href="/privacy.html">Privacy Policy (draft)</a><a href="/terms.html">Terms and Conditions (draft)</a><a href="/dashboard">Dashboard sign in</a></div><small>© {new Date().getFullYear()} CyberDefence AI. Product capabilities are subject to availability and verification.</small></footer>
 </main>}
function PairingNotice({pairing,onClose}){const code=pairing.pairing_code||pairing.pairingCode||'';const link=code?`cyberdefenceai://pair?code=${encodeURIComponent(code)}`:'';const[copyState,setCopyState]=useState('Copy connection code');async function copy(){try{await navigator.clipboard.writeText(code);setCopyState('Copied');}catch{setCopyState('Select and copy the code');}}return <section className="notice pairing"><b>One last step</b><p>Your device has been added. Open the CyberDefence app on that device to finish connecting it. Protection will only show as active after the connection is verified.</p>{link&&<div className="pair-actions"><a className="primary-link" href={link}>Open CyberDefence app</a></div>}{code&&<details><summary>Having trouble connecting?</summary><p>You can use this one-time connection code in the CyberDefence app:</p><code>{code}</code><div className="pair-actions"><button className="secondary" onClick={copy}>{copyState}</button></div><p>This code expires after 30 minutes.</p></details>}{!code&&<p>Connection details are unavailable. Please try adding the device again.</p>}<button className="secondary" onClick={onClose}>Close</button></section>}
function Metric({label,value}){return <article className="metric"><span>{label}</span><strong>{value}</strong></article>}
function Empty({text}){return <p className="empty">{text}</p>}
function DetectionList({items}){if(!items.length)return <Empty text="No detections have been recorded."/>;return <>{items.map(x=><article className="record" key={x.id}><div><b>{x.detection_type||'Security detection'}</b><p>{x.explanation||'No additional explanation available.'}</p></div><span className={'pill '+(x.severity||'info')}>{x.severity||'info'}</span></article>)}</>;}
function ScanList({items}){if(!items.length)return <Empty text="No scan requests yet."/>;return <>{items.map(x=><article className="record" key={x.id}><div><b>{x.scan_type} scan</b><p>{getScanStatusDescription(x)}</p><small>{x.requested_at?new Date(x.requested_at).toLocaleString():''}</small></div><span className="pill">{getScanStatusLabel(x.status)}</span></article>)}</>;}
function DeviceList({assets,onScan,onReconnect,busy}){return assets.length?assets.map(a=>{const connection=getDeviceConnectionStatus(a.last_seen_at);const timestamp=a.last_seen_at?Date.parse(a.last_seen_at):NaN;const checkInText=Number.isFinite(timestamp)?'Last check-in '+new Date(timestamp).toLocaleString():(a.last_seen_at?'Last check-in time unavailable':'Open the CyberDefence app on this device to finish setup. It will show connected after its first verified check-in.');return <article className="record device" key={a.id}><div><b>{a.name||'Unnamed device'}</b><p>{a.platform||'Device'} · {connection}</p><small>{checkInText}</small></div>{a.asset_type==='endpoint'&&<div className="device-actions">{/android|windows/i.test(a.platform||'')&&<button className="secondary scan" disabled={busy} onClick={()=>onScan(a)}>{String(a.platform||'').toLowerCase().includes('windows')?'Request Defender scan':'Check security settings'}</button>}{/android|windows|ios|iphone|ipad/i.test(a.platform||'')&&<button className="secondary scan" disabled={busy} onClick={()=>onReconnect(a)}>Reconnect</button>}</div>}</article>}):<Empty text="No devices added yet. Add a device to begin."/>}
function ActionList({items,onApprove,busy}){const pending=items.filter(x=>x.status==='awaiting_approval');if(!pending.length)return <Empty text="No response actions are waiting for approval."/>;return <>{pending.map(x=><article className="record" key={x.id}><div><b>{(x.action_type||'Response action').replaceAll('_',' ')}</b><p>{x.rationale||'No explanation provided.'}</p><small>{x.proposed_at?new Date(x.proposed_at).toLocaleString():''}</small></div><button className="secondary scan" disabled={busy} onClick={()=>onApprove(x)}>Approve</button></article>)}</>}
function IncidentList({items}){return items.length?items.map(x=><article className="record" key={x.id}><div><b>{x.title||'Security incident'}</b><p>{x.summary||'No additional details.'}</p><small>{x.opened_at?new Date(x.opened_at).toLocaleString():''}</small></div><span className={'pill '+(x.severity||'info')}>{x.severity||'info'}</span></article>):<Empty text="No incidents have been recorded."/>}
createRoot(document.getElementById('root')).render(<App/>);

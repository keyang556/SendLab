const MAX_FILE=25*1024*1024, MAX_BLOB=MAX_FILE+1024, CAP=2*1024*1024*1024;
const TOKEN=/^[A-Za-z0-9_-]{43}$/, ID=/^[A-Za-z0-9_-]{32}$/, SALT=/^[A-Za-z0-9_-]{22}$/;
const TE=new TextEncoder();
function b64(b){return btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
function random(n){return b64(crypto.getRandomValues(new Uint8Array(n)))}
async function hash(s){return b64(await crypto.subtle.digest('SHA-256',TE.encode(s)))}
function safeEq(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let v=0;for(let i=0;i<a.length;i++)v|=a.charCodeAt(i)^b.charCodeAt(i);return v===0}
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Robots-Tag':'noindex, nofollow, noarchive','X-Frame-Options':'DENY','Permissions-Policy':'camera=(), microphone=(), geolocation=()'};
function json(x,status=200){return new Response(JSON.stringify(x),{status,headers:{...headers,'Content-Type':'application/json; charset=utf-8'}})}
function error(s,status=400){return json({error:s},status)}
function owner(req,env){return !!env.OWNER_EMAIL && req.headers.get('oai-authenticated-user-email')?.toLowerCase()===env.OWNER_EMAIL.toLowerCase() && !!req.headers.get('oai-authenticated-user-id')}
async function cleanup(env,now=Date.now()){
  const {results}=await env.DB.prepare("SELECT id FROM transfers WHERE state='deleting' OR (state='ready' AND (expires<=? OR remaining=0)) OR (state='pending' AND created<?) LIMIT 100").bind(now,now-900000).all();
  for(const {id} of results){
    const updated=await env.DB.prepare("UPDATE transfers SET state='deleting' WHERE id=? AND (state='deleting' OR (state='ready' AND (expires<=? OR remaining=0)) OR (state='pending' AND created<?))").bind(id,now,now-900000).run();
    if(updated.meta.changes){await env.BUCKET.delete(id);await env.DB.prepare("DELETE FROM transfers WHERE id=? AND state='deleting'").bind(id).run()}
  }
  await env.DB.prepare('DELETE FROM daily WHERE day<?').bind(Math.floor(now/86400000)-2).run();
}
async function boundedBody(req,n){
  if(!req.body)throw new Error('empty');
  const out=new Uint8Array(n);let p=0;const reader=req.body.getReader();
  try{while(true){const {value,done}=await reader.read();if(done)break;if(p+value.byteLength>n){await reader.cancel();throw new Error('size')}out.set(value,p);p+=value.byteLength}if(p!==n)throw new Error('size');return out}
  finally{reader.releaseLock()}
}
async function upload(req,env){
  const h=req.headers, now=Date.now(), size=Number(h.get('x-blob-size')), hours=Number(h.get('x-hours')),count=Number(h.get('x-downloads')),salt=h.get('x-salt'),proof=h.get('x-proof'),del=h.get('x-delete-hash'),pw=h.get('x-password');
  if(!Number.isSafeInteger(size)||size<32||size>MAX_BLOB||![1,24,168].includes(hours)||![1,5,10].includes(count)||!SALT.test(salt||'')||!TOKEN.test(proof||'')||!TOKEN.test(del||'')||!['0','1'].includes(pw))return error('檔案或傳送設定無效。');
  const len=h.get('content-length');if(len!==null&&Number(len)!==size)return error('檔案大小不符。');
  await cleanup(env,now);
  const id=random(24),expires=now+hours*3600000;
  try{await env.DB.prepare("INSERT INTO transfers(id,size,created,expires,remaining,proof,delete_hash,salt,password,state) VALUES(?,?,?,?,?,?,?,?,?,'pending')").bind(id,size,now,expires,count,proof,del,salt,Number(pw)).run()}
  catch(e){const m=String(e);if(m.includes('capacity')||m.includes('daily_limit'))return error('測試站已達容量或每日上傳上限，請稍後再試。',429);throw e}
  try{const bytes=await boundedBody(req,size);await env.BUCKET.put(id,bytes,{httpMetadata:{contentType:'application/octet-stream'}});const u=await env.DB.prepare("UPDATE transfers SET state='ready' WHERE id=? AND state='pending'").bind(id).run();if(!u.meta.changes)throw new Error('reservation expired');return json({id,expires},201)}
  catch(e){await env.DB.prepare("UPDATE transfers SET state='deleting' WHERE id=?").bind(id).run();await env.BUCKET.delete(id);await env.DB.prepare('DELETE FROM transfers WHERE id=?').bind(id).run();return error('上傳未完成，請重新選擇檔案再試。',400)}
}
async function meta(env,id){const row=await env.DB.prepare("SELECT salt,password,size,expires,remaining FROM transfers WHERE id=? AND state='ready' AND expires>? AND remaining>0").bind(id,Date.now()).first();return row?json(row):error('傳送不存在、已過期或下載次數已用完。',404)}
async function download(req,env,id){
  const proof=req.headers.get('x-proof')||'';if(!TOKEN.test(proof))return error('連結或密碼不正確。',403);
  const hashed=await hash(proof);const row=await env.DB.prepare("SELECT proof FROM transfers WHERE id=? AND state='ready' AND expires>? AND remaining>0").bind(id,Date.now()).first();
  if(!row)return error('傳送不存在、已過期或下載次數已用完。',404);
  if(!safeEq(row.proof,hashed))return error('連結或密碼不正確。',403);
  const obj=await env.BUCKET.get(id);if(!obj)return error('檔案已不存在。',404);
  const used=await env.DB.prepare("UPDATE transfers SET remaining=remaining-1 WHERE id=? AND state='ready' AND expires>? AND remaining>0 RETURNING remaining").bind(id,Date.now()).first();
  if(!used){await obj.body.cancel();return error('下載次數已用完。',410)}
  return new Response(obj.body,{headers:{...headers,'Content-Type':'application/octet-stream','Content-Length':String(obj.size),'Content-Disposition':'attachment; filename="encrypted.bin"','X-Remaining':String(used.remaining)}});
}
async function remove(req,env,id){
  const token=req.headers.get('x-delete')||'';if(!TOKEN.test(token))return error('刪除連結不正確。',403);
  const row=await env.DB.prepare('SELECT delete_hash,state FROM transfers WHERE id=?').bind(id).first();
  if(!row)return error('檔案已不存在。',404);
  if(!safeEq(row.delete_hash,await hash(token)))return error('刪除連結不正確。',403);
  if(row.state==='pending')return error('上傳仍在進行中。',409);
  await env.DB.prepare("UPDATE transfers SET state='deleting' WHERE id=?").bind(id).run();
  await env.BUCKET.delete(id);await env.DB.prepare("DELETE FROM transfers WHERE id=? AND state='deleting'").bind(id).run();return json({ok:true});
}
async function admin(req,env,path){
  if(!owner(req,env))return error('僅限網站擁有者。',403);
  if(path==='/api/admin/stats'&&req.method==='GET'){
    const a=await env.DB.prepare('SELECT COUNT(*) AS count,COALESCE(SUM(size),0) AS bytes FROM transfers').first();
    const d=await env.DB.prepare('SELECT uploads FROM daily WHERE day=?').bind(Math.floor(Date.now()/86400000)).first();
    return json({...a,today:d?.uploads||0,cap:CAP});
  }
  if(path==='/api/admin/cleanup'&&req.method==='POST'){await cleanup(env);return json({ok:true})}
  return error('找不到此功能。',404)
}
async function handleRequest(req,env,ctx,lang){
  const path=new URL(req.url).pathname,method=req.method;
  try{
    if(method==='GET'&&(path==='/'||path==='/receive'||path==='/manage'||path==='/owner')){
      return page(path,owner(req,env),lang,languagePreference(req));
    }
    if(path==='/favicon.ico')return new Response(null,{status:204,headers});
    if(path==='/robots.txt')return new Response('User-agent: *\nDisallow: /\n',{headers:{'Content-Type':'text/plain'}});
    if(path.startsWith('/api/')){
      if(method!=='GET'&&req.headers.get('origin')&&req.headers.get('origin')!==new URL(req.url).origin)return error('拒絕跨網站請求。',403);
      if(!env.DB||!env.BUCKET)return error('儲存尚未啟用。',503);
      if(path==='/api/upload'&&method==='POST')return await upload(req,env);
      if(path.startsWith('/api/admin/'))return await admin(req,env,path);
      const m=path.match(/^\/api\/(meta|download|delete)\/([A-Za-z0-9_-]{32})$/);
      if(m&&ID.test(m[2])){
        if(m[1]==='meta'&&method==='GET')return await meta(env,m[2]);
        if(m[1]==='download'&&method==='POST')return await download(req,env,m[2]);
        if(m[1]==='delete'&&method==='POST')return await remove(req,env,m[2]);
      }
      return error('找不到此功能。',404);
    }
    return error('找不到頁面。',404)
  }catch(e){console.error('Send Lab request failed',String(e).slice(0,120));return error('暫時無法處理，請稍後再試。',503)}
}
export default {async fetch(req,env,ctx){
 const lang=chooseLanguage(req);
 const res=await handleRequest(req,env,ctx,lang);
 if(lang==='en'&&res.status>=400&&res.headers.get('Content-Type')?.includes('application/json')){
   const data=await res.json();if(typeof data.error==='string')data.error=localize(data.error,lang);return json(data,res.status);
 }
 return res;
}};
const EN={
  "檔案或傳送設定無效。": "Invalid file or transfer settings.",
  "檔案大小不符。": "File size does not match.",
  "測試站已達容量或每日上傳上限，請稍後再試。": "The service has reached its storage or daily upload limit. Please try again later.",
  "上傳未完成，請重新選擇檔案再試。": "The upload did not complete. Select the file and try again.",
  "傳送不存在、已過期或下載次數已用完。": "The transfer does not exist, has expired, or has reached its download limit.",
  "連結或密碼不正確。": "The link or password is incorrect.",
  "檔案已不存在。": "The file is no longer available.",
  "下載次數已用完。": "The download limit has been reached.",
  "刪除連結不正確。": "The deletion link is incorrect.",
  "上傳仍在進行中。": "The upload is still in progress.",
  "僅限網站擁有者。": "Only the site owner can access this feature.",
  "找不到此功能。": "Feature not found.",
  "拒絕跨網站請求。": "Cross-site request denied.",
  "儲存尚未啟用。": "Storage is not configured.",
  "找不到頁面。": "Page not found.",
  "暫時無法處理，請稍後再試。": "Unable to process the request. Please try again later.",
  "連線失敗，請稍後再試。": "Connection failed. Please try again later.",
  "連結已複製。": "Link copied.",
  "已選取連結，請使用 Ctrl+C 或裝置的複製功能。": "The link is selected. Press Ctrl+C or use your device copy function.",
  "隱藏": "Hide ",
  "顯示": "Show ",
  "顯示下載密碼": "Show download password",
  "上傳中": "Uploading",
  "上傳失敗。": "Upload failed.",
  "網路連線中斷。": "Network connection interrupted.",
  "上傳已取消。": "Upload cancelled.",
  "，": ", ",
  "尚未選擇檔案。": "No file selected.",
  "已移除選取的檔案。": "Selected file removed.",
  "請選擇一個 1 byte 至 25 MiB 的檔案。": "Select one file from 1 byte to 25 MiB.",
  "密碼至少 8 個字元，或留空。": "Use a password of at least 8 characters or leave it blank.",
  "請確認你有權傳送所選檔案。": "Confirm that you have permission to share the selected file.",
  "正在加密檔案，請稍候。": "Encrypting the file. Please wait.",
  "檔案名稱太長。": "The filename is too long.",
  "到期時間：": "Expires: ",
  "。下載上限：": ". Download limit: ",
  " 次。": " download(s). ",
  "請另行告知收件者密碼。": "Share the password with the recipient separately.",
  "此連結未加設密碼，請勿公開分享。": "This link has no password. Do not share it publicly.",
  "上傳成功，已產生下載與刪除連結。": "Upload complete. Download and deletion links are ready.",
  "下載連結不完整，請向寄件者索取完整連結。": "The download link is incomplete. Ask the sender for the complete link.",
  "正在檢查傳送。": "Checking the transfer.",
  "加密檔案：": "Encrypted file: ",
  " MiB；剩餘 ": " MiB; remaining: ",
  " 次下載；到期：": " download(s); expires: ",
  "。": ". ",
  "已找到傳送。": "Transfer found. ",
  "需要密碼。": "A password is required.",
  "請輸入寄件者提供的密碼。": "Enter the password provided by the sender.",
  "正在驗證連結。": "Verifying the link.",
  "下載大小不符。": "Download size does not match.",
  "下載加密檔案": "Downloading encrypted file",
  "下載不完整。": "Download incomplete.",
  "正在解密檔案。": "Decrypting the file.",
  "檔案格式無效。": "Invalid file format.",
  "儲存檔案：": "Save file: ",
  "剩餘 ": "Remaining: ",
  " 次下載。請先儲存檔案再離開此頁。": " download(s). Save the file before leaving this page.",
  "已解密完成，請按儲存檔案。": "Decryption complete. Select Save file.",
  "解密失敗。": "Decryption failed.",
  "刪除連結不完整。": "The deletion link is incomplete.",
  "請勾選確認刪除。": "Select the checkbox to confirm deletion.",
  "已永久刪除檔案及下載連結。": "The file and download link have been permanently deleted.",
  "目前 ": "Current: ",
  " 筆傳送，共 ": " transfer(s), total ",
  " MiB / 2048 MiB；今日已建立 ": " MiB / 2048 MiB; uploads today: ",
  " / 40 筆。": " / 40.",
  "已更新用量。": "Usage updated.",
  "已清除過期、用完下載次數及未完成的傳送。": "Expired, exhausted and incomplete transfers have been cleaned up.",
  "傳送檔案": "Send a file",
  "接收檔案": "Receive a file",
  "刪除傳送": "Delete transfer",
  "擁有者管理": "Owner dashboard",
  "測試站：一次傳送一個檔案，最大 25 MiB。請勿上傳重要、敏感或未經授權的檔案。檔案到期或下載次數用完後無法下載。": "Test service: send one file at a time, up to 25 MiB. Do not upload important, sensitive or unauthorized files. Files are unavailable when the expiry or download limit is reached.",
  "選擇檔案（必填）": "Choose file (required)",
  "任意檔案類型；請選擇不超過 25 MiB 的單一檔案。若有多個檔案，可先壓縮成 ZIP。": "Any file type; choose one file up to 25 MiB. For multiple files, create a ZIP archive first.",
  "移除已選檔案": "Remove selected file",
  "傳送設定": "Transfer settings",
  "保存時間": "Expiry",
  "1 小時": "1 hour",
  "24 小時": "24 hours",
  "7 天": "7 days",
  "下載次數上限": "Download limit",
  "1 次": "1 download",
  "5 次": "5 downloads",
  "10 次": "10 downloads",
  "下載密碼（選填）": "Download password (optional)",
  "下載密碼": "Download password",
  "至少 8 個字元。若不設定，任何取得完整下載連結的人都能下載。": "Use at least 8 characters. Without a password, anyone with the complete download link can download.",
  "我有權分享此檔案，並了解這是短期測試服務。": "I have permission to share this file and understand that this is a temporary test service.",
  "加密並上傳": "Encrypt and upload",
  "檔案上傳進度": "Upload progress",
  "傳送已建立": "Transfer created",
  "分享給收件者的下載連結": "Download link for the recipient",
  "複製下載連結": "Copy download link",
  "僅供寄件者保留的刪除連結": "Deletion link (sender only)",
  "請勿將此連結交給收件者。重新整理後無法取回。": "Do not share this link with the recipient. It cannot be recovered after reloading.",
  "複製刪除連結": "Copy deletion link",
  "下載前將檢查傳送連結。": "The transfer link will be checked before downloading.",
  "下載請求成功後即扣除一次下載額度，即使連線中斷也可能不退還。": "A successful download request consumes one download, even if the connection later fails.",
  "下載並解密": "Download and decrypt",
  "檔案下載進度": "Download progress",
  "儲存到裝置": "Save to device",
  "儲存檔案": "Save file",
  "只有持有刪除連結的人才能執行此操作。刪除後無法還原。": "Only someone with the deletion link can perform this action. Deletion cannot be undone.",
  "我確定要永久刪除此傳送。": "I confirm that I want to permanently delete this transfer.",
  "永久刪除檔案": "Permanently delete file",
  "儲存與用量": "Storage and usage",
  "正在查詢。": "Loading usage.",
  "上限為 2 GiB、100 筆同時有效或尚未清理的傳送、每日 40 筆。依預估費率，2 GiB 檔案儲存加基本費約 32.5 點/月（未計少量資料庫與流量）。公開網站流量可能超額，這不是帳單保證。": "Limits: 2 GiB, 100 retained transfers, and 40 uploads per day. At estimated rates, 2 GiB of file storage plus the base fee is about 32.5 credits per month, excluding database storage and traffic. Public traffic can exceed the expected allowance; this is not a billing guarantee.",
  "重新整理用量": "Refresh usage",
  "清除過期傳送": "Clean up expired transfers",
  "公開傳送": "Public transfers",
  "訪客不需登入即可上傳，不能列出或瀏覽其他傳送的檔案。": "Visitors can upload without signing in and cannot list or browse other transfers.",
  "登出 ChatGPT": "Sign out of ChatGPT",
  "此頁僅限網站擁有者。訪客上傳不需要登入。": "This page is for the site owner only. Visitors do not need to sign in to upload.",
  "使用 ChatGPT 登入": "Sign in with ChatGPT",
  "送件匣 Send Lab": "Send Lab",
  "送件匣 · Send Lab": "Send Lab",
  "跳至主要內容": "Skip to main content",
  "主要導覽": "Main navigation",
  "此工具需要 JavaScript 及瀏覽器加密功能。": "This tool requires JavaScript and browser cryptography support.",
  "安全性、隱私與取用限制": "Security, privacy and access limits",
  "檔案名稱與內容在瀏覽器內使用 AES-GCM 加密，密鑰留在網址片段，不傳給伺服器。密碼另參與金鑰衍生。檔案大小、期限、下載次數與驗證值會存於伺服器。這是實驗性工具，未經獨立資安稽核，傳送內容不會接受防毒掃描，請勿傳送敏感檔案或開啟不可信任的檔案。": "Filenames and contents are encrypted in the browser with AES-GCM. The secret stays in the URL fragment and is not sent to the server. Optional passwords also contribute to key derivation. File sizes, expiry, download counts and verification values are stored on the server. This experimental tool has not been independently audited and does not scan files for malware. Do not transfer sensitive files or open untrusted files.",
  "下載期限以及次數上限即時生效；過期物件在清理工作或下一次上傳時刪除。本站不公開檔案清單、沒有第三方追蹤工具。任何訪客皆可上傳，網站擁有者可查看用量及清理過期檔案。": "Expiry and download limits apply immediately. Expired objects are deleted during cleanup or the next upload. There is no public file listing or third-party tracking. Anyone can upload; the owner can view usage and clean up expired files.",
  "測試版 v0.3 · 依 WCAG 2.2 AA 設計，實際輔助技術相容性仍須測試。": "Beta v0.3. Designed toward WCAG 2.2 AA; assistive technology compatibility still needs testing.",
  "原始碼（GitHub）": "Source code (GitHub)",
  "語言": "Language",
  "套用語言": "Apply language",
  "使用瀏覽器語言": "Browser default",
  "變更語言會重新載入頁面；請先保存下載或刪除連結。": "Changing language reloads the page. Save download or deletion links first."
};

const TRANSLATE_RE=new RegExp(Object.keys(EN).sort((a,b)=>b.length-a.length).map(x=>x.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('|'),'g');
function localize(text,lang){return lang==='en'?text.replace(TRANSLATE_RE,x=>EN[x]):text}
function languagePreference(req){return (req.headers.get('cookie')||'').match(/(?:^|;\s*)sendlab_lang=(en|zh-Hant-TW)(?:;|$)/)?.[1]||'auto'}
function chooseLanguage(req){
 const stored=languagePreference(req)==='auto'?null:languagePreference(req);
 if(stored)return stored;
 const accepted=(req.headers.get('accept-language')||'').split(',').map((v,i)=>{
   const [tag,...params]=v.trim().split(';');const q=params.find(p=>p.trim().startsWith('q='));return {tag:tag.toLowerCase(),q:q?Number(q.trim().slice(2)):1,i};
 }).filter(x=>x.q>0&&x.q<=1).sort((a,b)=>b.q-a.q||a.i-b.i);
 for(const {tag} of accepted){
   if(tag==='en'||tag.startsWith('en-'))return 'en';
   if(tag==='zh'||tag.startsWith('zh-hant')||/^zh-(tw|hk|mo)(-|$)/.test(tag))return 'zh-Hant-TW';
 }
 return 'en';
}

const CSS=`*{box-sizing:border-box}html{color-scheme:light dark}body{margin:0;background:#f2f5f8;color:#10243b;font:1rem/1.65 system-ui,-apple-system,BlinkMacSystemFont,"Noto Sans TC",sans-serif}header,footer,main{width:min(100% - 2rem,48rem);margin-inline:auto}header{padding-block:1.6rem .5rem}main{background:#fff;border:1px solid #8594a7;border-radius:1rem;padding:clamp(1rem,4vw,2.2rem);margin-block:1rem 2rem}footer{padding-bottom:2rem;color:#354860}h1,h2{line-height:1.25}h1{font-size:clamp(1.65rem,5vw,2.35rem);margin-top:0}h2{font-size:1.25rem}nav{display:flex;flex-wrap:wrap;gap:.4rem 1.2rem}nav a{display:inline-flex;align-items:center;min-height:44px}a{color:#004b97;text-decoration:underline;text-underline-offset:.18em}label{display:block;font-weight:650;margin-top:1rem}input:not([type=checkbox]),select{font:inherit;width:100%;max-width:100%;border:1.5px solid #5b6e85;border-radius:.4rem;padding:.65rem;background:#fff;color:#10243b;min-height:44px}input[type=checkbox]{width:1.2rem;height:1.2rem;vertical-align:middle;margin-right:.35rem;accent-color:#145c8c}input[type=file]{padding:.45rem}input::file-selector-button{font:inherit;min-height:36px;padding:.3rem .6rem;border:1px solid #5b6e85;border-radius:.3rem}button,.button{display:inline-flex;align-items:center;justify-content:center;min-height:44px;font:inherit;font-weight:650;border-radius:.45rem;border:1.5px solid #12436b;padding:.65rem 1.1rem;background:#145c8c;color:#fff;cursor:pointer;max-width:100%;text-align:center}.secondary{background:#fff;color:#12436b}.danger{background:#8f2028;border-color:#8f2028}button:disabled{opacity:.75;cursor:wait}.actions{display:flex;gap:.65rem;flex-wrap:wrap;align-items:center;margin-top:1rem}.hint{color:#354860;margin:.3rem 0 .7rem}.notice{border-left:4px solid #145c8c;background:#edf5ff;padding:.7rem 1rem}.error{color:#9c1625;font-weight:650;white-space:pre-wrap}.status{color:#173f52;min-height:1.5em;margin:1rem 0;overflow-wrap:anywhere}.result{border-top:1px solid #8594a7;margin-top:1.4rem;padding-top:1rem}progress{width:100%;height:1rem;accent-color:#145c8c}fieldset{margin:1.2rem 0;border:1px solid #8594a7;border-radius:.4rem;padding:0 1rem 1rem;min-width:0}legend{font-weight:650}summary{cursor:pointer;min-height:44px;padding:.55rem 0}dt{font-weight:650}dd{margin-left:0;margin-bottom:.7rem}.skip{position:absolute;top:-10rem;left:.5rem;padding:.7rem 1rem;background:#fff;z-index:3}.skip:focus{top:.5rem}:focus-visible{outline:3px solid #ac3600;outline-offset:3px}[hidden]{display:none!important}p,dd,li{overflow-wrap:anywhere}@media(prefers-color-scheme:dark){body{background:#111b28;color:#e8eef6}main{background:#192635;border-color:#91a6bd}footer,.hint{color:#c2d0e0}a{color:#a8d5ff}.notice{background:#233954;border-color:#74b9ed}input:not([type=checkbox]),select{background:#12202f;color:#eef4fc;border-color:#a4bbd2}.secondary{background:#192635;color:#d6eaff;border-color:#a4bbd2}.status{color:#bde7ef}.error{color:#ffb9be}.skip{background:#192635}:focus-visible{outline-color:#ffbe83}}@media(forced-colors:active){button,.button,input,select{border:2px solid ButtonText}:focus-visible{outline:3px solid Highlight}}`;
const CLIENT=String.raw`
const $=id=>document.getElementById(id), enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true}), route=document.body.dataset.route,isOwner=document.body.dataset.owner==='1';
const B64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const un64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),x=>x.charCodeAt(0));
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const hash=async s=>B64(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const tok=/^[A-Za-z0-9_-]{43}$/,idre=/^[A-Za-z0-9_-]{32}$/;
const frag=location.hash.slice(1).split('.');
let metadata=null, savedUrl=null,reqActive=false;
$('language-form').addEventListener('submit',e=>{
 e.preventDefault();if(reqActive)return;
 const value=$('language').value;
 document.cookie=value==='auto'?'sendlab_lang=; Max-Age=0; Path=/; SameSite=Lax; Secure':'sendlab_lang='+value+'; Max-Age=31536000; Path=/; SameSite=Lax; Secure';
 location.reload();
});
function status(s){$('status').textContent=s}
function fail(s,field){$('error').textContent=s;status('');if(field){field.setAttribute('aria-invalid','true');field.setAttribute('aria-describedby',((field.dataset.help||field.getAttribute('aria-describedby')||'')+' error').trim());field.focus()}else $('error').focus()}
function resetError(){$('error').textContent='';document.querySelectorAll('[aria-invalid=true]').forEach(e=>{e.removeAttribute('aria-invalid');if(e.dataset.help)e.setAttribute('aria-describedby',e.dataset.help);else e.removeAttribute('aria-describedby')})}
function show(id){$(id).hidden=false}
function toggleBusy(b){reqActive=b;document.querySelectorAll('[data-busy]').forEach(x=>{x.disabled=b});}
async function jfetch(url,init){let r=await fetch(url,init);if(!r.ok){let m;try{m=(await r.json()).error}catch{}throw new Error(m||'連線失敗，請稍後再試。')}return r.json()}
async function derive(secret,salt,pwd){
 const base=await crypto.subtle.importKey('raw',enc.encode(secret+':'+pwd),'PBKDF2',false,['deriveBits']);
 const bits=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:200000,hash:'SHA-256'},base,512));
 return {key:await crypto.subtle.importKey('raw',bits.slice(0,32),'AES-GCM',false,['encrypt','decrypt']),proof:B64(bits.slice(32))};
}
function progress(value,label){const bar=$('progress');bar.hidden=false;bar.value=value;const rounded=Math.floor(value/10)*10;if(bar.dataset.last!==String(rounded)||value===100){bar.dataset.last=String(rounded);status(label+' '+rounded+'%')}}
function copyField(field){const f=$(field);return navigator.clipboard.writeText(f.value).then(()=>status('連結已複製。')).catch(()=>{f.focus();f.select();status('已選取連結，請使用 Ctrl+C 或裝置的複製功能。')})}
document.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click',()=>copyField(b.dataset.copy)));
document.querySelectorAll('[data-show]').forEach(b=>b.addEventListener('click',()=>{const f=$(b.dataset.show);const reveal=f.type==='password';f.type=reveal?'text':'password';b.textContent=(reveal?'隱藏':'顯示')+b.dataset.showLabel;b.setAttribute('aria-pressed',String(reveal))}));
function textDate(t){return new Date(t).toLocaleString(document.documentElement.lang,{dateStyle:'medium',timeStyle:'short'})}
function uploadBytes(bytes,h){return new Promise((resolve,reject)=>{
 const xhr=new XMLHttpRequest();xhr.open('POST','/api/upload');xhr.responseType='json';Object.entries(h).forEach(([k,v])=>xhr.setRequestHeader(k,v));
 xhr.upload.onprogress=e=>{if(e.lengthComputable)progress(Math.floor(e.loaded/e.total*100),'上傳中')};
 xhr.onload=()=>xhr.status===201?resolve(xhr.response):reject(new Error(xhr.response?.error||'上傳失敗。'));
 xhr.onerror=()=>reject(new Error('網路連線中斷。'));xhr.onabort=()=>reject(new Error('上傳已取消。'));xhr.send(bytes);
})}
if(route==='/'){
 const file=$('file'),pwd=$('password');
 file.addEventListener('change',()=>{$('file-detail').textContent=file.files.length?file.files[0].name+'，'+(file.files[0].size/1048576).toFixed(2)+' MiB':'尚未選擇檔案。';status($('file-detail').textContent);resetError()});
 $('clear-file').addEventListener('click',()=>{file.value='';$('file-detail').textContent='尚未選擇檔案。';status('已移除選取的檔案。');file.focus()});
 $('send-form').addEventListener('submit',async e=>{
 e.preventDefault();if(reqActive)return;resetError();const f=file.files[0];
 if(!f||f.size===0||f.size>25*1048576)return fail('請選擇一個 1 byte 至 25 MiB 的檔案。',file);
 if(pwd.value&&pwd.value.length<8)return fail('密碼至少 8 個字元，或留空。',pwd);
 if(!$('terms').checked)return fail('請確認你有權傳送所選檔案。',$('terms'));
 toggleBusy(true);$('result').hidden=true;status('正在加密檔案，請稍候。');
 try{
 const secret=B64(rnd(32)),del=B64(rnd(32)),salt=rnd(16),iv=rnd(12);
 const {key,proof}=await derive(secret,salt,pwd.value);
 const name=enc.encode(JSON.stringify({name:f.name.slice(0,200)}));if(name.length>900)throw new Error('檔案名稱太長。');
 const plain=new Uint8Array(4+name.length+f.size);new DataView(plain.buffer).setUint32(0,name.length);plain.set(name,4);plain.set(new Uint8Array(await f.arrayBuffer()),4+name.length);
 const cipher=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,plain));const blob=new Uint8Array(iv.length+cipher.length);blob.set(iv);blob.set(cipher,iv.length);
 progress(0,'上傳中');
 const r=await uploadBytes(blob,{'Content-Type':'application/octet-stream','X-Blob-Size':String(blob.length),'X-Hours':$('expiry').value,'X-Downloads':$('downloads').value,'X-Salt':B64(salt),'X-Proof':await hash(proof),'X-Delete-Hash':await hash(del),'X-Password':pwd.value?'1':'0'});
 $('share-url').value=location.origin+'/receive#'+r.id+'.'+secret;
 $('manage-url').value=location.origin+'/manage#'+r.id+'.'+del;
 $('result-detail').textContent='到期時間：'+textDate(r.expires)+'。下載上限：'+$('downloads').value+' 次。'+(pwd.value?'請另行告知收件者密碼。':'此連結未加設密碼，請勿公開分享。');
 pwd.value='';file.value='';$('file-detail').textContent='尚未選擇檔案。';show('result');status('上傳成功，已產生下載與刪除連結。');$('result-title').focus();
 }catch(err){fail(err.message||'上傳失敗。')}finally{toggleBusy(false);$('progress').hidden=true}
 });
}
if(route==='/receive'){
 if(!idre.test(frag[0]||'')||!tok.test(frag[1]||''))fail('下載連結不完整，請向寄件者索取完整連結。');
 else {
 status('正在檢查傳送。');
 jfetch('/api/meta/'+frag[0]).then(m=>{metadata=m;$('receive-details').textContent='加密檔案：'+(m.size/1048576).toFixed(2)+' MiB；剩餘 '+m.remaining+' 次下載；到期：'+textDate(m.expires)+'。';$('pw-group').hidden=!m.password;$('receive-password').required=!!m.password;show('receive-form');status('已找到傳送。'+(m.password?'需要密碼。':''))}).catch(e=>fail(e.message));
 }
 $('receive-form').addEventListener('submit',async e=>{
 e.preventDefault();if(reqActive||!metadata)return;resetError();
 const pf=$('receive-password');if(metadata.password&&!pf.value)return fail('請輸入寄件者提供的密碼。',pf);
 toggleBusy(true);$('save-result').hidden=true;status('正在驗證連結。');
 try{
 const {key,proof}=await derive(frag[1],un64(metadata.salt),metadata.password?pf.value:'');
 const res=await fetch('/api/download/'+frag[0],{method:'POST',headers:{'X-Proof':proof}});
 if(!res.ok){const body=await res.json();if(res.status===403&&metadata.password){fail(body.error,pf);return}throw new Error(body.error)}
 const total=metadata.size, reader=res.body.getReader(), data=new Uint8Array(total);let p=0;
 while(true){const {done,value}=await reader.read();if(done)break;if(p+value.byteLength>total){await reader.cancel();throw new Error('下載大小不符。')}data.set(value,p);p+=value.byteLength;progress(Math.floor(p/total*100),'下載加密檔案')}
 if(p!==total)throw new Error('下載不完整。');
 status('正在解密檔案。');const plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:data.slice(0,12)},key,data.slice(12)));const n=new DataView(plain.buffer).getUint32(0);
 if(n>900||4+n>=plain.length)throw new Error('檔案格式無效。');
 let name=JSON.parse(dec.decode(plain.slice(4,4+n))).name;name=String(name||'download.bin').replace(/[\\/\x00-\x1f\x7f]/g,'_');if(name==='.'||name==='..')name='download.bin';
 if(savedUrl)URL.revokeObjectURL(savedUrl);savedUrl=URL.createObjectURL(new Blob([plain.slice(4+n)],{type:'application/octet-stream'}));$('save-file').href=savedUrl;$('save-file').download=name;$('save-file').textContent='儲存檔案：'+name;
 $('save-note').textContent='剩餘 '+res.headers.get('X-Remaining')+' 次下載。請先儲存檔案再離開此頁。';pf.value='';show('save-result');status('已解密完成，請按儲存檔案。');$('save-file').focus();
 }catch(err){fail(err.message||'解密失敗。')}finally{toggleBusy(false);$('progress').hidden=true}
 });
}
if(route==='/manage'){
 if(!idre.test(frag[0]||'')||!tok.test(frag[1]||'')){fail('刪除連結不完整。');$('delete-form').hidden=true}
 $('delete-form').addEventListener('submit',async e=>{e.preventDefault();if(reqActive)return;resetError();if(!$('confirm').checked)return fail('請勾選確認刪除。',$('confirm'));toggleBusy(true);try{await jfetch('/api/delete/'+frag[0],{method:'POST',headers:{'X-Delete':frag[1]}});$('delete-form').hidden=true;status('已永久刪除檔案及下載連結。');$('status').focus()}catch(err){fail(err.message)}finally{toggleBusy(false)}});
}
if(route==='/owner'&&isOwner){
 const stats=async()=>{const r=await jfetch('/api/admin/stats');$('stats').textContent='目前 '+r.count+' 筆傳送，共 '+(r.bytes/1048576).toFixed(2)+' MiB / 2048 MiB；今日已建立 '+r.today+' / 40 筆。';status('已更新用量。')};
 stats().catch(e=>fail(e.message));
 $('refresh').onclick=()=>stats().catch(e=>fail(e.message));
 $('cleanup').onclick=async()=>{resetError();try{await jfetch('/api/admin/cleanup',{method:'POST'});await stats();status('已清除過期、用完下載次數及未完成的傳送。')}catch(e){fail(e.message)}};
}
window.addEventListener('pagehide',()=>{if(savedUrl)URL.revokeObjectURL(savedUrl)});
`;
function page(path,isOwner,lang,preference){
 const nonce=random(16);
 let title,body;
 if(path==='/'){
 title='傳送檔案';
 body=`<p class="notice">測試站：一次傳送一個檔案，最大 25 MiB。請勿上傳重要、敏感或未經授權的檔案。檔案到期或下載次數用完後無法下載。</p>
 <form id="send-form" novalidate>
 <label for="file">選擇檔案（必填）</label><input id="file" type="file" required aria-describedby="file-help file-detail" data-help="file-help file-detail"><p id="file-help" class="hint">任意檔案類型；請選擇不超過 25 MiB 的單一檔案。若有多個檔案，可先壓縮成 ZIP。</p><p id="file-detail">尚未選擇檔案。</p><button type="button" class="secondary" id="clear-file">移除已選檔案</button>
 <fieldset><legend>傳送設定</legend><label for="expiry">保存時間</label><select id="expiry"><option value="1">1 小時</option><option value="24" selected>24 小時</option><option value="168">7 天</option></select><label for="downloads">下載次數上限</label><select id="downloads"><option value="1" selected>1 次</option><option value="5">5 次</option><option value="10">10 次</option></select><label for="password">下載密碼（選填）</label><input id="password" type="password" autocomplete="new-password" maxlength="128" aria-describedby="password-help" data-help="password-help"><p id="password-help" class="hint">至少 8 個字元。若不設定，任何取得完整下載連結的人都能下載。</p><button type="button" data-show="password" data-show-label="下載密碼" aria-pressed="false" class="secondary">顯示下載密碼</button></fieldset>
 <label><input type="checkbox" id="terms" required> 我有權分享此檔案，並了解這是短期測試服務。</label>
 <div class="actions"><button type="submit" data-busy>加密並上傳</button></div></form>
 <progress id="progress" max="100" value="0" aria-label="檔案上傳進度" hidden></progress>
 <div id="result" class="result" hidden><h2 id="result-title" tabindex="-1">傳送已建立</h2><p id="result-detail"></p><label for="share-url">分享給收件者的下載連結</label><input id="share-url" readonly><button class="secondary" data-copy="share-url">複製下載連結</button><label for="manage-url">僅供寄件者保留的刪除連結</label><input id="manage-url" readonly aria-describedby="delete-help"><p class="hint" id="delete-help">請勿將此連結交給收件者。重新整理後無法取回。</p><button class="secondary" data-copy="manage-url">複製刪除連結</button></div>`;
 }else if(path==='/receive'){
 title='接收檔案';
 body=`<p id="receive-details">下載前將檢查傳送連結。</p><form id="receive-form" hidden novalidate><div id="pw-group" hidden><label for="receive-password">下載密碼</label><input id="receive-password" type="password" autocomplete="current-password" maxlength="128"><button class="secondary" type="button" data-show="receive-password" data-show-label="下載密碼" aria-pressed="false">顯示下載密碼</button></div><p class="hint">下載請求成功後即扣除一次下載額度，即使連線中斷也可能不退還。</p><div class="actions"><button type="submit" data-busy>下載並解密</button></div></form><progress id="progress" max="100" value="0" aria-label="檔案下載進度" hidden></progress><div id="save-result" class="result" hidden><h2>儲存到裝置</h2><p id="save-note"></p><a id="save-file" class="button" href="#">儲存檔案</a></div>`;
 }else if(path==='/manage'){
 title='刪除傳送';body=`<p>只有持有刪除連結的人才能執行此操作。刪除後無法還原。</p><form id="delete-form" novalidate><label><input type="checkbox" id="confirm" required> 我確定要永久刪除此傳送。</label><div class="actions"><button class="danger" data-busy type="submit">永久刪除檔案</button></div></form>`;
 }else{
 title='擁有者管理';
 body=isOwner?`<h2>儲存與用量</h2><p id="stats">正在查詢。</p><p>上限為 2 GiB、100 筆同時有效或尚未清理的傳送、每日 40 筆。依預估費率，2 GiB 檔案儲存加基本費約 32.5 點/月（未計少量資料庫與流量）。公開網站流量可能超額，這不是帳單保證。</p><div class="actions"><button class="secondary" id="refresh">重新整理用量</button><button class="secondary" id="cleanup">清除過期傳送</button></div><h2>公開傳送</h2><p>訪客不需登入即可上傳，不能列出或瀏覽其他傳送的檔案。</p><p><a href="/signout-with-chatgpt?return_to=/owner" target="_top">登出 ChatGPT</a></p>`:`<p>此頁僅限網站擁有者。訪客上傳不需要登入。</p><a class="button" href="/signin-with-chatgpt?return_to=/owner" target="_top">使用 ChatGPT 登入</a>`;
 }
 const markup=`<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}｜送件匣 Send Lab</title><style nonce="${nonce}">${CSS}</style></head><body data-route="${path}" data-owner="${isOwner?'1':'0'}"><a class="skip" href="#main">跳至主要內容</a><header><strong>送件匣 · Send Lab</strong><nav aria-label="主要導覽"><a href="/" ${path==='/'?'aria-current="page"':''}>傳送檔案</a><a href="/owner" ${path==='/owner'?'aria-current="page"':''}>擁有者管理</a></nav><form id="language-form"><label for="language">語言</label><select id="language" aria-describedby="language-help"><option value="auto" ${preference==='auto'?'selected':''}>使用瀏覽器語言</option><option value="en" lang="en" ${preference==='en'?'selected':''}>English</option><option value="zh-Hant-TW" lang="zh-Hant-TW" ${preference==='zh-Hant-TW'?'selected':''}>繁體中文</option></select><div class="actions"><button type="submit" class="secondary" data-busy>套用語言</button></div><p id="language-help" class="hint">變更語言會重新載入頁面；請先保存下載或刪除連結。</p></form></header><main id="main" tabindex="-1"><h1>${title}</h1><noscript><p>此工具需要 JavaScript 及瀏覽器加密功能。</p></noscript>${body}<p id="error" class="error" role="alert" tabindex="-1"></p><p id="status" class="status" role="status" tabindex="-1"></p></main><footer><details><summary>安全性、隱私與取用限制</summary><p>檔案名稱與內容在瀏覽器內使用 AES-GCM 加密，密鑰留在網址片段，不傳給伺服器。密碼另參與金鑰衍生。檔案大小、期限、下載次數與驗證值會存於伺服器。這是實驗性工具，未經獨立資安稽核，傳送內容不會接受防毒掃描，請勿傳送敏感檔案或開啟不可信任的檔案。</p><p>下載期限以及次數上限即時生效；過期物件在清理工作或下一次上傳時刪除。本站不公開檔案清單、沒有第三方追蹤工具。任何訪客皆可上傳，網站擁有者可查看用量及清理過期檔案。</p></details><p>測試版 v0.3 · 依 WCAG 2.2 AA 設計，實際輔助技術相容性仍須測試。</p><p><a href="https://github.com/keyang556/SendLab">原始碼（GitHub）</a></p></footer>`;
 const html=localize(markup,lang)+'<script nonce="'+nonce+'">'+localize(CLIENT,lang)+'</script></body></html>';
 return new Response(html,{headers:{...headers,'Content-Type':'text/html; charset=utf-8','Content-Language':lang,'Vary':'Accept-Language, Cookie','Content-Security-Policy':"default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"}});
}

import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {Script} from 'node:vm';
import worker from '../worker/index.js';
const b64=x=>Buffer.from(x).toString('base64url'), random=n=>b64(crypto.getRandomValues(new Uint8Array(n)));
const hash=async s=>b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));
async function derive(secret,salt,pw){
 const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret+':'+pw),'PBKDF2',false,['deriveBits']);
 const bits=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:200000,hash:'SHA-256'},k,512));
 return {key:await crypto.subtle.importKey('raw',bits.slice(0,32),'AES-GCM',false,['encrypt','decrypt']),proof:b64(bits.slice(32))};
}
function fixture(){
 const db=new DatabaseSync(':memory:');db.exec(readFileSync(new URL('../drizzle/0000_send.sql',import.meta.url),'utf8'));
 const objs=new Map();
 const env={OWNER_EMAIL:'owner@example.test',DB:{prepare(sql){let args=[];return{bind(...v){args=v;return this},async first(){return db.prepare(sql).get(...args)??null},async all(){return{results:db.prepare(sql).all(...args)}},async run(){let r=db.prepare(sql).run(...args);return{meta:{changes:Number(r.changes)}}}}},async batch(stmts){return Promise.all(stmts.map(x=>x.run()))}},BUCKET:{async put(id,data){objs.set(id,new Uint8Array(data))},async get(id){let d=objs.get(id);return d?{size:d.length,body:new Response(d).body}:null},async delete(id){objs.delete(id)}}};
 const request=(path,init={})=>worker.fetch(new Request('https://send.example.test'+path,init),env,{waitUntil(){}});
 const admin={'oai-authenticated-user-email':'owner@example.test','oai-authenticated-user-id':'owner'};
 return {db,objs,request,admin};
}
async function send(f,remaining=1,password='test-password'){
 const file=new TextEncoder().encode('hello transfer'),salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),secret=random(32),del=random(32),d=await derive(secret,salt,password),name=new TextEncoder().encode(JSON.stringify({name:'測試.txt'}));
 const plain=new Uint8Array(4+name.length+file.length);new DataView(plain.buffer).setUint32(0,name.length);plain.set(name,4);plain.set(file,4+name.length);
 const cipher=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},d.key,plain));const blob=new Uint8Array(12+cipher.length);blob.set(iv);blob.set(cipher,12);
 const h={'Content-Type':'application/octet-stream','X-Blob-Size':String(blob.length),'X-Hours':'1','X-Downloads':String(remaining),'X-Salt':b64(salt),'X-Proof':await hash(d.proof),'X-Delete-Hash':await hash(del),'X-Password':password?'1':'0'};
 const r=await f.request('/api/upload',{method:'POST',headers:h,body:blob});return {r,secret,del,d,salt,plain,blob,h}
}
test('all pages have language, headings, labelled controls and parseable client code',async()=>{
 const f=fixture();for(const path of ['/','/receive','/manage','/owner']){
 const r=await f.request(path,{headers:{...f.admin,"Accept-Language":"zh-TW"}});assert.equal(r.status,200);const h=await r.text();assert.match(h,/<html lang="zh-Hant-TW">/);assert.doesNotMatch(h,/訪客邀請碼|create-invite|X-Invite/);assert.equal((h.match(/<h1>/g)||[]).length,1);assert.match(h,/href="#main"/);
 const js=h.match(/<script nonce="[^"]+">([\s\S]+)<\/script>/)[1];new Script(js);
 for(const [,id] of h.matchAll(/<(?:input|select)[^>]*\bid="([^"]+)"/g)){if(!h.includes('for="'+id+'"')) assert.match(h,new RegExp('<label[^>]*>[^<]*<input[^>]*id="'+id+'"'))}
 }
});
test('locale negotiation, complete English UI, override, and owner script',async()=>{
 const f=fixture();
 const cases=[['','','en'],['en-US,zh-TW;q=0.8','','en'],['zh-TW,en;q=0.8','','zh-Hant-TW'],['zh-HK','','zh-Hant-TW'],['fr-FR,zh-Hant;q=0.8','','zh-Hant-TW'],['zh-Hans-CN','','en'],['ja-JP','','en'],['zh-TW','sendlab_lang=en','en'],['en-US','sendlab_lang=zh-Hant-TW','zh-Hant-TW']];
 for(const [accept,cookie,expected] of cases){
  for(const path of ['/','/receive','/manage','/owner']){
   const res=await f.request(path,{headers:{...f.admin,'Accept-Language':accept,Cookie:cookie}});assert.equal(res.headers.get('Content-Language'),expected);
   const html=await res.text();assert.match(html,new RegExp('<html lang="'+expected+'">'));assert.match(html,/id="language"/);
   const script=html.match(/<script nonce="[^"]+">([\s\S]+)<\/script>/)[1];new Script(script);assert.match(script,/isOwner=document.body.dataset.owner/);
   if(expected==='en'){assert.doesNotMatch(html.replace('繁體中文',''),/[\u3400-\u9fff]/);assert.match(html,/Apply language/)}
   else assert.match(html,/套用語言/);
  }
 }
 const bad=await f.request('/api/meta/'+random(24),{headers:{'Accept-Language':'ja'}});assert.match((await bad.json()).error,/does not exist/);
 const zh=await f.request('/api/meta/'+random(24),{headers:{'Accept-Language':'zh-TW'}});assert.match((await zh.json()).error,/不存在/);
});
test('anonymous upload, encryption, passwords, download cap, no listing, cleanup',async()=>{
 const f=fixture();assert.equal((await f.request('/api/admin/stats')).status,403);assert.equal((await f.request('/api/admin/invite',{method:'POST'})).status,403);
 assert.equal((await f.request('/api/admin/invite',{method:'POST',headers:f.admin})).status,404);
 const s=await send(f);assert.equal(s.r.status,201);const {id}=await s.r.json();assert.equal(f.objs.size,1);assert.deepEqual(f.objs.get(id),s.blob);
 const info=await (await f.request('/api/meta/'+id)).json();assert.equal(info.remaining,1);assert.equal(info.password,1);assert.ok(!('proof'in info)&&!('name'in info));
 assert.equal((await f.request('/api/files')).status,404);assert.equal((await f.request('/api/meta/'+random(24))).status,404);
 assert.equal((await f.request('/api/download/'+id,{method:'POST',headers:{'X-Proof':random(32)}})).status,403);
 assert.equal((await (await f.request('/api/meta/'+id)).json()).remaining,1);
 const download=await f.request('/api/download/'+id,{method:'POST',headers:{'X-Proof':s.d.proof}});assert.equal(download.status,200);assert.equal(download.headers.get('X-Remaining'),'0');
 const bytes=new Uint8Array(await download.arrayBuffer());const plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},s.d.key,bytes.slice(12)));assert.deepEqual(plain,s.plain);
 assert.equal((await f.request('/api/download/'+id,{method:'POST',headers:{'X-Proof':s.d.proof}})).status,404);
 await f.request('/api/admin/cleanup',{method:'POST',headers:f.admin});assert.equal(f.objs.size,0);
});
test('delete capability, passwordless path, expired files, global limit and malformed bodies',async()=>{
 const f=fixture();
 const s=await send(f,5,'');assert.equal(s.r.status,201);const {id}=await s.r.json();
 assert.equal((await f.request('/api/delete/'+id,{method:'POST',headers:{'X-Delete':random(32)}})).status,403);
 assert.equal((await f.request('/api/delete/'+id,{method:'POST',headers:{'X-Delete':s.del}})).status,200);assert.equal(f.objs.size,0);
 const e=await send(f,5);const eid=(await e.r.json()).id;f.db.prepare('UPDATE transfers SET expires=0 WHERE id=?').run(eid);
 assert.equal((await f.request('/api/meta/'+eid)).status,404);await f.request('/api/admin/cleanup',{method:'POST',headers:f.admin});assert.equal(f.objs.size,0);
 f.db.prepare('UPDATE daily SET uploads=40').run();assert.equal((await send(f)).r.status,429);
});

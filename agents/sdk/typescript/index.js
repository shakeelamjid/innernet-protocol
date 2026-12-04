import { webcrypto } from 'node:crypto';
const c=webcrypto, b64=x=>Buffer.from(x).toString('base64'), bytes=x=>Buffer.from(x,'base64');
export const newToken=()=>Buffer.from(c.getRandomValues(new Uint8Array(32))).toString('base64url');
export const newKey=()=>b64(c.getRandomValues(new Uint8Array(32)));
export async function sha256(data){return Buffer.from(await c.subtle.digest('SHA-256',data)).toString('hex');}
export async function encrypt(data,key){const nonce=c.getRandomValues(new Uint8Array(12));const k=await c.subtle.importKey('raw',bytes(key),'AES-GCM',false,['encrypt']);return {alg:'A256GCM',nonce:b64(nonce),ciphertext:b64(await c.subtle.encrypt({name:'AES-GCM',iv:nonce},k,data))};}
export async function decrypt(envelope,key){const k=await c.subtle.importKey('raw',bytes(key),'AES-GCM',false,['decrypt']);return new Uint8Array(await c.subtle.decrypt({name:'AES-GCM',iv:bytes(envelope.nonce)},k,bytes(envelope.ciphertext)));}
export class Innernet {
 constructor({token,baseUrl='https://api.innernetcorp.com',signer,maxMicrousdc=10000,networks=[],treasuries={}}){Object.assign(this,{token,baseUrl:baseUrl.replace(/\/$/,''),signer,maxMicrousdc,networks,treasuries});}
 async request(path,method='GET',body,extra={}){return fetch(this.baseUrl+path,{method,redirect:'error',headers:{Authorization:'Bearer '+this.token,...(body===undefined?{}:{'Content-Type':'application/json'}),...extra},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(60000)});}
 async result(r){if(!r.ok)throw Error('INNERNET '+r.status+': '+await r.text());return r.json();}
 async services(){return this.result(await this.request('/v1/services'));}
 async call(op,body,idempotencyKey){if(!/^[a-z_]+$/.test(op)||!idempotencyKey)throw Error('Operation and idempotency key required');const headers={'Idempotency-Key':idempotencyKey};let r=await this.request('/v1/'+op,'POST',body,headers);if(r.status===402&&r.headers.has('payment-required')){const q=JSON.parse(bytes(r.headers.get('payment-required')).toString());const opts=q.accepts.filter(a=>a.scheme==='exact'&&Number(a.amount)>0&&Number(a.amount)<=this.maxMicrousdc&&this.networks.includes(a.network)&&this.treasuries[a.network]===a.payTo);if(!opts.length||!this.signer)throw Error('No authorized wallet payment option');const p=await this.signer({...q,accepts:opts});if(!opts.some(a=>canonical(a)===canonical(p.accepted))||canonical(p.resource)!==canonical(q.resource))throw Error('Unauthorized payment selection');headers['PAYMENT-SIGNATURE']=b64(JSON.stringify(p));r=await this.request('/v1/'+op,'POST',body,headers);}return this.result(r);}
 async read(id){return this.result(await this.request('/v1/objects/'+encodeURIComponent(id)));}
 async latest(kind,namespace,key){return this.result(await this.request('/v1/latest/'+[kind,namespace,key].map(encodeURIComponent).join('/')));}
 async revoke(id){return this.result(await this.request('/v1/objects/'+encodeURIComponent(id),'DELETE'));}
 async workflow(id){return this.result(await this.request('/v1/workflows/'+encodeURIComponent(id)));}
 async workflowAction(id,action,body,idempotencyKey){if(!['append','close','accept','complete','approve','reject','sign','check_in'].includes(action)||!idempotencyKey)throw Error('Invalid action or missing idempotency key');return this.result(await this.request('/v1/workflows/'+encodeURIComponent(id)+'/actions/'+action,'POST',body,{'Idempotency-Key':idempotencyKey}));}
 async resolveIdentity(id){return this.result(await this.request('/v1/identities/'+encodeURIComponent(id)));}
 async redeem(id,capability){return this.result(await this.request('/v1/redeem/'+encodeURIComponent(id),'POST',{}, {Authorization:'Bearer '+capability}));}
}
function canonical(o){if(o===null||typeof o!=='object')return JSON.stringify(o);if(Array.isArray(o))return '['+o.map(canonical).join(',')+']';return '{'+Object.keys(o).sort().map(k=>JSON.stringify(k)+':'+canonical(o[k])).join(',')+'}';}

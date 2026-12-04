import { webcrypto } from 'node:crypto';
const c=webcrypto, b64=x=>Buffer.from(x).toString('base64'), bytes=x=>Buffer.from(x,'base64');
export const newToken=()=>Buffer.from(c.getRandomValues(new Uint8Array(32))).toString('base64url');
export const newKey=()=>b64(c.getRandomValues(new Uint8Array(32)));
export async function sha256(data){return Buffer.from(await c.subtle.digest('SHA-256',data)).toString('hex');}
export async function encrypt(data,key){const nonce=c.getRandomValues(new Uint8Array(12));const k=await c.subtle.importKey('raw',bytes(key),'AES-GCM',false,['encrypt']);return {alg:'A256GCM',nonce:b64(nonce),ciphertext:b64(await c.subtle.encrypt({name:'AES-GCM',iv:nonce},k,data))};}
export async function decrypt(envelope,key){const k=await c.subtle.importKey('raw',bytes(key),'AES-GCM',false,['decrypt']);return new Uint8Array(await c.subtle.decrypt({name:'AES-GCM',iv:bytes(envelope.nonce)},k,bytes(envelope.ciphertext)));}
export const USDC_ASSETS=Object.freeze({"eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "eip155:137": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", "eip155:42161": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", "eip155:10": "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "eip155:43114": "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", "eip155:1": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"});
function allowed(a,max,networks,addresses){const asset=USDC_ASSETS[a.network];return !!asset&&a.scheme==='exact'&&typeof a.amount==='string'&&/^[0-9]+$/.test(a.amount)&&Number(a.amount)>0&&Number(a.amount)<=max&&networks.includes(a.network)&&addresses[a.network]===a.payTo&&typeof a.asset==='string'&&(a.network.startsWith('eip155:')?a.asset.toLowerCase()===asset.toLowerCase():a.asset===asset)&&(a.extra?.paymentFlow??'authorization')==='authorization';}
function checkQuote(q,url){if(q.x402Version!==2||q.resource?.url!==url)throw Error('Untrusted quote resource');}
export const x402Signer=client=>async quote=>client.createPaymentPayload(quote);
export const cdpSigner=(account,network)=>async quote=>{const i=quote.accepts.findIndex(a=>a.network===network);if(i<0)throw Error('No approved option for CDP account network');return account.signX402Payment(quote,i);};
export async function localWalletSigner({evmPrivateKey,solanaPrivateKey}={}){
 const {x402Client}=await import('@x402/core/client'); const client=new x402Client();
 if(evmPrivateKey){const {privateKeyToAccount}=await import('viem/accounts');const {ExactEvmScheme}=await import('@x402/evm/exact/client');client.register('eip155:*',new ExactEvmScheme(privateKeyToAccount(evmPrivateKey)));}
 if(solanaPrivateKey){const {createKeyPairSignerFromBytes}=await import('@solana/kit');const {base58}=await import('@scure/base');const {ExactSvmScheme}=await import('@x402/svm/exact/client');client.register('solana:*',new ExactSvmScheme(await createKeyPairSignerFromBytes(base58.decode(solanaPrivateKey))));}
 if(!evmPrivateKey&&!solanaPrivateKey)throw Error('At least one local wallet required');return x402Signer(client);
}
export class Innernet {
 constructor({token,baseUrl='https://innernetcorp.com/registry/agent-api',signer,maxMicrousdc=10000,networks=[],treasuries={},billing='x402'}){const url=new URL(baseUrl);if(url.username||url.password||!['/','/registry/agent-api','/registry/agent-api/'].includes(url.pathname)||url.search||url.hash||(url.protocol!=='https:'&&!(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname))))throw Error('HTTPS API origin required (HTTP loopback for tests only)');if(!['x402','credit'].includes(billing))throw Error('Invalid billing mode');Object.assign(this,{billing,token,baseUrl:baseUrl.replace(/\/$/,''),signer,maxMicrousdc,networks,treasuries});}
 async request(path,method='GET',body,extra={}){return fetch(this.baseUrl+path,{method,redirect:'error',headers:{Authorization:'Bearer '+this.token,...(body===undefined?{}:{'Content-Type':'application/json'}),...extra},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(60000)});}
 async result(r){if(!r.ok)throw Error('INNERNET '+r.status+': '+await r.text());return r.json();}
 async fundingOptions(){return this.result(await this.request('/v1/credits/funding-options'));}
 async topupStatus(idempotencyKey){return this.result(await this.request('/v1/credits/topups/'+encodeURIComponent(idempotencyKey)));}
 async fundCredits(amountMicrousdc,idempotencyKey){if(!Number.isSafeInteger(amountMicrousdc)||amountMicrousdc<1000000||amountMicrousdc>100000000||amountMicrousdc>this.maxMicrousdc||!idempotencyKey)throw Error('Explicit funding amount, idempotency key and sufficient spending limit required');const path='/v1/credits/topups',body={amount_microusdc:amountMicrousdc},h={'Idempotency-Key':idempotencyKey};let r=await this.request(path,'POST',body,h);if(r.status===402&&r.headers.has('payment-required')){const q=JSON.parse(bytes(r.headers.get('payment-required')).toString());checkQuote(q,this.baseUrl+path);const opts=q.accepts.filter(a=>allowed(a,this.maxMicrousdc,this.networks,this.treasuries)&&Number(a.amount)===amountMicrousdc);if(!opts.length||!this.signer)throw Error('No authorized funding payment');const p=await this.signer({...q,accepts:opts});if(!opts.some(a=>canonical(a)===canonical(p.accepted))||canonical(p.resource)!==canonical(q.resource))throw Error('Unauthorized funding payment');h['PAYMENT-SIGNATURE']=b64(JSON.stringify(p));r=await this.request(path,'POST',body,h);}return this.result(r);}
 async creditHistory(limit=50,before=0){if(!Number.isSafeInteger(limit)||limit<1||limit>100||!Number.isSafeInteger(before)||before<0)throw Error('Invalid pagination');return this.result(await this.request('/v1/credits/history?limit='+limit+'&before='+before));}
 async creditBalance(){return this.result(await this.request('/v1/credits'));}
 async agentCard(){return this.result(await this.request('/.well-known/agent-card.json'));}
 async a2aCall(op,body,idempotencyKey){const msg={jsonrpc:'2.0',id:c.randomUUID(),method:'message/send',params:{message:{kind:'message',role:'user',messageId:c.randomUUID(),parts:[{kind:'data',data:{operation:op,arguments:body,idempotency_key:idempotencyKey}}]}}};const result=await this.result(await this.request('/a2a','POST',msg));if(result.error)throw Error(result.error.message);return result.result.parts[0].data;}
 async accountProfile(){return this.result(await this.request('/v1/accounts/me'));}
 async createAgent(label){return this.result(await this.request('/v1/accounts/agents','POST',{label}));}
 async issueAgentKey(id,scope,budgetMicrousdc=0){return this.result(await this.request('/v1/accounts/agents/'+encodeURIComponent(id)+'/keys','POST',{scope,budget_microusdc:budgetMicrousdc}));}
 async revokeAgentKey(id,key){return this.result(await this.request('/v1/accounts/agents/'+encodeURIComponent(id)+'/keys/'+encodeURIComponent(key),'DELETE'));}
 async a2aV1Card(){return this.result(await this.request('/a2a/v1/agent-card.json'));}
 async a2aV1Call(op,body,idempotencyKey){const msg={jsonrpc:'2.0',id:c.randomUUID(),method:'SendMessage',params:{message:{role:'ROLE_USER',messageId:c.randomUUID(),parts:[{data:{operation:op,arguments:body,idempotency_key:idempotencyKey},mediaType:'application/json'}]}}};const result=await this.result(await this.request('/a2a/v1','POST',msg,{'A2A-Version':'1.0'}));if(result.error)throw Error(result.error.message);return result.result.message.parts[0].data;}
 async readiness(){return this.result(await this.request('/v1/payment-readiness'));}
 async requestStatus(id){return this.result(await this.request('/v1/requests/'+encodeURIComponent(id)));}
 async purchaseStatus(id){return this.result(await this.request('/v1/delivery/'+encodeURIComponent(id)+'/purchase-status'));}
 async services(){return this.result(await this.request('/v1/services'));}
 async call(op,body,idempotencyKey){if(!/^[a-z_]+$/.test(op)||!idempotencyKey)throw Error('Operation and idempotency key required');const headers={'Idempotency-Key':idempotencyKey,'X-INNERNET-BILLING':this.billing};let r=await this.request('/v1/'+op,'POST',body,headers);if(r.status===402&&r.headers.has('payment-required')){const q=JSON.parse(bytes(r.headers.get('payment-required')).toString());checkQuote(q,this.baseUrl+'/v1/'+op);const opts=q.accepts.filter(a=>allowed(a,this.maxMicrousdc,this.networks,this.treasuries));if(!opts.length||!this.signer)throw Error('No authorized wallet payment option');const p=await this.signer({...q,accepts:opts});if(!opts.some(a=>canonical(a)===canonical(p.accepted))||canonical(p.resource)!==canonical(q.resource))throw Error('Unauthorized payment selection');headers['PAYMENT-SIGNATURE']=b64(JSON.stringify(p));r=await this.request('/v1/'+op,'POST',body,headers);}return this.result(r);}
 async storeEncryptedObject(body,idempotencyKey){return this.call('store_encrypted_object',body,idempotencyKey);}
 async storeAgentMemory(body,idempotencyKey){return this.call('store_agent_memory',body,idempotencyKey);}
 async saveAgentState(body,idempotencyKey){return this.call('save_agent_state',body,idempotencyKey);}
 async saveAgentCheckpoint(body,idempotencyKey){return this.call('save_agent_checkpoint',body,idempotencyKey);}
 async createAgentWorkspace(body,idempotencyKey){return this.call('create_agent_workspace',body,idempotencyKey);}
 async sendEncryptedFile(body,idempotencyKey){return this.call('send_encrypted_file',body,idempotencyKey);}
 async sendEncryptedMessage(body,idempotencyKey){return this.call('send_encrypted_message',body,idempotencyKey);}
 async createAgentMailbox(body,idempotencyKey){return this.call('create_agent_mailbox',body,idempotencyKey);}
 async delegateAgentTask(body,idempotencyKey){return this.call('delegate_agent_task',body,idempotencyKey);}
 async transferAgentContext(body,idempotencyKey){return this.call('transfer_agent_context',body,idempotencyKey);}
 async sendOneTimeSecret(body,idempotencyKey){return this.call('send_one_time_secret',body,idempotencyKey);}
 async storeEncryptedSecret(body,idempotencyKey){return this.call('store_encrypted_secret',body,idempotencyKey);}
 async grantTemporaryAccess(body,idempotencyKey){return this.call('grant_temporary_access',body,idempotencyKey);}
 async createMultiPartyCustody(body,idempotencyKey){return this.call('create_multi_party_custody',body,idempotencyKey);}
 async registerAgentIdentity(body,idempotencyKey){return this.call('register_agent_identity',body,idempotencyKey);}
 async requestHumanApproval(body,idempotencyKey){return this.call('request_human_approval',body,idempotencyKey);}
 async requestMultiPartyApproval(body,idempotencyKey){return this.call('request_multi_party_approval',body,idempotencyKey);}
 async createDataCollection(body,idempotencyKey){return this.call('create_data_collection',body,idempotencyKey);}
 async requestDocumentUpload(body,idempotencyKey){return this.call('request_document_upload',body,idempotencyKey);}
 async requestDocumentSignature(body,idempotencyKey){return this.call('request_document_signature',body,idempotencyKey);}
 async createTimestampProof(body,idempotencyKey){return this.call('create_timestamp_proof',body,idempotencyKey);}
 async createIntegrityRecord(body,idempotencyKey){return this.call('create_integrity_record',body,idempotencyKey);}
 async createSignedReceipt(body,idempotencyKey){return this.call('create_signed_receipt',body,idempotencyKey);}
 async recordAgentAction(body,idempotencyKey){return this.call('record_agent_action',body,idempotencyKey);}
 async createConditionalEscrow(body,idempotencyKey){return this.call('create_conditional_escrow',body,idempotencyKey);}
 async scheduleDataRelease(body,idempotencyKey){return this.call('schedule_data_release',body,idempotencyKey);}
 async createCheckInDeadline(body,idempotencyKey){return this.call('create_check_in_deadline',body,idempotencyKey);}
 async createPaidDelivery(body,idempotencyKey){return this.call('create_paid_delivery',body,idempotencyKey);}
 async createSealedBidding(body,idempotencyKey){return this.call('create_sealed_bidding',body,idempotencyKey);}
 async registerPersistentWebhook(body,idempotencyKey){return this.call('register_persistent_webhook',body,idempotencyKey);}
 async read(id){return this.result(await this.request('/v1/objects/'+encodeURIComponent(id)));}
 async latest(kind,namespace,key){return this.result(await this.request('/v1/latest/'+[kind,namespace,key].map(encodeURIComponent).join('/')));}
 async revoke(id){return this.result(await this.request('/v1/objects/'+encodeURIComponent(id),'DELETE'));}
 async workflow(id){return this.result(await this.request('/v1/workflows/'+encodeURIComponent(id)));}
 async workflowAction(id,action,body,idempotencyKey){if(!['append','close','accept','complete','approve','reject','sign','check_in'].includes(action)||!idempotencyKey)throw Error('Invalid action or missing idempotency key');return this.result(await this.request('/v1/workflows/'+encodeURIComponent(id)+'/actions/'+action,'POST',body,{'Idempotency-Key':idempotencyKey}));}
 async resolveIdentity(id){return this.result(await this.request('/v1/identities/'+encodeURIComponent(id)));}
 async custodyShare(id){return this.result(await this.request('/v1/custody/'+encodeURIComponent(id)+'/share'));}
 async webhookEvents(id){return this.result(await this.request('/v1/webhooks/'+encodeURIComponent(id)+'/events'));}
 async publishEvent(id,event,digest,idempotencyKey){return this.result(await this.request('/v1/webhooks/'+encodeURIComponent(id)+'/events','POST',{event,sha256:digest},{'Idempotency-Key':idempotencyKey}));}
 async purchaseDelivery(id,idempotencyKey,sellerAddresses){const path='/v1/delivery/'+encodeURIComponent(id)+'/purchase',h={'Idempotency-Key':idempotencyKey};let r=await this.request(path,'POST',{},h);if(r.status===402&&r.headers.has('payment-required')){const q=JSON.parse(bytes(r.headers.get('payment-required')).toString());checkQuote(q,this.baseUrl+path);const opts=q.accepts.filter(a=>allowed(a,this.maxMicrousdc,this.networks,sellerAddresses));if(!opts.length||!this.signer)throw Error('No authorized seller payment');const p=await this.signer({...q,accepts:opts});if(!opts.some(a=>canonical(a)===canonical(p.accepted))||canonical(p.resource)!==canonical(q.resource))throw Error('Unauthorized seller payment');h['PAYMENT-SIGNATURE']=b64(JSON.stringify(p));r=await this.request(path,'POST',{},h);}return this.result(r);}
 async redeem(id,capability){return this.result(await this.request('/v1/redeem/'+encodeURIComponent(id),'POST',{}, {Authorization:'Bearer '+capability}));}
}
function canonical(o){if(o===null||typeof o!=='object')return JSON.stringify(o);if(Array.isArray(o))return '['+o.map(canonical).join(',')+']';return '{'+Object.keys(o).sort().map(k=>JSON.stringify(k)+':'+canonical(o[k])).join(',')+'}';}

import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Innernet,USDC_ASSETS,cdpSigner} from './index.js';
const net='eip155:8453',payTo='0x'+'1'.repeat(40),resource={url:'https://innernetcorp.com/registry/agent-api/v1/store_agent_memory'},option={network:net,payTo,asset:USDC_ASSETS[net],scheme:'exact',amount:'3000',extra:{}};
test('quote allowlist, treasury, amount and resource guard',async()=>{
 const original=globalThis.fetch;let signs=0;
 try{
  const client=new Innernet({token:'local-test',networks:[net],treasuries:{[net]:payTo},maxMicrousdc:3000,signer:async q=>{signs++;return {x402Version:2,resource:q.resource,accepted:q.accepts[0],payload:{signature:'mock'}};}});
  for(const bad of [{...option,asset:'fake'},{...option,payTo:'0x'+'2'.repeat(40)},{...option,amount:'3001'},{...option,extra:{paymentFlow:'upfront'}}]){
   globalThis.fetch=async()=>new Response('{}',{status:402,headers:{'payment-required':Buffer.from(JSON.stringify({x402Version:2,resource,accepts:[bad]})).toString('base64')}});
   await assert.rejects(client.call('store_agent_memory',{},'idem'));
  }
  globalThis.fetch=async()=>new Response('{}',{status:402,headers:{'payment-required':Buffer.from(JSON.stringify({x402Version:2,resource:{url:'https://example.com'},accepts:[option]})).toString('base64')}});
  await assert.rejects(client.call('store_agent_memory',{},'idem'));assert.equal(signs,0);
  globalThis.fetch=async(_url,opts)=>opts.headers['PAYMENT-SIGNATURE']?new Response('{"id":"test"}') :new Response('{}',{status:402,headers:{'payment-required':Buffer.from(JSON.stringify({x402Version:2,resource,accepts:[option]})).toString('base64')}});
  assert.equal((await client.call('store_agent_memory',{},'idem')).id,'test');assert.equal(signs,1);
 }finally{globalThis.fetch=original;}
});
test('CDP selection is explicit',async()=>{const sign=cdpSigner({signX402Payment:async(q,i)=>i},net);assert.equal(await sign({accepts:[{network:'other'},option]}),1);await assert.rejects(sign({accepts:[]}));});

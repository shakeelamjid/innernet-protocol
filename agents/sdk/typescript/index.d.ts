export type Envelope={alg:'A256GCM',nonce:string,ciphertext:string};
export type PaymentRequirement={scheme:string,network:string,amount:string,asset:string,payTo:string,maxTimeoutSeconds:number,extra:Record<string,unknown>};
export type Quote={x402Version:number,resource:Record<string,unknown>,accepts:PaymentRequirement[]};
export type PaymentPayload={x402Version:number,resource:Record<string,unknown>,accepted:PaymentRequirement,payload:Record<string,unknown>};
export function newToken():string;
export function newKey():string;
export function sha256(data:Uint8Array):Promise<string>;
export function encrypt(data:Uint8Array,key:string):Promise<Envelope>;
export function decrypt(envelope:Envelope,key:string):Promise<Uint8Array>;
export class Innernet {
constructor(options:{token:string,baseUrl?:string,signer?:(quote:Quote)=>Promise<PaymentPayload>,maxMicrousdc?:number,networks?:string[],treasuries?:Record<string,string>});
workflow(id:string):Promise<any>;workflowAction(id:string,action:string,body:Record<string,unknown>,idempotencyKey:string):Promise<any>;resolveIdentity(id:string):Promise<any>;services():Promise<any>;call(op:string,body:Record<string,unknown>,idempotencyKey:string):Promise<any>;read(id:string):Promise<any>;latest(kind:string,namespace:string,key:string):Promise<any>;revoke(id:string):Promise<any>;redeem(id:string,capability:string):Promise<any>;
}

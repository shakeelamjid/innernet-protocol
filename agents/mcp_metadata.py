"""Truthful tool metadata for MCP discovery. Does not authorize or execute calls."""
from copy import deepcopy

DESCRIPTIONS = {
 'ttl_seconds':'Retention in seconds, 60–2592000; default 86400 (one day).',
 'envelope':'Client-encrypted AES-256-GCM envelope; encrypt locally, never send the key.',
 'alg':'Encryption algorithm identifier; must be A256GCM.',
 'nonce':'Standard base64 encoding of the 12-byte AES-GCM nonce; unique per key.',
 'ciphertext':'Standard base64 ciphertext including the 16-byte GCM authentication tag.',
 'namespace':'Namespace label, 1–96 characters: letters, digits, underscore, dot, colon or hyphen; e.g. project.alpha.',
 'key':'Record label within the namespace, 1–96 characters; e.g. checkpoint-1.',
 'sha256':'Lowercase hexadecimal SHA-256 digest of the local data, exactly 64 characters.',
 'object_id':'64 lowercase hexadecimal characters identifying an existing owned object.',
 'capability_sha256':'64 lowercase hexadecimal SHA-256 digest of a separate recipient bearer capability; never send its secret here.',
 'participant_sha256s':'Array of 1–16 distinct non-owner participant capability SHA-256 digests (64 lowercase hex characters each); task, single approval and signature require exactly one.',
 'participant_sha256':'64 lowercase hexadecimal SHA-256 digest of the recipient capability, not the secret.',
 'summary':'Public approval summary of 1–500 characters; do not include confidential data.',
 'threshold':'Number of distinct approvals or shares required, no more than the participant count.',
 'deadline':'Future Unix timestamp in seconds, strictly before expiry.',
 'release_at':'Unix timestamp in seconds from the current time to just before expiry.',
 'public_key':'Standard base64 encoding of the 32-byte Ed25519 public key.',
 'signature':'Standard base64 Ed25519 signature over the prescribed identity registration message.',
 'shares':'2–16 distinct non-owner participants with individually client-encrypted shares; split keys locally.',
 'buyer_sha256':'64 lowercase hexadecimal SHA-256 of the separate buyer capability.',
 'seller_id':'Operator-approved seller identifier.',
 'amount_microusdc':'Integer amount in millionths of one USDC (1000000 = 1 USDC).',
 'destination_id':'Operator-approved webhook destination identifier; not a URL.',
 'id':'64 lowercase hexadecimal resource identifier returned when created.',
 'idempotency_key':'Stable unique request label (1–96 letters, digits, underscore, dot, colon or hyphen); reuse with identical inputs on retry.',
 'action':'Workflow action: append, close, accept, complete or check_in.',
 'body':'Action-specific JSON object: append and complete take envelope; close and accept take {}; check_in takes deadline.'
}

def document_schema(schema):
    """Add precise descriptions without changing accepted request fields."""
    s=deepcopy(schema)
    def walk(v):
        for k,p in v.get('properties',{}).items():
            if k not in DESCRIPTIONS and not p.get('description'):
                raise ValueError('Missing MCP parameter documentation: '+k)
            p.setdefault('description',DESCRIPTIONS.get(k))
            walk(p)
        if isinstance(v.get('items'),dict):walk(v['items'])
    walk(s)
    return s

def shape(required, optional=None):
    """Success result schema; allow additive fields for future releases."""
    return {'type':'object','properties':{**required,**(optional or {})},'required':list(required),'additionalProperties':True}

S={'type':'string'}
I={'type':'integer'}
B={'type':'boolean'}
O={'type':'object'}
A={'type':'array','items':{'type':'object'}}
SIGNED=shape({'record':O,'signature':S,'public_key':S,'algorithm':{'const':'Ed25519'}})
CREATE=shape({'id':S,'operation':S,'expires_at':I,'available_at':I,'receipt':SIGNED},{'proof':SIGNED,**{k+'_'+suffix:S for k in ('workflow','approval','identity','share','purchase','events','redeem') for suffix in ('path','url')}})
FOLLOWUP={
 'innernet_list_services':shape({'version':S,'services':A}),
 'innernet_onboarding':shape({'version':S,'free':B,'payment_mode':S,'registration_enabled':B,'credit_funding_enabled':B,'oauth_configured':B,'direct_x402':O,'managed_mcp':O,'links':O,'available_service_count':I}),
 'innernet_get_workflow':shape({'id':S,'operation':S,'status':S,'data':O,'events':A,'expires_at':I}),
 'innernet_resolve_identity':shape({'id':S,'data':O,'expires_at':I,'assurance':S}),
 'innernet_workflow_action':shape({'receipt':SIGNED,'status':S}),
 'innernet_credit_balance':shape({'owner':S,'balance_microusdc':I,'type':S}),
 'innernet_read_object':shape({'id':S,'operation':S,'data':O,'expires_at':I}),
 'innernet_get_custody_share':shape({'threshold':I,'envelope':O}),
 'innernet_get_webhook_events':shape({'events':A}),
}
DISTINCT={
 'create_timestamp_proof':'Issue an INNERNET-signed timestamp record for a SHA-256 digest and server time.',
 'create_integrity_record':'Issue an INNERNET-signed integrity record for later comparison with the SHA-256 digest of the original data.',
 'create_signed_receipt':'Issue an INNERNET-signed receipt for a supplied SHA-256 digest and server time.',
}

def decorate(tool, creation=None):
    t=deepcopy(tool); name=t['name']
    t['inputSchema']=document_schema(t['inputSchema'])
    write=creation is not None or name=='innernet_workflow_action'
    # All paid creates debit a balance; conservative destructive hint requires confirmation.
    # A workflow action can close or change existing state. Reads are genuinely read-only.
    t['annotations']={'readOnlyHint':not write,'destructiveHint':write,'idempotentHint':True,'openWorldHint':bool(creation)}
    t['outputSchema']=deepcopy(CREATE if creation else FOLLOWUP[name])
    if creation in DISTINCT:
        # Preserve the limitation and the original price/credential guidance.
        suffix=t['description'].partition(' Cost: ')[2]
        t['description']=DISTINCT[creation]+' Not independent notarization or proof of authorship.'+(' Cost: '+suffix if suffix else '')
    return t

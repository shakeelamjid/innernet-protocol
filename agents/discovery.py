"""Machine-readable discovery. Never include actual credentials or user content."""

def example(s):
 if 'default' in s: return s['default']
 if 'const' in s: return s['const']
 if 'enum' in s: return s['enum'][0]
 t=s.get('type')
 if t=='object': return {k:example(v) for k,v in s.get('properties',{}).items() if k in s.get('required',[])}
 if t=='array': return [example(s.get('items',{})) for _ in range(s.get('minItems',1))]
 if t=='integer': return s.get('minimum',1)
 if t=='boolean': return False
 if '64' in s.get('pattern',''): return '0'*64
 return 'example'

def bazaar(schema):
 # Descriptive synthetic example, not executable crypto material.
 return {'info':{'input':{'type':'http','method':'POST','bodyType':'json','body':example(schema)},'output':{'type':'json'}},'schema':{'$schema':'https://json-schema.org/draft/2020-12/schema','type':'object','properties':{'input':{'type':'object','properties':{'type':{'const':'http'},'method':{'enum':['POST','PUT','PATCH']},'bodyType':{'const':'json'},'body':{'type':'object'}},'required':['type','method','bodyType','body'],'additionalProperties':False},'output':{'type':'object','properties':{'type':{'const':'json'}},'required':['type']}},'required':['input']}}

def quote(origin,s,accepts,schema):
 return {'x402Version':2,'resource':{'url':origin+s['path'],'description':s['description'],'mimeType':'application/json'},'accepts':accepts,'extensions':{'bazaar':bazaar(schema)}}

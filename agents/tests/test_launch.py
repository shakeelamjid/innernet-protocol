from test_agents import A,B,Fake,create_app,TestClient,hdr,pytest,json,base64,digest
from test_funding import quote
from reconcile import evidence,TRANSFER,SOL,scan
from payments import ASSETS
from launch_check import check
import sqlite3

def test_evm_evidence():
 net='eip155:8453'; tx='0x'+'a'*64; dest='0x'+'1'*40; asset=ASSETS[net][0]; req=dict(network=net,amount='10000',asset=asset,payTo=dest)
 rec={'transactionHash':tx,'status':'0x1','blockNumber':'0x10','blockHash':'abc','logs':[{'address':asset,'topics':[TRANSFER,'0x'+'2'*64,'0x'+'0'*24+dest[2:]],'data':hex(10000)}]}
 def rpc(m,p):
  if m=='eth_chainId':return hex(8453)
  if m=='eth_getTransactionReceipt':return rec
  return {'hash':'abc','number':'0x11' if p[0]=='finalized' else '0x10'}
 e=evidence(req,tx,rpc);assert e['status']=='amount_matches' and not e['request_binding_verified']
 rec['logs'][0]['data']='0x1';assert evidence(req,tx,rpc)['status']=='amount_mismatch'
 rec['status']='0x0';assert evidence(req,tx,rpc)['status']=='failed'
 with pytest.raises(ValueError):evidence(req,tx,lambda m,p:'0x1')

def test_solana_evidence():
 asset=ASSETS[SOL][0];dest='1'*32;tx='2'*88;req=dict(network=SOL,amount='10000',asset=asset,payTo=dest)
 bal={'owner':dest,'mint':asset,'uiTokenAmount':{'amount':'10000','decimals':6}}
 r={'transaction':{'signatures':[tx]},'meta':{'err':None,'preTokenBalances':[],'postTokenBalances':[bal]}}
 def rpc(m,p):return '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2dJ3d' if m=='getGenesisHash' else r
 assert evidence(req,tx,rpc)['status']=='amount_matches'
 r['meta']['postTokenBalances'][0]['owner']='3'*32;assert evidence(req,tx,rpc)['status']=='amount_mismatch'

def test_ops_history_and_preflight(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_OPS_TOKEN','z'*48);monkeypatch.setenv('AGENT_TOPUPS_ENABLED','true');c=TestClient(create_app(tmp_path,Fake(),''))
 assert c.get('/ops/summary').status_code==401
 h={'Authorization':'Bearer '+'z'*48};assert c.get('/ops/summary',headers=h).status_code==200
 for i in range(2):
  path,body,headers=quote(c,idem='new'+str(i),chain=i);assert c.post(path,json=body,headers=headers).status_code==200
 a=c.get('/v1/credits/history?limit=1',headers=hdr()).json();assert len(a['entries'])==1 and a['next_cursor']
 b=c.get('/v1/credits/history?before='+str(a['next_cursor']),headers=hdr()).json();assert len(b['entries'])==1 and b['entries'][0]['cursor']<a['next_cursor']
 assert not c.get('/v1/credits/history',headers=hdr(B)).json()['entries']
 assert 'innernet_credit_funding_microusdc 2000000' in c.get('/ops/metrics',headers=h).text
 r=check(tmp_path);assert next(x for x in r['checks'] if x['check']=='credit_ledger_consistency')['ok'];assert not r['live_settlement_verified']
 with sqlite3.connect(tmp_path/'agents.db') as db:db.execute('UPDATE credit_accounts SET balance=0')
 assert not next(x for x in check(tmp_path)['checks'] if x['check']=='credit_ledger_consistency')['ok']

def test_request_guard(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_REQUESTS_PER_MINUTE','3');c=TestClient(create_app(tmp_path,Fake(),A))
 assert c.post('/v1/store_encrypted_object',content=b'0'*1410001,headers=hdr()).status_code==413
 assert c.get('/healthz').status_code==200;assert c.get('/healthz').status_code==200;assert c.get('/healthz').status_code==429

def test_unknown_reconciliation_readonly(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_TOPUPS_ENABLED','true');f=Fake();f.fail=True;c=TestClient(create_app(tmp_path,f,''));path,body,h=quote(c);assert c.post(path,json=body,headers=h).status_code==503
 r=scan(tmp_path/'agents.db',{});assert r['items'][0]['status']=='no_transaction_reference' and r['read_only'];assert f.settles==1
 assert c.get('/v1/credits',headers=hdr()).json()['balance_microusdc']==0

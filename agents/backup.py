"""Offline operator backup: consistent SQLite snapshot and receipt signing key.
Keep output private, encrypted at rest, and off the production machine.
"""
import argparse, os, sqlite3, shutil, tempfile
from pathlib import Path

def backup(source, destination):
 source=Path(source).resolve(); destination=Path(destination).resolve()
 if destination.exists() or source==destination or source in destination.parents: raise ValueError('Choose a new backup directory outside AGENT_DATA')
 if not (source/'agents.db').is_file() or not (source/'receipt.key').is_file(): raise ValueError('Agent database and signing key required')
 destination.parent.mkdir(parents=True,exist_ok=True)
 staging=Path(tempfile.mkdtemp(prefix='.agent-backup-',dir=destination.parent))
 try:
  with sqlite3.connect((source/'agents.db').as_uri()+'?mode=ro',uri=True) as src, sqlite3.connect(staging/'agents.db') as dst:
   src.backup(dst)
   if dst.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('Backup integrity check failed')
  shutil.copyfile(source/'receipt.key',staging/'receipt.key')
  if (source/'ops.token').is_file(): shutil.copyfile(source/'ops.token',staging/'ops.token')
  if (source/'launch-policy.json').is_file(): shutil.copyfile(source/'launch-policy.json',staging/'launch-policy.json')
  for f in staging.iterdir(): f.chmod(0o600)
  staging.rename(destination)
 except BaseException:
  shutil.rmtree(staging,ignore_errors=True); raise
 return destination
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('destination');p.add_argument('--source',default=os.getenv('AGENT_DATA','/data')); a=p.parse_args();print(backup(a.source,a.destination))

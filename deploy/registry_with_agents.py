"""Run the existing registry and optional agent API in one container.
Registry failures terminate the container; agent failures retry independently.
Both children receive SIGTERM and have a bounded graceful shutdown.
"""
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

log = logging.getLogger('innernet.supervisor')

def supervise(registry_cmd, agent_cmd=None, *, agent_cwd=None, retry_seconds=15):
    stopping = False
    registry = agent = None
    def stop(signum, frame):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    next_start = 0.0
    code = 0
    policy = Path(os.getenv("AGENT_DATA", "/var/lib/innernet-registry/agents")) / "launch-policy.json"
    def revision():
        try: return policy.stat().st_ino, policy.stat().st_mtime_ns
        except FileNotFoundError: return None
    active_revision = revision()
    reloading = False
    try:
        registry = subprocess.Popen(registry_cmd)
        while not stopping:
            status = registry.poll()
            if status is not None:
                code = status if status >= 0 else 128 - status
                log.error('Registry exited (%s)', status)
                break
            if agent_cmd:
                if agent is not None and agent.poll() is None and not reloading and revision() != active_revision:
                    log.info("Applying agent launch policy with graceful agent-only restart")
                    agent.terminate()
                    reloading = True
                if agent is not None and agent.poll() is not None:
                    log.error('Agent API exited (%s); retry in %ss', agent.returncode, retry_seconds)
                    agent = None
                    next_start = time.monotonic() + (0 if reloading else retry_seconds)
                    reloading = False
                if agent is None and time.monotonic() >= next_start:
                    try:
                        active_revision = revision()
                        agent = subprocess.Popen(agent_cmd, cwd=agent_cwd)
                    except OSError:
                        log.exception('Agent API failed to start; registry remains running')
                        next_start = time.monotonic() + retry_seconds
            time.sleep(0.2)
    finally:
        children = [p for p in (registry, agent) if p is not None]
        for p in children:
            if p.poll() is None:
                p.terminate()
        deadline = time.monotonic() + 10
        for p in children:
            try:
                p.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
    return code

def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s %(message)s')
    enabled = os.getenv('AGENT_EMBEDDED_ENABLED', 'true').lower() in ('1', 'true', 'yes')
    registry = [sys.executable, '-m', 'innernet2.registry_service', *sys.argv[1:]]
    if not enabled:
        os.execv(sys.executable, registry)
    agents = ['/opt/innernet-agents/bin/python', '-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', '8081', '--workers', '1', '--no-access-log']
    return supervise(registry, agents, agent_cwd='/app/agents')

if __name__ == '__main__':
    raise SystemExit(main())

"""Disable unused FastAPI native telemetry on the two application factories.
Applied to copied image sources before installation; no changes to persisted data.
"""
import ast
from pathlib import Path
import sys

OPTION = 'telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False, "exclude": lambda scope: True}, '

def patch(path: Path):
    source = path.read_text(encoding='utf-8')
    tree = ast.parse(source)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'FastAPI']
    if len(calls) != 1:
        raise RuntimeError(f'{path}: expected exactly one FastAPI constructor, found {len(calls)}')
    call = calls[0]
    if any(k.arg == 'telemetry' for k in call.keywords):
        if OPTION.strip().rstrip(',') not in source:
            raise RuntimeError(f'{path}: existing telemetry configuration requires review')
        return
    # AST offsets are byte offsets, so operate on UTF-8 bytes.
    raw = source.encode('utf-8')
    lines = raw.splitlines(keepends=True)
    start = sum(len(line) for line in lines[:call.func.end_lineno-1]) + call.func.end_col_offset
    if raw[start:start+1] != b'(':
        raise RuntimeError(f'{path}: unexpected constructor formatting')
    updated = raw[:start+1] + OPTION.encode() + raw[start+1:]
    compile(updated, str(path), 'exec')
    path.write_bytes(updated)
    print(f'Native FastAPI telemetry disabled: {path}')

if __name__ == '__main__':
    for name in sys.argv[1:]:
        patch(Path(name))

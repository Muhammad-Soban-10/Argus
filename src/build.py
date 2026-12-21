"""Run with Python 3 in a Visual Studio x86 Developer Command Prompt.
Build the one MASM procedure and export only its code bytes to the teaching UI.
"""
from pathlib import Path
from struct import unpack_from
import subprocess, sys

root = Path(__file__).resolve().parents[1]
(root / 'build').mkdir(exist_ok=True)
assembler = sys.argv[1] if len(sys.argv) > 1 else 'ml.exe'
subprocess.run([assembler, '/nologo', '/c', '/coff',
                '/Fobuild/match.obj', 'src/match.asm'], cwd=root, check=True)
obj = (root / 'build/match.obj').read_bytes()
machine, count = unpack_from('<HH', obj)
if machine != 0x14c:
    raise ValueError('Expected a 32-bit x86 object')
for i in range(count):
    p = 20 + i * 40
    if obj[p:p+5] == b'.text':
        size, offset = unpack_from('<II', obj, p+16)
        if unpack_from('<H', obj, p+32)[0] or not 0 < size <= 256:
            raise ValueError('Expected one short self-contained procedure')
        code = obj[offset:offset+size]
        js = '// Generated from src/match.asm by src/build.py.\n'
        js += 'const matchCode = Uint8Array.of(' + ','.join(map(str, code)) + ');\n'
        (root / 'app/match-code.js').write_text(js, encoding='ascii')
        print(f'Exported {len(code)} bytes of x86 code')
        break
else:
    raise ValueError('No text section in object')


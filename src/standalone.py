"""Bundle the offline app into one HTML file. No remote assets or dependencies."""
from pathlib import Path
import re, hashlib, base64, sys
root = Path(__file__).resolve().parents[1]
page = (root/'Argus.html').read_text(encoding='utf-8')
source = '\n'.join((root/s).read_text(encoding='utf-8') for s in re.findall(r'<script defer src="(.*?)"></script>',page))
if '</script' in source.lower():
    raise ValueError('Unsafe inline script terminator in bundled source')
style = (root/'app/style.css').read_text(encoding='utf-8')
def csp(text):
    return "'sha256-"+base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()+"'"
page=re.sub(r'<script defer src=".*?"></script>','',page)
page=page.replace('<link rel="stylesheet" href="app/style.css">','<style>'+style+'</style>')
page=page.replace('</body>','<script>'+source+'</script></body>')
page=page.replace("style-src 'self'","style-src "+csp(style)).replace("script-src 'self'","script-src "+csp(source))
out=Path(sys.argv[1]) if len(sys.argv)>1 else root/'build/Argus-Standalone.html'
out.parent.mkdir(parents=True,exist_ok=True)
out.write_bytes(page.encode('utf-8'))

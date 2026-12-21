"""Check actual ZIP records and CLI JSON without needing Office or any user data."""
from pathlib import Path
import json
import subprocess
import tempfile
import zipfile

root = Path(__file__).resolve().parents[1]
cases = {
    'docx': ('word/document.xml', 'Word'),
    'xlsx': ('xl/workbook.xml', 'Excel'),
    'pptx': ('ppt/presentation.xml', 'PowerPoint'),
}
with tempfile.TemporaryDirectory() as tmp:
    paths = []
    for ext, (marker, _) in cases.items():
        path = Path(tmp) / ('example.' + ext)
        paths.append(path)
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('[Content_Types].xml', '<Types/>')
            z.writestr(marker, '<test/>')
            for i in range(34):
                z.writestr(f'notes/{i}.txt', 'Sample')
    result = subprocess.check_output(['node', root/'argus.cjs', *paths], cwd=root)
    rows = json.loads(result)['results']
    assert len(rows) == len(cases)
    for row, (_, label) in zip(rows, cases.values()):
        profile = row['profile']
        assert profile['format'].startswith(label)
        assert profile['archive']['count'] == 36
        assert len(profile['archive']['entries']) == 32
        assert not profile['notes']
    print('PASS - Word, Excel and PowerPoint package layouts and bounded directory previews')

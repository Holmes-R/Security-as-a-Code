"""Minimal valid PDF report generated from allowlisted metadata, no third-party runtime dependency."""

def pdf(title,rows):
    lines=['Security-as-Code compliance: '+title,'Technical evidence and reviewer assessments are distinct.','Certification status: not determined.']+[f"{r['section']} {r['id']} {r['status']}" for r in rows[:300]]
    def safe(value):
        return ''.join(c if 32<=ord(c)<=126 else '?' for c in value).replace('\\','\\\\').replace('(','\\(').replace(')','\\)')[:180]
    stream='BT /F1 10 Tf 50 790 Td 13 TL '+' '.join('('+safe(line)+') Tj T*' for line in lines)+' ET'
    parts=[b'%PDF-1.4\n',b'1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n',b'2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n',b'3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 842]/Resources<</Font<</F1 4 0 R>>>>/Contents 5 0 R>>endobj\n',b'4 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n',f'5 0 obj<</Length {len(stream.encode())}>>stream\n{stream}\nendstream endobj\n'.encode()]
    positions=[];out=b''
    for part in parts:positions.append(len(out));out+=part
    offset=len(out);out+=b'xref\n0 6\n0000000000 65535 f \n'
    for position in positions[1:]:out+=f'{position:010} 00000 n \n'.encode()
    out+=f'trailer<</Size 6/Root 1 0 R>>\nstartxref\n{offset}\n%%EOF'.encode()
    return out

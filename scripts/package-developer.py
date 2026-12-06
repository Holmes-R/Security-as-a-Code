"""Build a local VSIX archive without installing a publisher or contacting a marketplace."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
out = ROOT / "dist/packages"
out.mkdir(parents=True, exist_ok=True)
manifest = """<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
<Metadata><Identity Language="en-US" Id="appsec-governance" Version="0.1.0" Publisher="appsec-local"/><DisplayName>Security-as-Code Governance</DisplayName><Description xml:space="preserve">Local policy authoring</Description><Tags>security,policy</Tags><Categories>Linters</Categories><GalleryFlags>Public</GalleryFlags><Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.85.0"/></Properties></Metadata>
<Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation><Dependencies/>
<Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/></Assets>
</PackageManifest>"""
types = """<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="json" ContentType="application/json"/><Default Extension="cjs" ContentType="application/javascript"/><Default Extension="md" ContentType="text/markdown"/><Default Extension="vsixmanifest" ContentType="text/xml"/></Types>"""
with ZipFile(out / "appsec-governance-0.1.0.vsix", "w", ZIP_DEFLATED) as package:
    package.writestr("extension.vsixmanifest", manifest)
    package.writestr("[Content_Types].xml", types)
    for name in ("package.json", "extension.cjs", "policy.schema.json", "POLICY.md"):
        package.write(ROOT / "vscode" / name, "extension/" + name)
print("Built dist/packages/appsec-governance-0.1.0.vsix (not marketplace-published)")
